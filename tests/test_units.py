"""systemd units: failed ones, crash loops, the reports of the OnFailure hook and reading
systemd over D-Bus."""

# The annotations of dbus-fast methods are D-Bus signatures, so no
# `from __future__ import annotations` here.

import asyncio
import shutil
import sqlite3
import tempfile
from datetime import timedelta
from pathlib import Path

import pytest
from dbus_fast import PropertyAccess
from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, dbus_property, method

from monaitoring import digest
from monaitoring.config import NotifyRules
from monaitoring.config import SystemdDetector as SystemdSettings
from monaitoring.detectors.systemd import (
    DbusUnits,
    UnitInfo,
    UnitRecoveryDetector,
    UnitScanDetector,
)
from monaitoring.detectors.timers import TimersDetector
from monaitoring.engine import Engine
from monaitoring.models import IncidentState, Signal, SignalStatus, utcnow
from monaitoring.store import Store
from monaitoring.unit_hook import ExitInfo, exit_info, reason

from .helpers import FailedUnits, unit_signal

FAIL = SignalStatus.FAILING


# -- the reports of the OnFailure hook and the restart counting (#43) ---------------------


@pytest.mark.parametrize(
    "sent, words",
    [
        (("exit-code", "exited", "1"), "exited with code 1"),
        (("exit-code", None, None), "exited with an error"),
        (("oom-kill", "killed", "KILL"), "ran out of memory"),
        (("signal", "killed", "KILL"), "was killed (signal KILL)"),
        (("core-dump", "dumped", "SEGV"), "crashed (signal SEGV)"),
        (("timeout", "killed", "TERM"), "took too long and was stopped"),
        (("start-limit-hit", None, None), "was started too often, systemd gave up"),
        (("success", "exited", "0"), None),
        (("something-new", "exited", "1"), None),
        ((None, None, None), None),
    ],
)
def test_the_reason_in_easy_words(
    sent: tuple[str | None, str | None, str | None], words: str | None
) -> None:
    assert reason(exit_info(*sent), {}) == words


def test_values_from_the_hook_are_checked() -> None:
    assert exit_info("x" * 10_000, "exited\n", "1; rm") == ExitInfo()
    assert exit_info("signal", "killed", "K" * 10_000) == ExitInfo("signal", "killed")


def test_dbus_fills_in_for_an_older_report_unit() -> None:
    props: dict[str, object] = {"Result": "signal", "ExecMainCode": 2, "ExecMainStatus": 9}
    assert reason(ExitInfo(), props) == "was killed (signal KILL)"
    props = {"Result": "exit-code", "ExecMainCode": 1, "ExecMainStatus": 203}
    assert reason(ExitInfo(), props) == "exited with code 203"
    props = {"Result": "start-limit-hit", "NRestarts": 5}
    sent = exit_info("exit-code", "exited", "1")
    assert reason(sent, props) == "crashes again and again, systemd gave up"


async def test_the_scan_counts_each_restart_once() -> None:
    class Units:
        n = 0

        async def unit_state(self, unit: str) -> str:
            return "active"

        async def list_units(self) -> list[UnitInfo]:
            return [UnitInfo("app.service", "active", "running", self.n)]

    store, units = Store(":memory:"), Units()
    scan = UnitScanDetector(units, store, SystemdSettings())
    for n in (7, 7, 9, 0, 1):  # 7 before we looked; 0: started by hand
        units.n = n
        await scan.check()
    now = utcnow()
    assert store.restarts_since(now - timedelta(hours=24)) == {"app.service": 3}
    store.prune(now + timedelta(days=3), probe_days=7, probe_hourly_days=30, incident_days=30)
    assert store.restarts_since(now - timedelta(days=30)) == {}


async def test_restarts_after_a_start_by_hand_are_a_loop_at_once() -> None:
    class Units:
        n = 50

        async def unit_state(self, unit: str) -> str:
            return "active"

        async def list_units(self) -> list[UnitInfo]:
            return [UnitInfo("app.service", "active", "running", self.n)]

    units = Units()
    scan = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    await scan.check()
    units.n = 3  # started by hand, then three crashes before the next scan
    [signal] = await scan.check()
    assert signal.details == {"restarts_in_window": 3}


async def test_a_full_database_does_not_stop_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    class Units:
        n = 0

        async def unit_state(self, unit: str) -> str:
            return "active"

        async def list_units(self) -> list[UnitInfo]:
            return [UnitInfo("app.service", "active", "running", self.n)]

    def full(counts: dict[str, int], now: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    store, units = Store(":memory:"), Units()
    monkeypatch.setattr(store, "add_restarts", full)
    scan = UnitScanDetector(units, store, SystemdSettings())
    await scan.check()
    units.n = 3
    assert [s.message for s in await scan.check()] == ["restarting repeatedly"]


def test_the_daily_summary_names_what_restarted_by_itself() -> None:
    store, now = Store(":memory:"), utcnow()
    store.add_restarts({"web.service": 1, "app.service": 24}, now)
    store.add_restarts({"old.service": 5}, now - timedelta(hours=30))
    title, body, data = digest.build(
        store, now, vitals=None, certs={}, cert_warn_days=14, disk_warn_percent=90
    )
    assert title == "Daily digest: all good"  # not a warning
    assert "Restarted by themselves: app.service (24 times), web.service (once)" in body
    assert data["restarts"] == {"app.service": 24, "web.service": 1}

    store.add_restarts({f"u{n:02}.service": 2 for n in range(12)}, now)
    body = digest.build(store, now, vitals=None, certs={}, cert_warn_days=14, disk_warn_percent=90)[
        1
    ]
    [line] = [x for x in body.splitlines() if x.startswith("Restarted")]
    assert line.count(".service") == 10 and line.endswith("and 4 more")


# -- systemd read over a real bus --------------------------------------------------------


SYSTEMD = "org.freedesktop.systemd1"


ROWS = "a(ssssssouso)"


MOUNT, TIMER = "/org/freedesktop/systemd1/unit/m", "/org/freedesktop/systemd1/unit/t"


SERVICE = "/org/freedesktop/systemd1/unit/s"


class Manager(ServiceInterface):
    def __init__(self) -> None:
        super().__init__(f"{SYSTEMD}.Manager")

    @method()
    def ListUnits(self) -> ROWS:  # type: ignore[valid-type]  # noqa: N802
        return [
            ["srv.mount", "", "loaded", "failed", "failed", "", MOUNT, 0, "", "/"],
            ["b.timer", "", "loaded", "active", "elapsed", "", TIMER, 0, "", "/"],
        ]

    @method()
    def LoadUnit(self, name: "s") -> "o":  # type: ignore[name-defined]  # noqa: F821, N802
        return SERVICE


def _fixed(interface: type[ServiceInterface], name: str, signature: str, value: object) -> None:
    def read(self: ServiceInterface) -> signature:  # type: ignore[valid-type]
        return value

    read.__name__ = name
    read.__annotations__ = {"return": signature}
    setattr(interface, name, dbus_property(access=PropertyAccess.READ)(read))


def _interface(name: str, values: dict[str, tuple[str, object]]) -> ServiceInterface:
    cls = type(name, (ServiceInterface,), {})
    for key, (signature, value) in values.items():
        _fixed(cls, key, signature, value)
    return cls(f"{SYSTEMD}.{name}")  # type: ignore[call-arg]


@pytest.mark.skipif(shutil.which("dbus-daemon") is None, reason="dbus-daemon is not installed")
async def test_the_properties_are_read_over_a_real_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:  # short path: unix sockets are limited
        address = f"unix:path={tmp}/bus"
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
        config = Path(tmp) / "bus.conf"
        config.write_text(
            f"<busconfig><listen>{address}</listen><auth>EXTERNAL</auth>"
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/>'
            "</policy></busconfig>"
        )
        daemon = await asyncio.create_subprocess_exec(
            "dbus-daemon",
            f"--config-file={config}",
            "--nofork",
            "--print-address",
            stdout=asyncio.subprocess.PIPE,
        )
        assert daemon.stdout is not None
        await daemon.stdout.readline()  # listening
        service = await MessageBus(bus_address=address).connect()
        service.export("/org/freedesktop/systemd1", Manager())
        unit = {"FragmentPath": ("s", "/run/x.mount"), "TriggeredBy": ("as", [])}
        service.export(MOUNT, _interface("Unit", unit))
        service.export(
            MOUNT,
            _interface(
                "Mount",
                {"Where": ("s", "/srv"), "What": ("s", "/dev/sdb1"), "Type": ("s", "ext4")},
            ),
        )
        service.export(
            TIMER,
            _interface(
                "Unit",
                {
                    "LoadState": ("s", "loaded"),
                    "ActiveState": ("s", "active"),
                    "SubState": ("s", "elapsed"),
                    "Transient": ("b", False),
                },
            ),
        )
        service.export(
            TIMER,
            _interface(
                "Timer",
                {
                    "Unit": ("s", "b.service"),
                    "LastTriggerUSec": ("t", 0),
                    "TimersMonotonic": ("a(stt)", [["OnUnitActiveUSec", 60_000_000, 0]]),
                    "TimersCalendar": ("a(sst)", []),
                },
            ),
        )
        service.export(SERVICE, _interface("Unit", {"ActiveState": ("s", "failed")}))
        run = ["/bin/backup", ["/bin/backup", "--to", "/srv"], False, 0, 0, 0, 0, 0, 0, 0]
        service.export(SERVICE, _interface("Service", {"ExecStart": ("a(sasbttttuii)", [run])}))
        await service.request_name(SYSTEMD)
        units = DbusUnits()
        try:
            store = Store(":memory:")
            scan = UnitScanDetector(units, store, SystemdSettings())
            [mount] = await scan.check()
            assert mount.message == "the drive could not be mounted on /srv"
            timers = TimersDetector(units, store, SystemdSettings(), lambda *_: None)
            assert await timers.check() == []
            [never] = await timers.check()
            assert never.message.startswith("never starts")
            props = await units.unit_properties("b.service")
            assert props == {"ActiveState": "failed", "ExecStart": ["/bin/backup --to /srv"]}
        finally:
            units.close()
            service.disconnect()
            daemon.kill()
            await daemon.wait()


# -- a failed unit that recovers, and crash loops ----------------------------------------


class FakeUnits:
    def __init__(self, services: list[UnitInfo] | None = None) -> None:
        self.states: dict[str, str] = {}
        self.services: list[UnitInfo] = services or []

    async def unit_state(self, unit: str) -> str | None:
        return self.states.get(unit)

    async def list_units(self) -> list[UnitInfo]:
        return self.services


def units_setup() -> tuple[Store, Engine, FakeUnits]:
    store = Store(":memory:")
    return store, Engine(store, NotifyRules()), FakeUnits()


async def test_1_failed_unit_recovers_when_it_is_active_again() -> None:
    """Review #1: OnFailure only ever reported failure, so the incident never cleared."""
    store, engine, units = units_setup()
    engine.process(Signal(source="systemd", subject="nginx.service", status=FAIL))
    det = UnitRecoveryDetector(units, store, SystemdSettings())

    units.states["nginx.service"] = "failed"
    assert await det.check() == []
    units.states["nginx.service"] = "activating"
    assert await det.check() == []
    units.states["nginx.service"] = "active"
    for signal in await det.check():
        engine.process(signal)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_unknown_unit_state_does_not_clear_the_incident() -> None:
    store, engine, units = units_setup()
    engine.process(Signal(source="systemd", subject="nginx.service", status=FAIL))
    det = UnitRecoveryDetector(units, store, SystemdSettings())
    assert await det.check() == []  # state unknown (None)


async def test_16_crash_loop_is_detected_by_restart_count() -> None:
    """Review #16: Restart=always units never reach `failed`, so OnFailure never fired."""
    store, engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings(restarts_to_open=3))
    units.services = [UnitInfo("app.service", "active", "running", 0)]
    assert [s.status for s in await det.check()] == []
    units.services = [UnitInfo("app.service", "active", "running", 4)]
    [signal] = await det.check()
    assert signal.status is FAIL
    assert signal.message == "restarting repeatedly"
    assert signal.cause_marker == "unit:app.service"
    engine.process(signal)

    units.services = [UnitInfo("app.service", "active", "running", 4)]  # stable now
    # Same count again: the window still contains the burst, so it keeps failing.
    assert (await det.check())[0].status is FAIL


async def test_crash_loop_opens_on_repeated_restarts_and_recovers() -> None:
    store, engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings())
    units.services = [UnitInfo("app.service", "activating", "auto-restart", 1)]
    assert [s for s in await det.check() if s.status is FAIL] == []  # one restart is normal
    units.services = [UnitInfo("app.service", "activating", "auto-restart", 4)]
    [signal] = [s for s in await det.check() if s.status is FAIL]
    engine.process(signal)

    units.services = [UnitInfo("app.service", "active", "running", 4)]
    for _ in range(2):  # the burst leaves the window only after restart_window_s
        for s in await det.check():
            engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.OPEN  # still inside the window
    det._history["app.service"].clear()  # time passes
    for s in await det.check():
        engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_crash_loop_ok_survives_a_restart_of_the_detector() -> None:
    store, engine, units = units_setup()
    engine.process(
        Signal(source="systemd-restart", subject="app.service", status=FAIL, message="looping")
    )
    units.services = [UnitInfo("app.service", "active", "running", 5)]
    fresh = UnitScanDetector(units, store, SystemdSettings())  # no history, like after a restart
    for s in await fresh.check():
        engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_restart_counter_reset_is_not_a_crash_loop() -> None:
    store, _engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings())
    units.services = [UnitInfo("app.service", "active", "running", 50)]
    await det.check()
    units.services = [UnitInfo("app.service", "active", "running", 0)]  # unit was restarted by hand
    assert await det.check() == []


# -- what is reported when monaitoring starts --------------------------------------------


async def test_units_already_failed_at_startup_are_reported() -> None:
    """The hook is missed when monaitoring is down or the token is not there yet (early boot)."""
    units = FakeUnits([UnitInfo("backup.service", "failed", "failed", 0)])
    signals = await UnitScanDetector(units, Store(":memory:"), SystemdSettings()).check()
    failed = [s for s in signals if s.status is FAIL]
    assert [(s.source, s.subject) for s in failed] == [("systemd", "backup.service")]
    assert failed[0].cause_marker == "unit:backup.service"


async def test_ignored_units_are_not_reported() -> None:
    units = FakeUnits([UnitInfo("known-broken.service", "failed", "failed", 0)])
    det = UnitScanDetector(units, Store(":memory:"), SystemdSettings(ignore_units=["known-*"]))
    assert [s for s in await det.check() if s.status is FAIL] == []


async def test_one_restart_is_not_a_crash_loop() -> None:
    units = FakeUnits([UnitInfo("jellyfin.service", "activating", "auto-restart", 1)])
    det = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    assert [s for s in await det.check() if s.status is FAIL] == []


async def test_without_restart_counters_it_takes_three_polls_in_auto_restart() -> None:
    units = FakeUnits([UnitInfo("old.service", "activating", "auto-restart", None)])
    det = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    seen = [bool([s for s in await det.check() if s.status is FAIL]) for _ in range(3)]
    assert seen == [False, False, True]


# -- the unit files of the OnFailure hook, and the first scan ----------------------------


ROOT = Path(__file__).parent.parent


SYSTEMD_FILES = ROOT / "src" / "monaitoring" / "data" / "systemd"


def unit_file(path: Path) -> dict[str, dict[str, str]]:
    """Section -> {key: last value}. Enough for the assertions below."""
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
        else:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    return sections


def test_report_unit_runs_as_the_group_that_can_read_the_config() -> None:
    """The docs install the config root:monaitoring 0640; a DynamicUser= cannot read it."""
    unit = unit_file(SYSTEMD_FILES / "monaitoring-report@.service")
    service = unit["Service"]
    assert service.get("DynamicUser", "no") == "no"
    assert (service.get("User"), service.get("Group")) == ("monaitoring", "monaitoring")
    sysusers = (SYSTEMD_FILES / "monaitoring.sysusers.conf").read_text()
    assert "g monaitoring" in sysusers
    docs = (ROOT / "website" / "docs" / "systemd" / "index.html").read_text()
    assert "0640 root:monaitoring" in docs  # the group install-service gives the config to
    # The hardening DynamicUser= implied stays.
    for key in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "RemoveIPC", "RestrictSUIDSGID"):
        assert key in service, key


async def test_scan_never_reports_monaitorings_own_report_units() -> None:
    units = FailedUnits("monaitoring-report@nginx.service.service", "nginx.service")
    det = UnitScanDetector(units, Store(":memory:"), SystemdSettings())  # ignore_units empty
    assert [s.subject for s in await det.check() if s.status is SignalStatus.FAILING] == [
        "nginx.service"
    ]


def test_failed_report_units_are_garbage_collected() -> None:
    unit = unit_file(SYSTEMD_FILES / "monaitoring-report@.service")
    assert unit["Unit"].get("CollectMode") == "inactive-or-failed"


OLD = ("old-backup.service", "foo-migrate.service", "systemd-networkd-wait-online.service")


async def test_only_the_first_scan_is_a_baseline() -> None:
    units = FailedUnits(*OLD)
    det = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    first = [s for s in await det.check() if s.status is SignalStatus.FAILING]
    assert len(first) == 3 and all(s.baseline for s in first)
    assert all("already failed" in s.message for s in first)
    units.failed.add("nginx.service")
    later = [s for s in await det.check() if s.status is SignalStatus.FAILING]
    assert len(later) == 4 and not any(s.baseline for s in later)


async def test_recovery_detector_is_unaffected() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    units = FailedUnits()
    engine.process(unit_signal("nginx.service", 0))
    for signal in await UnitRecoveryDetector(units, store, SystemdSettings()).check():
        engine.process(signal)
    assert store.get_incident(1).state is IncidentState.RECOVERED


def test_the_report_unit_reads_the_token_file_itself() -> None:
    """`LoadCredential=` gives an empty folder to a system container with an older systemd,
    so the hook never worked there. The unit runs as the file's owner and needs no copy."""
    service = unit_file(SYSTEMD_FILES / "monaitoring-report@.service")["Service"]
    assert "LoadCredential" not in service
    assert service["ExecStart"].endswith(" --token-file /var/lib/monaitoring/hook-token")
