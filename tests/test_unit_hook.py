"""The words and checks for reports of the OnFailure hook, and the restart counting (#43)."""

import sqlite3
from datetime import timedelta

import pytest

from monaitoring import digest
from monaitoring.config import SystemdDetector as SystemdSettings
from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector
from monaitoring.models import utcnow
from monaitoring.store import Store
from monaitoring.unit_hook import ExitInfo, exit_info, reason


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

        async def list_services(self) -> list[UnitInfo]:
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

        async def list_services(self) -> list[UnitInfo]:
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

        async def list_services(self) -> list[UnitInfo]:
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
