"""Crashes of the computer, of programs, and of the kernel and hardware."""

import asyncio
import json
import re
import shutil
import struct
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import crashrules as rules
from monaitoring.config import CrashesDetector as Settings
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import NotifyRules, SettleConfig, parse_config
from monaitoring.detectors.crashes import PAIR_US, TTL_S, CrashesDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.evidence import Collector
from monaitoring.host import Journal, JournalError
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import render
from monaitoring.references import check_references
from monaitoring.settle import Settle
from monaitoring.store import Store
from monaitoring.topology import Topology

OLD = "a" * 32  # the boot before
BOOT = "b" * 8 + "-" + "b" * 4 + "-" + "b" * 4 + "-" + "b" * 4 + "-" + "b" * 12
OLD_DASHED = "a" * 8 + "-" + "a" * 4 + "-" + "a" * 4 + "-" + "a" * 4 + "-" + "a" * 12


def usec(at: datetime | None = None) -> str:
    return str(int((at or utcnow()).timestamp() * 1e6))


def line(at: datetime | None = None, **fields: str) -> dict[str, str]:
    return {"ts": usec(at), "_BOOT_ID": OLD} | fields


def kernel(message: str, transport: str = "kernel", unit: str = "") -> dict[str, str]:
    return {
        "ts": usec(),
        "message": message,
        "transport": transport,
        "unit": unit,
        "identifier": "kernel",
        "container": "",
        "user_unit": "",
        "owner_uid": "",
        "message_id": "",
    }


def exited(unit: str = "app.service", number: str = "11", code: str = "dumped", **more: str):
    fields = {"MESSAGE_ID": rules.UNIT_EXITED, "_PID": "1", "UNIT": unit} | more
    return line(EXIT_CODE=code, EXIT_STATUS=number, **fields)


def dumped(unit: str = "app.service", comm: str = "app", **more: str):
    fields = {
        "MESSAGE_ID": rules.COREDUMP,
        "_SYSTEMD_UNIT": "systemd-coredump@1-2-3.service",
        "COREDUMP_UNIT": unit,
        "COREDUMP_COMM": comm,
        "COREDUMP_SIGNAL_NAME": "SIGSEGV",
    } | more
    return line(**fields)


class FakeJournal:
    available = True

    def __init__(self) -> None:
        self.programs: list[dict[str, str]] = []
        self.kernel: list[dict[str, str]] = []
        self.previous: list[dict[str, str]] | None = []  # None: no log of the boot before
        self.fails = False
        self.system = True  # may read the log of the system
        self.signs: list[dict[str, str]] = []  # of a shutdown, further back
        self.asked: list[dict[str, Any]] = []

    async def records(self, **query: Any) -> list[dict[str, str]]:
        self.asked.append(query)
        if self.fails:
            raise JournalError("journalctl gave no answer in 15 s")
        if query.get("boot") == "-1":
            if self.previous is None:
                raise JournalError("No journal boot entry found for the specified boot (-1).")
            if query.get("matches") == rules.SHUTDOWN_SIGNS:
                return self.signs[-1:]
            if "_PID=1" in query.get("matches", ()):
                return self.previous[:1] if self.system else []
            return self.previous
        return self.programs

    async def entries(self, **query: Any) -> list[dict[str, str]]:
        self.asked.append(query)
        return self.kernel

    async def read(self, **query: Any) -> list[str]:
        self.asked.append(query)
        return ["2026-12-25T01:00:00+0100 myhost kernel: something"]


class Host:
    """The detector and a real engine, as `Monitor` wires them."""

    booted: datetime | None = None  # None: just now

    def __init__(self, tmp_path: Path, settle: bool = False, **cfg: Any) -> None:
        self.tmp = tmp_path
        self.store = Store(tmp_path / "db")
        self.journal = FakeJournal()
        self.cfg = Settings(**cfg)
        self.settle = Settle(SettleConfig(), self.store, []) if settle else None
        topology = Topology(lambda: [], [], "myhost", lambda: {}, lambda: {})
        self.engine = Engine(
            self.store,
            NotifyRules(),
            {"crashes:": TTL_S},
            self.settle,
            topology.service_of,
        )
        self.events: list[Event] = []
        self.boot = BOOT
        self.detector = self.start()

    def start(self) -> CrashesDetector:
        """A new process of monaitoring on the same database."""

        def close(incident_id: int, key: str, subject: str, note: str) -> None:
            self.events += self.engine.close_without_recovery(
                incident_id, key, subject, note, utcnow()
            )

        (self.tmp / "pstore").mkdir(exist_ok=True)
        self.detector = CrashesDetector(
            self.cfg,
            self.journal,  # type: ignore[arg-type]
            self.store,
            close,
            boot=self.boot,
            booted=self.booted or utcnow(),
            pstore=self.tmp / "pstore",
            edac=self.tmp / "edac",
        )
        return self.detector

    async def check(self, *, saved: bool = True) -> list[Signal]:
        signals = await self.detector.check()
        for signal in signals:
            self.events += self.engine.process(signal)
        if saved:
            self.detector.handed_over()
        return signals

    async def reboot(self, previous: list[dict[str, str]] | None, boot: str = "c" * 36) -> None:
        self.boot = boot
        self.journal.previous = previous
        self.start()

    def sent(self) -> list[str]:
        """What a channel gets: none takes less than `minor`."""
        told = [e for e in self.events if e.notify and e.incident.severity.rank > 0]
        return [render(e)[0] for e in told]


async def ran(tmp_path: Path, **cfg: Any) -> Host:
    """A host where monaitoring has run in the boot `OLD`."""
    host = Host(tmp_path, **cfg)
    host.boot = OLD_DASHED
    host.start()
    assert await host.check() == []
    return host


def shutdown_log() -> list[dict[str, str]]:
    return [
        line(MESSAGE_ID="x"),
        line(_PID="1", UNIT="shutdown.target"),
        line(MESSAGE_ID=rules.JOURNAL_STOPPED, _TRANSPORT="driver"),
    ]


def crash_log() -> list[dict[str, str]]:
    return [
        line(MESSAGE_ID=rules.JOURNAL_STOPPED, _TRANSPORT="driver"),  # the start of the boot
        line(datetime(2026, 12, 24, 20, 26, tzinfo=UTC), _PID="900"),
    ]


# -- the computer ------------------------------------------------------------------------------


def test_how_a_boot_ended() -> None:
    assert rules.how_it_ended(shutdown_log()) == "shutdown"
    assert rules.how_it_ended(crash_log()) == "crash"
    assert rules.how_it_ended([line(_PID="1", UNIT="shutdown.target"), line()]) == "shutdown"
    logind = line(MESSAGE_ID=rules.SHUTDOWN_STARTED, _SYSTEMD_UNIT="systemd-logind.service")
    assert rules.how_it_ended([logind, line()]) == "shutdown"
    sleep = line(MESSAGE_ID=rules.SLEEP_STARTED, _SYSTEMD_UNIT="systemd-suspend.service")
    woke = line(MESSAGE_ID=rules.SLEEP_ENDED, _SYSTEMD_UNIT="systemd-suspend.service")
    assert rules.how_it_ended([sleep, line()]) == "asleep"
    assert rules.how_it_ended([sleep, woke, line()]) == "crash"
    # A program that writes these ids itself proves nothing.
    fakes = [
        line(MESSAGE_ID=rules.SLEEP_STARTED, _SYSTEMD_UNIT="app.service"),
        line(MESSAGE_ID=rules.SHUTDOWN_STARTED, _SYSTEMD_UNIT="app.service"),
        line(_PID="77", UNIT="shutdown.target"),
        line(MESSAGE_ID=rules.JOURNAL_STOPPED, _TRANSPORT="journal"),
    ]
    assert rules.how_it_ended(fakes) == "crash"


async def test_the_first_run_says_nothing_even_after_a_crash(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.previous = crash_log()
    (tmp_path / "pstore" / str(int(time.time()))).mkdir()
    assert await host.check() == []
    assert await host.check() == []
    host.start()
    assert await host.check() == []
    assert not any(q.get("boot") for q in host.journal.asked)


async def test_a_normal_restart_is_silent(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(shutdown_log())
    assert await host.check() == []


async def test_a_crash_of_the_computer_is_one_message(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    host.store.add_host_event(
        "boot",
        datetime(2026, 12, 23, 19, 26, tzinfo=UTC),
        "host boot",
        f"boot:{OLD_DASHED}",
    )
    await host.reboot(crash_log())
    [signal] = await host.check()
    assert signal.severity is Severity.MAJOR
    assert "restarted without a shutdown; the log ends at " in signal.message
    assert "after 25 hours." in signal.message
    assert signal.details["previous_boot"] == OLD
    assert len(host.sent()) == 1
    assert len(f"computer: {signal.message}") <= 200  # nothing is cut off the title
    assert await host.check() == []  # once per boot
    host.start()
    assert await host.check() == []
    assert len(host.sent()) == 1


async def test_a_kill_right_after_the_message_sends_nothing_twice(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(crash_log())
    assert await host.check(saved=False)
    host.start()
    assert await host.check()
    assert len(host.sent()) == 1
    assert len(host.store.active_failing_keys("crashes:")) == 1


async def test_a_boot_loop_is_one_incident_and_a_later_crash_is_told(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(crash_log())
    await host.check()
    await host.reboot(crash_log(), "d" * 36)
    [second] = await host.check()
    assert second.message.endswith("2nd time in 7 days.")
    assert len(host.sent()) == 1
    # Two hours later: the open incident is old, so the next one gets its own message.
    host.store._conn.execute(
        "UPDATE incidents SET opened_at=?",
        ((utcnow() - timedelta(hours=2)).isoformat(),),
    )
    await host.reboot(crash_log(), "e" * 36)
    [third] = await host.check()
    assert third.message.endswith("3rd time in 7 days.")
    assert len(host.sent()) == 2
    assert len(host.store.active_failing_keys("crashes:")) == 1


async def test_asleep_is_shown_and_not_sent(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    sleep = line(MESSAGE_ID=rules.SLEEP_STARTED, _SYSTEMD_UNIT="systemd-suspend.service")
    await host.reboot([sleep])
    [signal] = await host.check()
    assert signal.severity is Severity.INFO
    assert "while it was asleep" in signal.message
    assert host.sent() == []


async def test_without_a_log_of_before_our_own_record_counts(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(None)
    [signal] = await host.check()
    assert signal.message.startswith("it seems that it restarted without a shutdown")
    assert "Storage=persistent" in signal.message
    assert len(f"computer: {signal.message}") <= 200


async def test_without_a_log_a_clean_stop_is_silent(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    host.detector.stop()
    await host.reboot(None)
    assert await host.check() == []
    # Stopped, started again and then a crash in the same boot: not clean any more.
    host.detector.stop()
    host.start()
    await host.check()
    await host.reboot(None, "d" * 36)
    assert await host.check()


async def test_a_failing_journal_is_tried_again(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(crash_log())
    host.journal.fails = True
    assert await host.detector.check() == []
    host.journal.fails = False
    assert await host.check()


async def test_a_log_older_than_a_boot_we_saw_is_not_the_one_before(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    host.store.add_host_event("boot", utcnow(), "host boot", f"boot:{'9' * 36}")
    # monaitoring last ran in "9"; journalctl still has an old boot on disk, which shut down.
    host.store.set_meta("crashes", json.dumps({"boot": "9" * 36, "stopped": False}))
    old = [dict(e, ts=usec(utcnow() - timedelta(days=30))) for e in shutdown_log()]
    await host.reboot(old)
    [signal] = await host.check()
    assert signal.message.startswith("it seems")


async def test_a_record_of_a_kernel_crash(tmp_path: Path) -> None:
    (tmp_path / "pstore").mkdir()
    (tmp_path / "pstore" / "1000").mkdir()  # old: there at the first run
    host = await ran(tmp_path)
    crash = str(int(time.time()) - 5)
    (tmp_path / "pstore" / crash).mkdir()
    await host.reboot([line(utcnow() - timedelta(seconds=20))])
    [signal] = await host.check()
    assert "because the kernel crashed" in signal.message
    assert f"with sudo in {tmp_path / 'pstore' / crash}" in signal.message
    assert len(host.sent()) == 1
    await host.reboot(shutdown_log(), "d" * 36)
    assert await host.check() == []  # the same record is not news again


async def test_restart_can_be_switched_off(tmp_path: Path) -> None:
    host = await ran(tmp_path, ignore=["restart"])
    await host.reboot(crash_log())
    assert await host.check() == []


async def test_the_summary_after_the_boot_names_the_restart(tmp_path: Path) -> None:
    host = Host(tmp_path, settle=True)
    host.boot = OLD_DASHED
    host.start()
    await host.check()
    now = utcnow()
    host.store.add_host_event("boot", now, "host boot", "boot:now")
    await host.reboot(crash_log())
    await host.check()
    host.events += host.engine.sweep(now)
    assert host.sent() == []
    host.events += host.engine.sweep(now + timedelta(hours=1))
    [summary] = [e for e in host.events if e.notify]
    assert summary.kind is EventKind.BASELINE
    title, body, _ = render(summary)
    assert title.startswith("computer: restarted without a shutdown")
    assert "still failing" not in title + body
    assert "journalctl -b -1 -e" in title
    assert title not in body


async def test_the_message_about_a_restart_lists_the_other_problems(tmp_path: Path) -> None:
    host = Host(tmp_path, settle=True)
    host.boot = OLD_DASHED
    host.start()
    await host.check()
    now = utcnow()
    host.store.add_host_event("boot", now, "host boot", "boot:now")
    await host.reboot(crash_log())
    await host.check()
    for name, said in (("db", "failed: password hunter2"), ("web", "failed")):
        host.engine.process(
            Signal(
                source="systemd",
                subject=f"{name}.service",
                status=SignalStatus.FAILING,
                message=said,
                severity=Severity.MAJOR,
                ts=now,
            )
        )
    host.events += host.engine.sweep(now)
    host.events += host.engine.sweep(now + timedelta(hours=1))
    [summary] = [e for e in host.events if e.notify]
    title, body, _ = render(summary, lambda text: text.replace("hunter2", "***"))
    assert title.startswith("computer: restarted without a shutdown")
    assert body.splitlines() == [
        "This message waited until the computer had started.",
        "Also open now:",
        "db.service: failed: password ***",
        "web.service: failed",
    ]


# -- programs ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("number", "code", "crash"),
    [
        ("11", "dumped", True),
        ("3", "dumped", True),
        ("6", "killed", True),
        ("31", "killed", True),
        ("9", "killed", False),
        ("15", "killed", False),
        ("139", "exited", False),
        ("137", "exited", False),
    ],
)
def test_what_is_a_crash(number: str, code: str, crash: bool) -> None:
    assert (rules.parse_crash(exited(number=number, code=code)) is not None) is crash


def test_only_the_real_writers_are_believed() -> None:
    assert rules.parse_crash(exited(_PID="55")) is None
    assert rules.parse_crash(dumped(_SYSTEMD_UNIT="app.service")) is None
    assert rules.parse_crash(dumped(_UID="1000")) is not None


async def test_a_crash_has_two_entries_and_counts_once(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.programs = [exited(), dumped()]
    [signal] = await host.check()
    assert signal.message == "crashed (SIGSEGV). See journalctl -u app.service."
    assert signal.severity is Severity.MINOR
    assert await host.check() == []  # the same lines again
    host.start()
    assert await host.check() == []


async def test_the_two_entries_in_two_checks(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.programs = [exited()]
    assert len(await host.check()) == 1
    host.journal.programs = [dumped()]
    host.start()
    assert await host.check() == []
    assert int(dumped()["ts"]) - int(exited()["ts"]) < PAIR_US


async def test_three_crashes_in_an_hour_are_major_and_one_incident(tmp_path: Path) -> None:
    host = Host(tmp_path)
    for i in range(4):
        host.journal.programs = [exited(number="6")]
        [signal] = await host.check()
        assert signal.severity is (Severity.MAJOR if i >= 2 else Severity.MINOR)
    assert "4 times in 7 days" in signal.message
    assert len(host.store.active_failing_keys("crashes:")) == 1
    assert len(host.sent()) == 2  # the first, and "Worse"


async def test_hourly_crashes_send_no_message_each_time(tmp_path: Path) -> None:
    host = Host(tmp_path)
    for hours in range(30, 0, -1):
        host.journal.programs = [
            line(
                utcnow() - timedelta(hours=hours),
                **{k: v for k, v in exited().items() if k != "ts"},
            )
        ]
        await host.check()
    assert len(host.sent()) == 1


async def test_a_program_of_a_person_is_only_shown(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.programs = [
        dumped("user@1000.service", "editor"),
        dumped("session-3.scope", "shell"),
    ]
    found = await host.check()
    assert {(s.subject, s.severity) for s in found} == {
        ("editor (user 1000)", Severity.INFO),
        ("shell (user)", Severity.INFO),
    }
    assert host.sent() == []


class Containers:
    async def ps(self) -> list[Any]:
        return [type("C", (), {"id": "e" * 64, "name": "web"})()]


async def test_a_container_is_named(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.detector.containers = Containers()  # type: ignore[assignment]
    host.journal.programs = [
        dumped(f"libpod-{'e' * 64}.scope"),
        dumped(f"docker-{'f' * 64}.scope"),
    ]
    assert [s.subject for s in await host.check()] == [
        "web (container)",
        f"{'f' * 12} (container)",
    ]


async def test_ignore_units_and_ignore(tmp_path: Path) -> None:
    host = Host(tmp_path, ignore_units=["app*"])
    host.journal.programs = [exited(), dumped()]
    assert await host.check() == []
    host = Host(tmp_path, ignore=["coredump"])
    host.journal.programs = [exited()]
    assert await host.check() == []


def failed(status: SignalStatus, at: datetime | None = None) -> Signal:
    return Signal(
        source="systemd",
        subject="app.service",
        status=status,
        message="failed",
        severity=Severity.MAJOR,
        ts=at or utcnow(),
    )


async def test_a_crash_belongs_to_the_failed_service(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.events += host.engine.process(failed(SignalStatus.FAILING))
    host.journal.programs = [exited()]
    await host.check()
    assert len(host.store.active_failing_keys("")) == 2
    assert len({i for i, _, _ in host.store.active_failing_keys("")}) == 1
    assert len(host.sent()) == 1
    host.events += host.engine.process(failed(SignalStatus.OK))
    assert host.store.active_failing_keys("") == []  # recovered together


async def test_a_crash_read_after_the_recovery_sends_nothing_new(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.events += host.engine.process(failed(SignalStatus.FAILING))
    host.events += host.engine.process(failed(SignalStatus.OK))
    host.journal.programs = [exited()]
    await host.check()
    assert len(host.sent()) == 1
    assert host.store.active_failing_keys("") == []


# -- kernel and hardware -----------------------------------------------------------------------

SAMPLES = [
    ("INFO: task mysqld:12 blocked for more than 120 seconds.", "program mysqld", "hung-task"),
    ("watchdog: BUG: soft lockup - CPU#3 stuck for 26s! [x:1]", "processor", "lockup"),
    ("watchdog: CPU2: Watchdog detected hard LOCKUP on cpu 2", "processor", "lockup"),
    ("rcu: INFO: rcu_preempt self-detected stall on CPU", "processor", "lockup"),
    ("rcu: INFO: rcu_sched detected stalls on CPUs/tasks:", "processor", "lockup"),
    ("BUG: unable to handle page fault for address: 0000000000001234", "kernel", "oops"),
    ("kernel BUG at mm/slub.c:380!", "kernel", "oops"),
    ("Oops: 0002 [#1] PREEMPT SMP NOPTI", "kernel", "oops"),
    ("general protection fault, probably for address 0x1: 0000 [#1] SMP", "kernel", "oops"),
    ("Internal error: Oops: 96000004 [#1] SMP", "kernel", "oops"),
    ("Unable to handle kernel NULL pointer dereference at virtual address 0", "kernel", "oops"),
    ("pcieport 0000:00:1c.0: PCIe Bus Error: severity=Uncorrected (Fatal), type=x",
     "PCIe device 0000:00:1c.0", "pcie"),
    ("NETDEV WATCHDOG: eth0 (r8169): transmit queue 0 timed out", "network card eth0",
     "network-card"),
    ("r8169 0000:03:00.0 eth0: NETDEV WATCHDOG: CPU: 3: transmit queue 0 timed out 5012 ms",
     "network card eth0", "network-card"),
    ("e1000e 0000:00:19.0 eno1: Detected Hardware Unit Hang:", "network card eno1",
     "network-card"),
    ("e1000e 0000:00:19.0 eno1: Reset adapter unexpectedly", "network card eno1",
     "network-card"),
    ("ata5.00: failed command: READ FPDMA QUEUED", "drive ata5", "drive-timeout"),
    ("nvme nvme0: I/O tag 5 (1005) QID 1 timeout, aborting", "drive nvme0", "drive-timeout"),
    ("nvme nvme0: I/O 12 QID 3 timeout, aborting", "drive nvme0", "drive-timeout"),
    ("Buffer I/O error on dev sdb1, logical block 0, async page read", "drive sdb1", "drive-io"),
    ("EXT4-fs (sdb1): I/O error while writing superblock", "drive sdb1", "drive-io"),
    ("JBD2: previous I/O error detected for journal superblock update for sdb1-8.", "drive sdb1",
     "drive-io"),
    ("hwmon hwmon1: Undervoltage detected!", "power supply", "power-supply"),
    ("Under-voltage detected! (0x00050005)", "power supply", "power-supply"),
    ("mce: [Hardware Error]: Machine check events logged", "processor and memory", "hardware"),
]  # fmt: skip


@pytest.mark.parametrize(("message", "subject", "rule"), SAMPLES)
def test_each_rule(message: str, subject: str, rule: str) -> None:
    found = rules.parse_kernel(message)
    assert found is not None
    assert (found.subject, found.rule) == (subject, rule)
    assert re.search(rules.KERNEL_GREP, message, re.I)  # journalctl finds it


@pytest.mark.parametrize(
    "message",
    [
        "traps: x[123] general protection fault ip:7f sp:7f error:0 in libc",
        "soft lockup[123]: segfault at 0 ip 0 sp 0 error 4",
        "Oops: 0002 [#1][55]: segfault at 0 ip 0 sp 0 error 4",
        "EDAC MC: Ver: 3.0.0",
        "pcieport 0000:00:1c.0: PCIe Bus Error: severity=Corrected, type=Physical Layer",
    ],
)
def test_what_is_no_kernel_error(message: str) -> None:
    assert rules.parse_kernel(message) is None


async def test_each_rule_once_and_not_from_a_program(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = [kernel("watchdog: BUG: soft lockup - CPU#3 stuck for 26s!", "stdout")]
    assert await host.check() == []
    host.journal.kernel = [kernel("watchdog: BUG: soft lockup - CPU#3 stuck for 26s!")]
    [signal] = await host.check()
    assert signal.severity is Severity.MAJOR
    assert "virtual machine" in signal.message
    assert len(f"processor: {signal.message}") <= 200
    for rule in rules.KERNEL_RULES:
        assert len(f"network card enp130s0f1: {rule.what}. {rule.advice}") <= 200, rule.name


async def test_many_lines_are_one_incident_and_quick(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = [
        kernel(f"INFO: task mysqld:{i} blocked for more than 120 seconds.") for i in range(2000)
    ]
    before = time.monotonic()
    assert len(await host.check()) == 1
    assert time.monotonic() - before < 10
    assert len(host.sent()) == 1


async def test_ignored_rule(tmp_path: Path) -> None:
    host = Host(tmp_path, ignore=["hung-task"])
    message = "INFO: task mysqld:1 blocked for more than 120 seconds."
    host.journal.kernel = [kernel(message)]
    assert await host.check() == []


async def test_a_drive_that_times_out_joins_the_dying_drive(tmp_path: Path) -> None:
    host = Host(tmp_path)
    io = Signal(
        source="journal",
        subject="kernel",
        status=SignalStatus.FAILING,
        message="logged 'I/O error'",
        cause_marker="drive-lost",
    )
    host.events += host.engine.process(io)
    host.journal.kernel = [kernel("ata5.00: failed command: READ FPDMA QUEUED")]
    await host.check()
    assert len(host.sent()) == 1


async def test_corrected_errors(tmp_path: Path) -> None:
    host = Host(tmp_path)
    say = "mce: [Hardware Error]: CPU 7: Machine Check: 0 Bank 5: 9c2040000000011b"
    seen = []
    for _ in range(3):
        host.journal.kernel = [kernel(say), kernel(say)]
        seen += await host.check()
        assert await host.check() == []  # the same lines again
    assert [s.severity for s in seen] == [Severity.INFO, Severity.INFO, Severity.MINOR]
    assert len(host.sent()) == 1


async def test_an_error_that_was_not_repaired(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = [
        kernel("{1}[Hardware Error]: event severity: fatal"),
        kernel("{1}[Hardware Error]: Error 0, type: fatal"),
    ]
    [signal] = await host.check()
    assert signal.severity is Severity.MAJOR
    assert "could not be repaired" in signal.message


def edac(tmp_path: Path, ce: int, ue: int = 0) -> None:
    folder = tmp_path / "edac" / "mc0"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "ce_count").write_text(f"{ce}\n")
    (folder / "ue_count").write_text(f"{ue}\n")


async def test_the_counters_of_the_memory(tmp_path: Path) -> None:
    edac(tmp_path, 7, 1)
    host = Host(tmp_path)
    assert await host.check() == []  # the first look
    edac(tmp_path, 8, 1)
    [one] = await host.check()
    assert one.severity is Severity.INFO
    edac(tmp_path, 108, 1)
    [many] = await host.check()
    assert many.severity is Severity.MINOR
    assert await host.check() == []
    edac(tmp_path, 108, 2)
    [bad] = await host.check()
    assert bad.severity is Severity.MAJOR
    # After a boot the counters start at 0, so what they hold is new.
    edac(tmp_path, 1, 0)
    await host.reboot(shutdown_log())
    [again] = await host.check()
    assert again.source == "crashes"


async def test_the_journal_detector_leaves_these_lines_out(tmp_path: Path) -> None:
    store = Store(":memory:")
    journal = FakeJournal()
    detector = JournalDetector(
        JournalSettings(errors_to_open=1, patterns=["out of memory"]),
        journal,  # type: ignore[arg-type]
        store,
        crashes_reported_elsewhere=True,
    )
    dump = kernel(
        "Process 1 (x) dumped core. out of memory", "journal", "systemd-coredump@1.service"
    )
    dump["message_id"] = rules.COREDUMP
    journal.kernel = [
        dump,
        kernel("INFO: task out of memory:1 blocked for more than 120 seconds."),
        kernel("pcieport 0000:00:1c.0: PCIe Bus Error: severity=Corrected, out of memory"),
    ]
    assert await detector.check() == []
    fake = dict(dump, unit="app.service", ts=usec())
    journal.kernel = [fake]
    assert await detector.check() != []


# -- reading, evidence, config -----------------------------------------------------------------


async def test_a_core_dump_is_read_with_few_fields(tmp_path: Path) -> None:
    seen = tmp_path / "argv"
    exe = tmp_path / "journalctl"
    exe.write_text(
        f"#!{sys.executable}\nimport sys\nopen({str(seen)!r}, 'w').write(' '.join(sys.argv))\n"
    )
    exe.chmod(0o755)
    await Journal(str(exe)).records(
        fields=rules.PROGRAM_FIELDS, matches=rules.PROGRAM_MATCHES, since=utcnow()
    )
    argv = seen.read_text()
    assert "--output-fields=MESSAGE_ID," in argv
    assert "ENVIRON" not in argv and "CMDLINE" not in argv and ",MESSAGE," not in argv


def private_journal(tmp_path: Path, entries: list[dict[str, str]]) -> Journal:
    """A journal file of our own, read by the real journalctl."""
    ctl = shutil.which("journalctl")
    if ctl is None:
        pytest.skip("journalctl is missing")
    places = (
        Path(ctl).resolve().parent.parent / "lib/systemd/systemd-journal-remote",
        Path("/usr/lib/systemd/systemd-journal-remote"),
        Path("/lib/systemd/systemd-journal-remote"),
    )
    remote = next((str(p) for p in places if p.exists()), None)
    if remote is None:
        pytest.skip("systemd-journal-remote is missing")
    export = b""
    for n, entry in enumerate(entries):
        fields = {
            "__REALTIME_TIMESTAMP": str(1_800_000_000_000_000 + n * 1_000_000),
            "__MONOTONIC_TIMESTAMP": str(n),
            "_BOOT_ID": OLD,
        } | entry
        for name, value in fields.items():
            raw = value.encode()
            if b"\n" in raw:
                export += name.encode() + b"\n" + struct.pack("<Q", len(raw)) + raw + b"\n"
            else:
                export += name.encode() + b"=" + raw + b"\n"
        export += b"\n"
    (tmp_path / "entries").write_bytes(export)
    out = tmp_path / "own.journal"
    subprocess.run(
        [remote, f"--output={out}", str(tmp_path / "entries")], check=True, capture_output=True
    )
    exe = tmp_path / "journalctl"
    exe.write_text(
        f"#!{sys.executable}\nimport os, sys\n"
        f"os.execv({ctl!r}, ['journalctl', '--file', {str(out)!r}, *sys.argv[1:]])\n"
    )
    exe.chmod(0o755)
    return Journal(str(exe))


async def test_the_real_journalctl(tmp_path: Path) -> None:
    core = {
        "MESSAGE_ID": rules.COREDUMP,
        "_SYSTEMD_UNIT": "systemd-coredump@1-2-3.service",
        "COREDUMP_UNIT": "app.service",
        "COREDUMP_SIGNAL_NAME": "SIGABRT",
        "COREDUMP_ENVIRON": "KEY=hidden-value\nOTHER=1",
        "COREDUMP_CMDLINE": "app --password hidden-value",
        "MESSAGE": "dumped core",
    }
    exit_ = {"MESSAGE_ID": rules.UNIT_EXITED, "UNIT": "other.service", "_PID": "1"}
    exit_ |= {"EXIT_CODE": "dumped", "EXIT_STATUS": "11", "MESSAGE": "exited"}
    noise = {"MESSAGE_ID": rules.UNIT_EXITED, "_PID": "55", "MESSAGE": "fake"}
    now_boot = {"_BOOT_ID": "b" * 32, "MESSAGE": "the boot of now"}
    journal = private_journal(tmp_path, [core, exit_, noise, now_boot])

    found = await journal.records(fields=rules.PROGRAM_FIELDS, matches=rules.PROGRAM_MATCHES)
    assert [e["COREDUMP_UNIT"] or e["UNIT"] for e in found] == ["app.service", "other.service"]
    assert "hidden-value" not in json.dumps(found)
    before = await journal.records(boot="-1", fields=rules.BOOT_FIELDS, lines=200)
    assert [e["_BOOT_ID"] for e in before] == [OLD] * 3
    assert len(await journal.read(since=datetime.fromtimestamp(0, UTC), boot=OLD)) == 3
    with pytest.raises(JournalError, match="boot"):
        await journal.records(boot="f" * 32, fields=rules.BOOT_FIELDS)


async def test_the_log_before_the_restart_is_evidence(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(crash_log())
    await host.check()
    [(incident_id, _, _)] = host.store.active_failing_keys("crashes:")
    config = parse_config({"server": {"state_dir": str(tmp_path)}})
    collector = Collector(config, host.store, journal=host.journal)  # type: ignore[arg-type]
    parts = await collector.collect(host.store.get_incident(incident_id), utcnow())
    assert "## the last lines before the restart" in parts["previous_boot"]
    assert "2026-12-25T01:00:00" in parts["previous_boot"]
    assert any(q.get("boot") == OLD for q in host.journal.asked)


def test_an_unknown_rule_is_said() -> None:
    config = parse_config({"detectors": {"crashes": {"ignore": ["hung_task", "coredump"]}}})
    [problem] = [p for p in check_references(config, files=False) if "crashes" in p.key]
    assert problem.level == "warning"
    assert 'Did you mean "hung-task"?' in problem.text


async def test_a_stop_takes_no_time(tmp_path: Path) -> None:
    host = Host(tmp_path)
    task = asyncio.create_task(host.detector.check())
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_a_storm_of_crashes_is_a_few_incidents(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.programs = [exited(f"s{i}.service") for i in range(2000)]
    signals = await host.check()
    assert len(signals) == 20
    assert signals[-1].subject == "more programs"
    assert signals[-1].message.startswith("1981 more at the same time. See coredumpctl list")


async def test_a_log_of_the_user_alone_proves_no_crash(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    host.detector.stop()
    host.journal.system = False
    await host.reboot([line(_PID="900")])
    assert await host.check() == []


async def test_the_summary_is_as_severe_as_its_worst_incident(tmp_path: Path) -> None:
    host = Host(tmp_path, settle=True)
    now = utcnow()
    host.store.add_host_event("boot", now, "host boot", "boot:now")
    host.journal.programs = [exited()]
    await host.check()
    host.journal.programs = []
    host.journal.kernel = [kernel("watchdog: BUG: soft lockup - CPU#3 stuck for 26s!")]
    await host.check()
    [summary] = [e for e in host.engine.sweep(now + timedelta(hours=1)) if e.notify]
    assert summary.incident.severity is Severity.MAJOR


MCE = "mce: [Hardware Error]: CPU 7: Machine Check: 0 Bank 5: "


@pytest.mark.parametrize(
    ("message", "repaired"),
    [
        (MCE + "bea0000000000108", False),
        (MCE + "9c2040000000011b", True),
        ("[Hardware Error]: Machine Check Exception: 5 Bank 4: b200000000070f0f", False),
        ("[Hardware Error]: MC5_STATUS[-|UE|MiscV|AddrV]: 0xbea0000000000108", False),
        ("[Hardware Error]: CPU:0 (19:21:0) MC5_STATUS[Over|CE|MiscV|-]: 0x9c20", True),
        ("[Hardware Error]: Uncorrected, software containable error.", False),
        ("[Hardware Error]: System Fatal error.", False),
        ("[Hardware Error]: Corrected error, no action required.", True),
        ("[Hardware Error]: Deferred error, no action required.", True),
        ("Uncorrected hardware memory error in user-access at 1234", False),
        ("Memory failure: 0x12ab: recovery action for dirty LRU page: Recovered", False),
        ("Memory failure: 0x12ab: Sending SIGBUS to app:12 due to corruption", False),
        ("mce: [Hardware Error]: Machine check events logged", None),
        ("mce: [Hardware Error]: TSC 0 ADDR 1 MISC 2", None),
        ("mce: [Hardware Error]: PROCESSOR 2:a20f12 TIME 1 SOCKET 0", None),
        ("mce: [Hardware Error]: RIP !INEXACT! 10:<0>", None),
    ],
)  # fmt: skip
def test_the_status_of_a_hardware_error(message: str, repaired: bool | None) -> None:
    found = rules.parse_kernel(message)
    assert found is not None and found.rule == "hardware"
    assert found.repaired is repaired
    assert re.search(rules.KERNEL_GREP, message, re.I)


def report(severity: str, section: str, number: int = 3) -> list[dict[str, str]]:
    head = f"{{{number}}}[Hardware Error]: "
    return [
        kernel(head + "Hardware error from APEI Generic Hardware Error Source: 1"),
        kernel(head + f"event severity: {severity}"),
        kernel(head + " Error 0, type: " + severity),
        kernel(head + f"  section_type: {section}"),
        kernel(head + "  device_id: 0000:01:00.0"),
    ]


async def test_reports_of_the_firmware(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = report("corrected", "PCIe error")
    assert await host.check() == []
    host.journal.kernel = report("recoverable", "PCIe error")
    [signal] = await host.check()
    assert signal.subject == "PCIe device 0000:01:00.0"
    host.journal.kernel = report("fatal", "memory error")
    [signal] = await host.check()
    assert signal.subject == "processor and memory"
    assert signal.severity is Severity.MAJOR


async def test_a_weaker_report_never_renames_a_stronger_one(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = [kernel(MCE + "bea0000000000108")]
    await host.check()
    for message in (MCE + "9c2040000000011b", "mce: [Hardware Error]: Machine check events logged"):
        host.journal.kernel = [kernel(message)]
        await host.check()
    [(ident, _, _)] = host.store.active_failing_keys("crashes:")
    incident = host.store.get_incident(ident, utcnow())
    assert "could not be repaired" in incident.title
    assert incident.severity is Severity.MAJOR
    assert len(host.sent()) == 1


async def test_a_hardware_error_and_the_restart_are_one_message(tmp_path: Path) -> None:
    host = await ran(tmp_path)
    await host.reboot(crash_log())
    host.journal.kernel = [kernel(MCE + "bea0000000000108")]
    await host.check()
    [sent] = host.sent()
    assert sent.startswith("computer: restarted without a shutdown")
    assert "could not be repaired" in sent
    assert len(sent) <= 200 and not sent.endswith("…")
    assert len({i for i, _, _ in host.store.active_failing_keys("crashes:")}) == 1


async def test_a_night_later_is_the_same_incident(tmp_path: Path) -> None:
    assert TTL_S == 26 * 3600


@pytest.mark.parametrize("second_read", [False, True])
async def test_the_rest_of_a_report_is_no_second_alert(second_read: bool) -> None:
    start = utcnow() - timedelta(seconds=30)

    def at(seconds: float, message: str) -> dict[str, str]:
        return kernel(message) | {"ts": usec(start + timedelta(seconds=seconds))}

    report = [at(0, "INFO: task kworker/1:1:7 blocked for more than 122 seconds.")]
    tail = [at(1, f"      Not tainted 6.18.0 #{n}") for n in range(10)]
    others = [at(1.5, "Buffer I/O error on dev sda")]
    later = [at(9, f"unrelated trouble {n}") for n in range(10)]
    reads = [report, tail + others + later] if second_read else [report + tail + others + later]

    class Rows:
        available = True

        async def entries(self, **query: Any) -> list[dict[str, str]]:
            return [] if "grep" in query or not reads else reads.pop(0)

    detector = JournalDetector(
        JournalSettings(errors_to_open=1, patterns=[]),
        Rows(),  # type: ignore[arg-type]
        Store(":memory:"),
        crashes_reported_elsewhere=True,
    )
    detector._learning = lambda now: False  # type: ignore[method-assign]
    signals = await detector.check()
    if second_read:
        signals += await detector.check()
    [signal] = signals
    assert "Not tainted" not in str(signal.details) + signal.message
    assert "11 " in signal.message  # ten later lines and the one of the disk


async def test_repaired_pcie_errors_all_day_hide_nothing_else() -> None:
    """Older kernels log them as errors, with two more lines each."""
    start = utcnow() - timedelta(seconds=30)
    port = "pcieport 0000:00:1c.5:"
    flood = [
        f"{port} PCIe Bus Error: severity=Corrected, type=Physical Layer, (Receiver ID)",
        f"{port}   device [8086:9d15] error status/mask=00000001/00002000",
        f"{port}    [ 0] RxErr                  (First)",
        f"{port}   Error of this Agent is reported first",
        "sdhci: Timeout waiting for hardware interrupt.",
    ]

    class Rows:
        available = True

        async def entries(self, **query: Any) -> list[dict[str, str]]:
            return [
                kernel(line) | {"ts": usec(start + timedelta(seconds=second))}
                for second in range(20)
                for line in flood
            ]

    detector = JournalDetector(
        JournalSettings(errors_to_open=1, patterns=[]),
        Rows(),  # type: ignore[arg-type]
        Store(":memory:"),
        crashes_reported_elsewhere=True,
    )
    detector._learning = lambda now: False  # type: ignore[method-assign]
    [signal] = await detector.check()
    assert "20 " in signal.message and "sdhci" in signal.message


async def test_the_kernel_is_read_from_the_start_of_a_new_boot(tmp_path: Path) -> None:
    def first_since(host: Host) -> datetime:
        return next(q["since"] for q in host.journal.asked if "grep" in q)

    host = await ran(tmp_path)  # the first run ever
    assert utcnow() - first_since(host) < timedelta(minutes=2)
    host.booted = utcnow() - timedelta(minutes=20)
    host.journal.asked.clear()
    await host.reboot(shutdown_log())
    await host.check()
    assert first_since(host) == host.booted
    host.journal.asked.clear()
    host.start()  # only monaitoring starts again
    await host.check()
    assert utcnow() - first_since(host) < timedelta(minutes=2)


@pytest.mark.parametrize(
    ("pattern", "message"),
    [
        ("eth0", "NETDEV WATCHDOG: eth0 (r8169): transmit queue 0 timed out"),
        ("ata1", "ata1.00: failed command: READ FPDMA QUEUED"),
        ("0000:00:1c.0", "pcieport 0000:00:1c.0: PCIe Bus Error: severity=Uncorrected (Fatal)"),
        ("photos", ""),
    ],
)
async def test_ignore_units_knows_the_bare_name(tmp_path: Path, pattern: str, message: str) -> None:
    class Containers:
        async def ps(self) -> list[Any]:
            return [SimpleNamespace(id="a" * 64, name="photos")]

    host = Host(tmp_path, ignore_units=[pattern])
    host.detector.containers = Containers()  # type: ignore[assignment]
    if message:
        assert rules.parse_kernel(message) is not None
        host.journal.kernel = [kernel(message)]
    else:
        host.journal.programs = [dumped(unit=f"libpod-{'a' * 64}.scope")]
    assert await host.check() == []
    assert "grep" in str(host.journal.asked)


async def test_a_container_of_a_user_is_a_container(tmp_path: Path) -> None:
    host = Host(tmp_path)
    scope = f"libpod-{'b' * 64}.scope"
    host.journal.programs = [dumped(unit="user@1000.service", COREDUMP_USER_UNIT=scope)]
    [signal] = await host.check()
    assert signal.subject == f"{'b' * 12} (container)"
    assert signal.severity is Severity.MINOR


async def test_worse_with_the_same_title_says_what_is_new(tmp_path: Path) -> None:
    host = Host(tmp_path)
    host.journal.kernel = [kernel("ata1.00: failed command: READ FPDMA QUEUED")]
    await host.check()
    host.events += host.engine.process(
        Signal(
            source="journal",
            subject="kernel",
            status=SignalStatus.FAILING,
            message="logged 'I/O error'",
            severity=Severity.MAJOR,
            cause_marker="drive-lost",
        )
    )
    title, body, _ = render(host.events[-1])
    assert title.startswith("Worse: drive ata1: failed a command")
    assert body.endswith("\nNew: kernel: logged 'I/O error'")


@pytest.mark.parametrize("why", ["denied", "hangs"])
async def test_a_log_that_cannot_be_read_is_not_a_missing_log(tmp_path: Path, why: str) -> None:
    host = await ran(tmp_path)
    await host.reboot([line(_PID="900")])
    host.journal.system = why != "denied"
    host.journal.fails = why == "hangs"
    seen: list[Signal] = []
    for _ in range(3):
        seen += await host.detector.check()
    [signal] = seen
    assert "the log of before could not be read" in signal.message
    assert "Storage=persistent" not in signal.message
    if why == "hangs":
        assert "no answer in 15 s" in signal.message
    else:
        assert "only its own log may be read" in str(signal.details["line"])


async def test_junk_from_journalctl_is_an_error(tmp_path: Path) -> None:
    exe = tmp_path / "journalctl"
    exe.write_text("#!/bin/sh\necho junk\n")
    exe.chmod(0o755)
    journal = Journal()
    journal.exe = str(exe)
    with pytest.raises(JournalError, match="cannot be read"):
        await journal.records(fields=("MESSAGE_ID",), boot="-1")


@pytest.mark.parametrize(("minutes", "quiet"), [(2, True), (40, False)])
async def test_a_sign_of_a_shutdown_long_before_the_end(
    tmp_path: Path, minutes: int, quiet: bool
) -> None:
    host = await ran(tmp_path)
    log = crash_log()
    ends = datetime.fromtimestamp(int(log[-1]["ts"]) / 1e6, UTC)
    host.journal.signs = [line(ends - timedelta(minutes=minutes), _PID="1")]
    await host.reboot(log)
    assert (await host.check() == []) is quiet


@pytest.mark.parametrize(
    ("message", "rule"),
    [
        ("Oops: 0002 [#1] SMP NOPTI", "oops"),
        ("divide error: 0000 [#1] PREEMPT SMP", "oops"),
        ("invalid opcode: 0000 [#1] SMP", "oops"),
        ("general protection fault: 0000 [#1] SMP", "oops"),
        ("general protection fault, probably for non-canonical address 0x1: 0000 [#1]", "oops"),
        ("Internal error: Oops - BUG: 00000000f2000800 [#1] SMP", "oops"),
        ("INFO: rcu_preempt detected expedited stalls on CPUs/tasks: { 3-... } 9", "lockup"),
    ],
)
def test_more_patterns_of_the_kernel(message: str, rule: str) -> None:
    found = rules.parse_kernel(message)
    assert found is not None and found.rule == rule
    assert re.search(rules.KERNEL_GREP, message, re.I)


@pytest.mark.parametrize("name", ["computer", "kernel", "processor"])
async def test_a_program_with_a_fixed_name(tmp_path: Path, name: str) -> None:
    host = Host(tmp_path)
    host.journal.programs = [dumped(unit="session-1.scope", comm=name)]
    [signal] = await host.check()
    assert signal.subject.startswith(f"{name} (")
    host.journal.programs = [dumped(unit="x.scope", comm=name)]
    [signal] = await host.check()
    assert signal.subject == f"{name} (program)"


@pytest.mark.parametrize(("severity", "messages"), [(Severity.MAJOR, 1), (Severity.MINOR, 2)])
async def test_a_dying_drive_gets_no_second_message(
    tmp_path: Path, severity: Severity, messages: int
) -> None:
    host = Host(tmp_path)
    health = Signal(
        source="drive",
        subject="drive sda",
        status=SignalStatus.FAILING,
        message="has bad sectors",
        severity=severity,
    )
    host.events += host.engine.process(health)
    host.journal.kernel = [kernel("ata1.00: failed command: READ FPDMA QUEUED")]
    await host.check()
    assert len(host.sent()) == messages
