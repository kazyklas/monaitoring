"""Reading the journal through `journalctl`: fake scripts, and a private journal file."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tracemalloc
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import app as app_module
from monaitoring import detectors as detectors_module
from monaitoring import host, settle
from monaitoring.app import Monitor, create_app
from monaitoring.config import Config, NotifyRules, ServerConfig
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import ResourcesDetector as ResourcesSettings
from monaitoring.detectors import journal as journal_module
from monaitoring.detectors import resources as resources_module
from monaitoring.detectors import run_periodic
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.journalwatch import JournalWatchDetector, LogRead
from monaitoring.detectors.resources import ResourcesDetector
from monaitoring.engine import Engine, EventKind
from monaitoring.evidence import Collector, _Web
from monaitoring.host import Journal, JournalError, Vitals
from monaitoring.journaloutput import clean
from monaitoring.models import Signal, SignalStatus, earlier_note, utcnow, without_earlier_note
from monaitoring.store import Store
from monaitoring.tools import ToolBox, ToolError

from .conftest import live_server, raw_client

SINCE = datetime(2026, 1, 1, tzinfo=UTC)
PROBLEM = "Out of memory: worker stopped"
SLOW_S = 60  # reads that must succeed, also on a busy machine


def script(tmp_path: Path, body: str, name: str = "journalctl") -> str:
    exe = tmp_path / name
    exe.write_text(
        f"#!{sys.executable} -I\nimport json, os, sys, time\nargs = sys.argv[1:]\n{body}"
    )
    exe.chmod(0o755)
    return str(exe)


async def test_the_second_that_has_begun_is_read_too(tmp_path: Path) -> None:
    journal = Journal(script(tmp_path, "print(' '.join(args))"))
    until = SINCE + timedelta(seconds=5.9)
    [argv] = await journal.read(since=SINCE, until=until)
    assert f"--until=@{int(SINCE.timestamp()) + 6}" in argv


# Entries as `journalctl -o json` prints them: without --all a field over 4096 bytes is null.
# The MB one is written in pieces, with its other fields after the message.
LONG_ENTRIES = f"""
with open({{args_file!r}}, "a") as f:
    f.write(" ".join(args) + "\\n")
def entry(unit, message, ts):
    if message is not None and len(message) > 4000 and "--all" not in args:
        message = None
    print(json.dumps({{{{"MESSAGE": message, "_SYSTEMD_UNIT": unit,
                       "__REALTIME_TIMESTAMP": str(ts)}}}}))
entry("short.service", "x" * 20 + " {PROBLEM}", 1)
entry("long.service", "x" * 5000 + " {PROBLEM}", 2)
entry("longer.service", "x" * 48000 + " {PROBLEM}", 3)
entry("nothing.service", None, 4)
sys.stdout.write('{{{{"MESSAGE":"')
for _ in range({{megabytes}}):
    sys.stdout.write("y" * 1024 * 1024)
sys.stdout.write('{PROBLEM}","_SYSTEMD_UNIT":"huge.service",'
                 '"PRIORITY":"3","__REALTIME_TIMESTAMP":"5"}}}}\\n')
"""


def long_journal(tmp_path: Path, megabytes: int = 4) -> Journal:
    body = LONG_ENTRIES.format(args_file=str(tmp_path / "args"), megabytes=megabytes)
    return Journal(script(tmp_path, body), timeout_s=SLOW_S)


async def test_patterns_are_found_in_long_lines(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    detector = JournalDetector(JournalSettings(), long_journal(tmp_path), Store(":memory:"))
    with caplog.at_level(logging.WARNING):
        signals = await detector.check()
    assert sorted(s.subject for s in signals) == [
        "long.service",
        "longer.service",
        "short.service",
    ]
    assert all(s.message == "logged 'Out of memory'" for s in signals)
    assert not any("None" in s.details["line"] or "None" in s.message for s in signals)
    assert all("--all" in ln.split() for ln in (tmp_path / "args").read_text().splitlines())
    await detector.check()
    assert caplog.text.count("longer than 64 KiB") == 1  # said once, not every minute


async def test_an_entry_over_the_limit_still_counts_and_is_not_kept(tmp_path: Path) -> None:
    journal = long_journal(tmp_path, megabytes=50)
    tracemalloc.start()
    try:
        got = await journal.entries(since=SINCE)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert got is not None
    by_unit = {e["unit"]: e for e in got}
    assert by_unit["huge.service"]["message"] == ""
    assert by_unit["huge.service"]["ts"] == "5"
    assert by_unit["nothing.service"]["message"] == ""
    assert peak < 8 * 1024 * 1024


async def test_a_whole_read_has_a_limit_and_keeps_the_newest(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # Newest first, as with --reverse: 40 MB in total.
    body = """
for i in range(1000, 0, -1):
    print(json.dumps({"MESSAGE": "z" * 40000, "__REALTIME_TIMESTAMP": str(i)}))
"""
    journal = Journal(script(tmp_path, body), timeout_s=SLOW_S)
    with caplog.at_level(logging.WARNING):
        got = await journal.entries(since=SINCE)
        await journal.entries(since=SINCE)
    assert got is not None
    assert 300 < len(got) < 500
    assert got[-1]["ts"] == "1000"
    assert caplog.text.count("more than 16 MiB") == 1


async def test_a_million_short_lines_stop_at_the_line_limit(tmp_path: Path) -> None:
    body = """
line = "2026-12-22T11:42:00+0100 myhost app[1]: hi\\n"
try:
    for _ in range(1000):
        sys.stdout.write(line * 1000)
except BrokenPipeError:
    pass
"""
    journal = Journal(script(tmp_path, body), timeout_s=SLOW_S)
    tracemalloc.start()
    try:
        got = await journal.read(since=SINCE)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert got is not None and len(got) <= 20_001
    assert peak < 16 * 1024 * 1024


async def test_a_line_over_the_limit_keeps_only_who_wrote_it(tmp_path: Path) -> None:
    body = """
print("2026-12-22T11:42:00+0100 myhost app[1]: password=" + "s" * 200000)
print("2026-12-22T11:41:00+0100 myhost app[1]: normal")
"""
    got = await Journal(script(tmp_path, body)).read(since=SINCE)
    assert got == [
        "2026-12-22T11:41:00+0100 myhost app[1]: normal",
        "2026-12-22T11:42:00+0100 myhost app[1]: (line of more than 64 KiB, left out)",
    ]


def private_journal(tmp_path: Path, messages: list[bytes]) -> Journal:
    """A journal file of our own, read by the real journalctl."""
    ctl = shutil.which("journalctl")
    if ctl is None:
        pytest.skip("journalctl is missing")
    systemd = Path(ctl).resolve().parent.parent
    remote = next(
        (
            str(p)
            for p in (
                systemd / "lib/systemd/systemd-journal-remote",
                Path("/usr/lib/systemd/systemd-journal-remote"),
                Path("/lib/systemd/systemd-journal-remote"),
            )
            if p.exists()
        ),
        None,
    )
    if remote is None:
        pytest.skip("systemd-journal-remote is missing")
    export = b""
    for n, message in enumerate(messages):
        export += (
            f"__REALTIME_TIMESTAMP={1_800_000_000_000_000 + n * 1_000_000}\n"
            f"__MONOTONIC_TIMESTAMP={n}\n_BOOT_ID={'a' * 32}\n"
            "_SYSTEMD_UNIT=demo-app.service\nSYSLOG_IDENTIFIER=demo\nPRIORITY=6\n"
        ).encode()
        export += b"MESSAGE\n" + struct.pack("<Q", len(message)) + message + b"\n\n"
    (tmp_path / "entries").write_bytes(export)
    out = tmp_path / "demo.journal"
    subprocess.run(
        [remote, f"--output={out}", str(tmp_path / "entries")], check=True, capture_output=True
    )
    body = f"os.execv({ctl!r}, ['journalctl', '--file', {str(out)!r}, *args])\n"
    return Journal(script(tmp_path, body))


def test_a_line_of_the_journal_cannot_turn_the_reading_direction() -> None:
    assert clean("report-\u202elmx.exe\u202c and \u2067more\u2069\tend") == (
        "report-lmx.exe and more\tend"
    )
    # Right-to-left text and the invisible marks it uses stay.
    assert clean("خطأ \u200f(sda)") == "خطأ \u200f(sda)"


async def test_the_real_journalctl_long_and_coloured_lines(tmp_path: Path) -> None:
    journal = private_journal(
        tmp_path,
        [
            b"x" * 5000 + b" " + PROBLEM.encode(),
            b"\x1b[31mERROR\x1b[0m in\tred\r",
            b"first\nsecond",
            b"plain\tlast",
        ],
    )
    entries = await journal.entries(since=SINCE)
    assert entries is not None
    assert [e["message"][-40:] for e in entries] == [
        ("x" * 5000 + " " + PROBLEM)[-40:],
        "ERROR in\tred",
        "first\nsecond",
        "plain\tlast",
    ]
    lines = await journal.read(since=SINCE)
    assert lines is not None
    assert lines[0].endswith(PROBLEM) and len(lines[0]) > 5000
    # As journalctl shows a line without colours: tabs are 8 spaces.
    assert lines[1].endswith(" demo: ERROR in        red")
    assert lines[2].endswith(" demo: first") and lines[3] == lines[3].rjust(len(lines[3].lstrip()))
    assert lines[3].strip() == "second" and lines[4].endswith(" demo: plain        last")
    found = await journal.read(since=SINCE, grep="memory")
    assert found == lines[:1]
    assert await journal.entries(since=SINCE, matches=("_TRANSPORT=kernel",)) == []
    with pytest.raises(JournalError):
        await journal.entries(since=SINCE, grep="(")  # journalctl: exit 1, and says why


# -- a read that fails ----------------------------------------------------------------------

START = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


def at(minutes: float) -> datetime:
    return START + timedelta(minutes=minutes)


def entry(
    message: str, when: datetime, unit: str = "", transport: str = "kernel"
) -> dict[str, str]:
    return {
        "unit": unit,
        "identifier": "kernel",
        "transport": transport,
        "container": "",
        "message": message,
        "ts": str(int(when.timestamp() * 1_000_000)),
    }


class TimedJournal:
    """Entries with times; a read can fail, and returns only what lies in its window."""

    available = True

    def __init__(self) -> None:
        self.rows: list[dict[str, str]] = []
        self.broken: Callable[[dict[str, Any]], bool] = lambda query: False
        self.queries: list[dict[str, Any]] = []

    async def entries(self, **query: Any) -> list[dict[str, str]]:
        self.queries.append(query)
        if self.broken(query):
            raise JournalError("no answer in 15 s")
        out = []
        for row in self.rows:
            when = datetime.fromtimestamp(int(row["ts"]) / 1e6, UTC)
            if not query["since"] <= when <= query["until"]:
                continue
            if query.get("matches") and row["transport"] != "kernel":
                continue
            if query.get("priority") is not None and row["message"].startswith("note:"):
                continue
            if query.get("grep") and not re.search(query["grep"], row["message"], re.I):
                continue
            out.append(row)
        return out


class Clock:
    """The time the detectors see."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = START
        for module in (journal_module, resources_module):
            monkeypatch.setattr(module, "utcnow", lambda: self.now)


KILL = "Out of memory: Killed process 1841 (postgres) total-vm:2kB"


def oom_detector(
    journal: Any, proc: Path, health: list[LogRead] | None = None
) -> ResourcesDetector:
    class Reader:
        async def read(self) -> Vitals:
            return Vitals(
                ts=START, cpu_percent=None, load=None, cpu_count=1,
                memory_total_bytes=None, memory_used_bytes=None, memory_percent=None,
                disks=[], gpus=[], uptime_s=None, last_switch=None,
            )  # fmt: skip

    return ResourcesDetector(
        ResourcesSettings(), ["/"], reader=Reader(), journal=journal, proc=proc, health=health
    )  # type: ignore[arg-type]


async def test_a_failed_read_loses_no_kill_and_reports_it_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    detector = oom_detector(journal, tmp_path)
    journal.rows = [entry(KILL, at(-0.5))]
    journal.broken = lambda q: True
    assert await detector.check() == []
    journal.broken = lambda q: False
    clock.now = at(1)
    [signal] = await detector.check()
    assert signal.subject == "postgres"
    clock.now = at(2)
    assert await detector.check() == []
    clock.now = at(40)  # its incident is closed by now
    assert await detector.check() == []


async def test_a_failed_read_loses_no_log_line(monkeypatch: pytest.MonkeyPatch) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    detector = JournalDetector(JournalSettings(), journal, Store(":memory:"))  # type: ignore[arg-type]
    journal.rows = [entry("note: I/O error on sda", at(-0.5))]
    # Only the read for patterns fails: the other one must not move its mark past the line.
    journal.rows.append(entry("some other error", at(-0.2), unit="a.service"))
    journal.broken = lambda q: "grep" in q
    assert await detector.check() == []
    journal.broken = lambda q: False
    clock.now = at(1)
    [signal] = await detector.check()
    assert (signal.subject, signal.message) == ("kernel", "logged 'I/O error'")
    clock.now = at(2)
    assert await detector.check() == []


async def test_a_burst_of_a_missed_time_is_counted_by_its_own_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    cfg = JournalSettings(errors_to_open=3, patterns=[])
    detector = JournalDetector(cfg, journal, Store(":memory:"))  # type: ignore[arg-type]
    # Spread over 50 minutes: not a burst. Three within a minute, 30 minutes ago: one.
    journal.rows = [entry("boom", at(m), unit="slow.service") for m in (1, 20, 45)]
    journal.rows += [entry("boom", at(20 + s / 10), unit="burst.service") for s in range(3)]
    journal.broken = lambda q: True
    for minute in (0, 25, 49):
        clock.now = at(minute)
        assert await detector.check() == []
    journal.broken = lambda q: False
    clock.now = at(50)
    found: dict[str, str] = {}
    for _ in range(20):  # it may take several checks to catch up
        found.update({s.subject: s.message for s in await detector.check()})
        clock.now += timedelta(minutes=1)
    assert found == {"burst.service": "3 errors in 5 min"}


async def test_nothing_is_called_quiet_while_the_log_cannot_be_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    detector = JournalDetector(JournalSettings(), journal, store)  # type: ignore[arg-type]
    engine.process(
        Signal(source="journal", subject="a.service", status=SignalStatus.FAILING, message="x")
    )
    detector._started = START
    journal.broken = lambda q: True
    clock.now = at(30)
    assert await detector.check() == []
    journal.broken = lambda q: False
    clock.now = at(31)
    [signal] = await detector.check()
    assert (signal.subject, signal.status) == ("a.service", SignalStatus.OK)


# -- catching up ----------------------------------------------------------------------------


class Source:
    """Reads that take too long for a window over `limit`, or that touch `poison`."""

    def __init__(self) -> None:
        self.limit = timedelta(days=1)
        self.poison: datetime | None = None
        self.read: list[tuple[datetime, datetime]] = []

    async def __call__(self, since: datetime, until: datetime) -> list[dict[str, str]]:
        slow = until - since > self.limit
        if slow or (self.poison is not None and since <= self.poison < until):
            raise JournalError("no answer in 15 s")
        self.read.append((since, until))
        return []


async def run(log_read: LogRead, source: Source, minutes: range) -> None:
    for minute in minutes:
        await log_read.read(at(minute), source)


def gaps(source: Source) -> list[tuple[datetime, datetime]]:
    """Times that no read covered."""
    out, end = [], source.read[0][1]
    for since, until in sorted(source.read):
        if since > end:
            out.append((end, since))
        end = max(end, until)
    return out


async def test_a_slow_log_is_read_in_smaller_pieces_until_it_is_caught_up() -> None:
    log_read, source = LogRead("test", 60), Source()
    await run(log_read, source, range(1))
    source.limit = timedelta(0)
    await run(log_read, source, range(1, 31))
    source.limit = timedelta(minutes=5)  # an hour at once would never work
    await run(log_read, source, range(31, 60))
    assert log_read.complete and source.read[-1][1] == at(59)
    assert gaps(source) == []


async def test_a_part_that_can_never_be_read_is_given_up_and_the_rest_is_read(
    caplog: pytest.LogCaptureFixture,
) -> None:
    log_read, source = LogRead("test", 60), Source()
    await run(log_read, source, range(1))
    source.poison = at(0.5)
    with caplog.at_level(logging.WARNING):
        await run(log_read, source, range(1, 30))
    assert log_read.complete and source.read[-1][1] == at(29)
    [(start, end)] = gaps(source)
    assert start <= at(0.5) < end and end - start == timedelta(minutes=1)
    assert caplog.text.count("leaving out") == 1 and log_read.lost


async def test_a_log_that_cannot_be_read_at_all_gives_up_only_what_is_older_than_an_hour(
    caplog: pytest.LogCaptureFixture,
) -> None:
    log_read, source = LogRead("test", 60), Source()
    await run(log_read, source, range(1))
    source.limit = timedelta(0)
    with caplog.at_level(logging.WARNING):
        await run(log_read, source, range(1, 120))
    assert len(caplog.records) == 2  # once that it fails, once that lines are lost
    source.limit = timedelta(days=1)
    await run(log_read, source, range(120, 130))
    assert min(since for since, _until in source.read[1:]) == at(120) - timedelta(hours=1)
    assert log_read.complete and gaps(source) == [(at(0), at(60))]


async def test_a_clock_set_back_does_not_stop_the_reading() -> None:
    log_read, source = LogRead("test", 60), Source()
    await run(log_read, source, range(100, 101))
    log_read.mark = int(at(100).timestamp() * 1e6)
    await run(log_read, source, range(1))
    assert source.read[-1] == (at(-1), at(0)) and log_read.mark == 0


# -- kills the journal does not show --------------------------------------------------------


def count(proc: Path, kills: int) -> None:
    (proc / "vmstat").write_text(f"oom_kill {kills}\n")


async def test_the_kill_counter_waits_for_a_log_that_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    detector = oom_detector(journal, tmp_path)
    count(tmp_path, 0)
    await detector.check()
    journal.broken = lambda q: True
    journal.rows = [entry(KILL, at(0.5))]
    count(tmp_path, 1)
    for minute in (1, 2, 3):
        clock.now = at(minute)
        assert await detector.check() == []  # not "not named in the journal"
    journal.broken = lambda q: False
    found = []
    for minute in range(4, 10):
        clock.now = at(minute)
        found += [s.subject for s in await detector.check()]
    assert found == ["postgres"]


async def test_a_kill_is_still_reported_when_the_log_stays_unreadable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    detector = oom_detector(journal, tmp_path)
    count(tmp_path, 0)
    await detector.check()
    journal.broken = lambda q: True
    journal.rows = [entry(KILL, at(0.5))]
    count(tmp_path, 1)
    found = []
    for minute in range(1, 100):
        clock.now = at(minute)
        found += [s.message for s in await detector.check()]
    journal.broken = lambda q: False
    for minute in range(100, 105):
        clock.now = at(minute)
        found += [s.message for s in await detector.check()]
    assert found == [
        "out of memory: the kernel killed 1 process (the system log could not be read)"
    ]


async def test_only_the_kernel_is_believed_about_kernel_kills(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    Clock(monkeypatch)
    journal = TimedJournal()
    journal.rows = [entry(KILL, at(-0.5), unit="evil.service", transport="stdout")]
    assert await oom_detector(journal, tmp_path).check() == []
    assert any(q.get("matches") == ("_TRANSPORT=kernel",) for q in journal.queries)


# -- "monaitoring cannot read the system log" -------------------------------------------------


async def test_one_report_after_3_failed_reads_and_an_all_clear_after_3_good_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock, journal = Clock(monkeypatch), TimedJournal()
    health: list[LogRead] = []
    detectors = [
        oom_detector(journal, tmp_path, health),
        JournalDetector(JournalSettings(), journal, Store(":memory:"), health=health),  # type: ignore[arg-type]
    ]
    watch = JournalWatchDetector(health)
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    events: list[tuple[str, str]] = []

    async def minute(n: int) -> None:
        clock.now = at(n)
        for detector in detectors:
            await detector.check()
        for signal in await watch.check():
            events.extend(
                (e.kind.value, e.incident.title)
                for e in engine.process(signal)
                if e.kind is not EventKind.UPDATED
            )

    assert await watch.check() == []  # nothing has been read: a host without journalctl
    journal.broken = lambda q: True
    await minute(0)
    await minute(1)
    assert events == []
    for n in range(2, 6):
        await minute(n)
    assert [kind for kind, _title in events] == ["opened"]
    assert "monaitoring cannot read the system log" in events[0][1]
    for n, broken in enumerate([False, True, False, False, True, False, False], start=6):
        journal.broken = lambda q, b=broken: b
        await minute(n)
    assert len(events) == 1  # it flaps: nothing new is said
    journal.broken = lambda q: False
    for n in range(13, 30):
        await minute(n)
    assert [kind for kind, _title in events] == ["opened", "recovered"]
    journal.broken = lambda q: True
    for n in range(30, 34):
        await minute(n)
    assert [kind for kind, _title in events][2:] == ["reopened"]


# -- failed is not empty ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "fails"),
    [
        ("sys.exit(1)", False),  # "no entries"
        (
            "print('Journal file x is truncated, ignoring file.', file=sys.stderr); sys.exit(1)",
            False,
        ),
        ("print('Failed to open files: No data', file=sys.stderr); sys.exit(1)", True),
        ("print('Bad pattern', file=sys.stderr); sys.exit(1)", True),
        ("sys.exit(2)", True),
        ("os.execvp('sleep', ['sleep', '60'])", True),
    ],
)
async def test_a_failed_read_is_not_an_empty_one(tmp_path: Path, body: str, fails: bool) -> None:
    # Only the one that never answers gets a short limit: a slow machine is no failure.
    journal = Journal(script(tmp_path, body), timeout_s=2 if "sleep" in body else SLOW_S)
    if fails:
        for read in (journal.read, journal.entries):
            with pytest.raises(JournalError):
                await read(since=SINCE)
    else:
        assert await journal.read(since=SINCE) == []
        assert await journal.entries(since=SINCE) == []


# A made-up log that knows `--since`, `--until` and the matches that are asked for.
LAST_WORDS = """
END = 1767225600
def entry(at, message, **more):
    at = str(int((END + at) * 1e6))
    return {"__REALTIME_TIMESTAMP": at, "MESSAGE": message, "_UID": "1000"} | more
said = {"_TRANSPORT": "stdout", "SYSLOG_IDENTIFIER": "bash"}
ended = {"MESSAGE_ID": "98e322203f7a4ed290d09fe03c09fe15", "USER_UNIT": "shop.service"}
log = [
    entry(-60, "much earlier", **said),
    entry(-0.02, "the shop is closing", **said, _SYSTEMD_USER_UNIT="shop.service"),
    entry(0.01, "the shop has no database", **said),
    entry(0.01, "all is well at the mail", **said, _SYSTEMD_USER_UNIT="mail.service"),
    entry(0.02, "Main process exited", **ended),
]
asked = dict(a.lstrip("-").split("=", 1) for a in args if "=" in a)
if asked["output"] != "json":
    log = [print("2026-01-01T00:00:00+00:00 host bash[7]: the shop is closing")][1:]
for e in reversed(log):
    fits = all(e.get(k) == asked[k] for k in ("_TRANSPORT", "USER_UNIT", "_UID") if k in asked)
    at = int(e["__REALTIME_TIMESTAMP"]) / 1e6
    if fits and int(asked["since"][1:]) <= at <= int(asked["until"][1:]):
        print(json.dumps(e))
"""


async def test_the_last_words_of_a_service_of_a_user(tmp_path: Path) -> None:
    """journald finds no service for the line of a program that has ended by then."""
    journal = Journal(script(tmp_path, LAST_WORDS), timeout_s=SLOW_S)
    collector = Collector(Config(), Store(":memory:"), journal=journal)
    now = SINCE + timedelta(minutes=1)
    text = await collector._unit_logs(["shop.service (user 1000)"], SINCE, now, _Web())
    own, _, last = text.partition("without a service name")
    assert "the shop is closing" in own
    assert "bash: the shop has no database" in last
    for other in ("closing", "mail", "earlier", "exited"):
        assert other not in last
    assert "without" not in await collector._unit_logs(["shop.service"], SINCE, now, _Web())


async def test_the_ai_and_the_pages_are_told_that_the_log_could_not_be_read(
    tmp_path: Path,
) -> None:
    journal = Journal(script(tmp_path, "sys.exit(2)"))
    collector = Collector(Config(), Store(":memory:"), journal=journal)
    assert "could not be read" in await collector._unit_logs(["a.service"], SINCE, SINCE, _Web())
    assert "could not be read" in await collector._host_errors(SINCE, SINCE)

    class Names:
        async def contains(self, unit: str) -> bool:
            return True

    tools = ToolBox.__new__(ToolBox)
    tools.journal, tools.known_units = journal, Names()  # type: ignore[assignment]
    for call in (tools._t_unit_logs, tools._t_search_logs):
        with pytest.raises(ToolError, match="system log could not be read"):
            await call({"unit": "a.service", "pattern": "x"})


async def test_the_page_of_a_service_says_that_the_log_could_not_be_read(tmp_path: Path) -> None:
    config = Config(server=ServerConfig(state_dir=tmp_path))
    async with live_server(config) as live, raw_client() as client:
        live.monitor.journal = Journal(script(tmp_path, "sys.exit(2)"))
        await live.monitor.emit(
            Signal(source="systemd", subject="a.service", status=SignalStatus.FAILING, message="x")
        )
        reply = await client.get(f"{live.url}/api/services/a.service")
    assert reply.json()["logs"] == ["(the system log could not be read)"]


# -- no child is left behind ------------------------------------------------------------------


@pytest.mark.parametrize("how", ["entries", "run"])
async def test_a_cancelled_read_leaves_no_child(tmp_path: Path, how: str) -> None:
    started = tmp_path / "pid"
    exe = script(
        tmp_path,
        f"with open({str(started)!r} + '.new', 'w') as f:\n    f.write(str(os.getpid()))\n"
        f"os.rename({str(started)!r} + '.new', {str(started)!r})\ntime.sleep(60)\n",
    )
    reading = asyncio.create_task(
        Journal(exe).entries(since=SINCE) if how == "entries" else host._run([exe], 60)
    )
    async with asyncio.timeout(30):
        while not started.exists():  # noqa: ASYNC110 - another process writes the file
            await asyncio.sleep(0.02)
    reading.cancel()
    with pytest.raises(asyncio.CancelledError):
        await reading
    with pytest.raises(ProcessLookupError):
        os.kill(int(started.read_text()), 0)


def hanging_log(clock: dict[str, float], hangs: range, kill_at: int, asked: list[float]) -> Any:
    """A log that gives no answer (15 s each time) while the clock is in `hangs`."""

    async def fetch(since: datetime, until: datetime) -> list[dict[str, str]]:
        began = clock["now"]
        asked.append(began)
        if hangs.start <= began < hangs.stop:
            clock["now"] += 15
            raise JournalError("no answer in 15 s")
        when = at(kill_at / 60)
        return [entry(KILL, when)] if since <= when <= until else []

    return fetch


async def test_no_line_is_lost_however_late_a_hanging_log_recovers() -> None:
    lost = []
    for back_at in range(65, 1000, 5):
        clock, asked = {"now": 30.0}, []
        log_read, seen = LogRead("kernel kills", 30), []
        fetch = hanging_log(clock, range(61, back_at), 65, asked)
        while clock["now"] < back_at + 900:
            seen += await log_read.read(at(clock["now"] / 60), fetch) or []
            clock["now"] += 30
        if len(seen) != 1:
            lost.append(back_at)
    assert lost == []


async def test_a_dead_log_costs_one_read_per_check() -> None:
    clock, asked = {"now": 30.0}, []
    log_read = LogRead("kernel kills", 30)
    fetch = hanging_log(clock, range(61, 10_000), 65, asked)
    checks = []
    while clock["now"] < 1800:
        before = len(asked)
        await log_read.read(at(clock["now"] / 60), fetch)
        checks.append(len(asked) - before)
        clock["now"] += 30
    assert set(checks) == {1}


# -- going on after a stop -------------------------------------------------------------------

# Filters the lines of a file the way the queries of the detectors need it.
FILTERING = """
import re
opts = dict(a[2:].split("=", 1) for a in args if a.startswith("--") and "=" in a)
matches = [a.split("=", 1) for a in args if not a.startswith("--")]
found = []
for line in open({lines!r}):
    row = json.loads(line)
    ts = int(row["__REALTIME_TIMESTAMP"]) / 1e6
    if ts < int(opts["since"][1:]) or ("until" in opts and ts > int(opts["until"][1:])):
        continue
    if "priority" in opts and int(row["PRIORITY"]) > int(opts["priority"]):
        continue
    if "grep" in opts and not re.search(opts["grep"], row["MESSAGE"], re.I):
        continue
    if any(row.get(k) != v for k, v in matches):
        continue
    found.append(line)
sys.stdout.write("".join(reversed(found[-int(opts["lines"]):])))
"""

BOOT = "11111111-1111-1111-1111-111111111111"
OTHER_BOOT = "22222222-2222-2222-2222-222222222222"


class Host:
    """A computer with a log, and monaitoring on it with one database, started and stopped."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.lines = tmp_path / "lines"
        self.lines.write_text("")
        exe = script(tmp_path, FILTERING.replace("{lines!r}", repr(str(self.lines))))
        monkeypatch.setattr(
            host.shutil, "which", lambda name: exe if name == "journalctl" else None
        )
        self.clock = Clock(monkeypatch)
        monkeypatch.setattr(app_module, "utcnow", lambda: self.clock.now)
        self.proc = settle.PROC_DIR  # an empty folder of this test (conftest)
        self.boot(BOOT, START - timedelta(days=1))
        self.path = tmp_path / "monaitoring.db"
        self.config = Config(
            server=ServerConfig(state_dir=tmp_path / "state"),
            detectors={
                "resources": {"disk_percent": 100, "memory_percent": 100},
                "journal": {},
            },
        )
        self.monitor: Monitor
        self._app: Any = None

    def boot(self, ident: str, when: datetime) -> None:
        folder = self.proc / "sys/kernel/random"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "boot_id").write_text(ident + "\n")
        (self.proc / "stat").write_text(f"btime {int(when.timestamp())}\n")

    def log(
        self,
        minutes: float,
        message: str,
        unit: str = "",
        transport: str = "kernel",
        priority: int = 3,
    ) -> None:
        row = {
            "_SYSTEMD_UNIT": unit,
            "_TRANSPORT": transport,
            "PRIORITY": str(priority),
            "MESSAGE": message,
            "__REALTIME_TIMESTAMP": str(int(at(minutes).timestamp() * 1_000_000)),
        }
        with self.lines.open("a") as f:
            f.write(json.dumps(row) + "\n")

    async def start(self, minutes: float) -> None:
        self.clock.now = at(minutes)
        app = create_app(self.config, start_background=False, store=Store(self.path))
        self._app = app.router.lifespan_context(app)
        await self._app.__aenter__()
        self.monitor = app.state.monitor

    async def stop(self, minutes: float) -> None:
        self.clock.now = at(minutes)
        await self._app.__aexit__(None, None, None)

    async def check(self, minutes: float) -> list[Signal]:
        """One round of the detectors that read the log, as `run_periodic` does it."""
        self.clock.now = at(minutes)
        out: list[Signal] = []
        for detector in self.monitor.detectors:
            if not isinstance(detector, JournalDetector | ResourcesDetector):
                continue
            signals = await detector.check()
            for signal in signals:
                await self.monitor.emit(signal)
            if handed_over := getattr(detector, "handed_over", None):
                handed_over()
            out += [
                s
                for s in signals
                if s.source in ("journal", "oom") and s.status is SignalStatus.FAILING
            ]
        return out

    def incidents(self) -> list[tuple[int, str]]:
        return sorted(
            (i.id, i.title)
            for i in self.monitor.store.list_incidents()
            if i.title.startswith(("kernel:", "postgres:", "app.service:"))
        )


@pytest.fixture
def computer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    return Host(tmp_path, monkeypatch)


@pytest.mark.parametrize("clean", [True, False])
async def test_a_line_of_the_time_of_the_stop_is_reported_once(computer: Host, clean: bool) -> None:
    await computer.start(0)
    computer.log(-0.5, "I/O error on sda")
    [seen] = await computer.check(0)
    if clean:
        await computer.stop(0.2)
    computer.log(2, "I/O error on sdb")  # while it is stopped
    await computer.start(10)  # without a stop: after a crash
    [late] = await computer.check(10)
    assert late.details["line"] == "I/O error on sdb"
    assert await computer.check(11) == []
    computer.log(12, "I/O error on sdc")
    [new] = await computer.check(12)
    assert new.message == "logged 'I/O error'"
    # Twice in a row.
    await computer.stop(12.2)
    await computer.start(13)
    await computer.stop(13.1)
    await computer.start(14)
    assert await computer.check(14) == []
    await computer.stop(15)


async def test_a_stop_before_the_first_check_loses_nothing(computer: Host) -> None:
    await computer.start(0)
    computer.log(-0.2, "I/O error on sda")
    await computer.stop(0.05)
    await computer.start(10)
    [signal] = await computer.check(10)
    assert signal.details["line"] == "I/O error on sda"
    await computer.stop(11)


async def test_the_ai_gets_the_log_around_a_line_from_before_the_start(computer: Host) -> None:
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.1)
    computer.log(1, "ata1: link is slow to respond")
    computer.log(2, "I/O error on sda")
    computer.log(2, "Out of memory: Killed process 1 (postgres) total-vm:2kB")
    await computer.start(45)
    signals = await computer.check(45)
    assert {s.details["logged_at"] for s in signals} == {at(2).isoformat()}
    for incident_id, _ in computer.incidents():
        incident = computer.monitor.store.get_incident(incident_id, at(45))
        parts = await computer.monitor.collector.collect(incident, at(46))
        assert "ata1: link is slow" in parts["host_errors"]
    await computer.stop(47)


async def test_a_resolved_line_does_not_come_back(computer: Host) -> None:
    await computer.start(0)
    computer.log(-0.5, "I/O error on sda")
    await computer.check(0)
    [(incident_id, _)] = computer.incidents()
    computer.monitor.engine.resolve_by_hand(incident_id, at(0))
    await computer.stop(0.1)
    await computer.start(0.3)
    assert await computer.check(0.3) == []
    await computer.stop(1)


@pytest.mark.parametrize(
    ("ident", "clean", "read"),
    [
        (BOOT, True, True),  # monaitoring was restarted
        (BOOT, False, True),  # it crashed
        (OTHER_BOOT, True, False),  # the computer was shut down
        (OTHER_BOOT, False, True),  # the computer crashed or lost its power
    ],
)
async def test_what_is_read_after_a_stop_and_a_boot(
    computer: Host, ident: str, clean: bool, read: bool
) -> None:
    await computer.start(0)
    await computer.check(0)
    if clean:
        await computer.stop(0.2)
    computer.log(0.5, "I/O error on sda")  # the last lines before the computer went down
    computer.boot(ident, at(0.7) if ident != BOOT else START - timedelta(days=1))
    await computer.start(1.2)  # less than one interval after those lines
    assert len(await computer.check(1.2)) == read
    await computer.stop(2)


@pytest.mark.parametrize("boot_time_known", [True, False])
async def test_a_quick_reboot_reads_nothing_of_the_shutdown(
    computer: Host, boot_time_known: bool
) -> None:
    await computer.start(0)
    computer.log(-0.5, "I/O error on seen")
    await computer.check(0)
    computer.log(0.05, "I/O error on stopping")  # after the last check, before the stop
    await computer.stop(0.1)
    computer.log(0.15, "I/O error on shutdown")
    computer.boot(OTHER_BOOT, at(0.4))  # 20 s after the shutdown began
    if not boot_time_known:
        (computer.proc / "stat").unlink()
    computer.log(0.45, "I/O error on boot")
    await computer.start(0.5)
    [signal] = await computer.check(0.5)
    # Without a boot time it is one interval back, as at any start.
    expected = "boot" if boot_time_known else "seen"
    assert signal.details["line"] == f"I/O error on {expected}"
    await computer.stop(1)


@pytest.mark.parametrize(("start_s", "boot_s"), [(2, 900), (10, 900), (40, 900), (10, 2700)])
async def test_a_line_from_before_a_crash_is_told_after_the_quiet_time(
    computer: Host, start_s: int, boot_s: int
) -> None:
    # The defaults are boot_s 900 and quiet_s 900. monaitoring starts `start_s` after the boot.
    computer.config.settle.boot_s = boot_s
    await computer.start(0)
    await computer.check(0)
    computer.log(0.5, "I/O error on sda")
    computer.log(0.5, "Out of memory: Killed process 1 (postgres) total-vm:2kB")
    # Then the power is cut.
    computer.boot(OTHER_BOOT, at(2))
    start = 2 + start_s / 60
    await computer.start(start)
    told: list[tuple[float, tuple[str, ...]]] = []
    for tick in range(0, boot_s + 121, 15):  # a sweep every 15 s, a check every 60 s
        now = start + tick / 60
        if tick % 60 == 0:  # the check comes first when both are due
            await computer.check(now)
        computer.clock.now = at(now)
        told += [
            (now, event.subjects)
            for event in computer.monitor.engine.sweep(at(now))
            if event.kind is EventKind.BASELINE
        ]
    [(when, subjects)] = told
    assert 0 <= when - (2 + boot_s / 60) < 0.5 and set(subjects) == {"kernel", "postgres"}
    await computer.stop(start + boot_s / 60 + 3)


async def test_only_an_hour_is_read_after_a_long_stop(
    computer: Host, caplog: pytest.LogCaptureFixture
) -> None:
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.2)
    computer.log(10, "I/O error on sda")
    computer.log(150, "Out of memory: Killed process 1 (postgres) total-vm:2kB")
    await computer.start(180)
    with caplog.at_level(logging.WARNING):
        signals = await computer.check(180)
    assert {s.subject for s in signals} == {"postgres"}
    assert caplog.text.count("leaving out") == 4  # one for each read
    resources = next(d for d in computer.monitor.detectors if isinstance(d, ResourcesDetector))
    assert not resources._kernel_read.lost  # nothing failed
    await computer.stop(181)


@pytest.mark.parametrize(
    "saved",
    [
        "not json",
        "[1]",
        '{"boot": null}',
        '{"boot": "x", "stopped": false, "reads": 5}',
        '{"boot": "x", "stopped": false, "reads": {"patterns": ["yesterday", 0]}}',
        '{"boot": "x", "stopped": false, "reads": {"patterns": ["2999-01-01T00:00:00+00:00", 0]}}',
        '{"boot": "x", "stopped": false, "reads": {"patterns": ["2026-01-01T00:00:00", 0]}}',
        '{"boot": "x", "stopped": false, "reads": {"patterns":'
        ' ["2026-01-01T00:00:00+00:00", 99999999999999999999]}}',
    ],
)
async def test_a_broken_or_future_position_starts_as_today(computer: Host, saved: str) -> None:
    Store(computer.path).set_meta("log_position", saved)
    computer.log(-5, "I/O error on sda")
    computer.log(-0.5, "I/O error on sdb")
    await computer.start(0)
    [signal] = await computer.check(0)
    assert signal.details["line"] == "I/O error on sdb"
    await computer.stop(1)


@pytest.mark.parametrize(("spread", "messages"), [(True, []), (False, ["12 errors in 5 min"])])
async def test_old_error_lines_count_at_their_own_time(
    computer: Host, spread: bool, messages: list[str]
) -> None:
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.1)
    for i in range(12):
        minute = (1 if i < 6 else 21) if spread else 1 + i / 20
        computer.log(minute, "boom", unit="app.service", transport="stdout")
    await computer.start(22)
    found = [s.message for s in await computer.check(22)]
    assert [m.split(" at ")[0] for m in found] == messages
    await computer.stop(23)


async def test_a_kill_during_the_stop_is_reported_once(computer: Host) -> None:
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.1)
    computer.log(2, "Out of memory: Killed process 1 (postgres) total-vm:2kB")
    await computer.start(5)
    [kill] = await computer.check(5)
    assert kill.message == (
        f"out of memory: kernel killed postgres at {at(2).astimezone():%H:%M},"
        " before monaitoring started again"
    )
    assert await computer.check(6) == []
    await computer.stop(6.1)
    await computer.start(7)
    assert await computer.check(7) == []
    await computer.stop(8)


async def test_the_text_says_when_and_an_open_incident_is_not_renamed(computer: Host) -> None:
    Store(computer.path).start_learning(START - timedelta(days=2))  # it is over
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.1)
    computer.log(2, "I/O error on sda")
    for i in range(12):
        computer.log(3 + i / 60, "boom", unit="app.service", transport="stdout")
    await computer.start(5)
    await computer.check(5)
    then = f" at {at(2).astimezone():%H:%M}, before monaitoring started again"
    later = f" at {at(3).astimezone():%H:%M}, before monaitoring started again"
    titles = sorted(title for _, title in computer.incidents())
    assert titles == [
        f'app.service: 12 new errors in 5 min{later}: "boom"',
        f"kernel: logged 'I/O error'{then}",
    ]
    opened = computer.incidents()
    computer.log(6, "I/O error on sda")
    for i in range(12):
        computer.log(6 + i / 60, "boom", unit="app.service", transport="stdout")
    signals = await computer.check(7)
    assert sorted(s.message for s in signals) == [
        '12 new errors in 5 min: "boom"',
        "logged 'I/O error'",
    ]
    assert computer.incidents() == opened  # no new incident, no new name
    for incident_id, _ in opened:
        assert len(computer.monitor.store.signals_for(incident_id)) == 1  # no new history line
    await computer.stop(8)


async def test_a_problem_that_comes_back_does_not_keep_the_old_time(computer: Host) -> None:
    await computer.start(0)
    await computer.check(0)
    await computer.stop(0.1)
    computer.log(2, "I/O error on sda")
    await computer.start(5)
    await computer.check(5)
    for minute in range(6, 22):
        await computer.check(minute)  # quiet for 15 min: recovered
    computer.log(22, "I/O error on sda")
    await computer.check(22)
    [(_, title)] = computer.incidents()
    assert title == "kernel: logged 'I/O error'"
    await computer.stop(23)


@pytest.mark.parametrize(
    ("then", "now", "text"),
    [
        (datetime(2026, 12, 22, 3, 12), datetime(2026, 12, 22, 3, 20), " at 03:12,"),
        (datetime(2026, 12, 22, 23, 58), datetime(2026, 12, 23, 0, 3), " at 22 Dec 23:58,"),
        (datetime(2026, 12, 2, 0, 1), datetime(2026, 12, 3, 9, 0), " at 2 Dec 00:01,"),
    ],
)
def test_the_time_in_the_text(then: datetime, now: datetime, text: str) -> None:
    note = earlier_note(then.astimezone(), now.astimezone())
    assert note == f"{text} before monaitoring started again"
    assert without_earlier_note(f"logged 'x'{note}") == "logged 'x'"


async def test_a_quiet_log_is_written_seldom_and_a_full_disk_stops_no_check(
    computer: Host, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    writes: list[str] = []
    real = Store.set_meta

    def counting(store: Store, name: str, value: str) -> None:
        if name == "log_position":
            writes.append(value)
        real(store, name, value)

    monkeypatch.setattr(Store, "set_meta", counting)
    await computer.start(0)
    for minute in range(60):
        await computer.check(minute)
    assert len(writes) <= 7
    computer.log(59.5, "I/O error on sda")
    before = len(writes)
    await computer.check(59.5)
    assert len(writes) == before + 1  # new lines: at once, and once for both reads

    def full(store: Store, name: str, value: str) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    monkeypatch.setattr(Store, "set_meta", full)
    with caplog.at_level(logging.WARNING):
        for minute in range(75, 90):
            await computer.check(minute)
        computer.log(90, "I/O error on sdb")
        assert len(await computer.check(90)) == 1
        await computer.stop(91)  # and it does not stop the shutdown
    assert caplog.text.count("could not be saved") == 1


async def test_only_what_the_engine_took_is_confirmed(monkeypatch: pytest.MonkeyPatch) -> None:
    class Once:
        name, interval_s = "once", 1000.0
        confirmed = 0

        async def check(self) -> list[Signal]:
            return [Signal(source="a", subject="b", status=SignalStatus.FAILING)]

        def handed_over(self) -> None:
            self.confirmed += 1

    async def run(emit: Callable[[Signal], Any]) -> int:
        detector, done = Once(), asyncio.Event()

        async def sleep(seconds: float) -> None:
            done.set()
            raise asyncio.CancelledError

        monkeypatch.setattr(detectors_module.asyncio, "sleep", sleep)
        with pytest.raises(asyncio.CancelledError):
            await run_periodic(detector, emit)
        assert done.is_set()
        return detector.confirmed

    async def taken(signal: Signal) -> None:
        return

    async def refused(signal: Signal) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    assert await run(taken) == 1
    assert await run(refused) == 0


# -- the log may not be read: say what to do -------------------------------------------------


def denied_journalctl(tmp_path: Path) -> str:
    exe = tmp_path / "journalctl"
    exe.write_text(
        "#!/bin/sh\n"
        "echo 'No journal files were opened due to insufficient permissions.' >&2\nexit 1\n"
    )
    exe.chmod(0o755)
    return str(exe)


@pytest.mark.parametrize("in_image", [True, False])
async def test_a_denied_read_names_the_group_of_the_journal_folder(
    in_image: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "log" / "abc"
    folder.mkdir(parents=True)
    (tmp_path / "machine-id").write_text("abc\n")
    monkeypatch.setattr(host, "JOURNAL_DIRS", (tmp_path / "log",))
    monkeypatch.setattr(host, "MACHINE_ID", tmp_path / "machine-id")
    monkeypatch.setattr(host.os, "getgroups", lambda: [])
    monkeypatch.setattr(host.os, "getegid", lambda: -1)
    if in_image:
        monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    else:
        monkeypatch.delenv("MONAITORING_IMAGE_CONFIG", raising=False)
    gid = folder.stat().st_gid
    journal = Journal(exe=denied_journalctl(tmp_path))
    with pytest.raises(JournalError) as caught:
        await journal.entries(since=datetime.now(UTC))
    advice = caught.value.advice
    assert str(gid) in advice
    assert (f"JOURNAL_GID={gid}" in advice) is in_image


async def test_no_advice_when_monaitoring_has_the_group_already(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "log").mkdir()
    monkeypatch.setattr(host, "JOURNAL_DIRS", (tmp_path / "log",))
    monkeypatch.setattr(host.os, "getgroups", lambda: [(tmp_path / "log").stat().st_gid])
    assert host.journal_advice() == ""


def test_an_unmapped_group_in_the_image_means_no_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "log").mkdir()
    monkeypatch.setattr(host, "JOURNAL_DIRS", (tmp_path / "log",))
    monkeypatch.setattr(host, "OVERFLOW_GID", (tmp_path / "log").stat().st_gid)
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    assert "sudo" in host.journal_advice()
    assert "JOURNAL_GID" not in host.journal_advice()


# -- the name of the container in an entry -----------------------------------------------


async def test_journal_entries_carry_the_container_name(tmp_path: Path) -> None:
    """The journald log drivers add CONTAINER_NAME; the detector needs it to tell a
    container's stderr from a unit's real errors."""
    rows = [
        {
            "_SYSTEMD_UNIT": "podman-api.service",
            "CONTAINER_NAME": "api",
            "MESSAGE": "INFO ok",
            "__REALTIME_TIMESTAMP": "5",
        },
        {
            "_SYSTEMD_UNIT": "backup.service",
            "MESSAGE": [98, 111, 111, 109],
            "__REALTIME_TIMESTAMP": "6",
        },
    ]
    exe = tmp_path / "journalctl"
    out = tmp_path / "out.json"
    out.write_text("\n".join(json.dumps(r) for r in rows[::-1]) + "\n")  # --reverse
    args = tmp_path / "args"
    exe.write_text(f'#!/bin/sh\necho "$@" > {args}\ncat {out}\n')
    exe.chmod(0o755)
    got = await Journal(str(exe)).entries(since=utcnow(), priority=3)
    assert got is not None
    assert [(e["unit"], e["container"], e["message"]) for e in got] == [
        ("podman-api.service", "api", "INFO ok"),
        ("backup.service", "", "boom"),
    ]
    assert "CONTAINER_NAME" in args.read_text()
