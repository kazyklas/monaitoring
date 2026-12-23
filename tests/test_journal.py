"""Reading the journal through `journalctl`: fake scripts, and a private journal file."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tracemalloc
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import host
from monaitoring.config import Config, NotifyRules, ServerConfig
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import ResourcesDetector as ResourcesSettings
from monaitoring.detectors import journal as journal_module
from monaitoring.detectors import resources as resources_module
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.journalwatch import JournalWatchDetector, LogRead
from monaitoring.detectors.resources import ResourcesDetector
from monaitoring.engine import Engine, EventKind
from monaitoring.evidence import Collector
from monaitoring.host import Journal, JournalError, Vitals
from monaitoring.models import Signal, SignalStatus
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


async def test_the_ai_and_the_pages_are_told_that_the_log_could_not_be_read(
    tmp_path: Path,
) -> None:
    journal = Journal(script(tmp_path, "sys.exit(2)"))
    collector = Collector(Config(), Store(":memory:"), journal=journal)
    assert "could not be read" in await collector._unit_logs(["a.service"], SINCE, SINCE)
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
