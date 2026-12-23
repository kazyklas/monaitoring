"""Reading the journal through `journalctl`: fake scripts, and a private journal file."""

from __future__ import annotations

import logging
import shutil
import struct
import subprocess
import sys
import tracemalloc
from datetime import UTC, datetime
from pathlib import Path

import pytest

from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.detectors.journal import JournalDetector
from monaitoring.host import Journal
from monaitoring.store import Store

SINCE = datetime(2026, 1, 1, tzinfo=UTC)
PROBLEM = "Out of memory: worker stopped"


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
    return Journal(script(tmp_path, body))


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
    journal = Journal(script(tmp_path, body))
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
    journal = Journal(script(tmp_path, body))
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
