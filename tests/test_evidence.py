"""What of the evidence a model gets (issue #70): never more than the limit, and the right
lines."""

from __future__ import annotations

import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring.config import Config, ServerConfig, parse_config
from monaitoring.engine import Engine
from monaitoring.evidence import (
    LINE_CHARS,
    Collector,
    bundle_text,
    cut_line,
    fit,
    fold_repeats,
)
from monaitoring.history import History
from monaitoring.models import Incident, Severity, Signal, SignalStatus, utcnow
from monaitoring.references import check_references
from monaitoring.store import Store


def stamp(i: int) -> str:
    return f"2026-01-01T{10 + i // 3600:02d}:{i // 60 % 60:02d}:{i % 60:02d}+0000"


def line(i: int, text: str) -> str:
    return f"{stamp(i)} myhost app[{1000 + i}]: {text}"


WORDS = ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel")


def noise(i: int) -> str:
    """Lines that do not fold: the words differ, not only the numbers."""
    words = " ".join(WORDS[(i >> shift) % 8] for shift in (0, 3, 6, 9, 12, 15))
    return line(i, f"handled {words}")


class Journal:
    available = True

    def __init__(self, width: int) -> None:
        self.width = width

    async def read(self, **kw: object) -> list[str]:
        lines = int(str(kw["lines"]))
        return [line(i, f"request {i} failed " + "x" * self.width) for i in range(lines)]


class Units:
    async def unit_properties(self, unit: str) -> dict[str, object]:
        return {"ActiveState": "failed"}


async def collected(width: int) -> dict[str, str]:
    cfg = parse_config({})
    store = Store(":memory:")
    failed = Signal(
        source="systemd",
        subject="app.service",
        status=SignalStatus.FAILING,
        message="failed",
        severity=Severity.MAJOR,
        ts=utcnow(),
    )
    [event] = Engine(store, cfg.notify_rules).process(failed)
    collector = Collector(cfg, store, journal=Journal(width), units=Units())  # type: ignore[arg-type]
    return await collector.collect(event.incident, utcnow())


async def test_the_stored_evidence_has_no_very_long_lines() -> None:
    parts = await collected(1950)
    longest = max(len(ln) for text in parts.values() for ln in text.split("\n"))
    assert longest <= LINE_CHARS + 1
    assert sum(map(len, parts.values())) < 200_000


def test_a_long_line_keeps_its_start_and_its_end() -> None:
    text = "a" * 300 + "b" * 500 + "c" * 100
    assert cut_line(text) == "a" * 300 + "…" + "c" * 100
    assert cut_line(cut_line(text)) == cut_line(text)
    assert cut_line("a" * LINE_CHARS) == "a" * LINE_CHARS


@pytest.mark.parametrize("limit", [1500, 3000, 6000, 20_000, 100_000])
async def test_never_over_the_limit_and_the_error_is_in_it(limit: int) -> None:
    logs = [noise(i) for i in range(2000)]
    logs[700] = line(700, "FATAL: cannot open /var/lib/app/db: permission denied")
    parts = {
        "signals": "incident: app.service failed\nseverity: major\naffected: app.service",
        "unit_state": "## app.service\nActiveState=failed",
        "unit_logs": "## app.service\n" + "\n".join(logs),
        "host_errors": "\n".join(line(i, f"error {WORDS[i % 8]} in disk") for i in range(200)),
        "containers": "## web\nName=web\nExitCode=1\n\n" + "\n".join(noise(i) for i in range(100)),
        "resources": "cpu: 3% of 4",
    }
    shown = fit(parts, limit)
    assert len(bundle_text(shown.parts)) <= limit
    assert "permission denied" in shown.parts["unit_logs"]
    assert shown.left_out == (limit < 100_000 * 2)


@pytest.mark.parametrize("limit", [1000, 1600])
def test_long_site_notes_leave_room_for_the_cause_in_a_small_window(limit: int) -> None:
    names = [f"{a} {b}" for a in WORDS for b in (*WORDS, "india", "juliett", "kilo")]
    noisy = [f"error: request {name} failed: upstream unavailable" for name in names]
    head = ["warning: deprecated option, error ignored", "startup ok", CAUSE]
    lines = [line(i, text) for i, text in enumerate([*head, *noisy])]
    parts = {
        "site_notes": "The database runs on this host and backups run at night.\n" * 200,
        "unit_logs": "## app.service\n"
        + "\n".join([f"{stamp(0)} myhost systemd[1]: Started app.service.", *lines]),
        "signals": "incident: app.service failed\nseverity: major\naffected: app.service",
        "host_errors": "\n".join(lines[:100]),
    }
    shown = fit(parts, limit).parts
    assert CAUSE in shown["unit_logs"] and "site_notes" in shown


def test_order_of_time_and_the_gaps_are_marked() -> None:
    logs = [noise(i) for i in range(500)]
    logs[100] = line(100, "systemd[1]: Started app.service")
    logs[101] = line(101, "first error: config is missing")
    logs[300] = line(300, "another error: timeout")
    shown = fit({"unit_logs": "## app.service\n" + "\n".join(logs)}, 3000).parts["unit_logs"]
    lines = shown.split("\n")[1:]
    stamps = [ln[:24] for ln in lines if not ln.startswith("[")]
    assert stamps == sorted(stamps)
    assert any("first error" in ln for ln in lines) and lines[-1] == logs[-1]
    assert any(ln.startswith("[") and ln.endswith("lines left out]") for ln in lines)


@pytest.mark.parametrize("limit", [2000, 6000, 12_000])
def test_a_quiet_service_keeps_all_its_lines_next_to_a_noisy_one(limit: int) -> None:
    few = [line(i, text) for i, text in enumerate(["reading the config", "opening the database"])]
    logs = {
        "wiki.service": few,
        "proxy.service": [noise(i) for i in range(500)],
        "db.service": [line(5, "ready")],
    }
    text = "\n\n".join(f"## {unit}\n" + "\n".join(lines) for unit, lines in logs.items())
    shown = fit({"unit_logs": text}, limit).parts["unit_logs"].split("\n\n")
    assert shown[0] == "\n".join(["## wiki.service", *few])
    assert "lines left out]" in shown[1]
    assert shown[2] == "\n".join(["## db.service", *logs["db.service"]])


def logs_shown(lines: list[str], limit: int = 200_000) -> list[str]:
    shown = fit({"unit_logs": "## app.service\n" + "\n".join(lines)}, limit)
    return shown.parts["unit_logs"].split("\n")[1:]


def test_lines_that_differ_only_in_what_never_matters_are_one() -> None:
    values = [
        "job 0f8fad5b-d9cb-469f-a165-70867728950e took 12.3ms at 0x7ffd1a20 id 4f9a1c2d7e",
        "job 7c9e6679-7425-40de-944b-e07fc1f90ae7 took 4s at 0x55d0ff31 id 90ab12cd34",
    ]
    lines = [
        line(i, f"{text} request 12345{i}9 from 192.0.2.1:4{i}712") for i, text in enumerate(values)
    ]
    assert logs_shown(lines) == [f"{lines[1]}  [repeated 2x, first at 10:00:00]"]


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("upstream answered status 200", "upstream answered status 503"),
        ("helper exited with code 0", "helper exited with code 137"),
        ("mount failed with errno=2", "mount failed with errno=28"),
        ("write to /dev/sda1 failed", "write to /dev/sdb1 failed"),
        ("cannot open /etc/app/main.conf", "cannot open /var/lib/app/data.db"),
        ("connect to http://cache:6379 refused", "connect to http://database:5432 refused"),
        ("listen 127.0.0.1:8080 ready", "listen 127.0.0.1:5432 ready"),
        ('err="connection refused"', 'err="disk full"'),
        ("x" * 100 + " one", "x" * 100 + " two"),
    ],
)
def test_different_things_stay_two_lines_with_all_the_room(first: str, second: str) -> None:
    lines = [line(1, first), line(2, second)]
    assert logs_shown(lines) == lines


def test_a_repeated_line_stands_where_it_came_last() -> None:
    lines = [line(1, "retry of queue"), line(2, "disk was unplugged"), line(3, "retry of queue")]
    assert logs_shown(lines) == [lines[1], f"{lines[2]}  [repeated 2x, first at 10:00:01]"]
    assert fold_repeats(lines) == [lines[1], f"{lines[2]}  [repeated 2x]"]


CAUSE = "error: listen tcp 127.0.0.1:5432: bind: address already in use"


@pytest.mark.parametrize("before", ["nothing", "an old error", "a good start"])
@pytest.mark.parametrize("limit", [2000, 6000, 12_000])
def test_the_one_rare_line_of_a_noisy_log_is_kept(before: str, limit: int) -> None:
    names = [f"{a} {b}" for a in WORDS for b in (*WORDS, "india", "juliett", "kilo")]
    noisy = [f"request {name} failed: upstream unavailable" for name in names]
    head = {"an old error": ["error: could not load the theme"], "a good start": []}.get(before, [])
    texts = [*head, "startup ok", *noisy[:30], CAUSE, *noisy[30:]]
    lines = [line(i, text) for i, text in enumerate(texts)]
    if before == "a good start":
        lines.insert(0, f"{stamp(0)} myhost systemd[1]: Started app.service.")
    shown = logs_shown(lines, limit)
    assert any(CAUSE in ln for ln in shown), shown
    stamps = [ln[:24] for ln in shown if not ln.startswith("[")]
    assert stamps == sorted(stamps)


def test_everything_fits_in_a_large_limit() -> None:
    parts = {
        "site_notes": "the owner's note " * 50,
        "signals": "incident: x",
        "unit_logs": "## a.service\n" + "\n".join(noise(i) for i in range(300)),
        "history": "#1 ...",
    }
    shown = fit(parts, 500_000)
    assert shown.parts == parts and not shown.left_out


def test_a_hundred_thousand_lines_are_fast() -> None:
    parts = {"unit_logs": "\n".join(noise(i % 4000) for i in range(100_000))}
    started = time.monotonic()
    shown = fit(parts, 8000)
    assert time.monotonic() - started < 20  # about 2 s here; a slow machine gets room
    assert len(bundle_text(shown.parts)) <= 8000


def site_notes_of(path: Path) -> str:
    cfg = parse_config({"site_notes": str(path)})
    return Collector(cfg, Store(":memory:")).site_notes()


def test_long_site_notes_are_cut_and_say_so(tmp_path: Path) -> None:
    notes = tmp_path / "notes.md"
    notes.write_text("a note\n" * 2000)
    text = site_notes_of(notes)
    assert text.startswith("[longer than 4 KiB: only the start is here]\na note\n")
    assert len(text) < 4200
    notes.write_text("a note\n")
    assert site_notes_of(notes) == "a note\n"


def test_site_notes_that_are_a_pipe_or_a_device_are_not_waited_for(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "pipe")
    assert site_notes_of(tmp_path / "pipe") == ""
    assert site_notes_of(Path("/dev/zero")) == ""


def test_the_config_check_says_when_site_notes_are_too_long(tmp_path: Path) -> None:
    notes = tmp_path / "notes.md"
    notes.write_text("a note\n" * 2000)
    [problem] = [
        p
        for p in check_references(parse_config({"site_notes": str(notes)}))
        if p.key == "site_notes"
    ]
    assert problem.level == "warning" and "larger than 4 KiB" in problem.text


async def test_the_evidence_says_how_the_values_went() -> None:
    cfg = parse_config({})
    store = Store(":memory:")
    now = utcnow()
    at = int(now.timestamp()) // 60 * 60
    store.add_samples([("memory", 60, at - n * 60, 415, 420) for n in range(1, 120)])
    failed = Signal(
        source="systemd",
        subject="app.service",
        status=SignalStatus.FAILING,
        message="failed",
        severity=Severity.MAJOR,
        ts=now,
    )
    [event] = Engine(store, cfg.notify_rules).process(failed)
    collector = Collector(
        cfg,
        store,
        journal=Journal(10),
        units=Units(),  # type: ignore[arg-type]
        history=History(cfg.history, store),
    )
    parts = await collector.collect(event.incident, now)
    assert "memory: 42 % 1 h ago, 42 % now (highest 42 %)" in parts["trend"]
    assert list(parts).index("trend") < list(parts).index("unit_logs")


async def test_the_other_problems_of_the_same_minutes_are_named(tmp_path: Path) -> None:
    store = Store(":memory:")
    at = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)

    def problem(n: int, minutes: float, severity: Severity = Severity.MAJOR) -> Incident:
        return store.create_incident(
            fingerprint=f"probe|s{n}",
            title=f"s{n}: password=hunter22 refused",
            severity=severity,
            opened_at=at + timedelta(minutes=minutes),
            key=f"probe:s{n}",
            subject=f"s{n}",
            message="refused",
            cause_marker=None,
            user_state=None,
        )

    mine = problem(0, 0)
    for n in range(1, 13):
        problem(n, n / 10)
    problem(13, -6)  # too long before
    problem(14, 1, Severity.INFO)
    collector = Collector(Config(server=ServerConfig(state_dir=tmp_path)), store)
    lines = collector._same_time(mine).split("\n")
    assert len(lines) == 10 and lines[-1] == "and 3 more" and lines[0].startswith("#2 ")
    assert "s1:" in lines[0] and "hunter22" not in "".join(lines)
