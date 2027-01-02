"""Your own checks (checks.py): the config, result files and values of exporters."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import shutil
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from monaitoring.config import ChecksConfig, NotifyRules, parse_config
from monaitoring.detectors import checkfiles, programs
from monaitoring.detectors.checks import ChecksDetector
from monaitoring.engine import Engine
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.promtext import FormatError, parse_selector, read_samples, select
from monaitoring.references import check_references
from monaitoring.store import Store

WATCH = {
    "name": "water tank",
    "prometheus": "http://ntfy.test:9100/metrics",
    "metric": 'tank_level_percent{tank="roof"}',
}


def _watch(**extra: object) -> dict[str, object]:
    return {**WATCH, **extra}


def test_watch_reads_time_and_severity_defaults() -> None:
    config = parse_config({"checks": {"watch": [_watch(below=20, **{"for": "10m"})]}})
    entry = config.checks.watch[0]
    assert (entry.hold_s, entry.severity, entry.below) == (600, "major", 20)
    assert parse_config({}).checks == ChecksConfig()


def test_watch_needs_exactly_one_comparison() -> None:
    with pytest.raises(ValidationError, match="exactly one of above, below or equals"):
        ChecksConfig.model_validate({"watch": [_watch(below=20, above=30)]})


def test_watch_refuses_a_broken_metric_and_a_password() -> None:
    with pytest.raises(ValidationError, match="one metric with its labels"):
        ChecksConfig.model_validate({"watch": [_watch(metric="tank{level=20}", below=1)]})
    with pytest.raises(ValidationError, match="without a user name or password"):
        url = "http://user:secret@ntfy.test:9100/metrics"
        ChecksConfig.model_validate({"watch": [_watch(prometheus=url, below=1)]})


def test_names_are_one_short_line_and_unique() -> None:
    with pytest.raises(ValidationError, match="at most 80 characters"):
        ChecksConfig.model_validate({"watch": [_watch(name="x" * 81, below=1)]})
    with pytest.raises(ValidationError, match="control characters"):
        ChecksConfig.model_validate({"watch": [_watch(name="a\nb", below=1)]})
    with pytest.raises(ValidationError, match="duplicate check name"):
        ChecksConfig.model_validate({"watch": [_watch(below=1), _watch(below=2)]})


def test_dir_must_be_absolute() -> None:
    with pytest.raises(ValidationError, match="absolute path"):
        ChecksConfig.model_validate({"dir": "checks.d"})


PRINTER = {"name": "printer ink", "command": ["/usr/bin/true"], "every": "15m", "timeout": "30s"}


def test_commands_are_off_by_default_and_read_their_times() -> None:
    config = parse_config({"checks": {"commands": [PRINTER]}})
    entry = config.checks.commands[0]
    assert config.checks.allow_commands is False
    assert (entry.every_s, entry.timeout_s, entry.severity) == (900, 30, None)
    assert parse_config({}).checks == ChecksConfig()


def test_command_is_a_list_with_an_absolute_program() -> None:
    with pytest.raises(ValidationError, match="write a list: no shell is used"):
        ChecksConfig.model_validate({"commands": [{**PRINTER, "command": "true | cat"}]})
    with pytest.raises(ValidationError, match="absolute path"):
        ChecksConfig.model_validate({"commands": [{**PRINTER, "command": ["true"]}]})


def test_timeout_is_shorter_than_every_and_times_are_in_range() -> None:
    with pytest.raises(ValidationError, match="shorter than every"):
        ChecksConfig.model_validate({"commands": [{**PRINTER, "every": "2m", "timeout": "4m"}]})
    with pytest.raises(ValidationError, match="at least 60 seconds"):
        ChecksConfig.model_validate({"commands": [{**PRINTER, "every": "30s"}]})


def test_names_of_watch_and_commands_are_unique_together() -> None:
    with pytest.raises(ValidationError, match="duplicate check name"):
        ChecksConfig.model_validate(
            {"watch": [_watch(below=1)], "commands": [PRINTER | {"name": WATCH["name"]}]}
        )


def test_commands_without_allow_commands_are_a_warning() -> None:
    config = parse_config({"checks": {"commands": [PRINTER]}})
    found = check_references(config, files=False)
    assert [(p.level, p.key) for p in found if "allow_commands" in p.key] == [
        ("warning", "checks.allow_commands")
    ]


def test_selector_reads_name_and_labels() -> None:
    selector = parse_selector('tank_level_percent{tank="roof", zone="a\\"b"}')
    assert selector.name == "tank_level_percent"
    assert dict(selector.labels) == {"tank": "roof", "zone": 'a"b'}
    with pytest.raises(FormatError):
        parse_selector("tank{tank=roof}")


def test_page_values_nan_inf_and_labels_in_any_order() -> None:
    page = (
        "# HELP tank_level_percent level\n"
        "# TYPE tank_level_percent gauge\n"
        'tank_level_percent{zone="a", tank="roof"} 17.5 1700000000000\n'
        'tank_level_percent{tank="cellar"} NaN\n'
        'tank_level_percent{tank="pool"} +Inf\n'
    )
    samples = read_samples(page)
    roof = select(samples, parse_selector('tank_level_percent{tank="roof"}'))
    assert [s.value for s in roof] == [17.5]
    assert len(select(samples, parse_selector("tank_level_percent"))) == 3
    with pytest.raises(FormatError, match="no line of the page"):
        read_samples("tank_level_percent abc\n")


def test_odd_lines_are_skipped_and_the_others_are_read() -> None:
    page = (
        'tank_level_percent{tank="roof"} 17 # {trace_id="abc"} 17 1700000000\n'
        'tank_level_percent{tank="a"} 1.5 1700000000.5\n'
        'tank_level_percent{tank="b"}\t-Inf\n'
        'tank_level_percent{tank="c"} nan\n'
        "this line is odd\n"
    )
    samples = read_samples(page)
    assert [s.labels["tank"] for s in samples] == ["roof", "a", "b", "c"]
    assert (samples[0].value, samples[1].value, samples[2].value) == (17.0, 1.5, -math.inf)
    assert math.isnan(samples[3].value)


def test_an_empty_page_is_valid_and_a_page_of_no_samples_is_not() -> None:
    assert read_samples("# HELP x y\n\n") == []
    with pytest.raises(FormatError):
        read_samples("<html><body>Not found</body></html>\n")


# Result files (checkfiles.py, checks.py). The clock of the detector is fixed, the files
# get their modification time from it, so that no test waits for a real age.
NOW = 1_800_000_000.0


def _folder(tmp_path: Path, **watch: object) -> tuple[Path, ChecksDetector]:
    folder = tmp_path / "checks.d"
    folder.mkdir()
    config = ChecksConfig.model_validate({"dir": str(folder), "watch": [watch] if watch else []})
    return folder, ChecksDetector(config, tmp_path / "state", now=lambda: NOW)


def _write(folder: Path, file: str, doc: object, age_s: float = 0) -> Path:
    path = folder / file
    path.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    os.utime(path, (NOW - age_s, NOW - age_s))
    return path


async def test_result_file_says_ok_or_failing(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(
        folder,
        "tape.json",
        {
            "name": "tape drive",
            "status": "failing",
            "message": "needs cleaning",
            "severity": "minor",
            "valid_for": "2h",
        },
    )
    _write(folder, "pool.json", {"name": "pool", "status": "ok"})
    by_subject = {s.subject: s for s in await detector.check()}
    assert by_subject["tape drive"].status == SignalStatus.FAILING
    assert (by_subject["tape drive"].message, by_subject["tape drive"].severity) == (
        "needs cleaning",
        Severity.MINOR,
    )
    assert by_subject["pool"].status == SignalStatus.OK


async def test_old_result_is_no_result_failure(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "tape.json", {"name": "tape drive", "status": "ok", "valid_for": "2h"}, 3 * 3600)
    [signal] = [s for s in await detector.check() if s.subject == "tape drive"]
    assert (signal.status, signal.message.split(";")[0]) == (
        SignalStatus.FAILING,
        "no result for 3 h",
    )


async def test_broken_file_alarms_after_two_looks_and_never_shows_content(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "half.json", '{"name": "secret-pw-123", "stat')
    assert [s for s in await detector.check() if s.subject.startswith("file ")] == []
    [signal] = [s for s in await detector.check() if s.subject.startswith("file ")]
    assert (signal.subject, signal.severity) == ("file half.json", Severity.MINOR)
    assert "secret-pw-123" not in signal.message and "not valid JSON" in signal.message


async def test_unsafe_files_are_not_read(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "real.json", {"name": "real", "status": "ok"})
    os.symlink(folder / "real.json", folder / "link.json")
    _write(folder, "big.json", '{"name": "big", "message": "' + "x" * 70_000 + '"}')
    _write(folder, "open.json", {"name": "open", "status": "failing"})
    os.chmod(folder / "open.json", 0o666)
    await detector.check()
    reasons = {s.subject: s.message for s in await detector.check() if s.subject.startswith("file")}
    assert "link" in reasons["file link.json"] and "64 KiB" in reasons["file big.json"]
    assert "others can write it" in reasons["file open.json"]
    assert "open" not in {s.subject for s in await detector.check()}


async def test_each_broken_file_gets_the_advice_for_its_own_reason(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "real.json", {"name": "real", "status": "ok"})
    os.symlink(folder / "real.json", folder / "link.json")
    _write(folder, "open.json", {"name": "open", "status": "failing"})
    os.chmod(folder / "open.json", 0o666)
    _write(folder, "half.json", '{"name": "half", "stat')
    await detector.check()
    messages = {
        s.subject: s.message for s in await detector.check() if s.subject.startswith("file")
    }
    assert "write a real file" in messages["file link.json"]
    assert "chmod o-w" in messages["file open.json"]
    assert "new name, then move it" in messages["file half.json"]
    assert "new name" not in messages["file link.json"]


async def test_deleted_file_ends_without_recovered(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    path = _write(folder, "tape.json", {"name": "tape drive", "status": "failing", "message": "x"})
    await detector.check()
    path.unlink()
    signals = await detector.check()
    assert not any(s.subject == "tape drive" and s.status == SignalStatus.OK for s in signals)
    assert detector.not_watched("check:tape drive") is not None


async def test_before_first_look_nothing_is_ended(tmp_path: Path) -> None:
    _, detector = _folder(tmp_path)
    assert detector.not_watched("check:tape drive") is None


async def test_unreadable_folder_says_and_ends_nothing(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "tape.json", {"name": "tape drive", "status": "failing", "message": "x"})
    await detector.check()
    os.chmod(folder, 0o777)
    assert await detector.check() == []
    assert detector.not_watched("check:tape drive") is None
    os.chmod(folder, 0o755)


async def test_missing_folder_is_silence(tmp_path: Path) -> None:
    detector = ChecksDetector(ChecksConfig(dir=tmp_path / "none"), tmp_path, now=lambda: NOW)
    assert await detector.check() == []


async def test_config_name_wins_over_a_file(tmp_path: Path) -> None:
    folder, detector = _folder(
        tmp_path, name="tape drive", prometheus="http://ntfy.test/m", metric="x", below=1
    )
    _write(folder, "tape.json", {"name": "tape drive", "status": "failing", "message": "x"})
    assert [s for s in await detector.check() if s.subject == "tape drive"] == []


async def test_redaction_comes_before_the_cut(tmp_path: Path) -> None:
    folder = tmp_path / "checks.d"
    folder.mkdir()
    detector = ChecksDetector(
        ChecksConfig(dir=folder),
        tmp_path,
        redact=lambda t: t.replace("hunter2", "***"),
        now=lambda: NOW,
    )
    _write(folder, "pw.json", {"name": "pw", "status": "failing", "message": "login hunter2"})
    [signal] = [s for s in await detector.check() if s.subject == "pw"]
    assert "hunter2" not in signal.message and "login" in signal.message


async def test_a_look_reads_at_most_200_files(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    for number in range(201):
        _write(folder, f"c{number:03}.json", {"name": f"c{number:03}", "status": "ok"})
    subjects = {s.subject for s in await detector.check()}
    assert "c199" in subjects and "c200" not in subjects


# Exporters: a real small HTTP server answers the page (the fixture `exporter`).
class _Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/broken"):  # a second path of the same server, no answer
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.server.body.encode()  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def exporter() -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    server.body = 'tank_level_percent{tank="roof"} 17\n'  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _url(server: ThreadingHTTPServer) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}/metrics"


def _exporter_check(
    tmp_path: Path, url: str, times: list[float], hold: str = "2m"
) -> ChecksDetector:
    """A detector that watches `water tank` (below 20 for 2 min). `times[0]` is its clock."""
    config = ChecksConfig.model_validate(
        {
            "dir": str(tmp_path / "none"),
            "watch": [
                {
                    "name": "water tank",
                    "prometheus": url,
                    "metric": 'tank_level_percent{tank="roof"}',
                    "below": 20,
                    "for": hold,
                }
            ],
        }
    )
    return ChecksDetector(
        config, tmp_path, client=httpx.AsyncClient(), now=lambda: NOW, clock=lambda: times[0]
    )


def _tank(signals: list[Signal]) -> list[Signal]:
    return [s for s in signals if s.subject == "water tank"]


async def test_value_is_told_after_its_time_and_ends_after_its_time_in_range(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    times = [0.0]
    detector = _exporter_check(tmp_path, _url(exporter), times)
    assert _tank(await detector.check()) == []  # first look: the value is out of range
    times[0] = 120
    [told] = _tank(await detector.check())
    assert (told.status, told.message) == (
        SignalStatus.FAILING,
        "is 17, below 20 for 2 min; check the value at its source",
    )
    exporter.body = 'tank_level_percent{tank="roof"} 25\n'  # type: ignore[attr-defined]
    times[0] = 240
    assert (
        _tank(await detector.check())[0].status == SignalStatus.FAILING
    )  # not yet in range for 2 min
    times[0] = 360
    assert [s.status for s in _tank(await detector.check())] == [SignalStatus.OK]


async def test_short_dip_is_no_alarm(tmp_path: Path, exporter: ThreadingHTTPServer) -> None:
    times = [0.0]
    detector = _exporter_check(tmp_path, _url(exporter), times)
    await detector.check()
    exporter.body = 'tank_level_percent{tank="roof"} 25\n'  # type: ignore[attr-defined]
    times[0] = 60
    await detector.check()
    exporter.body = 'tank_level_percent{tank="roof"} 17\n'  # type: ignore[attr-defined]
    times[0] = 120
    assert all(s.status == SignalStatus.OK for s in _tank(await detector.check()))


async def test_after_a_start_a_good_value_is_not_recovered_at_once(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    exporter.body = 'tank_level_percent{tank="roof"} 25\n'  # type: ignore[attr-defined]
    times = [0.0]
    detector = _exporter_check(tmp_path, _url(exporter), times)
    assert _tank(await detector.check()) == []
    times[0] = 120
    assert [s.status for s in _tank(await detector.check())] == [SignalStatus.OK]


async def test_address_that_does_not_answer_is_one_incident(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    url = _url(exporter)
    exporter.shutdown()
    exporter.server_close()
    times = [0.0]
    detector = _exporter_check(tmp_path, url, times)
    seen: list[Signal] = []
    for look in range(3):
        times[0] = 60.0 * look
        seen = await detector.check()
    assert _tank(seen) == []  # the checks of the address say nothing meanwhile
    assert detector.down_subjects == [f"exporter 127.0.0.1:{exporter.server_address[1]}"]
    [down] = [
        s for s in seen if s.subject.startswith("exporter ") and s.status == SignalStatus.FAILING
    ]
    port = exporter.server_address[1]
    assert (down.subject, down.status) == (f"exporter 127.0.0.1:{port}", SignalStatus.FAILING)


async def test_several_matches_are_a_problem_after_three_looks(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    exporter.body = (  # type: ignore[attr-defined]
        'tank_level_percent{tank="roof", zone="a"} 17\n'
        'tank_level_percent{tank="roof", zone="b"} 17\n'
    )
    times = [0.0]
    detector = _exporter_check(tmp_path, _url(exporter), times)
    for look in range(2):
        times[0] = 60.0 * look
        assert _tank(await detector.check()) == []
    times[0] = 120
    [problem] = _tank(await detector.check())
    assert (problem.status, problem.message) == (
        SignalStatus.FAILING,
        "matches 2 values, write more labels",
    )


class _Open:
    """The open problems of the store, as far as the check uses them."""

    def __init__(self, keys: list[str]) -> None:
        self.keys = keys

    def active_failing_keys(self, prefix: str) -> list[tuple[int, str, str]]:
        return [(n, key, key.removeprefix("check:")) for n, key in enumerate(self.keys, 1)]


async def test_gone_file_is_closed_without_recovered_also_after_a_start(tmp_path: Path) -> None:
    folder = tmp_path / "checks.d"
    folder.mkdir()
    closed: list[tuple[int, str, str, str]] = []
    store = _Open(["check:tape drive"])
    config = ChecksConfig(dir=folder)
    detector = ChecksDetector(
        config,
        tmp_path,
        now=lambda: NOW,
        store=store,  # type: ignore[arg-type]
        close=lambda *args: closed.append(args),
    )
    assert await detector.check() == []  # the first look after a start closes what is gone
    assert [c[1] for c in closed] == ["check:tape drive"] and "gone" in closed[0][3]


def test_a_folder_of_results_that_is_not_there_yet_is_a_hint(tmp_path: Path) -> None:
    config = parse_config({"checks": {"dir": str(tmp_path / "not-yet")}})
    levels = [p.level for p in check_references(config) if p.key == "checks.dir"]
    assert levels == ["hint"]


async def test_recovered_after_five_minutes_even_with_a_long_for(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    times = [0.0]
    detector = _exporter_check(tmp_path, _url(exporter), times, hold="1d")
    await detector.check()
    times[0] = 86400  # a day later the value is still out of range: failing
    assert _tank(await detector.check())[0].status == SignalStatus.FAILING
    exporter.body = 'tank_level_percent{tank="roof"} 25\n'  # type: ignore[attr-defined]
    times[0] = 86460
    await detector.check()
    times[0] = 86460 + 300  # in range for 5 minutes: recovered, not a day later
    assert [s.status for s in _tank(await detector.check())] == [SignalStatus.OK]


async def test_each_address_is_its_own_problem_and_the_path_stays_out(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    # Two addresses on one host:port: the first answers, the second does not answer.
    config = ChecksConfig.model_validate(
        {
            "dir": str(tmp_path / "none"),
            "watch": [
                {
                    "name": "water tank",
                    "prometheus": _url(exporter),
                    "metric": 'tank_level_percent{tank="roof"}',
                    "below": 20,
                    "for": "1m",
                },
                {
                    "name": "pump",
                    "prometheus": _url(exporter).replace("/metrics", "/broken"),
                    "metric": "pump_on",
                    "below": 1,
                    "for": "1m",
                },
            ],
        }
    )
    times = [0.0]
    detector = ChecksDetector(
        config, tmp_path, client=httpx.AsyncClient(), now=lambda: NOW, clock=lambda: times[0]
    )
    seen: list[Signal] = []
    for look in range(3):
        times[0] = 60.0 * look
        seen = await detector.check()
    assert [s for s in seen if s.subject == "water tank"][0].status == SignalStatus.FAILING
    [down] = [
        s for s in seen if s.subject.startswith("exporter ") and s.status == SignalStatus.FAILING
    ]
    port = exporter.server_address[1]
    assert down.subject == f"exporter 127.0.0.1:{port} (2)"
    healthy = [s.status for s in seen if s.subject == f"exporter 127.0.0.1:{port}"]
    assert healthy == [SignalStatus.OK]  # the other path of the same host still answers
    assert "broken" not in down.subject + down.message


def test_a_name_of_the_detectors_own_problems_is_refused_in_config() -> None:
    with pytest.raises(ValidationError, match="cannot start with"):
        ChecksConfig.model_validate({"watch": [_watch(name="exporter 10.0.0.1:9", below=1)]})


async def test_a_result_file_with_such_a_name_is_broken(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "x.json", {"name": "file x.json", "status": "ok"})
    await detector.check()
    [signal] = [s for s in await detector.check() if s.subject == "file x.json"]
    assert (signal.status, signal.severity) == (SignalStatus.FAILING, Severity.MINOR)
    assert "starts with" in signal.message


async def test_a_second_file_with_the_same_name_is_broken_after_two_looks(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    _write(folder, "a.json", {"name": "tape drive", "status": "ok"})
    _write(folder, "b.json", {"name": "tape drive", "status": "failing", "message": "x"})
    assert not any(s.subject == "file b.json" for s in await detector.check())
    [signal] = [s for s in await detector.check() if s.subject == "file b.json"]
    assert "name of another check" in signal.message


def test_an_unreadable_folder_says_why(tmp_path: Path) -> None:
    folder = tmp_path / "open"
    folder.mkdir()
    os.chmod(folder, 0o777)
    assert checkfiles.look(folder, NOW, str).reason == checkfiles.OTHERS_WRITE
    os.chmod(folder, 0o755)


async def test_a_changing_message_is_one_incident_and_one_notification(tmp_path: Path) -> None:
    folder, detector = _folder(tmp_path)
    engine = Engine(Store(tmp_path / "monaitoring.db"), NotifyRules())
    pushed: list[str] = []
    for text in ("read error 1", "read error 2", "read error 3"):
        _write(folder, "tape.json", {"name": "tape drive", "status": "failing", "message": text})
        for signal in await detector.check():
            if signal.subject == "tape drive":
                pushed += [event.kind.value for event in engine.process(signal) if event.notify]
    assert len(engine.store.list_incidents()) == 1
    assert len(pushed) == 1


# "What is watched" (coverage.py): the real Monitor, as in test_coverage.py.
from .test_coverage import by_id, check_all, make_config, watching  # noqa: E402


async def test_area_says_why_the_folder_cannot_be_read(tmp_path: Path) -> None:
    folder = tmp_path / "checks.d"
    folder.mkdir()
    os.chmod(folder, 0o777)
    async with watching(make_config(tmp_path)) as monitor:
        await check_all(monitor)
        area = by_id(monitor)["checks"]
    os.chmod(folder, 0o755)
    assert (area.state, "others can write" in area.reason) == ("no_access", True)


async def test_area_says_no_results_yet_without_a_folder(tmp_path: Path) -> None:
    async with watching(make_config(tmp_path)) as monitor:
        await check_all(monitor)
        area = by_id(monitor)["checks"]
    assert (area.state, area.reason) == ("unset", "No results yet.")


async def test_area_counts_the_broken_files(tmp_path: Path) -> None:
    folder = tmp_path / "checks.d"
    folder.mkdir()
    _write(folder, "ok.json", {"name": "pool", "status": "ok"})
    _write(folder, "half.json", '{"name": ')
    async with watching(make_config(tmp_path)) as monitor:
        await check_all(monitor)
        await check_all(monitor)  # a broken file is told after two looks
        area = by_id(monitor)["checks"]
    assert (area.state, area.reason) == ("failing", "1 result file cannot be read.")


async def test_evidence_of_a_check_has_its_message_age_limit_and_value(
    tmp_path: Path, exporter: ThreadingHTTPServer
) -> None:
    from monaitoring.evidence import Collector
    from monaitoring.models import utcnow

    from .test_evidence import Journal, Units

    folder, detector = _folder(tmp_path)
    _write(
        folder,
        "tape.json",
        {"name": "tape drive", "status": "failing", "message": "needs cleaning", "valid_for": "2h"},
    )
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    for signal in await detector.check():
        if signal.subject == "tape drive":
            [event] = engine.process(signal)
    collector = Collector(
        parse_config({}),
        store,
        journal=Journal(10),  # type: ignore[arg-type]
        units=Units(),
        checks=lambda: detector,
    )  # type: ignore[arg-type]
    parts = await collector.collect(event.incident, utcnow())
    assert "needs cleaning" in parts["own_check"] and "valid for 2 h" in parts["own_check"]


async def test_the_token_of_an_exporter_address_is_in_no_log_incident_or_evidence(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    from monaitoring.evidence import Collector
    from monaitoring.models import utcnow

    from .test_evidence import Journal, Units

    token = "TOKEN" + "x" * 20
    config = ChecksConfig.model_validate(
        {
            "dir": str(tmp_path / "none"),
            "watch": [
                {
                    "name": "water tank",
                    "prometheus": f"http://127.0.0.1:9/metrics?token={token}",
                    "metric": "tank",
                    "below": 1,
                }
            ],
        }
    )
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    detector = ChecksDetector(
        config,
        tmp_path,
        client=httpx.AsyncClient(),
        now=lambda: NOW,
        clock=lambda: 0.0,
        store=store,
    )
    seen: list[Signal] = []
    with caplog.at_level(logging.DEBUG):
        for _ in range(3):
            seen = await detector.check()
    [down] = [s for s in seen if s.status == SignalStatus.FAILING]
    [event] = engine.process(down)
    collector = Collector(
        parse_config({}),
        store,
        journal=Journal(10),  # type: ignore[arg-type]
        units=Units(),
        checks=lambda: detector,
    )  # type: ignore[arg-type]
    parts = await collector.collect(event.incident, utcnow())
    texts = [caplog.text, str(seen), str(store.list_incidents()), " ".join(parts.values())]
    assert not any(token in text for text in texts)


# -- programs (detectors/programs.py): real small scripts, no shell in monaitoring -----------


def _script(path: Path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return str(path)


def _alive(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0]
    except (OSError, IndexError):
        return False
    return state != "Z"  # a zombie has ended


async def _ends(pid: int) -> bool:
    """A killed process needs a moment until it is gone, longer on a busy computer."""
    for _ in range(500):
        if not _alive(pid):
            return True
        await asyncio.sleep(0.01)
    return False


async def test_a_program_gets_an_empty_environment(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("MONITOR_TEST_SECRET", "s3cret-value")
    script = _script(tmp_path / "env.sh", "env | tr '\\n' ' '")
    run = await programs.run_program([script], timeout_s=10, home=tmp_path / "home")
    assert run.code == 0
    assert "MONITOR_TEST_SECRET" not in run.line and "s3cret" not in run.line
    assert f"HOME={tmp_path / 'home'} " in run.line + " " and "PATH=/usr/bin:/bin" in run.line


async def test_a_program_that_ignores_sigterm_is_killed_with_its_children(
    tmp_path: Path,
) -> None:
    pids = tmp_path / "pids"
    body = f"trap '' TERM\nsleep 60 &\necho $$ $! > {pids}\nwait"
    script = _script(tmp_path / "stuck.sh", body)
    run = await programs.run_program([script], timeout_s=0.5, home=tmp_path / "home")
    assert (run.code, run.reason) == (None, "timed out after 0.5 s")
    leader, child = (int(x) for x in pids.read_text().split())
    assert await _ends(leader) and not _alive(child)


async def test_output_is_cut_to_4_kb_and_the_rest_is_read_away(tmp_path: Path) -> None:
    script = _script(tmp_path / "long.sh", "head -c 1000000 /dev/zero | tr '\\0' a; echo")
    run = await programs.run_program([script], timeout_s=10, home=tmp_path / "home")
    assert (run.code, len(run.line)) == (0, programs.OUT_BYTES)


async def test_endless_output_does_not_block_the_monitor(tmp_path: Path) -> None:
    script = _script(tmp_path / "yes.sh", "yes endless")
    run = await programs.run_program([script], timeout_s=0.5, home=tmp_path / "home")
    assert (run.code, run.reason) == (None, "timed out after 0.5 s")


async def test_closed_stdout_is_an_empty_answer_with_the_exit_code(tmp_path: Path) -> None:
    script = _script(tmp_path / "closed.sh", "exec 1>&-\nexit 2")
    run = await programs.run_program([script], timeout_s=10, home=tmp_path / "home")
    assert (run.code, run.line, run.reason) == (2, "", "")


async def test_arguments_and_shell_characters_arrive_as_they_are(tmp_path: Path) -> None:
    script = _script(tmp_path / "args.sh", "printf '%s|' \"$@\"")
    argv = [script, "a;b", "$HOME", "`id`", "x y"]
    run = await programs.run_program(argv, timeout_s=10, home=tmp_path / "home")
    assert run.line == "a;b|$HOME|`id`|x y|"


async def test_exit_codes_signals_and_a_program_that_cannot_start(tmp_path: Path) -> None:
    script = _script(tmp_path / "three.sh", "echo fine\nexit 3")
    assert (await programs.run_program([script], timeout_s=10, home=tmp_path)).code == 3
    killed = _script(tmp_path / "kill.sh", "kill -9 $$")
    run = await programs.run_program([killed], timeout_s=10, home=tmp_path)
    assert (run.code, run.reason) == (None, "stopped by signal 9")
    gone = await programs.run_program([str(tmp_path / "missing")], timeout_s=10, home=tmp_path)
    assert (gone.code, gone.reason.startswith("cannot start")) == (None, True)


def test_a_program_in_a_folder_anyone_can_write_is_not_started(tmp_path: Path) -> None:
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    script = _script(folder / "check.sh", "exit 0")
    # The owners of the folders above are taken as trusted: only the mode is tested here.
    owners = frozenset(os.stat(p).st_uid for p in [Path("/"), Path("/tmp"), tmp_path, folder])
    reason = programs.why_not_trusted(script, owners)
    assert reason is not None and "writable by a group or by others" in reason
    assert "check.sh" in reason and str(tmp_path) not in reason  # the name only, not the folder


def test_a_link_in_a_folder_anyone_can_write_is_not_started(tmp_path: Path) -> None:
    """Who can write to the folder of the link could make it lead to another program."""
    system = os.path.realpath(shutil.which("sh") or "/bin/sh")
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    (folder / "link").symlink_to(system)
    places = [Path(system), *Path(system).parents, *(folder / "link").parents]
    owners = frozenset(os.stat(p).st_uid for p in places)
    reason = programs.why_not_trusted(str(folder / "link"), owners)
    assert reason is not None and "writable by a group or by others" in reason


async def test_a_program_runs_with_low_priority_and_keeps_its_name(tmp_path: Path) -> None:
    script = _script(tmp_path / "nice.sh", "sleep 0.3\nexec cut -d' ' -f19 /proc/$$/stat")
    run = await programs.run_program([script], timeout_s=10, home=tmp_path / "home")
    assert int(run.line) >= 10
    (tmp_path / "sh-link").symlink_to(shutil.which("sh") or "/bin/sh")
    argv = [str(tmp_path / "sh-link"), "-c", "echo $0"]  # busybox and the like look at the name
    run = await programs.run_program(argv, timeout_s=10, home=tmp_path / "home")
    assert run.line.endswith("sh-link")


def test_a_program_of_another_owner_is_not_started(tmp_path: Path) -> None:
    script = _script(tmp_path / "check.sh", "exit 0")
    reason = programs.why_not_trusted(script, frozenset({4242}))  # not us, not root
    assert reason is not None and "not owned by root or by monaitoring" in reason


def test_a_system_program_is_started() -> None:
    # A folder under /tmp is writable for others, so the trust test uses a system program.
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("no sh on this computer")
    if os.stat(os.path.realpath(sh)).st_uid not in (0, os.geteuid()):
        pytest.skip("the files of this computer are not owned by root (a user namespace)")
    assert programs.why_not_trusted(sh) is None


def test_a_folder_is_not_a_program(tmp_path: Path) -> None:
    reason = programs.why_not_trusted(str(tmp_path))
    assert reason is not None and "not a regular file" in reason


# -- results of programs as signals (checks.py) ----------------------------------------------


@pytest.fixture
def trusted(monkeypatch: Any) -> None:
    """Under /tmp every folder is writable for others, so the trust test would refuse every
    script here. The test of the trust test is in test_a_program_in_a_folder_anyone_can_write."""
    monkeypatch.setattr("monaitoring.detectors.checks.why_not_trusted", lambda program: None)


def _detector(
    tmp_path: Path, *commands: dict[str, Any], allow: bool = True, redact: Any = str
) -> tuple[ChecksDetector, list[float]]:
    """A detector whose clock the test moves: `box[0]` is the monotonic time."""
    box = [1000.0]
    config = ChecksConfig.model_validate(
        {"dir": str(tmp_path / "checks.d"), "allow_commands": allow, "commands": list(commands)}
    )
    detector = ChecksDetector(
        config, tmp_path / "state", now=lambda: NOW, clock=lambda: box[0], redact=redact
    )
    return detector, box


async def _cycle(detector: ChecksDetector, box: list[float]) -> list[Signal]:
    """One run of every due program: started, waited for, and told by the next look."""
    box[0] += 61  # every program is due; a run takes less than a minute
    await detector.check()
    tasks = [p.task for p in detector._program.values() if p.task is not None]
    if tasks:
        await asyncio.wait(tasks, timeout=20)
    return await detector.check()


def _command(name: str, script: str, **extra: Any) -> dict[str, Any]:
    return {"name": name, "command": [script], "every": "1m", "timeout": "10s", **extra}


async def test_a_program_is_told_after_two_failing_runs_and_ends_with_exit_0(
    tmp_path: Path, trusted: None
) -> None:
    mode = tmp_path / "mode"
    mode.write_text("1")
    script = _script(tmp_path / "tank.sh", f'echo "tank low | level=3"\nexit "$(cat {mode})"')
    detector, box = _detector(tmp_path, _command("tank", script))
    assert await _cycle(detector, box) == []  # the first failing run is not told
    [failing] = await _cycle(detector, box)
    assert (failing.subject, failing.status, failing.severity, failing.message) == (
        "tank",
        SignalStatus.FAILING,
        Severity.MINOR,
        "tank low",
    )
    assert "exit code 1" in detector.evidence_for("tank")  # the exit code, never the arguments
    mode.write_text("0")
    assert ("tank", SignalStatus.OK) in [(s.subject, s.status) for s in await _cycle(detector, box)]


async def test_exit_2_is_critical_unless_the_severity_says_otherwise(
    tmp_path: Path, trusted: None
) -> None:
    script = _script(tmp_path / "ink.sh", "echo 'ink empty'\nexit 2")
    detector, box = _detector(
        tmp_path, _command("ink", script), _command("toner", script, severity="minor")
    )
    await _cycle(detector, box)
    told = {s.subject: s.severity for s in await _cycle(detector, box)}
    assert told == {"ink": Severity.CRITICAL, "toner": Severity.MINOR}


async def test_a_run_without_an_answer_is_an_incident_after_three_and_ends_with_0(
    tmp_path: Path, trusted: None
) -> None:
    mode = tmp_path / "mode"
    mode.write_text("3")
    script = _script(tmp_path / "odd.sh", f'exit "$(cat {mode})"')
    detector, box = _detector(tmp_path, _command("odd", script))
    for _ in range(2):
        assert await _cycle(detector, box) == []  # neither ok nor failing, not "Recovered"
    [told] = await _cycle(detector, box)
    assert (told.subject, told.severity) == ("program odd", Severity.MINOR)
    assert told.message == "gives no answer: exit code 3. Run the program by hand to see why."
    mode.write_text("0")
    assert [s.subject for s in await _cycle(detector, box)] == ["program odd", "odd"]


async def test_a_program_that_times_out_gives_no_answer_and_its_group_is_gone(
    tmp_path: Path, trusted: None
) -> None:
    pids = tmp_path / "pids"
    script = _script(tmp_path / "hang.sh", f"trap '' TERM\nsleep 60 &\necho $! > {pids}\nwait")
    detector, box = _detector(tmp_path, _command("hang", script, timeout="1s", every="1m"))
    await _cycle(detector, box)
    child = int(pids.read_text())
    assert await _ends(child)
    assert detector._value_notes["program hang"].startswith("no answer (timed out after 1 s)")


async def test_the_message_is_the_first_line_without_the_numbers_and_is_redacted(
    tmp_path: Path, trusted: None
) -> None:
    script = _script(
        tmp_path / "msg.sh", "echo 'pump: token=TOKEN-1234567 fault | ops=9'\necho more\nexit 1"
    )
    redact = lambda text: text.replace("TOKEN-1234567", "[hidden]")  # noqa: E731
    detector, box = _detector(tmp_path, _command("pump", script), redact=redact)
    await _cycle(detector, box)
    [told] = await _cycle(detector, box)
    assert told.message == "pump: token=[hidden] fault"


async def test_a_untrusted_program_is_an_incident_and_is_never_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    folder = tmp_path / "open"
    folder.mkdir()
    folder.chmod(0o777)
    script = _script(folder / "bad.sh", f"touch {marker}")
    detector, box = _detector(tmp_path, _command("bad", script))
    box[0] += 61
    [told] = await detector.check()  # the rights are looked at at the start, not later
    assert (told.subject, told.severity) == ("bad", Severity.MINOR)
    assert told.message.startswith("is not started: bad.sh:")  # the reason is the rights test
    assert not marker.exists()


async def test_nothing_starts_while_allow_commands_is_off(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, trusted: None
) -> None:
    marker = tmp_path / "ran"
    script = _script(tmp_path / "off.sh", f"touch {marker}")
    detector, box = _detector(tmp_path, _command("off", script), allow=False)
    caplog.set_level(logging.WARNING)
    assert await _cycle(detector, box) == []
    assert await _cycle(detector, box) == []
    assert not marker.exists()
    assert caplog.text.count("allow_commands is false") == 1
    assert detector.not_watched("check:off") is None  # listed, so not gone


async def test_a_stop_ends_a_program_that_hangs_and_starts_at_most_three(
    tmp_path: Path, trusted: None
) -> None:
    pids = tmp_path / "pids"
    body = f"trap '' TERM\nsleep 60 &\necho $! >> {pids}\nwait"
    script = _script(tmp_path / "hang.sh", body)
    commands = [_command(f"hang{i}", script, timeout="30s") for i in range(4)]
    detector, box = _detector(tmp_path, *commands)
    box[0] += 61
    await detector.check()
    assert sum(p.task is not None for p in detector._program.values()) == 3
    for _ in range(400):  # the three scripts have started when each has written its pid
        if pids.exists() and len(pids.read_text().split()) == 3:
            break
        await asyncio.sleep(0.05)
    started = time.monotonic()
    await detector.stop_programs()
    assert time.monotonic() - started < 10
    for pid in (int(x) for x in pids.read_text().split()):
        assert await _ends(pid)


async def test_a_program_runs_on_every_look_even_when_the_look_is_a_little_early(
    tmp_path: Path, trusted: None
) -> None:
    marker = tmp_path / "runs"
    script = _script(tmp_path / "count.sh", f"echo run >> {marker}")
    detector, box = _detector(tmp_path, _command("count", script, every="1m"))
    for _ in range(3):
        box[0] += 60 - 0.5  # the look comes half a second before the period ends
        await detector.check()
        await asyncio.wait([p.task for p in detector._program.values() if p.task], timeout=20)
        await detector.check()
    assert marker.read_text().count("run") == 3


async def test_four_programs_due_at_once_take_turns_and_none_waits_for_ever(
    tmp_path: Path, trusted: None
) -> None:
    commands = []
    for i in range(4):
        script = _script(tmp_path / f"p{i}.sh", f"echo run >> {tmp_path / f'p{i}'}")
        commands.append(_command(f"p{i}", script, every="1m"))
    detector, box = _detector(tmp_path, *commands)
    for _ in range(3):  # every look, all four are due; at most three start at a time
        box[0] += 61
        await detector.check()
        assert sum(p.task is not None for p in detector._program.values()) <= 3
        await asyncio.wait([p.task for p in detector._program.values() if p.task], timeout=20)
    await detector.check()
    assert all((tmp_path / f"p{i}").exists() for i in range(4))


def test_only_the_config_file_can_start_a_program() -> None:
    """No route, tool or stored value reaches the code that starts a program: only the
    detector that reads `checks.commands` from the config file imports the runner."""
    import monaitoring

    root = Path(monaitoring.__file__).parent
    imports_runner = re.compile(r"from \.+(detectors\.)?programs import|detectors\.programs")
    users = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*.py")
        if imports_runner.search(path.read_text())
    }
    assert users == {"detectors/checks.py"}
