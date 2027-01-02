"""Your own checks (checks.py): the config, result files and values of exporters."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from monaitoring.config import ChecksConfig, parse_config
from monaitoring.detectors.checks import ChecksDetector
from monaitoring.models import Severity, SignalStatus
from monaitoring.promtext import FormatError, parse_selector, read_samples, select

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
    with pytest.raises(FormatError, match="not a number"):
        read_samples("tank_level_percent abc\n")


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
