"""A backup that is watched by its newest file: the config, the looks and the judging."""

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from monaitoring import jobfiles
from monaitoring.config import Config
from monaitoring.short_forms import written_bytes


def test_sizes_are_read_with_1024() -> None:
    assert written_bytes("500K") == 500 * 1024
    assert written_bytes("10MB") == written_bytes("10MiB") == 10 * 1024**2
    assert written_bytes("1.5G") == 1536 * 1024**2
    assert written_bytes("4096") == 4096
    assert written_bytes("10 parsecs") == "10 parsecs"  # left for the error message


def test_files_needs_every() -> None:
    with pytest.raises(ValidationError, match="needs every"):
        Config.model_validate({"jobs": [{"name": "phone", "files": "/srv/backup/phone"}]})


def test_files_cannot_have_a_token() -> None:
    job = {"name": "phone", "files": "/srv/backup/phone", "every": "1d", "token": "t" * 20}
    with pytest.raises(ValidationError, match="cannot be used with token"):
        Config.model_validate({"jobs": [job]})


def test_files_is_an_absolute_path_without_double_star() -> None:
    with pytest.raises(ValidationError, match="absolute path"):
        Config.model_validate({"jobs": [{"name": "a", "files": "srv/x", "every": "1d"}]})
    with pytest.raises(ValidationError, match="no \\*\\*"):
        Config.model_validate({"jobs": [{"name": "a", "files": "/srv/**", "every": "1d"}]})


def test_min_size_needs_files_and_reads_a_size() -> None:
    with pytest.raises(ValidationError, match="min_size needs files"):
        Config.model_validate({"jobs": [{"name": "a", "every": "1d", "min_size": "10M"}]})
    job = {"name": "db", "files": "/srv/db/*.gz", "every": "1d", "min_size": "10M"}
    assert Config.model_validate({"jobs": [job]}).jobs[0].min_size == 10 * 1024**2


T = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)


def _file(path: Path, size: int, ago_s: float) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    os.utime(path, (T.timestamp() - ago_s, T.timestamp() - ago_s))
    return path


def test_newest_file_leaves_out_dot_names_unfinished_copies_and_the_future(tmp_path: Path) -> None:
    folder = tmp_path / "phone"
    _file(folder / "old.jpg", 10, 10 * 86400)
    new = _file(folder / "new.jpg", 20, 3600)
    _file(folder / ".hidden", 30, 60)
    _file(folder / "big.jpg.part", 30, 60)
    _file(folder / "later.jpg", 30, -3600)  # an hour in the future: a clock that jumped
    found = jobfiles.newest(str(folder), T)
    assert (found.kind, found.mtime_ns, found.size) == ("found", new.stat().st_mtime_ns, 20)


def test_pattern_follows_links_and_never_matches_a_dot_folder(tmp_path: Path) -> None:
    _file(tmp_path / "2026" / "12" / "a.gz", 5, 86400)
    _file(tmp_path / ".2027" / "1" / "b.gz", 5, 60)  # a wildcard does not match a dot
    (tmp_path / "latest").symlink_to(tmp_path / "2026" / "12" / "a.gz")
    pattern = f"{tmp_path}/*/*/*.gz"
    found = jobfiles.newest(pattern, T)
    assert found.kind == "found" and found.size == 5
    assert found.mtime_ns == (tmp_path / "2026" / "12" / "a.gz").stat().st_mtime_ns
    assert jobfiles.newest(f"{tmp_path}/latest", T).kind == "found"


def test_a_folder_of_runs_counts_as_a_folder_without_size(tmp_path: Path) -> None:
    (tmp_path / "run-1").mkdir()
    os.utime(tmp_path / "run-1", (T.timestamp() - 60, T.timestamp() - 60))
    found = jobfiles.newest(f"{tmp_path}/run-*", T)
    assert (found.kind, found.size) == ("found", None)
    assert jobfiles.newest(f"{tmp_path}/none-*", T).kind == "none"


def test_a_missing_folder_is_told_with_its_path(tmp_path: Path) -> None:
    missing = tmp_path / "disk" / "phone"
    found = jobfiles.newest(str(missing), T)
    assert (found.kind, found.where) == ("missing", str(missing))
    found = jobfiles.newest(f"{tmp_path}/disk/*.gz", T)
    assert (found.kind, found.where) == ("missing", str(tmp_path / "disk"))


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")
def test_a_folder_that_cannot_be_read_is_told(tmp_path: Path) -> None:
    folder = _file(tmp_path / "phone" / "a.jpg", 5, 60).parent
    folder.chmod(0o000)
    try:
        found = jobfiles.newest(str(folder), T)
    finally:
        folder.chmod(0o755)
    assert (found.kind, found.where) == ("unreadable", str(folder))


def test_too_many_entries_stop_the_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for index in range(6):
        _file(tmp_path / f"f{index}.jpg", 1, 60)
    monkeypatch.setattr(jobfiles, "MAX_ENTRIES", 5)
    assert jobfiles.newest(str(tmp_path), T).kind == "too_many"
