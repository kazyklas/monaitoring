"""A backup that is watched by its newest file: the config, the looks and the judging."""

import asyncio
import os
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from monaitoring import jobfiles, joblooks
from monaitoring.config import Config
from monaitoring.jobfiles import Newest
from monaitoring.jobs import Jobs, Verdict
from monaitoring.models import SignalStatus
from monaitoring.references import check_references
from monaitoring.short_forms import written_bytes
from monaitoring.store import Store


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


FOLDER = "/srv/backup/phone"
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)


def _jobs(store: Store | None = None, **extra: object) -> Jobs:
    cfg = {"name": "phone", "files": FOLDER, "every": "1d", **extra}
    jobs = Jobs(store or Store(":memory:"), Config.model_validate({"jobs": [cfg]}), lambda: None)
    jobs.look(NOW)
    return jobs


def _look(jobs: Jobs, answer: Newest, now: datetime) -> None:
    jobs.file_started("phone", now)
    jobs.file_answer("phone", answer, now)


def _found(when: datetime, size: int) -> Newest:
    return Newest("found", mtime_ns=int(when.timestamp()) * 10**9, size=size)


def _verdict(jobs: Jobs, now: datetime) -> Verdict:
    return jobs.verdict(jobs.store.job("phone"), now)  # type: ignore[arg-type]


def test_a_new_file_is_a_good_run_and_counts_once() -> None:
    jobs = _jobs()
    when = NOW - 10 * MINUTE
    _look(jobs, _found(when, 2048), NOW)
    _look(jobs, _found(when, 2048), NOW + 5 * MINUTE)  # the same file again
    row = jobs.store.job("phone")
    assert row is not None and (row.last_result, row.last_success) == ("ok", when)
    assert len(jobs.store.job_runs("phone")) == 1
    assert _verdict(jobs, NOW + 5 * MINUTE).state == "ok"


def test_an_empty_newest_file_fails_only_when_the_next_look_finds_it_unchanged() -> None:
    jobs = _jobs()
    when = NOW - 10 * MINUTE
    _look(jobs, _found(when, 0), NOW)
    assert _verdict(jobs, NOW).state == "waiting"
    _look(jobs, _found(when, 0), NOW + 5 * MINUTE)
    verdict = _verdict(jobs, NOW + 5 * MINUTE)
    assert verdict.state == "failed"
    assert verdict.problem is not None
    assert verdict.problem.startswith("the newest file, from ")
    assert verdict.problem.endswith(", is empty. Look at the program that makes this backup.")


def test_a_file_smaller_than_min_size_says_both_sizes() -> None:
    jobs = _jobs(min_size="10M")
    when = NOW - 10 * MINUTE
    _look(jobs, _found(when, 1024**2), NOW)
    _look(jobs, _found(when, 1024**2), NOW + 5 * MINUTE)
    assert "has only 1 MiB, at least 10 MiB are expected" in str(
        _verdict(jobs, NOW + 5 * MINUTE).problem
    )


def test_a_file_still_being_written_counts_at_a_later_look() -> None:
    jobs = _jobs()
    when = NOW - timedelta(seconds=30)
    _look(jobs, _found(when, 2048), NOW)
    assert jobs.store.job_runs("phone") == []
    _look(jobs, _found(when, 2048), NOW + 5 * MINUTE)
    assert len(jobs.store.job_runs("phone")) == 1


def test_a_folder_that_is_missing_is_told_after_two_looks() -> None:
    jobs = _jobs()
    _look(jobs, Newest("missing", where=FOLDER), NOW)
    assert _verdict(jobs, NOW).state != "unreadable"
    _look(jobs, Newest("missing", where=FOLDER), NOW + 5 * MINUTE)
    verdict = _verdict(jobs, NOW + 5 * MINUTE)
    assert verdict.problem == f"cannot be checked: {FOLDER} does not exist. Is its disk mounted?"


def test_after_a_restart_nothing_is_said_until_the_first_look() -> None:
    store = Store(":memory:")
    jobs = _jobs(store)
    _look(jobs, _found(NOW - timedelta(days=3), 2048), NOW)  # the newest file is 3 days old
    later = NOW + timedelta(days=3)
    restarted = _jobs(store)
    row = store.job("phone")
    assert row is not None and restarted.signal(row, later) is None
    _look(restarted, Newest("none"), later)
    verdict = _verdict(restarted, later)
    assert verdict.state == "late" and verdict.problem is not None
    assert verdict.problem.startswith(f"no new file in {FOLDER} since")


def test_a_clock_that_was_set_back_looks_at_once() -> None:
    jobs = _jobs()
    _look(jobs, Newest("none"), NOW)
    state = jobs.looks["phone"]
    state.next_look = NOW + timedelta(days=10)  # the clock was far ahead and is back now
    assert jobs.file_due("phone", NOW)


async def test_a_hanging_folder_does_not_hold_up_the_other_jobs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release, calls = threading.Event(), []

    def hang(pattern: str, now: datetime) -> Newest:
        calls.append(pattern)
        release.wait()
        return Newest("none")

    monkeypatch.setattr(joblooks, "newest", hang)
    monkeypatch.setattr(joblooks, "WAIT_S", 0.1)
    monkeypatch.setattr(joblooks, "LOOK_HANG_S", 0.5)
    config = Config.model_validate(
        {
            "jobs": [
                {"name": "disk", "files": FOLDER, "every": "1d"},
                {"name": "report", "every": "1h"},
            ]
        }
    )
    jobs = Jobs(Store(":memory:"), config, lambda: None)
    jobs.look(NOW)
    looks = joblooks.FileLooks(jobs)
    try:
        started = time.monotonic()
        await looks.run_due(NOW)
        assert time.monotonic() - started < 5  # the check does not wait for the disk
        signals = jobs.signals(NOW + timedelta(hours=3))
        assert [(s.subject, s.status) for s in signals] == [("report", SignalStatus.FAILING)]
        # Two looks that hang: "does not answer", and still one thread only.
        await asyncio.wait([looks._calls["disk"]], timeout=10)  # the look gives up
        await looks.run_due(NOW + 5 * MINUTE)
        await looks.run_due(NOW + 10 * MINUTE)
        await asyncio.wait([looks._calls["disk"]], timeout=10)  # the look gives up
        await looks.run_due(NOW + 15 * MINUTE)
        assert len(calls) == 1
        disk = jobs.store.job("disk")
        assert disk is not None
        verdict = jobs.verdict(disk, NOW + 15 * MINUTE)
        assert verdict.state == "unreadable"
        assert (
            verdict.problem
            == f"cannot be checked: {FOLDER} does not answer. Is its server or its disk on?"
        )
    finally:
        release.set()
        await looks.close()


def test_check_config_warns_about_a_folder_that_is_not_there(tmp_path: Path) -> None:
    config = Config.model_validate(
        {"jobs": [{"name": "phone", "files": f"{tmp_path}/disk/*/x.tar", "every": "1d"}]}
    )
    problems = check_references(config)
    found = [p for p in problems if p.key == "jobs[0].files"]
    assert [p.level for p in found] == ["warning"]
    assert found[0].text.startswith("this folder does not exist (yet)")


def test_a_title_stays_below_200_characters_with_a_long_path() -> None:
    long_folder = "/srv/" + "backup-" * 60
    jobs = _jobs(files=f"{long_folder}/*.gz")
    jobs.file_started("phone", NOW)
    jobs.file_answer("phone", Newest("unreadable", where=long_folder), NOW)
    jobs.file_started("phone", NOW + 5 * MINUTE)
    jobs.file_answer("phone", Newest("unreadable", where=long_folder), NOW + 5 * MINUTE)
    verdict = _verdict(jobs, NOW + 5 * MINUTE)
    assert verdict.problem is not None
    assert len("x" * 64 + ": " + verdict.problem) < 200
