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

from .conftest import live_server, raw_client

T = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
FOLDER = "/srv/backup/phone"
NOW = T
MINUTE = timedelta(minutes=1)


def test_sizes_are_read_with_1024() -> None:
    assert written_bytes("500K") == 500 * 1024
    assert written_bytes("10MB") == written_bytes("10MiB") == 10 * 1024**2
    assert written_bytes("1.5G") == 1536 * 1024**2
    assert written_bytes("4096") == 4096
    assert written_bytes("10 parsecs") == "10 parsecs"  # left for the error message


@pytest.mark.parametrize(
    ("job", "message"),
    [
        ({"name": "phone", "files": FOLDER}, "needs every"),
        ({"name": "phone", "files": FOLDER, "every": "1d", "token": "t" * 20}, "token"),
        ({"name": "a", "files": "srv/x", "every": "1d"}, "absolute path"),
        ({"name": "a", "files": "/srv/**", "every": "1d"}, "no \\*\\*"),
        ({"name": "a", "every": "1d", "min_size": "10M"}, "min_size needs files"),
    ],
)
def test_files_and_min_size_are_refused_when_wrong(job: dict[str, object], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Config.model_validate({"jobs": [job]})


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


def test_pattern_follows_links_and_dot_parts_match_dot_names_only_when_asked(
    tmp_path: Path,
) -> None:
    _file(tmp_path / "2026" / "12" / "a.gz", 5, 86400)
    _file(tmp_path / ".2027" / "1" / "b.gz", 5, 60)  # a wildcard does not match a dot
    _file(tmp_path / ".snapshots" / "x" / "c.gz", 7, 60)  # a part that begins with a dot does
    (tmp_path / "latest").symlink_to(tmp_path / "2026" / "12" / "a.gz")
    found = jobfiles.newest(f"{tmp_path}/*/*/*.gz", T)
    assert found.kind == "found" and found.size == 5
    assert found.mtime_ns == (tmp_path / "2026" / "12" / "a.gz").stat().st_mtime_ns
    assert jobfiles.newest(f"{tmp_path}/latest", T).kind == "found"
    assert jobfiles.newest(f"{tmp_path}/.snap*/x/*.gz", T).size == 7


def test_a_folder_of_runs_counts_as_a_folder_without_size(tmp_path: Path) -> None:
    (tmp_path / "run-1").mkdir()
    os.utime(tmp_path / "run-1", (T.timestamp() - 60, T.timestamp() - 60))
    found = jobfiles.newest(f"{tmp_path}/run-*", T)
    assert (found.kind, found.size) == ("found", None)
    assert jobfiles.newest(f"{tmp_path}/none-*", T).kind == "none"


def test_missing_is_told_only_before_the_first_wildcard(tmp_path: Path) -> None:
    missing = tmp_path / "disk" / "phone"
    found = jobfiles.newest(str(missing), T)
    assert (found.kind, found.where) == ("missing", str(missing))
    found = jobfiles.newest(f"{tmp_path}/disk/*.gz", T)
    assert (found.kind, found.where) == ("missing", str(tmp_path / "disk"))
    # After a wildcard a folder that is gone, a file in its place or a loop of links is
    # simply no match: a pattern never says "missing" there.
    _file(tmp_path / "b" / "README", 5, 60)
    _file(tmp_path / "b" / "two" / "x.txt", 5, 60)
    os.symlink(tmp_path / "b" / "loop", tmp_path / "b" / "loop")
    assert jobfiles.newest(f"{tmp_path}/b/*/dump", T).kind == "none"
    assert jobfiles.newest(f"{tmp_path}/b/*/db/*.sql", T).kind == "none"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every folder")
def test_a_folder_that_cannot_be_read_is_told(tmp_path: Path) -> None:
    folder = _file(tmp_path / "phone" / "a.jpg", 5, 60).parent
    folder.chmod(0o000)
    try:
        found = jobfiles.newest(str(folder), T)
    finally:
        folder.chmod(0o755)
    assert (found.kind, found.where) == ("unreadable", str(folder))


def test_lost_found_is_never_read_and_never_a_file(tmp_path: Path) -> None:
    (tmp_path / "lost+found").mkdir()
    (tmp_path / "lost+found").chmod(0o000)  # root only on a real disk: unreadable for us
    try:
        assert jobfiles.newest(str(tmp_path), T).kind == "none"
        assert jobfiles.newest(f"{tmp_path}/*/*", T).kind == "none"
    finally:
        (tmp_path / "lost+found").chmod(0o755)


def test_too_many_entries_stop_the_walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for index in range(6):
        _file(tmp_path / f"f{index}.jpg", 1, 60)
    monkeypatch.setattr(jobfiles, "MAX_ENTRIES", 5)
    assert jobfiles.newest(str(tmp_path), T).kind == "too_many"


def _jobs(store: Store | None = None, **extra: object) -> Jobs:
    cfg = {"name": "phone", "files": FOLDER, "every": "1d", **extra}
    jobs = Jobs(store or Store(":memory:"), Config.model_validate({"jobs": [cfg]}), lambda: None)
    jobs.look(NOW)
    return jobs


def _look(jobs: Jobs, answer: Newest | None, now: datetime) -> None:
    jobs.file_started("phone", now)
    jobs.file_answer("phone", answer, now)


def _found(when: datetime, size: int) -> Newest:
    return Newest("found", mtime_ns=int(when.timestamp()) * 10**9, size=size)


def _verdict(jobs: Jobs, now: datetime) -> Verdict:
    return jobs.verdict(jobs.store.job("phone"), now)  # type: ignore[arg-type]


def test_a_file_is_a_good_run_once_and_only_after_it_stopped_being_written() -> None:
    jobs = _jobs()
    when = NOW - timedelta(seconds=30)
    _look(jobs, _found(when, 2048), NOW)  # still being written: it counts at a later look
    assert jobs.store.job_runs("phone") == []
    _look(jobs, _found(when, 2048), NOW + 5 * MINUTE)
    _look(jobs, _found(when, 2048), NOW + 10 * MINUTE)  # the same file again
    row = jobs.store.job("phone")
    assert row is not None and (row.last_result, row.last_success) == ("ok", when)
    assert len(jobs.store.job_runs("phone")) == 1
    assert _verdict(jobs, NOW + 10 * MINUTE).state == "ok"


@pytest.mark.parametrize(
    ("size", "min_size", "said"),
    [
        (0, None, "is empty"),
        (1024**2, "10M", "has only 1 MiB, at least 10 MiB are expected"),
    ],
)
def test_an_empty_or_small_newest_file_fails_only_when_the_next_look_finds_it_unchanged(
    size: int, min_size: str | None, said: str
) -> None:
    jobs = _jobs(**({"min_size": min_size} if min_size else {}))
    when = NOW - 10 * MINUTE
    _look(jobs, _found(when, size), NOW)
    assert _verdict(jobs, NOW).state == "waiting"
    _look(jobs, _found(when, size), NOW + 5 * MINUTE)
    verdict = _verdict(jobs, NOW + 5 * MINUTE)
    assert verdict.state == "failed"
    assert verdict.problem is not None
    assert verdict.problem.startswith("the newest file, from ")
    assert verdict.problem.endswith(f", {said}. Look at the program that makes this backup.")


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        (Newest("missing", where=FOLDER), f"cannot be checked: {FOLDER} does not exist."),
        (
            Newest("unreadable", where="/srv/backup/phone"),
            "cannot be checked: monaitoring may not read /srv/backup/phone. "
            "Run: sudo setfacl -m u:monaitoring:rx /srv/backup/phone",
        ),
        (
            Newest("unreadable", where="/srv/" + "backup-" * 60),
            "cannot be checked: monaitoring may not read /srv/backup-backup-",
        ),
    ],
)
def test_cannot_be_checked_is_said_after_two_looks_and_stays_below_200(
    answer: Newest, problem: str
) -> None:
    jobs = _jobs()
    _look(jobs, answer, NOW)
    assert _verdict(jobs, NOW).state != "unreadable"
    _look(jobs, answer, NOW + 5 * MINUTE)
    verdict = _verdict(jobs, NOW + 5 * MINUTE)
    assert verdict.state == "unreadable" and verdict.problem is not None
    assert verdict.problem.startswith(problem)
    assert len("phone: " + verdict.problem) < 200


def test_a_look_that_could_not_look_says_nothing_and_an_internal_error_changes_nothing() -> None:
    jobs = _jobs()
    later = NOW + timedelta(days=3)  # past the deadline of a daily job
    _look(jobs, None, later)  # our own bug: not a look, so nothing is said
    assert not jobs.looks["phone"].looked
    assert _verdict(jobs, later).state == "waiting"
    _look(jobs, Newest("missing", where=FOLDER), later)  # one look that could not look
    row = jobs.store.job("phone")
    assert row is not None and jobs.signal(row, later) is None  # not "late", not "ok"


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


async def test_a_report_for_a_job_with_files_is_refused_and_the_job_stays(tmp_path: Path) -> None:
    config = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "jobs": [{"name": "phone", "files": FOLDER, "every": "1d"}],
        }
    )
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        hook = {"Authorization": f"Bearer {live.token('hook-token')}"}
        report = {"name": "phone", "event": "end", "run": "r1", "exit_code": 0, "every_s": 86400}
        refused = await c.post("/internal/job", json=report, headers=hook)
        assert refused.status_code == 409 and "watches its files" in refused.text
        jobs = await c.get("/api/jobs")
        assert jobs.json()[0]["by"] == "files" and jobs.json()[0]["runs"] == []
