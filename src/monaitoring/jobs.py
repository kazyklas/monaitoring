"""Jobs that are expected to report: backups, scripts, cron lines.

A job comes from `jobs:` in the config, or `monaitoring job` made it known. It reports its
start and end; this module keeps them and judges from them, and from the clock, whether the
job is in trouble: its last run failed, no run was good for `every + grace`, or a run takes
longer than `max_runtime`. The detector `jobs` asks every 30 s, and a report asks at once.

Time in which nobody could report (the computer off or asleep, monaitoring not running)
must not raise an alarm by itself: a deadline that falls into such a time moves once, to
its end + `every + grace`, until the next good run.

All times are UTC and all spans real: `every: 1d` is 24 hours.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from .config import MAX_JOBS, PING_TOKEN, Config, JobConfig
from .files import read_secret_file
from .jobfiles import Newest, root
from .models import Severity, Signal, SignalStatus
from .store import JobRow, Store

log = logging.getLogger(__name__)

SOURCE = "job"  # a signal's key is "job:<name>"
INTERVAL_S = 30.0
# Between two looks: longer than this and nobody could report meanwhile.
GAP_S = 300
SEEN_EVERY_S = 60  # how often the time of the last look is saved
CLOCK_SLACK = timedelta(seconds=60)
MIN_GRACE_S, MAX_DEFAULT_GRACE_S = 300, 12 * 3600
_SEEN, _GAP = "jobs_seen", "jobs_gap"  # in `meta`

# Jobs with `files:` (jobfiles.py). Looked at every tenth of `every`, but not more often than
# FILE_MIN_S (a look can wake a sleeping disk) nor less often than FILE_MAX_S.
FILE_MIN_S, FILE_MAX_S = 300, 6 * 3600
FILE_FAST_S = 300  # the next look after a look that failed, or while there is trouble
FILE_WRITING_S = 120  # a newer file may still be written: it counts at a later look
# Looks that could not look at all: two in a row are a problem to tell (`unreadable`).
_CANNOT = ("missing", "unreadable", "too_many", "hang")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

State = Literal["ok", "waiting", "running", "late", "overrun", "failed", "unreadable"]


class TooManyJobs(Exception):
    pass


@dataclass(frozen=True)
class Numbers:
    every_s: int | None
    grace_s: int | None
    max_runtime_s: int | None
    severity: Severity


@dataclass(frozen=True)
class Gap:
    start: datetime
    end: datetime
    off: bool  # the computer was booted in it


@dataclass(frozen=True)
class Verdict:
    state: State
    problem: str | None = None  # the message of the alarm
    # Nothing to say either way: a run is going on that may still end well.
    hold: bool = False
    next_due: datetime | None = None  # when the next good run is late


@dataclass
class FileState:
    """What the looks at the files of one job found, in memory: a restart starts again."""

    next_look: datetime | None = None  # None: look at once
    current: datetime | None = None  # when the look that is going on began
    answered: datetime | None = None  # when the last look that ended began
    looked: bool = False  # a look ended since the start: until then nothing is said
    kind: str = ""  # the kind of the last answer of jobfiles.newest
    where: str = ""  # the folder that could not be looked at
    failed: int = 0  # looks in a row that could not look
    writing: bool = False  # the newest file is younger than FILE_WRITING_S
    small: tuple[int, int | None] | None = None  # (mtime ns, size) of an empty or small newest file


class RunView(BaseModel):
    started_at: datetime | None
    ended_at: datetime | None
    duration_s: float | None
    exit_code: int | None
    result: str


class JobView(BaseModel):
    name: str
    source: Literal["config", "wrapper"]
    state: State
    every_s: int | None
    grace_s: int | None
    max_runtime_s: int | None
    severity: Severity
    known_at: datetime
    last_success: datetime | None
    last_failure: datetime | None
    last_exit: int | None
    last_duration_s: float | None
    running_since: datetime | None
    next_due: datetime | None
    runs: list[RunView]  # oldest first
    by: Literal["report", "files"] = "report"  # files: judged by the newest file


class JobOutput(BaseModel):
    """The output of the failed run, for the page of an incident."""

    name: str
    failed_at: datetime
    exit_code: int | None
    output: str


def default_grace(every_s: int) -> int:
    return max(MIN_GRACE_S, min(every_s // 4, MAX_DEFAULT_GRACE_S))


def deadline(row: JobRow, numbers: Numbers) -> datetime | None:
    """When the job is late if no run is good until then."""
    if numbers.every_s is None:
        return None
    grace = numbers.grace_s or default_grace(numbers.every_s)
    due = (row.last_success or row.known_at) + timedelta(seconds=numbers.every_s + grace)
    return max(due, row.moved_until) if row.moved_until else due


def _when(t: datetime, now: datetime) -> str:
    """In the local time of the server. No "2 days ago": the text is read later too."""
    then = t.astimezone()
    year = "" if then.year == now.astimezone().year else f" {then.year}"
    return f"{then.day} {then:%b}{year}, {then:%H:%M}"


def _bytes_text(size: int) -> str:
    """ "512 KiB", "1.2 MiB": the sizes of a message, with 1024."""
    for unit, name in ((1024**3, "GiB"), (1024**2, "MiB"), (1024, "KiB")):
        if size >= unit:
            return f"{f'{size / unit:.1f}'.removesuffix('.0')} {name}"
    return f"{size} bytes"


# A title is "name: message"; it stays below 200 characters.
TITLE_MAX = 199


def _middle(path: str, room: int) -> str:
    """`path` shortened in the middle to `room` characters (the start and the end stay)."""
    if len(path) <= room:
        return path
    if room <= 3:
        return path[:room]
    head = (room - 3) // 2
    tail = room - 3 - head
    return path[:head] + "..." + (path[-tail:] if tail else "")


def _fit(name: str, before: str, path: str, after: str) -> str:
    """`before`, the path, `after`. The path is shortened only when the title would be too
    long; a normal path is shown in full."""
    room = TITLE_MAX - len(name) - 2 - len(before) - len(after)
    return before + _middle(path, room) + after


def _cannot(name: str, state: FileState, pattern: str) -> str:
    where = state.where or root(pattern)
    if state.kind == "missing":
        return _fit(name, "cannot be checked: ", where, " does not exist. Is its disk mounted?")
    if state.kind == "unreadable":
        full = (
            f"cannot be checked: monaitoring may not read {where}. Run: "
            f"sudo setfacl -m u:monaitoring:rx {shlex.quote(where)}"
        )
        if len(name) + 2 + len(full) <= TITLE_MAX:
            return full
        # The command is never cut: without room for it, a sentence says what to do.
        return _fit(
            name,
            "cannot be checked: monaitoring may not read ",
            where,
            ". Give the user monaitoring the right to read it.",
        )
    if state.kind == "hang":
        return _fit(
            name, "cannot be checked: ", where, " does not answer. Is its server or its disk on?"
        )
    return _fit(
        name,
        "cannot be checked: over 50,000 files to look at in ",
        where,
        ". Write a narrower pattern.",
    )


def judge_files(
    row: JobRow, numbers: Numbers, pattern: str, state: FileState, now: datetime
) -> Verdict:
    """The verdict of a job with `files:`: by its newest file, not by a report."""
    due = deadline(row, numbers)
    if not state.looked:  # a restart says nothing until it has looked
        return Verdict("waiting", hold=True, next_due=due)
    if state.failed >= 2:
        return Verdict("unreadable", _cannot(row.name, state, pattern), next_due=due)
    if state.failed == 1:  # one look that could not look says nothing either way
        return Verdict("waiting", hold=True, next_due=due)
    if row.last_result == "failed" and row.last_failure:
        text = (
            f"the newest file, from {_when(row.last_failure, now)}, {row.failure_output}. "
            "Look at the program that makes this backup."
        )
        return Verdict("failed", text, next_due=due)
    if due is None or now <= due:
        return Verdict("ok" if row.last_result == "ok" else "waiting", next_due=due)
    # The deadline has passed: only a look that began after it may say "late".
    if state.answered is None or state.answered < due:
        return Verdict("waiting", hold=True, next_due=due)
    if row.last_success is None and state.kind == "none":
        text = _fit(
            row.name,
            "no file found: ",
            pattern,
            " matches nothing. Check the path, and whether it runs.",
        )
    else:
        since = row.last_success or row.known_at
        text = _fit(
            row.name,
            "no new file in ",
            pattern,
            f" since {_when(since, now)}. "
            "Look at the device or the program that makes this backup.",
        )
    return Verdict("late", text, next_due=due)


def _span(seconds: int) -> str:
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            number = seconds // size
            return f"{number} {unit}{'s' if number != 1 else ''}"
    return f"{seconds} s"


def judge(
    row: JobRow,
    numbers: Numbers,
    running_since: datetime | None,
    now: datetime,
    *,
    booted: datetime | None = None,
    gap: Gap | None = None,
) -> Verdict:
    due = deadline(row, numbers)
    limit = numbers.max_runtime_s
    running_for = now - running_since if running_since else None
    overrun = limit is not None and running_for is not None and running_for.total_seconds() > limit
    past = due is not None and now > due
    # A run that is within `max_runtime` may still end well: not late yet.
    waiting_for_run = past and limit is not None and running_since is not None and not overrun
    late = past and not waiting_for_run
    failed = row.last_result == "failed"

    if row.last_success:
        last = f"the last good run was on {_when(row.last_success, now)}"
    else:
        last = f"no run was good since monaitoring got to know it on {_when(row.known_at, now)}"
    missed = ""
    # Only a time in which this job was already known and waited for.
    if gap and late and row.known_at <= gap.start and gap.end > (row.last_success or row.known_at):
        span = f"from {_when(gap.start, now)} to {_when(gap.end, now)}"
        missed = (
            f" The computer was off {span}." if gap.off else f" monaitoring could not check {span}."
        )

    if overrun and running_since:
        assert limit is not None
        if booted and booted > running_since:
            problem = (
                "was cut off by a restart: it was started on "
                f"{_when(running_since, now)} and never reported an end. Run it again, or "
                "wait for its next run."
            )
        else:
            problem = (
                f"has been running since {_when(running_since, now)}, longer than the "
                f"{_span(limit)} allowed. Check whether it hangs."
            )
        return Verdict("overrun", problem, next_due=due)
    if failed:
        code = f" (exit code {row.last_exit})" if row.last_exit else ""
        also = f", and {last}" if late else ""
        look = (
            "Look at its output on the incident page."
            if row.failure_output
            else "Look at the log of this job."
        )
        return Verdict("failed", f"failed{code}{also}. {look}{missed}", next_due=due)
    if late:
        if running_since:
            problem = (
                f"was started on {_when(running_since, now)} and never reported an end; "
                f"{last}. Check whether it still runs."
            )
        elif row.last_result is None:
            problem = (
                "did not run: nothing has been reported since monaitoring got to know it on "
                f"{_when(row.known_at, now)}. Check that it is scheduled and reports here."
            )
        else:
            problem = f"did not run: {last}. Check that it is still scheduled."
        return Verdict("late", problem + missed, next_due=due)
    if running_since:
        return Verdict("running", hold=waiting_for_run, next_due=due)
    return Verdict("waiting" if row.last_result is None else "ok", next_due=due)


class Jobs:
    """The jobs in the database, judged. Everything here runs on the event loop: at most
    200 rows with 30 runs each, and the token files of the config (small, checked by stat)."""

    def __init__(
        self,
        store: Store,
        config: Config,
        boot_time: Callable[[], datetime | None] = lambda: None,
    ) -> None:
        self.store = store
        self.configured = {j.name: j for j in config.jobs}
        # job -> the systemd service that runs `monaitoring job`, as its last run said
        self.units: dict[str, str] = {}
        self._boot_time = boot_time
        self._seen: datetime | None = None  # the last look of this process
        self._saved: datetime | None = None
        self._synced = False
        # token file -> (what stat said, the digest of the token in it)
        self._files: dict[Path, tuple[tuple[int, int, int], bytes | None, str]] = {}
        self._unusable: set[Path] = set()  # said once
        self.looks: dict[str, FileState] = {}  # the jobs with `files:`

    # -- which jobs there are ------------------------------------------------------------

    def sync(self, now: datetime) -> None:
        """Rows for the jobs of the config; rows of jobs that left it are removed."""
        rows = {row.name: row for row in self.store.jobs()}
        for name, row in rows.items():
            if name not in self.configured and row.source == "config":
                self.store.delete_job(name)
                log.info("job %r is not in the config any more; forgotten", name)
        for name in self.configured:
            if name not in rows:
                self.store.add_job(name, "config", now)
            elif rows[name].source != "config":
                self.store.update_job(name, source="config")
        self._synced = True

    def forget(self, name: str) -> None:
        self.store.delete_job(name)
        self.units.pop(name, None)
        self.looks.pop(name, None)

    # -- the looks at the files of a job (joblooks.py starts them) ------------------------

    def file_jobs(self) -> list[str]:
        return [name for name, cfg in self.configured.items() if cfg.files is not None]

    def file_due(self, name: str, now: datetime) -> bool:
        state = self.looks.get(name)
        if state is None or state.next_look is None:
            return True
        # A time far ahead is a clock that was set back: look now.
        if state.next_look - now > timedelta(seconds=FILE_MAX_S):
            return True
        return now >= state.next_look

    def file_started(self, name: str, now: datetime) -> None:
        self.looks.setdefault(name, FileState()).current = now

    def file_answer(self, name: str, answer: Newest | None, now: datetime) -> None:
        """What a look found. None: the look itself failed (a bug, logged): try again later."""
        cfg, row = self.configured.get(name), self.store.job(name)
        state = self.looks.setdefault(name, FileState())
        if cfg is None or cfg.files is None or row is None:
            return
        if answer is None:  # our own bug: nothing was looked at, so nothing is said
            state.next_look = now + timedelta(seconds=FILE_FAST_S)
            return
        state.answered, state.looked = state.current, True
        state.failed = state.failed + 1 if answer.kind in _CANNOT else 0
        state.kind, state.where = answer.kind, answer.where
        if answer.kind == "found":
            self._counted(cfg, row, state, answer, now)
        else:
            state.writing, state.small = False, None
        row = self.store.job(name)
        if row is None:
            return
        trouble = state.failed or state.writing or state.small is not None
        if trouble or self._judge(row, now).problem is not None:
            state.next_look = now + timedelta(seconds=FILE_FAST_S)
        else:
            every = self.numbers(row).every_s or FILE_MAX_S
            state.next_look = now + timedelta(seconds=min(max(every // 10, FILE_MIN_S), FILE_MAX_S))

    def _counted(
        self, cfg: JobConfig, row: JobRow, state: FileState, found: Newest, now: datetime
    ) -> None:
        """A newest file is a run: good, or failed when it is empty or too small. It counts
        once per result; an older file than the last counted run changes nothing."""
        mtime = _EPOCH + timedelta(microseconds=found.mtime_ns // 1000)
        state.writing = (now - mtime).total_seconds() < FILE_WRITING_S
        last = max((t for t in (row.last_success, row.last_failure) if t), default=None)
        if state.writing or (last is not None and mtime < last):
            state.small = None
            return
        size = found.size
        text = ""
        if size is not None and size == 0:
            text = "is empty"
        elif size is not None and cfg.min_size and size < cfg.min_size:
            text = (
                f"has only {_bytes_text(size)}, at least {_bytes_text(cfg.min_size)} are expected"
            )
        ident = found.mtime_ns
        if not text:
            state.small = None
            if row.last_result != "ok" or row.last_success != mtime:
                self.store.end_job_run(
                    cfg.name,
                    f"{ident}:ok",
                    mtime,
                    exit_code=None,
                    failed=False,
                    duration_s=None,
                    output="",
                )
            return
        if state.small != (ident, size):  # seen once: a slow writer may pause, so look again
            state.small = (ident, size)
            return
        state.small = None
        if row.last_result != "failed" or row.last_failure != mtime:
            self.store.end_job_run(
                cfg.name,
                f"{ident}:failed",
                mtime,
                exit_code=None,
                failed=True,
                duration_s=None,
                output=text,
            )

    def _judge(self, row: JobRow, now: datetime) -> Verdict:
        cfg = self.configured.get(row.name)
        if cfg is not None and cfg.files is not None:
            state = self.looks.get(row.name) or FileState()
            return judge_files(row, self.numbers(row), cfg.files, state, now)
        return judge(
            row,
            self.numbers(row),
            self.store.running_since(row.name),
            now,
            booted=self._boot_time(),
            gap=self.gap(),
        )

    def numbers(self, row: JobRow) -> Numbers:
        cfg = self.configured.get(row.name)
        if cfg is not None:  # the config wins over what the wrapper said
            return Numbers(cfg.every, cfg.grace, cfg.max_runtime, cfg.severity)
        severity = Severity(row.severity) if row.severity else Severity.MAJOR
        return Numbers(row.every_s, row.grace_s, row.max_runtime_s, severity)

    def declare(
        self,
        name: str,
        now: datetime,
        *,
        every_s: int | None,
        grace_s: int | None,
        max_runtime_s: int | None,
        severity: Severity | None,
    ) -> bool:
        """What the wrapper says about its job; True when it is new. Only what is given
        changes, so that a run by hand without `--every` does not switch the alarm off.
        Raises `TooManyJobs`."""
        row = self.store.job(name)
        if row is None:
            if len(self.store.jobs()) >= MAX_JOBS:
                raise TooManyJobs
            self.store.add_job(name, "config" if name in self.configured else "wrapper", now)
        given = {
            "every_s": every_s,
            "grace_s": grace_s,
            "max_runtime_s": max_runtime_s,
            "severity": severity.value if severity else None,
        }
        changed = {
            column: value
            for column, value in given.items()
            if value is not None and (row is None or getattr(row, column) != value)
        }
        self.store.update_job(name, **changed)
        return row is None

    # -- time ----------------------------------------------------------------------------

    def look(self, now: datetime) -> None:
        """Before anything is judged: notice a time in which nobody could report, and a
        clock that was set back."""
        if not self._synced:
            self.sync(now)
        rows = self.store.jobs()
        if not rows:
            self._seen = now  # nothing to write; but a first job must not see a gap
            return
        previous = self._seen
        if previous is None:
            saved = self.store.meta(_SEEN)
            previous = datetime.fromisoformat(saved) if saved else None
        self._seen = now
        if previous and (now - previous).total_seconds() > GAP_S:
            self._unobserved(rows, previous, now)
        if self._saved is None or abs((now - self._saved).total_seconds()) >= SEEN_EVERY_S:
            self.store.set_meta(_SEEN, now.isoformat())
            self._saved = now
        for row in rows:
            self._clamp(row, now)

    def _unobserved(self, rows: list[JobRow], start: datetime, end: datetime) -> None:
        booted = self._boot_time()
        off = booted is not None and start < booted <= end
        self.store.set_meta(_GAP, json.dumps([start.isoformat(), end.isoformat(), off]))
        for row in rows:
            numbers = self.numbers(row)
            due = deadline(row, numbers)
            if due is None or row.moved_until is not None or not start <= due <= end:
                continue
            assert numbers.every_s is not None
            grace = numbers.grace_s or default_grace(numbers.every_s)
            self.store.update_job(
                row.name, moved_until=end + timedelta(seconds=numbers.every_s + grace)
            )

    def _clamp(self, row: JobRow, now: datetime) -> None:
        """A time in the future (the clock jumped back) would hide the job until then."""
        late = now + CLOCK_SLACK
        changed: dict[str, object] = {
            column: now
            for column in ("known_at", "last_success")
            if (value := getattr(row, column)) is not None and value > late
        }
        numbers = self.numbers(row)
        if row.moved_until and numbers.every_s is not None:
            grace = numbers.grace_s or default_grace(numbers.every_s)
            furthest = now + timedelta(seconds=numbers.every_s + grace)
            if row.moved_until > furthest + CLOCK_SLACK:
                changed["moved_until"] = furthest
        self.store.update_job(row.name, **changed)

    def gap(self) -> Gap | None:
        raw = self.store.meta(_GAP)
        if not raw:
            return None
        start, end, off = json.loads(raw)
        return Gap(datetime.fromisoformat(start), datetime.fromisoformat(end), off)

    # -- judging -------------------------------------------------------------------------

    def verdict(self, row: JobRow, now: datetime) -> Verdict:
        return self._judge(row, now)

    def signal(self, row: JobRow, now: datetime) -> Signal | None:
        verdict = self.verdict(row, now)
        if verdict.problem is None and verdict.hold:
            return None
        failing = verdict.problem is not None
        fine = "ran well" if row.last_result == "ok" else "no longer late"
        return Signal(
            source=SOURCE,
            subject=row.name,
            status=SignalStatus.FAILING if failing else SignalStatus.OK,
            message=verdict.problem or fine,
            severity=self.numbers(row).severity,
            ts=now,
            # "Failed" can become "did not run": the title follows.
            retitle=True,
        )

    def signals(self, now: datetime) -> list[Signal]:
        return [s for row in self.store.jobs() if (s := self.signal(row, now))]

    # -- for the dashboard, the digest and the metrics -----------------------------------

    def view(self, now: datetime) -> list[JobView]:
        out = []
        for row in self.store.jobs():
            numbers = self.numbers(row)
            since = self.store.running_since(row.name)
            verdict = self._judge(row, now)
            cfg = self.configured.get(row.name)
            by = "files" if cfg is not None and cfg.files is not None else "report"
            runs = self.store.job_runs(row.name)
            finished = next((r for r in runs if r.duration_s is not None), None)
            out.append(
                JobView(
                    name=row.name,
                    source="config" if row.name in self.configured else "wrapper",
                    state=verdict.state,
                    every_s=numbers.every_s,
                    grace_s=(
                        numbers.grace_s or default_grace(numbers.every_s)
                        if numbers.every_s
                        else None
                    ),
                    max_runtime_s=numbers.max_runtime_s,
                    severity=numbers.severity,
                    known_at=row.known_at,
                    last_success=row.last_success,
                    last_failure=row.last_failure,
                    last_exit=row.last_exit,
                    last_duration_s=finished.duration_s if finished else None,
                    running_since=since,
                    next_due=verdict.next_due,
                    by=by,
                    runs=[
                        RunView(
                            started_at=r.started_at,
                            ended_at=r.ended_at,
                            duration_s=r.duration_s,
                            exit_code=r.exit_code,
                            result=r.result,
                        )
                        for r in reversed(runs)
                    ],
                )
            )
        return out

    def digest_line(self, now: datetime) -> str:
        """ "Jobs: 3 ran, 1 is late" for the last 24 h; empty without jobs."""
        views = self.view(now)
        if not views:
            return ""
        since = now - timedelta(hours=24)
        ran = sum(
            1 for v in views if any(r.ended_at and since <= r.ended_at <= now for r in v.runs)
        )
        parts = [f"{ran} ran"]
        for state, one, many in (
            ("failed", "failed", "failed"),
            ("late", "is late", "are late"),
            ("overrun", "runs too long", "run too long"),
            ("unreadable", "cannot be checked", "cannot be checked"),
        ):
            if number := sum(1 for v in views if v.state == state):
                parts.append(f"{number} {one if number == 1 else many}")
        return "Jobs: " + ", ".join(parts)

    def outputs(self, names: list[str], since: datetime, until: datetime) -> list[JobOutput]:
        """The output of the failed run of each of these jobs, if it failed in that time."""
        out = []
        for name in names:
            row = self.store.job(name)
            if row and row.last_failure and since <= row.last_failure <= until:
                out.append(
                    JobOutput(
                        name=name,
                        failed_at=row.last_failure,
                        exit_code=row.last_exit,
                        output=row.failure_output,
                    )
                )
        return out

    # -- the addresses /ping/TOKEN -------------------------------------------------------

    def _token_of(self, cfg: JobConfig) -> tuple[bytes | None, str]:
        """(digest, token) of one job; (None, "") when there is no usable one."""
        if cfg.token_file is None:
            token = cfg.token or ""
            return (hashlib.sha256(token.encode()).digest(), token) if token else (None, "")
        path = cfg.token_file
        try:
            st = os.stat(path)
            mark = (st.st_size, st.st_mtime_ns, st.st_ino)
        except (OSError, ValueError):
            mark = (-1, -1, -1)
        cached = self._files.get(path)
        if cached and cached[0] == mark and mark[0] >= 0:
            return cached[1], cached[2]
        try:
            token = read_secret_file(path)
            problem = "" if PING_TOKEN.match(token) else "it does not hold a token"
        except (OSError, UnicodeError) as exc:
            token = ""
            problem = str(exc.strerror) if isinstance(exc, OSError) else "it is not text"
        if problem:
            if path not in self._unusable:
                self._unusable.add(path)
                log.warning(
                    "job %r: cannot use the file of its `token_file`: %s; make one with "
                    "`monaitoring gen-token`",
                    cfg.name,
                    problem,
                )
            self._files[path] = (mark, None, "")
            return None, ""
        self._unusable.discard(path)
        digest = hashlib.sha256(token.encode()).digest()
        self._files[path] = (mark, digest, token)
        return digest, token

    def job_of_token(self, given: str) -> str | None:
        """The job with this token. Every job is compared, in constant time."""
        digest = hashlib.sha256(given.encode()).digest()
        found = None
        for cfg in self.configured.values():
            known, _ = self._token_of(cfg)
            if known is not None and hmac.compare_digest(known, digest):
                found = cfg.name
        return found

    def tokens(self) -> list[str]:
        """The tokens of all jobs, to take them out of the output of jobs."""
        return [token for cfg in self.configured.values() if (token := self._token_of(cfg)[1])]
