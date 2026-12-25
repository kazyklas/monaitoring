"""Reading the system log again and again without losing lines, and saying when that fails.

`LogRead` is one repeated read of the journal with its own window and its own mark. The window
only moves after a read that worked, so a failed one is read again with the next check. When a
large window takes too long, it is read in smaller pieces. `JournalWatchDetector` reports
"monaitoring cannot read the system log" from what the reads of all detectors say.

`LogPosition` keeps how far the reads got in the database, so that monaitoring goes on there
after it was stopped.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

from ..host import JournalError
from ..models import Severity, Signal, SignalStatus, earlier_note
from ..store import Store, is_storage_error

log = logging.getLogger(__name__)

SOURCE = "monaitoring"
SUBJECT = "journal"
MAX_CATCH_UP = timedelta(hours=1)
FAILS_TO_REPORT = 3  # failed reads in a row
GOOD_TO_CLEAR = 3  # good reads in a row, so a log that flaps is reported once
FAILS_TO_LEAVE_OUT = 4  # failed reads in a row before the smallest piece may be left out
POSITION = "log_position"  # in `meta`
SAVE_QUIET = timedelta(minutes=10)  # how often a position without new lines is saved

Entries = list[dict[str, str]]
Fetch = Callable[[datetime, datetime], Awaitable[Entries]]


class LogRead:
    """Everything that was logged since the last read that worked, at most an hour back."""

    def __init__(self, what: str, interval_s: float) -> None:
        self.what = what
        self.interval = timedelta(seconds=interval_s)
        self.limit = max(MAX_CATCH_UP, 2 * self.interval)
        self.since: datetime | None = None  # everything before this has been read
        self.mark = 0  # newest entry seen (realtime usec): the windows overlap a little
        self.piece: timedelta | None = None  # set while the window is too large for one read
        self.failures = 0  # in a row
        self.good = 0  # in a row
        self.error = ""
        self.advice = ""  # what to do about `error`, if the journal knows
        self.late = False  # this read is of lines that are not new
        self.complete = False  # the last read worked and reached the present
        self.lost = False  # lines were given up; the caller may reset it
        self._said_failing = False
        self._said_lost = False
        # (since, mark) of the last check whose signals the engine took: what is saved.
        self.confirmed: tuple[datetime, int] | None = None
        self._resumed = False  # `since` is from before the start, and not read yet

    def resume(self, since: datetime, mark: int) -> None:
        """Go on from `since`, as saved by an earlier run."""
        self.since, self.mark, self._resumed = since, mark, True

    def confirm(self) -> None:
        if self.since is not None:
            self.confirmed = (self.since, self.mark)

    async def read(self, now: datetime, fetch: Fetch) -> Entries | None:
        """The new entries, or None if the read failed (the next one covers its time too)."""
        since = self.since or now - self.interval
        if since > now:  # the clock was set back: start again from here
            since, self.mark = now - self.interval, 0
        resumed, self._resumed = self._resumed, False
        if now - since > self.limit:
            since = now - self.limit
            self._give_up("older than the limit")
            if resumed:  # monaitoring was stopped: no read has failed
                self.lost = False
        until = now if self.piece is None else min(now, since + self.piece)
        # Also after a stop or a sleep of the computer: such lines count at their own time.
        self.late = self.failures > 0 or self.piece is not None or until - since > 2 * self.interval
        self.complete = False
        # The smallest piece has failed so often that it may have to be left out.
        in_doubt = (
            self.failures >= FAILS_TO_LEAVE_OUT
            and until - since <= self.interval
            and now - since > 2 * self.interval
        )
        others_work = False
        try:
            if in_doubt:
                # Newer lines first: a log that is still dead costs this one read, and one
                # that is back again is shown to work before the piece is tried once more.
                # What comes back is read again in its own window.
                await fetch(now - self.interval, now)
                others_work = True
            entries = await fetch(since, until)
        except JournalError as exc:
            self.since = since
            self._failed(exc, since, until)
            if others_work:  # it is this piece that cannot be read
                self.since = until
                self._give_up("this part cannot be read")
            return None
        self.since = until
        self.failures, self.error, self.advice = 0, "", ""
        self.good += 1
        if self._said_failing and self.good >= GOOD_TO_CLEAR:
            self._said_failing = False
            log.info("reading the system log works again (%s)", self.what)
        if until >= now:
            self.complete, self.piece, self._said_lost = True, None, False
        elif self.piece is not None:
            self.piece *= 2  # it must outpace the time that passes
        fresh = [e for e in entries if _usec(e) > self.mark]
        self.mark = max([self.mark, *map(_usec, fresh)])
        return fresh

    def _failed(self, exc: JournalError, since: datetime, until: datetime) -> None:
        self.failures += 1
        self.good = 0
        self.error, self.advice = str(exc), exc.advice
        if self.failures >= FAILS_TO_REPORT and not self._said_failing:
            self._said_failing = True
            said = f"{str(exc).rstrip('.')}. {exc.advice}" if exc.advice else str(exc)
            log.warning("cannot read the system log (%s): %s", self.what, said)
        # One failure is not yet a reason to read less. While catching up in pieces it is.
        if self.failures < 2 and self.piece is None:
            return
        width = until - since
        if width > self.interval:
            self.piece = max(self.interval, width / 2)

    def _give_up(self, why: str) -> None:
        self.lost = True
        if not self._said_lost:
            self._said_lost = True
            log.warning("leaving out part of the system log (%s): %s", self.what, why)


class LogPosition:
    """Where the reads of the log got to, in one row of the database.

    Saved is only what is confirmed: the engine has the signals of that check. After a start
    the reads go on there, except after a clean stop followed by a boot of the computer: the
    lines of a shutdown are full of errors that are normal then. After a crash or a power
    cut they are the lines that matter, so they are read.
    """

    def __init__(
        self, store: Store, *, boot: str | None, booted: datetime | None, now: datetime
    ) -> None:
        self.store = store
        self.boot = boot
        self.started = now
        self.ran_before = False  # an earlier run has left a position
        self._loaded: dict[str, tuple[datetime, int]] = {}
        self._floor: datetime | None = None  # after a shutdown: nothing before the boot
        self._reads: list[LogRead] = []
        self._saved: dict[str, tuple[datetime, int]] | None = None  # by this run
        self._saved_at = now
        self._failed = False
        self._stopped = False
        try:
            text = store.meta(POSITION)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read how far the system log was read")
            return
        if text is None:
            return
        self.ran_before = True
        try:
            data = json.loads(text)
            same_boot = boot is not None and data["boot"] == boot
            stopped = data["stopped"] is True
            saved = dict(data["reads"])
        except (ValueError, TypeError, KeyError, RecursionError):
            log.warning("the saved position in the system log is damaged; starting at the end")
            return
        if stopped and not same_boot:
            self._floor = booted
            return
        for what, value in saved.items():
            try:
                since, mark = datetime.fromisoformat(value[0]), int(value[1])
                # One from the future (the clock was wrong) would hide every new line.
                if since <= now and 0 <= mark <= now.timestamp() * 1e6:
                    self._loaded[what] = (since.astimezone(UTC), mark)
            except (ValueError, TypeError, KeyError, IndexError, OverflowError):
                continue

    def follow(self, log_read: LogRead, now: datetime) -> None:
        self._reads.append(log_read)
        since, mark = self._loaded.get(log_read.what) or (now - log_read.interval, 0)
        if self._floor is not None and since < self._floor <= now:
            since = self._floor  # not into the shutdown before the boot
        log_read.resume(since, mark)
        log_read.confirm()  # also for a stop that comes before the first check

    def earlier(self, logged: datetime, now: datetime) -> tuple[str, dict[str, str]]:
        """For a line from before this start: what the message adds, and the exact time for
        the details (evidence.py reads the log around it)."""
        if not self.ran_before or logged >= self.started:
            return "", {}
        return earlier_note(logged, now), {"logged_at": logged.isoformat()}

    def save(self, now: datetime) -> None:
        """After new lines, else at most every 10 minutes: little to write on a quiet host."""
        state = self._state()
        if self._stopped or not self._reads or state == self._saved:
            return
        if (
            self._saved is not None
            and _marks(state) == _marks(self._saved)
            and abs(now - self._saved_at) < SAVE_QUIET
        ):
            return
        self._write(state, now, stopped=False)

    def stop(self, now: datetime) -> None:
        """A clean stop. Nothing is saved after it."""
        if self._reads and not self._stopped:
            self._stopped = True
            self._write(self._state(), now, stopped=True)

    def _state(self) -> dict[str, tuple[datetime, int]]:
        return {r.what: r.confirmed for r in self._reads if r.confirmed is not None}

    def _write(
        self, state: dict[str, tuple[datetime, int]], now: datetime, *, stopped: bool
    ) -> None:
        reads = {what: [since.isoformat(), mark] for what, (since, mark) in state.items()}
        value = json.dumps({"boot": self.boot, "stopped": stopped, "reads": reads})
        try:
            self.store.set_meta(POSITION, value)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            if not self._failed:  # the store has logged why
                self._failed = True
                log.warning("how far the system log was read could not be saved")
            return
        self._failed = False
        self._saved, self._saved_at = state, now


def _marks(state: dict[str, tuple[datetime, int]]) -> dict[str, int]:
    return {what: mark for what, (_since, mark) in state.items()}


def logged_at(entry: dict[str, str], now: datetime) -> datetime:
    """When a line was written; `now` if the entry does not say."""
    try:
        return min(now, datetime.fromtimestamp(int(entry["ts"]) / 1e6, UTC))
    except (ValueError, OverflowError, OSError):
        return now


def _usec(entry: dict[str, str]) -> int:
    try:
        return int(entry["ts"])
    except ValueError:
        return 0


class JournalWatchDetector:
    """One incident when any read of the log failed 3 times in a row. `reads` is filled by the
    detectors that read; with no journalctl it stays empty and nothing is said."""

    name = "journal-watch"
    sources: tuple[str, ...] = ()  # "monaitoring:journal" expires by its own rule
    interval_s: float = 30

    def __init__(self, reads: list[LogRead]) -> None:
        self.reads = reads
        self._reported = False

    async def check(self) -> list[Signal]:
        if not self.reads:
            return []
        worst = max(self.reads, key=lambda r: r.failures)
        recovered = all(r.good >= GOOD_TO_CLEAR for r in self.reads)
        if worst.failures >= FAILS_TO_REPORT:
            self._reported = True
        elif recovered:
            self._reported = False
        if not self._reported and not recovered:
            return []
        details = {"error": worst.error, "advice": worst.advice}
        return [
            Signal(
                source=SOURCE,
                subject=SUBJECT,
                status=SignalStatus.FAILING if self._reported else SignalStatus.OK,
                message="monaitoring cannot read the system log"
                if self._reported
                else "the system log can be read again",
                severity=Severity.MAJOR,
                details={k: v for k, v in details.items() if v},
            )
        ]
