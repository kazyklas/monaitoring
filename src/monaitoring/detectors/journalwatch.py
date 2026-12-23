"""Reading the system log again and again without losing lines, and saying when that fails.

`LogRead` is one repeated read of the journal with its own window and its own mark. The window
only moves after a read that worked, so a failed one is read again with the next check. When a
large window takes too long, it is read in smaller pieces. `JournalWatchDetector` reports
"monaitoring cannot read the system log" from what the reads of all detectors say.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

from ..host import JournalError
from ..models import Severity, Signal, SignalStatus

log = logging.getLogger(__name__)

SOURCE = "monaitoring"
SUBJECT = "journal"
MAX_CATCH_UP = timedelta(hours=1)
FAILS_TO_REPORT = 3  # failed reads in a row
GOOD_TO_CLEAR = 3  # good reads in a row, so a log that flaps is reported once
FAILS_TO_LEAVE_OUT = 4  # failed reads in a row before the smallest piece may be left out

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
        self.late = False  # this read is of lines that are not new
        self.complete = False  # the last read worked and reached the present
        self.lost = False  # lines were given up; the caller may reset it
        self._said_failing = False
        self._said_lost = False

    async def read(self, now: datetime, fetch: Fetch) -> Entries | None:
        """The new entries, or None if the read failed (the next one covers its time too)."""
        since = self.since or now - self.interval
        if since > now:  # the clock was set back: start again from here
            since, self.mark = now - self.interval, 0
        if now - since > self.limit:
            since = now - self.limit
            self._give_up("older than the limit")
        until = now if self.piece is None else min(now, since + self.piece)
        self.late = self.failures > 0 or self.piece is not None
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
        self.failures, self.error = 0, ""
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
        self.error = str(exc)
        if self.failures >= FAILS_TO_REPORT and not self._said_failing:
            self._said_failing = True
            log.warning("cannot read the system log (%s): %s", self.what, exc)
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


def _usec(entry: dict[str, str]) -> int:
    try:
        return int(entry["ts"])
    except ValueError:
        return 0


def logged_at(entry: dict[str, str], now: datetime) -> datetime:
    """When the line was written; `now` if the entry does not say it."""
    try:
        return min(now, datetime.fromtimestamp(int(entry["ts"]) / 1e6, UTC))
    except (KeyError, ValueError, OverflowError, OSError):
        return now


class JournalWatchDetector:
    """One incident when any read of the log failed 3 times in a row. `reads` is filled by the
    detectors that read; with no journalctl it stays empty and nothing is said."""

    name = "journal-watch"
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
        return [
            Signal(
                source=SOURCE,
                subject=SUBJECT,
                status=SignalStatus.FAILING if self._reported else SignalStatus.OK,
                message="monaitoring cannot read the system log"
                if self._reported
                else "the system log can be read again",
                severity=Severity.MAJOR,
                details={"error": worst.error} if worst.error else {},
            )
        ]
