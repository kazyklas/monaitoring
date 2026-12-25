"""Journal errors: bursts of priority <= err per source, and known-bad patterns at any priority.

A source is a unit, the kernel, a user's unit or program, or a container (logsources.py). A
burst (`errors_to_open` lines within `window_s`) is `minor`, so it sends a message, only when
that many of its lines are of kinds that have not been reported or learned for this source
before (logpatterns.py). Every other burst is `info`: shown, not sent. For the first 24 h
all bursts are `info` and only teach what is usual here.

A kind becomes known only when it was part of a burst that was reported or learned. What was
reported is saved with the *next* check, and only if an incident really recorded it, so a
crash or a full disk can never make a kind known that nobody was told about. What the learning
time teaches is saved at once, since nobody is told.

A real incident (`minor` or above) is over after `quiet_s` without a burst of its own lines
and without a line that matches a pattern. Its own lines are those of kinds that are not
known, or became known since it began; the database says which, also after a restart. An
`info` incident is over after `quiet_s` without any burst.

Kills for lack of memory are left out of both reads while the resources detector reports them by
name (`oomkills.is_reported_kill`), and the graphics driver's Xid errors while the gpu detector
reports them (`gpu.parse_xid`), and the kernel's lines about damaged file systems and failed
RAID drives while the storage detector reports those (`volumes.is_reported_line`), and core
dumps and the kernel's lines about crashes and hardware errors while the crashes detector
looks after those (`crashrules.is_reported_line`). The kernel writes more lines of the same
level after such a report ("Not tainted ...", "#PF: ..."): what it logs within 2 seconds after
one is part of the report, unless a pattern or another detector knows the line. A drive that
dies is dozens of lines about its port, its file systems and its array: all that name a drive
that failed to read, write or answer within the last `window_s` are part of that problem.

Lines from containers are the exception: Podman's and Docker's journald log drivers give
everything a container prints on stderr priority err, and many programs log INFO lines and
access logs (every health check) to stderr. For those lines the level written in the text
decides (`container_stderr`, see `container_line_is_error`).

Polled (every `interval_s`) rather than followed, which costs one short journalctl run per
cycle and never leaves a process behind. The two reads, errors and patterns, each keep their
own window and mark (`journalwatch.LogRead`): a failed one is read again with the next check,
and entries are de-duplicated by their realtime stamp. Both are saved (`journalwatch.LogPosition`),
so that after a stop monaitoring reads on; lines read late count at their own time.
"""

from __future__ import annotations

import asyncio
import bisect
import fnmatch
import functools
import heapq
import logging
import re
import sqlite3
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import partial

from ..config import JournalDetector as JournalSettings
from ..crashrules import devices_in, failed_drive, starts_report
from ..crashrules import is_reported_line as is_crash_line
from ..gpu import parse_xid
from ..host import Journal
from ..logpatterns import pattern_hash
from ..logsources import source_name
from ..models import Severity, Signal, SignalStatus, one_line, utcnow, waits_for_summary
from ..oomkills import is_reported_kill
from ..store import PATTERNS_KEPT, Store, is_storage_error
from ..volumes import drives_below, is_reported_line
from .journalwatch import LogPosition, LogRead, logged_at

log = logging.getLogger(__name__)

SOURCE = "journal"
LEARNING = timedelta(hours=24)
# A source with this many messages about new errors in this time writes lines that never
# look the same twice: more of them say nothing.
NOISY_INCIDENTS = 3
NOISY_WINDOW = timedelta(days=7)
# `last_seen` of a known kind of line is written at most this often.
REFRESH = timedelta(days=1)
MAX_WINDOW_LINES = 5000  # of one source; more than `errors_to_open` is all that matters
MAX_TEXTS = 50  # kinds of new lines per source whose text is kept, to quote one
TEXT_CHARS = 8192  # kept of such a line; redacted whole before it is cut for the message
LINE_CHARS = 120  # of the line quoted in the message
REPORT_TAIL_US = 2_000_000  # the kernel's further lines of a report come this soon
YIELD_EVERY = 500  # lines, so that a large read does not hold up the event loop
# Patterns that point at a shared cause, so the incident joins e.g. the DNS one.
CAUSES = {
    "name or service not known": "dns",
    "temporary failure in name resolution": "dns",
    "out of memory": "oom",
    "read-only file system": "disk-read-only",
    "no space left on device": "disk-full",
}
OWN = ("monaitoring.service", "monaitoring-report@*.service")
# Nothing that nobody has heard of yet is over right after the first `quiet_s` of a run: the
# summary after a boot is due then, and the sweep that sends it may come a little later.
SUMMARY_GRACE = timedelta(minutes=1)

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# The first level marker near the start of a line: `level=info` (logfmt), `"level":"error"`
# (JSON), or a bare word such as INFO, [ERROR], WARN:, FATAL: (Python, Go, PostgreSQL, s6...).
# Not part of a path, a file name or a longer word, so "GET /error" or "error.log" is no level.
_LEVEL = re.compile(
    r"""\blevel=["']?(?P<a>[a-z]+)
    | "(?:level|severity|lvl)"\s*:\s*"(?P<b>[a-z]+)"
    | (?<![\w/.-])\[?(?P<c>trace|debug|dbg|info|inf|notice|warn|warning|wrn|error|err|eror
        |crit|critical|fatal|ftl|panic|alert|emerg|emergency|severe)\]?(?![\w/.-])""",
    re.IGNORECASE | re.VERBOSE,
)
ERROR_LEVELS = frozenset(
    {"error", "err", "eror", "crit", "critical", "fatal", "ftl", "panic", "alert", "emerg"}
    | {"emergency", "severe"}
)
# Lines without a level that still start a failure report (the lines after it have no level
# either, so a traceback counts once, not once per line).
_STARTS = re.compile(r"Traceback \(most recent call last\)|panic: |Exception in thread ")
LEVEL_SCAN_CHARS = 160


def container_line_is_error(message: str) -> bool:
    """Whether a container's stderr line reports an error, judged by the level in its text."""
    text = _ANSI.sub("", message).strip()
    found = _LEVEL.search(text[:LEVEL_SCAN_CHARS])
    if found:
        level = found.group("a") or found.group("b") or found.group("c")
        return level.lower() in ERROR_LEVELS
    return bool(_STARTS.match(text))


class _Window:
    """The error lines of one source within `window_s`."""

    def __init__(self) -> None:
        self.lines: deque[tuple[datetime, str]] = deque()  # (counted at, kind)
        self.texts: dict[str, str] = {}  # kind -> one line of it, for new kinds only
        # When the newest `errors_to_open` lines were written (heaps): a burst needs that
        # many, so it says since when (`Signal.since`). All lines, and those of the
        # incident of the source (without one: the new lines).
        self.newest: list[datetime] = []
        self.newest_own: list[datetime] = []


class _Burst:
    """What the lines of one check add up to, for one source."""

    def __init__(self) -> None:
        self.count = 0  # the most lines in a window, if that reached `errors_to_open`
        self.kinds: set[str] = set()
        self.new_count = 0  # the same, counting new lines only
        self.new_kinds: Counter[str] = Counter()
        self.own_count = 0  # the same, counting the lines of the incident of the source
        self.last: datetime | None = None  # when the newest line of a burst was written


@dataclass
class _Held:
    """What is said about a source while its burst lasts. It is chosen once, or the history
    of the incident would get a line at every check."""

    message: str
    severity: Severity
    why: str  # "new", or why it is `info`: "known", "learning" or "noisy"
    quote: str = ""  # of a new line, behind the message
    earlier: str = ""  # when, while all its lines are from before the start
    more: dict[str, str] = field(default_factory=dict)  # the same for the details

    @property
    def text(self) -> str:
        return self.message + self.earlier + self.quote


def _push_newest(heap: list[datetime], value: datetime, size: int) -> None:
    heapq.heappush(heap, value)
    if len(heap) > size:
        heapq.heappop(heap)


class JournalDetector:
    name = "journal"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: JournalSettings,
        journal: Journal,
        store: Store,
        redact: Callable[[str], str] = str,
        health: list[LogRead] | None = None,
        kills_reported_elsewhere: bool = False,
        xids_reported_elsewhere: bool = False,
        position: LogPosition | None = None,
        storage_reported_elsewhere: bool = False,
        crashes_reported_elsewhere: bool = False,
    ) -> None:
        self.crashes_reported_elsewhere = crashes_reported_elsewhere
        self._report_us = 0  # the newest line of a report seen: its tail may be read later
        # drive -> its first and newest line of the kernel that it failed (us)
        self._failing_drives: dict[str, tuple[int, int]] = {}
        self._drives = functools.cache(self._drives_of)  # emptied by every check
        self.storage_reported_elsewhere = storage_reported_elsewhere
        self.kills_reported_elsewhere = kills_reported_elsewhere
        self.xids_reported_elsewhere = xids_reported_elsewhere
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self._error_read = LogRead("errors", cfg.interval_s)
        self._match_read = LogRead("patterns", cfg.interval_s)
        self._health = [] if health is None else health  # the reads made, for the watch
        self._windows: dict[str, _Window] = {}
        self._held: dict[str, _Held] = {}
        # (source, kind) -> when its burst was reported: saved by the next check.
        self._unsaved: dict[tuple[str, str], datetime] = {}
        self._learning_since: datetime | None = None
        self._learning_saved = False
        self._save_failed = False
        # When the newest line of a burst was counted: of any burst, and of one made of
        # the lines of the incident of the source. A pattern match counts as both.
        self._any_burst: dict[str, datetime] = {}
        self._own_burst: dict[str, datetime] = {}
        self._started = utcnow()
        self.position = position
        if position is not None and journal.available:
            for log_read in (self._error_read, self._match_read):
                position.follow(log_read, self._started)
        self._pattern_re = "|".join(re.escape(p) for p in cfg.patterns) if cfg.patterns else None

    @property
    def reads(self) -> tuple[LogRead, ...]:
        """The reads that a check makes; without patterns only one."""
        match = (self._match_read,) if self._pattern_re else ()
        return (self._error_read, *match)

    def handed_over(self) -> None:
        """The engine has the signals of the last check: how far it read can be saved."""
        self._error_read.confirm()
        self._match_read.confirm()
        if self.position is not None:
            self.position.save(utcnow())

    def _earlier(self, logged: datetime, now: datetime) -> tuple[str, dict[str, str]]:
        return self.position.earlier(logged, now) if self.position is not None else ("", {})

    def _ignored(self, subject: str, entry: dict[str, str]) -> bool:
        # Also by the unit names, which patterns in the config may name.
        names = {subject, entry.get("unit", ""), entry.get("user_unit", "")} - {""}
        return any(
            fnmatch.fnmatchcase(name, p) for p in (*OWN, *self.cfg.ignore_units) for name in names
        )

    def _left_out(self, entry: dict[str, str]) -> bool:
        if self.xids_reported_elsewhere and parse_xid(entry):
            return True
        if self.storage_reported_elsewhere and is_reported_line(entry):
            return True
        if self.crashes_reported_elsewhere and is_crash_line(entry):
            return True
        return self.kills_reported_elsewhere and is_reported_kill(entry)

    async def _report_lines(self, errors: list[dict[str, str]]) -> list[int]:
        """When the lines that start or go on a report were written, sorted."""
        if not self.crashes_reported_elsewhere:
            return []
        found = [self._report_us]
        for i, e in enumerate(errors, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            if e["ts"].isdecimal() and starts_report(e):
                found.append(int(e["ts"]))
        known = sorted(found)
        self._report_us = known[-1]
        return known

    def _tail_of_report(self, entry: dict[str, str], known: list[int]) -> bool:
        if not known or entry["transport"] != "kernel" or not entry["ts"].isdecimal():
            return False
        ts = int(entry["ts"])
        before = bisect.bisect_right(known, ts)
        if not before or ts - known[before - 1] > REPORT_TAIL_US:
            return False
        lowered = entry["message"].lower()
        # "i/o error" also without the pattern: a dying drive is not part of a report.
        return not (
            any(p.lower() in lowered for p in ("i/o error", *self.cfg.patterns))
            or parse_xid(entry)
            or is_reported_line(entry)
            or is_reported_kill(entry)
        )

    @staticmethod
    def _drives_of(name: str) -> set[str]:
        return drives_below(name) or {name}  # a port of which the drive is gone

    async def _find_failing_drives(self, entries: list[dict[str, str]], now: datetime) -> None:
        """Note which drives failed and when, before the lines about them are judged."""
        if not self.crashes_reported_elsewhere:
            return
        self._drives.cache_clear()
        old = int((now.timestamp() - self.cfg.window_s) * 1e6)
        self._failing_drives = {d: t for d, t in self._failing_drives.items() if t[1] >= old}
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            if (name := failed_drive(entry)) and entry["ts"].isdecimal():
                ts = int(entry["ts"])
                for drive in self._drives(name):
                    first, last = self._failing_drives.get(drive, (ts, ts))
                    self._failing_drives[drive] = min(first, ts), max(last, ts)

    def _of_failing_drive(self, entry: dict[str, str]) -> bool:
        if not self._failing_drives or not entry["ts"].isdecimal():
            return False
        ts, window = int(entry["ts"]), self.cfg.window_s * 1_000_000
        return any(
            failed[0] - window <= ts <= failed[1] + window
            for name in devices_in(entry)
            for drive in self._drives(name)
            if (failed := self._failing_drives.get(drive))
        )

    def _counts(self, entry: dict[str, str]) -> bool:
        if not entry.get("container"):
            return True
        mode = self.cfg.container_stderr
        return mode == "count" or (mode == "level" and container_line_is_error(entry["message"]))

    def learning_until(self, now: datetime) -> datetime | None:
        """When the learning time ends; None when it is over or has not begun."""
        since = self._learning_since or self.store.learning_started()
        if since is None or since > now or now >= since + LEARNING:
            return None
        return since + LEARNING

    def _learning(self, now: datetime) -> bool:
        if self._learning_since is None:
            self._learning_since = self.store.learning_started()
            self._learning_saved = self._learning_since is not None
        if self._learning_since is None or self._learning_since > now:  # the clock was wrong
            self._learning_since, self._learning_saved = now, False
        if not self._learning_saved:
            since = self._learning_since
            self._learning_saved = self._try_save(lambda: self.store.start_learning(since))
        return now - self._learning_since < LEARNING

    def _try_save(self, save: Callable[[], None]) -> bool:
        try:
            save()
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            if not self._save_failed:  # the store has logged why
                self._save_failed = True
                log.warning("what is usual in the log could not be saved; trying again")
            return False
        self._save_failed = False
        return True

    def _save_reported(self, now: datetime) -> None:
        """Make known what the check before reported, if an incident recorded it."""
        rows = [
            (source, kind)
            for (source, kind), at in self._unsaved.items()
            if self.store.subject_seen(f"{SOURCE}:{source}", at)
        ]
        if self._try_save(lambda: self.store.save_journal_patterns(rows, now)):
            self._unsaved.clear()

    async def _read(
        self, log_read: LogRead, now: datetime, **query: object
    ) -> list[dict[str, str]]:
        if log_read not in self._health:
            self._health.append(log_read)
        fetch = partial(self.journal.entries, **query)  # type: ignore[arg-type]
        return await log_read.read(now, lambda since, until: fetch(since=since, until=until)) or []

    async def check(self) -> list[Signal]:
        if not self.journal.available:
            return []
        now = utcnow()
        learning = self._learning(now)
        redact = functools.cache(self.redact)  # the same program name, line after line
        self._save_reported(now)
        errors = await self._read(self._error_read, now, priority=3)
        complete = self._error_read.complete
        matches = []
        if self._pattern_re:
            matches = await self._read(self._match_read, now, grep=self._pattern_re)
            complete = complete and self._match_read.complete

        await self._find_failing_drives(errors + matches, now)
        signals: list[Signal] = []
        hit_pattern: dict[str, tuple[str, str]] = {}
        kernel_hit: set[str] = set()  # of those, the lines the kernel wrote
        written: dict[str, datetime] = {}  # the newest line that matched a pattern
        for i, e in enumerate(matches, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            subject = source_name(e, redact)
            if self._ignored(subject, e) or self._left_out(e):
                continue
            lowered = e["message"].lower()
            pattern = next((p for p in self.cfg.patterns if p.lower() in lowered), None)
            if pattern and pattern.lower() == "i/o error" and self._of_failing_drive(e):
                continue
            if pattern:
                logged = logged_at(e, now)
                written[subject] = max(logged, written.get(subject, logged))
                for last in (self._any_burst, self._own_burst):
                    last[subject] = max(logged, last.get(subject, logged))
            if pattern and subject not in hit_pattern:
                # Redact before cutting: half a secret no longer looks like one.
                hit_pattern[subject] = (pattern, self.redact(e["message"])[:300])
                if e["transport"] == "kernel":
                    kernel_hit.add(subject)
                if len(e["message"]) > 4096:
                    await asyncio.sleep(0)  # hundreds of very long lines: let others run

        known = await self._report_lines(errors)
        batch: dict[str, list[dict[str, str]]] = {}
        for i, e in enumerate(errors, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            subject = source_name(e, redact)
            if self._ignored(subject, e) or not self._counts(e) or self._left_out(e):
                continue
            if self._tail_of_report(e, known) or self._of_failing_drive(e):
                continue
            batch.setdefault(subject, []).append(e)

        for subject, (pattern, line) in hit_pattern.items():
            earlier, more = self._earlier(written[subject], now)
            cause = CAUSES.get(pattern.lower())
            # A drive that dies: the same incident as its degraded array. Only the kernel
            # is believed, programs say "I/O error" about their networks too.
            if pattern.lower() == "i/o error" and subject in kernel_hit:
                cause = "drive-lost"
            signals.append(
                Signal(
                    source=SOURCE,
                    subject=subject,
                    status=SignalStatus.FAILING,
                    message=f"logged {pattern!r}{earlier}",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker=cause,
                    details={"line": line} | more,
                    since=written[subject],
                )
            )
        pending: dict[str, dict[str, datetime]] = {}  # reported, and not saved yet
        for (source, kind), at in self._unsaved.items():
            pending.setdefault(source, {})[kind] = at
        for done, subject in enumerate(dict.fromkeys([*self._windows, *batch]), 1):
            if done % 100 == 0:
                await asyncio.sleep(0)
            signal = await self._judge(
                subject,
                batch.get(subject, []),
                now,
                learning,
                subject in hit_pattern,
                pending.get(subject, {}),
            )
            if signal is not None:
                signals.append(signal)

        quiet = timedelta(seconds=self.cfg.quiet_s)
        over = self._over(now, quiet) if complete else []
        # Never "OK" and "failing" about one source in one check.
        ended = {s.subject for s in over}
        signals = [s for s in signals if s.subject not in ended]
        for subject in ended:
            self._held.pop(subject, None)
        # Names come from the log: forget those that would be called quiet anyway.
        for last in (self._any_burst, self._own_burst):
            for subject in [s for s, at in last.items() if now - at >= quiet]:
                del last[subject]
        return signals + over

    def _over(self, now: datetime, quiet: timedelta) -> list[Signal]:
        """`OK` for the sources whose incident is over (see the module docstring)."""
        # After a start the windows are empty: nothing is over before a burst could show.
        running, wait = now - self._started, max(quiet, timedelta(seconds=self.cfg.window_s))
        if running < wait:
            return []
        signals = []
        many, window, q = self.cfg.errors_to_open, self.cfg.window_s // 60, self.cfg.quiet_s // 60
        for incident_id, key, subject in self.store.active_failing_keys(f"{SOURCE}:"):
            incident = self.store.get_incident(incident_id, now)
            info = incident.severity is Severity.INFO
            untold = incident.user_state is None and not incident.muted and not info
            if waits_for_summary(incident) or (untold and running < wait + SUMMARY_GRACE):
                continue
            last = (self._any_burst if info else self._own_burst).get(subject)
            quiet_since = last or self._started
            if incident.down_since <= now:  # later: the clock was set back since
                quiet_since = max(quiet_since, incident.down_since)
            if now - quiet_since < quiet:
                continue
            if info:
                message = f"fewer than {many} errors in {window} min, for {q} min"
            elif self.store.subject_message(incident_id, key).startswith("logged "):
                message = f"not logged for {q} min"
            else:
                message = f"fewer than {many} such errors in {window} min, for {q} min"
            signals.append(
                Signal(
                    source=SOURCE,
                    subject=subject,
                    status=SignalStatus.OK,
                    message=message,
                    ts=now,
                )
            )
        return signals

    async def _judge(
        self,
        subject: str,
        entries: list[dict[str, str]],
        now: datetime,
        learning: bool,
        matched_pattern: bool,
        pending: dict[str, datetime],
    ) -> Signal | None:
        """Count the lines of one source and say what its burst is, if it has one."""
        key = f"{SOURCE}:{subject}"
        threshold = self.cfg.errors_to_open
        window = timedelta(seconds=self.cfg.window_s)
        most = max(MAX_WINDOW_LINES, threshold)
        state = self._windows.setdefault(subject, _Window())
        known = self.store.journal_patterns(subject, now)
        known.update({kind: (at, at) for kind, at in pending.items()})
        incident = self.store.find_active_by_key(key)
        real = incident if incident and incident.severity is not Severity.INFO else None
        began = real.down_since if real else None

        def own(kind: str) -> bool:
            return kind not in known or (began is not None and known[kind][0] >= began)

        burst = _Burst()
        new = sum(1 for _, kind in state.lines if kind not in known)
        mine = sum(1 for _, kind in state.lines if own(kind))
        above = new_above = False
        cache: dict[str, str] = {}
        unknown_now: set[str] = set()

        def drop_oldest() -> None:
            nonlocal new, mine
            _, kind = state.lines.popleft()
            new -= kind not in known
            mine -= own(kind)

        for i, e in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            message = e["message"]
            head = message[:600]
            kind = cache.get(head) or cache.setdefault(head, pattern_hash(message))
            # Lines read late count at their own time, or an hour of them looks like a burst.
            logged = logged_at(e, now)
            at = logged if self._error_read.late else now
            state.lines.append((at, kind))
            _push_newest(state.newest, logged, threshold)
            if own(kind):
                mine += 1
                _push_newest(state.newest_own, logged, threshold)
            if kind not in known:
                new += 1
                unknown_now.add(kind)
                if kind not in state.texts and len(state.texts) < MAX_TEXTS:
                    state.texts[kind] = message[:TEXT_CHARS]
            while len(state.lines) > most or at - state.lines[0][0] > window:
                drop_oldest()
            if len(state.lines) >= threshold:
                burst.count = max(burst.count, len(state.lines))
                burst.kinds.update([kind] if above else (k for _, k in state.lines))
                above = True
                self._any_burst[subject] = at
                burst.last = logged
            else:
                above = False
            if mine >= threshold and own(kind):
                burst.own_count = max(burst.own_count, mine)
                self._own_burst[subject] = at
                burst.last = logged
            if new >= threshold:
                burst.new_count = max(burst.new_count, new)
                burst.last = logged
                if not new_above:
                    burst.new_kinds.update(k for _, k in state.lines if k not in known)
                elif kind not in known:
                    burst.new_kinds[kind] += 1
                new_above = True
            else:
                new_above = False
        # Measured against how far the log has been read, not the clock: a read in pieces
        # brings lines that are old already, and a burst may be cut in two.
        until = self._error_read.since or now
        while state.lines and until - state.lines[0][0] > window:
            drop_oldest()

        held = self._held.get(subject)
        if held is not None:
            # A burst of new lines is over when its own lines are; other noise is no part.
            if held.severity is Severity.INFO:
                over = len(state.lines) < threshold and not burst.count
            else:
                over = mine < threshold and not (burst.own_count or burst.new_count)
            if over:
                del self._held[subject]
                held = None
        newly = False
        had = held
        if (
            not learning
            and not matched_pattern
            and (held is None or held.severity is Severity.INFO)
        ):
            if burst.new_count and real is None and self._noisy(key, now):
                held = held or self._quiet_burst(burst.count, "noisy")
            elif burst.new_count:
                held, newly = self._new_burst(burst, state), True
            elif burst.own_count and real is not None:
                # The reported errors go on: after a restart, or a pause in the burst.
                held = self._going_on(burst.own_count)
            if held is not None:
                self._held[subject] = held
        if held is None and burst.count and not matched_pattern:
            held = self._held[subject] = self._quiet_burst(
                burst.count, "learning" if learning else "known"
            )

        if held is not None and burst.last is not None:
            if burst.last >= self._started:
                held.earlier, held.more = "", {}  # it goes on now
            elif held is not had:
                held.earlier, held.more = self._earlier(burst.last, now)
        about_new = began is not None and any(first >= began for first, _ in known.values())
        write = self._learn(subject, burst, known, now, learning, matched_pattern, newly)
        if about_new:  # the incident about new lines is open: more of them are part of it
            write |= unknown_now
        if write:
            rows = [(subject, kind) for kind in write]
            self._try_save(lambda: self.store.save_journal_patterns(rows, now))
        kept = {kind for _, kind in state.lines}
        state.texts = {k: v for k, v in state.texts.items() if k in kept}
        if not state.lines:
            del self._windows[subject]

        if held is None or matched_pattern:
            return None
        heap = state.newest_own if held.severity is not Severity.INFO else state.newest
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=held.text,
            severity=held.severity,
            ts=now,
            details=held.more | ({} if held.why == "new" else {"why": held.why}),
            # A recovered incident that new errors bring back must quote those, not the old.
            retitle=held.why == "new" and real is None,
            since=heap[0] if heap else None,
        )

    def _noisy(self, key: str, now: datetime) -> bool:
        return self.store.minor_incidents(key, now - NOISY_WINDOW) >= NOISY_INCIDENTS

    def _quiet_burst(self, count: int, why: str) -> _Held:
        message = f"{count} errors in {self.cfg.window_s // 60} min"
        return _Held(message, Severity.INFO, why)

    def _going_on(self, count: int) -> _Held:
        message = f"{count} new errors in {self.cfg.window_s // 60} min"
        return _Held(message, Severity.MINOR, "new")

    def _new_burst(self, burst: _Burst, state: _Window) -> _Held:
        message = f"{burst.new_count} new errors in {self.cfg.window_s // 60} min"
        quote = ""
        # The most frequent new line of which the text is still here.
        for kind, _ in burst.new_kinds.most_common():
            if kind in state.texts:
                # Redacted whole, then cut: half a secret no longer looks like one.
                line = self.redact(state.texts[kind]).strip().partition("\n")[0]
                quote = f': "{one_line(line, LINE_CHARS)}"'
                break
        return _Held(message, Severity.MINOR, "new", quote)

    def _learn(
        self,
        subject: str,
        burst: _Burst,
        known: dict[str, tuple[datetime, datetime]],
        now: datetime,
        learning: bool,
        matched_pattern: bool,
        newly: bool,
    ) -> set[str]:
        """The kinds to save now; those of a reported burst wait for the next check."""
        # Known kinds that were part of a burst are seen again: written at most once a day.
        write = {k for k in burst.kinds if k in known and now - known[k][1] >= REFRESH}
        unknown = {k for k in burst.kinds if k not in known}
        if learning and not matched_pattern:
            write |= unknown
        if newly:
            for kind in set(burst.new_kinds) | unknown:
                if len(self._unsaved) < PATTERNS_KEPT:
                    self._unsaved[subject, kind] = now
        return write
