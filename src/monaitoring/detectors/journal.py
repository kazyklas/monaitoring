"""Journal errors: bursts of priority <= err per unit, and known-bad patterns at any priority.

Kills for lack of memory are left out of both reads while the resources detector reports them by
name (`oomkills.is_reported_kill`).

Lines from containers are the exception: Podman's and Docker's journald log drivers give
everything a container prints on stderr priority err, and many programs log INFO lines and
access logs (every health check) to stderr. For those lines the level written in the text
decides (`container_stderr`, see `container_line_is_error`).

Polled (every `interval_s`) rather than followed, which costs one short journalctl run per
cycle and never leaves a process behind. The two reads, errors and patterns, each keep their
own window and mark (`journalwatch.LogRead`): a failed one is read again with the next check,
and entries are de-duplicated by their realtime stamp.
"""

from __future__ import annotations

import asyncio
import fnmatch
import heapq
import re
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial

from ..config import JournalDetector as JournalSettings
from ..host import Journal
from ..models import Severity, Signal, SignalStatus, utcnow
from ..oomkills import is_reported_kill
from ..store import Store
from .journalwatch import LogRead

SOURCE = "journal"
# Patterns that point at a shared cause, so the incident joins e.g. the DNS one.
CAUSES = {
    "name or service not known": "dns",
    "temporary failure in name resolution": "dns",
    "out of memory": "oom",
}
OWN = ("monaitoring.service", "monaitoring-report@*.service")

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


def _subject(entry: dict[str, str]) -> str:
    if entry["unit"]:
        return entry["unit"]
    if entry["transport"] == "kernel":
        return "kernel"
    return entry["identifier"] or "unknown"


def _logged_at(entry: dict[str, str], now: datetime) -> datetime:
    try:
        return min(now, datetime.fromtimestamp(int(entry["ts"]) / 1e6, UTC))
    except (ValueError, OverflowError, OSError):
        return now


class JournalDetector:
    name = "journal"

    def __init__(
        self,
        cfg: JournalSettings,
        journal: Journal,
        store: Store,
        redact: Callable[[str], str] = str,
        health: list[LogRead] | None = None,
        kills_reported_elsewhere: bool = False,
    ) -> None:
        self.kills_reported_elsewhere = kills_reported_elsewhere
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self._error_read = LogRead("errors", cfg.interval_s)
        self._match_read = LogRead("patterns", cfg.interval_s)
        self._health = [] if health is None else health  # the reads made, for the watch
        self._errors: dict[str, deque[datetime]] = {}
        # When the newest `errors_to_open` of those lines were written (a heap): a burst
        # needs that many, so it says since when (`Signal.since`).
        self._newest: dict[str, list[datetime]] = {}
        self._last_error: dict[str, datetime] = {}
        self._started = utcnow()
        self._pattern_re = "|".join(re.escape(p) for p in cfg.patterns) if cfg.patterns else None

    def _ignored(self, subject: str) -> bool:
        return any(fnmatch.fnmatchcase(subject, p) for p in (*OWN, *self.cfg.ignore_units))

    def _left_out(self, entry: dict[str, str]) -> bool:
        return self.kills_reported_elsewhere and is_reported_kill(entry)

    def _counts(self, entry: dict[str, str]) -> bool:
        if not entry.get("container"):
            return True
        mode = self.cfg.container_stderr
        return mode == "count" or (mode == "level" and container_line_is_error(entry["message"]))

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
        errors = await self._read(self._error_read, now, priority=3)
        complete = self._error_read.complete
        matches = []
        if self._pattern_re:
            matches = await self._read(self._match_read, now, grep=self._pattern_re)
            complete = complete and self._match_read.complete

        window = timedelta(seconds=self.cfg.window_s)
        signals: list[Signal] = []
        hit_pattern: dict[str, tuple[str, str]] = {}
        written: dict[str, datetime] = {}  # the newest line that matched a pattern
        for e in matches:
            subject = _subject(e)
            if self._ignored(subject) or self._left_out(e):
                continue
            lowered = e["message"].lower()
            pattern = next((p for p in self.cfg.patterns if p.lower() in lowered), None)
            if pattern:
                logged = _logged_at(e, now)
                written[subject] = max(logged, written.get(subject, logged))
            if pattern and subject not in hit_pattern:
                # Redact before cutting: half a secret no longer looks like one.
                hit_pattern[subject] = (pattern, self.redact(e["message"])[:300])
                if len(e["message"]) > 4096:
                    await asyncio.sleep(0)  # hundreds of very long lines: let others run
            self._last_error[subject] = now
        bursts: dict[str, int] = {}
        for e in errors:
            subject = _subject(e)
            if self._ignored(subject) or not self._counts(e) or self._left_out(e):
                continue
            # Lines read late count at their own time, or an hour of them looks like a burst.
            at = _logged_at(e, now) if self._error_read.late else now
            times = self._errors.setdefault(subject, deque())
            times.append(at)
            newest = self._newest.setdefault(subject, [])
            heapq.heappush(newest, _logged_at(e, now))
            if len(newest) > self.cfg.errors_to_open:
                heapq.heappop(newest)
            while at - times[0] > window:
                times.popleft()
            if len(times) >= self.cfg.errors_to_open:
                bursts[subject] = max(len(times), bursts.get(subject, 0))
            self._last_error[subject] = now

        for subject, (pattern, line) in hit_pattern.items():
            signals.append(
                Signal(
                    source=SOURCE,
                    subject=subject,
                    status=SignalStatus.FAILING,
                    message=f"logged {pattern!r}",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker=CAUSES.get(pattern.lower()),
                    details={"line": line},
                    since=written[subject],
                )
            )
        for subject, times in list(self._errors.items()):
            while times and now - times[0] > window:
                times.popleft()
            newest = self._newest.get(subject, [])
            if not times:
                del self._errors[subject]
                self._newest.pop(subject, None)
            count = max(len(times), bursts.get(subject, 0))  # also a burst of a missed time
            if count >= self.cfg.errors_to_open and subject not in hit_pattern:
                minutes = self.cfg.window_s // 60
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.FAILING,
                        message=f"{count} errors in {minutes} min",
                        severity=Severity.MINOR,
                        ts=now,
                        since=newest[0] if newest else None,
                    )
                )

        # Quiet long enough: clear. Subjects from before a restart count from the start.
        # Nothing is called quiet while part of the log has not been read.
        quiet = timedelta(seconds=self.cfg.quiet_s)
        failing = self.store.active_failing_keys(f"{SOURCE}:") if complete else []
        for _incident_id, _key, subject in failing:
            last = self._last_error.get(subject, self._started)
            if now - last >= quiet:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.OK,
                        message=f"no errors for {self.cfg.quiet_s // 60} min",
                        ts=now,
                    )
                )
        return signals
