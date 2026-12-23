"""Journal errors: bursts of priority <= err per unit, and known-bad patterns at any priority.

Lines from containers are the exception: Podman's and Docker's journald log drivers give
everything a container prints on stderr priority err, and many programs log INFO lines and
access logs (every health check) to stderr. For those lines the level written in the text
decides (`container_stderr`, see `container_line_is_error`).

Polled (every `interval_s`) rather than followed, which costs one short journalctl run per
cycle and never leaves a process behind. Entries are de-duplicated by their realtime stamp,
so the overlap between two polls is never counted twice.
"""

from __future__ import annotations

import fnmatch
import re
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta

from ..config import JournalDetector as JournalSettings
from ..host import Journal
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store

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


class JournalDetector:
    name = "journal"

    def __init__(
        self,
        cfg: JournalSettings,
        journal: Journal,
        store: Store,
        redact: Callable[[str], str] = str,
    ) -> None:
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self._since: datetime | None = None
        self._last_ts = 0
        self._errors: dict[str, deque[datetime]] = {}
        self._last_error: dict[str, datetime] = {}
        self._started = utcnow()
        self._pattern_re = "|".join(re.escape(p) for p in cfg.patterns) if cfg.patterns else None

    def _ignored(self, subject: str) -> bool:
        return any(fnmatch.fnmatchcase(subject, p) for p in (*OWN, *self.cfg.ignore_units))

    def _counts(self, entry: dict[str, str]) -> bool:
        if not entry.get("container"):
            return True
        mode = self.cfg.container_stderr
        return mode == "count" or (mode == "level" and container_line_is_error(entry["message"]))

    def _fresh(self, entries: list[dict[str, str]] | None) -> list[dict[str, str]]:
        out = []
        for e in entries or []:
            try:
                ts = int(e["ts"])
            except ValueError:
                continue
            if ts > self._last_ts:
                out.append(e)
        return out

    async def check(self) -> list[Signal]:
        if not self.journal.available:
            return []
        now = utcnow()
        since = self._since or now - timedelta(seconds=self.interval_s)
        self._since = now
        errors = self._fresh(await self.journal.entries(since=since, until=now, priority=3))
        matches = (
            self._fresh(await self.journal.entries(since=since, until=now, grep=self._pattern_re))
            if self._pattern_re
            else []
        )
        for e in errors + matches:
            self._last_ts = max(self._last_ts, int(e["ts"]))

        window = timedelta(seconds=self.cfg.window_s)
        signals: list[Signal] = []
        hit_pattern: dict[str, tuple[str, str]] = {}
        for e in matches:
            subject = _subject(e)
            if self._ignored(subject):
                continue
            lowered = e["message"].lower()
            pattern = next((p for p in self.cfg.patterns if p.lower() in lowered), None)
            if pattern and subject not in hit_pattern:
                # Redact before cutting: half a secret no longer looks like one.
                hit_pattern[subject] = (pattern, self.redact(e["message"])[:300])
            self._last_error[subject] = now
        for e in errors:
            subject = _subject(e)
            if self._ignored(subject) or not self._counts(e):
                continue
            self._errors.setdefault(subject, deque()).append(now)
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
                )
            )
        for subject, times in list(self._errors.items()):
            while times and now - times[0] > window:
                times.popleft()
            if not times:
                del self._errors[subject]
                continue
            if len(times) >= self.cfg.errors_to_open and subject not in hit_pattern:
                minutes = self.cfg.window_s // 60
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.FAILING,
                        message=f"{len(times)} errors in {minutes} min",
                        severity=Severity.MINOR,
                        ts=now,
                    )
                )

        # Quiet long enough: clear. Subjects from before a restart count from the start.
        quiet = timedelta(seconds=self.cfg.quiet_s)
        for _incident_id, _key, subject in self.store.active_failing_keys(f"{SOURCE}:"):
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
