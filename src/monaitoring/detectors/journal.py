"""Journal errors: bursts of priority <= err per unit, and known-bad patterns at any priority.

Polled (every `interval_s`) rather than followed, which costs one short journalctl run per
cycle and never leaves a process behind. Entries are de-duplicated by their realtime stamp,
so the overlap between two polls is never counted twice.
"""

from __future__ import annotations

import fnmatch
import re
from collections import deque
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


def _subject(entry: dict[str, str]) -> str:
    if entry["unit"]:
        return entry["unit"]
    if entry["transport"] == "kernel":
        return "kernel"
    return entry["identifier"] or "unknown"


class JournalDetector:
    name = "journal"

    def __init__(self, cfg: JournalSettings, journal: Journal, store: Store) -> None:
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
                hit_pattern[subject] = (pattern, e["message"][:300])
            self._last_error[subject] = now
        for e in errors:
            subject = _subject(e)
            if self._ignored(subject):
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
