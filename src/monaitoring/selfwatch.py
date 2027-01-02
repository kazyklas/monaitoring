"""monaitoring watches itself: has every check and every loop done its work lately?

The state is kept in memory and read directly by health, the heartbeat, the metrics and the
dashboard, so a dead loop is seen even when nothing can open an incident about it. Time is
the monotonic clock: it stands still while the computer sleeps, so a laptop that wakes up
has nothing to report, and neither has a monaitoring that is just starting.

A check (or a loop that finishes passes) is broken when it had no success for
max(5 min, 3 x interval). A loop is also broken when it keeps ending with an error.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import traceback
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime

import httpx
from pydantic import BaseModel

from .models import one_line, utcnow

log = logging.getLogger(__name__)

BROKEN_AFTER_S = 300.0  # no success for this long (or for 3 intervals) is broken
LIMIT_S = 120.0  # no check may take longer than this (or than 3 intervals)
SLOW_MARGIN_S = 30.0  # on top of the longest a check is allowed to take by its own settings
MAX_LIMIT_S = 24 * 3600.0
RESTART_AFTER_S = 30.0  # a loop that ended is started again after this
ERROR_CHARS = 200

# Every check and loop, and what monaitoring cannot do while it is broken. The names are the
# only values of the metric label `check`, and every detector must be listed (a test).
CANNOT = {
    "http-probe": "check the addresses in probes",
    "tls": "check the TLS certificates",
    "checks": "check the folder of result files and the exporters",
    "dns": "check name resolution",
    "resources": "check disks and memory",
    "gpu": "watch the graphics card",
    "storage": "check RAID and file systems",
    "drives": "check the health of the drives",
    "crashes": "check for crashes and hardware errors",
    "sensors": "check the temperatures and fans",
    "pressure": "check swap and system pressure",
    "network": "check the network",
    "publicname": "check whether names point to this home",
    "domains": "check when domain names run out",
    "journal": "check the system log for errors",
    "journal-watch": "check that the system log can be read",
    "containers": "check the containers",
    "systemd-watch": "check that systemd answers",
    "systemd-recovery": "check whether failed units came back",
    "systemd-scan": "check the services",
    "systemd-timers": "check the timers",
    "jobs": "check whether backups and other jobs ran",
    "logins": "check for logins from new networks",
    "accounts": "check for new users and administrators",
    "user-units": "check for services of normal users",
    "user-containers": "check for containers of normal users",
    "upkeep": "check the clock, a needed restart and the end of support",
    "updates": "check for waiting updates",
    "power": "watch the battery backup",
    "vpn": "check the VPN",
    "machines": "check the virtual machines",
    # loops
    "sweep": "follow up on open incidents",
    "outbox": "send notifications",
    "vitals": "read the values of the host",
    "selfcheck": "report on its own checks",
    "prune": "delete old data",
    "history": "keep the history of the values of the host",
    "discovery": "look for services behind the proxy",
    "digest": "send the daily digest",
    "heartbeat": "send the heartbeat",
    "timezone": "read the time zone of the computer",
    "nixos": "read the NixOS repository",
    "images": "check the container images",
}

# Starts only at the start of a word and never backtracks, so a long text costs no more.
_ADDRESS = re.compile(r"(?<![a-z0-9+.-])[a-z0-9+.-]++://\S+", re.I)


class BrokenCheck(BaseModel):
    check: str  # the name, e.g. "containers"
    title: str  # "monaitoring cannot check the containers"
    error: str  # short, already redacted
    since: datetime  # the last success, or the start


def title_of(name: str) -> str:
    return f"monaitoring cannot {CANNOT.get(name, f'run {name}')}"


def check_limit(interval_s: float, slow_s: float = 0) -> float:
    """How long one run of a check may take. `slow_s`: what its settings allow it to take."""
    slow = slow_s + SLOW_MARGIN_S if slow_s else 0.0
    return min(MAX_LIMIT_S, max(LIMIT_S, 3 * interval_s, slow))


@dataclass
class _Entry:
    window_s: float | None  # None: finishes no passes; only its endings count
    last: float  # monotonic time of the last success, or of the start
    since: datetime
    succeeded: bool = False
    error: str = ""
    failures: int = 0  # in a row
    ended: int = 0  # how often it ended without running well in between
    ended_at: float = 0.0  # the first of those
    started_at: float = 0.0  # the latest start
    running: bool = True


@dataclass
class Selfwatch:
    redact: Callable[[str], str] = str
    # Errors that another alarm reports already (a full disk): such a pass counts as done.
    excused: Callable[[BaseException], bool] = lambda exc: False
    clock: Callable[[], float] = field(default=lambda: time.monotonic())
    # One entry for each name, or for each part of it (the outbox has one per channel).
    _entries: dict[tuple[str, str], _Entry] = field(default_factory=dict)

    def watch(
        self,
        name: str,
        *,
        interval_s: float = 0,
        slow_s: float = 0,
        passes: bool = True,
        part: str = "",
    ) -> None:
        """Start to watch. `passes=False`: a loop that only has to keep running."""
        now = self.clock()
        slow = min(slow_s, MAX_LIMIT_S) + SLOW_MARGIN_S + interval_s if slow_s else 0.0
        window = max(BROKEN_AFTER_S, 3 * interval_s, slow) if passes else None
        self._entries[name, part] = _Entry(window, now, utcnow(), started_at=now)

    def names(self) -> list[str]:
        return list(dict.fromkeys(name for name, _ in self._entries))

    def ok(self, name: str, part: str = "") -> None:
        entry = self._entries.get((name, part))
        if entry is None:
            return
        entry.last, entry.since = self.clock(), utcnow()
        entry.succeeded, entry.failures, entry.error = True, 0, ""

    def alive(self, name: str, part: str = "") -> None:
        """A long pass makes progress. After a failed pass only a finished one counts."""
        entry = self._entries.get((name, part))
        if entry is not None and not entry.failures:
            entry.last, entry.since = self.clock(), utcnow()

    def failed(self, name: str, exc: BaseException, part: str = "") -> bool:
        """True when this is news worth a traceback: the first failure in a row, and not
        one that another alarm has told about already."""
        if self.excused(exc):
            self.ok(name, part)
            return False
        entry = self._entries.get((name, part))
        if entry is None:
            return True  # not watched: nothing is known about earlier ones
        entry.failures += 1
        entry.error = self.describe(exc)
        return entry.failures == 1

    def started(self, name: str) -> None:
        entry = self._entries.get((name, ""))
        if entry is not None:
            self._forget_endings(entry)
            entry.started_at, entry.running = self.clock(), True

    def ended(self, name: str, exc: BaseException) -> None:
        """The loop is gone, with this error."""
        if self.excused(exc):
            return
        entry = self._entries.get((name, ""))
        if entry is None:
            return
        self._forget_endings(entry)
        entry.ended += 1
        if entry.ended == 1:
            entry.ended_at = self.clock()
            if entry.window_s is None:
                entry.since = utcnow()  # no passes to go by: broken since it first ended
        entry.running = False
        entry.error = self.describe(exc)

    def describe(self, exc: BaseException) -> str:
        """Type and short text. No addresses: they can hold keys, and health is open to all."""
        kind = type(exc).__name__
        if isinstance(exc, httpx.HTTPError | httpx.InvalidURL):
            return kind
        text = _ADDRESS.sub("[address]", self.redact(str(exc)))
        return one_line(f"{kind}: {text}" if text else kind, ERROR_CHARS)

    def _forget_endings(self, entry: _Entry) -> None:
        """A loop that has run for a while since its last start does not "keep ending"."""
        if entry.running and self.clock() - entry.started_at >= BROKEN_AFTER_S:
            entry.ended = 0

    def _is_broken(self, entry: _Entry) -> bool:
        self._forget_endings(entry)
        now = self.clock()
        if entry.ended >= 2 and now - entry.ended_at >= BROKEN_AFTER_S:
            return True
        return entry.window_s is not None and now - entry.last >= entry.window_s

    def healthy(self, name: str) -> bool:
        """True once there is proof that it works: what closes an incident about it."""
        entries = [e for (n, _), e in self._entries.items() if n == name]
        if not entries or any(self._is_broken(e) for e in entries):
            return False
        return all(
            e.succeeded and not e.failures
            if e.window_s is not None
            else e.running and self.clock() - e.started_at >= BROKEN_AFTER_S
            for e in entries
        )

    def failing(self, name: str) -> bool:
        """Whether the check fails at the moment: its last run, or too long without one."""
        entries = [e for (n, _), e in list(self._entries.items()) if n == name]
        return any(e.failures or self._is_broken(e) for e in entries)

    def broken(self) -> list[BrokenCheck]:
        found: dict[str, BrokenCheck] = {}
        for (name, _), entry in list(self._entries.items()):
            if name not in found and self._is_broken(entry):
                minutes = int((self.clock() - entry.last) // 60)
                found[name] = BrokenCheck(
                    check=name,
                    title=title_of(name),
                    error=entry.error or f"no result for {minutes} minutes",
                    since=entry.since,
                )
        return list(found.values())


async def supervise(
    watch: Selfwatch,
    name: str,
    run: Callable[[], Awaitable[object]],
    *,
    restart_s: float = RESTART_AFTER_S,
) -> None:
    """Run a loop for ever. One that ends is logged and started again."""
    said = ""
    while True:
        watch.started(name)
        began = watch.clock()
        error: BaseException
        try:
            await run()
            error = RuntimeError("the loop ended")
        except asyncio.CancelledError as exc:
            task = asyncio.current_task()
            if task is None or task.cancelling():
                raise  # we are being stopped
            error = exc  # something inside was cancelled, not us
        except Exception as exc:
            error = exc
        watch.ended(name, error)
        if watch.clock() - began >= BROKEN_AFTER_S:
            said = ""
        if type(error).__name__ == said:
            log.debug("loop %s stopped again (%s)", name, said)
        else:
            said = type(error).__name__
            trace = "".join(traceback.format_exception(error))
            log.error(
                "loop %s stopped; starting it again in %.0f s\n%s",
                name,
                restart_s,
                _ADDRESS.sub("[address]", watch.redact(trace)),
            )
        await asyncio.sleep(restart_s)
