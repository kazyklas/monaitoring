"""RAID arrays (md), ZFS pools, Btrfs, and errors that file systems count or log.

Two kinds of problem. A missing or failed drive is a state: the incident opens, and clears when
the array is whole again. Errors of a file system are events: nobody ever says that they are
fixed, so the engine closes their incident after 24 h without new ones (`Engine.ttl`, prefix
`EVENT_PREFIX`).

What was seen is kept in one row of `meta`, saved only after the engine has the signals of a
check: the error counters, the drives that NAS firmware leaves empty, and the drive that the
ZFS event daemon named. After a crash the same signal is sent again and joins its incident.
"""

from __future__ import annotations

import copy
import json
import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import partial
from typing import Any

from ..config import StorageDetector as StorageSettings
from ..disks import READ_ONLY_MARKER
from ..host import Journal
from ..models import Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from ..volumes import (
    DAMAGE_GREP,
    MOST_ON,
    ZED_GREP,
    Array,
    Btrfs,
    Found,
    Pool,
    Reader,
    drive_marks,
    drive_names,
    parse_damage,
    parse_zed,
)
from .journalwatch import LogPosition, LogRead, logged_at

log = logging.getLogger(__name__)

SOURCE = "storage"
META = "storage"
DRIVE_LOST = "drive-lost"
EVENT_SUBJECT = "file system of "
EVENT_PREFIX = f"{SOURCE}:{EVENT_SUBJECT}"
EVENT_TTL_S = 86400
CHECKS_TO_OPEN = 2  # for an array that was not seen whole since the start
CHECKS_TO_GIVE_UP = 2  # for one that is gone
NAS_PLACES = 8  # RAID1 with this many places or more: most of them are empty on purpose
# How many drives may be missing before the array stops. RAID1 needs one; for RAID10 it
# depends on which ones they are.
MAY_MISS = {"raid4": 1, "raid5": 1, "raid6": 2}
ZED_FRESH = timedelta(hours=1)
MOST_COUNTERS = 256
LINE_CHARS = 120


def _on(points: list[str]) -> str:
    return ", ".join(points[:MOST_ON]) if points else "its data"


def _has(points: list[str]) -> str:
    return "have" if len(points[:MOST_ON]) > 1 else "has"


def _protection(points: list[str], none: bool) -> str:
    return f"{_on(points)} {_has(points)} {'no' if none else 'less'} protection now"


def _count(number: int, one: str) -> str:
    return f"{number} {one if number == 1 else one + 's'}"


def _stopped(a: Array) -> str:
    """Why the array does not work, or ""."""
    if a.degraded is not None and a.degraded > MAY_MISS.get(a.level, max(0, a.drives - 1)):
        # The kernel says "broken" only while nothing waits to be written, and old ones never.
        return f"only {_count(max(0, a.drives - a.degraded), 'drive')} of {a.drives} left"
    return f"state {a.state}" if a.state in ("broken", "inactive") else ""


def _failed(a: Array) -> str:
    """ "drives sda1, sdb1 failed, ", or "" when Linux does not say which."""
    if not a.failed:
        return ""
    return f"{'drives' if len(a.failed) > 1 else 'drive'} {', '.join(a.failed[:MOST_ON])} failed, "


def _date(seconds: int) -> str:
    try:
        then = datetime.fromtimestamp(seconds).astimezone()
    except (ValueError, OverflowError, OSError):
        return ""
    return f"{then.day} {then:%b %Y}"


def _when(text: str, now: datetime) -> datetime:
    try:
        then = datetime.fromisoformat(text)
        return then if then.tzinfo else now
    except ValueError:
        return now


class StorageDetector:
    name = "storage"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: StorageSettings,
        reader: Reader,
        store: Store,
        close: Callable[[int, str, str, str], None],
        *,
        journal: Journal | None = None,
        redact: Callable[[str], str] = str,
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
    ) -> None:
        self.interval_s = cfg.interval_s
        self.reader = reader
        self.store = store
        self.close = close
        self.journal = journal
        self.redact = redact
        self.position = position
        self._health = [] if health is None else health
        self._damage = LogRead("file system messages", cfg.interval_s)
        self._zed = LogRead("ZFS events", cfg.interval_s)
        if position is not None and journal is not None and journal.available:
            position.follow(self._damage, utcnow())
            position.follow(self._zed, utcnow())
        self.found: Found | None = None  # of the last check, for the coverage page
        self._whole: set[str] = set()  # arrays that were fine in this run
        self._bad: dict[str, int] = {}  # array -> checks in a row
        self._gone: dict[str, int] = {}  # key -> checks in a row
        self._percent: dict[str, tuple[int, str]] = {}  # array -> (step of 10, "43")
        self._saved = ""
        self._memory: dict[str, Any] = {
            "counters": {},
            "nas": {},
            "mismatch": [],
            "zed": {},
            "stopped": [],
        }
        self._next = self._memory
        self._load()

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read what was seen of RAID and file systems")
            return
        if text is None:
            return
        try:
            data = json.loads(text)
            memory = {
                "counters": {str(k): int(v) for k, v in data["counters"].items()},
                "nas": {str(k): int(v) for k, v in data["nas"].items()},
                "mismatch": [str(n) for n in data["mismatch"]],
                "stopped": [str(n) for n in data["stopped"]],
                "zed": {str(k): [str(v[0]), str(v[1]), str(v[2])] for k, v in data["zed"].items()},
            }
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
            log.warning("what was seen of RAID and file systems is damaged; starting anew")
            return
        self._memory = self._next = memory
        self._saved = text

    def handed_over(self) -> None:
        """The engine has the signals of the last check: what it saw can be saved."""
        self._memory = self._next
        self._damage.confirm()
        self._zed.confirm()
        if self.position is not None:
            self.position.save(utcnow())
        text = json.dumps(self._memory, sort_keys=True)
        if text == self._saved or (not self._saved and not any(self._memory.values())):
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = text

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        now = utcnow()
        found = self.found = await self.reader.read()
        memory = self._next = copy.deepcopy(self._memory)
        await self._zed_lines(found, memory, now)
        out: list[Signal] = []
        present: set[str] = set()
        for array in found.arrays:
            if array.container:
                continue
            present.add(f"RAID {array.name}")
            out += self._array(array, memory, now)
        for pool in found.pools:
            present.add(f"ZFS pool {pool.name}")
            out.append(self._pool(pool, memory, now))
        for btrfs in found.btrfs:
            present.add(f"Btrfs {btrfs.name}")
            out.append(self._btrfs(btrfs, now))
        events = {s.subject: s for s in await self._damage_lines(found, now)}
        events.update({s.subject: s for s in self._counters(found, memory, now)})
        out += events.values()
        self._give_up(present, found)
        if not found.unknown:
            memory["stopped"] = [s for s in memory["stopped"] if s in present]
        for signal in [s for s in out if s.worse][1:]:
            signal.worse = False  # a dead controller stops several arrays: one message
        return [self._clean(s) for s in out]

    def _clean(self, signal: Signal) -> Signal:
        """Names of pools, labels and mount points, and log lines, are text from outside."""
        signal.subject = one_line(self.redact(signal.subject), 120)
        signal.message = self.redact(signal.message)
        return signal

    def _give_up(self, present: set[str], found: Found) -> None:
        """An array that was stopped or a pool that was exported: its incident closes, and
        nobody hears "Recovered"."""
        kinds = {"RAID ": "md", "ZFS pool ": "zfs", "Btrfs ": "btrfs"}
        seen = set()
        for incident_id, key, subject in self.store.active_failing_keys(f"{SOURCE}:"):
            kind = next((k for head, k in kinds.items() if subject.startswith(head)), None)
            here = {one_line(self.redact(s), 120) for s in present}
            if kind is None or kind in found.unknown or subject in here:
                continue
            seen.add(key)
            self._gone[key] = self._gone.get(key, 0) + 1
            if self._gone[key] >= CHECKS_TO_GIVE_UP:
                self.close(
                    incident_id, key, subject, "it is not there any more: stopped or removed"
                )
        self._gone = {k: v for k, v in self._gone.items() if k in seen}

    def _signal(
        self,
        subject: str,
        message: str,
        now: datetime,
        *,
        severity: Severity = Severity.CRITICAL,
        failing: bool = True,
        cause: str | None = DRIVE_LOST,
        event: bool = False,
        details: dict[str, object] | None = None,
        drive: list[str] | None = None,
    ) -> Signal:
        """`drive`: the devices of the one drive that this is about, if it is one."""
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING if failing else SignalStatus.OK,
            message=message,
            severity=severity,
            ts=now,
            cause_marker=cause if failing else None,
            retitle=not event,
            headline=not event,  # says more than "I/O error" in the log
            details=details or {},
            drive=drive_marks(drive) if drive else (),
        )

    def _works(self, signal: Signal, memory: dict[str, Any], works: bool) -> Signal:
        """An array or pool that stops is told again, although its incident was critical
        before: "no protection" and "does not work" are two very different things."""
        stopped = memory["stopped"]
        if works:
            memory["stopped"] = [s for s in stopped if s != signal.subject]
        elif signal.subject not in stopped:
            memory["stopped"] = [*stopped, signal.subject]
            signal.worse = True
        return signal

    # -- Linux RAID ---------------------------------------------------------------------------

    def _array(self, a: Array, memory: dict[str, Any], now: datetime) -> list[Signal]:
        subject = f"RAID {a.name}"
        lost = a.degraded or 0
        nas = a.level == "raid1" and a.drives >= NAS_PLACES
        if nas and a.degraded is not None:
            before = min(memory["nas"].get(a.name, lost), lost)
            memory["nas"][a.name] = before
            lost -= before
        details: dict[str, object] = {"drives": a.members, "state": a.state}
        mismatch = a.level in ("raid4", "raid5", "raid6") and a.mismatch > 0
        stopped = _stopped(a)
        # Only the one drive that failed, never all members: the next one that dies is news.
        lone = a.failed if len(a.failed) == 1 else None
        if stopped:
            message = (
                f"{_failed(a)}does not work ({stopped}): {_on(a.on)} cannot be used safely. "
                "Look at /proc/mdstat before you change anything."
            )
            signal = self._signal(subject, message, now, details=details, drive=lone)
        elif lost > 0:
            signal = self._degraded(a, lost, nas, now, details)
        elif mismatch and a.action in ("check", "repair"):
            return []  # the count starts again at 0: not known before the end
        elif mismatch:
            memory["mismatch"] = sorted({*memory["mismatch"], a.name})
            message = (
                "the last check found parts of the drives that do not match. Run a check again "
                "and look at the health of the drives."
            )
            signal = self._signal(
                subject, message, now, severity=Severity.MINOR, cause=None, details=details
            )
        elif a.name in memory["mismatch"] and a.action in ("check", "repair"):
            return []
        else:
            memory["mismatch"] = [n for n in memory["mismatch"] if n != a.name]
            self._bad.pop(a.name, None)
            self._percent.pop(a.name, None)
            self._whole.add(a.name)
            whole = self._signal(subject, "all drives are there", now, failing=False)
            return [self._works(whole, memory, True)]
        # Just after a boot an array can be half started for a moment.
        self._bad[a.name] = self._bad.get(a.name, 0) + 1
        if a.name not in self._whole and self._bad[a.name] < CHECKS_TO_OPEN:
            return []
        return [self._works(signal, memory, not stopped)]

    def _degraded(
        self, a: Array, lost: int, nas: bool, now: datetime, details: dict[str, object]
    ) -> Signal:
        here = a.drives - (a.degraded or 0)
        if a.level == "raid10":
            severity, protection = Severity.CRITICAL, f"parts of {_on(a.on)} have no protection now"
        else:
            # How many more drives may fail.
            spare = MAY_MISS[a.level] - lost if a.level in MAY_MISS else here - 1
            severity = Severity.MAJOR if spare > 0 else Severity.CRITICAL
            protection = _protection(a.on, none=spare <= 0)
        if nas:
            text = f"lost {_count(lost, 'drive')}: {protection}"
        else:
            text = f"runs with {here} of {a.drives} drives: {protection}"
        text = _failed(a) + text
        if a.action in ("recover", "resync"):
            shown = self._percent.get(a.name)
            # Without a number ("delayed", "none") the last one stays.
            if a.percent is not None and (shown is None or shown[0] != int(a.percent // 10)):
                shown = self._percent[a.name] = int(a.percent // 10), f"{a.percent:.0f}"
            progress = f"rebuild {shown[1]} %" if shown else "a rebuild is waiting to start"
            text += f", {progress}. Do not remove a drive until it is done."
        else:
            self._percent.pop(a.name, None)
            text += ". Put a working drive in its place, see the troubleshooting page of the docs."
        signal = self._signal(
            f"RAID {a.name}",
            text,
            now,
            severity=severity,
            details=details,
            drive=a.failed if len(a.failed) == 1 else None,
        )
        signal.new_numbers = True  # the rebuild is in the title
        return signal

    # -- ZFS and Btrfs ------------------------------------------------------------------------

    def _pool(self, p: Pool, memory: dict[str, Any], now: datetime) -> Signal:
        subject = f"ZFS pool {p.name}"
        # The drive that the event daemon named: [drive state, when, "seen" with a bad pool]
        named = memory["zed"].get(p.name)
        if named and named[2] != "seen" and now - _when(named[1], now) > ZED_FRESH:
            named = memory["zed"].pop(p.name) and None
        if p.state == "ONLINE":
            if named and named[2] == "seen":
                del memory["zed"][p.name]
            healthy = self._signal(subject, "the pool is healthy", now, failing=False)
            return self._works(healthy, memory, True)
        if p.state == "DEGRADED":
            text = "works, but a drive is missing or has errors"
        else:
            text = f"does not work (state {p.state})"
        drives: list[str] = []
        if named:
            named[2] = "seen"  # kept while the pool stays bad
            drive, _, state = named[0].partition(" ")
            text += f": drive {drive} is {state.lower()}"
            drives = [drive]
        text += f". Run zpool status {p.name} to see what to do."
        signal = self._signal(
            subject,
            text,
            now,
            details={"state": p.state, "drives": drives},
            drive=[d.removeprefix("/dev/") for d in drives],
        )
        return self._works(signal, memory, p.state == "DEGRADED")

    async def _zed_lines(self, found: Found, memory: dict[str, Any], now: datetime) -> None:
        if not found.pools:
            return
        for entry in await self._read_log(self._zed, now, grep=ZED_GREP):
            if not (parsed := parse_zed(entry)) or now - logged_at(entry, now) > ZED_FRESH:
                continue
            pool, drive, state = parsed
            if pool not in {p.name for p in found.pools}:
                continue
            if state == "ONLINE":
                memory["zed"].pop(pool, None)
            else:
                memory["zed"][pool] = [f"{drive} {state}", logged_at(entry, now).isoformat(), ""]

    def _btrfs(self, b: Btrfs, now: datetime) -> Signal:
        subject = f"Btrfs {b.name}"
        if not b.missing:
            return self._signal(subject, "all drives are there", now, failing=False)
        on = [b.name] if b.mounted else []
        text = (
            f"runs with {b.total - b.missing} of {b.total} drives: "
            f"{_protection(on, none=b.total - b.missing < 2)}. Run btrfs filesystem show to "
            "find the missing drive, then replace it."
        )
        return self._signal(subject, text, now, details={"drives": b.drives})

    # -- errors of file systems -----------------------------------------------------------------

    def _event(
        self,
        name: str,
        message: str,
        now: datetime,
        severity: Severity,
        cause: str,
        details: dict[str, object],
        drive: list[str] | None = None,
    ) -> Signal:
        return self._signal(
            EVENT_SUBJECT + name,
            message,
            now,
            severity=severity,
            cause=cause,
            event=True,
            details=details,
            drive=drive,
        )

    def _counters(self, found: Found, memory: dict[str, Any], now: datetime) -> list[Signal]:
        counters: dict[str, int] = memory["counters"]
        out: list[Signal] = []

        def grown(key: str, value: int) -> tuple[int, bool]:
            """(new errors, whether this is the first look)."""
            before = counters.pop(key, None)
            counters[key] = value  # the newest last, the oldest is forgotten first
            if before is None:
                return value, True
            return max(0, value - before), False

        for e in found.ext4:
            new, first = grown(f"ext4:{e.name}", e.errors)
            if not new:
                continue
            todo = "Check it with e2fsck while it is not mounted, see the docs."
            if first:
                when = _date(e.last_time) if e.last_time else ""
                last = f", the last on {when}" if when else ""
                severity = Severity.MINOR
                message = f"has {_count(new, 'old error')}{last}. {todo}"
            else:
                severity, message = Severity.MAJOR, f"has {_count(new, 'new error')}. {todo}"
            details = {"errors": e.errors, "function": e.last_func, "device": e.device}
            details["drives"] = drive_names([e.device])
            out.append(
                self._event(
                    e.name, message, now, severity, READ_ONLY_MARKER, details, drive=[e.device]
                )
            )
        for b in found.btrfs:
            new = old = 0
            for device, value in b.errors.items():
                count, first = grown(f"btrfs:{b.uuid}:{device}", value)
                if first:
                    old += count
                else:
                    new += count
            if not (new or old):
                continue
            todo = "Run btrfs device stats to find the drive, and check its health."
            if new:
                severity, message = Severity.MAJOR, f"has {_count(new, 'new error')}. {todo}"
            else:
                severity, message = Severity.MINOR, f"has {_count(old, 'old error')}. {todo}"
            details = {"drives": b.drives}
            one = b.drives if b.total == 1 else None
            out.append(self._event(b.name, message, now, severity, DRIVE_LOST, details, drive=one))
        while len(counters) > MOST_COUNTERS:
            del counters[next(iter(counters))]
        return out

    async def _damage_lines(self, found: Found, now: datetime) -> list[Signal]:
        if not found.logged_kinds:
            return []
        entries = await self._read_log(
            self._damage, now, grep=DAMAGE_GREP, matches=("_TRANSPORT=kernel",)
        )
        out: dict[str, Signal] = {}
        for entry in entries:
            if not (parsed := parse_damage(entry)):
                continue
            device, kind = parsed
            name = found.names.get(device, device)
            line = self.redact(entry["message"])  # before the cut
            earlier: str = ""
            more: dict[str, str] = {}
            if self.position is not None:
                earlier, more = self.position.earlier(logged_at(entry, now), now)
            said = one_line(line.partition("): ")[2], LINE_CHARS).rstrip(".")
            message = (
                f"{kind} reports damage: {said}{earlier}. Save what you need and check the "
                "file system."
            )
            out.setdefault(
                name,
                self._event(
                    name,
                    message,
                    now,
                    Severity.MAJOR,
                    READ_ONLY_MARKER,
                    {"line": line[:1000], "drives": drive_names([device]), **more},
                    drive=[device],
                ),
            )
        return list(out.values())

    async def _read_log(
        self, log_read: LogRead, now: datetime, **query: object
    ) -> list[dict[str, str]]:
        journal = self.journal
        if journal is None or not journal.available:
            return []
        if log_read not in self._health:
            self._health.append(log_read)
        fetch = partial(journal.entries, lines=400, **query)  # type: ignore[arg-type]
        return await log_read.read(now, lambda since, until: fetch(since=since, until=until)) or []
