"""Resources: disk, memory, and OOM kills. Graphics cards have a detector of their own (gpu.py).

Memory, disk space and file entries are a problem when they stay over the limit (`Held`), so
that one peak sends nothing and a value that sits at the limit sends one message.

Kills are read from the journal (kernel, systemd-oomd, earlyoom). The kernel's own counter
catches the kernel kills the journal does not show. It says so only after the journal could be
read, or when the time of the kill is too old to be read at all.

A disk that is expected and not mounted (expected.py) is reported after 3 checks in a row.
It ends when the disk is mounted again, when nobody expects it any more, or when a person
presses Resolve: then it is forgotten until it is seen again.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
import sqlite3
import time
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime
from functools import partial
from pathlib import Path, PurePosixPath

import httpx

from ..config import ResourcesDetector as ResourcesSettings
from ..containers import Engines
from ..disks import (
    CRITICAL_FREE,
    CRITICAL_PERCENT,
    FULL_MARKER,
    STATE_NOTE,
    DiskProblem,
    DiskUsage,
    Finding,
    judge,
    words,
)
from ..host import Journal, Vitals, VitalsReader, in_image
from ..memstat import read_vmstat
from ..models import Severity, Signal, SignalStatus, one_line, utcnow
from ..mounts import MISSING_MARKER, Missing, Mount, mount_unit, on_network, printable, within
from ..oomkills import (
    GREP,
    KERNEL_GREP,
    Context,
    find_kill,
    killed_pid,
    parse_context,
    why,
)
from ..powerhold import on_this_computer
from ..store import Store, is_storage_error
from ..usage import container_names, label, owner_of, size
from ..volumes import drive_marks, mount_table, mounted_devices
from .held import Held
from .journalwatch import LogPosition, LogRead, logged_at
from .pressure import MEMORY_MARKER

log = logging.getLogger(__name__)

OOM_SOURCE = "oom"
OOM_TTL_S = 1800  # an OOM kill is an event: its incident closes quietly after 30 min
CONTEXTS = 200  # lines about kills that wait for their "Killed process" line
FAILS_TO_OPEN = 3  # checks in a row
USERS_S = 5.0  # waited for the container API and for systemd, each
USERS_NAMED = 5
ON_PURPOSE = "If you took it out on purpose, press Resolve on the incident."
# A problem ends at once this far below its limit, else after this long below it.
MEMORY_CLEAR_POINTS = 5
DISK_CLEAR_POINTS = 2
DISK_CLEAR_FREE = 1.05  # of disk_free_gb
ASK_AGAIN_S = 6 * 3600.0  # what the container engines could free; Podman reads every file for it


def _since_boot() -> float:
    """Seconds since the computer started, also those it slept: a sleep must show as a gap."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _disk_problems(
    problems: list[DiskProblem],
    now: datetime,
    marks: dict[str, tuple[str, ...]],
    shared: set[str],
    servers: dict[str, str],
) -> list[Signal]:
    """A path that hangs or cannot be read, under the same key as a full disk. One that has
    not answered yet says nothing: not fine, and not broken."""
    return [
        Signal(
            source="disk",
            subject=p.path,
            status=SignalStatus.FAILING,
            message=f"disk {p.path} {p.reason}",
            severity=Severity.MAJOR,
            ts=now,
            retitle=True,
            drive=marks.get(p.path, ()),
            outside=p.path in shared,
            cause_marker=servers.get(p.path),
        )
        for p in problems
        if p.kind not in ("waiting", "missing")
    ]


def _words_of_missing(m: Missing) -> tuple[str, Severity, str]:
    """(what, how bad, what to do)."""
    mount = f"sudo mount {shlex.quote(m.point)}"
    line = m.line and printable(m.point) == m.point  # else nobody could type it
    again = f"run: {mount}" if line else "mount it again"
    if m.zfs:
        do = "Run: zpool status. If the pool is not listed, run: sudo zpool import."
    elif m.drive == "gone":
        do = f"Check cable and power, then restart the computer or {again}."
    elif m.drive == "unknown":
        do = f"Check that the drive is connected, then {again}."
    elif line:
        do = f"Run: {mount}. If that fails, look at the system log."
    else:
        do = "Mount it again, or look at the system log for the reason."
    if not m.seen:
        return "is in /etc/fstab but not mounted", Severity.MAJOR, do
    if m.drive == "gone":
        return "is missing: the drive is no longer connected", Severity.CRITICAL, do
    if m.drive == "connected":
        return "is not mounted, but the drive is connected", Severity.MAJOR, do
    return "is not mounted any more", Severity.MAJOR, do


def _on_network(path: str, table: dict[str, Mount]) -> bool:
    """Whether a path is on a file system of another computer."""
    for point in (path, *map(str, PurePosixPath(path).parents)):
        if found := table.get(point):
            return on_network(found.kind)
    return False


def _server(path: str, table: dict[str, Mount]) -> str:
    """The address of the server of an NFS or SMB mount, "" when it says none or is this
    computer."""
    for point in (path, *map(str, PurePosixPath(path).parents)):
        if found := table.get(point):
            for option in found.super_options:
                if option.startswith("addr="):
                    address = option.removeprefix("addr=")
                    return "" if on_this_computer(address) else address
            return ""
    return ""


def _named(users: list[str]) -> str:
    more = len(users) - USERS_NAMED
    return ", ".join(users[:USERS_NAMED]) + (f" and {more} more" if more > 0 else "")


def _state_of_missing(m: Missing, users: list[str], since: datetime, now: datetime) -> Signal:
    what, severity, do = _words_of_missing(m)
    fills = f"What is written there now fills the disk {m.on} instead." if m.on else ""
    lives = f"Used by {_named(users)}." if users else ""
    details: dict[str, object] = {
        "missing_since": since.isoformat(),
        "what_to_do": do,
        # Stands in the message below the title (engine.py).
        "more": " ".join(x for x in (do, lives, fills, ON_PURPOSE) if x),
    }
    if users:
        details["used_by"] = users[:USERS_NAMED]
    return Signal(
        source="disk",
        subject=m.name,
        status=SignalStatus.FAILING,
        message=f"disk {m.name} {what}",
        severity=severity,
        ts=now,
        cause_marker=MISSING_MARKER,
        details=details,
        retitle=True,
    )


def _state_of_disk(d: DiskUsage, found: list[Finding], now: datetime) -> Signal:
    """One subject for each disk: the worst problem names it, the others stand behind."""
    details: dict[str, object] = {"total_bytes": d.total_bytes, "free_bytes": d.free_bytes}
    # "percent" is what says that there is something to find on a full disk (evidence.py).
    if not found or any(f.marker == FULL_MARKER for f in found):
        details["percent"] = d.percent
    if d.inodes_percent is not None:
        details["inodes_percent"] = d.inodes_percent
    if found:
        details["what_to_do"] = found[0].advice
        if d.state:
            details["note"] = STATE_NOTE
    return Signal(
        source="disk",
        subject=d.path,
        status=SignalStatus.FAILING if found else SignalStatus.OK,
        message=words(d.path, found) if found else f"{d.percent:.0f}% used",
        severity=found[0].severity if found else Severity.MAJOR,
        ts=now,
        cause_marker=found[0].marker if found else None,
        details=details,
        retitle=True,
        headline=True,  # says more than the log line of a program that could not write
    )


async def _answer(question: Awaitable[tuple[int, str]]) -> tuple[int, str]:
    try:
        return await question
    except (httpx.HTTPError, ValueError, OSError, TimeoutError) as exc:
        log.debug("disk: no answer from the container engines (%s)", type(exc).__name__)
        return 0, ""


def _log_failure(task: asyncio.Task[tuple[int, str]]) -> None:
    if not task.cancelled() and (failure := task.exception()) is not None:
        log.error("asking the container engines failed", exc_info=failure)


class ResourcesDetector:
    name = "resources"
    sources = ("disk:", "memory:", f"{OOM_SOURCE}:")

    def __init__(
        self,
        cfg: ResourcesSettings,
        disk_paths: list[str],
        *,
        reader: VitalsReader | None = None,
        journal: Journal | None = None,
        redact: Callable[[str], str] = str,
        memory_users: Callable[[], Awaitable[str]] | None = None,
        proc: Path = Path("/proc"),
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
        containers: Engines | None = None,
        store: Store | None = None,
        state_dir: str = "",
        close: Callable[[int, str, str, str], None] | None = None,
        units: Callable[[str], Awaitable[dict[str, object] | None]] | None = None,
        freeable: Callable[[str], Awaitable[tuple[int, str]]] | None = None,
        clock: Callable[[], float] = _since_boot,
        marker_of: Callable[[str], str] | None = None,
    ) -> None:
        self.clock = clock
        self.marker_of = marker_of  # of the server of a network folder (devices.py)
        self._servers: dict[str, str] = {}  # hung network folder -> address of its server
        self._held: dict[str, Held] = {}  # signal key -> what the last readings said
        # disk -> the drive below it, as it was last seen: a drive that is gone says nothing
        self._drives: dict[str, tuple[str, ...]] = {}
        self._moved: dict[str, tuple[str, ...]] = {}  # on another drive since this check
        self._broken: set[str] = set()  # disks with a problem that is not about room
        self.containers = containers
        self.store = store  # for disks that are not watched any more, and their mutes
        self.close = close  # ends the incident of a subject without "recovered"
        self.state_dir = state_dir
        self.units = units  # the properties of a systemd unit
        self.freeable = freeable  # bytes the engines on a disk could free, and their names
        # A full disk -> when they were asked, and that question.
        self._asked: dict[str, tuple[float, asyncio.Task[tuple[int, str]]]] = {}
        self._missed: dict[str, tuple[int, datetime]] = {}  # name -> (checks, since when)
        self._serial = 0  # of the list of disks that was counted last
        self._contexts: dict[int, Context] = {}  # pid -> what the kernel said before its kill
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader or VitalsReader(disk_paths)
        self.journal = journal if cfg.oom else None
        self._kernel_read = LogRead("kernel kills", cfg.interval_s)
        self._daemon_read = LogRead("systemd-oomd and earlyoom kills", cfg.interval_s)
        self._health = [] if health is None else health  # the reads made, for the watch
        self.position = position
        if position is not None and self.journal is not None and self.journal.available:
            for log_read in (self._kernel_read, self._daemon_read):
                position.follow(log_read, utcnow())
        self.memory_users = memory_users
        self._users: str | None = None  # named once per problem, kept while memory is high
        self.proc = proc
        self._kill_count: int | None = None
        self.last: Vitals | None = None  # what the last check read
        self._shared: set[str] = set()  # paths that are folders of another computer
        # Kernel kills waiting for their journal line: (when counted, how many).
        self._unnamed: list[tuple[datetime, int]] = []

    async def check(self) -> list[Signal]:
        now, at = utcnow(), self.clock()
        v = self.last = await self.reader.read()
        self._gone(v)
        self._move_mute(v, now)
        self._look_below(v)
        out = self._disks(v, now, at)
        out += _disk_problems(v.disk_problems, now, self._drives, self._shared, self._servers)
        out += await self._memory(v, now, at)
        out += await self._oom(now)
        # Last: a Resolve that is pressed while this check waits must still count.
        out += await self._missing(v, now)
        return out

    def _look_below(self, v: Vitals) -> None:
        """Which one drive each disk is on. Only small files in memory are read."""
        container = in_image()
        here = [(d.path, False) for d in v.disks]
        here += [(p.path, True) for p in v.disk_problems if p.kind in ("no-answer", "error")]
        table = mount_table(container=container) if here else {}
        self._shared = {name for name, _ in here if _on_network(name, table)}
        self._servers = {}
        hung = {p.path for p in v.disk_problems if p.kind == "no-answer"}
        for name in self._shared & hung:
            if self.marker_of is not None and (address := _server(name, table)):
                self._servers[name] = self.marker_of(address)
        moved, self._moved = self._moved, {}
        for name, exact in here:
            devices = mounted_devices(name, table, container=container, exact=exact)
            if found := drive_marks(devices):
                before = self._drives.get(name, ())
                if before and set(found).isdisjoint(before) and moved.get(name) != found:
                    # Believed when two checks say so: a disk that was unmounted after it was
                    # measured looks like a folder on the disk above it.
                    self._moved[name] = found
                # A drive that was pulled out says less than it did while it was there.
                elif not set(found) <= set(before):
                    self._drives[name] = found
            elif devices and not exact:
                self._drives.pop(name, None)  # now on several drives
        if v.disks_watched is not None:
            watched = set(v.disks_watched)
            self._drives = {k: m for k, m in self._drives.items() if k in watched}

    def _look(self, key: str, *, above: bool, clear: bool, at: float, wait_s: float) -> bool | None:
        return self._held.setdefault(key, Held()).look(
            above=above,
            clear=clear,
            at=at,
            wait_s=wait_s,
            most_apart=max(2 * self.interval_s, 60),
        )

    def _disks(self, v: Vitals, now: datetime, at: float) -> list[Signal]:
        cfg = self.cfg
        # A disk without a reading starts to wait anew when it is back.
        keys = {f"disk:{d.path}" for d in v.disks}
        self._held = {k: h for k, h in self._held.items() if k in keys or k == "memory:ram"}
        self._broken |= {p.path for p in v.disk_problems if p.kind in ("no-answer", "error")}
        for path in [p for p in self._asked if f"disk:{p}" not in keys]:
            self._asked.pop(path)[1].cancel()
        self._broken |= {m.name for m in v.disks_missing if m.reported}
        if v.disks_watched is not None:
            self._broken &= set(v.disks_watched)
        out = []
        for d in v.disks:
            found = judge(d, percent=cfg.disk_percent, free_gb=cfg.disk_free_gb)
            clearly = judge(
                d,
                percent=cfg.disk_percent,
                free_gb=cfg.disk_free_gb * DISK_CLEAR_FREE,
                margin=DISK_CLEAR_POINTS,
            )
            # Read-only and almost full cannot wait.
            other = any(f.marker != FULL_MARKER for f in found)
            self._ask_the_engines(d.path, at, full=bool(found) and not other, over=not clearly)
            almost_full = d.percent >= CRITICAL_PERCENT and d.free_bytes < CRITICAL_FREE
            failing = self._look(
                f"disk:{d.path}",
                above=bool(found),
                clear=not clearly,
                at=at,
                wait_s=0 if other or almost_full else cfg.disk_for_s,
            )
            # "Does not answer" or "is read-only" is over, also just below the limit.
            if failing is None and not found and d.path in self._broken:
                failing = False
            if failing is not None:
                self._broken.discard(d.path)
                signal = _state_of_disk(d, found, now)
                if sentence := self._can_free(d.path):
                    signal.details["more"] = sentence
                # A full disk says nothing about its drive.
                if not found or found[0].marker != FULL_MARKER:
                    signal.drive = self._drives.get(d.path, ())
                out.append(signal)
            if other:
                self._broken.add(d.path)
        return out

    def _ask_the_engines(self, path: str, at: float, *, full: bool, over: bool) -> None:
        """Asked when the disk is first over the limit, so that the answer is there when the
        disk is told. Nothing waits for it. A disk that is full for days may get worse: that
        message must not say what could be freed on the first day."""
        known = self._asked.get(path)
        if known and (over or at - known[0] >= ASK_AGAIN_S):
            known[1].cancel()
            del self._asked[path]
        if full and self.freeable is not None and path not in self._asked:
            task = asyncio.create_task(_answer(self.freeable(path)))
            task.add_done_callback(_log_failure)
            self._asked[path] = at, task

    def _can_free(self, path: str) -> str:
        _at, task = self._asked.get(path, (0.0, None))
        if task is None or not task.done() or task.cancelled() or task.exception() is not None:
            return ""
        found, engines = task.result()
        if found < 1024**3:
            return ""
        return f"{engines} can free {size(found)}: look at Images in the dashboard."

    async def aclose(self) -> None:
        tasks = [task for _at, task in self._asked.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _memory(self, v: Vitals, now: datetime, at: float) -> list[Signal]:
        if v.memory_percent is None:
            return []
        limit = self.cfg.memory_percent
        high = self._look(
            "memory:ram",
            above=v.memory_percent > limit,
            clear=v.memory_percent <= limit - MEMORY_CLEAR_POINTS,
            at=at,
            wait_s=self.cfg.memory_for_s,
        )
        if high is None:
            return []
        if not high:
            self._users = None
        elif self._users is None and self.memory_users is not None:
            self._users = await self.memory_users()
        users = f". Most memory: {self._users}" if high and self._users else ""
        return [
            Signal(
                source="memory",
                subject="ram",
                status=SignalStatus.FAILING if high else SignalStatus.OK,
                message=f"memory {v.memory_percent:.0f}% used{users}",
                severity=Severity.MAJOR,
                ts=now,
                cause_marker=MEMORY_MARKER if high else None,
                details={"percent": v.memory_percent},
            )
        ]

    async def _missing(self, v: Vitals, now: datetime) -> list[Signal]:
        if v.disks_watched is None:  # the list could not be made: nothing is known
            return []
        if not v.disks_missing:
            self._missed = {}
            return []
        disks = self.reader.disks.list
        assert disks is not None  # only a list made from the mount tables misses disks
        if v.disks_serial != self._serial:  # the same list is not another look
            self._serial = v.disks_serial
            before = self._missed
            self._missed = {}
            for m in v.disks_missing:
                count, since = before.get(m.name, (0, now))
                self._missed[m.name] = count + 1, since
        due = [
            m
            for m in v.disks_missing
            if m.name in self._missed and (m.reported or self._missed[m.name][0] >= FAILS_TO_OPEN)
        ]
        found = await self._needed_by([m.point for m in due if not m.reported])
        out = []
        worse: set[int] = set()  # incidents
        for m in due:
            if self._resolved_by_hand(m):
                del self._missed[m.name]
                disks.take_out(m.name, m.point)
                log.info("disk %s: resolved by hand, not expected until it is back", m.name)
                continue
            users = list(m.users)
            if not m.reported:
                users = [self.redact(u) for u in found.get(m.point, [])]
            signal = _state_of_missing(m, users, self._missed[m.name][1], now)
            signal.drive = self._drives.get(m.name, ())
            if not m.reported:
                # An open incident about the same disk ("is read-only") must not take it in
                # without a word.
                known = self._incident_of(signal.key)
                signal.worse = known is not None and known not in worse
                worse |= {known} if known is not None else set()
                disks.report_missing(m.name, m.point, users)
            out.append(signal)
        disks.expected.save()
        return out

    def _incident_of(self, key: str) -> int | None:
        try:
            known = self.store.find_active_by_key(key) if self.store is not None else None
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return None
        return known.id if known is not None else None

    def _resolved_by_hand(self, m: Missing) -> bool:
        if self.store is None or not m.reported:
            return False
        try:
            return self.store.resolved_by_hand(f"disk:{m.name}", datetime.fromisoformat(m.reported))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return False

    async def _needed_by(self, points: list[str]) -> dict[str, list[str]]:
        """The containers and services that need each of these mount points. What has not
        answered in time is left out."""
        found: dict[str, dict[str, None]] = {p: {} for p in points}  # ordered, each once

        def add(point: str, name: str) -> None:
            found[point][one_line(printable(name), 60)] = None

        async def containers() -> None:
            if self.containers is None:
                return
            for name, sources in await self.containers.mount_sources():
                for point in points:
                    if any(within(source, point) for source in sources):
                        add(point, name)

        async def services() -> None:
            if self.units is None:
                return
            for point in points:
                props = await self.units(mount_unit(point)) or {}
                for key in ("RequiredBy", "WantedBy", "BoundBy"):
                    names = props.get(key)
                    for name in names if isinstance(names, list) else []:
                        if str(name).endswith(".service"):
                            add(point, str(name))

        async def limited(ask: Callable[[], Awaitable[None]]) -> None:
            try:
                async with asyncio.timeout(USERS_S):
                    await ask()
            except (TimeoutError, OSError, ValueError, httpx.HTTPError) as exc:
                log.debug("what needs a missing disk is not known: %s", type(exc).__name__)

        if points:
            await asyncio.gather(limited(containers), limited(services))
        return {p: list(names) for p, names in found.items()}

    def _gone(self, v: Vitals) -> None:
        """Ends the incidents of disks that are not in the list any more: an old name, a
        changed config, a drive that was taken out. Nothing recovered, so nobody is told so."""
        if self.store is None or self.close is None or v.disks_watched is None:
            return
        watched = set(v.disks_watched)
        for incident_id, key, subject in self.store.active_failing_keys("disk:"):
            if subject not in watched:
                self.close(incident_id, key, subject, f"disk {subject} is not watched any more")

    def _move_mute(self, v: Vitals, now: datetime) -> None:
        """The disk of the state folder was once listed under the folder's own path. A mute
        of that name goes to the name of the disk."""
        # Not while a disk has not answered: in a container its name can still change.
        if self.store is None or not self.state_dir or v.disks_watched is None:
            return
        if any(p.kind == "waiting" for p in v.disk_problems):
            return
        name = next((d.path for d in v.disks if d.state), None)
        old = f"disk:{self.state_dir}"
        if name is None:
            return
        mutes = {m.key: m for m in self.store.list_mutes(now)}
        if old not in mutes or self.state_dir in v.disks_watched:
            return
        new = f"disk:{name}"
        try:
            if new not in mutes:
                self.store.set_mute(
                    new, mutes[old].until, mutes[old].by, self.store.mute_severity(old)
                )
            self.store.clear_mute(old)
        except sqlite3.DatabaseError as exc:  # a full disk must still be reported
            if not is_storage_error(exc):
                raise
            log.debug("the mute of %s is moved later: %s", old, exc)

    @property
    def names_kills(self) -> bool:
        """Kernel kills are read from the journal, so they have names."""
        journal = self.journal
        return journal is not None and journal.available and not self._kernel_read.failures

    @property
    def counts_kills(self) -> bool:
        return self._kill_count is not None

    def handed_over(self) -> None:
        """The engine has the signals of the last check: how far it read can be saved."""
        self._kernel_read.confirm()
        self._daemon_read.confirm()
        if self.position is not None:
            self.position.save(utcnow())

    def _earlier(self, logged: datetime, now: datetime) -> tuple[str, dict[str, str]]:
        return self.position.earlier(logged, now) if self.position is not None else ("", {})

    async def _read(
        self, log_read: LogRead, now: datetime, **query: object
    ) -> list[dict[str, str]]:
        assert self.journal is not None
        if log_read not in self._health:
            self._health.append(log_read)
        fetch = partial(self.journal.entries, **query)  # type: ignore[arg-type]
        return await log_read.read(now, lambda since, until: fetch(since=since, until=until)) or []

    def _count_unnamed(self, now: datetime, rose: int, named: bool, complete: bool) -> int:
        """How many counted kills to report as unnamed now."""
        new = [(now, rose)] if rose else []
        if named:
            self._unnamed = [] if complete else new
            return 0
        if complete:
            due, self._unnamed = self._unnamed, new  # one check for the line to arrive
        else:
            # Its line may still be read, unless the time of the kill is out of reach.
            waiting = self._unnamed + new
            due = [k for k in waiting if now - k[0] > self._kernel_read.limit]
            self._unnamed = waiting[len(due) :]
        return sum(n for _, n in due)

    async def _names(self, contexts: Iterable[Context]) -> dict[str, str]:
        """Of the containers, if one of them was hit. Asked once for all kills: an engine on a
        computer without memory can take its time."""
        owners = [owner_of(_folders(path)) for c in contexts for path in (c.task, c.full)]
        if any(o is not None and o.kind == "container" for o in owners):
            return await container_names(self.containers)
        return {}

    def _blame(
        self, name: str, context: Context, names: dict[str, str]
    ) -> tuple[str, dict[str, str]]:
        """(the message, details) of a kernel kill about which the kernel said more."""
        task = owner_of(_folders(context.task))
        full = owner_of(_folders(context.full))
        of, subject = label(task, names) if task else ("", "")
        details: dict[str, str] = {}
        if task and task.kind != "other":
            details = {"of": subject, "of_kind": task.kind}
        above = label(full, names)[0] if full else _last(context.full)
        own = full == task if full else context.full == context.task
        message = f"out of memory: the kernel killed {name}{why(context, of, above, own)}"
        return self.redact(message), {k: self.redact(v) for k, v in details.items()}

    async def _oom(self, now: datetime) -> list[Signal]:
        if not self.cfg.oom:
            return []
        # Read the counter before the journal: a kill in between shows up in the next check.
        counted = read_vmstat(self.proc, "oom_kill")
        rose = 0
        if counted is not None:
            if self._kill_count is not None:
                rose = max(0, counted[0] - self._kill_count)
            self._kill_count = counted[0]
        kills: dict[str, tuple[str, str]] = {}  # subject -> (message, journal line)
        blamed: dict[str, dict[str, str]] = {}  # subject -> what else is known
        contexts: dict[str, Context] = {}  # subject -> what the kernel said before its kill
        by_name: set[str] = set()  # the subjects that are what was killed
        named = False
        written: dict[str, datetime] = {}  # when the newest line about a kill was written

        def seen(subject: str, entry: dict[str, str]) -> None:
            logged = logged_at(entry, now)
            written[subject] = max(logged, written.get(subject, logged))

        complete = True  # the journal has said all it can about the kills counted so far
        if self.journal is not None and self.journal.available:
            lines = await self._read(
                self._kernel_read,
                now,
                grep=KERNEL_GREP,
                lines=400,
                matches=("_TRANSPORT=kernel",),  # anybody can log the words
            )
            complete = self._kernel_read.complete
            for entry in lines:
                if entry["transport"] == "kernel" and (said := parse_context(entry["message"])):
                    self._contexts[said.pid] = said
                    while len(self._contexts) > CONTEXTS:
                        del self._contexts[next(iter(self._contexts))]
                    continue
                kill = find_kill(entry)
                if kill:
                    named = True
                    by_name.add(kill[0])
                    seen(kill[0], entry)
                    pid = killed_pid(entry["message"])
                    context = self._contexts.pop(pid, None) if pid is not None else None
                    if kill[0] in kills:
                        continue
                    kills[kill[0]] = kill[1], entry["message"]
                    blamed[kill[0]] = {"killed_at": logged_at(entry, now).isoformat()}
                    if context is not None:
                        contexts[kill[0]] = context
            names = await self._names(contexts.values())
            for subject, context in contexts.items():
                message, more = self._blame(subject, context, names)
                kills[subject] = message, kills[subject][1]
                blamed[subject] |= more
            for entry in await self._read(self._daemon_read, now, grep=GREP):
                kill = find_kill(entry)
                if kill:
                    by_name.add(kill[0])
                    seen(kill[0], entry)
                    kills.setdefault(kill[0], (kill[1], entry["message"]))
        found: dict[str, tuple[str, dict[str, str]]] = {}  # subject -> (message, details)
        for subject, (message, line) in kills.items():
            earlier, more = self._earlier(written[subject], now)
            # Redact before cutting: half a secret no longer looks like one.
            details = {"line": self.redact(line)[-300:]} | blamed.get(subject, {}) | more
            found[subject] = (message + earlier, details)
        unnamed = self._count_unnamed(now, rose, named, complete)
        if unnamed:
            processes = "1 process" if unnamed == 1 else f"{unnamed} processes"
            lost = not complete or self._kernel_read.lost
            why = "the system log could not be read" if lost else "not named in the journal"
            message = f"out of memory: the kernel killed {processes} ({why})"
            found.setdefault("unknown process", (message, {}))
        if complete:
            self._kernel_read.lost = False
        return [
            Signal(
                source=OOM_SOURCE,
                subject=subject,
                status=SignalStatus.FAILING,
                message=message,
                severity=Severity.MAJOR,
                ts=now,
                cause_marker="oom",
                headline=subject in by_name,
                details=details,
            )
            for subject, (message, details) in found.items()
        ]


def _folders(path: str) -> tuple[str, ...]:
    return tuple(p for p in path.split("/") if p not in ("", ".."))


def _last(path: str) -> str:
    folders = _folders(path)
    return folders[-1] if folders else ""
