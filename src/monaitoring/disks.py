"""The watched disks and their free space, without ever waiting for a disk that hangs.

`statvfs()` on a network drive whose server is gone blocks in the kernel, for hours with the
usual `hard` NFS mount, and nothing can interrupt it. So every call runs in a daemon thread
of its own, never in the thread pool (hung threads would fill it, and a stop would wait for
them). There is at most one call per path at a time.

Which disks there are is made from the mount tables (mounts.py), again at most every 15 s,
and which of them should be there and are not (expected.py).
Whether one of them is a problem is decided here (`judge`), for everybody who says so.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import os
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from . import mounts
from .expected import Drives, Expected
from .models import Severity
from .mounts import Disks, Entry, Missing, Mount, Part

log = logging.getLogger(__name__)

# How long a reader waits for a call, counted from the start of the call.
WAIT_S = 5.0
# A sleeping NAS needs 10 to 20 s to spin up; only a longer silence is a problem.
NO_ANSWER_S = 60.0
LIST_GOOD_FOR_S = 15.0  # how old the list of disks may be
RESOLVE_S = 1.0  # waited for the links in a path of the config
# A disk is critical when it is this full and has less than CRITICAL_FREE free.
CRITICAL_PERCENT = 98.0
CRITICAL_FREE = 10 * 2**30
QUOTA = 0.95  # a ZFS dataset with less than this share of the pool's free space has a quota
SAME = 0.005  # a container's own file system and a volume on the same disk differ by less

READ_ONLY_MARKER = "disk-read-only"
FULL_MARKER = "disk-full"
STATE_NOTE = "monaitoring keeps its data here"


class DiskUsage(BaseModel):
    path: str
    total_bytes: int
    used_bytes: int
    percent: float
    free_bytes: int
    inodes_percent: float | None = None  # file entries in use; None: not counted there
    read_only: bool = False
    failed: bool = False  # made read-only after an error
    state: bool = False  # monaitoring keeps its data here
    problem: str | None = None  # what is wrong, in words


class DiskProblem(BaseModel):
    """A watched path without a usable reading."""

    path: str
    # "waiting": never answered yet, but not for long enough to call it a problem.
    # "missing": expected, and not mounted.
    kind: Literal["waiting", "no-answer", "error", "missing"]
    reason: str  # completes "disk <path> ..."


@dataclass(frozen=True)
class Finding:
    text: str  # completes "disk <path> ..."
    severity: Severity
    marker: str
    advice: str


def is_boot(path: str) -> bool:
    return mounts.within(path, "/boot") or mounts.within(path, "/efi")


def judge(disk: DiskUsage, *, percent: float, free_gb: float, margin: float = 0.0) -> list[Finding]:
    """What is wrong with a disk, the worst first. `margin`: this many points earlier, for a
    warning."""
    found: list[Finding] = []
    if disk.failed:
        found.append(
            Finding(
                # In a container an error looks the same as `mount -o remount,ro`.
                "became read-only, usually after an error: nothing can be saved there",
                Severity.CRITICAL,
                READ_ONLY_MARKER,
                "Look in the system log for the error, check the disk, then mount it again.",
            )
        )
    elif disk.read_only:
        return []  # mounted like that on purpose: nothing there can fill up
    limit = percent - margin
    boot = is_boot(disk.path)
    full = disk.percent > limit and (free_gb == 0 or disk.free_bytes < free_gb * 2**30)
    if full:
        critical = disk.percent >= CRITICAL_PERCENT and disk.free_bytes < CRITICAL_FREE
        severity = Severity.CRITICAL if critical else Severity.MAJOR
        text = f"is {disk.percent:.0f}% full"
        advice = "Delete what is no longer needed, or use a larger disk."
        if boot:
            severity = Severity.MINOR
            text += ": the next update of the system may fail"
            advice = "Remove old versions of the system, for example old kernels."
        found.append(Finding(text, severity, FULL_MARKER, advice))
    if disk.inodes_percent is not None and disk.inodes_percent > limit:
        share = f"{disk.inodes_percent:.0f}% of its file entries (inodes)"
        text = f"has {share} in use" if full else f"has room, but {share} are in use"
        found.append(
            Finding(
                text,
                Severity.MINOR if boot else Severity.MAJOR,
                FULL_MARKER,
                "Look for folders with very many small files and delete what is not needed.",
            )
        )
    return sorted(found, key=lambda f: -f.severity.rank)


def words(path: str, found: list[Finding]) -> str:
    return f"disk {path} " + "; it ".join(f.text for f in found)


@dataclass(frozen=True)
class Stat:
    total: int
    used: int
    free: int
    inodes_percent: float | None


def _stat(path: str) -> Stat:
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    files = getattr(st, "f_files", 0)  # 0 on btrfs and vfat, which have no fixed number
    return Stat(
        total=total,
        used=total - st.f_bfree * st.f_frsize,
        free=st.f_bavail * st.f_frsize,
        inodes_percent=round(100 * (files - st.f_ffree) / files, 1) if files else None,
    )


def _percent(used: int, free: int) -> float:
    return round(100 * used / (used + free), 1) if used + free else 0.0


def _usage(part: Part, stat: Stat) -> DiskUsage:
    return DiskUsage(
        path=part.name,
        total_bytes=stat.total,
        used_bytes=stat.used,
        free_bytes=stat.free,
        percent=_percent(stat.used, stat.free),
        inodes_percent=stat.inodes_percent,
        read_only=part.read_only,
        failed=part.failed,
        state=part.state,
    )


def combine(entry: Entry, stats: dict[str, Stat]) -> list[DiskUsage]:
    """The disks of one entry. A ZFS pool is one, plus each dataset that has a quota."""
    read = [(p, stats[p.path]) for p in entry.parts if p.path in stats]
    if not read:
        return []
    if not entry.pool:
        return [_usage(*read[0])]
    free = max(s.free for _, s in read)
    used = sum(s.used for _, s in read)
    own = [(p, s) for p, s in read if p.named and s.free < QUOTA * free]
    rest = [(p, s) for p, s in read if (p, s) not in own]
    out: list[DiskUsage] = []
    if main := next((p for p, _ in rest if p.named), None):
        out.append(
            DiskUsage(
                path=main.name,
                total_bytes=used + free,
                used_bytes=used,
                free_bytes=free,
                percent=_percent(used, free),
                read_only=main.read_only,
                failed=any(p.failed for p, _ in rest),
                state=any(p.state for p, _ in rest),
            )
        )
    return out + [_usage(p, s).model_copy(update={"inodes_percent": None}) for p, s in own]


def _same(one: int, other: int) -> bool:
    return abs(one - other) <= max(SAME * max(one, other), 64 * 2**20)


def merge_overlay(disks: list[DiskUsage]) -> list[DiskUsage]:
    """In a container "/" is made of files on a disk of the computer, which volumes show too.
    Their numbers cannot be compared by device, so the same size and free space means the
    same disk. `disks[0]` is the overlay."""
    top, out = disks[0], [disks[0]]
    for other in disks[1:]:
        if _same(top.total_bytes, other.total_bytes) and _same(top.free_bytes, other.free_bytes):
            top.state = top.state or other.state
            top.failed = top.failed or other.failed
            top.read_only = top.read_only or other.read_only
        else:
            out.append(other)
    return out


def removable(mount: Mount, sys: Path) -> bool:
    """A drive that can be pulled out, or one on USB. Below LUKS, LVM and md the drives
    underneath decide. Read from sysfs, which is there with `PrivateDevices=` too."""
    device = sys / "dev/block" / mount.device
    if not device.exists() and mount.source.startswith("/dev/"):
        device = sys / "class/block" / mount.source.rsplit("/", 1)[-1]  # btrfs: no number

    def check(path: Path, depth: int) -> bool:
        real = path.resolve()
        if any(part.startswith("usb") for part in real.parts):
            return True
        disk = real.parent if (real / "partition").exists() else real
        if (disk / "removable").is_file() and (disk / "removable").read_text().strip() == "1":
            return True
        below = real / "slaves"
        if depth and below.is_dir():
            return any(check(s, depth - 1) for s in below.iterdir())
        return False

    try:
        return device.exists() and check(device, 5)
    except OSError:
        return False


class DiskList:
    """The disks of the computer, from its mount tables."""

    def __init__(
        self,
        disks: Literal["auto"] | list[str],
        ignore: list[str],
        state_dir: str,
        *,
        container: bool = False,
        failed: set[str] | frozenset[str] = frozenset(),
        remember: Callable[[set[str]], None] | None = None,
        expected: Expected | None = None,
        proc: Path = Path("/proc"),
        sys: Path = Path("/sys"),
        root: Path = Path("/"),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.disks = disks
        self.auto, self.paths = mounts.split(disks)
        self.ignore = ignore
        self.state_dir = os.path.abspath(state_dir)
        self.container = container
        self.proc, self.sys, self.root = proc, sys, root
        self.clock = clock
        self.known = False  # the mount table could be read
        self.container_only = False  # "auto" in a container that does not see the computer
        # In a container every mount is "ro": a disk was switched to read-only when it could
        # be written before. `failed` are those that were, before a restart.
        self._was_rw = set(failed)
        self._failed = set(failed)
        self._remember = remember
        self.expected = expected or Expected()
        self._serial = 0
        self._real: dict[str, str] = {}
        self._resolving: dict[str, asyncio.Future[str | None]] = {}
        self._made: tuple[float, Disks] | None = None
        self._asked: float | None = None  # when the paths of the config were last looked at
        self._asking = asyncio.Lock()  # the check and the dashboard read at the same time
        self._logged: set[tuple[str, str]] = set()

    async def get(self) -> Disks:
        async with self._asking:
            if self._asked is None or self.clock() - self._asked >= LIST_GOOD_FOR_S:
                await self._resolve()
                self._asked = self.clock()
                self._made = None  # with what is known now
            return self.current()

    def current(self) -> Disks:
        if self._made is None or self.clock() - self._made[0] >= LIST_GOOD_FOR_S:
            self._made = self.clock(), self._make()
        return self._made[1]

    async def _resolve(self) -> None:
        """Which paths of the config exist, without their links. Asked in threads of their
        own: looking at a path can hang as long as its disk does."""
        loop = asyncio.get_running_loop()
        started = []  # a path that hangs is waited for once, not at every new list
        for path in (self.state_dir, *self.paths):
            if path in self._resolving:
                continue
            found: asyncio.Future[str | None] = loop.create_future()

            def work(path: str = path, found: asyncio.Future[str | None] = found) -> None:
                real = None
                with suppress(OSError, ValueError):
                    real = os.path.realpath(path, strict=True)
                with suppress(RuntimeError):  # the loop is closed: monaitoring has stopped
                    loop.call_soon_threadsafe(found.set_result, real)

            try:
                threading.Thread(target=work, name=f"realpath {path}", daemon=True).start()
            except RuntimeError as exc:  # no thread left; try again next time
                log.warning("cannot look at %s: %s", path, exc)
                continue
            self._resolving[path] = found
            started.append(found)
        if started:
            await asyncio.wait(started, timeout=RESOLVE_S)
        for path, found in list(self._resolving.items()):
            if found.done():
                del self._resolving[path]
                if (real := found.result()) is None:
                    self._real.pop(path, None)
                else:
                    self._real[path] = real

    def _make(self) -> Disks:
        own = mounts.parse_mounts(mounts.read_text(str(self.proc / "self/mountinfo")))
        host = mounts.parse_mounts(mounts.read_text(str(self.proc / "1/mountinfo")))
        self.known = bool(own or (host and not self.container))
        if not self.known:
            paths = [*(["/"] if self.auto else []), *self.paths, self.state_dir]
            return Disks([Entry((Part(p, p),)) for p in dict.fromkeys(paths)], complete=False)
        under_host = self.container and any(m.point == mounts.HOST for m in own)
        self.container_only = self.container and self.auto and not under_host
        fstab = self.root / ("host/etc/fstab" if under_host else "etc/fstab")

        def can_go(mount: Mount) -> bool:
            # What was mounted into a container, one by one, was chosen by somebody.
            if self.container and not mounts.within(mount.point, mounts.HOST):
                return False
            return removable(mount, self.sys)

        lines = self._read_fstab(fstab)
        # What should be there and is not. In a container only the computer's disks, and
        # only where all of them can be seen.
        table = own if self.container or not host else host
        points = mounts.by_point(table)
        if self.container:
            points = {
                m.point.removeprefix(mounts.HOST) or "/": m
                for m in points.values()
                if under_host and mounts.within(m.point, mounts.HOST)
            }
        listed: dict[str, str] = {}
        seen_own = mounts.by_point(own)
        for path in self.paths:
            found = self._real.get(path, path.rstrip("/") or "/")
            if under_host and mounts.within(found, mounts.HOST):
                found = found.removeprefix(mounts.HOST) or "/"
            listed[found] = path
            here = seen_own.get(found)
            # Mounted for the service only, such as BindPaths=. Not what `ProtectHome=` puts
            # over a folder.
            if not self.container and here and here.kind not in ("tmpfs", "ramfs"):
                if lines is not None and found not in lines:
                    points.setdefault(found, here)
        expected = lines
        # systemd skips lines for drives in a container of its own (LXC): there are none.
        kernel = points.get("/sys")
        if lines and host and not self.container and kernel and "ro" in kernel.options:
            expected = {
                p: x for p, x in lines.items() if not x.source.strip('"').startswith(mounts.LOCAL)
            }
        state_path = "/" if self.container else self._real.get(self.state_dir, self.state_dir)
        drives = Drives(
            self.sys, self.root / ("host/run/udev/data" if under_host else "run/udev/data")
        )
        complete = self.expected.load()
        missing: list[Missing] = []
        absent: set[str] = set()
        if complete and (under_host or not self.container):
            missing, absent = self.expected.missing(
                points,
                drives,
                fstab=expected,
                auto=self.auto,
                listed=listed,
                ignored=self._ignored,
                state_path=state_path,
            )

        made = mounts.list_disks(
            own,
            host or None,
            disks=self.disks,
            ignore=self.ignore,
            state_dir=self.state_dir,
            real=self._real,
            fstab=lines or {},
            skip={mounts.HOST + p for p in absent} if under_host else absent,
            removable=can_go,
            container=self.container,
            was_rw=self._was_rw,
        )
        made.missing, made.complete = missing, complete
        self._serial += 1
        made.serial = self._serial
        if complete and (under_host or not self.container):
            by_name = {name: point for point, name in listed.items()}
            present = {}
            for entry in made.entries:
                point = by_name.get(entry.name, entry.name)
                line = (expected or {}).get(point)
                if (
                    point in points
                    and point != "/"
                    and not mounts.within(state_path, point)
                    and not self._ignored(entry.name)
                    and not (line and mounts.never_expected(line))
                    and not drives.in_a_file(drives.number(points[point]))
                ):
                    present[point] = entry.name, points[point]
            self.expected.observe(present, points, drives, expected)
            self.expected.save()
        if self.container:
            self._note_read_only(made)
        self._log_left_out(made)
        return made

    def _read_fstab(self, path: Path) -> dict[str, mounts.FstabLine] | None:
        """None when it cannot be read: that is not the same as a file without lines."""
        try:
            text = path.read_text(encoding="utf-8", errors="surrogateescape")
        except FileNotFoundError:
            # On NixOS it is a link into /nix/store, which leads nowhere in a container.
            return None if path.is_symlink() else {}
        except OSError:
            return None
        return mounts.fstab_points(text)

    def _ignored(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.ignore)

    def report_missing(self, name: str, point: str, users: list[str]) -> None:
        self.expected.report(name, point, users)
        self._made = None

    def take_out(self, name: str, point: str) -> None:
        """A person said that the disk is gone on purpose."""
        self.expected.dismiss(point, name)
        self._made = None

    def _note_read_only(self, made: Disks) -> None:
        parts = [p for e in made.entries for p in e.parts]
        self._was_rw = {p.name for p in parts if not p.read_only or p.name in self._was_rw}
        failed = {p.name for p in parts if p.failed}
        if failed != self._failed and self._remember is not None:
            self._remember(failed)
        self._failed = failed

    def _log_left_out(self, made: Disks) -> None:
        hidden = "the settings of the service (ProtectHome=) hide it"
        found = {*made.left_out.items(), *((name, hidden) for name in made.hidden)}
        if new := sorted(found - self._logged):
            log.info("disks not watched: %s", ", ".join(f"{n} ({why})" for n, why in new))
            if len(self._logged) > 500:
                self._logged.clear()
            self._logged.update(new)


@dataclass
class _Disk:
    stats: dict[str, Stat] | None = None  # the last answer
    error: str | None = None  # or why the last answer was none
    call: asyncio.Future[None] | None = None  # set while a thread is in statvfs
    started: float = 0.0


@dataclass
class Reading:
    disks: list[DiskUsage] = field(default_factory=list)
    problems: list[DiskProblem] = field(default_factory=list)
    # Every name that is watched; None when the list of disks could not be made.
    watched: list[str] | None = None
    hidden: list[str] = field(default_factory=list)
    left_out: dict[str, str] = field(default_factory=dict)  # name -> why
    missing: list[Missing] = field(default_factory=list)
    serial: int = 0  # of the list of disks: the same number is not another look


class DiskReader:
    """Keeps the last answer of every disk, and the call that is still running."""

    def __init__(
        self,
        disks: list[str] | DiskList,
        clock: Callable[[], float] = time.monotonic,
        *,
        percent: float = 90,
        free_gb: float = 100,
    ) -> None:
        self.list = disks if isinstance(disks, DiskList) else None
        paths = [] if isinstance(disks, DiskList) else list(dict.fromkeys(disks))
        self._static = Disks([Entry((Part(p, p),)) for p in paths])
        self.clock = clock
        self.percent, self.free_gb = percent, free_gb
        self._disks: dict[str, _Disk] = {}  # by the path that is asked

    async def read(self, wait_s: float = WAIT_S) -> Reading:
        """Ask every disk again. A call that is older than `wait_s` is not waited for; the
        last answer stands in until it has been silent for NO_ANSWER_S."""
        made = await self.list.get() if self.list else self._static
        entries = {e.path: e for e in made.entries}
        # A disk that left the list is forgotten, but not while a thread is still in it.
        for path in [p for p, d in self._disks.items() if p not in entries and d.call is None]:
            del self._disks[path]
        waiting: dict[asyncio.Future[None], float] = {}  # call -> seconds left to wait
        for path, entry in entries.items():
            disk = self._disks.setdefault(path, _Disk())
            if disk.call is None:
                self._start(entry, disk)
            if disk.call is not None:
                left = disk.started + wait_s - self.clock()
                if left > 0:
                    waiting[disk.call] = left
        if waiting:
            # asyncio.wait never cancels the calls, also not when the reader is cancelled.
            await asyncio.wait(waiting, timeout=max(waiting.values()))

        out = Reading(hidden=list(made.hidden), left_out=dict(made.left_out))
        out.missing, out.serial = list(made.missing), made.serial
        out.problems = [
            DiskProblem(path=m.name, kind="missing", reason="is not mounted") for m in made.missing
        ]
        watched: list[str] = [m.name for m in made.missing]
        overlay = False
        for path, entry in entries.items():
            disk = self._disks.get(path) or _Disk()
            problem: DiskProblem | None = None
            if disk.call is not None and self.clock() - disk.started >= NO_ANSWER_S:
                problem = DiskProblem(path=entry.name, kind="no-answer", reason="does not answer")
            elif disk.error is not None:
                problem = DiskProblem(path=entry.name, kind="error", reason=disk.error)
            elif disk.stats is None:
                problem = DiskProblem(path=entry.name, kind="waiting", reason="no answer yet")
            if problem is not None:
                out.problems.append(problem)
                watched += [p.name for p in entry.parts if p.named]
                continue
            found = combine(entry, disk.stats or {})
            if entry.overlay and entry.name == "/":
                overlay = True
                out.disks[:0] = found
            else:
                out.disks += found
        if overlay and self.list and self.list.container:
            out.disks = merge_overlay(out.disks)
        for usage in out.disks:
            found_wrong = judge(usage, percent=self.percent, free_gb=self.free_gb)
            usage.problem = words(usage.path, found_wrong) if found_wrong else None
        if self.list is None or (self.list.known and made.complete):
            out.watched = [*watched, *(d.path for d in out.disks)]
        return out

    def _start(self, entry: Entry, disk: _Disk) -> None:
        loop = asyncio.get_running_loop()
        call: asyncio.Future[None] = loop.create_future()
        path, others = entry.path, [p.path for p in entry.parts[1:]]

        def work() -> None:
            stats: dict[str, Stat] | None = None
            failure: Exception | None = None
            try:
                stats = {path: _stat(path)}
                for other in others:
                    with suppress(OSError):  # one dataset that may not be looked at
                        stats[other] = _stat(other)
            except Exception as exc:  # handed to the loop, which tells a bug from a bad path
                stats, failure = None, exc
            # At a stop the loop may be closed by the time a hung call returns.
            with suppress(RuntimeError):
                loop.call_soon_threadsafe(self._finish, path, disk, call, stats, failure)

        thread = threading.Thread(target=work, name=f"statvfs {path}", daemon=True)
        try:
            thread.start()
        except RuntimeError as exc:  # the system has no thread left; try again next time
            log.warning("cannot check disk %s: %s", entry.name, exc)
            return
        disk.call, disk.started = call, self.clock()

    def _finish(
        self,
        path: str,
        disk: _Disk,
        call: asyncio.Future[None],
        stats: dict[str, Stat] | None,
        failure: Exception | None,
    ) -> None:
        disk.call = None
        if not call.done():
            call.set_result(None)
        if failure is None:
            disk.stats, disk.error = stats, None
        elif isinstance(failure, OSError | ValueError):  # ValueError: a NUL in the path
            reason = failure.strerror if isinstance(failure, OSError) else str(failure)
            disk.stats, disk.error = None, f"cannot be read: {reason or type(failure).__name__}"
        else:
            log.error("reading disk %s failed", path, exc_info=failure)
