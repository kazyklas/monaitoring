"""What takes the space on a watched disk: the biggest folders, at most two levels below it.

The walk stays on one disk, follows no symbolic link, opens folders and never a file, and
counts the space that is really taken. It runs in a daemon thread of its own with the lowest
priority, as in `disks.py`: a network drive whose server is gone blocks in the kernel for
hours, and nothing else may wait for it. After ten seconds the walk stops and what it has
counted until then is "at least".

What stands next to it is what is in use on the whole disk: without root, inside a container
or with deleted files that are still open the walk sees only a part, and has to say so.
"""

from __future__ import annotations

import asyncio
import heapq
import logging
import os
import re
import shlex
import shutil
import stat
import threading
import time
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import httpx

from . import enginedisk
from .containers import DF_TIMEOUT_S, ContainerClient, ContainerInfo, Engines
from .disks import DiskList
from .host import NIX_PROFILES, in_image, nixos_generations
from .images import BIGGEST_VOLUMES, LOGS_S, build_cache, disk_use, unused_images
from .journaloutput import run_bounded
from .mounts import HOST, printable, read_mounts, within
from .mounts import above as mounts_above
from .usage import in_thread, size

log = logging.getLogger(__name__)

WALK_S = 10.0
GOOD_FOR_S = 300.0
EXTRAS_S = 10.0  # for what is read without a walk
ENGINE_S = 15.0  # for what the engines say about one disk
ENGINE_LINES = 8
WORTH = 100 * 2**20  # less than this is not told of a full disk
MOST_NAMED = 5
TOP = 20  # folders in the answer
NAMED = 5  # folders that could not be read, or were not finished, by name
TURN = 50  # folders of one top folder, then comes the next
MAX_LINKS = 100_000  # files with several names that are remembered
MAX_FOLDERS = 100_000  # that are counted by name, and that wait to be looked at
ENGINE_DIRS = {"Docker": "/var/lib/docker", "Podman": "/var/lib/containers"}
JOURNAL_DIRS = ("/var/log/journal", "/run/log/journal")
MOUNTINFO = "/proc/self/mountinfo"
SUBVOLUME_INODE = 256  # of the top folder of every subvolume and snapshot of Btrfs
_PARTIAL = ("insufficient permissions", "not seeing messages")
_TAKE_UP = re.compile(r"take up ([0-9.]+[BKMGTPE]?) ")
_VOLUME = re.compile(r"/volumes/[^/]+/_data$")  # where Docker and Podman keep a volume


@dataclass
class Walk:
    """What one walk has counted. The thread writes, the loop reads under `lock`: nothing
    slow happens while it is held."""

    path: str
    sizes: dict[tuple[str, ...], int] = field(default_factory=dict)  # of level 1 and 2
    total: int = 0
    used: int = 0  # on the whole disk, as the system counts it
    unreadable: int = 0
    unreadable_names: list[str] = field(default_factory=list)
    elsewhere: list[str] = field(default_factory=list)  # other disks, not counted
    snapshots: int = 0  # of Btrfs, not counted
    snapshot_names: list[str] = field(default_factory=list)
    unfinished: list[str] = field(default_factory=list)  # folders at the first level
    stopped: str = ""  # why it is not all
    failed: str = ""  # the disk itself could not be read
    done: bool = False
    deadline: float = 0.0
    strip: str = ""  # where the computer's "/" is mounted in a container: never shown
    lock: threading.Lock = field(default_factory=threading.Lock)

    def copy(self) -> Walk:
        with self.lock:
            return replace(
                self,
                sizes=dict(self.sizes),
                unreadable_names=list(self.unreadable_names),
                elsewhere=list(self.elsewhere),
                snapshot_names=list(self.snapshot_names),
                lock=threading.Lock(),
            )


# -- what is mounted where --------------------------------------------------------------------


def disk_root(path: str, mountinfo: str = MOUNTINFO) -> str:
    """Where the file system of a watched path is mounted: the walk starts there, as a watched
    folder alone does not say what fills its disk. Read from the list of mounts: asking the
    disk itself could hang."""
    above = mounts_above(os.path.abspath(path), read_mounts(mountinfo))
    if not above:
        return path
    root = above[0]
    for mount in above[1:]:
        # A service's own mounts of a part of the same disk do not count.
        if mount.device != root.device:
            break
        root = mount
    return root.point


def holds_containers(path: str, mountinfo: str = MOUNTINFO) -> bool:
    """Asked inside a container, where the folder of Docker or Podman cannot be seen: whether it
    is on the disk of `path`. The container's own files and the volumes are in that folder."""
    mounts = read_mounts(mountinfo)
    above = mounts_above(os.path.abspath(path), mounts)
    if not above:
        return False
    if above[0].kind == "overlay":
        return True
    return any(m.device == above[0].device and _VOLUME.search(m.root) for m in mounts.values())


@dataclass
class _Below:
    """The mount points below the start of a walk. They are known before it starts: a dead
    network drive would hold it if it were asked."""

    elsewhere: dict[str, bool] = field(default_factory=dict)  # -> whether it is worth a word
    again: set[str] = field(default_factory=set)  # folders that are counted in another place
    more: set[str] = field(default_factory=set)  # other parts of this disk: subvolumes
    btrfs: bool = False


def _below(path: str, mountinfo: str) -> _Below:
    out = _Below()
    mounts = read_mounts(mountinfo)
    start = os.path.abspath(path)
    above = mounts_above(start, mounts)
    if not above:
        return out
    top = above[0]
    out.btrfs = top.kind == "btrfs"
    shown = [top]
    below = [m for m in mounts.values() if m.point != start and within(m.point, start)]
    for mount in sorted(below, key=lambda m: (len(m.root), m.point)):
        if mount.device != top.device:
            # /proc, a tmpfs or a snap package take nothing of a disk.
            out.elsewhere[mount.point] = "/" in mount.source and mount.kind != "squashfs"
            continue
        places = [
            os.path.normpath(os.path.join(s.point, os.path.relpath(mount.root, s.root)))
            for s in shown
            if within(mount.root, s.root)
        ]
        if mount.point in places:
            continue  # the same folder in its own place, such as a read-only /nix/store
        if any(within(place, start) for place in places):
            out.again.add(mount.point)
        else:
            out.more.add(mount.point)
            shown.append(mount)
    return out


# -- the walk (in a thread of its own) ----------------------------------------------------------


class _TimeIsUp(Exception):
    pass


Folder = tuple[str, tuple[str, ...], int]  # its path, its first two names, its device


def walk_folders(
    state: Walk, clock: Callable[[], float] = time.monotonic, mountinfo: str = MOUNTINFO
) -> None:
    """Fill `state`. Stops at `state.deadline`."""
    try:
        _Walker(state, clock, mountinfo).run()
    except Exception:
        state.stopped = "it failed; the log of monaitoring says why"
        raise
    finally:
        state.done = True


class _Walker:
    def __init__(self, state: Walk, clock: Callable[[], float], mountinfo: str) -> None:
        self.state = state
        self.clock = clock
        self.below = _below(state.path, mountinfo)
        self.linked: set[tuple[int, int]] = set()
        # One pile for each folder at the first level, looked at in turns. On a slow drive the
        # time is over long before the end, and then each of them has had its share.
        self.piles: deque[list[Folder]] = deque()
        self.waiting = 0
        self.unfinished: set[str] = set()

    def run(self) -> None:
        state = self.state
        try:
            device = os.stat(state.path).st_dev
            space = os.statvfs(state.path)
        except OSError as exc:
            state.failed = exc.strerror or type(exc).__name__
            return
        state.used = (space.f_blocks - space.f_bfree) * space.f_frsize
        self._push([], (state.path, (), device))
        now: tuple[str, ...] = ()
        try:
            while self.piles:
                pile = self.piles[0]
                for _ in range(TURN):
                    if not pile:
                        break
                    folder, now, device = pile.pop()
                    self.waiting -= 1
                    self._on_time()
                    self._look(folder, now, device, pile)
                self.piles.rotate(-1)
                if not pile:
                    self.piles.pop()
        except _TimeIsUp:
            state.stopped = f"stopped after {WALK_S:g} s"
            self.unfinished.update(now[:1], *(names[:1] for p in self.piles for _, names, _ in p))
        state.unfinished = sorted(self.unfinished)

    def _on_time(self) -> None:
        if self.clock() > self.state.deadline:
            raise _TimeIsUp

    def _push(self, pile: list[Folder], folder: Folder) -> None:
        if self.waiting >= MAX_FOLDERS:
            self.state.stopped = "there are too many folders"
            self.unfinished.update(folder[1][:1])
            return
        self.waiting += 1
        if len(folder[1]) < 2:  # the start, and each folder right below it
            self.piles.append([folder])
        else:
            pile.append(folder)

    def _look(self, folder: str, above: tuple[str, ...], device: int, pile: list[Folder]) -> None:
        flags = os.O_RDONLY | os.O_DIRECTORY | (os.O_NOFOLLOW if above else 0)
        try:
            fd = os.open(folder, flags)
        except FileNotFoundError:
            return  # removed since it was listed
        except OSError:
            self._unreadable(folder)
            return
        try:
            if os.fstat(fd).st_dev != device:  # mounted since it was listed
                self._name(self.state.elsewhere, folder)
                return
            with os.scandir(fd) as entries:
                for number, entry in enumerate(entries):
                    if number % 200 == 199:
                        self._on_time()
                    self._count(os.path.join(folder, entry.name), entry, above, device, pile)
        except OSError:
            self._unreadable(folder)
        finally:
            os.close(fd)

    def _count(
        self,
        path: str,
        entry: os.DirEntry[str],
        above: tuple[str, ...],
        device: int,
        pile: list[Folder],
    ) -> None:
        if path in self.below.again:
            return
        if (worth_a_word := self.below.elsewhere.get(path)) is not None:
            if worth_a_word:
                self._name(self.state.elsewhere, path)
            return
        try:
            found = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError:
            self._unreadable(path)
            return
        is_dir = stat.S_ISDIR(found.st_mode)
        if found.st_dev != device and path not in self.below.more:
            if is_dir and self.below.btrfs and found.st_ino == SUBVOLUME_INODE:
                self.state.snapshots += 1
                self._name(self.state.snapshot_names, path)
            elif is_dir:
                self._name(self.state.elsewhere, path)
            return
        if not is_dir and found.st_nlink > 1:
            file = found.st_dev, found.st_ino
            if file in self.linked:
                return
            if len(self.linked) < MAX_LINKS:
                self.linked.add(file)
        names = (*above, entry.name) if is_dir else above
        self._add(names, found.st_blocks * 512)
        if is_dir:
            self._push(pile, (path, names[:2], found.st_dev))

    def _add(self, names: tuple[str, ...], amount: int) -> None:
        state = self.state
        with state.lock:
            state.total += amount
            for depth in range(1, min(2, len(names)) + 1):
                key = names[:depth]
                if key in state.sizes or len(state.sizes) < MAX_FOLDERS:
                    state.sizes[key] = state.sizes.get(key, 0) + amount

    def _unreadable(self, folder: str) -> None:
        self.state.unreadable += 1
        self._name(self.state.unreadable_names, folder)

    def _name(self, names: list[str], folder: str) -> None:
        with self.state.lock:
            if len(names) < NAMED:
                names.append(folder)


# -- the answer -----------------------------------------------------------------------------------


def _without(path: str, strip: str) -> str:
    """`path` as the computer has it: a container can see it below /host."""
    if strip and within(path, strip):
        return path[len(strip) :] or "/"
    return path


def _some(names: list[str], count: int, strip: str = "") -> str:
    shown = ", ".join(printable(_without(n, strip)) for n in names)
    return shown + (f" and {count - len(names)} more" if count > len(names) else "")


def describe_walk(state: Walk, extras: list[str]) -> list[str]:
    """Lines, the most telling first: a reader that takes only the start loses the least."""
    path = printable(_without(state.path, state.strip))
    if state.failed:
        return [f"disk {path} could not be read: {state.failed}. Check that it is mounted."]
    partial = bool(state.stopped) or not state.done
    least = "at least " if partial else ""
    notes = []
    if partial:
        notes.append(state.stopped or "no answer yet: is the disk still there?")
    if state.unreadable:
        notes.append(f"{state.unreadable} folders could not be read")
    head = f"disk {path}: {least}{size(state.total)} counted"
    if state.used:
        head += f", {size(state.used)} in use"
    out = [head + (f" ({'; '.join(notes)})" if notes else "")]
    if in_image() and not state.strip:
        out.append(
            "monaitoring runs in a container: of this disk it sees only what is mounted into it"
        )
    elif not partial and not state.unreadable and _much_is_missing(state):
        out.append(
            "the rest can be deleted files that a program still has open (sudo lsof +L1 lists "
            "them) or snapshots"
        )
    if state.unfinished:
        folders = [os.path.join(state.path, name) for name in state.unfinished]
        out.append(f"not finished: {_some(folders[:NAMED], len(folders), state.strip)}")
    out += extras
    out.append("biggest folders (each with everything in it):")
    biggest = heapq.nsmallest(TOP, state.sizes.items(), key=lambda item: (-item[1], item[0]))
    for parts, bytes_ in biggest:
        folder = printable(_without(os.path.join(state.path, *parts), state.strip))
        whole = state.unfinished and parts[0] not in state.unfinished
        out.append(f"  {folder}: {'' if whole else least}{size(bytes_)}")
    if not biggest:
        out.append("  (none counted)")
    if state.elsewhere:
        out.append(f"not counted, another disk: {_some(state.elsewhere, 0, state.strip)}")
    if state.snapshots:
        names = _some(state.snapshot_names, state.snapshots, state.strip)
        out.append(f"not counted, snapshots or subvolumes of Btrfs: {names}")
    if state.unreadable:
        names = _some(state.unreadable_names, 0, state.strip)
        out.append(f"could not be read (without root that is normal), for example: {names}")
    if partial or state.unreadable:
        out.append(
            f"to see all, run: sudo du -xh --max-depth=2 {shlex.quote(path)} | sort -h | tail"
        )
    return out


def _much_is_missing(state: Walk) -> bool:
    return state.used - state.total > max(2**30, state.used // 10)


class DiskWalker:
    """One walk at a time in the whole program; an answer is good for five minutes."""

    def __init__(
        self,
        disks: list[str] | DiskList,
        containers: Engines | None = None,
        *,
        nix_profiles: Path = NIX_PROFILES,
        journalctl: str | None = None,
        clock: Callable[[], float] = time.monotonic,
        walk: Callable[[Walk], None] = walk_folders,
        root: Callable[[str], str] = disk_root,
    ) -> None:
        self.root = root
        self.disks = disks
        self.containers = containers
        self.nix_profiles = nix_profiles
        self.journalctl = journalctl or shutil.which("journalctl")
        self.clock = clock
        self.walk = walk
        self._done: dict[str, tuple[float, list[str]]] = {}  # path -> (when, the answer)
        self._said: dict[str, tuple[float, list[str]]] = {}  # the same, of the engines
        self._walks: dict[str, tuple[Walk, asyncio.Future[None]]] = {}  # that run or hang

    def _missing(self) -> list[str]:
        if not isinstance(self.disks, DiskList):
            return []
        return [m.name for m in self.disks.current().missing]

    def _watched(self) -> dict[str, str]:
        """The name of each watched disk, and where it is looked at."""
        if not isinstance(self.disks, DiskList):
            return {path: path for path in self.disks}
        entries = self.disks.current().entries
        return {p.name: p.path for e in entries for p in e.parts if p.named}

    @property
    def paths(self) -> list[str]:
        return [*self._watched(), *self._missing()]

    def root_of(self, name: str) -> str:
        """Where the walk about one of `paths` starts."""
        if name in self._missing():
            return name
        return self.root(self._watched()[name])

    async def engine_lines(self, name: str) -> list[str]:
        """What the engines that keep their files on this disk say takes space on it: those
        folders only root can walk. At most ENGINE_LINES lines, within ENGINE_S."""
        path = self._watched().get(name)
        if path is None or self.containers is None:
            return []
        root = self.root(path)
        if (known := self._said.get(root)) and self.clock() - known[0] < GOOD_FOR_S:
            return known[1]
        parts: dict[str, asyncio.Task[Any]] = {}
        engines: list[tuple[str, str]] = []  # who, and the key of its parts
        late: list[str] = []
        try:
            async with asyncio.timeout(ENGINE_S) as limit:
                for client in list(self.containers.clients):
                    await self._ask_engine(client, root, parts, engines)
                if parts:
                    await asyncio.wait(parts.values())
        except TimeoutError:
            if not limit.expired():
                raise
            if not parts:  # not even the list of containers came
                late.append("the container engine")
        finally:
            for task in parts.values():
                task.cancel()
        said: dict[str, Any] = {}
        for what, task in parts.items():
            if not task.done() or task.cancelled():
                late.append(what)
            elif isinstance(exc := task.exception(), (httpx.HTTPError, ValueError)):
                log.debug("evidence: no %s (%s)", what, type(exc).__name__)
            else:
                said[what] = task.result()  # raises what is a bug of ours
        lines = [line for who, key in engines for line in _engine_said(who, key, said)]
        if late:
            lines = lines[: ENGINE_LINES - 1]
            named = ", ".join(_without_number(what) for what in late)
            lines.append(f"(not answered in time: {named})")
        elif lines:  # an engine that was slow is asked again
            self._said[root] = self.clock(), lines[:ENGINE_LINES]
        return lines[:ENGINE_LINES]

    async def freeable(self, name: str) -> tuple[int, str]:
        """The bytes of unused images and build cache of the engines on the disk of `name`,
        and who has them."""
        path = self._watched().get(name)
        if path is None or self.containers is None:
            return 0, ""
        root = self.root(path)
        total = 0
        who: dict[str, None] = {}
        async with asyncio.timeout(DF_TIMEOUT_S):
            for client in list(self.containers.clients):
                if await self._on_this_disk(client, root) is None:
                    continue
                found = disk_use(client.engine, False, await client.image_disk_use())
                if bytes_ := (found.unused_bytes or 0) + (found.build_cache_bytes or 0):
                    total += bytes_
                    who[client.engine] = None
        return total, " and ".join(who)

    async def _on_this_disk(self, client: ContainerClient, root: str) -> list[ContainerInfo] | None:
        """The containers of an engine whose files are on the disk of `root`, or None."""
        try:
            containers = await client.ps()
        except (httpx.HTTPError, ValueError):
            return None
        if client.engine not in ENGINE_DIRS:
            return None
        folder = await enginedisk.data_folder(client, containers)
        if not folder and not client.entry.startswith("/run/user/"):
            folder = ENGINE_DIRS[client.engine]
        return containers if folder and await self._holds(root, folder) else None

    async def _ask_engine(
        self,
        client: ContainerClient,
        root: str,
        parts: dict[str, asyncio.Task[Any]],
        engines: list[tuple[str, str]],
    ) -> None:
        """Starts the questions for one engine, when its files are on the disk of `root`."""
        containers = await self._on_this_disk(client, root)
        if containers is None:
            return
        own_user = client.entry.startswith("/run/user/")
        who = f"{client.engine} of one user" if own_user else client.engine
        key = f"{who} {len(engines)}"
        engines.append((who, key))
        parts[f"{key} images"] = asyncio.create_task(client.image_disk_use())
        parts[f"{key} logs"] = asyncio.create_task(
            enginedisk.unlimited_logs(client, containers, LOGS_S)
        )
        parts[f"{key} volumes and containers"] = asyncio.create_task(client.volume_disk_use())

    async def _holds(self, root: str, folder: str) -> bool:
        """Whether an engine's folder is on the disk of `root`."""
        if in_image():
            # The computer's folder is below /host, where it is there at all.
            device = await await_stat(HOST + folder)
            return holds_containers(root) if device is None else await self._on_disk(root, device)
        # Another user's home cannot be looked into: the folder above it is on the same disk.
        while (device := await await_stat(folder)) is None and folder != "/":
            folder = os.path.dirname(folder)
        return device is not None and await self._on_disk(root, device)

    async def describe(self, name: str) -> list[str]:
        """The answer about one of `paths`, within about ten seconds."""
        if name in self._missing():
            # The folder there is empty, or a part of another disk.
            return [f"{name} is not mounted: there is nothing to look at."]
        path = self._watched().get(name)
        if path is None:
            raise ValueError(name)
        root = self.root(path)
        # A container sees the computer's "/srv" at "/host/srv".
        strip = HOST if within(path, HOST) and not within(name, HOST) else ""
        shown = _without(root, strip)
        head = [] if shown == name else [f"{name} is on the disk mounted at {shown}:"]
        return head + await self._describe(root, strip)

    async def _describe(self, path: str, strip: str = "") -> list[str]:
        if (known := self._done.get(path)) and self.clock() - known[0] < GOOD_FOR_S:
            return known[1]
        running = self._walks.get(path)
        if running is None or running[1].done():
            busy = [
                s.path
                for s, call in self._walks.values()
                # One that is long past its time hangs in the kernel: it walks no more.
                if not call.done() and self.clock() <= s.deadline + 1
            ]
            if busy:
                return [f"another disk ({busy[0]}) is being looked at; ask again in a moment."]
            running = self._start(path, strip)
        state, call = running
        extras = asyncio.create_task(self._extras(path))
        try:
            await asyncio.wait({call}, timeout=max(0.0, state.deadline + 0.5 - self.clock()))
            found = state.copy()
            added = await extras
        finally:
            extras.cancel()
        lines = describe_walk(found, added)
        if found.done:  # a walk that hangs is not an answer to keep
            self._done[path] = self.clock(), lines
        if call.done() and call.exception() is not None:
            log.error("walking %s failed", path, exc_info=call.exception())
        return lines

    def _start(self, path: str, strip: str = "") -> tuple[Walk, asyncio.Future[None]]:
        state = Walk(path, strip=strip, deadline=self.clock() + WALK_S)

        def work() -> None:
            with suppress(OSError):  # the lowest priority, for this thread only
                os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
            self.walk(state)

        running = self._walks[path] = state, in_thread(work, f"walk {path}")
        return running

    async def _extras(self, path: str) -> list[str]:
        """The big things that need no walk, of those that are on this disk."""
        out: list[str] = []
        try:
            async with asyncio.timeout(EXTRAS_S):
                device = await await_stat(path)
                if device is None:
                    return out
                out += await self._journal(device)
                out += await self._generations(device)
        except TimeoutError:
            out.append("(more was not read: it took too long)")
        return out

    async def _on_disk(self, folder: str, device: int) -> bool:
        return await await_stat(folder) == device

    async def _journal(self, device: int) -> list[str]:
        if self.journalctl is None:
            return []
        for folder in JOURNAL_DIRS:
            if await self._on_disk(folder, device):
                break
        else:
            return []
        try:
            out = await run_bounded(
                [self.journalctl, "--disk-usage"], timeout_s=5, max_line=2000, max_lines=5
            )
        except (OSError, TimeoutError):
            return []
        said = " ".join(b.decode(errors="replace") for b in out.lines if isinstance(b, bytes))
        # With only a part of the files in sight the number would be too small.
        found = _TAKE_UP.search(said)
        if out.returncode != 0 or any(word in out.errors for word in _PARTIAL) or not found:
            return []
        return [f"system log: {found[1]} (sudo journalctl --vacuum-size=500M makes it smaller)"]

    async def _generations(self, device: int) -> list[str]:
        if not await self._on_disk("/nix/store", device):
            return []
        count = len(await asyncio.to_thread(nixos_generations, self.nix_profiles))
        if not count:
            return []
        return [
            f"NixOS generations: {count} (old ones keep their packages: "
            "sudo nix-collect-garbage --delete-older-than 30d)"
        ]


def _without_number(part: str) -> str:
    return re.sub(r" \d+ ", " ", part)


def _engine_said(who: str, key: str, said: dict[str, Any]) -> list[str]:
    """The lines about one engine, of what it answered in time."""
    sums: list[str] = []
    images = said.get(f"{key} images")
    if images is not None:
        total, unused = unused_images(images)
        if total is not None and total >= WORTH:
            left = f" ({size(unused)} not in use)" if unused and unused >= WORTH else ""
            sums.append(f"images {size(total)}{left}")
        if (cache := build_cache(images)) and cache >= WORTH:
            sums.append(f"build cache {size(cache)}")
    data = said.get(f"{key} volumes and containers") or {}
    written = enginedisk.written(data) or []
    if (inside := sum(c[1] for c in written)) >= WORTH:
        sums.append(f"containers {size(inside)}")
    volumes = enginedisk.volumes(data) or []
    if (total := sum(v[1] for v in volumes)) >= WORTH:
        left_over = sum(v[1] for v in volumes if v[3])
        left = f" ({size(left_over)} not in use)" if left_over >= WORTH else ""
        sums.append(f"volumes {size(total)}{left}")
    out = [f"{who}: {', '.join(sums)}"] if sums else []
    biggest = [v for v in volumes[:BIGGEST_VOLUMES] if v[1] >= WORTH]
    if biggest:
        named = ", ".join(
            f"{printable(n)} {size(b)}" + (" (no container uses it)" if unused else "")
            for n, b, _project, unused in biggest
        )
        out.append(f"{who}: biggest volumes (they hold data, remove one only by name): {named}")
    if writers := [f"{n} {size(b)}" for n, b, _running in written if b >= WORTH]:
        out.append(f"{who}: written inside containers: {_few(writers)}")
    if names := said.get(f"{key} logs"):
        out.append(f"{who}: logs without a size limit: {_few(names)}")
    return out


def _few(said: list[str]) -> str:
    return _some(said[:MOST_NAMED], len(said))


def await_stat(path: str) -> asyncio.Future[int | None]:
    """The device of a path, asked in a thread of its own: it may hang."""

    def device() -> int | None:
        try:
            return os.stat(path).st_dev
        except OSError:
            return None

    return in_thread(device, f"stat {path}")
