"""Who uses the memory, the processor and the disk: services and containers, from cgroup v2.

One walk down the tree of control groups. A `*.slice` and the manager of a user
(`user@N.service`) are folders to go into; every other service or scope is one entry, with
everything below it. Read only when somebody asks, in a thread, never on the event loop.

A file that is not there (an old kernel, a controller that is switched off, a group that ends
in between) means "not known": never an error and never 0. Only names of groups and numbers
are read, never a command line of a process.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .containers import Engines
from .gpu import find_smi
from .host import _run as run
from .host import in_image

log = logging.getLogger(__name__)

CGROUP_ROOT = Path("/sys/fs/cgroup")
SYS_BLOCK = Path("/sys/dev/block")
MAX_GROUPS = 5000  # folders of the tree that are looked at
WALK_S = 5.0  # for one walk
BETWEEN_S = 1.0  # between the two readings of processor and disk
GOOD_FOR_S = 10.0
ANSWER_S = 15.0  # a caller does not wait longer
NAMES_S = 3.0
NVIDIA_S = 5.0
GPU_PROGRAMS = 10
MOST_STATS = 25  # groups of which `read_memory` reads more than one number

USER_MANAGER = re.compile(r"user@(\d{1,10})\.service")
_CONTAINER_SCOPE = re.compile(r"(?:libpod|docker|crio|cri-containerd)-([0-9a-f]{64})\.scope")
_BARE_ID = re.compile(r"[0-9a-f]{64}")  # Docker without systemd: /docker/<id>
_UNITS = (".service", ".scope", ".mount", ".socket", ".swap")
_ESCAPED = re.compile(rb"\\x([0-9a-fA-F]{2})")
# Memory that pretends to be a disk, or a file that is on a disk that is counted already.
_NOT_A_DISK = ("zram", "ram", "loop")

NO_CGROUP2 = (
    "This system does not use control groups version 2, so monaitoring cannot tell what each "
    "service uses. Start a system that does (the default of current distributions)."
)
OWN_GROUP = (
    "monaitoring sees only its own control group, not those of the computer."
    " Let it see the whole of /sys/fs/cgroup."
)
OWN_GROUP_IMAGE = (
    "The container sees only its own control group. Add the line "
    "/sys/fs/cgroup:/sys/fs/cgroup:ro to the volumes in compose.yaml, then create the "
    "container again."
)
NOTHING = "No service or container was found in /sys/fs/cgroup. Check that it can be read."
TOO_LONG = "Reading /sys/fs/cgroup took too long. Try again in a minute."


@dataclass(frozen=True)
class Owner:
    """What a control group belongs to, told by its path."""

    kind: str  # "service", "container" or "other" (a login, a desktop program, a mount)
    unit: str  # the name of the group, or the id of a container
    uid: str = ""  # of the user whose manager started it


def owner_of(parts: tuple[str, ...]) -> Owner | None:
    """The first service, scope or container on the path below the root of the tree."""
    uid = ""
    for name in parts:
        if manager := USER_MANAGER.fullmatch(name):
            uid = manager[1]
        elif found := _CONTAINER_SCOPE.fullmatch(name):
            return Owner("container", found[1], uid)
        elif _BARE_ID.fullmatch(name):
            return Owner("container", name, uid)
        elif name.endswith(_UNITS):
            return Owner("service" if name.endswith(".service") else "other", name, uid)
    return None


def unescape(name: str) -> str:
    """`app-firefox\\x2d1.scope` as `app-firefox-1.scope`, without control characters."""
    raw = _ESCAPED.sub(lambda m: bytes([int(m[1], 16)]), name.encode(errors="surrogateescape"))
    text = raw.decode(errors="replace")
    return "".join(c if c.isprintable() else "?" for c in text)


def label(owner: Owner, containers: dict[str, str]) -> tuple[str, str]:
    """(the name to show, the name as incidents have it)."""
    if owner.kind == "container":
        known = containers.get(owner.unit)
        name = known or owner.unit[:12]
        return f"container {name}", name
    # As `logsources.py` names a user's unit: incidents and the journal use that.
    subject = f"{owner.unit} (user {owner.uid})" if owner.uid else owner.unit
    return unescape(subject), subject


@dataclass(frozen=True)
class Entry:
    name: str
    kind: str
    subject: str
    path: tuple[str, ...]
    memory: int | None = None  # bytes that cannot be given back: no file cache
    cache: int | None = None
    swap: int | None = None
    limit: int | None = None  # its own, or the lower one of a slice above it
    own_limit: int | None = None  # only its own
    peak: int | None = None
    processes: int | None = None
    oom_kills: int | None = None
    cpu: float | None = None  # processors in use
    read_bps: float | None = None
    write_bps: float | None = None


@dataclass(frozen=True)
class Usage:
    at: datetime
    entries: tuple[Entry, ...] = ()
    reason: str = ""  # why `entries` is empty, and what to do
    processors: int = 1
    cut: bool = False  # more groups than were looked at

    def top(self, by: str, limit: int) -> list[Entry]:
        """The biggest first, without those of which the number is not known or next to
        nothing (it would be shown as 0)."""
        value, least = _VALUES[by], _LEAST[by]
        known = [e for e in self.entries if value(e) >= least]
        return sorted(known, key=lambda e: (-value(e), e.name))[:limit]


_LEAST = {"memory": 2**20, "cpu": 0.05, "io": 0.05 * 2**20, "swap": 2**20}


def _io_total(e: Entry) -> float:
    return (e.read_bps or 0) + (e.write_bps or 0)


_VALUES: dict[str, Callable[[Entry], float]] = {
    "memory": lambda e: e.memory or 0,
    "cpu": lambda e: e.cpu or 0,
    "io": _io_total,
    "swap": lambda e: e.swap or 0,
}


# -- reading (in a thread) ----------------------------------------------------------------


def _text(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return f.read(65_536).decode(errors="replace")
    except OSError:
        return None


def _number(path: str) -> int | None:
    text = _text(path)
    try:
        return int(text) if text is not None else None
    except ValueError:  # "max"
        return None


def _keyed(path: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in (_text(path) or "").splitlines():
        key, _, value = line.partition(" ")
        with suppress(ValueError):
            out[key] = int(value)
    return out


def _folders(path: str) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(path) as entries:
            return [e for e in entries if e.is_dir(follow_symlinks=False)]
    except OSError:  # gone since it was listed
        return []


class _Disks:
    """Which devices of `io.stat` count. A request to an encrypted, LVM or RAID device shows
    up there and again on the disk below it: only the disk below counts."""

    def __init__(self, sys_block: Path) -> None:
        self.sys_block = sys_block
        self._below: dict[str, frozenset[str]] = {}

    def below(self, device: str, depth: int = 0) -> frozenset[str]:
        if device not in self._below:
            found: set[str] = set()
            try:
                slaves = list((self.sys_block / device / "slaves").iterdir()) if depth < 8 else []
            except OSError:
                slaves = []
            for slave in slaves:
                real = slave.resolve()
                if (real / "partition").exists():
                    real = real.parent  # `io.stat` counts whole disks
                number = (_text(str(real / "dev")) or "").strip()
                if number:
                    found |= {number} | self.below(number, depth + 1)
            self._below[device] = frozenset(found)
        return self._below[device]

    def real(self, device: str) -> bool:
        try:
            name = os.path.basename(os.readlink(self.sys_block / device))
        except OSError:
            return True  # not known: count it
        return not name.startswith(_NOT_A_DISK)

    def traffic(self, path: str) -> tuple[int, int] | None:
        """(bytes read, bytes written) so far, None when the system does not count them."""
        text = _text(path + "/io.stat")
        if text is None:
            return None
        rows: dict[str, tuple[int, int]] = {}
        for line in text.splitlines():
            device, *pairs = line.split() or [""]
            values = dict(p.split("=", 1) for p in pairs if "=" in p)
            with suppress(ValueError):
                rows[device] = int(values.get("rbytes", 0)), int(values.get("wbytes", 0))
        used = [v for d, v in rows.items() if self.real(d) and not (self.below(d) & rows.keys())]
        return sum(r for r, _ in used), sum(w for _, w in used)


@dataclass
class _Group:
    entry: Entry
    folder: str
    cpu: tuple[float, int] | None = None  # (when, usec)
    io: tuple[float, int, int] | None = None


def _processes(folder: str, seen: list[int], deadline: float) -> int | None:
    """The processes of a group and of the groups below it."""
    todo, total = [folder], 0
    while todo:
        here = todo.pop()
        text = _text(here + "/cgroup.procs")
        if text is None and here == folder:
            return None
        total += (text or "").count("\n")
        for child in _folders(here):
            seen[0] += 1
            if seen[0] > MAX_GROUPS or time.monotonic() > deadline:
                return None
            todo.append(child.path)
    return total


def _without_cache(current: int | None, folder: str) -> tuple[int | None, int | None]:
    """(memory that cannot be given back, file cache) of a group."""
    stat = _keyed(folder + "/memory.stat")
    if current is None or "file" not in stat:
        return None, None
    cache = max(0, stat["file"] - stat.get("shmem", 0))
    return max(0, current - cache - stat.get("slab_reclaimable", 0)), cache


def _measure(folder: str, limit: int | None) -> dict[str, int | None]:
    memory, cache = _without_cache(_number(folder + "/memory.current"), folder)
    return {
        "memory": memory,
        "cache": cache,
        "swap": _number(folder + "/memory.swap.current"),
        "limit": limit,
        "peak": _number(folder + "/memory.peak"),
        "oom_kills": _keyed(folder + "/memory.events").get("oom_kill"),
    }


def _lower(a: int | None, b: int | None) -> int | None:
    return b if a is None else a if b is None else min(a, b)


class _TooLarge(Exception):
    """More groups than are looked at, or the time for it is over."""


def _tree(
    root: Path, seen: list[int], deadline: float, *, limits: bool
) -> Iterator[tuple[str, tuple[str, ...], Owner, int | None]]:
    """(folder, path below the root, owner, lowest `memory.max` with `limits`) of every
    service, scope and container."""
    todo: list[tuple[str, tuple[str, ...], int | None]] = [(str(root), (), None)]
    while todo:
        folder, parts, limit = todo.pop()
        for child in _folders(folder):
            seen[0] += 1
            if seen[0] > MAX_GROUPS or time.monotonic() > deadline:
                raise _TooLarge
            name, path = child.name, child.path
            here = (*parts, name)
            lowest = _lower(limit, _number(path + "/memory.max")) if limits else None
            owner = None if USER_MANAGER.fullmatch(name) else owner_of(here)
            if owner is None:  # a slice, a user's manager, a folder of no unit
                todo.append((path, here, lowest))
            else:
                yield path, here, owner, lowest


def walk(root: Path = CGROUP_ROOT, sys_block: Path = SYS_BLOCK) -> tuple[list[_Group], bool]:
    """The groups with their memory, and whether the tree was too large to see all."""
    deadline = time.monotonic() + WALK_S
    disks = _Disks(sys_block)
    found: list[_Group] = []
    seen = [0]
    try:
        for path, here, owner, lowest in _tree(root, seen, deadline, limits=True):
            numbers = _measure(path, lowest)
            if _keyed(path + "/cgroup.events").get("populated") == 0 and not numbers["oom_kills"]:
                continue
            shown, subject = label(owner, {})
            own = _number(path + "/memory.max")
            entry = Entry(shown, owner.kind, subject, here, own_limit=own, **numbers)
            entry = replace(entry, processes=_processes(path, seen, deadline))
            group = _Group(entry, path)
            usec = _keyed(path + "/cpu.stat").get("usage_usec")
            if usec is not None:
                group.cpu = time.monotonic(), usec
            if (traffic := disks.traffic(path)) is not None:
                group.io = time.monotonic(), *traffic
            found.append(group)
    except _TooLarge:
        return found, True
    return found, False


def read_memory(root: Path = CGROUP_ROOT) -> list[tuple[Owner, int]]:
    """(owner, memory without file cache) of the biggest services and containers, for the
    history. Much cheaper than `walk`: one number of each group, more of the biggest only.
    Call it in a thread."""
    if not (root / "cgroup.controllers").exists():
        return []
    deadline = time.monotonic() + WALK_S
    current: list[tuple[int, str, Owner]] = []
    with suppress(_TooLarge):
        for path, _, owner, _ in _tree(root, [0], deadline, limits=False):
            if owner.kind != "other" and (n := _number(path + "/memory.current")) is not None:
                current.append((n, path, owner))
    current.sort(key=lambda found: -found[0])
    out: list[tuple[Owner, int]] = []
    for n, path, owner in current[:MOST_STATS]:
        memory, _ = _without_cache(n, path)
        if memory is not None:  # None: the group ended meanwhile
            out.append((owner, memory))
    return out


def _rates(groups: list[_Group], sys_block: Path) -> list[Entry]:
    """The second reading, only of the groups of the first one."""
    deadline = time.monotonic() + WALK_S
    disks = _Disks(sys_block)
    out: list[Entry] = []
    for group in groups:
        entry = group.entry
        if time.monotonic() > deadline:
            out.append(entry)
            continue
        if group.cpu is not None:
            usec = _keyed(group.folder + "/cpu.stat").get("usage_usec")
            seconds = time.monotonic() - group.cpu[0]
            # Smaller than before: the group ended and a new one has its name.
            if usec is not None and usec >= group.cpu[1] and seconds > 0:
                entry = replace(entry, cpu=(usec - group.cpu[1]) / 1e6 / seconds)
        if group.io is not None and (traffic := disks.traffic(group.folder)) is not None:
            seconds = time.monotonic() - group.io[0]
            read, written = traffic[0] - group.io[1], traffic[1] - group.io[2]
            if read >= 0 and written >= 0 and seconds > 0:
                entry = replace(entry, read_bps=read / seconds, write_bps=written / seconds)
        out.append(entry)
    return out


def read_usage(
    root: Path = CGROUP_ROOT,
    sys_block: Path = SYS_BLOCK,
    *,
    between_s: float = BETWEEN_S,
    sleep: Callable[[float], None] = time.sleep,
) -> Usage:
    """Slow (it waits between two readings): call it in a thread. `between_s` 0: once only,
    without processor and disk."""
    now = datetime.now(UTC)
    processors = os.cpu_count() or 1
    if not (root / "cgroup.controllers").exists():
        return Usage(now, reason=NO_CGROUP2, processors=processors)
    groups, cut = walk(root, sys_block)
    if not groups:
        # The root of the whole tree has no `cgroup.type`; a group of our own has one.
        if cut:
            reason = TOO_LONG
        elif (root / "cgroup.type").exists():
            reason = OWN_GROUP_IMAGE if in_image() else OWN_GROUP
        else:
            reason = NOTHING
        return Usage(now, reason=reason, processors=processors, cut=cut)
    if between_s <= 0:
        return Usage(now, tuple(g.entry for g in groups), processors=processors, cut=cut)
    sleep(between_s)
    return Usage(now, tuple(_rates(groups, sys_block)), processors=processors, cut=cut)


def in_thread[T](work: Callable[[], T], name: str) -> asyncio.Future[T]:
    """Run `work` in a daemon thread of its own: a stop does not wait for it."""
    loop = asyncio.get_running_loop()
    done: asyncio.Future[T] = loop.create_future()

    def finish(result: T | None, failure: BaseException | None) -> None:
        if done.done():
            return
        if failure is None:
            done.set_result(result)  # type: ignore[arg-type]
        else:
            done.set_exception(failure)
            done.exception()  # seen, also when nobody waits any more

    def run() -> None:
        result, failure = None, None
        try:
            result = work()
        except BaseException as exc:  # handed to the loop
            failure = exc
        with suppress(RuntimeError):  # the loop is closed: monaitoring has stopped
            loop.call_soon_threadsafe(finish, result, failure)

    threading.Thread(target=run, name=name, daemon=True).start()
    return done


async def container_names(containers: Engines | None) -> dict[str, str]:
    """id -> name, empty when the engine does not say."""
    if containers is None or not containers.available:
        return {}
    try:
        return {c.id: c.name for c in await asyncio.wait_for(containers.ps(), NAMES_S)}
    except (httpx.HTTPError, ValueError, TimeoutError) as exc:
        log.debug("no container names (%s)", type(exc).__name__)
        return {}


def named(usage: Usage, names: dict[str, str]) -> Usage:
    if not names:
        return usage
    entries = []
    for e in usage.entries:
        owner = owner_of(e.path)
        if owner is not None and owner.kind == "container":
            shown, subject = label(owner, names)
            e = replace(e, name=shown, subject=subject)
        entries.append(e)
    return replace(usage, entries=tuple(entries))


class UsageReader:
    """One reading at a time, shared by all who ask, and good for ten seconds."""

    def __init__(
        self,
        containers: Engines | None = None,
        root: Path = CGROUP_ROOT,
        sys_block: Path = SYS_BLOCK,
        *,
        clock: Callable[[], float] = time.monotonic,
        read: Callable[[], Usage] | None = None,
    ) -> None:
        self.containers = containers
        self.clock = clock
        self._read = read or (lambda: read_usage(root, sys_block))
        self._last: tuple[float, Usage] | None = None
        self._reading: asyncio.Task[Usage] | None = None

    async def read(self) -> Usage:
        if self._last is not None and self.clock() - self._last[0] < GOOD_FOR_S:
            return self._last[1]
        if self._reading is None or self._reading.done():
            self._reading = asyncio.create_task(self._fresh())
        try:
            return await asyncio.wait_for(asyncio.shield(self._reading), ANSWER_S)
        except TimeoutError:
            return Usage(datetime.now(UTC), reason=TOO_LONG)

    async def _fresh(self) -> Usage:
        usage = named(await in_thread(self._read, "usage"), await container_names(self.containers))
        self._last = self.clock(), usage
        return usage

    async def aclose(self) -> None:
        if self._reading is not None and not self._reading.done():
            self._reading.cancel()
            with suppress(asyncio.CancelledError):
                await self._reading


def size(value: float) -> str:
    if value >= 2**30 / 10:
        return f"{value / 2**30:.1f} GiB"
    return f"{value / 2**20:.0f} MiB"


def memory_line(e: Entry) -> str:
    words = [size(e.memory) if e.memory is not None else "memory not known"]
    if e.cache:
        words.append(f"+ {size(e.cache)} file cache")
    if e.limit is not None:
        words.append(f"limit {size(e.limit)}")
    if e.peak is not None:
        words.append(f"highest ever {size(e.peak)} with cache")
    if e.processes is not None:
        words.append(f"{e.processes} process{'' if e.processes == 1 else 'es'}")
    if e.oom_kills:
        words.append(f"killed for memory {e.oom_kills}x")
    return f"{e.name}: {', '.join(words)}"


def value_line(e: Entry, by: str, processors: int) -> str:
    if by == "memory":
        return memory_line(e)
    if by == "cpu":
        return f"{e.name}: {e.cpu or 0:.1f} of {processors} processors"
    if by == "swap":
        return f"{e.name}: {size(e.swap or 0)} in swap"
    return (
        f"{e.name}: reads {(e.read_bps or 0) / 2**20:.1f} MiB/s, "
        f"writes {(e.write_bps or 0) / 2**20:.1f} MiB/s"
    )


# -- the graphics card ----------------------------------------------------------------------


def program_name(text: str) -> str:
    """The program without its folder. `nvidia-smi` shows the start of the command line,
    which can hold arguments, so only the first word is kept."""
    if text.startswith("["):  # "[N/A]", "[Insufficient Permissions]"
        return "unknown program"
    words = text.split()
    return words[0].rstrip("/").rsplit("/", 1)[-1] if words else "unknown program"


def _owner_of_pid(pid: str, name: str, proc: Path, containers: dict[str, str]) -> str:
    """The service or container of a process, "" when it cannot be told."""
    folder = proc / pid
    # In a container with its own process numbers this pid is another program, or none.
    if in_image() and (_text(str(folder / "comm")) or "").strip() != name[:15]:
        return ""
    for line in (_text(str(folder / "cgroup")) or "").splitlines():
        if line.startswith("0::"):
            parts = tuple(p for p in line[3:].split("/") if p not in ("", ".."))
            owner = owner_of(parts)
            return label(owner, containers)[0] if owner else ""
    return ""


async def gpu_processes(containers: Engines | None = None, proc: Path = Path("/proc")) -> list[str]:
    """Who uses the memory of the graphics card, the biggest first. Empty when nothing does,
    or `nvidia-smi` cannot say."""
    exe = find_smi()
    if exe is None:
        return []
    out = await run(
        [
            exe,
            "--query-compute-apps=pid,process_name,used_memory",
            "--format=csv,noheader,nounits",
        ],
        NVIDIA_S,
    )
    rows: list[tuple[float, str, str]] = []
    for line in (out or "").splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        name = program_name(",".join(parts[1:-1]))
        try:
            used = float(parts[-1])
        except ValueError:
            used = -1
        rows.append((used, parts[0], name))
    if not rows:
        return []
    names = await container_names(containers)
    lines = []
    for used, pid, name in sorted(rows, key=lambda r: -r[0])[:GPU_PROGRAMS]:
        owner = _owner_of_pid(pid, name, proc, names)
        shown = f"{name} ({owner})" if owner else name
        lines.append(f"{shown}: {f'{used:,.0f} MiB' if used >= 0 else 'memory not known'}")
    return lines
