"""What Linux says about RAID arrays, ZFS pools, Btrfs and ext4, and the kernel's lines about
damaged file systems.

Everything is a small file in `/sys` or `/proc/spl`, readable without root and also with
`PrivateDevices=` and in a container: no `mdadm`, `zpool` or `btrfs` is run. A suspended
pool can block a read, so all of it happens in one thread that is waited for a few seconds
only, and never a second one while it hangs.

The patterns of the kernel's lines are here so that the storage detector reports them and the
journal detector leaves the same ones out. Both ask here, so they cannot disagree.
"""

from __future__ import annotations

import hashlib
import os
import re
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from . import mounts
from .onethread import OneThread
from .settle import boot_id

SYS = Path("/sys")
PROC = Path("/proc")
UDEV = Path("/run/udev/data")
WAIT_S = 5.0
MOST = 64  # arrays, pools or Btrfs file systems
MOST_EXT4 = 128
MOST_DRIVES = 64  # members that are listed
MOST_ON = 3  # mount points named in a message
_READ = 4096
_FS_KINDS = ("xfs", "f2fs", "bcachefs")  # count no errors: only the log knows
BTRFS_ERRORS = ("write_errs", "read_errs", "flush_errs", "corruption_errs", "generation_errs")


@dataclass
class Array:
    name: str  # "md0"
    level: str
    drives: int  # places
    degraded: int | None  # None: the kernel does not say (raid0, or not started)
    state: str  # array_state
    container: bool  # holds the metadata of other arrays and is never started
    action: str = ""  # sync_action
    percent: float | None = None  # of the rebuild
    mismatch: int = 0
    failed: list[str] = field(default_factory=list)  # members that the kernel gave up
    members: list[str] = field(default_factory=list)
    on: list[str] = field(default_factory=list)  # mount points on it


@dataclass
class Pool:
    name: str
    state: str
    on: list[str] = field(default_factory=list)


@dataclass
class Btrfs:
    uuid: str
    name: str  # its mount point, else its label, else the start of the UUID
    mounted: bool
    total: int = 0
    missing: int = 0
    errors: dict[str, int] = field(default_factory=dict)  # device id -> all five counters
    drives: list[str] = field(default_factory=list)


@dataclass
class Ext4:
    device: str  # "sda2"
    name: str  # its mount point, else the device
    errors: int
    last_time: int = 0
    last_func: str = ""


@dataclass
class Found:
    arrays: list[Array] = field(default_factory=list)
    pools: list[Pool] = field(default_factory=list)
    btrfs: list[Btrfs] = field(default_factory=list)
    ext4: list[Ext4] = field(default_factory=list)
    logged_kinds: bool = False  # XFS, f2fs or bcachefs is loaded: their errors are in the log
    others: int = 0  # mounted file systems of those
    names: dict[str, str] = field(default_factory=dict)  # kernel name of a device -> mount
    unknown: set[str] = field(default_factory=set)  # kinds that could not be read this time

    @property
    def empty(self) -> bool:
        return not (self.arrays or self.pools or self.btrfs or self.ext4 or self.others)


def _text(path: Path) -> str:
    """ "" when the file is not there or cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(_READ).strip()
    except OSError:
        return ""


def _number(path: Path) -> int | None:
    found = re.match(r"\d+", _text(path))  # "3 (2)" while an array is reshaped
    return int(found[0]) if found else None


def _listed(path: Path, unknown: set[str], kind: str, most: int) -> list[Path]:
    try:
        return sorted(path.iterdir())[:most]
    except FileNotFoundError:
        return []
    except OSError:
        unknown.add(kind)
        return []


class _Mounts:
    """The mount table, by device number and by source."""

    def __init__(self, proc: Path, sys: Path, container: bool) -> None:
        table = mounts.parse_mounts(mounts.read_text(str(proc / "1/mountinfo")))
        if container or not table:
            table = mounts.parse_mounts(mounts.read_text(str(proc / "self/mountinfo")))
        self.sys = sys
        self.table: list[tuple[mounts.Mount, str]] = []  # (mount, the name that is shown)
        for m in mounts.by_point(table).values():
            point = m.point
            if container and mounts.within(point, mounts.HOST):
                point = point[len(mounts.HOST) :] or "/"
            elif container and (
                point in mounts.CONTAINER_FILES
                or (point != "/etc" and mounts.within(point, "/etc"))
            ):
                continue  # single files that the engine puts in: they name no disk
            if any(point != f and mounts.within(point, f) for f in mounts.NOT_BELOW):
                continue
            self.table.append((m, mounts.printable(point)))
        self.table.sort(key=lambda t: (len(t[1]), t[1]))
        self.kinds = [m.kind for m, _ in self.table]

    def on(self, numbers: set[str], sources: set[str]) -> list[str]:
        """One mount point for each file system on these devices, the shortest first."""
        out: dict[str, str] = {}
        for m, point in self.table:
            if m.device in numbers or m.source in sources:
                out.setdefault(m.device, point)
        return list(out.values())

    def names(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for m, point in self.table:
            if m.kind == "zfs":
                continue
            if m.source.startswith("/dev/"):
                out.setdefault(m.source.rsplit("/", 1)[-1], point)
            device = self.sys / "dev/block" / m.device
            if device.exists():
                out.setdefault(os.path.basename(os.path.realpath(device)), point)
        return out


def _stack(block: Path, numbers: set[str], sources: set[str], depth: int = 5) -> None:
    """The device, its partitions, and what is built on them (LUKS, LVM)."""
    if number := _text(block / "dev"):
        numbers.add(number)
    sources.add(f"/dev/{block.name}")
    if name := _text(block / "dm/name"):
        sources.add(f"/dev/mapper/{name}")
    if not depth:
        return
    with suppress(OSError):
        for child in block.iterdir():
            if child.name.startswith(block.name) and (child / "dev").is_file():
                _stack(child, numbers, sources, depth - 1)
    with suppress(OSError):
        for holder in (block / "holders").iterdir():
            _stack(holder, numbers, sources, depth - 1)


def _array(block: Path, table: _Mounts) -> Array | None:
    md = block / "md"
    state = _text(md / "array_state")
    if state in ("", "clear"):
        return None
    external = _text(md / "metadata_version")
    found = Array(
        name=block.name,
        level=_text(md / "level"),
        drives=_number(md / "raid_disks") or 0,
        degraded=_number(md / "degraded"),
        state=state,
        # "external:imsm" is a container, "external:/md127/0" an array inside one.
        container=external.startswith("external:") and not external[9:].startswith(("/", "-/")),
        action=_text(md / "sync_action"),
        mismatch=_number(md / "mismatch_cnt") or 0,
    )
    if done := re.match(r"(\d+) */ *(\d+)", _text(md / "sync_completed")):  # or "none", "delayed"
        part, total = int(done[1]), int(done[2])
        found.percent = min(100.0, 100 * part / total) if total else None
    with suppress(OSError):
        for member in sorted(md.glob("dev-*"))[:MOST_DRIVES]:
            drive = mounts.printable(member.name[4:])
            found.members.append(drive)
            if "faulty" in _text(member / "state").split(","):
                found.failed.append(drive)
    numbers: set[str] = set()
    sources: set[str] = set()
    _stack(block, numbers, sources)
    found.on = table.on(numbers, sources)
    return found


def _btrfs(folder: Path, table: _Mounts, sys: Path) -> Btrfs | None:
    ids = []
    with suppress(OSError):
        ids = sorted(p for p in (folder / "devinfo").iterdir())[:MOST_DRIVES]
    if not ids:
        return None
    drives: list[str] = []
    with suppress(OSError):
        drives = sorted(p.name for p in (folder / "devices").iterdir())[:MOST_DRIVES]
    sources: set[str] = set()
    for drive in drives:
        sources.add(f"/dev/{drive}")
        if name := _text(sys / "class/block" / drive / "dm/name"):
            sources.add(f"/dev/mapper/{name}")
    on = table.on(set(), sources)
    label = mounts.printable(_text(folder / "label"))[:80]
    found = Btrfs(
        uuid=folder.name,
        name=on[0] if on else label or folder.name[:8],
        mounted=bool(on),
        total=len(ids),
        drives=[mounts.printable(d) for d in drives],
    )
    for device in ids:
        found.missing += _text(device / "missing") == "1"
        counters = dict(
            line.split(None, 1) for line in _text(device / "error_stats").split("\n") if " " in line
        )
        with suppress(ValueError):
            if counters:
                found.errors[device.name] = sum(int(counters.get(k, 0)) for k in BTRFS_ERRORS)
    return found


def read(proc: Path | None = None, sys: Path | None = None, *, container: bool = False) -> Found:
    proc, sys = proc or PROC, sys or SYS
    table = _Mounts(proc, sys, container)
    found = Found(names=table.names())
    unknown = found.unknown
    for block in _listed(sys / "block", unknown, "md", 4096):
        if block.name.startswith("md") and (block / "md").is_dir() and len(found.arrays) < MOST:
            if array := _array(block, table):
                found.arrays.append(array)
    for folder in _listed(proc / "spl/kstat/zfs", unknown, "zfs", MOST * 2):
        if folder.is_dir() and (state := _text(folder / "state")) and len(found.pools) < MOST:
            name = mounts.printable(folder.name)[:80]
            on = [p for m, p in table.table if m.kind == "zfs" and m.source.split("/")[0] == name]
            found.pools.append(Pool(name, mounts.printable(state)[:20], on))
    for folder in _listed(sys / "fs/btrfs", unknown, "btrfs", MOST * 2):
        if len(found.btrfs) < MOST and (btrfs := _btrfs(folder, table, sys)):
            found.btrfs.append(btrfs)
    for folder in _listed(sys / "fs/ext4", unknown, "ext4", MOST_EXT4):
        if (errors := _number(folder / "errors_count")) is None:
            continue  # "features"
        found.ext4.append(
            Ext4(
                device=folder.name,
                name=found.names.get(folder.name)
                or _text(sys / "class/block" / folder.name / "dm/name")
                or folder.name,
                errors=errors,
                last_time=_number(folder / "last_error_time") or 0,
                last_func=mounts.printable(_text(folder / "last_error_func"))[:80],
            )
        )
    found.logged_kinds = any((sys / "fs" / kind).is_dir() for kind in (*_FS_KINDS, "btrfs"))
    found.others = sum(kind in _FS_KINDS for kind in table.kinds)
    return found


class Reader:
    """Reads in a thread of its own. While one hangs, no second one is started."""

    def __init__(self, *, container: bool = False, wait_s: float = WAIT_S) -> None:
        self.container = container
        self.wait_s = wait_s
        self._thread: OneThread[Found] = OneThread("read RAID and file systems")

    async def read(self) -> Found:
        """Raises `TimeoutError` when there is no answer in `wait_s`."""
        try:
            return await self._thread.run(lambda: read(container=self.container), self.wait_s)
        except TimeoutError:
            raise TimeoutError(
                f"the state of RAID and file systems did not answer within {self.wait_s:.0f} s"
            ) from None


# -- the drives, for the evidence --------------------------------------------------------------


def drive_names(devices: list[str], sys: Path | None = None) -> list[str]:
    """The whole drives behind these devices (sdb1 -> sdb), and their SATA ports (ata5)."""
    sys = sys or SYS
    out: dict[str, None] = {}
    for device in devices[:MOST_DRIVES]:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", device):
            continue
        block = sys / "class/block" / device
        real = Path(os.path.realpath(block))
        if (real / "partition").exists():
            real = real.parent
        if block.exists():
            out[real.name] = None
        else:  # pulled out: the kernel's lines name the drive, not the partition
            part = re.fullmatch(r"((?:s|v|xv|h)d[a-z]+)\d+|(nvme\d+n\d+)p\d+", device)
            out[part[1] or part[2] if part else device] = None
        if port := re.search(r"/(ata\d+)/", f"{real}/"):
            out[port[1]] = None
    return list(out)


# -- which one drive a signal is about ---------------------------------------------------------

_DRIVE = re.compile(r"(?:s|v|xv|h)d[a-z]+|nvme\d+n\d+|mmcblk\d+")
_PARTITION = re.compile(r"((?:s|v|xv|h)d[a-z]+)\d+|((?:nvme\d+n|mmcblk)\d+)p\d+")
_PORT = re.compile(r"ata\d+")
_CONTROLLER = re.compile(r"(nvme\d+)(?:n\d+)?")


def _whole(device: str, sys: Path, depth: int = 6) -> set[str]:
    """The drives below a partition or a mapped device, through LVM, encryption and RAID.
    What has been pulled out is named after itself."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", device):
        return set()
    block = sys / "class/block" / device
    if not block.exists():
        part = _PARTITION.fullmatch(device)
        name = (part[1] or part[2]) if part else device
        return {name} if _DRIVE.fullmatch(name) else set()
    real = Path(os.path.realpath(block))
    if (real / "partition").exists():
        real = real.parent
    with suppress(OSError):
        if depth and (below := [p.name for p in (real / "slaves").iterdir()][:MOST_DRIVES]):
            return set().union(*(_whole(name, sys, depth - 1) for name in below))
    return {real.name} if _DRIVE.fullmatch(real.name) else set()


def drives_below(name: str, sys: Path | None = None) -> set[str]:
    """Like `_whole`, also for a SATA port ("ata3") and an NVMe controller ("nvme0")."""
    sys = sys or SYS
    controller = _CONTROLLER.fullmatch(name)
    if not (_PORT.fullmatch(name) or (controller and controller[1] == name)):
        return _whole(name, sys)
    found = set()
    with suppress(OSError):
        for block in (sys / "class/block").iterdir():
            if not _DRIVE.fullmatch(block.name):
                continue
            inside = f"/{name}/" in f"{os.path.realpath(block)}/"
            if inside or block.name.startswith(f"{name}n"):
                found.add(block.name)
    return found


def drive_below(name: str, sys: Path | None = None) -> str:
    """The one drive behind a name from the kernel, or "" when there is none or more."""
    found = drives_below(name, sys)
    return found.pop() if len(found) == 1 else ""


def serial_mark(serial: str) -> str:
    """The same for a drive after every restart. A hash: the number itself stays inside."""
    serial = re.sub(r"[\s_]", "", serial)
    return f"id/{hashlib.sha256(serial.encode()).hexdigest()[:16]}" if serial else ""


def _udev_marks(drive: str, sys: Path) -> list[str]:
    number = _text(sys / "class/block" / drive / "dev")
    if not re.fullmatch(r"\d+:\d+", number):
        return []
    # Not `_text`: a drive with many links in /dev has more than a few KB there.
    serials = re.findall(
        r"^E:(?:ID_SCSI_SERIAL|ID_SERIAL_SHORT)=(.+)$",
        mounts.read_text(str(UDEV / f"b{number}")),
        re.MULTILINE,
    )
    return [mark for serial in serials if (mark := serial_mark(serial))]


def drive_marks(names: list[str], sys: Path | None = None) -> tuple[str, ...]:
    """The names under which the engine knows the one drive behind `names`: devices as the
    kernel calls them now, its port, and its serial number if udev knows it. A name of the
    kernel can be another drive after a restart, so it carries the running boot. Empty when
    `names` are not about one certain drive."""
    sys = sys or SYS
    drives: set[str] = set()
    kernel: set[str] = set()
    for name in names[:MOST_DRIVES]:
        drives |= drives_below(name, sys)
        if _PORT.fullmatch(name) or _CONTROLLER.fullmatch(name):
            kernel.add(name)
    if len(drives) > 1 or not (drives or kernel):
        return ()
    identity: list[str] = []
    for drive in drives:
        kernel.add(drive)
        port = re.search(r"/(ata\d+)/", f"{os.path.realpath(sys / 'class/block' / drive)}/")
        # Behind a port multiplier a port is several drives.
        if port and len(drives_below(port[1], sys)) == 1:
            kernel.add(port[1])
        if controller := _CONTROLLER.fullmatch(drive):
            kernel.add(controller[1])
        identity += _udev_marks(drive, sys)
    boot = (boot_id(PROC) or "")[:8]
    return (*sorted(f"{boot}/{name}" for name in kernel), *dict.fromkeys(identity))


def mount_table(*, container: bool = False) -> dict[str, mounts.Mount]:
    """The mount table of the computer, by mount point, for `mounted_devices`."""
    table = mounts.read_mounts(str(PROC / "1/mountinfo"))
    if container or not table:
        table = mounts.read_mounts(str(PROC / "self/mountinfo"))
    return table


def mounted_devices(
    path: str, table: dict[str, mounts.Mount], *, container: bool = False, exact: bool = False
) -> list[str]:
    """The kernel's names of the devices below what is mounted at `path` ("sdc1", "dm-0"),
    several for a Btrfs over more than one. `exact`: only if `path` is a mount point."""
    if not path.startswith("/"):
        return []  # a ZFS dataset ("tank/data")
    found = None
    # In a container the computer's disks are below `HOST`, and named without it.
    for p in [f"{mounts.HOST}{path.rstrip('/')}", path] if container else [path]:
        found = table.get(p) if exact else mounts.nearest(p, table)
        if found is not None and (found.point != "/" or p == "/"):
            break
    if found is None:
        return []
    device = SYS / "dev/block" / found.device
    if device.exists():
        name = os.path.basename(os.path.realpath(device))
    elif found.source.startswith("/dev/"):  # Btrfs has no device number
        name = os.path.basename(os.path.realpath(found.source))
    else:
        return []
    if found.kind == "btrfs":
        with suppress(OSError):
            for folder in (SYS / "fs/btrfs").glob("*/devices"):
                if name in (members := [p.name for p in folder.iterdir()][:MOST_DRIVES]):
                    return members
    return [name]


def describe(found: Found) -> list[str]:
    """The state of all arrays and pools, for the evidence."""
    lines = []
    for a in found.arrays:
        parts = [f"RAID {a.name}: {a.level or '?'}, state {a.state}, {a.drives} places"]
        if a.degraded is not None:
            parts.append(f"{a.degraded} missing")
        if a.action and a.action != "idle":
            percent = "" if a.percent is None else f" {a.percent:.0f}%"
            parts.append(f"{a.action}{percent}")
        if a.mismatch:
            parts.append(f"mismatch_cnt {a.mismatch}")
        parts.append(
            "drives " + " ".join(d + ("(faulty)" if d in a.failed else "") for d in a.members)
        )
        if a.on:
            parts.append("holds " + " ".join(a.on[:MOST_ON]))
        lines.append(", ".join(parts))
    lines += [f"ZFS pool {p.name}: {p.state}" for p in found.pools]
    lines += [
        f"Btrfs {b.name}: {b.total} drives, {b.missing} missing, errors {sum(b.errors.values())}, "
        f"drives {' '.join(b.drives)}"
        for b in found.btrfs
    ]
    lines += [f"ext4 {e.name}: {e.errors} errors" for e in found.ext4 if e.errors]
    return lines


# -- the kernel's lines ------------------------------------------------------------------------

# For `journalctl --grep`: narrows the lines down, `parse_damage` decides.
DAMAGE_GREP = (
    r"XFS \(|bcachefs \(|F2FS-fs \("
    r"|BTRFS (critical|error) \([^)]+\): (corrupt|parent transid)"
)
_DAMAGE = (
    (
        "XFS",
        re.compile(
            r"XFS \(([\w.-]{1,64})\): .{0,80}?(?:Metadata corruption|Metadata CRC error"
            r"|Internal error|Corruption detected|Corruption of (?:in-memory|on-disk) data"
            r"|metadata I/O error|log I/O error|Shutting down filesystem)",
            re.IGNORECASE,
        ),
    ),
    # XFS puts the shutdown at the end of a long line.
    ("XFS", re.compile(r"XFS \(([\w.-]{1,64})\): .{0,400}Shutting down filesystem")),
    ("bcachefs", re.compile(r"bcachefs \(([^)\s]{1,64})\): .{0,200}?\berror\b")),
    ("f2fs", re.compile(r"F2FS-fs \(([\w.-]{1,64})\): .{0,200}?corrupt", re.IGNORECASE)),
    # Its counters are about the data of a drive, not about the trees of the file system.
    (
        "Btrfs",
        re.compile(
            r"BTRFS (?:critical|error) \(device ([\w.-]{1,64})[^)]{0,40}\): "
            r"(?:corrupt |parent transid verify failed)"
        ),
    ),
)
# Lines that say what the counters say (each error of ext4 is one), or that only go with a
# line above: one report of XFS has a dozen, most of them a dump of the damaged block.
_GOES_WITH = re.compile(
    r"EXT4-fs error \(device "
    r"|BTRFS error \(device [^)]{1,80}\): bdev \S{1,200} errs: "
    r"|XFS \([\w.-]{1,64}\): (?:Unmount and run xfs_repair|First \d+ bytes of corrupted "
    r"|Please unmount the filesystem)"
    r"|[0-9a-f]{8}: (?:[0-9a-f]{2} ){8}"
)
_MD_FAILURE = re.compile(  # RAID0 and linear have no colon there
    r"md/(?:raid(?:1|10)?:|raid0:?|linear:?)md\w{1,32}: "
    r"(?:Disk failure on |Operation continuing on |Cannot continue operation )"
)


def parse_damage(entry: dict[str, str]) -> tuple[str, str] | None:
    """(device, kind of file system) of a line about a damaged file system, or None. Only the
    kernel's own lines are believed, and only from their start: anybody can log the words."""
    if entry["transport"] != "kernel":
        return None
    for kind, pattern in _DAMAGE:
        if found := pattern.match(entry["message"]):
            return found[1], kind
    return None


def is_reported_line(entry: dict[str, str]) -> bool:
    """Whether the storage detector reports what this line says."""
    if entry["transport"] != "kernel":
        return False
    message = entry["message"]
    return (
        parse_damage(entry) is not None
        or _MD_FAILURE.match(message) is not None
        or _GOES_WITH.match(message) is not None
    )


_ZED = re.compile(
    r"class=statechange pool='([^']{1,80})' (?:.{0,40}?)vdev=(\S{1,64}) "
    r"vdev_state=(FAULTED|DEGRADED|REMOVED|UNAVAIL|OFFLINE|ONLINE)\b"
)
ZED_GREP = r"class=statechange"
_ZED_UNITS = ("zfs-zed.service", "zed.service")


def parse_zed(entry: dict[str, str]) -> tuple[str, str, str] | None:
    """(pool, drive, state) of an event line of the ZFS event daemon. journald sets the unit
    and the user, so another program cannot name a drive with a line of its own."""
    # Every line comes from a process that ends at once. Often journald is too late to see its
    # unit, but the kernel always says whose process it was.
    without_unit = not entry["unit"] and entry["identifier"] == "zed" and entry["uid"] == "0"
    if not (entry["unit"] in _ZED_UNITS or without_unit):
        return None
    if not (found := _ZED.search(entry["message"])):
        return None
    return found[1], found[2], found[3]
