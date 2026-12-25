"""What is mounted where, and which of it are disks to watch.

Everything here works on the texts of mount tables and never asks a disk: a network drive
whose server is gone would block. In a service with `ProtectSystem=` and the like the own
table is not the one of the computer, so the list is made from the table of PID 1, and the
own one only says whether the service sees the same file system at that place.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable, Container, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, Literal

KINDS = frozenset(
    {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "bcachefs", "jfs", "reiserfs"}
    | {"nilfs2", "vfat", "exfat", "ntfs3", "fuseblk"}
)
# Mounts strictly below these are never a disk of their own: the system's own, and the files
# of containers and snaps.
NOT_BELOW = (
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/tmp",
    "/snap",
    "/var/snap",
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/containerd",
    "/var/lib/kubelet",
)
# A file system for each container that runs: Incus and LXD on LVM, Kubernetes volumes.
_OF_A_CONTAINER = re.compile(r"/storage-pools/[^/]+/.|/kubelet/(pods|plugins)/")
# Inside a container these single files come from the engine, not from a disk someone chose.
CONTAINER_FILES = frozenset({"/etc/hosts", "/etc/hostname", "/etc/resolv.conf"})
# Never taken by themselves: a server that is off makes everything that looks at them wait.
NETWORK = frozenset(
    {"nfs", "nfs4", "cifs", "smb3", "ceph", "9p", "virtiofs"}
    | {"fuse.sshfs", "fuse.rclone", "fuse.glusterfs", "fuse.cephfs"}
)
# The names that /etc/fstab uses for them, without "fuse.".
_NETWORK_NAMES = frozenset(
    {"afs", "davfs", "glusterfs", "lustre", "rclone", "s3fs", "smbfs", "sshfs"}
)
AUTO: Final = "auto"
NETWORK_DRIVE = "a network drive"
REMOVABLE_DRIVE = "a removable drive that is not in /etc/fstab"
HOST = "/host"  # in a container: where the computer's "/" can be mounted
MOST = 64  # disks
MOST_PARTS = 256  # datasets of one ZFS pool that are asked
LOOP = "7:"  # the major number of loop devices
# One cable, one USB case or one server that is off is one alert.
MISSING_MARKER = "disk-missing"


@dataclass(frozen=True)
class Mount:
    point: str
    device: str  # "major:minor"
    root: str  # the folder of the file system that is shown there
    kind: str  # "ext4", "btrfs", "overlay" ...
    source: str
    options: frozenset[str] = frozenset()  # of this mount
    super_options: frozenset[str] = frozenset()  # of the file system


def _unescape(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), text)


def parse_mounts(text: str) -> list[Mount]:
    """Every line of a mountinfo table, in its order."""
    found = []
    for line in text.split("\n"):
        before, _, after = line.partition(" - ")
        parts, more = before.split(" "), after.split(" ")
        if len(parts) <= 4:
            continue
        options = parts[5] if len(parts) > 5 else ""
        super_options = more[2] if len(more) > 2 else ""
        found.append(
            Mount(
                point=_unescape(parts[4]),
                device=parts[2],
                root=_unescape(parts[3]),
                kind=more[0],
                source=_unescape(more[1]) if len(more) > 1 else "",
                options=frozenset(options.split(",")),
                super_options=frozenset(super_options.split(",")),
            )
        )
    return found


def read_text(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as f:
            return f.read()
    except OSError:
        return ""


def by_point(mounts: list[Mount]) -> dict[str, Mount]:
    """Where several are on top of each other the last one is what is seen."""
    return {m.point: m for m in mounts}


def read_mounts(mountinfo: str) -> dict[str, Mount]:
    return by_point(parse_mounts(read_text(mountinfo)))


def within(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


def above(path: str, mounts: Mapping[str, Mount]) -> list[Mount]:
    """The mounts that a path is on, the nearest first."""
    found = [m for m in mounts.values() if within(path, m.point)]
    return sorted(found, key=lambda m: len(m.point), reverse=True)


def nearest(path: str, mounts: Mapping[str, Mount]) -> Mount | None:
    """The first of `above`, without looking at every mount."""
    while True:
        if found := mounts.get(path):
            return found
        if path in ("/", ""):
            return None
        path = path.rsplit("/", 1)[0] or "/"


def _hides(m: Mount) -> bool:
    """What `ProtectHome=` puts over a folder: an empty file system that cannot be written."""
    return m.kind in ("tmpfs", "ramfs") and "ro" in m.options | m.super_options


def on_network(kind: str) -> bool:
    """`kind` as /etc/fstab or a mount unit names it."""
    return kind in NETWORK or kind.removeprefix("fuse.") in _NETWORK_NAMES


def mount_unit(path: str) -> str:
    """The name of the systemd unit that mounts `path`, as `systemd-escape -p` writes it."""
    out = []
    for i, byte in enumerate(path.strip("/").encode("utf-8", "surrogateescape")):
        char = chr(byte)
        plain = byte < 128 and (char.isalnum() or char in ":_" or (char == "." and i > 0))
        out.append("-" if char == "/" else char if plain else f"\\x{byte:02x}")
    return "".join(out) + ".mount"


def printable(text: str) -> str:
    """Names of mount points are text from outside."""
    return "".join(c if c.isprintable() else "?" for c in text)


@dataclass(frozen=True)
class FstabLine:
    source: str
    kind: str = "auto"
    options: frozenset[str] = frozenset()


# The names under which fstab asks for what the mount table calls ntfs3 or fuseblk.
_FSTAB_KINDS = KINDS | {"ntfs", "ntfs-3g"}
LOCAL = ("UUID=", "LABEL=", "PARTUUID=", "PARTLABEL=", "/dev/")


def fstab_points(text: str) -> dict[str, FstabLine]:
    """What is to be mounted where, by mount point."""
    out: dict[str, FstabLine] = {}
    for line in text.split("\n"):
        parts = line.split()
        if len(parts) > 1 and not parts[0].startswith("#") and parts[1].startswith("/"):
            point = os.path.normpath("/" + _unescape(parts[1]).lstrip("/"))
            out[point] = FstabLine(
                _unescape(parts[0]),
                parts[2] if len(parts) > 2 else "auto",
                frozenset(parts[3].split(",")) if len(parts) > 3 else frozenset(),
            )
    return out


def never_expected(line: FstabLine) -> bool:
    """Mounted only when somebody or something asks for it, or a second view of a folder."""
    return bool({"noauto", "x-systemd.automount", "bind", "rbind"} & line.options)


def expected_at_boot(line: FstabLine, *, listed: bool = False) -> bool:
    """A disk that has to be there after every start. `listed`: the config names the path, so
    that `nofail` does not excuse it."""
    if never_expected(line) or "loop" in line.options:
        return False
    if "nofail" in line.options and not listed:
        return False
    kinds = set(line.kind.split(","))
    if "auto" in kinds:
        return line.source.strip('"').startswith(LOCAL)
    return bool(kinds & _FSTAB_KINDS)


@dataclass(frozen=True)
class Missing:
    """A disk that is expected and not mounted."""

    name: str  # the subject of its incident
    point: str  # where it belongs, as the computer says it
    # "gone": the drive is not found; "connected": it is; "unknown": nothing to ask.
    drive: Literal["gone", "connected", "unknown"]
    seen: bool  # monaitoring has seen it mounted
    line: bool  # /etc/fstab has a line that `mount <point>` can use
    zfs: bool
    on: str  # the disk that holds the empty folder, "" if that is no disk
    reported: str = ""  # when an incident was made about it
    users: tuple[str, ...] = ()  # containers and services that need it


@dataclass(frozen=True)
class Part:
    """One mount that is asked for its numbers. A ZFS pool has one for each dataset."""

    name: str  # shown
    path: str  # asked
    named: bool = True  # may be a disk of its own (a dataset with a quota)
    state: bool = False  # monaitoring keeps its data here
    failed: bool = False  # made read-only after an error
    read_only: bool = False


@dataclass(frozen=True)
class Entry:
    """One disk. `parts[0]` names it."""

    parts: tuple[Part, ...]
    pool: bool = False  # ZFS: the numbers of the parts belong together
    overlay: bool = False  # the file system of a container

    @property
    def name(self) -> str:
        return self.parts[0].name

    @property
    def path(self) -> str:
        return self.parts[0].path


@dataclass
class Disks:
    entries: list[Entry] = field(default_factory=list)
    hidden: list[str] = field(default_factory=list)  # the service sees something else there
    left_out: dict[str, str] = field(default_factory=dict)  # name -> why
    missing: list[Missing] = field(default_factory=list)
    serial: int = 0  # a new number for every list, so that a check counts each once
    complete: bool = True  # False: what is missing is not known


def split(disks: Literal["auto"] | list[str]) -> tuple[bool, list[str]]:
    """Whether disks are found by themselves, and the paths that the config names."""
    if isinstance(disks, str):
        return True, []
    return AUTO in disks, [d for d in dict.fromkeys(disks) if d != AUTO]


def _key(m: Mount) -> str:
    if m.kind == "zfs":
        return "zfs:" + m.source.split("/")[0]
    return m.device


def list_disks(
    own: list[Mount],
    host: list[Mount] | None,
    *,
    disks: Literal["auto"] | list[str] = AUTO,
    ignore: list[str] | tuple[str, ...] = (),
    state_dir: str,
    real: Mapping[str, str] | None = None,
    fstab: Container[str] = frozenset(),
    skip: Container[str] = frozenset(),
    removable: Callable[[Mount], bool] = lambda m: False,
    container: bool = False,
    was_rw: set[str] | frozenset[str] = frozenset(),
) -> Disks:
    """The disks to watch, in the order of the table. A list can hold "auto" and more paths.
    `real` holds the paths of the config that exist, without symbolic links; `was_rw` the
    names that could be written before; `skip` the mount points that are not mounted."""
    real = real or {}
    auto, paths_wanted = split(disks)
    # A container has its own view; the table of PID 1 there is that of the container too.
    table = own if container or not host else host
    points = by_point(table)
    seen_own = by_point(own)
    state_path = real.get(state_dir, state_dir)
    state_mount = nearest(state_path, points)
    under_host = container and HOST in points
    root_point = HOST if under_host else "/"
    autofs = {m.point for m in table if m.kind == "autofs"}
    order = {point: i for i, point in enumerate(points)}

    def shown(point: str) -> str:
        if container and within(point, HOST):
            return point[len(HOST) :] or "/"
        return point

    def may_name(m: Mount) -> bool:
        name = shown(m.point)
        if container and (name in CONTAINER_FILES or (name != "/etc" and within(name, "/etc"))):
            return False
        if container and name != "/" and within(name, "/run"):
            return False
        if m.point in autofs:
            return False  # looking at it would keep it mounted
        if _OF_A_CONTAINER.search(name):
            return False
        return not any(name != folder and within(name, folder) for folder in NOT_BELOW)

    def rank(m: Mount) -> tuple[bool, bool, bool, int, int]:
        name = shown(m.point)
        # On image-based systems "/etc" and "/var" are parts of one disk; "disk /etc is full"
        # would say little.
        in_etc = within(name, "/etc")
        return (m.point != root_point, in_etc, m.root != "/", len(name), order[m.point])

    def visible(path: str, device: str) -> bool:
        if container or not host:
            return True
        here = nearest(path, seen_own)
        return here is not None and here.device == device

    def place(wanted: Mount, group: list[Mount]) -> Mount | None:
        """A mount of this file system at which the service sees it."""
        for m in (wanted, *sorted(group, key=rank)):
            if m.device == wanted.device and visible(m.point, m.device):
                return m
        return None

    def part(name: str, path: str, of: list[Mount], named: bool) -> Part:
        rw = any("rw" in m.options for m in of)
        ro = any("ro" in m.super_options for m in of)
        emergency = any({"emergency_ro", "shutdown"} & m.super_options for m in of)
        failed = emergency or (ro and (rw or name in was_rw))
        state = state_mount is not None and any(m.device == state_mount.device for m in of)
        return Part(printable(name), path, named, state, failed, ro or emergency)

    groups: dict[str, list[Mount]] = {}
    for m in points.values():
        if under_host and m.point == "/":
            continue  # the overlay of the container: the computer's "/" is there
        groups.setdefault(_key(m), []).append(m)
    state_key = _key(state_mount) if state_mount else None
    root_key = _key(points[root_point]) if root_point in points else None
    out = Disks()

    def pool_parts(group: list[Mount], first: Part, named: set[str] | None) -> Entry:
        """The other datasets of a pool, each once. `named`: the paths that may be disks of
        their own (None: every one that could give a name)."""
        if not group or group[0].kind != "zfs":
            return Entry((first,), overlay=bool(group) and group[0].kind == "overlay")
        devices: dict[str, list[Mount]] = {}
        for m in group:
            devices.setdefault(m.device, []).append(m)
        parts = [first]
        first_mount = points.get(first.path) or nearest(first.path, points)
        for device, of in devices.items():
            if first_mount and device == first_mount.device:
                continue
            candidates = sorted(of, key=rank)
            chosen = next((m for m in candidates if visible(m.point, device)), None)
            if chosen is None:
                continue
            name = shown(chosen.point)
            own_disk = may_name(chosen) if named is None else chosen.point in named
            own_disk = own_disk and not ignored(name)
            parts.append(part(name, chosen.point, of, own_disk))
        # Where there are too many, those that can have a quota are kept.
        parts[1:] = sorted(parts[1:], key=lambda p: not p.named)
        return Entry(tuple(parts[:MOST_PARTS]), pool=True)

    def ignored(name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in ignore)

    done: dict[str, str] = {}  # what "auto" has decided about: key -> name
    if auto:
        for key, group in groups.items():
            keep = key in (root_key, state_key)
            of_disks = [m for m in group if m.kind in KINDS]
            candidates = sorted((m for m in (of_disks or group) if may_name(m)), key=rank)
            if not of_disks and not keep:
                if candidates and candidates[0].kind in NETWORK:
                    name = shown(candidates[0].point)
                    if not ignored(name):
                        out.left_out[printable(name)] = NETWORK_DRIVE
                continue
            if keep and not candidates:
                candidates = [points[root_point] if key == root_key else state_mount]  # type: ignore[list-item]
            if not candidates:
                continue
            first = candidates[0]
            name = shown(first.point)
            if not keep:
                if first.device.startswith(LOOP):
                    continue
                if ignored(name):
                    continue
                if removable(first) and not any(shown(m.point) in fstab for m in group):
                    out.left_out[printable(name)] = REMOVABLE_DRIVE
                    continue
            done[key] = name
            chosen = place(first, group)
            if chosen is None:
                out.hidden.append(printable(name))
                continue
            of = [m for m in group if m.device == chosen.device]
            out.entries.append(pool_parts(group, part(name, chosen.point, of, True), None))
    if paths_wanted or not auto:
        # key -> (name, path, the mount it is on) of the list
        listed: dict[str, list[tuple[str, str, Mount | None]]] = {}
        for path in paths_wanted:
            clean = path.rstrip("/") or "/"
            found = real.get(path, clean)
            on = nearest(found, points)
            # A path that is not there keeps a line of its own, so that it is reported.
            known = on is not None and (path in real or clean in points)
            here = nearest(found, seen_own)
            if (
                here is not None
                and on is not None
                and not visible(found, on.device)
                and len(here.point) > len(on.point)
                and not _hides(here)
            ):
                on, known = here, True  # mounted for the service only, such as BindPaths=
            key = _key(on) if known and on else f"path:{path}"
            below = found
            while below not in skip and below != "/":
                below = below.rsplit("/", 1)[0] or "/"
            if below != "/" and (on is None or len(on.point) < len(below)):
                continue  # what is there now is the disk below, not the one that was meant
            if key in done:
                continue  # "auto" has it, and gives the name
            listed.setdefault(key, []).append((path, found, on if known else None))
            for m in groups.get(key, []):
                out.left_out.pop(printable(shown(m.point)), None)
        if not auto and state_key is not None and state_key not in listed:
            candidates = sorted((m for m in groups.get(state_key, []) if may_name(m)), key=rank)
            of_state = candidates[0] if candidates else state_mount
            assert of_state is not None  # `state_key` is its key
            listed[state_key] = [(shown(of_state.point), of_state.point, of_state)]
        for key, paths in listed.items():
            name, path, mount = paths[0]
            group = groups.get(key) or ([mount] if mount else [])
            if mount is None:
                out.entries.append(Entry((Part(printable(name), path),)))
                continue
            if not visible(path, mount.device):
                other = place(mount, group)
                if other is None:
                    out.hidden.append(printable(name))
                    continue
                path = other.point
            of = [m for m in group if m.device == mount.device]
            first_part = part(name, path, of, True)
            entry = pool_parts(group, first_part, {p for _, p, _ in paths[1:]})
            out.entries.append(entry)

    out.entries = _capped(out.entries, out.left_out)
    return out


def _capped(entries: list[Entry], left_out: dict[str, str]) -> list[Entry]:
    """At most MOST. "/" and the disk of the state folder are always among them."""
    must = [e for e in entries if e.name == "/" or any(p.state for p in e.parts)]
    room = MOST - len(must)
    kept = []
    for entry in entries:
        if entry in must:
            kept.append(entry)
        elif room > 0:
            kept.append(entry)
            room -= 1
        else:
            left_out[entry.name] = f"only {MOST} disks are watched"
    return _unique(kept)


def _unique(entries: list[Entry]) -> list[Entry]:
    """Names are the identity of a problem: a container can have "/data" of its own beside
    the computer's "/data" below /host."""
    taken: set[str] = set()
    out = []
    for entry in sorted(entries, key=lambda e: not within(e.path, HOST)):
        if entry.name in taken:
            first = replace(entry.parts[0], name=f"{entry.name} (container)")
            entry = replace(entry, parts=(first, *entry.parts[1:]))
        taken.add(entry.name)
        out.append(entry)
    position = {e.path: i for i, e in enumerate(entries)}
    return sorted(out, key=lambda e: position[e.path])
