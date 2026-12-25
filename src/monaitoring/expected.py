"""Which disks should be mounted, and which of them are not (issue #86).

A disk is expected when `/etc/fstab` says it is there after every start, or when it was in
the list of disks at every check for 24 hours. What is remembered about that is one JSON row
in the `meta` table, written only when something in it changes.

Nothing here asks a disk. The mount table, `/sys` and `/run/udev/data` are all in memory.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from .models import utcnow
from .mounts import (
    KINDS,
    LOOP,
    MOST,
    NOT_BELOW,
    FstabLine,
    Missing,
    Mount,
    expected_at_boot,
    never_expected,
    printable,
    read_text,
    within,
)
from .store import is_storage_error

log = logging.getLogger(__name__)

KEPT_AFTER = timedelta(hours=24)
MOST_DEVICES = 2000  # udev's files are read while everything else waits
_UDEV_KEYS = {
    "ID_FS_UUID": "UUID",
    "ID_FS_LABEL_ENC": "LABEL",  # ID_FS_LABEL has "_" for a space
    "ID_PART_ENTRY_UUID": "PARTUUID",
    "ID_PART_ENTRY_NAME": "PARTLABEL",
}


@dataclass
class Row:
    name: str  # the subject of its incidents
    since: str = ""  # seen without a gap from then on; "": never seen
    kept: bool = False  # was there for 24 hours
    line: bool = False  # /etc/fstab had a line for it
    uuid: str = ""  # "UUID=..." of the file system, or "pool:..."
    below: list[str] = field(default_factory=list)  # UUIDs of what an encrypted disk is on
    zfs: bool = False
    dismissed: bool = False  # a person pressed Resolve: not expected until it is seen again
    reported: str = ""  # when an incident was made about it
    users: list[str] = field(default_factory=list)


def _decode(text: str) -> str:
    """udev writes a space as "\\x20"."""
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), text)


def _source_id(source: str) -> str:
    """The source of an fstab line in the words of `Drives.ids`."""
    source = source.strip('"')
    key, equals, value = source.partition("=")
    if equals and key in _UDEV_KEYS.values():
        value = value.strip('"')
        return f"{key}={value}"
    for key in _UDEV_KEYS.values():
        folder = f"/dev/disk/by-{key.lower()}/"
        if source.startswith(folder):
            return f"{key}={_decode(source.removeprefix(folder))}"
    return source


class Drives:
    """What is known about drives, from `/sys` and udev's database."""

    def __init__(self, sys: Path, udev: Path) -> None:
        self.sys, self.udev = sys, udev
        self._index: dict[str, str] | None = None  # "UUID=x" -> "major:minor"

    def number(self, mount: Mount) -> str:
        """Btrfs has no device number in the mount table: it is that of the source."""
        if not mount.device.startswith("0:"):
            return mount.device
        if not mount.source.startswith("/dev/"):
            return ""
        name = mount.source.rsplit("/", 1)[-1]
        block = self.sys / "class/block"
        if not (block / name).exists():  # /dev/mapper/x is dm-N in /sys
            name = next(
                (p.parent.parent.name for p in block.glob("*/dm/name")
                 if read_text(str(p)).strip() == name),
                name,
            )  # fmt: skip
        return read_text(str(block / name / "dev")).strip()

    def _properties(self, number: str) -> list[str]:
        """Its names: "UUID=...", "LABEL=..." and its links in /dev, such as "/dev/vg/lv"."""
        found = []
        for line in read_text(str(self.udev / f"b{number}")).split("\n"):
            key, equals, value = line.removeprefix("E:").partition("=")
            if line.startswith("S:"):
                found.append("/dev/" + line[2:])
            elif line.startswith("E:") and equals and value and key in _UDEV_KEYS:
                found.append(f"{_UDEV_KEYS[key]}={_decode(value)}")
        return found

    def ids(self, mount: Mount) -> set[str]:
        """Every name under which this file system can be asked for."""
        if mount.kind == "zfs":
            return {"pool:" + mount.source.split("/")[0], mount.source}
        number = self.number(mount)
        return {mount.source, *(self._properties(number) if number else [])}

    def uuid(self, mount: Mount) -> str:
        return next((i for i in self.ids(mount) if i.startswith(("UUID=", "pool:"))), "")

    def _under(self, number: str) -> list[str]:
        try:
            under = sorted((self.sys / "dev/block" / number / "slaves").iterdir())[:16]
        except OSError:
            return []
        return [dev for s in under if (dev := read_text(str(s / "dev")).strip())]

    def below(self, number: str, depth: int = 3) -> list[str]:
        """The UUIDs of what is under an encrypted disk, LVM or a RAID."""
        out: list[str] = []
        for dev in self._under(number):
            out += [i for i in self._properties(dev) if i.startswith("UUID=")]
            if depth:
                out += self.below(dev, depth - 1)
        return out

    def in_a_file(self, number: str, depth: int = 3) -> bool:
        """An image, or an encrypted home folder that is there only while somebody is logged
        in: no drive can be missing there."""
        if number.startswith(LOOP):
            return True
        return depth > 0 and any(self.in_a_file(dev, depth - 1) for dev in self._under(number))

    def _find(self) -> dict[str, str]:
        if self._index is None:
            self._index = {}
            try:
                names = [p.name for p in self.udev.iterdir() if p.name.startswith("b")]
            except OSError:
                names = []
            names = [n for n in names if not n.startswith("b" + LOOP)]  # one for every snap
            if len(names) > MOST_DEVICES:
                names = []  # with only a part of them a drive would look gone
            for name in names:
                for found in self._properties(name[1:]):
                    self._index[found] = name[1:]
        return self._index

    def _there(self, identity: str) -> bool:
        number = self._find().get(identity)
        if number is None:
            return False
        device = self.sys / "dev/block" / number
        # A mapping stays behind when the drive under it is pulled out.
        if (device / "dm").is_dir():
            try:
                return any((device / "slaves").iterdir())
            except OSError:
                return True
        return True

    def state(self, identity: str, below: list[str]) -> Literal["connected", "gone", "unknown"]:
        """Unknown: no udev, ZFS, or a source that says nothing."""
        if identity.startswith("/dev/") and identity.count("/") == 2:
            name = identity.rsplit("/", 1)[-1]  # such as sdb1, which another drive can have
            return "connected" if (self.sys / "class/block" / name).exists() else "unknown"
        known = ("/dev/", *(f"{k}=" for k in _UDEV_KEYS.values()))
        if not identity.startswith(known) or not self._find():
            return "unknown"
        return "connected" if any(map(self._there, [identity, *below])) else "gone"


class Expected:
    """The memory of the disks. `load` and `save` raise what SQLite raises."""

    def __init__(
        self,
        load: Callable[[], str | None] | None = None,
        save: Callable[[str], None] | None = None,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self._load, self._save = load, save
        self.now = now
        self.rows: dict[str, Row] = {}  # by mount point, as the computer says it
        self.loaded = load is None
        self._saved = ""

    def load(self) -> bool:
        """False: not now, and nothing may be decided or overwritten."""
        if self.loaded or self._load is None:
            return True
        try:
            text = self._load()
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which disks were seen")
            return False
        self.loaded = True
        if text is None:
            return True
        try:
            data = json.loads(text)
            rows = {str(point): Row(**row) for point, row in data.items()}
            for row in rows.values():
                for at in (row.since, row.reported):
                    if at and datetime.fromisoformat(at).tzinfo is None:
                        raise ValueError("a time without a zone")
                if not isinstance(row.name, str) or not all(
                    isinstance(x, str) for x in (*row.users, *row.below, row.uuid)
                ):
                    raise TypeError("not text")
        except (ValueError, TypeError, AttributeError, RecursionError):
            log.warning("the list of seen disks in the database is damaged; starting anew")
            return True
        self.rows, self._saved = dict(list(rows.items())[:MOST]), text
        return True

    def save(self) -> None:
        if self._save is None or not self.loaded:
            return
        text = json.dumps({point: asdict(row) for point, row in self.rows.items()})
        if text == self._saved or (not self._saved and not self.rows):
            return
        try:
            self._save(text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next list
        self._saved = text

    def missing(
        self,
        points: Mapping[str, Mount],
        drives: Drives,
        *,
        fstab: Mapping[str, FstabLine] | None,
        auto: bool,
        listed: Mapping[str, str],
        ignored: Callable[[str], bool],
        state_path: str,
    ) -> tuple[list[Missing], set[str]]:
        """What is expected and not mounted, and every mount point that must not be asked.
        `points`: what is mounted; `listed`: mount point -> the path as the config writes it;
        `fstab`: None when it could not be read."""
        now = self.now()
        out: list[Missing] = []
        absent: set[str] = set()
        mounted: dict[str, set[str]] | None = None
        wanted = [
            p
            for p, line in (fstab or {}).items()
            # What is never watched by itself, such as below /tmp, is never missing either.
            if expected_at_boot(line, listed=True)
            and (p in listed or not any(p != f and within(p, f) for f in NOT_BELOW))
        ]
        for point in dict.fromkeys([*self.rows, *wanted]):
            row = self.rows.get(point)
            line = None if fstab is None else fstab.get(point)
            name = listed.get(point) or (row.name if row else point)
            if (
                point == "/"
                or within(state_path, point)
                or ignored(name)
                or (not auto and point not in listed)
                or (line is not None and never_expected(line))
            ):
                self.rows.pop(point, None)
                continue
            removed = fstab is not None and row is not None and row.line and line is None
            if point in points:
                if row is None:
                    continue
                if row.dismissed or removed:  # the 24 hours start again
                    row.since, row.kept = now.isoformat(), False
                if fstab is not None:
                    row.line = line is not None
                row.dismissed, row.reported, row.users = False, "", []
                continue
            if removed:
                del self.rows[point]
                continue
            if row is not None and row.dismissed:
                absent.add(point)
                continue
            required = line is not None and expected_at_boot(line, listed=point in listed)
            if fstab is None:
                if row is None or not (row.kept or row.reported):
                    continue
            elif not required and not (row is not None and row.kept):
                self.rows.pop(point, None)
                continue
            identity = row.uuid if row is not None else ""
            if not identity and line is not None:
                identity = _source_id(line.source)
            if identity:
                if mounted is None:
                    mounted = {p: drives.ids(m) for p, m in points.items() if m.kind in KINDS}
                moved = next((p for p, ids in mounted.items() if identity in ids), None)
                if moved is not None:
                    # Somebody mounted it elsewhere: what is known goes with it.
                    if row is not None and self.rows.pop(point, None) is not None:
                        row.name, row.line = moved, False
                        self.rows.setdefault(moved, row)
                    continue
            absent.add(point)
            if len(out) >= MOST:
                continue
            below = row.below if row is not None else []
            zfs = row.zfs if row is not None else line is not None and line.kind == "zfs"
            seen = row is not None and bool(row.since)
            drive = drives.state(identity, below)
            if drive == "gone" and not seen:
                drive = "unknown"  # or it is encrypted and locked: only its inside has this name
            out.append(
                Missing(
                    name=printable(name),
                    point=point,
                    drive=drive,
                    seen=seen,
                    line=line is not None,
                    zfs=zfs,
                    on=_holder(point, points),
                    reported=row.reported if row is not None else "",
                    users=tuple(row.users) if row is not None else (),
                )
            )
        return out, absent

    def observe(
        self,
        present: Mapping[str, tuple[str, Mount]],
        points: Mapping[str, Mount],
        drives: Drives,
        fstab: Mapping[str, FstabLine] | None,
    ) -> None:
        """`present`: the disks of this list, mount point -> (name, mount)."""
        now = self.now()
        # A gap: not in the list this time, so the 24 hours start anew.
        for point, old in list(self.rows.items()):
            if point in points and point not in present and not old.kept:
                del self.rows[point]
        for point, (name, mount) in present.items():
            row = self.rows.get(point)
            if row is None:
                if len(self.rows) >= MOST:
                    continue
                line = fstab is not None and point in fstab
                row = self.rows[point] = Row(name, line=line)
            row.name, row.zfs = name, mount.kind == "zfs"
            if uuid := drives.uuid(mount):
                row.uuid = uuid
                row.below = drives.below(drives.number(mount))
            age = now - datetime.fromisoformat(row.since) if row.since else None
            if age is None or age < timedelta():  # new, or the clock went back
                row.since = now.isoformat()
            elif age >= KEPT_AFTER:
                row.kept = True

    def report(self, name: str, point: str, users: list[str]) -> None:
        """`save` comes after the last one."""
        row = self.rows.get(point)
        if row is None:
            if len(self.rows) >= MOST:
                return
            row = self.rows[point] = Row(name, line=True)
        row.reported, row.users = self.now().isoformat(), users

    def dismiss(self, point: str, name: str) -> None:
        row = self.rows.get(point)
        if row is None:
            row = self.rows[point] = Row(name, line=True)
        row.dismissed, row.reported, row.users = True, "", []


def _holder(point: str, points: Mapping[str, Mount]) -> str:
    """The disk on which the empty folder of `point` is. "" when it is in memory."""
    while point != "/":
        point = point.rsplit("/", 1)[0] or "/"
        if found := points.get(point):
            return "" if found.kind in ("tmpfs", "ramfs", "overlay") else point
    return ""
