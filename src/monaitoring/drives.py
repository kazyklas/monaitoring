"""The drives of this computer and what they say about their own health, asked from UDisks2.

UDisks2 runs as root and reads the drives itself (every ten minutes, without waking one that
sleeps), so monaitoring needs no rights. Only `GetManagedObjects` and `SmartGetAttributes` are
called: nothing is ever written, started or tested.

A serial number never leaves this module in full, and the object paths of UDisks2, which hold
it, never leave it at all. A drive is named by its model and the last characters of the number.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import mounts
from .host import in_image
from .models import one_line
from .volumes import serial_mark

log = logging.getLogger(__name__)

DEST = "org.freedesktop.UDisks2"
ROOT = "/org/freedesktop/UDisks2"
DRIVE = f"{DEST}.Drive"
ATA = f"{DEST}.Drive.Ata"
NVME = f"{DEST}.NVMe.Controller"
BLOCK = f"{DEST}.Block"
PARTITION = f"{DEST}.Partition"
MANAGER = f"{DEST}.Manager"

FIRST_CALL_S = 30.0  # the first call may have to start udisks2
CALL_S = 10.0
ATTRIBUTES_S = 60.0  # for all drives together
MAX_DRIVES = 64
NAME_CHARS = 60
SERIAL_CHARS = 4  # of the serial number in a name, more only when two names are the same
MAX_FOLDERS = 20
KELVIN = 273.15

ATA_SELFTEST_FAILED = frozenset(
    {"error_unknown", "error_electrical", "error_servo", "error_read", "error_handling"}
)
NVME_SELFTEST_FAILED = frozenset({"fatal_error", "unknown_seg_fail", "known_seg_fail"})
# The attributes of an SSD that say how much of its life is left, the first one that is there.
WEAR_ATTRIBUTES = (231, 233, 202, 177)
VIRTUAL = ("qemu", "vbox", "virtual", "vmware")

# Tests point this at a bus of their own; None is the system bus.
BUS_ADDRESS: str | None = None


@dataclass(frozen=True)
class Drive:
    """A drive that reports its health. None is "not known", never 0."""

    name: str
    devices: tuple[str, ...] = ()  # "sda": can be another one after a restart
    folders: tuple[str, ...] = ()
    shared: bool = False  # a folder is on several drives (RAID, Btrfs)
    size_bytes: int = 0
    rotation: int = -1  # 0: an SSD
    updated: float | None = None  # Unix time of the reading; None: never read
    temperature_c: float | None = None
    wear_percent: int | None = None
    wear_about: bool = False  # worked out from an attribute of a SATA SSD
    power_hours: float | None = None
    failing: bool = False  # the drive itself says so
    attributes_failing: int | None = None
    warnings: frozenset[str] = frozenset()  # of an NVMe drive
    spare: int | None = None
    spare_limit: int | None = None
    hot_limit_c: float | None = None
    critical_limit_c: float | None = None
    selftest_failed: bool = False
    bad_sectors: int | None = None
    media_errors: int | None = None
    partial: bool = False  # an NVMe drive whose attributes could not be asked this time
    identity: str = ""  # `volumes.serial_mark`: the same drive after a restart


@dataclass(frozen=True)
class Reading:
    # "ok", "missing" (no udisks2), "no bus", "denied", "no answer" or "failed"
    state: str = "ok"
    error: str = ""  # the kind of error, never its text: that can hold a serial number
    drives: tuple[Drive, ...] = ()
    silent: tuple[str, ...] = ()  # drives that say nothing about their health
    nvme_unread: str = ""  # why an NVMe drive of this computer is not read


@dataclass
class _Found:
    """A drive as picked from the answer, before it has its name."""

    path: str
    props: dict[str, Any]
    kind: str  # "ata", "nvme" or "" (says nothing)
    ata: dict[str, Any] = field(default_factory=dict)
    nvme: dict[str, Any] = field(default_factory=dict)
    devices: list[str] = field(default_factory=list)
    attributes: Any = None


@dataclass
class _Answer:
    found: list[_Found]
    version: str
    nvme_seen: bool


def _value(props: dict[str, Any], name: str) -> Any:
    item = props.get(name)
    return None if item is None else getattr(item, "value", item)


def _number(value: Any, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value) if low <= value <= high else None


def _count(value: Any, low: int = 0, high: int = 2**48) -> int | None:
    found = _number(value, low, high)
    return None if found is None else int(found)


def _celsius(kelvin: Any) -> float | None:
    """0 is "unknown", and so is anything no drive can have."""
    found = _number(kelvin, KELVIN - 40, KELVIN + 200)
    return None if found is None else round(found - KELVIN, 1)


def pick(objects: dict[str, Any]) -> _Answer:
    """What is needed of the answer of `GetManagedObjects`, which can hold thousands of
    objects (every loop device is one)."""
    found: dict[str, _Found] = {}
    blocks: list[tuple[str, str]] = []
    version = ""
    nvme_seen = False
    for path, interfaces in objects.items():
        if MANAGER in interfaces:
            version = str(_value(interfaces[MANAGER], "Version") or "")
        if (block := interfaces.get(BLOCK)) is not None and PARTITION not in interfaces:
            drive = _value(block, "Drive")
            device = _value(block, "Device")
            if drive and drive != "/" and isinstance(device, bytes):
                name = os.path.basename(device.rstrip(b"\0").decode(errors="replace"))
                blocks.append((str(drive), name))
        props = interfaces.get(DRIVE)
        if props is None:
            continue
        nvme, ata = interfaces.get(NVME), interfaces.get(ATA)
        nvme_seen = nvme_seen or nvme is not None
        kind = "nvme" if nvme is not None else ""
        if ata is not None and _value(ata, "SmartSupported") and _value(ata, "SmartEnabled"):
            kind = "ata"
        if _value(props, "Optical"):
            continue
        if not kind:
            model = str(_value(props, "Model") or "").lower()
            if (
                not _value(props, "Size")
                or _value(props, "MediaRemovable")  # a card reader or a stick
                or any(v in model for v in VIRTUAL)
                or not (_value(props, "ConnectionBus") == "usb" or ata is not None)
            ):
                continue
        found[str(path)] = _Found(str(path), props, kind, ata=ata or {}, nvme=nvme or {})
    for drive_path, device in blocks:
        if drive_path in found:
            found[drive_path].devices.append(device)
    ordered = sorted(found.values(), key=lambda f: (not f.kind, sorted(f.devices), f.path))
    return _Answer(ordered[:MAX_DRIVES], version, nvme_seen)


# -- names --------------------------------------------------------------------------------


def _words(text: str) -> str:
    """Without double words: "Samsung SSD Samsung 980" is "Samsung SSD 980"."""
    seen: set[str] = set()
    out = []
    for word in text.split():
        if word.lower() not in seen:
            seen.add(word.lower())
            out.append(word)
    return " ".join(out)


def _clean(text: Any) -> str:
    return one_line(mounts.printable(str(text or "").strip("\0")), 200)


def _model(props: dict[str, Any], serial: str, redact: Callable[[str], str]) -> str:
    vendor, model = _clean(_value(props, "Vendor")), _clean(_value(props, "Model"))
    if vendor.upper() not in ("", "ATA", "NVME") and vendor.lower() not in model.lower():
        model = f"{vendor} {model}"
    if serial:  # some USB cases write it into the model
        model = model.replace(serial, "")
    return _words(redact(model)) or "drive"


def names(
    drives: list[tuple[dict[str, Any], list[str]]], redact: Callable[[str], str] = str
) -> list[str]:
    """One name for each (properties of the drive, device names): the model and the end of
    the serial number. Never the whole number."""
    serials = [_clean(_value(p, "Serial")).replace(" ", "") for p, _ in drives]
    models = [_model(p, s, redact) for (p, _), s in zip(drives, serials, strict=True)]
    devices = [", ".join(sorted(d)) or "?" for _, d in drives]

    def build(i: int, chars: int, with_device: bool = False) -> str:
        serial = serials[i]
        if len(serial) > 1:
            end = "…" + serial[-min(chars, len(serial) - 1) :]
            if with_device:
                end += f", {devices[i]}"
        else:
            end = devices[i]
        suffix = f" ({end})"
        return one_line(models[i], NAME_CHARS - len(suffix)) + suffix

    out = [build(i, SERIAL_CHARS) for i in range(len(drives))]
    for chars in range(SERIAL_CHARS + 1, 24):
        double = {n for n in out if out.count(n) > 1}
        if not double:
            return out
        out = [build(i, chars) if n in double else n for i, n in enumerate(out)]
    double = {n for n in out if out.count(n) > 1}
    return [build(i, SERIAL_CHARS, True) if n in double else n for i, n in enumerate(out)]


# -- what is on a drive -------------------------------------------------------------------


def _block_dir(sys: Path, mount: mounts.Mount) -> Path | None:
    path = sys / "dev/block" / mount.device
    if path.exists():
        return path
    if not mount.source.startswith("/dev/"):
        return None
    name = os.path.basename(os.path.realpath(mount.source))  # btrfs has no device number
    path = sys / "class/block" / name
    if path.exists():
        return path
    wanted = os.path.basename(mount.source)  # /dev/mapper/x, where /dev cannot be seen
    for found in (sys / "class/block").glob("dm-*"):
        if mounts.read_text(str(found / "dm/name")).strip() == wanted:
            return found
    return None


def _disks_under(path: Path, depth: int = 8) -> set[str]:
    """The whole disks below a block device, through LVM, encryption and RAID."""
    real = path.resolve()
    below = real / "slaves"
    if depth and below.is_dir() and (parts := list(below.iterdir())):
        return {d for part in parts for d in _disks_under(part, depth - 1)}
    return {real.parent.name if (real / "partition").exists() else real.name}


def folders_by_disk(
    proc: Path = Path("/proc"), sys: Path = Path("/sys"), *, container: bool = False
) -> dict[str, list[tuple[str, bool]]]:
    """disk name -> [(mount point, whether it is on other disks too)], from the mount table
    of the computer. The names are those of the disks on the dashboard. ZFS has none."""
    table = mounts.parse_mounts(mounts.read_text(str(proc / "1/mountinfo")))
    if not table or container:
        table = mounts.parse_mounts(mounts.read_text(str(proc / "self/mountinfo"))) or table
    groups: dict[str, list[tuple[str, mounts.Mount]]] = {}
    for mount in mounts.by_point(table).values():
        if mount.kind not in mounts.KINDS or mount.kind == "zfs":
            continue
        name = mount.point
        if container and mounts.within(name, mounts.HOST):
            name = name[len(mounts.HOST) :] or "/"
        if container and (name in mounts.CONTAINER_FILES or mounts.within(name, "/etc")):
            continue
        if any(name != f and mounts.within(name, f) for f in mounts.NOT_BELOW):
            continue
        groups.setdefault(mount.device, []).append((name, mount))

    def rank(item: tuple[str, mounts.Mount]) -> tuple[bool, bool, bool, int]:
        name, mount = item
        return (name != "/", mounts.within(name, "/etc"), mount.root != "/", len(name))

    btrfs: list[set[str]] = []
    try:
        for found in (sys / "fs/btrfs").glob("*/devices"):
            btrfs.append({p.name for p in found.iterdir()})
    except OSError:
        pass
    out: dict[str, list[tuple[str, bool]]] = {}
    for group in groups.values():
        name, mount = min(group, key=rank)
        try:
            block = _block_dir(sys, mount)
            if block is None:
                continue
            parts = {block.resolve().name}
            if mount.kind == "btrfs":
                parts = next((b for b in btrfs if parts & b), parts)
            disks = {d for p in parts for d in _disks_under(sys / "class/block" / p)}
        except OSError:
            continue
        for disk in disks:
            out.setdefault(disk, []).append((mounts.printable(name), len(disks) > 1))
    return out


# -- the drives ---------------------------------------------------------------------------


def _attribute(attributes: Any, wanted: int) -> int | None:
    for item in attributes or ():
        if len(item) > 3 and item[0] == wanted:
            return _count(item[3], 0, 255)
    return None


def _health(found: _Found) -> Drive:
    drive = Drive(
        name="",
        devices=tuple(sorted(found.devices)),
        size_bytes=_count(_value(found.props, "Size"), 0, 2**62) or 0,
        rotation=_count(_value(found.props, "RotationRate"), -1, 100_000) or 0,
    )
    if found.kind == "ata":
        p = found.ata
        updated = _count(_value(p, "SmartUpdated"), 1, 2**40)
        if updated is None:
            return drive  # never read: every other value means nothing
        seconds = _count(_value(p, "SmartPowerOnSeconds"), 1)
        wear = None
        if drive.rotation == 0:
            for number in WEAR_ATTRIBUTES:
                left = _attribute(found.attributes, number)
                if left is not None:
                    wear = 100 - left if 1 <= left <= 100 else None
                    break
        return replace(
            drive,
            updated=float(updated),
            temperature_c=_celsius(_value(p, "SmartTemperature")),
            wear_percent=wear,
            wear_about=wear is not None,
            power_hours=None if seconds is None else seconds / 3600,
            failing=bool(_value(p, "SmartFailing")),
            attributes_failing=_count(_value(p, "SmartNumAttributesFailing")),
            bad_sectors=_count(_value(p, "SmartNumBadSectors")),
            selftest_failed=_value(p, "SmartSelftestStatus") in ATA_SELFTEST_FAILED,
        )
    p = found.nvme
    updated = _count(_value(p, "SmartUpdated"), 1, 2**40)
    if updated is None:
        return drive
    attributes = found.attributes if isinstance(found.attributes, dict) else {}
    warnings = frozenset(str(w) for w in _value(p, "SmartCriticalWarning") or ())
    spare_limit = _count(_value(attributes, "spare_thresh"), 1, 99)
    return replace(
        drive,
        partial=not attributes,
        updated=float(updated),
        temperature_c=_celsius(_value(p, "SmartTemperature")),
        wear_percent=_count(_value(attributes, "percent_used"), 0, 254),
        power_hours=_number(_value(p, "SmartPowerOnHours"), 1, 2**32),
        warnings=warnings,
        spare=_count(_value(attributes, "avail_spare"), 0, 100),
        spare_limit=spare_limit,
        hot_limit_c=_celsius(_value(attributes, "wctemp")),
        critical_limit_c=_celsius(_value(attributes, "cctemp")),
        selftest_failed=_value(p, "SmartSelftestStatus") in NVME_SELFTEST_FAILED,
        media_errors=_count(_value(attributes, "media_errors")),
    )


def _nvme_present(sys: Path) -> bool:
    try:
        controllers = list((sys / "class/nvme").iterdir())
    except OSError:
        return False
    return any(mounts.read_text(str(c / "transport")).strip() in ("", "pcie") for c in controllers)


def _older_than(version: str, major: int, minor: int) -> bool:
    try:
        parts = [int(p) for p in version.split(".")[:2]]
    except ValueError:
        return False
    return len(parts) == 2 and (parts[0], parts[1]) < (major, minor)


def build(
    answer: _Answer,
    *,
    redact: Callable[[str], str] = str,
    proc: Path = Path("/proc"),
    sys: Path = Path("/sys"),
    container: bool = False,
) -> Reading:
    """The drives with their names, health and folders."""
    on = folders_by_disk(proc, sys, container=container)
    given = names([(f.props, f.devices) for f in answer.found], redact)
    drives: list[Drive] = []
    silent: list[str] = []
    for name, found in zip(given, answer.found, strict=True):
        if not found.kind:
            silent.append(name)
            continue
        here = sorted(
            {f for device in found.devices for f in on.get(device, [])},
            key=lambda f: (f[0] != "/", f[0]),
        )[:MAX_FOLDERS]
        drives.append(
            replace(
                _health(found),
                name=name,
                identity=serial_mark(_clean(_value(found.props, "Serial"))),
                folders=tuple(dict.fromkeys(f for f, _ in here)),
                shared=any(s for _, s in here),
            )
        )
    unread = ""
    if not answer.nvme_seen and _nvme_present(sys):
        unread = (
            "UDisks 2.10 or newer is needed for NVMe drives"
            if _older_than(answer.version, 2, 10)
            else "udisks2 reports no health for the NVMe drive"
        )
    return Reading(drives=tuple(drives), silent=tuple(silent), nvme_unread=unread)


# -- asking -------------------------------------------------------------------------------

MISSING_ERRORS = ("ServiceUnknown", "NameHasNoOwner", "UnitMasked", "NoSuchUnit")


class _Failed(Exception):
    def __init__(self, state: str, error: str) -> None:
        super().__init__(error)
        self.state, self.error = state, error


class UDisks:
    """Asks UDisks2 on a connection of its own for each round, so that a slow answer holds
    up nothing else."""

    def __init__(
        self,
        *,
        redact: Callable[[str], str] = str,
        proc: Path = Path("/proc"),
        sys: Path = Path("/sys"),
        container: bool | None = None,
        first_call_s: float = FIRST_CALL_S,
        call_s: float = CALL_S,
    ) -> None:
        self.redact = redact
        self.proc, self.sys = proc, sys
        self.container = in_image() if container is None else container
        self.first_call_s, self.call_s = first_call_s, call_s
        self._answered = False

    async def read(self) -> Reading:
        from dbus_fast import BusType
        from dbus_fast.aio import MessageBus
        from dbus_fast.errors import DBusFastError

        bus = None
        try:
            try:
                async with asyncio.timeout(self.call_s):
                    bus = MessageBus(bus_address=BUS_ADDRESS, bus_type=BusType.SYSTEM)
                    await bus.connect()
            except TimeoutError:
                return Reading("no answer", "TimeoutError")
            except (OSError, EOFError, DBusFastError, ValueError) as exc:
                return Reading("no bus", type(exc).__name__)
            # A bus that goes away leaves its error in a future that nobody reads.
            lost = getattr(bus, "_disconnect_future", None)
            if lost is not None:
                lost.add_done_callback(lambda f: f.cancelled() or f.exception())
            try:
                return await self._ask(bus)
            except _Failed as exc:
                return Reading(exc.state, exc.error)
        finally:
            if bus is not None:
                bus.disconnect()

    async def _call(
        self,
        bus: Any,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[object] | None = None,
        limit_s: float = CALL_S,
    ) -> Any:
        from dbus_fast import Message, MessageType

        try:
            async with asyncio.timeout(limit_s):
                reply = await bus.call(
                    Message(
                        destination=DEST,
                        path=path,
                        interface=interface,
                        member=member,
                        signature=signature,
                        body=body or [],
                    )
                )
        except TimeoutError:
            raise _Failed("no answer", "TimeoutError") from None
        except (OSError, EOFError) as exc:
            raise _Failed("failed", type(exc).__name__) from None
        except Exception as exc:
            if bus.connected:
                raise
            raise _Failed("failed", type(exc).__name__) from None
        if reply is None:
            raise _Failed("failed", "connection closed")
        if reply.message_type is MessageType.ERROR:
            name = str(reply.error_name)
            short = name.rsplit(".", 1)[-1]
            if short in MISSING_ERRORS or ".Spawn." in name:
                raise _Failed("missing", short)
            raise _Failed("denied" if short == "AccessDenied" else "failed", short)
        return reply.body[0]

    async def _ask(self, bus: Any) -> Reading:
        from dbus_fast import Variant

        objects = await self._call(
            bus,
            ROOT,
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
            limit_s=self.call_s if self._answered else self.first_call_s,
        )
        self._answered = True
        answer = await asyncio.to_thread(pick, objects)
        try:
            async with asyncio.timeout(ATTRIBUTES_S):
                for found in answer.found:
                    if not found.kind:
                        continue
                    nvme = found.kind == "nvme"
                    # An SSD on SATA is asked for its wear only, and never woken.
                    if not nvme and _value(found.props, "RotationRate") != 0:
                        continue
                    options = {} if nvme else {"nowakeup": Variant("b", True)}
                    try:
                        found.attributes = await self._call(
                            bus,
                            found.path,
                            NVME if nvme else ATA,
                            "SmartGetAttributes",
                            "a{sv}",
                            [options],
                            self.call_s,
                        )
                    except _Failed as exc:
                        if exc.state == "no answer":
                            break  # one that hangs: the others are not waited for
                        log.debug("a drive did not give its attributes: %s", exc.error)
        except TimeoutError:
            log.debug("the attributes of the drives took too long")
        return await asyncio.to_thread(
            build,
            answer,
            redact=self.redact,
            proc=self.proc,
            sys=self.sys,
            container=self.container,
        )
