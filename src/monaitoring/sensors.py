"""Temperatures and fans from `/sys/class/hwmon`, what the kernel counts of a processor that
slows itself down, and whether this is a Raspberry Pi. No program and no root is needed.

A read of a driver that crashed can block for ever, so each chip is read in a thread of its
own that is waited for two seconds (`onethread.py`). A value that cannot be read is missing,
never more. A chip of a device that sleeps is not read (reading would wake it), a graphics
card is left to `gpu.py`, and the values of `drivetemp` are never read (that can keep a
sleeping drive awake).

The numbers of the hwmon folders change at every boot, so a sensor is named by its chip and
label (`k10temp/Tctl`), with the address of the device when two chips have the same name.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Literal

from .models import one_line
from .onethread import OneThread

SYS_HWMON = Path("/sys/class/hwmon")
SYS_CPU = Path("/sys/devices/system/cpu")
PI_MODEL = Path("/proc/device-tree/model")

Group = Literal["processor", "memory", "drive", "other"]

WAIT_S = 2.0
NAME_CHARS = 60
MAX_CHIPS = 64
MAX_PER_CHIP = 256  # temperatures or fans of one chip that are read at all
MAX_SENSORS = 64
MAX_FANS = 32
MAX_CPUS = 4096
LOWEST_C, HIGHEST_C = 1.0, 125.0
CRIT_FROM_C, CRIT_TO_C = 60.0, 125.0
MOST_RPM = 100_000

PROCESSORS = re.compile(
    r"coretemp|k10temp|k8temp|zenpower|via_cputemp|cpu\d*_thermal|soc_thermal"
    r"|(big|little)core\d*_thermal"
)
MEMORY = ("spd5118", "jc42")
DRIVES = ("nvme", "drivetemp")
NEVER_READ = "drivetemp"
# Chips of mainboards: an input that is not connected shows anything.
MAINBOARD = re.compile(
    r"(nct|it8|f71|f81|w83|lm\d|adm\d|adt\d|emc\d|asus|gigabyte|nzxt|corsair|dell_smm|thinkpad"
    r"|acpitz).*"
)
CARDS = re.compile(r"iwlwifi(_\d+)?")  # and everything that is a PCI device
_INPUT = re.compile(r"(temp|fan)(\d{1,4})_input")
_CPU = re.compile(r"cpu\d+")
_NAMESPACE = re.compile(r"(nvme\d+)(?:c\d+)?(n\d+)")
# A memory module: the number of the bus, which other drivers can change at a boot, and its
# place on it.
_ON_A_BUS = re.compile(r"\d+-([0-9a-f]{4})")


@dataclass(frozen=True)
class Temperature:
    key: str  # "chip/label", or "chip@address/label" when two chips have the name
    short: str  # "chip/label"
    chip: str  # the name of the chip
    unit: str  # which chip: the name, with the address when two have it
    group: Group
    celsius: float | None
    crit: float | None  # the limit of the device, only a believable one
    judged: bool  # this value may be compared with a limit of its own
    aside: bool  # only for the full list: it must not be "the hottest"
    index: int
    devices: tuple[str, ...] = ()  # of an NVMe drive: "nvme0n1"


@dataclass(frozen=True)
class Fan:
    key: str
    short: str
    rpm: int | None
    index: int


@dataclass(frozen=True)
class Reading:
    temperatures: tuple[Temperature, ...] = ()
    fans: tuple[Fan, ...] = ()
    units: dict[str, Group] = field(default_factory=dict)  # every chip with sensors
    listed: bool = True  # False: the list of chips did not come
    hung: tuple[str, ...] = ()  # chips that did not answer
    throttled_ms: dict[str, int] = field(default_factory=dict)  # by processor package
    raspberry: bool = False


@dataclass(frozen=True)
class _Chip:
    folder: Path
    name: str
    address: str
    card: bool = False
    asleep: bool = False
    devices: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Raw:
    kind: str  # "temp" or "fan"
    index: int
    label: str
    value: int | None
    crit: int | None = None


def _text(path: Path, limit: int = 256) -> str | None:
    """None when the file is not there or cannot be read, as during a reset of a device."""
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace").strip("\x00 \n\t")
    except OSError:
        return None


def _int(path: Path) -> int | None:
    try:
        return int(_text(path, 32) or "")
    except ValueError:
        return None


def _name(text: str | None) -> str:
    """One printable line: it comes from a driver."""
    said = one_line(text or "", NAME_CHARS)
    return "".join(c for c in said if c.isprintable())


def _degrees(milli: int | None, low: float, high: float) -> float | None:
    if milli is None or not low <= milli / 1000 <= high:
        return None
    return round(milli / 1000, 1)


def _asleep(device: Path) -> bool:
    return any(
        _text(folder / "power/runtime_status") in ("suspended", "suspending")
        for folder in (device, device / "device")
    )


def _chip(folder: Path) -> _Chip | None:
    """What is known of a chip without asking it anything. None: nothing to read."""
    name = _name(_text(folder / "name"))
    if not name:
        return None
    device = folder / "device"
    pci_class = _text(device / "class")
    if (pci_class or "").startswith("0x03"):  # a graphics card: gpu.py reads it
        return None
    # A class device ("nvme0", whose number can change) has a link to the real one.
    real = device / "device" if os.path.islink(device / "device") else device
    address = _name(os.path.basename(os.path.realpath(real))) if os.path.exists(real) else ""
    if on_a_bus := _ON_A_BUS.fullmatch(address):
        address = on_a_bus[1]
    devices: list[str] = []
    if name == "nvme":
        try:
            for child in os.listdir(device):
                if found := _NAMESPACE.fullmatch(child):
                    devices.append(found[1] + found[2])
        except OSError:
            pass
    return _Chip(
        folder=folder,
        name=name,
        address=address or folder.name,
        card=bool(pci_class) or bool(CARDS.fullmatch(name)),
        asleep=_asleep(device),
        devices=tuple(sorted(devices)),
    )


def _list_chips(root: Path) -> list[_Chip]:
    try:
        folders = sorted(root.iterdir(), key=lambda p: (len(p.name), p.name))
    except OSError:
        return []  # a virtual machine, or a container without /sys
    return [chip for folder in folders[:MAX_CHIPS] if (chip := _chip(folder)) is not None]


def _read_chip(chip: _Chip) -> list[_Raw]:
    if chip.asleep or chip.name == NEVER_READ:
        return []
    try:
        names = os.listdir(chip.folder)
    except OSError:
        return []
    inputs = sorted(
        ((m[1], int(m[2])) for n in names if (m := _INPUT.fullmatch(n))), key=lambda i: i[::-1]
    )
    out = []
    for kind, index in inputs[:MAX_PER_CHIP]:
        base = f"{kind}{index}"
        label = _name(_text(chip.folder / f"{base}_label")) or base
        crit = _int(chip.folder / f"{base}_crit") if kind == "temp" else None
        out.append(_Raw(kind, index, label, _int(chip.folder / f"{base}_input"), crit))
    return out


def _processor_times(sys_cpu: Path) -> dict[str, int]:
    """Milliseconds for which each processor package slowed itself down. Intel only."""
    try:
        names = [n for n in os.listdir(sys_cpu) if _CPU.fullmatch(n)]
    except OSError:
        return {}
    out: dict[str, int] = {}
    for name in sorted(names, key=lambda n: int(n[3:]))[:MAX_CPUS]:
        spent = _int(sys_cpu / name / "thermal_throttle/package_throttle_total_time_ms")
        if spent is None:
            continue
        package = _text(sys_cpu / name / "topology/physical_package_id", 32) or "0"
        out[package] = max(spent, out.get(package, 0))
    return out


def _is_raspberry(model: Path) -> bool:
    return (_text(model) or "").startswith("Raspberry Pi")


def assemble(
    chips: list[tuple[_Chip, list[_Raw]]], doubled: set[str]
) -> tuple[list[Temperature], list[Fan], dict[str, Group]]:
    """Gives every sensor its key. `doubled` holds the names that two chips ever had, so
    that a key does not change when one of them is gone for a while; it is added to."""
    names = [chip.name for chip, _ in chips]
    doubled.update(n for n in set(names) if names.count(n) > 1)
    temperatures: list[Temperature] = []
    fans: list[Fan] = []
    units: dict[str, Group] = {}
    used: set[str] = set()
    taken: set[str] = set()
    for chip, raws in sorted(chips, key=lambda c: (c[0].name, c[0].address, c[0].folder.name)):
        unit = f"{chip.name}@{chip.address}" if chip.name in doubled else chip.name
        number = 2
        first = unit
        while unit in taken:
            unit, number = f"{first}#{number}", number + 1
        taken.add(unit)
        group: Group = "other"
        if PROCESSORS.fullmatch(chip.name):
            group = "processor"
        elif chip.name in MEMORY:
            group = "memory"
        elif chip.name in DRIVES:
            group = "drive"
        if raws or chip.name == NEVER_READ or chip.asleep:
            units[unit] = group
        has_tdie = any(r.kind == "temp" and r.label == "Tdie" for r in raws)
        for raw in raws:
            key, short = f"{unit}/{raw.label}", f"{chip.name}/{raw.label}"
            if key in used:
                key, short = (f"{k} ({raw.kind}{raw.index})" for k in (key, short))
            used.add(key)
            if raw.kind == "fan":
                rpm = raw.value if raw.value is not None and 0 <= raw.value < MOST_RPM else None
                fans.append(Fan(key, short, rpm, raw.index))
                continue
            aside = group == "other" and MAINBOARD.fullmatch(chip.name) is not None
            if has_tdie and raw.label == "Tctl":
                aside = True  # higher than the processor on purpose, by up to 27 degrees
            judged = group in ("processor", "memory") and not aside
            if group == "drive":  # "Sensor 1" and others are places inside, with no limit
                judged = raw.label in ("Composite", "temp1")
                aside = not judged
            elif group == "other":
                judged = chip.card and not aside
            temperatures.append(
                Temperature(
                    key=key,
                    short=short,
                    chip=chip.name,
                    unit=unit,
                    group=group,
                    celsius=_degrees(raw.value, LOWEST_C, HIGHEST_C),
                    crit=_degrees(raw.crit, CRIT_FROM_C, CRIT_TO_C),
                    judged=judged,
                    aside=aside,
                    index=raw.index,
                    devices=chip.devices,
                )
            )
    return temperatures, fans, units


class SensorReader:
    def __init__(
        self,
        hwmon: Path | None = None,
        cpu: Path | None = None,
        model: Path | None = None,
        *,
        wait_s: float = WAIT_S,
    ) -> None:
        self.hwmon = hwmon or SYS_HWMON
        self.cpu = cpu or SYS_CPU
        self.model = model or PI_MODEL
        self.wait_s = wait_s
        self._list: OneThread[tuple[float, list[_Chip]]] = OneThread("sensors-list")
        self._host: OneThread[tuple[float, tuple[dict[str, int], bool]]] = OneThread("sensors-cpu")
        self._chips: dict[str, OneThread[tuple[float, list[_Raw]]]] = {}

    async def _fresh[T](
        self, thread: OneThread[tuple[float, T]], work: Callable[[], T]
    ) -> T | None:
        """What `work` found just now. None: no answer, or one of a read that hung."""

        def timed() -> tuple[float, T]:
            return time.monotonic(), work()

        try:
            started, found = await thread.run(timed, self.wait_s)
        except (TimeoutError, RuntimeError, OSError):  # RuntimeError: no thread left
            return None
        return found if time.monotonic() - started <= self.wait_s * 2 else None

    async def read(
        self, doubled: set[str], keep: Callable[[str, str], bool] = lambda key, short: False
    ) -> Reading:
        """`keep(key, short)`: the owner named it, so it is not left out when there are
        more sensors than are kept."""
        chips, host = await asyncio.gather(
            self._fresh(self._list, lambda: _list_chips(self.hwmon)),
            self._fresh(
                self._host, lambda: (_processor_times(self.cpu), _is_raspberry(self.model))
            ),
        )
        throttled, raspberry = host if host is not None else ({}, False)
        if chips is None:
            return Reading(listed=False, throttled_ms=throttled, raspberry=raspberry)
        here = {str(c.folder) for c in chips}
        self._chips = {k: v for k, v in self._chips.items() if k in here}
        threads = [
            self._chips.setdefault(str(c.folder), OneThread(f"sensors-{c.folder.name}"))
            for c in chips
        ]
        values = await asyncio.gather(
            *(self._fresh(t, partial(_read_chip, c)) for t, c in zip(threads, chips, strict=True))
        )
        found = [(c, v or []) for c, v in zip(chips, values, strict=True)]
        temperatures, fans, units = assemble(found, doubled)
        # The first sensor of every chip before the second of any: a processor with 64
        # cores must not leave no room for the other socket or the memory.
        order = ("processor", "memory", "drive", "other")
        temperatures.sort(
            key=lambda t: (not keep(t.key, t.short), t.index, order.index(t.group), t.key)
        )
        fans.sort(key=lambda f: (not keep(f.key, f.short), f.key))
        return Reading(
            temperatures=tuple(temperatures[:MAX_SENSORS]),
            fans=tuple(fans[:MAX_FANS]),
            units=units,
            hung=tuple(c.name for c, v in zip(chips, values, strict=True) if v is None),
            throttled_ms=throttled,
            raspberry=raspberry or any(c.name == "rpi_volt" for c in chips),
        )
