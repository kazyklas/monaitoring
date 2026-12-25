"""AMD and Intel graphics cards, from small files in `/sys`. No program and no root is needed.

Everything here is a function over folders that are handed in. It runs in a thread
(`gpu.GpuReader`), because a read of a driver that crashed can block for ever.

A card that the kernel has switched off to save power is not read: up to at least Linux 6.1
a read of its load or sensors wakes it, and a laptop would never save power.

Intel chips in processors give nothing useful without root, so only cards with sensors of
their own (Arc) are shown.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .models import GpuInfo

UDEV = Path("/run/udev/data")
Maker = Literal["amd", "intel"]
VENDORS: dict[str, Maker] = {"0x1002": "amd", "0x8086": "intel"}
DRIVERS = ("amdgpu", "radeon", "i915", "xe")
LENT = "vfio-pci"  # a virtual machine has the card
NAMES: dict[Maker, str] = {"amd": "AMD", "intel": "Intel"}
_READ = 4096
_UDEV_READ = 65536
# More than this between two readings of the energy says nothing about the power of now.
ENERGY_GAP_S = 300.0

Energy = Mapping[str, tuple[float, int]]  # address -> (when, micro joules)


@dataclass(frozen=True)
class Found:
    bus: str  # the name of its folder
    maker: Maker
    driver: str


def find(sys_pci: Path) -> tuple[Found, ...] | None:
    """The AMD and Intel graphics cards with a driver that we know. None: unreadable."""
    try:
        folders = sorted(sys_pci.iterdir())
    except FileNotFoundError:  # a computer without PCI, such as a small ARM board
        return ()
    except OSError:
        return None
    found = []
    for folder in folders:
        try:
            maker = VENDORS.get((folder / "vendor").read_text().strip().lower())
            if maker is None or not (folder / "class").read_text().startswith("0x03"):
                continue
            driver = os.path.basename(os.readlink(folder / "driver"))
        except (OSError, UnicodeError):
            continue
        if driver in DRIVERS or driver == LENT:
            found.append(Found(folder.name, maker, driver))
    return tuple(found)


def _text(path: Path, limit: int = _READ) -> str | None:
    """None when the file is not there or cannot be read, as during a reset of the card."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return None


def _int(path: Path) -> int | None:
    try:
        return int(_text(path) or "")
    except ValueError:
        return None


def _scaled(path: Path, by: float) -> float | None:
    value = _int(path)
    return None if value is None else round(value / by, 1)


def _awake(folder: Path) -> bool:
    # "unsupported": the kernel never switches this one off. No file: the same.
    return _text(folder / "power/runtime_status") in (None, "active", "unsupported")


def _model(folder: Path, udev: Path, maker: Maker, awake: bool) -> str:
    """The name from udev's database ("Navi 31 [Radeon ...]"), else what the card says."""
    said = ""
    for line in (_text(udev / f"+pci:{folder.name}", _UDEV_READ) or "").splitlines():
        if line.startswith("E:ID_MODEL_FROM_DATABASE="):
            found = re.findall(r"\[([^\]]*)\]", line)
            said = found[-1].strip() if found else ""
    if not said and awake:
        said = _text(folder / "product_name") or ""
    if not said:
        return ""
    brand = NAMES[maker]
    return said if said.lower().startswith(brand.lower()) else f"{brand} {said}"


@dataclass
class _Sensors:
    name: str
    folder: Path

    def labelled(self) -> dict[str, str]:
        """Label -> "temp1", "in1", ..."""
        out = {}
        for path in sorted(self.folder.glob("*_label")):
            if label := _text(path):
                out[label] = path.name.removesuffix("_label")
        return out


def _sensors(folder: Path) -> list[_Sensors]:
    try:
        folders = sorted((folder / "hwmon").glob("hwmon*"))
    except OSError:
        return []
    return [_Sensors(_text(f / "name") or "", f) for f in folders]


def _temperature(folder: Path, sensor: str | None) -> float | None:
    return None if sensor is None else _scaled(folder / f"{sensor}_input", 1000)


def _amd(folder: Path, bus: str, model: str) -> GpuInfo:
    card = GpuInfo(name=model, model=model, bus=bus, maker="amd")
    load = _int(folder / "gpu_busy_percent")
    used, total = (_int(folder / f"mem_info_vram_{kind}") for kind in ("used", "total"))
    values: dict[str, object] = {"utilization_percent": load}
    for hwmon in _sensors(folder):
        labels = hwmon.labelled()
        at = hwmon.folder
        # The kernel shows this voltage only for a chip that is built into the processor.
        values["integrated"] = "vddnb" in labels
        # radeon has no labels: its first sensor is shown, and never alerts.
        main = labels.get("edge") or ("temp1" if (at / "temp1_input").exists() else None)
        values["heat_alert"] = "edge" in labels and "vddnb" not in labels
        values["temperature_c"] = _temperature(at, main)
        values["memory_temperature_c"] = _temperature(at, labels.get("mem"))
        if main is not None and (crit := _scaled(at / f"{main}_crit", 1000)):
            values["temperature_limit_c"] = crit
        power = _scaled(at / "power1_average", 1e6)
        values["power_w"] = _scaled(at / "power1_input", 1e6) if power is None else power
        values["power_limit_w"] = _scaled(at / "power1_cap", 1e6) or None
        values["fan_rpm"] = _int(at / "fan1_input")
        if (pwm := _int(at / "pwm1")) is not None:
            values["fan_percent"] = round(pwm * 100 / 255)
        break
    if values.get("integrated"):
        # Its own memory is a small fixed part; the rest of what it uses is ordinary memory.
        gtt_used, gtt_total = (_int(folder / f"mem_info_gtt_{k}") for k in ("used", "total"))
        used = None if used is None or gtt_used is None else used + gtt_used
        total = None if total is None or gtt_total is None else total + gtt_total
    values["memory_used_mb"] = None if used is None else round(used / 2**20, 1)
    values["memory_total_mb"] = None if total is None else round(total / 2**20, 1)
    return card.model_copy(update=values)


def _intel(
    folder: Path, bus: str, model: str, energy: Energy, clock: Callable[[], float]
) -> tuple[GpuInfo, tuple[float, int] | None] | None:
    """None: a card without a temperature or a count of energy, so not shown."""
    for hwmon in _sensors(folder):
        if hwmon.name not in ("i915", "xe"):
            continue
        labels = hwmon.labelled()
        at = hwmon.folder
        main = labels.get("pkg") or ("temp1" if (at / "temp1_input").exists() else None)
        temperature = _temperature(at, main)
        joules, now = _int(at / "energy1_input"), clock()
        if temperature is None and joules is None:
            return None
        power = None
        if joules is not None and bus in energy:
            before, last = energy[bus]
            if 0 < now - before <= ENERGY_GAP_S and joules >= last:
                power = round((joules - last) / 1e6 / (now - before), 1)
        crit = _scaled(at / f"{main}_crit", 1000) if main else None
        card = GpuInfo(
            name=model,
            model=model,
            bus=bus,
            maker="intel",
            temperature_c=temperature,
            memory_temperature_c=_temperature(at, labels.get("vram")),
            temperature_limit_c=crit or None,
            power_w=power,
            power_limit_w=_scaled(at / "power1_max", 1e6) or None,
            fan_rpm=_int(at / "fan1_input"),
        )
        return card, None if joules is None else (now, joules)
    return None


def read(
    sys_pci: Path,
    udev: Path,
    cards: Sequence[Found],
    energy: Energy,
    clock: Callable[[], float],
) -> tuple[list[GpuInfo], dict[str, tuple[float, int]]]:
    """(the cards, what to remember of their energy). `name` and `model` are what udev or the
    card says ("" when neither does), not yet cleaned."""
    out: list[GpuInfo] = []
    counted: dict[str, tuple[float, int]] = {}
    for found in cards:
        folder = sys_pci / found.bus
        awake = _awake(folder)
        model = _model(folder, udev, found.maker, awake)
        if not awake:
            # The name of a sensor is a fixed text: reading it wakes nothing.
            if found.maker == "intel" and not any(
                s.name in ("i915", "xe") for s in _sensors(folder)
            ):
                continue
            out.append(
                GpuInfo(name=model, model=model, bus=found.bus, maker=found.maker, asleep=True)
            )
        elif found.maker == "amd":
            out.append(_amd(folder, found.bus, model))
        elif (got := _intel(folder, found.bus, model, energy, clock)) is not None:
            card, spent = got
            out.append(card)
            if spent is not None:
                counted[found.bus] = spent
    return out, counted
