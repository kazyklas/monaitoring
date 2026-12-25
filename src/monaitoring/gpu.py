"""The graphics cards: what `nvidia-smi` says about NVIDIA cards, and `/sys` about others.

One `GpuReader` serves the whole program. An answer is good for 30 s and there is never a
second `nvidia-smi` while one runs: a driver that hangs leaves a process that cannot be
killed, and starting more of them would only add to the pile. Whether a card is in the
computer at all is read from /sys, which needs no driver.

AMD and Intel cards are read from /sys (`gpu_sysfs.py`), each maker in a thread of its own,
next to `nvidia-smi`: what hangs for one maker takes nothing from the others. `GpuState.cards`
and its state words are about NVIDIA; `GpuState.others` are the other cards.
"""

from __future__ import annotations

import asyncio
import csv
import logging
import os
import re
import shutil
import time
from collections import Counter
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Literal

from . import gpu_sysfs
from .journaloutput import clean, kill
from .models import GpuInfo, one_line
from .onethread import OneThread

log = logging.getLogger(__name__)

SYS_PCI = Path("/sys/bus/pci/devices")
SYS_MODULE = Path("/sys/module/nvidia")
DEV = Path("/dev")
# NixOS has it here, and this folder is not on the PATH of a service.
NIXOS_SMI = Path("/run/current-system/sw/bin/nvidia-smi")
NVIDIA_VENDOR = "0x10de"
UDEV = gpu_sysfs.UDEV
QUERY = "index,uuid,pci.bus_id,name,temperature.gpu,memory.used,memory.total,utilization.gpu"
# More fields, after the basic ones. One name that the driver does not know makes the whole
# call fail, so they are asked in turn: today's, those of older drivers, none.
_BEFORE = ("temperature.memory", "power.draw", "power.limit", "fan.speed")
_ECC = "ecc.errors.uncorrected.volatile.total"
EXTRAS = (
    (*_BEFORE, "clocks_event_reasons.active", _ECC),
    (*_BEFORE, "clocks_throttle_reasons.active", _ECC),
    (),
)
UNKNOWN_FIELD = "is not a valid field to query"
# Bits of "why the clocks are low" that say that something is wrong. The others are normal
# (idle, at its power limit) or new ones that nobody has described.
SLOWED_HEAT = 0x20 | 0x40  # by the driver, by the card
SLOWED_POWER = 0x80  # the power supply asked for it
VALUES = (
    "temperature_c",
    "memory_used_mb",
    "memory_total_mb",
    "utilization_percent",
    "memory_temperature_c",
    "temperature_limit_c",
    "power_w",
    "power_limit_w",
    "fan_percent",
    "fan_rpm",
    "slowed_heat",
    "slowed_power",
    "ecc_errors",
)
GOOD_FOR_S = 30.0
TIMEOUT_S = 5.0
KILL_WAIT_S = 2.0
OUTPUT_BYTES = 64 * 1024
NAME_CHARS = 80
LINE_CHARS = 200

_ADDRESS = re.compile(r"([0-9a-fA-F]{4,8}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})(?:\.([0-7]))?")

State = Literal["ok", "none", "no program", "failed", "hangs", "asleep"]


@dataclass(frozen=True)
class GpuState:
    state: State
    cards: tuple[GpuInfo, ...] = ()
    code: int | None = None  # the exit code, when `nvidia-smi` failed
    line: str = ""  # and the first line it said, cleaned and redacted
    present: tuple[str, ...] | None = ()  # addresses of NVIDIA cards in /sys; None: unreadable
    lent: tuple[str, ...] = ()  # those of them that a virtual machine has
    blind: bool = False  # the driver is loaded, but /dev has no files of the card for us
    serial: int = 0  # one for each real reading
    at: float = 0.0  # when, by the reader's clock
    others: tuple[GpuInfo, ...] = ()  # AMD and Intel cards
    unknown: frozenset[str] = frozenset()  # makers of those that could not be read this time
    others_lent: tuple[str, ...] = ()  # addresses of those that a virtual machine has

    @property
    def every(self) -> tuple[GpuInfo, ...]:
        return (*self.cards, *self.others)


_XID = re.compile(r"NVRM: Xid \((?:PCI:)?([0-9a-fA-F:.]{5,20})\): (\d{1,4})\b")


def parse_xid(entry: dict[str, str]) -> tuple[str, int] | None:
    """(address of the card, number) of an error that the NVIDIA driver logged. Only the
    kernel's own lines are believed: anybody can log these words."""
    if entry["transport"] != "kernel" or not (found := _XID.search(entry["message"])):
        return None
    bus = address(found[1])
    return (bus, int(found[2])) if bus else None


def find_smi(fallback: Path | None = None) -> str | None:
    """`nvidia-smi`: from the PATH, else where NixOS has it."""
    if found := shutil.which("nvidia-smi"):
        return found
    fallback = fallback or NIXOS_SMI
    return str(fallback) if os.access(fallback, os.X_OK) else None


def address(text: str) -> str | None:
    """A PCI address as /sys writes it, without regard to how long the domain is."""
    found = _ADDRESS.fullmatch(text.strip())
    if not found:
        return None
    domain, bus, slot, function = found.groups()
    base = f"{int(domain, 16):04x}:{bus.lower()}:{slot.lower()}"
    return f"{base}.{function}" if function is not None else base


def short_address(bus: str) -> str:
    """Without the domain, when that says nothing."""
    return bus.removeprefix("0000:")


def pci_cards(sys_pci: Path) -> tuple[str, ...] | None:
    """The addresses of the NVIDIA graphics cards in the computer, with a driver or not."""
    try:
        folders = list(sys_pci.iterdir())
    except OSError:
        return None
    found = []
    for folder in folders:
        try:
            vendor = (folder / "vendor").read_text().strip().lower()
            kind = (folder / "class").read_text().strip().lower()
        except (OSError, UnicodeError):
            continue
        # 0x03: a display controller; the card's sound and USB parts have other classes.
        if vendor == NVIDIA_VENDOR and kind.startswith("0x03"):
            found.append(address(folder.name) or folder.name)
    return tuple(sorted(found))


def _word(path: Path) -> str:
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def _driver(folder: Path) -> str:
    """Which driver has the card: `nvidia`, or `vfio-pci` for a virtual machine."""
    try:
        return os.path.basename(os.readlink(folder / "driver"))
    except OSError:
        return ""


def _num(text: str) -> float | None:
    try:
        value = float(text)
    except ValueError:  # "[N/A]", "[Not Supported]": not known
        return None
    return value if value == value and abs(value) != float("inf") else None


def _bits(text: str) -> int | None:
    try:
        return int(text, 16)
    except ValueError:
        return None


def _extra_values(fields: tuple[str, ...], row: list[str]) -> dict[str, object]:
    said = {name: value.strip() for name, value in zip(fields, row, strict=True)}
    bits = next((_bits(v) for k, v in said.items() if k.startswith("clocks_")), None)
    ecc = _num(said.get(_ECC, ""))
    return {
        "memory_temperature_c": _num(said.get("temperature.memory", "")),
        "power_w": _num(said.get("power.draw", "")),
        "power_limit_w": _num(said.get("power.limit", "")),
        "fan_percent": _num(said.get("fan.speed", "")),
        "slowed_heat": None if bits is None else bool(bits & SLOWED_HEAT),
        "slowed_power": None if bits is None else bool(bits & SLOWED_POWER),
        "ecc_errors": None if ecc is None else int(ecc),
    }


def parse(
    text: str, redact: Callable[[str], str] = str, extra: tuple[str, ...] = ()
) -> list[GpuInfo]:
    """The rows of `--format=csv,noheader,nounits`. `nvidia-smi` quotes nothing, so a name
    may hold commas: it is what is between the first three fields and those after it, the
    four basic ones and `extra`."""
    after = 4 + len(extra)
    cards = []
    lines = text.splitlines()
    for row in csv.reader(lines, quoting=csv.QUOTE_NONE):
        if len(row) < 4 + after or not re.fullmatch(r"\s*[0-9]{1,4}\s*", row[0]):
            continue
        model = one_line(redact(clean(",".join(row[3:-after]).strip())), NAME_CHARS)
        if not model:
            continue
        uuid = one_line(clean(row[1]), NAME_CHARS)  # strips too
        values = row[-after:]
        temperature, used, total, load = (_num(v.strip()) for v in values[:4])
        card = GpuInfo(
            name=model,
            model=model,
            index=int(row[0]),
            uuid=None if uuid.startswith("[") or not uuid else uuid,
            bus=address(row[2]),
            temperature_c=temperature,
            memory_used_mb=used,
            memory_total_mb=total,
            utilization_percent=load,
        )
        cards.append(card.model_copy(update=_extra_values(extra, values[4:])))
    return cards


def identity(card: GpuInfo) -> str:
    return card.uuid or card.bus or f"{card.model}#{card.index}"


class GpuReader:
    def __init__(
        self,
        *,
        redact: Callable[[str], str] = str,
        sys_pci: Path | None = None,
        sys_module: Path | None = None,
        dev: Path | None = None,
        udev: Path | None = None,
        timeout_s: float = TIMEOUT_S,
        sysfs_wait_s: float = TIMEOUT_S,
        kill_wait_s: float = KILL_WAIT_S,
        good_for_s: float = GOOD_FOR_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.redact = redact
        self.sys_pci = sys_pci or SYS_PCI
        self.sys_module = sys_module or SYS_MODULE
        self.dev = dev or DEV
        self.udev = udev or UDEV
        self.timeout_s = timeout_s
        self.sysfs_wait_s = sysfs_wait_s
        self.kill_wait_s = kill_wait_s
        self.good_for_s = good_for_s
        self.clock = clock
        self._last: tuple[float, GpuState] | None = None
        self._reading: asyncio.Task[GpuState] | None = None
        self._stuck: asyncio.subprocess.Process | None = None
        self._serial = 0
        self._known: dict[str, str] = {}  # identity -> model of cards seen before
        self._extra = 0  # which of EXTRAS this driver knows
        self._threads: dict[str, OneThread[tuple[list[GpuInfo], dict[str, tuple[float, int]]]]]
        self._threads = {m: OneThread(f"read {m} graphics cards") for m in ("amd", "intel")}
        self._energy: dict[str, tuple[float, int]] = {}
        self._models: dict[str, str] = {}  # address -> name of an AMD or Intel card
        self._unread: set[str] = set()  # makers that were said to be unreadable

    def remember(self, cards: dict[str, str]) -> None:
        """The cards of earlier readings (identity -> model), so that the one left of two
        alike keeps its name while the other is gone."""
        self._known = dict(cards)

    def name_of(self, ident: str, model: str, bus: str | None, others: Iterable[str] = ()) -> str:
        """The model while it is the only one of its kind, else with the address."""
        models = self._known | {ident: model}
        if self._last is not None:
            models |= {identity(c): c.model for c in self._last[1].every}
        if Counter([*models.values(), *others])[model] <= 1:
            return model
        return f"{model} ({short_address(bus) if bus else ident[-8:]})"

    def _named(self, state: GpuState) -> GpuState:
        cards, others = (
            tuple(
                c.model_copy(update={"name": self.name_of(identity(c), c.model, c.bus)})
                for c in group
            )
            for group in (state.cards, state.others)
        )
        return replace(state, cards=cards, others=others)

    async def read(self, wait_s: float | None = None) -> GpuState:
        """The newest answer. With `wait_s` a caller does not wait longer: it then gets the
        answer before, or an empty one."""
        if self._last is not None and self.clock() - self._last[0] < self.good_for_s:
            return self._named(self._last[1])
        if self._reading is None or self._reading.done():
            self._reading = asyncio.create_task(self._fresh())
        if wait_s is not None:
            done, _ = await asyncio.wait([self._reading], timeout=wait_s)
            if not done:
                return self._named(self._last[1]) if self._last else GpuState("none")
        return self._named(await asyncio.shield(self._reading))

    async def _fresh(self) -> GpuState:
        state, (others, unknown, lent) = await asyncio.gather(self._query(), self._others())
        self._serial += 1
        now = self.clock()
        state = replace(
            state,
            serial=self._serial,
            at=now,
            others=others,
            unknown=unknown,
            others_lent=lent,
        )
        self._last = now, state
        return state

    async def _others(self) -> tuple[tuple[GpuInfo, ...], frozenset[str], tuple[str, ...]]:
        """(AMD and Intel cards, makers that could not be read, addresses of lent ones)."""
        found = gpu_sysfs.find(self.sys_pci)
        if found is None:
            return self._blank(None), frozenset(("amd", "intel")), ()
        lent = tuple(f.bus for f in found if f.driver == gpu_sysfs.LENT)
        groups: dict[str, list[gpu_sysfs.Found]] = {}
        for f in found:
            if f.driver != gpu_sysfs.LENT:
                groups.setdefault(f.maker, []).append(f)
        answers = await asyncio.gather(*(self._maker(m, c) for m, c in groups.items()))
        cards = [c for got, _ in answers for c in got]
        unknown = frozenset(m for m, (_, ok) in zip(groups, answers, strict=True) if not ok)
        return tuple(sorted(cards, key=lambda c: c.bus or "")), unknown, lent

    async def _maker(self, maker: str, found: list[gpu_sysfs.Found]) -> tuple[list[GpuInfo], bool]:
        """(the cards of one maker, whether they could be read)."""
        energy = dict(self._energy)
        work = partial(gpu_sysfs.read, self.sys_pci, self.udev, found, energy, self.clock)
        try:
            cards, spent = await self._threads[maker].run(work, self.sysfs_wait_s)
        except Exception as exc:  # one maker must not take the values of the others away
            if maker not in self._unread:
                self._unread.add(maker)
                if isinstance(exc, TimeoutError):
                    log.warning("the %s graphics card does not answer", maker)
                else:  # a bug of ours, or no thread left
                    log.exception("could not read the %s graphics cards", maker)
            return list(self._blank({f.bus for f in found})), False
        self._unread.discard(maker)
        for f in found:
            self._energy.pop(f.bus, None)
        self._energy.update(spent)
        return [self._tidy(c) for c in cards], True

    def _tidy(self, card: GpuInfo) -> GpuInfo:
        """The name cleaned and redacted like NVIDIA's. A card that sleeps may say less than
        it did before, and keeps the name it had: its incidents are filed under it."""
        assert card.bus is not None
        model = one_line(self.redact(clean(card.model).strip()), NAME_CHARS)
        if card.asleep:
            model = self._models.get(card.bus) or model
        elif model:
            self._models[card.bus] = model
        model = model or f"{gpu_sysfs.NAMES[card.maker]} graphics card"  # type: ignore[index]
        return card.model_copy(update={"name": model, "model": model})

    def _blank(self, buses: set[str] | None) -> tuple[GpuInfo, ...]:
        """The AMD and Intel cards of the last answer (those at `buses`), without values."""
        if self._last is None:
            return ()
        return tuple(
            c.model_copy(update=dict.fromkeys(VALUES))
            for c in self._last[1].others
            if buses is None or c.bus in buses
        )

    async def aclose(self) -> None:
        if self._reading is not None and not self._reading.done():
            self._reading.cancel()
            with suppress(asyncio.CancelledError):
                await self._reading

    def _blind(self) -> bool:
        """The driver is loaded, but there is no file of a card in our /dev."""
        if not self.sys_module.exists():
            return False
        cards = any(self.dev.glob("nvidia[0-9]*"))
        return not (cards and (self.dev / "nvidiactl").exists())

    def _asleep(self, present: Iterable[str]) -> bool:
        """Has the kernel switched off every card to save power, as laptops do? `nvidia-smi`
        wakes them, and asked every 30 s they would never sleep. Only with the driver of
        NVIDIA: a card without one can be off too, and that is worth asking."""
        cards = [self.sys_pci / bus for bus in present]
        return bool(cards) and all(
            _word(c / "power/runtime_status") == "suspended" and _driver(c) == "nvidia"
            for c in cards
        )

    def _names_only(self) -> tuple[GpuInfo, ...]:
        """The cards of the last answer, without values that are old now."""
        if self._last is None:
            return ()
        gone = dict.fromkeys(VALUES) | {"asleep": True}
        return tuple(c.model_copy(update=gone) for c in self._last[1].cards)

    async def _query(self) -> GpuState:
        present = pci_cards(self.sys_pci)
        lent = tuple(b for b in present or () if _driver(self.sys_pci / b) == "vfio-pci")
        ours = [b for b in present or () if b not in lent]
        if lent and not ours:
            return GpuState("none", present=present, lent=lent)
        if self._asleep(ours):
            return GpuState("asleep", self._names_only(), present=present, lent=lent)
        return replace(await self._ask(present), lent=lent)

    async def _ask(self, present: tuple[str, ...] | None) -> GpuState:
        exe = find_smi()
        if exe is None:
            return GpuState("no program" if present else "none", present=present)
        if self._stuck is not None:
            if self._stuck.returncode is None:
                return GpuState("hangs", present=present)
            self._stuck = None
        while True:
            state = await self._run(exe, EXTRAS[self._extra], present)
            # A driver that does not know one of the names: asked again at once, with less.
            if state.code != 2 or UNKNOWN_FIELD not in state.line or not EXTRAS[self._extra]:
                return state
            self._extra += 1

    async def _run(
        self, exe: str, extra: tuple[str, ...], present: tuple[str, ...] | None
    ) -> GpuState:
        blind = bool(present) and self._blind()
        try:
            proc = await asyncio.create_subprocess_exec(
                exe,
                f"--query-gpu={','.join((QUERY, *extra))}",
                "--format=csv,noheader,nounits",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,  # it reports its errors on stdout
            )
        except OSError as exc:
            said = exc.strerror or type(exc).__name__
            return GpuState("failed", line=said, present=present, blind=blind)
        out = bytearray()
        try:
            async with asyncio.timeout(self.timeout_s):
                assert proc.stdout is not None
                while chunk := await proc.stdout.read(4096):
                    out += chunk[: max(0, OUTPUT_BYTES - len(out))]  # the rest is thrown away
                await proc.wait()
        except TimeoutError:
            return GpuState("hangs", present=present)
        finally:  # also when the caller is cancelled
            if proc.returncode is None:
                kill(proc)
                try:
                    async with asyncio.timeout(self.kill_wait_s):
                        # wait() also waits for the pipe, which closes only when empty.
                        while proc.stdout and await proc.stdout.read(4096):
                            pass
                        await proc.wait()
                except TimeoutError:
                    pass
                if proc.returncode is None:
                    # Stuck in the kernel. asyncio reaps it when it ends; until then no
                    # other one is started.
                    self._stuck = proc
                    log.warning("nvidia-smi (pid %s) did not end after it was killed", proc.pid)
        text = out.decode(errors="replace")
        if proc.returncode != 0:
            first = next((line for line in text.splitlines() if line.strip()), "")
            return GpuState(
                "failed",
                code=proc.returncode,
                line=one_line(self.redact(clean(first)), LINE_CHARS),
                present=present,
                blind=blind,
            )
        return GpuState("ok", tuple(parse(text, self.redact, extra)), present=present)


def words(state: GpuState, *, image: bool) -> tuple[str, str]:
    """(what is wrong, what to do) when `nvidia-smi` gives no list of cards. `image`: this
    runs in our container."""
    text = state.line.lower()
    if state.state == "hangs":
        return "nvidia-smi gives no answer, the driver probably hangs", "restart the computer"
    if state.state in ("no program", "none"):
        if image:
            return (
                "nvidia-smi is not in the container any more",
                "give the card to the container in compose.yaml and create it again",
            )
        return "nvidia-smi is not installed any more", "install the NVIDIA driver tools again"
    if state.blind:
        if image:
            return (
                "monaitoring may not see the card",
                "give the card to the container in compose.yaml and create it again",
            )
        return (
            "monaitoring may not see the card",
            "restart it (sudo systemctl restart monaitoring)",
        )
    if state.code == 18 or "version mismatch" in text:
        return "the NVIDIA driver was updated", "restart the computer to use the card again"
    if state.code == 9 or "couldn't communicate" in text:
        return (
            "the NVIDIA driver is not loaded",
            "after an update of the kernel, restart the computer, then install the driver again",
        )
    if state.code == 15 or "fallen off the bus" in text or "gpu is lost" in text:
        return LOST
    code = f"exit {state.code}" if state.code is not None else "it could not be started"
    said = f": {state.line.rstrip('.')}" if state.line else ""
    return f"nvidia-smi fails ({code}{said})", "run nvidia-smi in a terminal to see why"


LOST = (
    'the card stopped answering ("fallen off the bus")',
    "switch the computer off and on, and check the card's power cable and temperature",
)
