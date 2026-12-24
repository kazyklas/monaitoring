"""The NVIDIA graphics cards: what `nvidia-smi` says, and why it says nothing.

One `GpuReader` serves the whole program. An answer is good for 30 s and there is never a
second `nvidia-smi` while one runs: a driver that hangs leaves a process that cannot be
killed, and starting more of them would only add to the pile. Whether a card is in the
computer at all is read from /sys, which needs no driver.

Everything here is about NVIDIA. Cards of other makers come with their own reader.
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
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from .journaloutput import clean, kill
from .models import one_line

log = logging.getLogger(__name__)

SYS_PCI = Path("/sys/bus/pci/devices")
SYS_MODULE = Path("/sys/module/nvidia")
DEV = Path("/dev")
# NixOS has it here, and this folder is not on the PATH of a service.
NIXOS_SMI = Path("/run/current-system/sw/bin/nvidia-smi")
NVIDIA_VENDOR = "0x10de"
QUERY = "index,uuid,pci.bus_id,name,temperature.gpu,memory.used,memory.total,utilization.gpu"
GOOD_FOR_S = 30.0
TIMEOUT_S = 5.0
KILL_WAIT_S = 2.0
OUTPUT_BYTES = 64 * 1024
NAME_CHARS = 80
LINE_CHARS = 200

_ADDRESS = re.compile(r"([0-9a-fA-F]{4,8}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})(?:\.([0-7]))?")

State = Literal["ok", "none", "no program", "failed", "hangs", "asleep"]


class GpuInfo(BaseModel):
    name: str  # what it is shown as; the model, with its address when two are alike
    temperature_c: float | None
    memory_used_mb: float | None
    memory_total_mb: float | None
    utilization_percent: float | None
    model: str = ""
    index: int | None = None
    uuid: str | None = None
    bus: str | None = None  # PCI address, "0000:01:00.0"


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


def parse(text: str, redact: Callable[[str], str] = str) -> list[GpuInfo]:
    """The rows of `--format=csv,noheader,nounits`. `nvidia-smi` quotes nothing, so a name
    may hold commas: it is what is between the first three fields and the last four."""
    cards = []
    lines = text.splitlines()
    for row in csv.reader(lines, quoting=csv.QUOTE_NONE):
        if len(row) < 8 or not re.fullmatch(r"\s*[0-9]{1,4}\s*", row[0]):
            continue
        model = one_line(redact(clean(",".join(row[3:-4]).strip())), NAME_CHARS)
        if not model:
            continue
        uuid = one_line(clean(row[1]), NAME_CHARS)  # strips too
        temperature, used, total, load = (_num(v.strip()) for v in row[-4:])
        cards.append(
            GpuInfo(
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
        )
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
        timeout_s: float = TIMEOUT_S,
        kill_wait_s: float = KILL_WAIT_S,
        good_for_s: float = GOOD_FOR_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.redact = redact
        self.sys_pci = sys_pci or SYS_PCI
        self.sys_module = sys_module or SYS_MODULE
        self.dev = dev or DEV
        self.timeout_s = timeout_s
        self.kill_wait_s = kill_wait_s
        self.good_for_s = good_for_s
        self.clock = clock
        self._last: tuple[float, GpuState] | None = None
        self._reading: asyncio.Task[GpuState] | None = None
        self._stuck: asyncio.subprocess.Process | None = None
        self._serial = 0
        self._known: dict[str, str] = {}  # identity -> model of cards seen before

    def remember(self, cards: dict[str, str]) -> None:
        """The cards of earlier readings (identity -> model), so that the one left of two
        alike keeps its name while the other is gone."""
        self._known = dict(cards)

    def name_of(self, ident: str, model: str, bus: str | None, others: Iterable[str] = ()) -> str:
        """The model while it is the only one of its kind, else with the address."""
        models = self._known | {ident: model}
        if self._last is not None:
            models |= {identity(c): c.model for c in self._last[1].cards}
        if Counter([*models.values(), *others])[model] <= 1:
            return model
        return f"{model} ({short_address(bus) if bus else ident[-8:]})"

    def _named(self, state: GpuState) -> GpuState:
        cards = tuple(
            c.model_copy(update={"name": self.name_of(identity(c), c.model, c.bus)})
            for c in state.cards
        )
        return replace(state, cards=cards)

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
        state = await self._query()
        self._serial += 1
        state = replace(state, serial=self._serial)
        self._last = self.clock(), state
        return state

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
        values = ("temperature_c", "memory_used_mb", "memory_total_mb", "utilization_percent")
        return tuple(c.model_copy(update=dict.fromkeys(values)) for c in self._last[1].cards)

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
        blind = bool(present) and self._blind()
        try:
            proc = await asyncio.create_subprocess_exec(
                exe,
                f"--query-gpu={QUERY}",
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
        return GpuState("ok", tuple(parse(text, self.redact)), present=present)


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
