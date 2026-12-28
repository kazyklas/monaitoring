"""Swap and system pressure: the machine is choking although nothing has failed yet.

Pressure (PSI) is the share of time in which programs had to wait for memory, drives or the
processor. A value must stay over its limit for a while before it opens a problem, and under
half of the limit for `clear_s` before it clears, so it does not flap. Between the two the
detector says nothing and an open incident stays open.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..config import PressureDetector as PressureSettings
from ..containers import Engines
from ..memstat import (
    SWAP_BUSY_BYTES_PER_S,
    PressureValues,
    SwapRate,
    read_pressure,
    read_swap,
    read_swap_devices,
)
from ..memusers import Grew, describe_memory_users
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store
from ..usage import CGROUP_ROOT

log = logging.getLogger(__name__)

SOURCE = "pressure"
# Shared by the memory level signals, so that a full machine is one incident, not three.
MEMORY_MARKER = "memory"


@dataclass
class _Subject:
    above_since: float | None = None
    below_since: float | None = None
    message: str = ""
    severity: Severity = Severity.MINOR


class PressureDetector:
    name = "pressure"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: PressureSettings,
        store: Store,
        *,
        containers: Engines | None = None,
        proc: Path = Path("/proc"),
        cgroups: Path = CGROUP_ROOT,
        clock: Callable[[], float] = time.monotonic,
        grew: Grew | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.store = store
        self.containers = containers
        self.proc = proc
        self.cgroups = cgroups
        self.clock = clock
        self.grew = grew
        self._rate = SwapRate(clock=clock)
        self.has_pressure: bool | None = None  # None: not looked yet
        self.swap_total = 0  # bytes, at the last check
        self._subjects: dict[str, _Subject] = {}
        if read_pressure(proc) is None:
            log.warning(
                "pressure: the kernel reports no pressure (PSI), only the swap rule can work;"
                " psi=1 on the kernel command line turns it on if the kernel has it"
            )

    async def check(self) -> list[Signal]:
        cfg = self.cfg
        psi = read_pressure(self.proc)
        self.has_pressure = psi is not None
        found = read_swap(self.proc)
        self.swap_total = found[0] if found else 0
        memory = psi.memory.full if psi and psi.memory and psi.memory.full else None
        io = psi.io.full if psi and psi.io and psi.io.full else None
        cpu = psi.cpu.some if psi and psi.cpu else None
        out: list[Signal | None] = [
            await self._pressure("memory", memory, "avg60", cfg.memory_percent, cfg.memory_for_s),
            await self._pressure("io", io, "avg300", cfg.io_percent, cfg.io_for_s),
            await self._pressure("cpu", cpu, "avg300", cfg.cpu_percent, cfg.cpu_for_s),
        ]
        if cfg.swap:
            out.append(await self._swap())
        else:  # an incident from before the rule was switched off must still end
            out.append(
                Signal(
                    source=SOURCE,
                    subject="swap",
                    status=SignalStatus.OK,
                    message="the swap rule is off",
                    ts=utcnow(),
                )
            )
        return [s for s in out if s is not None]

    async def _pressure(
        self,
        subject: str,
        values: PressureValues | None,
        window: str,
        limit: float,
        for_s: float,
    ) -> Signal | None:
        # No value counts as quiet: after a boot without PSI an old incident must still end.
        value: float = getattr(values, window) if values is not None else 0.0
        severity = Severity.MINOR
        if subject == "memory":
            critical = value > self.cfg.memory_critical_percent
            severity = Severity.CRITICAL if critical else Severity.MAJOR
        text = {
            "memory": f"memory pressure {value:.0f} %",
            "io": f"drive pressure {value:.0f} %: programs wait for the drives",
            "cpu": f"CPU pressure {value:.0f} %: programs wait for a free processor",
        }[subject]
        return await self._judge(
            subject,
            breach=value > limit,
            quiet=value < limit / 2,
            for_s=for_s,
            severity=severity,
            text=text,
            healthy="pressure is low" if values is not None else "no pressure value",
            name_users=subject == "memory",
        )

    async def _swap(self) -> Signal | None:
        swap = read_swap(self.proc)
        rate = self._rate.read(self.proc)
        if swap is None:
            return None
        total, used = swap
        percent = 100 * used / total if total else 0.0
        limit = self.cfg.swap_percent
        traffic = sum(rate) if rate is not None else None
        if traffic is None and percent >= limit / 2:
            return None  # traffic unknown (first reading, reboot): neither good nor bad
        busy = traffic is not None and traffic >= SWAP_BUSY_BYTES_PER_S
        text = f"swap {percent:.0f} % full and in use"
        if read_swap_devices(self.proc) == ["zram"]:
            text += " (zram, compressed memory)"
        return await self._judge(
            "swap",
            breach=busy and percent > limit,
            quiet=not busy or percent < limit / 2,
            for_s=self.interval_s / 2,  # two checks in a row: one burst is not an alert
            severity=Severity.MAJOR,
            text=text,
            healthy="swap is fine" if total else "no swap",
            name_users=True,
        )

    async def _judge(
        self,
        subject: str,
        *,
        breach: bool,
        quiet: bool,
        for_s: float,
        severity: Severity,
        text: str,
        healthy: str,
        name_users: bool,
    ) -> Signal | None:
        now = self.clock()
        state = self._subjects.setdefault(subject, _Subject())
        if not breach:
            state.above_since = None
            if not quiet:
                state.below_since = None
                return None
            if state.below_since is None:
                state.below_since = now
            if now - state.below_since < self.cfg.clear_s:
                return None
            return Signal(
                source=SOURCE,
                subject=subject,
                status=SignalStatus.OK,
                message=healthy,
                ts=utcnow(),
            )
        state.below_since = None
        if state.above_since is None:
            state.above_since = now
        if now - state.above_since < for_s:
            return None
        # The message keeps the numbers of the moment it was opened or got worse, so that a
        # changing percentage is not logged on every check.
        worse = severity.rank > state.severity.rank
        if not state.message or worse or not self.store.find_active_by_key(f"{SOURCE}:{subject}"):
            state.message, state.severity = text, severity
            if name_users:
                users = await describe_memory_users(self.cgroups, self.containers, grew=self.grew)
                if users:
                    state.message += f". Most memory: {users}"
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=state.message,
            severity=severity,
            ts=utcnow(),
            cause_marker=MEMORY_MARKER if name_users else None,
        )
