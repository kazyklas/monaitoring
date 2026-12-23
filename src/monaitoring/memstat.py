"""Swap and pressure (PSI) as the kernel reports them in /proc. Plain files, no root.

Every function returns None for "unknown" (missing file, kernel without PSI), never a zero
that looks like a healthy value.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path

from pydantic import BaseModel

# Below this (in + out together) swap counts as quiet: a few pages now and then are normal.
SWAP_BUSY_BYTES_PER_S = 1024 * 1024


class PressureValues(BaseModel):
    """Percent of the time in which programs waited, averaged over 10, 60 and 300 s."""

    avg10: float
    avg60: float
    avg300: float


class PressureStat(BaseModel):
    some: PressureValues  # at least one program waited
    full: PressureValues | None = None  # everything that wanted to run waited


class Pressure(BaseModel):
    memory: PressureStat | None = None
    io: PressureStat | None = None
    cpu: PressureStat | None = None


def read_pressure(proc: Path) -> Pressure | None:
    """None when the kernel reports no pressure at all (built or booted without PSI)."""
    stats = {name: _pressure_file(proc / "pressure" / name) for name in Pressure.model_fields}
    return Pressure(**stats) if any(stats.values()) else None


def _pressure_file(path: Path) -> PressureStat | None:
    values: dict[str, PressureValues] = {}
    try:
        for line in path.read_text().splitlines():
            kind, *pairs = line.split()
            values[kind] = PressureValues.model_validate(dict(p.split("=", 1) for p in pairs))
    except (OSError, ValueError):  # EOPNOTSUPP with psi=0; pydantic errors are ValueErrors
        return None
    if "some" not in values:
        return None
    return PressureStat(some=values["some"], full=values.get("full"))


def read_swap(proc: Path) -> tuple[int, int] | None:
    """(total, used) in bytes; (0, 0) without swap."""
    info: dict[str, int] = {}
    try:
        for line in (proc / "meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            if key in ("SwapTotal", "SwapFree"):
                info[key] = int(rest.split()[0]) * 1024
        return info["SwapTotal"], info["SwapTotal"] - info["SwapFree"]
    except (OSError, ValueError, IndexError, KeyError):
        return None


def read_swap_devices(proc: Path) -> list[str]:
    """ "zram" (compressed memory) or the device or file, each name once."""
    try:
        rows = (proc / "swaps").read_text().splitlines()[1:]
    except OSError:
        return []
    names = [row.split()[0] for row in rows if row.strip()]
    return list(dict.fromkeys("zram" if n.startswith("/dev/zram") else n for n in names))


def read_vmstat(proc: Path, *keys: str) -> tuple[int, ...] | None:
    try:
        rows = dict(line.split(None, 1) for line in (proc / "vmstat").read_text().splitlines())
        return tuple(int(rows[k]) for k in keys)
    except (OSError, ValueError, KeyError):
        return None


class SwapRate:
    """Swap traffic in bytes/s (in, out) between two readings of the pages-moved counters.

    None until there are two readings, and after the counters started again (reboot).
    A call less than `min_s` after the reading it compares with returns the last result, so
    that a second caller does not turn a quiet split second into "no traffic". A result
    over more than `max_age_s` is not "current" any more and is None.
    """

    def __init__(
        self,
        min_s: float = 0,
        max_age_s: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.min_s, self.max_age_s, self.clock = min_s, max_age_s, clock
        self._prev: tuple[float, int, int] | None = None
        self._last: tuple[float, float] | None = None

    def read(self, proc: Path) -> tuple[float, float] | None:
        counters = read_vmstat(proc, "pswpin", "pswpout")
        now = self.clock()
        if counters is None:
            self._prev = self._last = None
            return None
        prev = self._prev
        if prev is not None and now - prev[0] < self.min_s:
            return self._last
        self._prev, self._last = (now, counters[0], counters[1]), None
        if prev is None:
            return None
        seconds = now - prev[0]
        moved_in, moved_out = counters[0] - prev[1], counters[1] - prev[2]
        too_old = self.max_age_s is not None and seconds > self.max_age_s
        if seconds <= 0 or moved_in < 0 or moved_out < 0 or too_old:
            return None
        page = os.sysconf("SC_PAGE_SIZE")
        self._last = (moved_in * page / seconds, moved_out * page / seconds)
        return self._last
