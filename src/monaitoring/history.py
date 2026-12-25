"""A short history of the values of the computer: memory, processor, disks, temperatures.

Nothing is read twice: `Monitor.vitals_forever` hands every reading to `History.add`, which
keeps the running minute in memory. A finished minute is one transaction. `tidy` adds the
minutes up to 10 minutes and those to hours, from the rows in the database (so a restart
loses nothing but the running minute), and deletes what is too old. It works in small steps,
so that a database that was not opened for weeks does not stop the program.

This is not a store for metrics: at most 60 values, a year at the most, no queries of its
own. It is here to explain problems.
"""

from __future__ import annotations

import logging
import math
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime
from typing import NamedTuple

from pydantic import BaseModel

from .config import HistoryConfig
from .host import Vitals
from .store import SampleJob, Store, is_storage_error

log = logging.getLogger(__name__)

MINUTE, TEN, HOUR = 60, 600, 3600
DAY = 86400
STEPS = (MINUTE, TEN, HOUR)
MOST_KEYS = 60  # values that are kept
MOST_SERIES = 200  # in one answer: what is gone stays until it ages out
MOST_NAME = 200  # characters of a key
# A row from this far ahead was written while the clock was wrong, or the clock is behind now.
AHEAD_S = DAY
# Nothing is deleted for this long after a sign that the clock is or was wrong. A Raspberry Pi
# without internet starts with an old date, and that must not cost the whole history.
UNSURE_S = DAY
TIDY_STEP_S = 0.05  # one transaction of the clean-up takes about this long at most
_FIXED = ("cpu", "memory", "swap", "load", "pressure:memory", "pressure:io")

TREND_CHARS = 999
MOST_ABOUT = 6  # disks and sensors of an incident in the text for the AI
PROCESSOR_SENSORS = "temp of the processor"  # in `about`: all of its sensors
# Growth is told only when a straight line fits this well ...
FIT_R2 = 0.9
FIT_POINTS = 20  # ... through at least this many rows ...
FIT_SHARE = 1 / 3  # ... over at least this share of the time looked at.
MEMORY_WINDOW_S = 6 * HOUR
MEMORY_LEAST = 3.0  # points of growth that are more than noise
DISK_WINDOW_S = 7 * DAY
DISK_LEAST = 0.5
FULL_WITHIN_DAYS = 90
GREW_LEAST = 1.0  # points, for "the disk that grew most"

Point = tuple[int, float, float]  # time, average, highest


class Minute(NamedTuple):
    ts: int
    rows: list[tuple[str, int, int]]  # key, average and highest in tenths


class HistorySeries(BaseModel):
    key: str
    points: list[tuple[int, float, float]]


class HostHistory(BaseModel):
    """What `GET /api/host/history` answers. Times are seconds since 1970."""

    start: int
    end: int
    step_s: int
    days: int  # how long values are kept (`history.days`); 0: no history is kept
    series: list[HistorySeries]


def values_of(v: Vitals) -> dict[str, float]:
    """The values of one reading that are kept, at most `MOST_KEYS`: the fixed ones, then
    disks, graphics cards and temperatures, as `Vitals` lists them."""
    found: list[tuple[str, float | None]] = [
        ("cpu", v.cpu_percent),
        ("memory", v.memory_percent),
    ]
    if v.swap_total_bytes and v.swap_used_bytes is not None:
        found.append(("swap", 100 * v.swap_used_bytes / v.swap_total_bytes))
    found.append(("load", v.load[0] if v.load else None))
    if v.pressure is not None:
        for name, stat in (("memory", v.pressure.memory), ("io", v.pressure.io)):
            if stat is not None and stat.some is not None:
                found.append((f"pressure:{name}", stat.some.avg60))
    found += [(f"disk:{d.path}", d.percent) for d in v.disks]
    for card in v.gpus:
        which = card.index if card.index is not None else card.bus or card.name
        used, total = card.memory_used_mb, card.memory_total_mb
        found += [
            (f"gpu:{which}:temp", card.temperature_c),
            (f"gpu:{which}:memory", 100 * used / total if used is not None and total else None),
            (f"gpu:{which}:busy", card.utilization_percent),
        ]
    found += [(f"temp:{s.key}", s.celsius) for s in v.sensors]
    out: dict[str, float] = {}
    for key, value in found:
        if value is None or not math.isfinite(value) or len(out) >= MOST_KEYS:
            continue
        out[key[:MOST_NAME]] = max(-1e12, min(1e12, value))
    return out


def _running() -> float:
    """Seconds since the boot, also those in which the computer slept. Nobody can set it."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class History:
    def __init__(
        self, config: HistoryConfig, store: Store, running: Callable[[], float] = _running
    ) -> None:
        self.config = config
        self.store = store
        self.running = running
        self._clock: float | None = None  # clock minus running time, at the last clean-up
        self._unsure_until = 0.0  # running time
        self._minute: int | None = None
        self._sums: dict[str, tuple[float, int, float]] = {}  # sum, count, highest
        self.disk_sizes: dict[str, int] = {}  # key -> bytes that can be used
        self.processor: set[str] = set()  # keys of the sensors of the processor

    # -- writing ---------------------------------------------------------------------------

    def add(self, v: Vitals) -> Minute | None:
        """One reading. Returns the minute before it, when this one begins a new one."""
        if not self.config.enabled:
            return None
        minute = int(v.ts.timestamp()) // MINUTE * MINUTE
        done = None
        if minute != self._minute:
            done = self._finished()
            self._minute, self._sums = minute, {}
        for key, value in values_of(v).items():
            total, n, high = self._sums.get(key, (0.0, 0, value))
            if n or len(self._sums) < MOST_KEYS:
                self._sums[key] = total + value, n + 1, max(high, value)
        self.disk_sizes = {f"disk:{d.path}": d.used_bytes + d.free_bytes for d in v.disks}
        self.processor = {f"temp:{s.key}" for s in v.sensors if s.group == "processor"}
        return done

    def _finished(self) -> Minute | None:
        if self._minute is None or not self._sums:
            return None
        rows = [
            (key, round(10 * total / n), round(10 * high))
            for key, (total, n, high) in self._sums.items()
        ]
        return Minute(self._minute, rows)

    def write(self, minute: Minute) -> None:
        """A full or locked database loses the minute, nothing more. The store logs it once."""
        try:
            self.store.add_samples(
                [(key, MINUTE, minute.ts, avg, high) for key, avg, high in minute.rows]
            )
        except Exception as exc:
            if not is_storage_error(exc):
                raise

    # -- the clean-up ----------------------------------------------------------------------

    def _keep(self, step: int) -> int:
        """Seconds that the rows of this step are kept."""
        all_of_it = self.config.days * DAY
        return min(all_of_it, {MINUTE: DAY, TEN: 7 * DAY, HOUR: all_of_it}[step])

    def _clock_is_sure(self, t: int) -> bool:
        """Not for a day after the clock was set by more than a day, and at the start not when
        the newest row is far from now (then the computer was off for long, or the clock is
        wrong: both can wait a day)."""
        running = self.running()
        before, self._clock = self._clock, t - running
        if before is not None:
            odd = abs(self._clock - before) > DAY
        else:
            newest = max(self.store.newest_sample(k, s) for k in ("cpu", "memory") for s in STEPS)
            odd = newest > 0 and not t - 7 * DAY <= newest <= t + AHEAD_S
        if odd:
            self._unsure_until = running + UNSURE_S
        return running >= self._unsure_until

    def tidy(self, now: datetime) -> Iterator[None]:
        """Add up and delete, one short transaction before every `yield`."""
        t = int(now.timestamp())
        keys = self.store.sample_keys()
        jobs: deque[SampleJob] = deque()
        if not self.config.enabled:
            jobs += [SampleJob(k, step, -(2**62), 2**62) for k in keys for step in STEPS]
        else:
            # Coarser rows first of all, so that nothing is deleted before it was added up.
            for fine, coarse in ((MINUTE, TEN), (TEN, HOUR)):
                since = -((t - self._keep(coarse)) // -coarse) * coarse
                # The last minute of a bucket is written more than a minute after it began.
                until = (t - 2 * MINUTE) // coarse * coarse
                jobs += [SampleJob(k, fine, since, until, roll_to=coarse) for k in keys]
            for k in keys if self._clock_is_sure(t) else ():
                for step in STEPS:
                    jobs.append(SampleJob(k, step, -(2**62), t - self._keep(step)))
                    jobs.append(SampleJob(k, step, t + AHEAD_S, 2**62))
        while jobs:
            self.store.tidy_samples(jobs, TIDY_STEP_S)
            yield

    # -- reading ---------------------------------------------------------------------------

    def _step(self, start: int, now: int) -> int:
        """The finest step whose rows still go back to `start`."""
        for step in (MINUTE, TEN):
            if start >= now - self._keep(step) - step:
                return step
        return HOUR

    def read(
        self,
        keys: Sequence[str] | None,
        start: int,
        end: int,
        points: int,
        now: datetime,
    ) -> HostHistory:
        """At most `points` rows for each key; a time without values has no row. Holds the
        lock of the store for one key at a time."""
        step = self._step(start, int(now.timestamp()))
        start -= start % step
        width = max(step, -((end - start + 1) // -(points * step)) * step)
        answer = HostHistory(
            start=start,
            end=end,
            step_s=width,
            days=self.config.days if self.config.enabled else 0,
            series=[],
        )
        if not self.config.enabled:
            return answer
        levels = [s for s in reversed(STEPS) if s <= step]
        for key in keys if keys else sorted(self.store.sample_keys(), key=_order):
            found = [
                (start + n * width, round(avg / 10, 1), high / 10)
                for n, avg, high in self.store.sample_series(key, levels, start, end, width)
            ]
            if keys or found:
                answer.series.append(HistorySeries(key=key, points=found))
            if len(answer.series) >= MOST_SERIES:
                break
        return answer

    # -- in words, for the AI --------------------------------------------------------------

    def trend(
        self,
        began: datetime,
        now: datetime,
        about: Sequence[str],
        words: Sequence[str] = (),
    ) -> str:
        """How the values went until the problem began, below 1,000 characters. `about`:
        keys of the disks and sensors the incident is about; `words`: its messages, in which
        sensors are looked for. Empty with less than an hour of values."""
        if not self.config.enabled:
            return ""
        at = int(began.timestamp())

        # "Now" is when the problem began; the finest rows that are left are read.
        def rows(key: str, window: int) -> tuple[int, list[Point]]:
            found = self.read([key], at - window, at, 1_000_000, now)
            # A coarse row that goes past the start holds what happened after it.
            usable = [
                p
                for p in found.series[0].points
                if found.step_s == MINUTE or p[0] + found.step_s <= at + MINUTE
            ]
            return found.step_s, usable

        step, recent = rows("memory", 2 * HOUR)
        if len(recent) * step < HOUR:
            step, recent = rows("cpu", 2 * HOUR)
            if len(recent) * step < HOUR:
                return ""
        kept = sorted(self.store.sample_keys(), key=_order)
        text = "\n".join(words)
        cards = "gpu:" in about
        mine = [
            k
            for k in kept
            if k in about
            or (cards and k.startswith("gpu:"))
            or (PROCESSOR_SENSORS in about and k in self.processor)
            or (k.startswith("temp:") and k[5:] in text)
        ]

        def line(key: str, unit: str, *, note: str = "") -> str:
            near_step, near = rows(key, 2 * HOUR)
            day_step, day = rows(key, DAY + HOUR)
            said = []
            for label, ago, found, step_s in (
                ("24 h ago", DAY, day, day_step),
                ("1 h ago", HOUR, near, near_step),
                ("now", 0, near, near_step),
            ):
                slack = max(900, step_s)
                close = [p for p in found if abs(p[0] - (at - ago)) <= slack]
                if ago == 0:
                    close = close[-1:]
                if close:
                    best = min(close, key=lambda p: abs(p[0] - (at - ago)))
                    said.append(f"{best[1]:.0f}{unit} {label}")
            if not said or not said[-1].endswith("now"):
                return ""
            high = max(p[2] for p in (*day, *near))
            out = f"{_name(key)}: {', '.join(said)} (highest {high:.0f}{unit})"
            if key == "memory":
                _, window = rows(key, MEMORY_WINDOW_S)
                if slope := _growth(window, MEMORY_WINDOW_S, MEMORY_LEAST):
                    out += f"; grows by about {slope * HOUR:.1f} points per hour"
            elif key.startswith("disk:"):
                out += self._disk_growth(key, rows(key, DISK_WINDOW_S)[1])
            return out + note

        lines = [line("memory", " %"), line("cpu", " %")]
        lines += [line(k, _unit(k)) for k in mine[:MOST_ABOUT]]
        if "swap" in kept:
            lines.append(line("swap", " %"))
        for key in ("pressure:memory", "pressure:io"):
            if key in kept and any(p[2] > 10 for p in rows(key, DAY + HOUR)[1]):
                lines.append(line(key, " %"))
        grown: list[tuple[float, str]] = []
        for key in kept:
            if key.startswith("disk:"):
                found = rows(key, DISK_WINDOW_S)[1]
                if found and found[-1][1] - found[0][1] >= GREW_LEAST:
                    grown.append((found[-1][1] - found[0][1], key))
        if grown and (most := max(grown)[1]) not in mine[:MOST_ABOUT]:
            lines.append(line(most, " %", note=" (the disk that grew most)"))
        out = 'values until the problem began ("now" is that time):'
        said_any = False
        for one in lines:
            if one and len(out) + 1 + len(one) <= TREND_CHARS:
                out, said_any = f"{out}\n{one}", True
        return out if said_any else ""

    def _disk_growth(self, key: str, found: list[Point]) -> str:
        slope = _growth(found, DISK_WINDOW_S, DISK_LEAST)
        if not slope:
            return ""
        per_day = slope * DAY  # points
        size = self.disk_sizes.get(key)
        if size:
            grown = per_day / 100 * size
            amount = f"{grown / 2**30:.1f} GiB" if grown >= 2**30 else f"{grown / 2**20:.0f} MiB"
        else:
            amount = f"{per_day:.1f} points"
        out = f"; grows by about {amount} per day"
        days = (100 - found[-1][1]) / per_day
        if days <= FULL_WITHIN_DAYS:
            out += f", at this rate it is full in about {max(1, round(days))} days"
        return out


def _growth(points: list[Point], window: int, least: float) -> float | None:
    """Points per second, when a straight line fits and the growth is clear: enough rows over
    a long enough time, more than noise, and no single jump that makes up most of it."""
    if len(points) < FIT_POINTS:
        return None
    span = points[-1][0] - points[0][0]
    if span < window * FIT_SHARE:
        return None
    n = len(points)
    mean_t = sum(p[0] for p in points) / n
    mean_v = sum(p[1] for p in points) / n
    var_t = sum((p[0] - mean_t) ** 2 for p in points)
    var_v = sum((p[1] - mean_v) ** 2 for p in points)
    both = sum((p[0] - mean_t) * (p[1] - mean_v) for p in points)
    if var_t <= 0 or var_v <= 0 or both <= 0:
        return None
    slope = both / var_t
    change = slope * span
    jump = max(abs(b[1] - a[1]) for a, b in zip(points, points[1:], strict=False))
    if both * both / (var_t * var_v) < FIT_R2 or change < least or jump > change / 2:
        return None
    return slope


def _order(key: str) -> tuple[int, str]:
    return (_FIXED.index(key), "") if key in _FIXED else (len(_FIXED), key)


def _name(key: str) -> str:
    kind, _, rest = key.partition(":")
    if kind == "cpu":
        return "processor"
    if kind == "pressure":
        return f"{rest} pressure (share of time waiting)"
    if kind == "temp":
        return f"temperature {rest[:60]}"
    if kind == "gpu":
        which, _, what = rest.rpartition(":")
        return f"gpu {which[:40]} {'temperature' if what == 'temp' else what}"
    return f"{kind} {rest[:60]}".rstrip()


def _unit(key: str) -> str:
    return " C" if key.startswith("temp:") or key.endswith(":temp") else " %"
