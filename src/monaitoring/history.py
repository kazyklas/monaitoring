"""A short history of the values of the computer: memory, processor, disks, temperatures.

Nothing is read twice: `Monitor.vitals_forever` hands every reading to `History.add`, which
keeps the running minute in memory. A finished minute is one transaction. `tidy` adds the
minutes up to 10 minutes and those to hours, from the rows in the database (so a restart
loses nothing but the running minute), and deletes what is too old. It works in small steps,
so that a database that was not opened for weeks does not stop the program.

Beside them the memory of the biggest services and containers (`ServiceMemory`), in MiB,
read once a minute, and the rule that says which one grew (`History.who_grew`).

This is not a store for metrics: at most 60 values of the computer and 40 of services, a year
at the most, no queries of its own. It is here to explain problems.
"""

from __future__ import annotations

import asyncio
import logging
import math
import re
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from pydantic import BaseModel

from .config import HistoryConfig
from .containers import Engines
from .detectors import container_memory
from .host import Vitals
from .models import (
    PUBLIC_NAME_SOURCE,
    USER_CONTAINER_SOURCE,
    USER_UNIT_SOURCE,
    SignalRecord,
)
from .oomkills import NO_MEMORY_LEFT
from .store import SampleJob, Store, is_storage_error
from .usage import CGROUP_ROOT, Owner, container_names, in_thread, label, read_memory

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
# A problem of one of these is about the network: in `about`, "net:" stands for its traffic.
NETWORK_SOURCES = ("probe", "dns", "network", PUBLIC_NAME_SOURCE)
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

# The memory of services and containers. All sizes in MiB.
MIB = 2**20
KEEP_BIGGEST = 10  # of each minute
STAY_BIGGEST = 15  # one that was kept a minute ago stays while it is among these
KEEP_LEAST = 32.0
MOST_MEMORY_KEYS = 40  # in the table
KEPT_AFTER_RESTART_S = 300
ASK_NAMES_S = 300  # the container engines are asked for names at most this often
MEMORY_READ_S = 2.0  # waited for the control groups, and for the names
GREW_FACTOR = 1.5
GREW_MIB = 200.0
AGO = (HOUR, DAY, 7 * DAY)
MOST_GROWN = 3
# Each start of one of these has a new name (`systemd-run`).
_ONE_TIME = re.compile(r"run-(u\d+|r[0-9a-f]+|p\d+-i\d+)\.service")
_UNIT_SOURCES = ("systemd", "systemd-restart", USER_UNIT_SOURCE)
_CONTAINER_SOURCES = ("container", USER_CONTAINER_SOURCE)
_UNNAMED = re.compile(r"[0-9a-f]{12}")  # a container of which only the id is known
_TEMPORARY = re.compile(r"[0-9a-f]{12}_(.+)")  # Compose, while it makes a container again


class Grown(NamedTuple):
    key: str
    now: float
    ago: int = 0  # seconds; 0: it did not grow
    before: float | None = None  # None with `ago`: it was not among the biggest then
    most: float = 0  # then: the most that it can have had

    @property
    def then(self) -> str:
        """What is known of the time `ago`, as words in front of "an hour ago"."""
        if self.before is not None:
            return amount(self.before)
        if self.most <= KEEP_LEAST:  # not even ten were kept: it was too small
            return f"less than {amount(KEEP_LEAST)}"
        return f"not among the {KEEP_BIGGEST} biggest"


def memory_key(kind: str, name: str) -> str | None:
    """The key of a service or container, with the name that incidents use. None: not kept."""
    if kind == "container":
        if _UNNAMED.fullmatch(name):
            return None
        if found := _TEMPORARY.fullmatch(name):
            name = found[1]
    elif kind != "service" or _ONE_TIME.fullmatch(name.partition(" (user ")[0]):
        return None
    key = f"{kind}:{name}:memory"
    # A name that is cut off would lose ":memory", one that is not text cannot be stored.
    return key if len(key) <= MOST_NAME and name.isprintable() else None


def is_memory_key(key: str) -> bool:
    return key.startswith(("service:", "container:")) and key.endswith(":memory")


def amount(mib: float) -> str:
    return f"{mib / 1024:.1f} GiB" if mib >= 1024 else f"{mib:.0f} MiB"


def choose(found: Mapping[str, float], kept: set[str]) -> dict[str, float]:
    """Which of a minute are written: the biggest, and those of the minute before that are
    still near them. Else the tenth and the eleventh take turns and both lines have holes."""
    ranked = sorted((k for k in found if found[k] >= KEEP_LEAST), key=lambda k: (-found[k], k))
    return {
        k: found[k]
        for n, k in enumerate(ranked)
        if n < KEEP_BIGGEST or (n < STAY_BIGGEST and k in kept)
    }


def memory_about(signals: Sequence[SignalRecord]) -> list[str] | None:
    """Whose memory to show for a problem. None: nobody's. An empty list: the problem is
    about the memory of the computer, so the ones that grew matter. Else the keys of these
    services and containers only: those that ran out of their own, or in a problem that is
    not about memory those that it is about (a crash again and again can be a leak). Websites
    are not guessed from."""
    ran_out: dict[str, None] = {}
    others: dict[str, None] = {}
    about = False
    for s in signals:
        if s.source == "memory" or (s.source == "pressure" and s.subject in ("memory", "swap")):
            return []
        if s.source == "oom":
            about = True
            of, kind = s.details.get("of"), s.details.get("of_kind")
            # Without memory left in the computer, the one that was killed need not be the
            # one that took it.
            if not of or NO_MEMORY_LEFT in s.message:
                return []
            if key := memory_key(str(kind), str(of)):
                ran_out[key] = None
        elif s.source in _CONTAINER_SOURCES:
            full = s.message.startswith(container_memory.SAID)
            full = full or container_memory.OUT_OF_MEMORY in s.message
            about = about or full
            if key := memory_key("container", s.subject):
                (ran_out if full else others)[key] = None
        elif s.source in _UNIT_SOURCES and (key := memory_key("service", s.subject)):
            others[key] = None
    if about:
        return list(ran_out)[:MOST_GROWN]
    return list(others)[:MOST_GROWN] or None


class ServiceMemory:
    """Reads the memory of the services and containers, once a minute."""

    def __init__(
        self,
        history: History,
        containers: Engines | None = None,
        root: Path = CGROUP_ROOT,
        *,
        read: Callable[[], list[tuple[Owner, int]]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.history = history
        self.containers = containers
        self.clock = clock
        self._read = read or (lambda: read_memory(root))
        self._reading: asyncio.Future[list[tuple[Owner, int]]] | None = None
        self._names: dict[str, str] = {}
        self._asked = -math.inf
        self._kept_read = False

    async def rows(self, minute: int) -> list[tuple[str, int, int]]:
        """The rows of the minute that just ended. Empty when nothing can be read in time;
        there is never a second reading while one hangs."""
        if self._reading is not None and not self._reading.done():
            return []
        self._reading = in_thread(self._read, "service memory")
        try:
            found = await asyncio.wait_for(asyncio.shield(self._reading), MEMORY_READ_S)
        except TimeoutError:
            return []
        await self._ask_names(found)
        values: dict[str, float] = {}
        for owner, size in found:
            if owner.kind == "container":
                name = self._names.get(owner.unit)
            else:
                name = label(owner, {})[1]
            if name and (key := memory_key(owner.kind, name)):
                values[key] = max(size / MIB, values.get(key, 0))  # two engines, one name
        if not self._kept_read:
            self.history.memory_kept |= await asyncio.to_thread(self.history.recent_memory, minute)
            self._kept_read = True
        chosen = choose(values, self.history.memory_kept)
        self.history.memory_kept = set(chosen)
        return [(k, round(10 * v), round(10 * v)) for k, v in chosen.items()]

    async def _ask_names(self, found: list[tuple[Owner, int]]) -> None:
        unknown = any(
            o.kind == "container" and o.unit not in self._names and size >= KEEP_LEAST * MIB
            for o, size in found[:STAY_BIGGEST]
        )
        if not unknown or self.clock() - self._asked < ASK_NAMES_S:
            return
        self._asked = self.clock()
        with suppress(TimeoutError):
            async with asyncio.timeout(MEMORY_READ_S):
                if names := await container_names(self.containers):
                    self._names = names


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
    if v.net is not None:
        found.append((f"net:{v.net.interface}:rx", v.net.rx_mbit))
        found.append((f"net:{v.net.interface}:tx", v.net.tx_mbit))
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
        self.memory_kept: set[str] = set()  # services and containers of the last minute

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
            keys, gone = self._too_many(keys)
            jobs += [SampleJob(k, step, -(2**62), 2**62) for k in gone for step in STEPS]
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

    def _too_many(self, keys: list[str]) -> tuple[list[str], list[str]]:
        """(the keys that stay, the services that were not seen for the longest)."""
        services = [k for k in keys if is_memory_key(k)]
        if len(services) <= MOST_MEMORY_KEYS:
            return keys, []
        kept = self.memory_kept
        services.sort(key=lambda k: (k in kept, max(self.store.newest_sample(k, s) for s in STEPS)))
        gone = services[: len(services) - MOST_MEMORY_KEYS]
        return [k for k in keys if k not in set(gone)], gone

    # -- which service grew ----------------------------------------------------------------

    def recent_memory(self, minute: int) -> set[str]:
        """The services with a row from just before: kept a minute ago, before a restart."""
        try:
            return {
                k
                for k in self.store.sample_keys()
                if is_memory_key(k)
                and self.store.newest_sample(k, MINUTE) >= minute - KEPT_AFTER_RESTART_S
            }
        except Exception as exc:
            if not is_storage_error(exc):
                raise
            return set()

    def _value_at(self, key: str, at: int) -> float | None:
        """The value of the newest rows that were complete at `at`, the finest that are left."""
        for step in STEPS:
            last = at - step
            found = self.store.sample_before(key, step, last - max(300, step), last)
            if found is not None:
                return found / 10
        return None

    def who_grew(
        self,
        at: int,
        current: Mapping[str, float] | None = None,
        keys: Sequence[str] | None = None,
    ) -> list[Grown]:
        """Services and containers at `at` (or with the values of `current`): first those that
        grew, the most first, then the biggest. It grew when it is at least half bigger than 1
        hour, 1 day or 7 days before, and by 200 MiB; the shortest of the times counts.

        One without a row 1 hour or 1 day before was not among the 10 biggest then, if others
        of its kind have one (else nothing was recorded of them). It then had at most as much
        as the tenth, or less than 32 MiB when there were not ten: only that growth counts."""
        if not self.config.enabled:
            return []
        every = [k for k in self.store.sample_keys() if is_memory_key(k)]
        written: dict[int, dict[str, float]] = {}  # ago -> what has a row that long before

        def then(ago: int) -> dict[str, float]:
            if ago not in written:
                found = ((k, self._value_at(k, at - ago)) for k in every)
                written[ago] = {k: v for k, v in found if v is not None}
            return written[ago]

        if current is None:
            current = {}
            for key in keys if keys is not None else every:
                if is_memory_key(key) and (value := self._value_at(key, at)) is not None:
                    current[key] = value
        out: list[Grown] = []
        for key, value in current.items():
            grown = Grown(key, value)
            kind = key.partition(":")[0] + ":"
            for ago in AGO if value >= GREW_MIB else ():
                before = self._value_at(key, at - ago)
                most = before
                if before is None:
                    # Not for a week: what was installed this week would be told for days.
                    others = then(ago) if ago <= DAY else {}
                    if not any(k.startswith(kind) for k in others):
                        continue
                    biggest = sorted(others.values(), reverse=True)
                    full = len(biggest) >= KEEP_BIGGEST
                    most = biggest[KEEP_BIGGEST - 1] if full else KEEP_LEAST
                if most is not None and value >= GREW_FACTOR * most and value - most >= GREW_MIB:
                    grown = Grown(key, value, ago, before, most)
                    break
            out.append(grown)
        out.sort(key=lambda g: (not g.ago, -(g.now - g.most), g.key))
        return out

    def memory_of(self, began: datetime, signals: Sequence[SignalRecord]) -> list[str]:
        """The keys that the page and the AI show for a problem, at most three."""
        own = memory_about(signals)
        if own is None:
            return []
        found = self.who_grew(int(began.timestamp()), keys=own or None)
        return [g.key for g in found[:MOST_GROWN]]

    def has_memory(self, keys: Sequence[str | None]) -> str | None:
        """The first of the keys that has rows."""
        if not self.config.enabled:
            return None
        for key in keys:
            if key and any(self.store.newest_sample(key, s) for s in STEPS):
                return key
        return None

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
        # Without keys no services: the overview asks for all every 5 minutes.
        every = (k for k in self.store.sample_keys() if not is_memory_key(k))
        for key in keys if keys else sorted(every, key=_order):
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
        memory: Sequence[str] = (),
    ) -> str:
        """How the values went until the problem began, below 1,000 characters. `about`:
        keys of the disks and sensors the incident is about; `words`: its messages, in which
        sensors are looked for; `memory`: the services and containers to tell of (`memory_of`).
        Empty with less than an hour of values."""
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
        kept = sorted((k for k in self.store.sample_keys() if not is_memory_key(k)), key=_order)
        text = "\n".join(words)
        cards, network = "gpu:" in about, "net:" in about
        mine = [
            k
            for k in kept
            if k in about
            or (cards and k.startswith("gpu:"))
            or (network and k.startswith("net:"))
            or (PROCESSOR_SENSORS in about and k in self.processor)
            or (k.startswith("temp:") and k[5:] in text)
        ]

        grew = {g.key: g for g in self.who_grew(at, keys=memory)}

        def line(key: str, unit: str, *, note: str = "") -> str:
            of_service = is_memory_key(key)

            def said_as(value: float) -> str:
                if of_service:
                    return amount(value)
                return f"{value:.1f}{unit}" if key.startswith("net:") else f"{value:.0f}{unit}"

            near_step, near = rows(key, 2 * HOUR)
            day_step, day = rows(key, DAY + HOUR)
            if of_service:
                # A minute is read at its end: the one in which it began can hold what came
                # after, such as the small service that was started again.
                near = [p for p in near if p[0] + near_step <= at]
                day = [p for p in day if p[0] + day_step <= at]
            said = []
            g = grew.get(key)
            if g and g.before is not None and g.ago > DAY:
                said.append(f"{said_as(g.before)} 7 d ago")
            for when, ago, found, step_s in (
                ("24 h ago", DAY, day, day_step),
                ("1 h ago", HOUR, near, near_step),
                ("now", 0, near, near_step),
            ):
                if g and g.ago == ago > 0 and g.before is None:
                    # Also with a row a few minutes later: that is not the value of then.
                    said.append(f"{g.then} {when}")
                    continue
                slack = max(900, step_s)
                close = [p for p in found if abs(p[0] - (at - ago)) <= slack]
                if ago == 0:
                    close = close[-1:]
                if close:
                    best = min(close, key=lambda p: abs(p[0] - (at - ago)))
                    said.append(f"{said_as(best[1])} {when}")
            if not said or not said[-1].endswith("now"):
                return ""
            high = max(p[2] for p in (*day, *near))
            out = f"{_name(key)}: {', '.join(said)} (highest {said_as(high)})"
            if of_service:
                window = [p for p in rows(key, MEMORY_WINDOW_S)[1] if p[0] < at - MINUTE]
                if slope := _growth(window, MEMORY_WINDOW_S, GREW_MIB):
                    out += f"; grows by about {amount(slope * HOUR)} per hour"
            elif key == "memory":
                _, window = rows(key, MEMORY_WINDOW_S)
                if slope := _growth(window, MEMORY_WINDOW_S, MEMORY_LEAST):
                    out += f"; grows by about {slope * HOUR:.1f} points per hour"
            elif key.startswith("disk:"):
                out += self._disk_growth(key, rows(key, DISK_WINDOW_S)[1])
            return out + note

        lines = [line("memory", " %")]
        lines += [line(k, "") for k in memory[:MOST_GROWN]]
        lines.append(line("cpu", " %"))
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
    if is_memory_key(key):
        return (len(_FIXED) + 1, key)
    return (_FIXED.index(key), "") if key in _FIXED else (len(_FIXED), key)


def _name(key: str) -> str:
    kind, _, rest = key.partition(":")
    if is_memory_key(key):
        return f"{kind} {rest.removesuffix(':memory').removesuffix('.service')[:60]}"
    if kind == "cpu":
        return "processor"
    if kind == "net":
        name, _, way = rest.rpartition(":")
        return f"network {name[:40]} {'received' if way == 'rx' else 'sent'}"
    if kind == "pressure":
        return f"{rest} pressure (share of time waiting)"
    if kind == "temp":
        return f"temperature {rest[:60]}"
    if kind == "gpu":
        which, _, what = rest.rpartition(":")
        return f"gpu {which[:40]} {'temperature' if what == 'temp' else what}"
    return f"{kind} {rest[:60]}".rstrip()


def _unit(key: str) -> str:
    if key.startswith("net:"):
        return " Mbit/s"
    return " C" if key.startswith("temp:") or key.endswith(":temp") else " %"
