"""Temperatures and fans. A processor that works hard is hot on purpose, so "hot" alone is
never a problem: a false alarm is worse than a missing one here.

What counts (all of it for `for_s` without a gap):

- the processor is at most 5 degrees below its limit while it had little to do;
- it slows itself down: for more than half of the last 10 minutes (Intel counts that), or a
  Raspberry Pi is at 80 degrees. Small computers do this in every long job, so it is told
  once, and then only shown until it was gone for 30 days;
- memory, a drive that `drives.py` does not watch, or a card is at most 5 degrees below the
  limit that the device reports;
- a sensor is at or above the owner's own number (`limits`), which replaces the rules above;
- a fan of `fans` stands still;
- a learned fan stands still although the processor is 5 degrees warmer than the coolest it
  was while the fan turned. Between the two nothing is said: a controller that starts a fan
  higher than it stops it leaves a healthy one standing there, for example after a restart.

A fan is learned after 14 days of watching in which it turned at every look. It is forgotten
when it stops colder than ever before (it may stop on purpose), when its alert is resolved
by hand, and when it was not there for 30 days of watching. A fan that has not turned since
the computer started is not forgotten: worn fans fail at a start, when all is cold.

A problem is over when the value was 5 degrees below the number that counts for `for_s`. A
value that is missing starts nothing and ends nothing. All that is too hot is one incident,
with a fan that stands still in it (a shared cause marker, one subject for each).
"""

from __future__ import annotations

import fnmatch
import json
import logging
import math
import os
import re
import sqlite3
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from ..config import SensorsDetector as SensorsSettings
from ..host import cpu_times
from ..models import FanInfo, SensorInfo, Severity, Signal, SignalStatus, utcnow
from ..sensors import MAX_FANS, Fan, Reading, SensorReader, Temperature
from ..settle import boot_id
from ..store import Store, is_storage_error

log = logging.getLogger(__name__)

SOURCE = "heat"
META = "sensors"
MARKER = "heat"
HOT_SUBJECT = "The computer is too hot"
FAN_SUBJECT = "A fan stands still"
MARGIN_C = 5.0
PROCESSOR_LIMIT_C = 95.0  # when the processor reports none
PI_SLOWS_C = 80.0
# "Little to do": on average less than one processor is busy, or less than a tenth of many,
# and never half of them. A game on 8 of 32 makes them as hot as they may get.
IDLE_CPUS, IDLE_SHARE, IDLE_MOST = 1.0, 0.1, 0.5
THROTTLE_WINDOW_S = 600.0
THROTTLE_ON, THROTTLE_OFF = 0.5, 0.25  # share of the window in which it slowed down
SLOWED = "slowed"
TOLD_AGAIN_S = 30 * 86400
MAX_PROBLEMS = 128
MAX_DOUBLED = 64
LEARN_S = 14 * 86400  # of watching, in which a fan turned at every look
# A stop counts from the second look on, and not before this: after a boot or a wake-up
# some chips say 0 for some seconds, also when the looks are close together.
STOP_S = 30.0
FORGET_S = 30 * 86400  # of watching without the fan
WAIT_S = 86400.0  # for warmth, with a fan that has not turned since the computer started
SAVE_EVERY_S = 600.0


def _processor_warmth(temperatures: list[Temperature]) -> float | None:
    """The hottest the processor is now, without a `Tctl` that is higher on purpose."""
    return max(
        (
            t.celsius
            for t in temperatures
            if t.group == "processor" and not t.aside and t.celsius is not None
        ),
        default=None,
    )


def boot_clock() -> float:
    """Monotonic, and counts the time asleep: a sleep is a gap, not time spent hot."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass
class Problem:
    """An open one, as it is remembered."""

    subject: str
    told: bool = False  # the engine has taken it
    keys: list[str] = field(default_factory=list)  # sensors that must be there to end it
    quiet: bool = False  # only shown: the owner was told not long ago


@dataclass
class Learned:
    """What is known of a fan that nobody named. Times are time that was watched."""

    low: float  # the lowest temperature of the processor at which it turned
    rpm: int
    turned: float = 0.0  # without a stop; of the run before, while it stands still
    learned: bool = False
    stopped: bool = False  # it stopped: the next turn begins a new run
    gone: float = 0.0  # without the fan in the list
    incident: int = 0  # the newest one that told that it stands still
    boot: str = ""  # the newest boot in which it turned


def _finite(value: object) -> float:
    number = float(value)  # type: ignore[arg-type]
    if not math.isfinite(number):
        raise ValueError(value)
    return number


@dataclass
class Check:
    """What this reading says about one possible problem. None: it does not say."""

    subject: str
    hot: bool | None
    cool: bool | None
    hold_s: float
    allowed: bool = True  # a condition that is not counted in the time
    keys: list[str] = field(default_factory=list)
    rank: int = 0  # the lower, the worse
    severity: Severity = Severity.MAJOR
    message: str = ""  # "" when there is nothing true to say now
    sentence: str = ""
    over: float = 0.0  # degrees above the number that counts: the worst of equals first


class SensorsDetector:
    name = "sensors"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: SensorsSettings,
        reader: SensorReader,
        store: Store,
        *,
        watched_drives: Callable[[], set[str] | None] = set,
        close: Callable[[int, str, str, str], None] | None = None,
        clock: Callable[[], float] = boot_clock,
        wall: Callable[[], float] = time.time,
        proc: Path = Path("/proc"),
        cpus: int | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader
        self.store = store
        # Device names of the drives whose health is watched; None: not known yet.
        self.watched_drives = watched_drives
        self.close = close
        self.clock = clock
        self.wall = wall
        self.proc = proc
        self.cpus = cpus or os.cpu_count() or 1
        self.boot = boot_id(proc) or ""
        self.reading: Reading | None = None
        self.sensors: list[SensorInfo] = []
        self.fans: list[FanInfo] = []
        self.remarks: list[str] = []
        self.on: dict[str, Problem] = {}
        self.doubled: set[str] = set()
        self.slowed_at: float | None = None  # when the processor last slowed itself down
        self.known: dict[str, Learned] = {}  # fans that turned, by key
        self.learning = 0  # fans of this computer that are not learned yet
        self._turned_at: dict[str, float] = {}  # the last look at which a fan turned
        self._still: dict[str, tuple[float, float, float | None]] = {}  # since, last, coldest
        self._looked: float | None = None
        self._saved = ""
        self._saved_shape = ""
        self._saved_at = -math.inf
        # (problem, "on" or "off") -> (first reading, newest reading)
        self._since: dict[tuple[str, str], tuple[float, float]] = {}
        self._cpu: deque[tuple[float, float, float]] = deque()  # (when, idle, total)
        self._throttle: deque[tuple[float, dict[str, int]]] = deque()
        self._hung: set[str] = set()
        self._said = False
        self._load()

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read what is known about the temperatures")
            return
        if text is None:
            return
        try:
            data = json.loads(text)
            self.on = {
                str(k): Problem(
                    str(v["subject"]), bool(v["told"]), [str(s) for s in v["keys"]], v["quiet"]
                )
                for k, v in list(data["on"].items())[:MAX_PROBLEMS]
            }
            self.doubled = {str(n) for n in data["doubled"][:MAX_DOUBLED]}
            self.slowed_at = None if data["slowed_at"] is None else float(data["slowed_at"])
            self.known = {
                str(k): Learned(
                    low=_finite(v["low"]),
                    rpm=int(_finite(v["rpm"])),
                    turned=_finite(v["turned"]),
                    learned=bool(v["learned"]),
                    stopped=bool(v["stopped"]),
                    gone=_finite(v["gone"]),
                    incident=int(v["incident"]),
                    boot=str(v["boot"]),
                )
                for k, v in list(data.get("fans", {}).items())[:MAX_FANS]
            }
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("what is known about the temperatures is damaged; starting anew")
            self.on, self.doubled, self.slowed_at, self.known = {}, set(), None, {}
            return
        self._saved = text
        self._saved_shape = self._shape()

    def _shape(self) -> str:
        """What is saved at once when it changes. The rest (the days that were watched, the
        lowest temperature) only grows more certain, and waits up to 10 minutes: a crash
        that loses it costs a later message, never a false one."""
        return json.dumps(
            [
                {k: asdict(p) for k, p in self.on.items()},
                sorted(self.doubled),
                self.slowed_at,
                {k: (f.learned, f.stopped, f.incident, f.boot) for k, f in self.known.items()},
            ],
            sort_keys=True,
        )

    def _save(self) -> None:
        text = json.dumps(
            {
                "on": {k: asdict(p) for k, p in self.on.items()},
                "doubled": sorted(self.doubled)[:MAX_DOUBLED],
                "slowed_at": self.slowed_at,
                "fans": {k: asdict(f) for k, f in self.known.items()},
            },
            sort_keys=True,
        )
        known = self.on or self.doubled or self.slowed_at is not None or self.known
        if text == self._saved or (not self._saved and not known):
            return
        shape, now = self._shape(), self.clock()
        if shape == self._saved_shape and now - self._saved_at < SAVE_EVERY_S:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved, self._saved_shape, self._saved_at = text, shape, now

    def handed_over(self) -> None:
        for problem in self.on.values():
            problem.told = True
        self._save()

    # -- a check ----------------------------------------------------------------------------

    def ignored(self, key: str, short: str = "") -> bool:
        return any(
            fnmatch.fnmatchcase(key, p) or fnmatch.fnmatchcase(short or key, p)
            for p in self.cfg.ignore
        )

    def _named(self, key: str, short: str) -> bool:
        return key in self.cfg.limits or key in self.cfg.fans

    async def check(self) -> list[Signal]:
        reading = self.reading = await self.reader.read(self.doubled, self._named)
        now = self.clock()
        temperatures = [t for t in reading.temperatures if not self.ignored(t.key, t.short)]
        fans = [f for f in reading.fans if not self.ignored(f.key, f.short)]
        watched = self.watched_drives()
        self._say(reading, temperatures, fans)
        idle = self._little_to_do(now)
        throttled = self._throttled(now, reading)
        open_keys = {
            subject: (incident_id, key)
            for incident_id, key, subject in self.store.active_failing_keys(f"{SOURCE}:")
        }
        # Resolved by hand, or closed: forgotten, so that it is told anew if it lasts.
        for name, problem in list(self.on.items()):
            if problem.told and problem.subject not in open_keys:
                del self.on[name]
                kind, _, key = name.partition(":")
                if kind == "turned":
                    self._may_stop(key)
        for key, fan in self.known.items():
            if f"turned:{key}" in self.on and FAN_SUBJECT in open_keys:
                fan.incident = open_keys[FAN_SUBJECT][0]
        if reading.listed:
            self._learn(temperatures, fans, now)
        self._drop_unwanted(temperatures, watched, open_keys)
        self._views(reading, temperatures, fans)
        checks = self._checks(reading, temperatures, fans, watched, idle, throttled, now)
        self._judge(checks, now)
        out = self._signals(checks, open_keys, reading)
        # Saved before the engine has it: a crash in between says it again, never not at all.
        self._save()
        return out

    def _little_to_do(self, now: float) -> bool:
        """Whether the processors hardly worked over the last `for_s`. False: not known."""
        times = cpu_times(self.proc)
        if times is None:
            self._cpu.clear()
            return False
        if self._cpu and now - self._cpu[-1][0] > self._gap_s:
            self._cpu.clear()
        self._cpu.append((now, *times))
        since = self.cfg.for_s - 1  # a check can come a moment early
        while len(self._cpu) > 2 and now - self._cpu[1][0] >= since:
            self._cpu.popleft()
        start = self._cpu[0]
        if len(self._cpu) < 2 or now - start[0] < since or times[1] <= start[2]:
            return False
        busy = 1 - (times[0] - start[1]) / (times[1] - start[2])
        return busy < IDLE_MOST and busy * self.cpus < max(IDLE_CPUS, self.cpus * IDLE_SHARE)

    def _throttled(self, now: float, reading: Reading) -> float | None:
        """The share of the last 10 minutes in which a processor slowed itself down, of the
        package that did it most. None: not counted, or not for 10 minutes yet."""
        found = reading.throttled_ms
        if not found:
            return None  # a single read that did not come is not a gap
        if self._throttle:
            last_at, last = self._throttle[-1]
            # After a gap, or a counter that started again, the old numbers say nothing.
            if now - last_at > self._gap_s or any(found[p] < last.get(p, 0) for p in found):
                self._throttle.clear()
        self._throttle.append((now, found))
        since = THROTTLE_WINDOW_S - 1
        while len(self._throttle) > 2 and now - self._throttle[1][0] >= since:
            self._throttle.popleft()
        old = self._throttle[0]
        if now - old[0] < since:
            return None
        span_ms = (now - old[0]) * 1000
        return max(((found[p] - old[1][p]) / span_ms for p in found if p in old[1]), default=None)

    @property
    def _gap_s(self) -> float:
        return 2 * self.interval_s + 30

    # -- fans that are learned -------------------------------------------------------------

    def _forget(self, key: str) -> None:
        self.known.pop(key, None)
        self._turned_at.pop(key, None)

    def _never_started(self, fan: Learned) -> bool:
        """Of a fan that stands still: it has not turned since the computer started."""
        return bool(self.boot) and fan.boot != self.boot

    def resolved_by_hand(self, incident_id: int) -> None:
        """Also after "Recovered": the fans that this incident was about may stop."""
        for key in [k for k, f in self.known.items() if f.incident == incident_id]:
            self._may_stop(key)
        self._save()

    def _may_stop(self, key: str) -> None:
        """Its problem was closed by hand: learned again from the start. Not when that
        problem was about heat too: then it says "check this fan", not "press Resolve"."""
        fan = self.known.get(key)
        about = self.store.subjects_of(fan.incident) if fan is not None else []
        if all(k != f"{SOURCE}:{HOT_SUBJECT}" for k, _, _ in about):
            self._forget(key)

    def _learn(self, temperatures: list[Temperature], fans: list[Fan], now: float) -> None:
        gap = self._gap_s
        passed = 0.0
        if self._looked is not None and now - self._looked <= gap:
            passed = now - self._looked
        self._looked = now
        self._still = {k: v for k, v in self._still.items() if now - v[1] <= gap}
        warm = _processor_warmth(temperatures)
        # Named fans have their own rule, and ignored ones none.
        for key in list(self.known):
            if key in self.cfg.fans or self.ignored(key, re.sub("@[^/]*", "", key)):
                self._forget(key)
        there = {f.key for f in fans}
        for key, fan in list(self.known.items()):
            fan.gone = 0.0 if key in there else fan.gone + passed
            if fan.gone >= FORGET_S:
                self._forget(key)
        for f in fans:
            if f.key in self.cfg.fans or f.rpm is None:
                continue  # no value is neither turning nor a stop
            known = self.known.get(f.key)
            if f.rpm > 0:
                since, last, coldest = self._still.pop(f.key, (now, now, None))
                if (
                    known is not None
                    and self._never_started(known)
                    and last - since >= STOP_S
                    and coldest is not None
                    and coldest < known.low
                ):
                    self._forget(f.key)  # it waited for warmth, so it may stop
                if warm is not None:
                    self._turns(f.key, f.rpm, warm, now)
                continue
            since, last, coldest = self._still.get(f.key, (now, now, warm))
            if warm is not None:
                coldest = warm if coldest is None else min(coldest, warm)
            self._still[f.key] = since, now, coldest
            if known is None or now - since < STOP_S:
                continue
            known.stopped = True
            self._turned_at.pop(f.key, None)
            if not known.learned:
                self._forget(f.key)
            elif f"turned:{f.key}" not in self.on and coldest is not None and coldest < known.low:
                # A worn fan often fails to start with the computer, which is cold then:
                # wait until it is warm, and see whether it turns.
                if self._never_started(known) and now - since < WAIT_S:
                    continue
                log.info("temperatures: the fan %s may stop when it is cool", f.key)
                self._forget(f.key)

    def _turns(self, key: str, rpm: int, warm: float, now: float) -> None:
        fan = self.known.get(key)
        if fan is None:
            if len(self.known) >= MAX_FANS:  # one that is not there makes room
                gone = [k for k, f in self.known.items() if f.gone and f"turned:{k}" not in self.on]
                if not gone:
                    return
                self._forget(max(gone, key=lambda k: self.known[k].gone))
            fan = self.known[key] = Learned(low=warm, rpm=rpm)
        if fan.stopped:
            fan.stopped, fan.turned = False, 0.0
        last = self._turned_at.get(key)
        if last is not None and now - last <= self._gap_s:
            fan.turned += now - last
        self._turned_at[key] = now
        fan.boot = self.boot
        fan.low = min(fan.low, warm)
        fan.rpm = round(fan.rpm * 0.9 + rpm * 0.1)
        if not fan.learned and fan.turned >= LEARN_S:
            fan.learned = True
            log.info("temperatures: the fan %s always turns, so a stop is told now", key)

    def _rule(self, t: Temperature, raspberry: bool) -> tuple[float, float] | None:
        """(the number that is shown as its limit, from where it counts as too hot)."""
        if (own := self.cfg.limits.get(t.key)) is not None:
            return own, own
        if not t.judged:
            return None
        if t.group == "processor":
            if raspberry:
                return PI_SLOWS_C, PI_SLOWS_C
            limit = t.crit or PROCESSOR_LIMIT_C
            return limit, limit - MARGIN_C
        return None if t.crit is None else (t.crit, t.crit - MARGIN_C)

    def _views(self, reading: Reading, temperatures: list[Temperature], fans: list[Fan]) -> None:
        self.sensors = []
        for t in temperatures:
            rule = self._rule(t, reading.raspberry)
            self.sensors.append(
                SensorInfo(
                    key=t.key,
                    group=t.group,
                    celsius=t.celsius,
                    limit=None if rule is None else rule[0],
                    hot=rule is not None and t.celsius is not None and t.celsius >= rule[1],
                    aside=t.aside,
                )
            )
        self.fans = [
            FanInfo(
                key=f.key,
                rpm=f.rpm,
                always=f.key in self.cfg.fans
                or (f.key in self.known and self.known[f.key].learned),
            )
            for f in fans
        ]
        self.learning = sum(f.key in self.known and not self.known[f.key].learned for f in fans)

    def _watched_by_drives(self, t: Temperature, watched: set[str] | None) -> bool:
        """Its drive has an alert of its own for heat. Not known yet counts as watched."""
        return t.chip == "nvme" and (watched is None or bool(watched.intersection(t.devices)))

    def _checks(
        self,
        reading: Reading,
        temperatures: list[Temperature],
        fans: list[Fan],
        watched: set[str] | None,
        idle: bool,
        throttled: float | None,
        now: float,
    ) -> dict[str, Check]:
        out: dict[str, Check] = {}
        for_s = float(self.cfg.for_s)
        cpus = [
            t
            for t in temperatures
            if t.group == "processor" and t.judged and t.key not in self.cfg.limits
        ]
        still = self._standing(fans, now)
        # "the fan nct6798/fan2, which stands still,": "" when every one turns.
        named = ""
        if len(still) == 1:
            named = f"the fan {still[0]}, which stands still"
        elif still:
            named = f"the fans {', '.join(still[:-1])} and {still[-1]}, which stand still"
        self._processor(out, cpus, reading.raspberry, idle, named)
        self._slows_down(out, cpus, reading.raspberry, throttled, named)
        for t in temperatures:
            own = self.cfg.limits.get(t.key)
            if own is not None:
                out[f"limit:{t.key}"] = self._single(
                    t,
                    own,
                    own,
                    3,
                    f"{t.key} {{}} °C",
                    f"You set a limit of {own:g} °C for this sensor. Check "
                    f"{named + ', and' if named else 'that the fans turn and'} "
                    "that no dust blocks the air.",
                )
            elif (
                t.group != "processor"
                and t.judged
                and t.crit is not None
                and not self._watched_by_drives(t, watched)
            ):
                what = {"memory": "memory module", "drive": "drive"}.get(t.group, t.chip)
                out[f"dev:{t.key}"] = self._single(
                    t,
                    t.crit,
                    t.crit - MARGIN_C,
                    2,
                    f"{what} {{}} °C",
                    f"The limit of {t.key} is {t.crit:.0f} °C. Give it more air: check "
                    f"{named + ',' if named else 'the fans'} and clean out the dust.",
                )
        for entry in self.cfg.fans:
            fan = next((f for f in fans if f.key == entry), None)
            rpm = None if fan is None else fan.rpm
            out[f"fan:{entry}"] = Check(
                FAN_SUBJECT,
                hot=None if rpm is None else rpm == 0,
                cool=None if rpm is None else rpm > 0,
                hold_s=for_s,
                rank=1,
                message=entry if rpm == 0 else "",
                sentence="Check that nothing blocks it, and replace it if it does not turn.",
            )
        warm = _processor_warmth(temperatures)
        learned = {k for k, f in self.known.items() if f.learned}
        opened = {n.partition(":")[2] for n in self.on if n.startswith("turned:")}
        for key in sorted(learned | opened):
            rpm = next((f.rpm for f in fans if f.key == key), None)
            hot = None
            if rpm is not None and rpm > 0:
                hot = False
            elif rpm == 0 and f"turned:{key}" in self.on:
                hot = True  # told: it stays until the fan turns, at any temperature
            elif rpm == 0 and warm is not None:
                # Colder than `low`, `_learn` forgets it. Just above, it may wait to start.
                hot = warm >= self.known[key].low + MARGIN_C
            out[f"turned:{key}"] = Check(
                FAN_SUBJECT,
                hot=hot,
                cool=None if rpm is None else rpm > 0,
                hold_s=max(for_s, STOP_S),  # counted from when it is that warm
                rank=1,
                severity=Severity.MINOR,
                message=key if rpm == 0 else "",
                sentence=self._why(key),
            )
        return out

    def _standing(self, fans: list[Fan], now: float) -> list[str]:
        """The named and learned fans that stand still at this moment."""
        out = []
        for f in fans:
            if f.rpm != 0:
                continue
            since = self._still.get(f.key, (now, now, None))[0]
            known = self.known.get(f.key)
            if (
                f.key in self.cfg.fans
                or f"turned:{f.key}" in self.on
                or (known is not None and known.learned and now - since >= STOP_S)
            ):
                out.append(f.key)
        return out

    def _why(self, key: str) -> str:
        fan = self.known.get(key)
        if fan is None:
            return ""
        turns = f"about {max(10, round(fan.rpm, -1))} turns a minute"
        if fan.turned >= LEARN_S:
            was = f"turned without a stop for {int(fan.turned // 86400)} days ({turns})"
        else:  # it stopped and turned again since it was learned
            was = f"used to turn without a stop ({turns})"
        if self._never_started(fan):
            was += ", but has not turned since the computer started"
        return (
            f"{key} {was}. Check that nothing blocks it, and replace it if it does not turn. "
            "If it may stop, press Resolve."
        )

    def _single(
        self,
        t: Temperature,
        limit: float,
        open_at: float,
        rank: int,
        message: str,
        sentence: str,
    ) -> Check:
        value = t.celsius
        cool = None if value is None else value < open_at - MARGIN_C
        said = f"{value:.0f}" if value is not None else ""
        return Check(
            HOT_SUBJECT,
            hot=None if value is None else value >= open_at,
            cool=cool,
            hold_s=float(self.cfg.for_s),
            keys=[t.key],
            rank=rank,
            message="" if value is None or cool else message.format(said),
            sentence=sentence,
            over=(value or 0) - open_at,
        )

    def _processor(
        self,
        out: dict[str, Check],
        cpus: list[Temperature],
        raspberry: bool,
        idle: bool,
        named: str,
    ) -> None:
        """Too hot although it has little to do: the cooling fails."""
        known = [
            (t.celsius, rule[1], t.key)
            for t in cpus
            if t.celsius is not None and (rule := self._rule(t, raspberry)) is not None
        ]
        if not known:
            return
        hot = [key for c, open_at, key in known if c >= open_at]
        old = self.on.get("processor")
        there = {key for _, _, key in known}
        # Cool only when every sensor that was too hot is there to say so.
        cool: bool | None = all(c < open_at - MARGIN_C for c, open_at, _ in known)
        if cool and old is not None and not there.issuperset(old.keys):
            cool = None
        why = "The computer has little to do, so its cooling seems to fail. " if idle else ""
        out["processor"] = Check(
            HOT_SUBJECT,
            hot=bool(hot),
            cool=cool,
            hold_s=float(self.cfg.for_s),
            allowed=idle,
            keys=hot,
            rank=0,
            message="" if cool else f"processor {max(c for c, _, _ in known):.0f} °C",
            sentence=f"{why}Check {named + ',' if named else 'that the fan turns,'} "
            "and clean out the dust.",
            over=max(c - open_at for c, open_at, _ in known),
        )

    def _slows_down(
        self,
        out: dict[str, Check],
        cpus: list[Temperature],
        raspberry: bool,
        throttled: float | None,
        named: str,
    ) -> None:
        """The processor slows itself down because of the heat, whatever it does."""
        hottest = max((t.celsius for t in cpus if t.celsius is not None), default=None)
        if raspberry and hottest is not None:
            hot, cool = hottest >= PI_SLOWS_C, hottest < PI_SLOWS_C - MARGIN_C
            hold_s, true_now = float(self.cfg.for_s), hot
            why = (
                f"A Raspberry Pi does so from {PI_SLOWS_C:.0f} °C. Give it more air, a heat sink "
                "or a fan."
            )
            if named:
                why += f" Check {named}."
        elif throttled is not None:
            hot, cool = throttled > THROTTLE_ON, throttled < THROTTLE_OFF
            hold_s, true_now = 0.0, not cool  # the 10 minutes are the time
            why = (
                "It did so for more than half of the last 10 minutes. Some laptops and small "
                "computers do this in every long job. If yours did not do it before, check "
                f"{named + ',' if named else 'that the fan turns,'} and clean out the dust."
            )
        else:
            return
        said = "" if hottest is None else f" ({hottest:.0f} °C)"
        out[SLOWED] = Check(
            HOT_SUBJECT,
            hot=hot,
            cool=cool,
            hold_s=hold_s,
            rank=5,
            severity=Severity.MINOR,
            message=f"processor slows itself down{said}" if true_now else "",
            sentence=why,
        )

    def _held(self, name: str, way: str, now: float, hold_s: float) -> bool:
        """Whether this has been said at every reading for `hold_s`, without a gap."""
        since, last = self._since.get((name, way), (now, now))
        if now - last > self._gap_s:
            since = now
        self._since[name, way] = since, now
        return now - since >= hold_s

    def _judge(self, checks: dict[str, Check], now: float) -> None:
        self._since = {k: v for k, v in self._since.items() if k[0] in checks}
        for name, check in checks.items():
            problem = self.on.get(name)
            if problem is None:
                self._since.pop((name, "off"), None)
                if check.hot is False:
                    self._since.pop((name, "on"), None)
                elif check.hot and self._held(name, "on", now, check.hold_s) and check.allowed:
                    if len(self.on) < MAX_PROBLEMS:
                        self.on[name] = Problem(
                            check.subject,
                            keys=check.keys[:MAX_DOUBLED],
                            quiet=name == SLOWED and self._slowed_lately(),
                        )
                        del self._since[name, "on"]
                continue
            if check.hot:  # a sensor that joins must also be there to end it
                problem.keys = sorted({*problem.keys, *check.keys})[:MAX_DOUBLED]
            if check.cool is False:
                self._since.pop((name, "off"), None)
            elif check.cool and self._held(name, "off", now, float(self.cfg.for_s)):
                if name == SLOWED:
                    self.slowed_at = self.wall()  # the 30 days start when it ends
                del self.on[name]
                del self._since[name, "off"]

    def _slowed_lately(self) -> bool:
        now, before = self.wall(), self.slowed_at
        self.slowed_at = now
        return before is not None and abs(now - before) < TOLD_AGAIN_S

    def _drop_unwanted(
        self,
        temperatures: list[Temperature],
        watched: set[str] | None,
        open_keys: dict[str, tuple[int, str]],
    ) -> None:
        """What the config does not ask for any more, or another check watches now, ends
        without "recovered". A sensor that is only missing stays, and a learned fan for 30
        days."""
        for key in self.cfg.fans:  # named now: the same alert goes on under the other rule
            if (problem := self.on.pop(f"turned:{key}", None)) is not None:
                self.on[f"fan:{key}"] = problem
        gone = []
        for name, problem in self.on.items():
            kind, _, key = name.partition(":")
            why = ""
            if kind in ("limit", "dev") and self.ignored(key):
                why = "the sensor is ignored by the config"
            elif kind == "limit" and key not in self.cfg.limits:
                why = "its limit was taken out of the config"
            elif kind == "fan" and (key not in self.cfg.fans or self.ignored(key)):
                why = "the fan was taken out of the config"
            elif kind == "turned" and self.ignored(key, re.sub("@[^/]*", "", key)):
                why = "the fan is ignored by the config"
            elif kind == "turned" and key not in self.known:
                why = "the fan has not been there for 30 days"
            elif kind == "dev" and key in self.cfg.limits:
                why = "it has a limit in the config now"
            elif kind == "dev" and watched is not None:
                t = next((t for t in temperatures if t.key == key), None)
                if t is not None and self._watched_by_drives(t, watched):
                    why = "the check of the drives watches it"
            if why:
                gone.append((name, problem.subject, why))
        for name, subject, why in gone:
            del self.on[name]
            still = any(p.subject == subject for p in self.on.values())
            if not still and subject in open_keys and self.close is not None:
                incident_id, key = open_keys.pop(subject)
                self.close(incident_id, key, subject, why)

    def _signals(
        self, checks: dict[str, Check], open_keys: dict[str, tuple[int, str]], reading: Reading
    ) -> list[Signal]:
        said = sorted(
            (
                replace(c, severity=Severity.INFO) if self.on[n].quiet else c
                for n, c in checks.items()
                if n in self.on and c.message
            ),
            key=lambda c: (-c.severity.rank, c.rank, -c.over),
        )
        now = utcnow()
        out = []
        for subject in (HOT_SUBJECT, FAN_SUBJECT):
            mine = [c for c in said if c.subject == subject]
            if mine:
                worst = mine[0]
                message = worst.message
                if subject == FAN_SUBJECT and len(mine) > 1:
                    message += f" and {len(mine) - 1} more"
                also = ", ".join(
                    f"fan {c.message} stands still" if c.subject == FAN_SUBJECT else c.message
                    for c in said
                    if c is not worst and not (c.subject == FAN_SUBJECT and subject == HOT_SUBJECT)
                )
                more = worst.sentence + (f" Also: {also}." if also else "")
                signal = Signal(
                    source=SOURCE,
                    subject=subject,
                    status=SignalStatus.FAILING,
                    message=message,
                    severity=worst.severity,
                    ts=now,
                    cause_marker=MARKER,
                    retitle=True,
                    details={"what_to_do": worst.sentence, "more": more},
                )
                # Heat beside a fan that was told already is news, and names the incident.
                signal.worse = (
                    subject == HOT_SUBJECT
                    and worst.severity is Severity.MAJOR
                    and HOT_SUBJECT not in open_keys
                    and FAN_SUBJECT in open_keys
                )
                out.append(signal)
            elif (
                reading.listed
                and subject in open_keys
                and not any(p.subject == subject for p in self.on.values())
            ):
                ok = "temperatures are fine" if subject == HOT_SUBJECT else "the fan turns"
                out.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.OK,
                        message=ok,
                        ts=now,
                    )
                )
        return out

    # -- what is said ------------------------------------------------------------------------

    def _say(self, reading: Reading, temperatures: list[Temperature], fans: list[Fan]) -> None:
        if hung := set(reading.hung) - self._hung:
            log.warning("temperatures: %s does not answer", ", ".join(sorted(hung)))
        self._hung = set(reading.hung)
        keys = {t.key for t in temperatures}
        fan_keys = {f.key: f for f in fans}
        self.remarks = [
            f"detectors.sensors.limits names {key}, which this computer does not show."
            for key in self.cfg.limits
            if key not in keys and not self.ignored(key)
        ]
        for entry in self.cfg.fans:
            if (fan := fan_keys.get(entry)) is None:
                self.remarks.append(
                    f"detectors.sensors.fans names {entry}, which this computer does not show."
                )
            elif fan.rpm is None:
                self.remarks.append(f"The fan {entry} cannot be read, so it is not watched now.")
        if not self._said and reading.listed:
            self._said = True
            for remark in self.remarks:
                log.warning("temperatures: %s", remark)
            if reading.units:
                log.info(
                    "temperatures: watching %d sensor(s) and %d fan(s)",
                    len(temperatures),
                    len(fans),
                )
