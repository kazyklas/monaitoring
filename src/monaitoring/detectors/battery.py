"""The battery of a laptop that is used as a server, from `/sys/class/power_supply`. Only
reads. Part of the power detector (power.py); subjects `Battery` and `Battery wear`.

A missing plug is normal for a laptop that is carried around. So with `battery: auto` there
are messages only once the computer was plugged in for 7 days without a break and without
sleeping. That lasts until it sleeps or is away for 2 hours; not in a power failure that was
told, because an empty battery switches a server off too, and storms come in series. What was
learned is one row in `meta`.

Many files are missing on many computers: a missing or strange value is "not known", never 0.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from ..models import (
    BATTERY,
    BATTERY_WEAR,
    POWER_MARKER,
    Severity,
    Signal,
    SignalStatus,
    one_line,
)
from ..onethread import OneThread
from ..store import Store, is_storage_error

log = logging.getLogger(__name__)

FOLDER = Path("/sys/class/power_supply")
META = "power_battery"
NAME = "laptop"  # in /metrics, and no UPS may be called so
LEARN_S = 7 * 86400.0
UNPLUGGED_S = 300.0  # a shorter pull of the plug is no break and no message
AWAY_S = 7200.0  # nobody looked for longer: a break
SLEPT_S = 10.0
SAVE_S = 900.0  # what only counts time is written this often
WAIT_S = 10.0  # for one look; some laptops take 100 ms for one file
LOW_PERCENT = 10.0
LOW_CLEAR_PERCENT = 15.0  # of a charger that is too weak
LOW_S = 600.0
WORN_PERCENT = 50.0
WORN_CLEAR_PERCENT = 55.0
WORN_FOR_S = 86400.0
MOST_SUPPLIES = 32
_DRAINS = {"power_now", "current_now"}  # with a minus from some drivers while it empties
_OFF_HINT = " If this computer is carried around, set detectors.power.battery: false."


def time_asleep() -> float:
    """How long the computer has slept since it started, in seconds."""
    boottime = getattr(time, "CLOCK_BOOTTIME", None)
    if boottime is None:
        return 0.0
    return time.clock_gettime(boottime) - time.clock_gettime(time.CLOCK_MONOTONIC)


@dataclass(frozen=True)
class Reading:
    found: bool = False  # a battery of the computer itself
    online: bool = False  # a charger says that it gives power
    plugged: bool | None = True  # None: not known
    discharging: bool = False
    charge: float | None = None  # percent
    health: float | None = None  # percent of what it held when new
    stored: float | None = None  # µWh (or µAh) in the battery
    drain: float | None = None  # µW (or µA)
    seconds_left: float | None = None  # as the battery itself says
    ident: str = ""
    model: str = ""


def _text(path: Path) -> str | None:
    try:
        with path.open("rb") as file:
            return file.read(128).decode(errors="replace").strip() or None
    except OSError:
        return None


def _number(path: Path) -> float | None:
    try:
        value = float(_text(path) or "")
    except ValueError:
        return None
    if path.name in _DRAINS:
        value = abs(value)
    return value if 0 <= value < 1e15 else None


def _gives_power_away(supply: Path) -> bool:
    """A USB-C port that powers a device (systemd: device_is_power_sink)."""
    roles = [_text(p) or "" for p in supply.glob("device/typec/*/power_role")]
    return any("[source]" in r for r in roles) and not any("[sink]" in r for r in roles)


def _pairs(batteries: list[Path], top: str, bottom: str) -> tuple[float, float] | None:
    """Both values of every battery, summed; None when one is missing."""
    found = [(_number(b / top), _number(b / bottom)) for b in batteries]
    if any(a is None or b is None for a, b in found):
        return None
    return sum(a for a, _ in found if a), sum(b for _, b in found if b)


def read(folder: Path) -> Reading:
    """Blocks: a few laptops take seconds. Whether it is plugged in is decided as systemd
    does (`on_ac_power`)."""
    try:
        supplies = sorted(folder.iterdir())[:MOST_SUPPLIES]
    except OSError:
        return Reading()
    batteries: list[Path] = []
    online = discharging = unknown = False
    for supply in supplies:
        kind = _text(supply / "type")
        if kind is None or (kind == "USB" and _gives_power_away(supply)):
            continue
        if kind != "Battery":
            online = online or (_number(supply / "online") or 0) > 0
        elif _text(supply / "scope") != "Device" and _text(supply / "present") != "0":
            batteries.append(supply)
            status = _text(supply / "status")
            discharging = discharging or status == "Discharging"
            unknown = unknown or status is None
    plugged = True if online else False if discharging else None if unknown else True
    if not batteries:
        return Reading(online=online, plugged=plugged)

    energy = _pairs(batteries, "energy_now", "energy_full")
    charge = energy or _pairs(batteries, "charge_now", "charge_full")
    if charge and charge[1] > 0:
        percent: float | None = 100 * charge[0] / charge[1]
    else:
        capacities = [c for b in batteries if (c := _number(b / "capacity")) is not None]
        percent = sum(capacities) / len(capacities) if capacities else None
    worn = _pairs(batteries, "energy_full", "energy_full_design") or _pairs(
        batteries, "charge_full", "charge_full_design"
    )
    stored = drain = None
    for now, rate in (("energy_now", "power_now"), ("charge_now", "current_now")):
        if found := _pairs(batteries, now, rate):
            stored, drain = found
            break
    left = _number(batteries[0] / "time_to_empty_now") if len(batteries) == 1 else None
    names = [
        [_text(b / f) or "" for f in ("manufacturer", "model_name", "serial_number")]
        for b in batteries
    ]
    return Reading(
        found=True,
        online=online,
        plugged=plugged,
        discharging=discharging,
        charge=None if percent is None else min(100.0, max(0.0, percent)),
        health=100 * worn[0] / worn[1] if worn and worn[0] > 0 and worn[1] > 0 else None,
        stored=stored,
        drain=drain,
        seconds_left=left if left is not None and left > 0 else None,
        ident=hashlib.sha256(json.dumps(sorted(names)).encode()).hexdigest()[:16],
        model=", ".join(dict.fromkeys(n[1] for n in names if n[1])),
    )


def _about(seconds: float) -> str:
    minutes = max(1, round(seconds / 60))
    if minutes >= 55:
        hours = max(1, round(minutes / 60))
        return f"about {hours} hour{'' if hours == 1 else 's'}"
    if minutes > 15:
        minutes = 5 * round(minutes / 5)
    return f"about {minutes} minute{'' if minutes == 1 else 's'}"


def _day(at: datetime) -> str:
    local = at.astimezone()
    return f"{local.day} {local:%B}"


class Laptop:
    def __init__(
        self,
        always: Literal["auto", True],
        store: Store,
        *,
        boot: str | None,
        redact: Callable[[str], str],
        now: Callable[[], datetime],
        clock: Callable[[], float],
        asleep: Callable[[], float] = time_asleep,
        folder: Path | None = None,
        remember: Callable[[float | None, datetime], None],
        forget: Callable[[], None],
    ) -> None:
        self.always = always is True
        self.store = store
        self.boot = boot
        self.redact = redact
        self.now = now
        self.clock = clock
        self.asleep = asleep
        self.folder = folder or FOLDER
        self.remember = remember
        self.forget = forget
        self.reading: Reading | None = None  # of the last look that found a battery
        self.silent = False  # the files do not answer
        self.checked = False
        self._thread: OneThread[Reading] = OneThread("battery")
        self._drains: deque[float] = deque(maxlen=10)
        self._left: float | None = None  # seconds
        self._last: float | None = None  # the clock of the last look
        self._off_s: float | None = None  # on battery without a break, for so long
        self._off_since: datetime | None = None
        self._good = 0  # looks in a row with the charger
        self._state = self._load()
        self._written = json.dumps(self._state)
        self._written_at: float | None = None

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> dict[str, Any]:
        state: dict[str, Any] = {
            "since": None,  # plugged in since
            "plugged_s": 0.0,  # counted by our own looks
            "armed": False,  # auto: learned that this computer stays plugged in
            "told": False,
            "critical": False,
            "worn_s": 0.0,
            "worn": None,  # since when "Battery wear" is open
            "never": [],  # batteries whose wear a person resolved
            "seen": None,
            "boot": None,
            "asleep": 0.0,
        }
        try:
            stored = json.loads(self.store.meta(META) or "{}")
            for key, value in stored.items():
                if key not in state:
                    continue
                if key in ("since", "seen", "worn"):  # a time, or it is damaged
                    if value is None or datetime.fromisoformat(value).tzinfo is None:
                        continue
                elif key != "boot" and type(value) is not type(state[key]):
                    continue
                state[key] = value
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
        except (ValueError, TypeError, AttributeError, RecursionError):
            pass  # damaged: learned again
        return state

    def _save(self, mono: float) -> None:
        state = self._state
        # Time that only counts up is not worth a write every 30 seconds.
        slow = {"plugged_s", "worn_s", "seen", "asleep"}
        changed = {k: v for k, v in state.items() if k not in slow} != {
            k: v for k, v in json.loads(self._written).items() if k not in slow
        }
        if not changed and self._written_at is not None and mono - self._written_at < SAVE_S:
            return
        text = json.dumps(state)
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # tried again with the next look
        self._written, self._written_at = text, mono

    def _count(self, mono: float, most_apart: float) -> float:
        """The seconds since the last look that count. After a sleep or a long time without a
        look, everything starts again, but what was learned survives a power failure."""
        state, now, asleep = self._state, self.now(), self.asleep()
        since_last = 0.0
        if self._last is not None:
            since_last = mono - self._last
        elif state["seen"]:  # across a restart only the wall clock can say
            since_last = (now - datetime.fromisoformat(state["seen"])).total_seconds()
        slept = asleep - (state["asleep"] if state["boot"] == self.boot else 0.0)
        broken = since_last > AWAY_S or (state["seen"] is not None and slept > SLEPT_S)
        counts = 0.0
        if self._last is not None and since_last <= most_apart and not broken:
            counts = since_last
        if broken:
            state.update(since=None, plugged_s=0.0, armed=state["armed"] and state["told"])
        if broken or since_last > most_apart:
            self._off_s = self._off_since = None
            self._good = 0
            self._drains.clear()
        self._last = mono
        state.update(seen=now.isoformat(), boot=self.boot, asleep=asleep)
        return counts

    # -- signals ----------------------------------------------------------------------------

    def _failing(
        self, subject: str, headline: str, message: str, advice: str, severity: Severity
    ) -> Signal:
        return Signal(
            source="power",
            subject=subject,
            status=SignalStatus.FAILING,
            message=message,  # without numbers, or each look would be a line of the history
            title=one_line(f"{subject}: {headline}", 200),
            severity=severity,
            ts=self.now(),
            retitle=True,
            cause_marker=f"{POWER_MARKER}{subject}" if subject == BATTERY else None,
            details={"what_to_do": advice, "more": advice},
        )

    def _ok(self, subject: str, message: str) -> Signal:
        return Signal(
            source="power",
            subject=subject,
            status=SignalStatus.OK,
            message=message,
            ts=self.now(),
        )

    def _time_left(self, reading: Reading) -> tuple[float | None, bool]:
        """(seconds, sure enough to act on). The drain jumps, so the mean of some looks."""
        if not reading.discharging:
            self._drains.clear()
            return None, False
        if reading.stored is not None and reading.drain:
            self._drains.append(reading.drain)
            left = 3600 * reading.stored * len(self._drains) / sum(self._drains)
            if left < 7 * 86400:
                return left, len(self._drains) >= 3
        return reading.seconds_left, reading.seconds_left is not None

    def _power(self, reading: Reading, counts: float) -> list[Signal]:
        state = self._state
        plugged = reading.plugged
        self._left, sure = self._time_left(reading)
        if plugged is None:
            self._off_s = self._off_since = None
            self._good = 0
            return []
        limit = LOW_CLEAR_PERCENT if state["critical"] and plugged else LOW_PERCENT
        low = (reading.charge is not None and reading.charge <= limit) or (
            sure and self._left is not None and self._left < LOW_S
        )
        critical = low and (reading.discharging or not plugged)
        if plugged:
            self._off_s = self._off_since = None
            self._good += 1
        else:
            self._good = 0
            if self._off_s is None:
                self._off_s, self._off_since = 0.0, self.now()
            else:
                self._off_s += counts
        armed = self.always or state["armed"] or state["told"]
        long = self._off_s is not None and self._off_s >= UNPLUGGED_S

        if armed and (critical or (not plugged and (state["told"] or long))):
            state.update(told=True, plugged_s=0.0, since=None)
            state["critical"] = state["critical"] or critical
            if not plugged and self._off_since is not None:
                self.remember(reading.charge, self._off_since)
            return [self._on_battery(reading, bool(state["critical"]), plugged)]
        if not plugged:
            if long:  # a break, and nothing was learned yet
                state.update(since=None, plugged_s=0.0)
            return []
        if critical:
            return []
        self.forget()
        if state["since"] is None:
            state["since"] = self.now().isoformat()
        state["plugged_s"] += counts
        if state["plugged_s"] >= LEARN_S:
            state["armed"] = True
        if self._good < 2:
            return []
        state.update(told=False, critical=False)
        return [self._ok(BATTERY, "it runs on the charger again")]

    def _on_battery(self, reading: Reading, critical: bool, plugged: bool) -> Signal:
        values = []
        if reading.charge is not None:
            values.append(f"{reading.charge:.0f} % charge")
        if self._left is not None:
            values.append(f"{_about(self._left)} left")
        if not critical:
            what, message = "no power from the charger", "runs on its battery"
            advice = (
                "Is the plug in, does the light of the charger glow, has the power failed? "
                f"One more message comes at {LOW_PERCENT:.0f} %."
            )
        elif plugged:
            what, message = "almost empty although plugged in", "almost empty"
            advice = (
                "The charger is too weak or defective: use the one that came with this computer."
            )
        else:
            what, message = "almost empty", "almost empty"
            advice = "Plug the charger in or shut the computer down now."
        if not self.always:
            advice += _OFF_HINT
        severity = Severity.CRITICAL if critical else Severity.MAJOR
        return self._failing(BATTERY, ", ".join([what, *values]), message, advice, severity)

    def _wear(self, reading: Reading, counts: float) -> list[Signal]:
        state = self._state
        health = reading.health
        if health is None:
            return []
        if health >= WORN_PERCENT:
            state["worn_s"] = 0.0
            if health < WORN_CLEAR_PERCENT:
                return []
            state["worn"] = None
            return [self._ok(BATTERY_WEAR, "the battery holds enough")]
        state["worn_s"] += counts
        if state["worn"]:
            try:
                since = datetime.fromisoformat(state["worn"])
                if self.store.resolved_by_hand(f"power:{BATTERY_WEAR}", since):
                    state["never"] = [*state["never"], reading.ident][-8:]
                    state["worn"] = None
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                return []
        if reading.ident in state["never"]:
            return []
        if not state["worn"]:
            if state["worn_s"] < WORN_FOR_S or not (self.always or state["armed"]):
                return []
            state["worn"] = self.now().isoformat()
        headline = f"it holds only {health:.0f} % of what it held when new"
        advice = (
            "In a power cut it lasts only a short time. Replace the battery, or press Resolve "
            "to hear no more about this one."
        )
        message = "the battery is worn out"
        return [self._failing(BATTERY_WEAR, headline, message, advice, Severity.MINOR)]

    async def look(self, most_apart: float) -> list[Signal]:
        try:
            reading = await self._thread.run(lambda: read(self.folder), WAIT_S)
        except TimeoutError:
            if not self.silent:
                log.warning("the files of the battery do not answer")
            self.silent = True
            return []
        self.silent = False
        self.checked = True
        state = self._state
        if not reading.found:
            self.reading = None
            # A battery that was taken out: only a charger says for sure that all is well.
            if not (state["told"] and reading.online):
                return []
        else:
            self.reading = reading
        mono = self.clock()
        counts = self._count(mono, most_apart)
        out = self._power(reading, counts) + self._wear(reading, counts)
        self._save(mono)
        return out

    # -- what is shown ------------------------------------------------------------------------

    @property
    def told(self) -> bool:
        return bool(self._state["told"])

    @property
    def armed(self) -> bool:
        """Messages are sent."""
        return self.always or bool(self._state["armed"] or self._state["told"])

    @property
    def on_battery(self) -> bool:
        """On a computer that stays plugged in."""
        reading = self.reading
        return not self.silent and self.armed and reading is not None and reading.plugged is False

    def view(self) -> dict[str, Any] | None:
        """The fields of the line on the overview, or None without a battery."""
        reading = self.reading
        if reading is None:
            return None
        battery = None if reading.plugged is None or self.silent else not reading.plugged
        low = reading.charge is not None and reading.charge <= LOW_PERCENT
        critical = not self.silent and reading.discharging and low
        if self.silent:
            said = "no answer"
        elif critical:
            said = "battery almost empty"
        else:
            said = {None: "state not known", True: "on battery", False: "plugged in"}[battery]
        worn = bool(self._state["worn"])
        if worn:
            said += ", worn out"
        return {
            "model": one_line(self.redact(reading.model), 60),
            "state": said,
            "on_battery": battery,
            "alert": worn or (self.armed and bool(battery or critical)),
            "charge": None if self.silent else reading.charge,
            "runtime_s": None if self.silent else self._left,
            "health": reading.health,
        }

    def learning(self) -> str:
        """For "What is watched": whether messages come."""
        if self.always or self.armed:
            return "messages are on"
        at_once = "for messages at once set detectors.power.battery: true"
        since = self._state["since"]
        if since is None:
            return f"messages once it was plugged in for {LEARN_S / 86400:.0f} days; {at_once}"
        start = datetime.fromisoformat(since)
        first = self.now() + timedelta(seconds=max(0, LEARN_S - self._state["plugged_s"]))
        return f"plugged in since {_day(start)}; messages from {_day(first)} on; {at_once}"
