"""Graphics cards: heat, fans, slowing down, full memory, and for NVIDIA cards that stop
working and the driver's messages.

A detector of its own, so that nothing else waits for a driver that hangs. It has no config
section: it follows `detectors.resources.enabled` and `gpu_temp_c`.

Each card has one incident; the worst problem gives its title. A problem is over when a
reading says so: a value that is not known changes nothing. Which problems are open is kept
in the database, so that a restart does not end them.

An NVIDIA card that answered once is remembered in the database. From then on, 3 checks in a row
without it are an incident that says what to do. A card that was never seen is never
reported as broken: many computers have an NVIDIA card that nobody set up.

The driver reports errors as `NVRM: Xid` lines in the kernel's log. They go to the incident of
the card at that address. They are events, so nothing says "ok" for 30 min, and the engine
closes their incident quietly (`Engine.ttl_keys`).

AMD and Intel cards are not remembered: one that is gone is not shown any more, and an open
incident of it is closed quietly.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from functools import partial

from ..config import ResourcesDetector as ResourcesSettings
from ..gpu import LOST, GpuReader, GpuState, identity, parse_xid, short_address, words
from ..host import Journal, in_image
from ..models import GpuInfo, Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from ..usage import program_name
from .held import Held
from .journalwatch import LogPosition, LogRead, logged_at

log = logging.getLogger(__name__)

SOURCE = "gpu"
META = "gpu_cards"
FAILS_TO_OPEN = 3  # checks in a row
XID_TTL_S = 1800
# A little longer than the engine needs to close the incident, so that no "ok" comes first.
XID_QUIET_S = XID_TTL_S + 120
GONE_TTL_S = 86400
GONE_KEPT_S = GONE_TTL_S + 300
MAX_CARDS = 16
MAX_EVENTS = 32  # addresses or cards with a fresh Xid, and old names
# The problems of a card, the worst first: the first one that is true gives the title.
FAN, HOT, POWER, SLOW, MEMORY = "fan", "hot", "power", "slow", "memory"
PROBLEMS = (FAN, HOT, POWER, SLOW, MEMORY)
MAJOR_PROBLEMS = (FAN, HOT)
HOLD_S = {POWER: 300.0, SLOW: 300.0, MEMORY: 300.0}  # at every reading for this long
HOLD_READINGS = {FAN: 2}
HOT_FOR_S = 120.0  # over the limit at every reading for this long
HOT_CLEAR_C = 5  # this far below the limit ends it at once, else 10 min below it
FAN_TEMP_C = 80  # above it, a fan that stands still is broken
GONE_READINGS = 3  # without an AMD or Intel card before its incident is closed
MAX_ALERTS = 2 * MAX_CARDS
CAUSE = "gpu-driver"  # one failure of the driver is one incident, however many cards
XID_GREP = r"NVRM: Xid \("

MAJOR_XIDS = frozenset({48, 62, 63, 64, 74, 79, 94, 95, 119, 120})
PROGRAM_XIDS = frozenset({13, 31, 43, 45})
MEMORY_XIDS = frozenset({48, 63, 64, 94, 95})
# After these nvidia-smi fails for the other cards too: one incident, not two.
DRIVER_XIDS = frozenset({79, 119, 120})

_NAME = re.compile(r"\bname=([^,]*)")


@dataclass
class Alerts:
    """The open problems of one card."""

    subject: str
    on: list[str]


@dataclass
class Card:
    """A card that answered at some time."""

    id: str
    model: str
    bus: str | None
    boot: str | None  # of the computer, when it last answered
    subject: str = ""  # the name its incidents have
    down: bool = False  # reported as failing
    told: str = ""  # when "no longer in this computer" was reported


def xid_words(number: int) -> str:
    if number == 79:
        return f"{LOST[0]}: {LOST[1]}"
    if number in MEMORY_XIDS:
        return "a memory error of the card: if it comes back, have the card checked or replaced"
    if number in PROGRAM_XIDS:
        return "usually a fault of the program that used the card: look at that program"
    if number in MAJOR_XIDS:
        return "restart the computer, and if it comes back, look up the number in NVIDIA's list"
    return "look up the number in NVIDIA's list to see what it means"


class GpuDetector:
    name = "gpu"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: ResourcesSettings,
        reader: GpuReader,
        store: Store,
        *,
        ttl_keys: dict[str, int] | None = None,
        journal: Journal | None = None,
        redact: Callable[[str], str] = str,
        boot: str | None = None,
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader
        self.store = store
        self.ttl_keys = {} if ttl_keys is None else ttl_keys
        self.journal = journal
        self.redact = redact
        self.boot = boot
        self.position = position
        self._health = [] if health is None else health
        self._log = LogRead("graphics driver messages", cfg.interval_s)
        if position is not None and journal is not None and journal.available:
            position.follow(self._log, utcnow())
        self.cards: dict[str, Card] = {}
        self._xids: dict[str, datetime] = {}  # subject -> its newest Xid
        self._retired: list[str] = []  # names that no card has any more
        self._alerts: dict[str, Alerts] = {}  # identity -> its open problems
        self._saved = ""
        self._load()
        self._fails: dict[str, int] = {}
        # (identity, problem) -> (first reading, newest reading, readings): not held long yet
        self._pending: dict[tuple[str, str], tuple[float, float, int]] = {}
        self._heat: dict[str, Held] = {}  # identity -> what the last temperatures said
        self._missing: dict[str, int] = {}  # identity -> readings without this card
        self._serial = 0
        self._mine: set[str] = set()  # the keys of `ttl_keys` that are ours
        self._pending_told: list[str] = []
        self._said = False
        self.state: GpuState | None = None  # of the last check
        self.problems: dict[str, tuple[str, str]] = {}  # subject -> (what, what to do)
        self._expiries(utcnow())

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which graphics cards were seen")
            return
        if text is None:
            return
        try:
            data = json.loads(text)
            cards = [Card(**c) for c in data["cards"]][:MAX_CARDS]
            xids = {str(k): datetime.fromisoformat(v) for k, v in data["xids"].items()}
            retired = [str(s) for s in data["retired"]][-MAX_EVENTS:]
            alerts = {
                str(k): Alerts(str(v["subject"]), [p for p in v["on"] if p in PROBLEMS])
                for k, v in list(data.get("alerts", {}).items())[:MAX_ALERTS]
            }
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("the list of graphics cards in the database is damaged; starting anew")
            return
        self.cards = {c.id: c for c in cards}
        self._xids, self._retired, self._saved = xids, retired, text
        self._alerts = alerts
        self.reader.remember({c.id: c.model for c in cards})

    def _save(self) -> None:
        text = json.dumps(
            {
                "cards": [asdict(c) for c in self.cards.values()],
                "xids": {k: v.isoformat() for k, v in self._xids.items()},
                "retired": self._retired,
                "alerts": {k: asdict(a) for k, a in self._alerts.items()},
            }
        )
        nothing = not (self.cards or self._xids or self._alerts)
        if text == self._saved or (not self._saved and nothing):
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = text

    def _expiries(self, now: datetime) -> None:
        """Which incidents the engine closes when nothing more is heard of them."""
        for subject, at in list(self._xids.items()):
            if not timedelta() <= now - at < timedelta(seconds=XID_QUIET_S):
                del self._xids[subject]
        want = {f"{SOURCE}:{s}": XID_TTL_S for s in self._xids}
        want |= {f"{SOURCE}:{c.subject}": GONE_TTL_S for c in self.cards.values() if c.told}
        in_use = {c.subject for c in self.cards.values()}
        in_use |= {a.subject for a in self._alerts.values()}
        in_use |= {c.name for c in self.state.others} if self.state else set()
        want |= {f"{SOURCE}:{s}": 1 for s in self._retired if s not in in_use}
        for key in self._mine - want.keys():
            self.ttl_keys.pop(key, None)
        self.ttl_keys.update(want)
        self._mine = set(want)

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        now = utcnow()
        state = self.state = await self.reader.read()
        if not self._said:
            self._said = True
            self._say(state)
        new = state.serial != self._serial  # the same answer is not another failed check
        self._serial = state.serial
        current = {identity(c): c for c in state.cards}
        self._learn(current)
        out = await self._xid_signals(state, now)
        self.problems = {}
        for card in list(self.cards.values()):
            if (resting := self._resting(card, state, now)) is not None:
                out += resting
            elif found := current.get(card.id):
                out += self._answers(card, found, state, new, now)
            else:
                out += self._silent(card, state, current, new, now)
        out += self._other_cards(state, new, now)
        self._expiries(now)
        self._save()
        return out

    def handed_over(self) -> None:
        now = utcnow()
        for ident in self._pending_told:
            if card := self.cards.get(ident):
                card.told = now.isoformat()
        self._pending_told = []
        # Its "ok" has arrived: nothing to keep.
        self._alerts = {k: a for k, a in self._alerts.items() if a.on}
        self._log.confirm()
        if self.position is not None:
            self.position.save(now)
        self._expiries(now)
        self._save()

    def _say(self, state: GpuState) -> None:
        if state.others:
            log.info("graphics cards: %s", ", ".join(c.name for c in state.others))
        if state.state == "ok":
            names = [c.model for c in state.cards]
            listed = ", ".join(f"{names.count(n)} x {n}" for n in dict.fromkeys(names))
            log.info("graphics cards: %s", listed or "none")
        elif state.state == "asleep":
            log.info("graphics cards: asleep to save power, not woken for a check")
        elif state.lent and state.state == "none":
            log.info("graphics cards: used by a virtual machine")
        elif state.state == "none" or (state.state == "failed" and state.present == ()):
            log.info("graphics cards: no NVIDIA card")
        elif state.state == "no program":
            log.info("an NVIDIA card is present, but nvidia-smi is not on the PATH")
        else:
            what, do = words(state, image=in_image())
            log.info("nvidia-smi failed: %s: %s", what, do)

    def _learn(self, current: dict[str, GpuInfo]) -> None:
        for ident, info in current.items():
            card = self.cards.get(ident)
            if card is None:
                if len(self.cards) >= MAX_CARDS:
                    continue
                self.cards[ident] = Card(ident, info.model, info.bus, self.boot)
            else:
                card.bus, card.boot, card.told = info.bus, self.boot, ""
                card.model = info.model
        self.reader.remember({c.id: c.model for c in self.cards.values()})
        for card in self.cards.values():
            name = self.reader.name_of(card.id, card.model, card.bus)
            if card.subject and card.subject != name:
                self._retired = [*self._retired, card.subject][-MAX_EVENTS:]
                self._xids.pop(card.subject, None)
            card.subject = name

    def _signal(
        self, subject: str, message: str, now: datetime, *, severity: Severity = Severity.MAJOR,
        failing: bool = True, cause: str | None = None, retitle: bool = True,
        details: dict[str, object] | None = None,
    ) -> Signal:  # fmt: skip
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING if failing else SignalStatus.OK,
            message=message,
            severity=severity,
            ts=now,
            cause_marker=cause,
            retitle=retitle,
            details=details or {},
        )

    # -- heat, fans, slowing down and memory ------------------------------------------------

    def _limit(self, info: GpuInfo) -> float:
        """The temperature above which the card is hot."""
        if info.temperature_limit_c is None:
            return self.cfg.gpu_temp_c
        return min(self.cfg.gpu_temp_c, info.temperature_limit_c)

    def _conditions(self, info: GpuInfo) -> dict[str, bool | None]:
        """What this reading says about each problem. None: it does not say."""
        temperature = info.temperature_c
        limit = self._limit(info)
        hot: bool | None = False
        if info.heat_alert:
            hot = None if temperature is None else temperature > limit
        still: bool | None = False
        if info.maker == "nvidia":
            still = None if info.fan_percent is None else info.fan_percent == 0
        elif info.maker == "amd":  # a fan that is asked to turn and does not
            still = None
            if info.fan_rpm is not None and info.fan_percent is not None:
                still = info.fan_rpm == 0 and info.fan_percent > 0
        fan = None if temperature is None else (still if temperature > FAN_TEMP_C else False)
        memory: bool | None = False
        if self.cfg.gpu_memory_percent is not None:
            used, total = info.memory_used_mb, info.memory_total_mb
            memory = None
            if used is not None and total:
                memory = 100 * used / total > self.cfg.gpu_memory_percent
        return {
            FAN: fan,
            HOT: hot,
            POWER: info.slowed_power if self.cfg.gpu_slowdown else False,
            SLOW: info.slowed_heat if self.cfg.gpu_slowdown else False,
            MEMORY: memory,
        }

    def _judge(
        self, ident: str, said: dict[str, bool | None], cool: bool, at: float, new: bool
    ) -> set[str]:
        """The open problems of a card after this reading."""
        alerts = self._alerts.get(ident)
        on = set(alerts.on) if alerts else set()
        if not new:  # the same answer is not another reading
            return on
        # Longer than this between two readings, and they are not "for 5 minutes".
        most_apart = max(2 * self.interval_s, 60) + self.reader.good_for_s
        for problem, value in said.items():
            if problem == HOT:
                if value is not None:  # a temperature that is not known changes nothing
                    held = self._heat.setdefault(ident, Held()).look(
                        above=value, clear=cool, at=at, wait_s=HOT_FOR_S, most_apart=most_apart
                    )
                    if held:
                        on.add(HOT)
                    elif held is False:
                        on.discard(HOT)
                continue
            key = ident, problem
            if not value:
                self._pending.pop(key, None)
                if value is False:
                    on.discard(problem)
                continue
            since, last, readings = self._pending.get(key, (at, at, 0))
            if at - last > most_apart:
                since, readings = at, 0
            self._pending[key] = since, at, readings + 1
            held = at - since >= HOLD_S.get(problem, 0)
            if held and readings + 1 >= HOLD_READINGS.get(problem, 1):
                on.add(problem)
        return on

    def _keep(self, ident: str, subject: str, on: set[str]) -> None:
        if ident in self._alerts or (on and len(self._alerts) < MAX_ALERTS):
            self._alerts[ident] = Alerts(subject, [p for p in PROBLEMS if p in on])

    def _end(self, ident: str) -> None:
        """No problem of this card is open any more."""
        if alerts := self._alerts.get(ident):
            alerts.on = []
        self._heat.pop(ident, None)
        for problem in PROBLEMS:
            self._pending.pop((ident, problem), None)

    def _had(self, ident: str) -> bool:
        alerts = self._alerts.get(ident)
        return alerts is not None and bool(alerts.on)

    def _words(self, problem: str, info: GpuInfo) -> str:
        if problem == FAN:
            return (
                f"the fan stands still at {info.temperature_c:.0f} °C: check that nothing "
                "blocks it, and replace it if it does not turn"
            )
        if problem == POWER:
            return (
                "slows down because its power supply is too weak or a power cable is loose: "
                "check the cables and the power supply"
            )
        if problem == SLOW:
            return (
                "slows itself down because the card or its memory is too hot: clean out the dust "
                "and let air get to it"
            )
        if problem == MEMORY:
            assert info.memory_used_mb is not None and info.memory_total_mb
            full = 100 * info.memory_used_mb / info.memory_total_mb
            return f"memory {full:.0f}% full: stop a program that does not need the card"
        message = f"GPU at {info.temperature_c:.0f} °C"
        own = info.temperature_limit_c
        if own is not None and own < self.cfg.gpu_temp_c:  # else the number looks too low
            message += f", over its own limit of {own:.0f} °C"
        if info.slowed_heat:  # one message about the heat, also before the 5 minutes are over
            message += ", and it slows itself down: clean out the dust and let air get to it"
        if info.slowed_power:
            message += ". Its power supply is too weak or a cable is loose: check both"
        return message

    def _details(self, info: GpuInfo) -> dict[str, object]:
        details: dict[str, object] = {
            "index": info.index,
            "uuid": info.uuid,
            "address": info.bus,
            "temperature_c": info.temperature_c,
        }
        more = {
            "memory_temperature_c": info.memory_temperature_c,
            "power_w": info.power_w,
            "fan_percent": info.fan_percent,
            "fan_rpm": info.fan_rpm,
            "ecc_errors": info.ecc_errors,
        }
        return details | {k: v for k, v in more.items() if v is not None}

    def _readings(
        self, ident: str, subject: str, info: GpuInfo, state: GpuState, new: bool, now: datetime
    ) -> tuple[set[str], list[Signal]]:
        """(the open problems, what to say about them). Empty signals with open problems:
        this reading does not say how they are."""
        said = self._conditions(info)
        temperature = info.temperature_c
        cool = not info.heat_alert or (
            temperature is not None and temperature <= self._limit(info) - HOT_CLEAR_C
        )
        on = self._judge(ident, said, cool, state.at, new)
        self._keep(ident, subject, on)
        true = [p for p in PROBLEMS if p in on and said[p]]
        if not true:
            return on, []
        severity = Severity.MAJOR if true[0] in MAJOR_PROBLEMS else Severity.MINOR
        message = self._words(true[0], info)
        details = self._details(info)
        return on, [self._signal(subject, message, now, severity=severity, details=details)]

    def _heating(self, info: GpuInfo) -> bool:
        return bool(self._conditions(info)[HOT])

    def _answers(
        self, card: Card, info: GpuInfo, state: GpuState, new: bool, now: datetime
    ) -> list[Signal]:
        self._fails.pop(card.id, None)
        had = self._had(card.id)
        on, signals = self._readings(card.id, card.subject, info, state, new, now)
        if on:
            self._xids.pop(card.subject, None)  # its end is a recovery, not silence
            card.down = False
            return signals
        if self._heating(info):
            return []  # no "temperature ok" for a card that is too hot but not for long yet
        if not card.down:
            # A card that was hot and is cool again recovers, whatever else was logged.
            if card.subject in self._xids and not had:
                return []
        else:
            self._xids.pop(card.subject, None)
        card.down = False
        ok = "temperature ok" if info.temperature_c is not None else "the card answers"
        details = self._details(info)
        return [self._signal(card.subject, ok, now, failing=False, details=details)]

    def _other_cards(self, state: GpuState, new: bool, now: datetime) -> list[Signal]:
        """AMD and Intel cards."""
        out: list[Signal] = []
        present = {identity(c): c for c in state.others}
        for ident, info in present.items():
            self._missing.pop(ident, None)
            old = self._alerts.get(ident)
            if old is not None and old.subject != info.name:
                self._retired = [*self._retired, old.subject][-MAX_EVENTS:]
                old.subject = info.name
            if info.asleep:
                self._end(ident)
                out.append(self._signal(info.name, "sleeps to save power", now, failing=False))
            elif info.maker not in state.unknown:
                on, signals = self._readings(ident, info.name, info, state, new, now)
                if not on and not self._heating(info):
                    signals = [self._signal(info.name, "the card answers", now, failing=False)]
                out += signals
        for ident, alerts in list(self._alerts.items()):
            # While a maker cannot be read, it is not known which of its cards are there.
            if ident in present or ident in self.cards or state.unknown or not new:
                continue
            self._missing[ident] = self._missing.get(ident, 0) + 1
            if self._missing[ident] >= GONE_READINGS:
                self._retired = [*self._retired, alerts.subject][-MAX_EVENTS:]
                del self._alerts[ident], self._missing[ident]
                self._heat.pop(ident, None)
        return out

    def _resting(self, card: Card, state: GpuState, now: datetime) -> list[Signal] | None:
        """For a card that cannot be asked now, and that is fine. None: it is not one."""
        lent = card.bus in state.lent
        if not lent and state.state != "asleep":
            return None
        self._fails.pop(card.id, None)
        if card.down and not lent:
            return []  # whether it works again is seen when it is awake
        if card.subject in self._xids and not card.down and not self._had(card.id):
            return []  # closed by the engine
        self._xids.pop(card.subject, None)
        card.down = False
        self._end(card.id)
        why = "used by a virtual machine" if lent else "sleeps to save power"
        return [self._signal(card.subject, why, now, failing=False)]

    def _removed(self, card: Card, state: GpuState, current: dict[str, GpuInfo]) -> bool:
        """Not in the computer any more, after it was started again."""
        if not self.boot or not card.boot or card.boot == self.boot:
            return False
        if state.present is None or not card.bus:
            return False
        if card.bus in state.present:  # unless another card sits there now
            return any(c.bus == card.bus for c in current.values())
        # Without a list: a card at an address that we do not know may be this one, moved.
        known = {c.bus for c in self.cards.values()}
        return state.state == "ok" or set(state.present) <= known

    def _silent(
        self,
        card: Card,
        state: GpuState,
        current: dict[str, GpuInfo],
        new: bool,
        now: datetime,
    ) -> list[Signal]:
        if card.told:
            try:
                age = now - datetime.fromisoformat(card.told)
            except (ValueError, TypeError):
                age = timedelta()
            if age >= timedelta(seconds=GONE_KEPT_S):
                log.info("forgetting the graphics card %s: it is gone", card.subject)
                del self.cards[card.id]
                self.reader.remember({c.id: c.model for c in self.cards.values()})
            return []
        fails = self._fails.get(card.id, 0) + (1 if new else 0)
        self._fails[card.id] = fails
        removed = self._removed(card, state, current)
        # A card that was already reported is reported at once after a restart of ours.
        if fails < FAILS_TO_OPEN and (removed or not card.down):
            return []
        cause = None
        if removed:
            what = "the card is no longer in this computer"
            do = "if you did not take it out, switch the computer off and check it"
            self._pending_told.append(card.id)
        elif state.state == "ok":
            what, do = "the driver does not list this card any more", LOST[1]
        else:
            what, do = words(state, image=in_image())
            cause = CAUSE
            other = self._other_lost(card, state)
            if other:
                what = f"nvidia-smi fails since the card at {other} stopped answering"
                do = LOST[1]
        card.down = True
        self._xids.pop(card.subject, None)
        self._end(card.id)
        self.problems[card.subject] = what, do
        details: dict[str, object] = {"uuid": card.id, "address": card.bus}
        if state.line:
            details["error"] = state.line
        return [self._signal(card.subject, f"{what}: {do}", now, cause=cause, details=details)]

    def _other_lost(self, card: Card, state: GpuState) -> str:
        """The address of another card that the error names, when this one is not meant."""
        if state.code != 15 or not card.bus:
            return ""
        for other in self.cards.values():
            if other.bus and other.bus != card.bus:
                if short_address(other.bus).lower() in state.line.lower():
                    if short_address(card.bus).lower() not in state.line.lower():
                        return short_address(other.bus)
        return ""

    # -- the driver's messages --------------------------------------------------------------

    async def _xid_signals(self, state: GpuState, now: datetime) -> list[Signal]:
        journal = self.journal
        if journal is None or not journal.available:
            return []
        if state.present == () and not (self.cards or state.cards):
            return []  # no card: nothing to read, and no `journalctl` for it
        if self._log not in self._health:
            self._health.append(self._log)
        fetch = partial(journal.entries, grep=XID_GREP, lines=400, matches=("_TRANSPORT=kernel",))
        entries = await self._log.read(now, lambda since, until: fetch(since=since, until=until))
        found: dict[tuple[str, int], Signal] = {}
        for entry in entries or []:
            if not (parsed := parse_xid(entry)):
                continue
            bus, number = parsed
            subject = self._subject_at(bus)
            program = ""
            if (name := _NAME.search(entry["message"])) and "unknown" not in name[1].lower():
                # The program only, never its arguments.
                program = one_line(self.redact(program_name(name[1])), 40)
            said = f" (program {program})" if program and program != "unknown program" else ""
            message = f"driver error Xid {number}{said}: {xid_words(number)}"
            earlier: str = ""
            more: dict[str, str] = {}
            if self.position is not None:
                earlier, more = self.position.earlier(logged_at(entry, now), now)
            signal = self._signal(
                subject,
                message + earlier,
                now,
                severity=Severity.MAJOR if number in MAJOR_XIDS else Severity.MINOR,
                cause=CAUSE if number in DRIVER_XIDS else None,
                retitle=False,
                details={"xid": number, "address": bus} | more,
            )
            found[(subject, number)] = signal
            if len(self._xids) < MAX_EVENTS or subject in self._xids:
                self._xids[subject] = now
        return list(found.values())

    def _subject_at(self, bus: str) -> str:
        """The name of the card at `bus` (which the kernel writes without the function)."""
        for card in self.cards.values():
            if card.bus and card.bus.partition(".")[0] == bus.partition(".")[0]:
                return card.subject
        return short_address(bus)
