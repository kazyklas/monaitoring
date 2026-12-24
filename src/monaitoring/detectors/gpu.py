"""NVIDIA graphics cards: temperature, cards that stop working, and the driver's messages.

A detector of its own, so that nothing else waits for a driver that hangs. It has no config
section: it follows `detectors.resources.enabled` and `gpu_temp_c`.

A card that answered once is remembered in the database. From then on, 3 checks in a row
without it are an incident that says what to do. A card that was never seen is never
reported as broken: many computers have an NVIDIA card that nobody set up.

The driver reports errors as `NVRM: Xid` lines in the kernel's log. They go to the incident of
the card at that address. They are events, so nothing says "ok" for 30 min, and the engine
closes their incident quietly (`Engine.ttl_keys`).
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
from ..gpu import LOST, GpuInfo, GpuReader, GpuState, identity, parse_xid, short_address, words
from ..host import Journal, in_image
from ..models import Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from ..usage import program_name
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
CAUSE = "gpu-driver"  # one failure of the driver is one incident, however many cards
XID_GREP = r"NVRM: Xid \("

MAJOR_XIDS = frozenset({48, 62, 63, 64, 74, 79, 94, 95, 119, 120})
PROGRAM_XIDS = frozenset({13, 31, 43, 45})
MEMORY_XIDS = frozenset({48, 63, 64, 94, 95})
# After these nvidia-smi fails for the other cards too: one incident, not two.
DRIVER_XIDS = frozenset({79, 119, 120})

_NAME = re.compile(r"\bname=([^,]*)")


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
        self._saved = ""
        self._load()
        self._fails: dict[str, int] = {}
        self._hot: set[str] = set()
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
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("the list of graphics cards in the database is damaged; starting anew")
            return
        self.cards = {c.id: c for c in cards}
        self._xids, self._retired, self._saved = xids, retired, text
        self.reader.remember({c.id: c.model for c in cards})

    def _save(self) -> None:
        text = json.dumps(
            {
                "cards": [asdict(c) for c in self.cards.values()],
                "xids": {k: v.isoformat() for k, v in self._xids.items()},
                "retired": self._retired,
            }
        )
        if text == self._saved or (not self._saved and not self.cards and not self._xids):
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
                out += self._answers(card, found, now)
            else:
                out += self._silent(card, state, current, new, now)
        self._expiries(now)
        self._save()
        return out

    def handed_over(self) -> None:
        now = utcnow()
        for ident in self._pending_told:
            if card := self.cards.get(ident):
                card.told = now.isoformat()
        self._pending_told = []
        self._log.confirm()
        if self.position is not None:
            self.position.save(now)
        self._expiries(now)
        self._save()

    def _say(self, state: GpuState) -> None:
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

    def _answers(self, card: Card, info: GpuInfo, now: datetime) -> list[Signal]:
        self._fails.pop(card.id, None)
        details: dict[str, object] = {
            "index": info.index,
            "uuid": info.uuid,
            "address": info.bus,
            "temperature_c": info.temperature_c,
        }
        hot = info.temperature_c is not None and info.temperature_c > self.cfg.gpu_temp_c
        if hot:
            self._hot.add(card.id)
            self._xids.pop(card.subject, None)  # its end is a recovery, not silence
            card.down = False
            message = f"GPU at {info.temperature_c:.0f} °C"
            return [self._signal(card.subject, message, now, details=details)]
        if not card.down:
            # A card that was hot and is cool again recovers, whatever else was logged.
            if card.subject in self._xids and card.id not in self._hot:
                return []
            if info.temperature_c is None and card.id in self._hot:
                return []  # not known is not cool
        else:
            self._xids.pop(card.subject, None)
        card.down = False
        self._hot.discard(card.id)
        ok = "temperature ok" if info.temperature_c is not None else "the card answers"
        return [self._signal(card.subject, ok, now, failing=False, details=details)]

    def _resting(self, card: Card, state: GpuState, now: datetime) -> list[Signal] | None:
        """For a card that cannot be asked now, and that is fine. None: it is not one."""
        lent = card.bus in state.lent
        if not lent and state.state != "asleep":
            return None
        self._fails.pop(card.id, None)
        if card.down and not lent:
            return []  # whether it works again is seen when it is awake
        if card.subject in self._xids and not card.down and card.id not in self._hot:
            return []  # closed by the engine
        self._xids.pop(card.subject, None)
        card.down = False
        self._hot.discard(card.id)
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
        self._hot.discard(card.id)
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
