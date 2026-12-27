"""The battery backup of this computer: a UPS, as NUT or apcupsd know it, and the battery
of a laptop (battery.py). Only reads.

One subject for each kind of problem, so that they open and clear on their own: `UPS` (runs on
battery, or almost empty), `UPS battery`, `UPS load` and `UPS connection`; with more than one
UPS its name is behind it. A subject is kept from its failure to its "ok", also when a second
UPS appears in between.

`meta` keeps the UPSes that are known (so that one that stops answering is missed) and, per
boot, since when the power has failed and how full the battery was: after a crash, the report
of the restart says so (crashes.py).
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .. import ups
from ..config import APCUPSD_PORT, NUT_PORT, ups_address
from ..config import PowerDetector as PowerSettings
from ..models import (
    BATTERY,
    BATTERY_WEAR,
    POWER_MARKER,
    Severity,
    Signal,
    SignalStatus,
    one_line,
    utcnow,
)
from ..powerhold import PowerHold
from ..store import Store, is_storage_error
from . import NOT_IN_CONFIG
from . import battery as laptop_battery
from .held import Held

log = logging.getLogger(__name__)

SOURCE = "power"
KNOWN_META = "power_ups"
FAILED_META = "power_failed"
ON_BATTERY_S = 10.0  # between two looks while a UPS runs on battery
LOST_AFTER_S = 300.0
LOAD_FOR_S = 300.0
LOAD_PERCENT = 90.0
LOAD_CLEAR_PERCENT = 85.0
FEW_SECONDS_LEFT = 300.0  # of runtime, on battery
AWAY_S = 600.0  # between looks for a program that "auto" did not find
MOST_KNOWN = 32
MOST_BOOTS = 2
_GONE = " If it is gone for good, "
# A UPS may not be called like a kind of problem: the subjects would be the same.
_KINDS = frozenset({"battery", "load", "connection", laptop_battery.NAME})


def failed_power(store: Store, boot: str) -> tuple[datetime, float | None, bool] | None:
    """(since when, percent of the battery, whether it is that of a UPS) if the power had
    failed when the boot `boot` was last seen. For the report of a restart without a
    shutdown."""
    try:
        units = json.loads(store.meta(FAILED_META) or "{}").get(boot, {})
        found = [
            (datetime.fromisoformat(since), charge, ident != laptop_battery.NAME)
            for ident, (since, charge) in units.items()
        ]
        first = min(found, key=lambda f: f[0])
        return first[0], None if first[1] is None else float(first[1]), first[2]
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        return None
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None  # nothing is stored, or it is damaged


@dataclass(frozen=True)
class Server:
    kind: str
    host: str
    port: int
    auto: bool

    @property
    def ident(self) -> str:
        return f"{self.kind}:{self.host}:{self.port}"

    @property
    def program(self) -> str:
        return "upsd" if self.kind == ups.NUT else "apcupsd"

    @property
    def where(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


@dataclass(frozen=True)
class UpsView:
    """One UPS, or the battery of a laptop, for the dashboard, /metrics and the model."""

    name: str
    model: str
    state: str  # "on line", "on battery", ...
    on_battery: bool | None  # None: not known just now
    alert: bool
    charge: float | None = None  # percent
    runtime_s: float | None = None
    load: float | None = None  # percent
    health: float | None = None  # of a laptop battery: percent of what it held when new
    laptop: bool = False


@dataclass
class _Seen:
    """What was seen of one UPS in the last looks. Lost by a restart."""

    on_battery: int = 0  # looks in a row
    replace: int = 0
    over: int = 0
    load: Held = field(default_factory=Held)
    lost_since: float | None = None
    last: float | None = None
    reading: ups.Reading | None = None  # the last one with values
    fresh: bool = False  # the last look reached the UPS


def _percent(value: float) -> str:
    return f"{value:.0f} %"


def _values(reading: ups.Reading) -> list[str]:
    said = []
    if reading.charge is not None:
        said.append(f"{_percent(reading.charge)} charge")
    if reading.runtime_s is not None:
        said.append(f"{reading.runtime_s // 60:.0f} min left")
    return said


def on_battery(flags: frozenset[str]) -> bool:
    return "OB" in flags and "CAL" not in flags  # a calibration is not a power failure


def _critical(reading: ups.Reading) -> bool:
    flags = reading.flags
    if "FSD" in flags:
        return True
    if "CAL" in flags:
        return False
    short = reading.runtime_s is not None and reading.runtime_s < FEW_SECONDS_LEFT
    # "Low" on line is a battery that is being charged again after a power cut.
    return ("LB" in flags and "OL" not in flags) or (on_battery(flags) and short)


class PowerDetector:
    name = "power"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: PowerSettings,
        store: Store,
        *,
        boot: str | None = None,
        redact: Callable[[str], str] = str,
        now: Callable[[], datetime] = utcnow,
        clock: Callable[[], float] = time.monotonic,
        ask: Callable[[str, str, int], Any] | None = None,
        battery_folder: Path | None = None,
        asleep: Callable[[], float] = laptop_battery.time_asleep,
    ) -> None:
        self.cfg = cfg
        self.interval_s: float = cfg.interval_s
        self.store = store
        self.boot = boot
        self.redact = redact
        self.now = now
        self.clock = clock
        self.ask = ask or ups.ask
        self.servers: list[Server] = []
        for kind, port, written in (
            (ups.NUT, NUT_PORT, cfg.nut),
            (ups.APCUPSD, APCUPSD_PORT, cfg.apcupsd),
        ):
            if written == "auto":
                self.servers.append(Server(kind, "127.0.0.1", port, True))
            elif written:
                found = (Server(kind, *ups_address(entry, port), False) for entry in written)
                self.servers += dict.fromkeys(found)
        self.checked = False  # for the coverage page
        self._seen: dict[str, _Seen] = {}
        self._away: dict[str, float] = {}  # a server that "auto" did not find: look again at
        self._saved: dict[str, str] = {}
        self._dropped: set[str] = set()  # keys of what left the config
        # ident of a UPS ("nut:host:port/name") or of a server that never answered ->
        # {"name": shown, "model": str, "said": {kind: [subject, since]}}
        self.known: dict[str, dict[str, Any]] = {}
        self._load()
        self._failed = self._read_meta(FAILED_META)
        self.hold = PowerHold(store, lambda: self.now())
        self.laptop: laptop_battery.Laptop | None = None
        if cfg.battery is False:
            self._drop_battery()
        else:
            self.laptop = laptop_battery.Laptop(
                cfg.battery,
                store,
                boot=boot,
                redact=redact,
                now=lambda: self.now(),
                clock=clock,
                asleep=asleep,
                folder=battery_folder,
                remember=lambda charge, since: self._remember_failure(
                    laptop_battery.NAME, charge, since
                ),
                forget=lambda: self._forget_failure(laptop_battery.NAME),
            )

    def _drop_battery(self) -> None:
        """`battery: false`: what is open about it is closed."""
        state = self._read_meta(laptop_battery.META)
        for key, subject in (("told", BATTERY), ("worn", BATTERY_WEAR)):
            if state.get(key):
                self._dropped.add(f"{SOURCE}:{subject}")

    # -- what is remembered ---------------------------------------------------------------

    def _read_meta(self, name: str) -> dict[str, Any]:
        try:
            text = self.store.meta(name) or "{}"
            found = json.loads(text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return {}
        except (ValueError, RecursionError):
            return {}
        self._saved[name] = text
        return found if isinstance(found, dict) else {}

    def _write_meta(self, name: str, value: dict[str, Any]) -> None:
        """Only when it changed."""
        text = json.dumps(value)
        if text == self._saved.get(name, "{}"):
            return
        try:
            self.store.set_meta(name, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # tried again with the next change or look
        self._saved[name] = text

    def _load(self) -> None:
        configured = {s.ident for s in self.servers}
        for ident, entry in list(self._read_meta(KNOWN_META).items())[:MOST_KNOWN]:
            try:
                said = {k: [str(v[0]), str(v[1])] for k, v in entry["said"].items()}
                kept = {"name": str(entry["name"]), "model": str(entry["model"]), "said": said}
            except (KeyError, TypeError, IndexError, AttributeError):
                continue
            if ident.partition("/")[0] in configured:
                self.known[ident] = kept
            else:
                self._dropped |= {f"{SOURCE}:{subject}" for subject, _ in said.values()}

    def not_watched(self, key: str) -> str | None:
        return NOT_IN_CONFIG if key in self._dropped else None

    def _learn(self, ident: str, name: str, model: str, server: Server) -> None:
        if ident in self.known or len(self.known) >= MOST_KNOWN:
            return
        name = one_line(self.redact(name), 40) or server.program
        taken = {e["name"] for e in self.known.values()} | _KINDS
        if name in taken:
            name = one_line(f"{name} on {server.host}", 80)
        number = 2
        first = name
        while name in taken:
            name, number = f"{first} {number}", number + 1
        model = one_line(self.redact(model), 60)
        self.known[ident] = {"name": name, "model": model, "said": {}}

    # -- signals ----------------------------------------------------------------------------

    def _subject(self, entry: dict[str, Any], kind: str) -> str:
        if kind in entry["said"]:
            return str(entry["said"][kind][0])
        subject = f"UPS {kind}".rstrip()
        return f"{subject} {entry['name']}" if len(self.known) > 1 else subject

    def _failing(
        self,
        entry: dict[str, Any],
        kind: str,
        headline: str,
        message: str,
        advice: str,
        severity: Severity = Severity.MINOR,
    ) -> Signal:
        subject = self._subject(entry, kind)
        now = self.now()
        entry["said"].setdefault(kind, [subject, now.isoformat()])
        self._dropped.discard(f"{SOURCE}:{subject}")
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=message,  # without numbers, or each look would be a line of the history
            title=one_line(f"{subject}: {headline}", 200),
            severity=severity,
            ts=now,
            retitle=True,
            cause_marker=f"{POWER_MARKER}{subject}" if not kind else None,
            details={"what_to_do": advice, "more": advice},
        )

    def _ok(self, entry: dict[str, Any], kind: str, message: str) -> Signal:
        subject = self._subject(entry, kind)
        entry["said"].pop(kind, None)
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.OK,
            message=message,
            ts=self.now(),
        )

    def _lost(self, ident: str, server: Server, why: str, mono: float) -> list[Signal]:
        """The UPS or its program does not answer. A problem after 5 minutes."""
        entry, seen = self.known[ident], self._seen[ident]
        seen.fresh = False
        seen.on_battery = seen.replace = seen.over = 0  # no longer "in a row"
        if seen.lost_since is None:
            seen.lost_since = mono
        if mono - seen.lost_since < LOST_AFTER_S:
            return []
        program = server.program
        if why == ups.DENIED:
            headline = f"{program} at {server.where} refuses this computer"
            advice = (
                "Allow the address of this computer where the UPS is set up. On a Synology: "
                "Control Panel, Hardware & Power, UPS, Permitted DiskStation Devices."
            )
        elif why == ups.NO_CONTACT:
            headline = f"{program} has no contact to the UPS"
            advice = (
                "Check the cable between the UPS and the computer it is plugged into, and "
                f"the driver of {'NUT' if server.kind == ups.NUT else 'apcupsd'}."
            )
        elif why == "gone":
            headline = f"{program} does not list it any more"
            advice = f"Check the setup of {program} on that computer."
        elif why == ups.GARBAGE:
            headline = f"{server.where} does not answer like {program}"
            advice = "Check the address and the port: another program may listen there."
        else:
            headline = f"no answer from {program} at {server.where}"
            advice = f"Check that {program} runs there and that this computer can reach it."
        # Resolve makes a UPS forgotten; one that is still listed, or whose address is in the
        # config, would be back after it.
        listed = f"{_GONE}take it out of the setup of {program}."
        if why == ups.NO_CONTACT:
            advice += listed
        elif why == "gone" or (server.auto and "/" in ident):
            advice += f"{_GONE}press Resolve."
        elif why == ups.ABSENT:
            advice += f"{_GONE}remove its address under detectors.power."
        return [self._failing(entry, "connection", headline, headline, advice)]

    def _judge(self, ident: str, reading: ups.Reading, seen: _Seen, mono: float) -> list[Signal]:
        entry = self.known[ident]
        seen.lost_since = None
        seen.fresh = True
        seen.reading = reading
        out = []
        if "connection" in entry["said"]:
            out.append(self._ok(entry, "connection", "it answers again"))
        flags = reading.flags
        out += self._mains(ident, entry, reading, seen)
        if not flags:
            return out  # "wait": the program does not know yet

        seen.replace = seen.replace + 1 if "RB" in flags else 0
        if seen.replace >= 2:
            headline = "the battery must be replaced"
            advice = (
                "In a power cut it will not last. Replace it; the maker of the UPS says "
                "which battery fits."
            )
            out.append(self._failing(entry, "battery", headline, headline, advice))
        elif not seen.replace:
            out.append(self._ok(entry, "battery", "the UPS does not ask for a new battery"))

        seen.over = seen.over + 1 if "OVER" in flags else 0
        load = reading.load
        high = seen.load.look(
            above=load is not None and load >= LOAD_PERCENT,
            clear=load is None or load < LOAD_CLEAR_PERCENT,
            at=mono,
            wait_s=LOAD_FOR_S,
            most_apart=max(3 * self.cfg.interval_s, 90),
        )
        if seen.over >= 2 or high:
            headline = "overloaded" if seen.over >= 2 else "high load"
            if load is not None:
                headline += f", {_percent(load)} load"
            message = "too much is plugged into it"
            advice = (
                "Unplug some devices from the UPS: with this load the battery is empty "
                "quickly, and the UPS may switch off."
            )
            out.append(self._failing(entry, "load", headline, message, advice))
        elif high is False and not seen.over:
            out.append(self._ok(entry, "load", "the load is normal"))
        return out

    def _mains(
        self, ident: str, entry: dict[str, Any], reading: ups.Reading, seen: _Seen
    ) -> list[Signal]:
        flags = reading.flags
        seen.on_battery = seen.on_battery + 1 if on_battery(flags) else 0
        critical = _critical(reading)
        if not critical and seen.on_battery < 2:
            if "OL" in flags and not on_battery(flags):
                self._forget_failure(ident)
                return [self._ok(entry, "", "on line again")]
            return []
        values = _values(reading)
        if critical:
            what = "battery almost empty"
            if "LB" not in flags and not on_battery(flags):
                what = "it orders a shutdown"
            advice = (
                "What is plugged into the UPS may lose power soon: save your work or shut "
                "it down now."
            )
            severity = Severity.CRITICAL
        else:
            what = "power failed, running on battery"
            advice = (
                "Check the plug of the UPS and the fuse. In a power cut, save your work "
                "before the battery is empty."
            )
            severity = Severity.MAJOR
        headline = ", ".join([what, *values])
        signal = self._failing(entry, "", headline, what, advice, severity)
        self._remember_failure(ident, reading.charge)
        return [signal]

    def _remember_failure(
        self, ident: str, charge: float | None, since: datetime | None = None
    ) -> None:
        if self.boot is None:
            return
        units = self._failed.pop(self.boot, {})
        before = units.get(ident)
        # At the start, and then at every 10 %.
        if not before or (charge is not None and _tenth(charge) != _tenth(before[1])):
            units[ident] = [before[0] if before else (since or self.now()).isoformat(), charge]
        self._failed[self.boot] = units
        while len(self._failed) > MOST_BOOTS:
            del self._failed[next(iter(self._failed))]
        self._write_meta(FAILED_META, self._failed)

    def _forget_failure(self, ident: str) -> None:
        if self._failed.get(self.boot or "", {}).pop(ident, None) is not None:
            self._write_meta(FAILED_META, self._failed)

    def _resolved_by_hand(self) -> None:
        """A person pressed Resolve on a lost connection: that UPS is not waited for any
        more. It is learned again when it answers."""
        for ident, entry in list(self.known.items()):
            said = entry["said"].get("connection")
            if not said:
                continue
            try:
                since = datetime.fromisoformat(said[1])
                gone = self.store.resolved_by_hand(f"{SOURCE}:{said[0]}", since)
            except ValueError:
                continue
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                return
            seen = self._seen.get(ident)
            if gone and not (seen and seen.fresh):
                del self.known[ident]
                self._seen.pop(ident, None)

    # -- a check ------------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        mono = self.clock()
        due = [s for s in self.servers if self._away.get(s.ident, 0) <= mono]
        most_apart = max(3 * self.cfg.interval_s, 90)
        battery, *answers = await asyncio.gather(
            self._battery(most_apart), *(self.ask(s.kind, s.host, s.port) for s in due)
        )
        self._resolved_by_hand()
        told = self._told()
        out: list[Signal] = list(battery)
        looks: list[tuple[Server, ups.Answer]] = list(zip(due, answers, strict=True))
        # All are learned first: whether a name is needed depends on how many there are.
        for server, answer in looks:
            entry = self.known.get(server.ident)
            if answer.failure:
                nobody = not self._of(server) and answer.failure != ups.DENIED
                if server.auto and nobody:
                    self._away[server.ident] = mono + AWAY_S
                elif not self._of(server):
                    self._learn(server.ident, server.where, "", server)
                continue
            self._away.pop(server.ident, None)
            if entry is not None:  # it never answered, and does now
                if "connection" in entry["said"]:
                    out.append(self._ok(entry, "connection", "it answers again"))
                del self.known[server.ident]
                self._seen.pop(server.ident, None)
            for unit in answer.units:
                name = unit.name or server.program
                ident = f"{server.ident}/{unit.name if server.kind == ups.NUT else ''}"
                self._learn(ident, name, unit.model, server)
        for server, answer in looks:
            listed = {
                f"{server.ident}/{u.name if server.kind == ups.NUT else ''}": u
                for u in answer.units
            }
            for ident in self._of(server):
                seen = self._seen.setdefault(ident, _Seen())
                # After a long gap (a check that hung) nothing is "in a row".
                if seen.last is not None and mono - seen.last > max(3 * self.cfg.interval_s, 90):
                    seen.on_battery = seen.replace = seen.over = 0
                    seen.lost_since = None
                seen.last = mono
                entry = self.known[ident]
                reading = listed.get(ident)
                if answer.failure:
                    out += self._lost(ident, server, answer.failure, mono)
                elif reading is None:
                    out += self._lost(ident, server, "gone", mono)
                elif reading.failure:
                    out += self._lost(ident, server, reading.failure, mono)
                else:
                    if not entry["model"] and reading.model:
                        entry["model"] = one_line(self.redact(reading.model), 60)
                    out += self._judge(ident, reading, seen, mono)
        self._write_meta(KNOWN_META, self.known)
        self.interval_s = self.cfg.interval_s
        if self.on_battery:
            self.interval_s = min(ON_BATTERY_S, self.cfg.interval_s)
        self.checked = True
        # Only a look that really saw it on battery makes the hold longer: a UPS that stops
        # answering is waited for no longer than one that says the power is back.
        fresh = any(
            s.fresh and s.reading is not None and on_battery(s.reading.flags)
            for s in self._seen.values()
        )
        fresh = fresh or bool(self.laptop and self.laptop.on_battery)
        self.hold.looked(fresh, told or self._told(), self._power_is_back())
        return out

    def _power_is_back(self) -> bool:
        """Whether something says so now, and nothing that ran on battery has gone silent."""
        seen = [s for s in self._seen.values() if s.reading is not None]
        if any(on_battery(s.reading.flags) for s in seen if s.reading):
            return False
        ups_line = any(s.fresh and s.reading and "OL" in s.reading.flags for s in seen)
        reading = self.laptop.reading if self.laptop else None
        return ups_line or bool(reading and reading.plugged)

    def _told(self) -> bool:
        """Whether a power failure is reported just now."""
        ups_told = any("" in e["said"] for e in self.known.values())
        return ups_told or bool(self.laptop and self.laptop.told)

    async def _battery(self, most_apart: float) -> list[Signal]:
        return [] if self.laptop is None else await self.laptop.look(most_apart)

    def _of(self, server: Server) -> list[str]:
        return [i for i in self.known if i.partition("/")[0] == server.ident]

    # -- what is shown ------------------------------------------------------------------------

    @property
    def on_battery(self) -> bool:
        """A UPS, or a laptop that stays plugged in."""
        return self._ups_on_battery() or bool(self.laptop and self.laptop.on_battery)

    def _ups_on_battery(self) -> bool:
        """As the last look says, or the last one that reached it a few minutes ago."""
        now = self.clock()
        return any(
            s.reading is not None
            and on_battery(s.reading.flags)
            and (s.lost_since is None or now - s.lost_since < LOST_AFTER_S)
            for s in self._seen.values()
        )

    @property
    def unanswered(self) -> list[str]:
        """Addresses of programs that never answered."""
        return [e["name"] for i, e in self.known.items() if "/" not in i]

    def views(self) -> list[UpsView]:
        """Every UPS that is known, and the battery of a laptop."""
        views = []
        if self.laptop and (found := self.laptop.view()):
            views.append(UpsView(laptop_battery.NAME, laptop=True, **found))
        for ident, entry in self.known.items():
            if "/" not in ident:
                continue
            seen = self._seen.get(ident)
            reading = seen.reading if seen else None
            name, model = entry["name"], entry["model"]
            if seen is None or not seen.fresh or reading is None:
                lost = seen is not None and seen.lost_since is not None
                state = "no connection" if lost else "not looked at yet"
                views.append(UpsView(name, model, state, None, lost))
                continue
            flags = reading.flags
            battery = on_battery(flags)
            if _critical(reading):
                state = "battery almost empty"
            elif battery:
                state = "on battery"
            elif "CAL" in flags:
                state = "calibrating"
            elif "OL" in flags:
                state = "on line"
            else:
                state = "state not known"
            if "RB" in flags:
                state += ", replace the battery"
            if "OVER" in flags:
                state += ", overloaded"
            views.append(
                UpsView(
                    name,
                    model,
                    state,
                    battery,
                    battery or _critical(reading) or bool(flags & {"RB", "OVER"}),
                    reading.charge,
                    reading.runtime_s,
                    reading.load,
                )
            )
        return views

    def lines(self) -> list[str]:
        """For the evidence of an incident."""
        out = []
        for view in self.views():
            said = [view.state]
            if view.charge is not None:
                said.append(f"charge {_percent(view.charge)}")
            if view.runtime_s is not None:
                said.append(f"{view.runtime_s // 60:.0f} min left")
            if view.load is not None:
                said.append(f"load {_percent(view.load)}")
            if view.health is not None:
                said.append(f"holds {_percent(view.health)} of what it held when new")
            model = f" ({view.model})" if view.model else ""
            name = "Battery of this computer" if view.laptop else f"UPS {view.name}"
            out.append(f"{name}{model}: {', '.join(said)}")
        return out


def _tenth(charge: float | None) -> int | None:
    return None if charge is None else int(charge // 10)
