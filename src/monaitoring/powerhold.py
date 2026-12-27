"""One message for a power failure (#95).

While this computer runs on battery, and 10 minutes after the power is back, something outside
of it that begins to fail opens no incident of its own: the router, the switch and the NAS are
dark for the same reason. It is noted in the history of the power incident, once for each
thing. The hold never lasts longer than 2 hours after the power failed. Every check says its
failure again at each look, so what still fails when the hold ends is told then. Nothing is
lost, it only waits.

The hold is kept in one `meta` row, so that it survives a restart. The power detector says
when it begins and ends; `Monitor._process` asks it.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import sqlite3
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .connection import way_out
from .containers import own_addresses
from .models import INTERNET_KEY, OUTAGE_MARKER, Signal, SignalRecord, SignalStatus, one_line
from .store import Store, is_storage_error

META = "power_hold"
HOLD_S = 600.0  # after the power is back
MOST_S = 2 * 3600.0  # after the power failed, also while still on battery
NOTE_CHARS = 200  # of the message of a failed check
SAVE_S = 60.0  # the end is written this often, not every look
MOST_HELD = 200
NAMED = 5  # things named in "Recovered"
RESOLV = Path("/etc/resolv.conf")
UPSTREAM = Path("/run/systemd/resolve/resolv.conf")
# Name servers of this computer that only pass questions on.
_STUBS = frozenset({"127.0.0.53", "127.0.0.54", "127.0.0.11"})
# Interfaces behind which containers and virtual machines of this computer are.
_OWN_NETWORKS = ("docker", "br-", "podman", "cni", "veth", "virbr", "lxc", "lxd", "incus")

# What is kept of each thing that waits.
_KEPT = ("subject", "source", "ts", "message", "outage", "since", "back", "noted", "back_noted")


def _time(text: str) -> datetime:
    at = datetime.fromisoformat(text)
    if at.tzinfo is None:
        raise ValueError("a time without a zone")
    return at


def on_this_computer(address: str) -> bool:
    """Whether an IP address is this computer, or one of its containers or virtual machines.
    Only the kernel is asked, nothing is sent."""
    text = address.partition("%")[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or str(ip) in own_addresses():
        return True
    try:
        name = socket.if_indextoname(way_out(text))
    except (OSError, ValueError):  # there is no way: not one of ours
        return False
    return name == "lo" or name.startswith(_OWN_NETWORKS)


def _name_servers(path: Path) -> list[str]:
    try:
        lines = path.read_text(errors="replace")[:65536].splitlines()
    except OSError:
        return []
    return [w[1] for line in lines if len(w := line.split()) > 1 and w[0] == "nameserver"]


def resolver_elsewhere() -> bool:
    """Whether the name server of this computer is another computer."""
    servers = _name_servers(RESOLV)
    if servers and set(servers) <= _STUBS:
        servers = _name_servers(UPSTREAM)
    return not servers or any(not on_this_computer(s) for s in servers)


def meanwhile_line(records: Sequence[SignalRecord], back: datetime, now: datetime) -> str:
    """For "Recovered" of a power failure: what else failed, else "". Read from the history
    of the incident, so it is the same after a restart. `back`: when the power was back."""
    notes = [r for r in records if "held" in r.details]
    if not notes:
        return ""
    # An incident that was opened again has the notes of the power failure before too.
    latest = max(str(r.details.get("episode", "")) for r in notes)
    names: dict[str, None] = {}
    with_internet: set[str] = set()  # failed only because the internet was away
    away: dict[str, datetime] = {}  # "network:internet" -> since when
    away_for: float | None = None
    for record in notes:
        if str(record.details.get("episode", "")) != latest:
            continue
        key = str(record.details["held"])
        if record.status is SignalStatus.FAILING:
            names[one_line(record.subject, 80)] = None
            if record.details.get("outage"):
                with_internet.add(one_line(record.subject, 80))
            if record.subject == "internet":
                since = record.details.get("since")
                try:
                    away[key] = datetime.fromisoformat(str(since))
                except ValueError:
                    away[key] = record.ts
        elif key in away:
            away_for = (record.ts - away.pop(key)).total_seconds()
    listed = [n for n in names if "internet" not in names or n not in with_internet]
    more = f" and {len(listed) - NAMED} more" if len(listed) > NAMED else ""
    text = f"Also failed in that time: {', '.join(listed[:NAMED])}{more}."
    if away_for is not None:
        text += f" No internet for {max(1, round(away_for / 60))} min."
    until = back + timedelta(seconds=HOLD_S)
    if latest:  # the episode is when the power failed
        until = min(until, datetime.fromisoformat(latest) + timedelta(seconds=MOST_S))
    if now < until:
        text += f" What is still broken in {HOLD_S / 60:.0f} minutes gets its own message."
    return text


class PowerHold:
    def __init__(self, store: Store, now: Callable[[], datetime]) -> None:
        self.store = store
        self.now = now
        self.until: datetime | None = None
        self.back = True  # the power was back since the last failure
        self.told = False  # a message about this power failure went out
        self.incident: int | None = None  # where the held things are noted
        self.began = ""  # which power failure the notes are of
        # key -> what is to be noted
        self.held: dict[str, dict[str, Any]] = {}
        self._written = ""
        self._written_until: datetime | None = None
        self._load()

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
            if not text:
                return
            data = json.loads(text)
            until = _time(data["until"]) if data["until"] else None
            incident, began = data["incident"], str(data["began"])
            if until:
                _time(began)
            held = {}
            for key, entry in list(data["held"].items())[:MOST_HELD]:
                for at in (entry["ts"], entry["back"] or entry["ts"]):
                    _time(at)
                held[str(key)] = {name: entry[name] for name in _KEPT}
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return  # damaged: nothing is held
        self.until = until
        self.told = bool(data.get("told"))
        self.back = data.get("back") is True
        self.incident = incident if isinstance(incident, int) else None
        self.held, self.began = held, began
        self._written, self._written_until = text, self.until

    def save(self) -> None:
        """When something changed. An end that only moves on is written once a minute, and
        in full with every other change: after a restart the hold is not cut short."""
        until, written = self.until, self._written_until
        if until and written and abs((until - written).total_seconds()) < SAVE_S:
            if self._json(written) == self._written:
                return
        text = self._json(until)
        if text == self._written or (not self._written and until is None):
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next change or look
        self._written, self._written_until = text, until

    def _json(self, until: datetime | None) -> str:
        return json.dumps(
            {
                "until": until and until.isoformat(),
                "told": self.told,
                "back": self.back,
                "began": self.began,
                "incident": self.incident,
                "held": self.held,
            }
        )

    def holding(self) -> bool:
        if self.until is None:
            return False
        now = self.now()
        # A clock that was set back must not make the hold last for hours.
        return now < self.until <= now + timedelta(seconds=HOLD_S + SAVE_S)

    def looked(self, on_battery: bool, told: bool, back: bool) -> None:
        """After each look of the power detector. `told`: a power failure is reported.
        `back`: it says that the power is there, which a UPS without an answer does not."""
        if on_battery:
            now = self.now()
            if self.back or self.until is None:  # a new power failure
                self.told, self.incident, self.held = False, None, {}
                self.began, self.back = now.isoformat(), False
            # A broken UPS says "on battery" for days: what is dark is told after 2 hours.
            last = datetime.fromisoformat(self.began) + timedelta(seconds=MOST_S)
            self.until = min(now + timedelta(seconds=HOLD_S), last)
        elif back:
            self.back = True
        self.told = self.told or (told and self.holding())
        # A pull of the plug that was over before anybody was told: nothing to wait for.
        if not on_battery and not self.told:
            self.until = None
        self.save()

    def outage(self, signal: Signal, outside: Callable[[Signal], bool]) -> bool:
        """Whether this failure waits; it is then noted. `outside` asks the checks."""
        if signal.cause_marker != OUTAGE_MARKER and not outside(signal):
            return False
        key = signal.key
        if key not in self.held and len(self.held) < MOST_HELD:
            internet = key == INTERNET_KEY
            self.held[key] = {
                "subject": signal.subject,
                "source": signal.source,
                "ts": signal.ts.isoformat(),
                "message": one_line(signal.message, NOTE_CHARS) or "failed",
                "outage": signal.cause_marker == OUTAGE_MARKER and not internet,
                "since": signal.details.get("since") if internet else None,
                "back": None,
                "noted": False,
                "back_noted": False,
            }
            self.save()
        return True

    def answers(self, signal: Signal) -> None:
        """An "ok" of something that was held."""
        entry = self.held.get(signal.key) if self.holding() else None
        if entry is not None and not entry["back"]:
            entry["back"] = signal.ts.isoformat()
            self.save()

    def note(self, incident_id: int) -> None:
        """Write what is held into the history of the power incident."""
        if self.incident != incident_id:
            self.incident = incident_id
            for entry in self.held.values():
                entry["noted"] = entry["back_noted"] = False
        for key, entry in self.held.items():
            details: dict[str, Any] = {"held": key, "episode": self.began}
            if entry.get("outage"):
                details["outage"] = True
            if entry["since"]:
                details["since"] = entry["since"]
            due = [("noted", entry["ts"], SignalStatus.FAILING, entry["message"])]
            if entry["back"]:
                due.append(("back_noted", entry["back"], SignalStatus.OK, "answers again"))
            for flag, at, status, message in due:
                if entry[flag]:
                    continue
                signal = Signal(
                    source=entry["source"],
                    subject=entry["subject"],
                    status=status,
                    message=message,
                    ts=datetime.fromisoformat(at),
                    details=details,
                )
                try:
                    self.store.add_signal(signal, incident_id)
                except sqlite3.DatabaseError as exc:
                    if not is_storage_error(exc):
                        raise
                    return  # again with the next look
                entry[flag] = True
        self.save()
