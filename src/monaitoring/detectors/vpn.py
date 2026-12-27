"""The VPN: Tailscale, and tunnels with an address on the other side. Only reads.

Tailscale is found by itself. Two subjects: `Tailscale` (logged out, or no connection to its
servers) and `Tailscale login` (the key of this computer ends or has ended). Each tunnel of
`detectors.vpn.tunnels` has the subject of its interface (`wg0`) and one for each address
(`wg0 to 10.0.0.1`).

`meta` keeps whether Tailscale ever ran here (else nothing is said about it) and until when
its login holds, so that a logout is still noticed after a restart. Times and looks "in a
row" are lost by a restart, and after a gap such as a sleep.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import sqlite3
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from .. import tailscale
from ..config import VpnDetector as VpnSettings
from ..config import tunnel_address
from ..connection import Outside
from ..containers import own_addresses
from ..models import (
    LOGIN_ENDS,
    OUTAGE_MARKER,
    TUNNEL_MARKER,
    Severity,
    Signal,
    SignalStatus,
    one_line,
    utcnow,
)
from ..onethread import OneThread
from ..store import Store, is_storage_error
from . import NOT_IN_CONFIG, netcheck
from .network import held_interval, interface_up, with_internet

log = logging.getLogger(__name__)

SOURCE = "vpn"
TAILSCALE = "Tailscale"
LOGIN = LOGIN_ENDS
META = "vpn_tailscale"
LOOKS = 3  # failed looks in a row before a tunnel is a problem
LOGGED_OUT_S = 300.0  # renewing a login passes through "logged out"
OFFLINE_S = 600.0
GONE_S = 600.0  # without a socket, before what is open is closed
# How long before its end the login is a problem: less than 15 days reads "14 days".
ENDS_MINOR = timedelta(days=15)
ENDS_MAJOR = timedelta(days=4)
RENEWED_BY = timedelta(hours=1)  # an end that is later by this: a new key
SHORTEST_LIFE = timedelta(hours=23)  # an admin can choose 1 to 180 days
ANSWER_S = 5.0
TAILSCALE_INTERFACE = "tailscale0"

RENEW = (
    "Run sudo tailscale up --force-reauth at the computer itself or over your home network, "
    "not over Tailscale: that connection breaks. Or switch the end of the key off for this "
    "computer in the admin console (Machines, the menu of the computer, Disable key expiry)."
)
LOG_IN = (
    "Run sudo tailscale up and open the address that it prints; if it was wanted, press Resolve."
)
APPROVE = (
    "Approve this computer in the Tailscale admin console under Machines; if it was not meant "
    "to be in the network, press Resolve."
)
LOG_IN_AGAIN = (
    "Run sudo tailscale up at the computer itself or over your home network and open the "
    "address that it prints; if it was wanted, press Resolve."
)
RECONNECT = (
    "Look at what tailscale status says on this computer; "
    "sudo systemctl restart tailscaled often helps."
)
OTHER_SIDE = (
    "Check that the computer or router at the other end is on and online, then restart the "
    "tunnel on this computer."
)


def since_boot() -> float:
    """Seconds, with the time that the computer slept."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def is_own(address: str, own: frozenset[str]) -> bool:
    """Whether this computer answers at `address` itself."""
    try:
        found = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    return found.is_loopback or str(found) in own


def wireguard(sys_net: Path) -> list[str]:
    """The interfaces that are WireGuard tunnels."""
    found = []
    try:
        names = sorted(p.name for p in sys_net.iterdir())
    except OSError:
        return []
    for name in names:
        try:
            said = (sys_net / name / "uevent").read_text(errors="replace")
        except OSError:
            continue
        if "DEVTYPE=wireguard" in said.split():
            found.append(name)
    return found


@dataclass(frozen=True)
class _Links:
    up: dict[str, bool]  # the interfaces of `tunnels`
    unchecked: list[str]  # WireGuard interfaces that nothing is written about
    own: frozenset[str]  # the addresses of this computer


@dataclass
class _Memory:
    ran: bool = False  # it was `Running` at least once
    expiry: datetime | None = None  # of the key, as last seen while it ran
    life: timedelta | None = None  # how long the key lives, once a renewal was seen
    # "out" or "ended" -> since when that is told, for the Resolve button
    said: dict[str, datetime] = field(default_factory=dict)

    def dump(self) -> str:
        return json.dumps(
            {
                "ran": self.ran,
                "expiry": self.expiry.isoformat() if self.expiry else None,
                "life_s": self.life.total_seconds() if self.life else None,
                "said": {k: v.isoformat() for k, v in self.said.items()},
            },
            sort_keys=True,
        )

    @classmethod
    def load(cls, text: str | None) -> _Memory:
        """Anything that does not look like what `dump` wrote counts as nothing."""
        try:
            data = json.loads(text or "{}")
            expiry, life = data.get("expiry"), data.get("life_s")
            return cls(
                ran=data.get("ran") is True,
                expiry=datetime.fromisoformat(expiry) if expiry else None,
                life=timedelta(seconds=life) if life else None,
                said={k: datetime.fromisoformat(v) for k, v in data.get("said", {}).items()},
            )
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            return cls()

    def limits(self) -> tuple[timedelta, timedelta]:
        """(minor, major): from when on the end of the key is a problem. An admin can let
        keys live for a week only: then 14 days would be a problem that never ends."""
        if self.life is None:
            return ENDS_MINOR, ENDS_MAJOR
        return min(ENDS_MINOR, self.life / 3), min(ENDS_MAJOR, self.life / 6)


class VpnDetector:
    name = "vpn"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: VpnSettings,
        store: Store,
        close: Callable[[int, str, str, str], None],
        *,
        elsewhere: Iterable[str] = (),
        outside: Outside | None = None,
        redact: Callable[[str], str] = str,
        sys_net: Path = Path("/sys/class/net"),
        own: Callable[[], list[str]] = own_addresses,
        now: Callable[[], datetime] = utcnow,
        clock: Callable[[], float] = since_boot,
    ) -> None:
        self.cfg = cfg
        self.interval_s: float = cfg.interval_s
        self.store = store
        self.close = close
        # Interfaces of network.vpn_interfaces: that check says whether they are up.
        self.elsewhere = frozenset(elsewhere)
        self.outside = outside
        self.redact = redact
        self.sys_net = sys_net
        self.own = own
        self.now = now
        self.clock = clock
        self._reader: OneThread[_Links] = OneThread("vpn")
        self._last: float | None = None
        self._since: dict[str, float] = {}  # "out", "offline", "gone" -> since when
        self._fails: dict[str, int] = {}  # tunnel subject -> looks in a row
        # tunnel subject -> how often the connection had come back when it last failed
        self._failed_in: dict[str, int] = {}
        # For the coverage page.
        self.checked = False
        self.tailscale = ""  # "": nothing to say; "watched", "off", "silent" or "gone"
        self.unchecked: list[str] = []
        self.own_addresses: list[str] = []  # tunnel subjects that ask this computer itself
        self.no_ping: set[str] = set()  # tunnel subjects that the kernel gives no socket
        try:
            text = store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            text = None
        self.memory = _Memory.load(text)
        self._saved = self.memory.dump()

    def not_watched(self, key: str) -> str | None:
        subject = key.removeprefix(f"{SOURCE}:")
        if subject in (TAILSCALE, LOGIN):
            return NOT_IN_CONFIG if self.cfg.tailscale is False else None
        for name, entries in self.cfg.tunnels.items():
            if subject == name and name not in self.elsewhere:
                return None
            if subject in (f"{name} to {entry}" for entry in entries):
                return None
        return NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        mono = self.clock()
        # After a gap (the computer slept, a check hung) nothing is "in a row".
        if self._last is not None and mono - self._last > max(3 * self.cfg.interval_s, 90):
            self._since.clear()
            self._fails.clear()
        self._last = mono
        try:
            links = await self._reader.run(self._read_links, 3.0)
        except (OSError, TimeoutError, RuntimeError) as exc:
            log.debug("cannot read the interfaces: %s", exc)
            links = None
        asked = [
            (name, entry)
            for name, entries in self.cfg.tunnels.items()
            if links is not None and links.up[name]
            for entry in entries
        ]
        began = 0.0 if self.outside is None else self.outside.connection.clock()
        # All at once: a dead tunnel delays neither the next one nor Tailscale.
        status, answers = await asyncio.gather(
            self._ask_tailscale(),
            asyncio.gather(*(self._reach(entry) for _, entry in asked)),
        )
        out: list[Signal] = []
        if status is not None:
            out += await self._tailscale(status, mono)
        if links is not None:
            out += await self._tunnels(links, asked, answers, began)
        self._save()
        self.checked = True
        if self.outside is None:
            return out
        self.interval_s = held_interval(self.cfg.interval_s, self.outside, f"{SOURCE}:")
        return with_internet(self.outside.connection, out)

    def _signal(
        self,
        subject: str,
        headline: str,
        message: str,
        advice: str,
        severity: Severity,
        *,
        marker: str | None = None,
        worse: bool = False,
        tunnel: str = "",
    ) -> Signal:
        """`tunnel`: the interface, when it lets nothing through. What is behind it has the
        same marker (devices.py), and this says more than that."""
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=message,  # without numbers, or each look would be a line of the history
            title=one_line(f"{subject}: {headline}", 200),
            severity=severity,
            ts=self.now(),
            retitle=True,
            new_numbers=True,  # "ends in 13 days" counts down
            worse=worse,
            cause_marker=marker or (f"{TUNNEL_MARKER}{tunnel}" if tunnel else None),
            headline=bool(tunnel),
            details={"what_to_do": advice, "more": advice},
        )

    def _ok(self, subject: str, message: str) -> Signal:
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.OK,
            message=message,
            ts=self.now(),
        )

    def _save(self) -> None:
        """Only when it changed: not a write every minute."""
        text = self.memory.dump()
        if text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next check
        self._saved = text

    # -- Tailscale ---------------------------------------------------------------------------

    async def _ask_tailscale(self) -> tailscale.Answer | None:
        path = self.cfg.tailscale
        if path is False:
            return None
        return await tailscale.ask(tailscale.SOCKET if path == "auto" else path)

    async def _internet_works(self) -> bool:
        """False also when nobody knows: `internet: false`, or it never worked."""
        if self.outside is None:
            return False
        connection = self.outside.connection
        return await connection.current() == "ok" and connection.memory.worked

    def _lasting(self, what: str, mono: float, wait_s: float) -> bool:
        return mono - self._since.setdefault(what, mono) >= wait_s

    def _end(self, subject: str, note: str) -> None:
        """Close its open problem without a message."""
        key = f"{SOURCE}:{subject}"
        try:
            for incident_id, found, name in self.store.active_failing_keys(key):
                if found == key:
                    self.close(incident_id, found, name, note)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise

    def _resolved_by_hand(self) -> None:
        """A person pressed Resolve on a logout: it was wanted. Tailscale is forgotten
        until it runs again."""
        for kind, subject in (("out", TAILSCALE), ("ended", LOGIN)):
            since = self.memory.said.get(kind)
            if since is None:
                continue
            try:
                if self.store.resolved_by_hand(f"{SOURCE}:{subject}", since):
                    self.memory = _Memory()
                    return
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise

    async def _tailscale(self, answer: tailscale.Answer, mono: float) -> list[Signal]:
        status = answer.status
        state = "" if status is None else status.state
        # A stretch is over as soon as one look does not see it.
        for what, holds in (
            ("gone", answer.failure == tailscale.GONE),
            ("out", state in ("NeedsLogin", "NeedsMachineAuth")),
            ("offline", state == "Starting" or (state == "Running" and not status.online)),  # type: ignore[union-attr]
        ):
            if not holds:
                self._since.pop(what, None)
        if state == "Running":
            self.memory.ran = True
            self.memory.said.pop("out", None)
        else:
            self._resolved_by_hand()
        if status is None:
            if answer.failure == tailscale.SILENT:
                self.tailscale = "silent"
                return []
            self.tailscale = "gone" if self.memory.ran else ""
            if self.memory.ran and self._lasting("gone", mono, GONE_S):
                for subject in (TAILSCALE, LOGIN):
                    self._end(subject, "Tailscale is not running")
            return []
        if not self.memory.ran:
            self.tailscale = ""  # installed, and not used
            return []
        self.tailscale = "off" if state == "Stopped" else "watched"
        if state == "Stopped":
            # A person did it. The key still ends: what is open about the login stays, or
            # it would be told again at every `tailscale up`.
            self._end(TAILSCALE, "Tailscale is switched off")
            return []
        if state in ("NeedsLogin", "NeedsMachineAuth"):
            return self._logged_out(status, mono)
        if state not in ("Starting", "Running"):
            return []
        out = []
        if state == "Running" and status.online:
            out.append(self._ok(TAILSCALE, "connected again"))
        elif not await self._internet_works():
            self._since.pop("offline", None)
        elif self._lasting("offline", mono, OFFLINE_S):
            headline = "no connection to its servers"
            out.append(self._signal(TAILSCALE, headline, headline, RECONNECT, Severity.MINOR))
        if state == "Running":
            out += self._login(status)
        return out

    def _logged_out(self, status: tailscale.Status, mono: float) -> list[Signal]:
        if not self._lasting("out", mono, LOGGED_OUT_S):
            return []
        now = self.now()
        ends = status.expiry or self.memory.expiry
        ended = status.expired or (ends is not None and ends <= now)
        if status.state == "NeedsLogin" and ended:
            self._end(TAILSCALE, "told as the login that has ended")
            first = "ended" not in self.memory.said
            self.memory.said.setdefault("ended", now)
            self.memory.said.pop("out", None)
            message = "the key of this computer has ended"
            return [
                self._signal(
                    LOGIN,
                    "has ended",
                    message,
                    LOG_IN_AGAIN,
                    Severity.MAJOR,
                    worse=first,
                    tunnel=TAILSCALE_INTERFACE,
                )
            ]
        self._end(LOGIN, "this computer is not logged in now")
        self.memory.said.setdefault("out", now)
        headline, advice = "this computer is logged out", LOG_IN
        if status.state == "NeedsMachineAuth":
            headline, advice = "an admin must approve this computer", APPROVE
        return [
            self._signal(
                TAILSCALE,
                headline,
                headline,
                advice,
                Severity.MAJOR,
                tunnel=TAILSCALE_INTERFACE,
            )
        ]

    def _login(self, status: tailscale.Status) -> list[Signal]:
        """About the end of the key, while it runs."""
        if not status.ends:
            self.memory.expiry = None
            self.memory.said.pop("ended", None)
            return [self._ok(LOGIN, "the key of this computer does not end")]
        if status.expiry is None:
            return []  # cannot be read
        left = status.expiry - self.now()
        if left <= timedelta(0):
            return []  # it runs, so our clock is wrong
        before = self.memory.expiry
        # Under a day it is only "Temporarily extend key" in the admin console.
        if before and status.expiry - before > RENEWED_BY and left > SHORTEST_LIFE:
            self.memory.life = left
        self.memory.expiry = status.expiry
        self.memory.said.pop("ended", None)
        minor, major = self.memory.limits()
        if left >= minor:
            return [self._ok(LOGIN, "the login does not end soon")]
        days = left.days
        ends = (
            f"ends in {days} day{'' if days == 1 else 's'}" if days else "ends in less than a day"
        )
        severity = Severity.MAJOR if left < major else Severity.MINOR
        message = "the key of this computer ends soon"
        return [self._signal(LOGIN, ends, message, RENEW, severity)]

    # -- tunnels ------------------------------------------------------------------------------

    def _read_links(self) -> _Links:
        written = self.elsewhere | set(self.cfg.tunnels)
        return _Links(
            up={name: interface_up(name, self.sys_net) for name in self.cfg.tunnels},
            unchecked=[n for n in wireguard(self.sys_net) if n not in written],
            own=frozenset(self.own()),
        )

    async def _reach(self, entry: str) -> netcheck.Answer | None:
        """None: pings are not allowed."""
        host, port = tunnel_address(entry)
        if port is not None:
            return await netcheck.tcp(host, port, ANSWER_S)
        try:
            return await netcheck.ping(host, ANSWER_S)
        except netcheck.PingNotAllowed:
            return None

    async def _tunnels(
        self,
        links: _Links,
        asked: list[tuple[str, str]],
        answers: list[netcheck.Answer | None],
        began: float,
    ) -> list[Signal]:
        self.unchecked = links.unchecked
        out: list[Signal] = []
        keys = set()
        for name, up in links.up.items():
            if name not in self.elsewhere:
                keys.add(f"{SOURCE}:{name}")
                out += await self._judge(
                    name,
                    None if up else f"{name} is down or missing",
                    f"{name} is up",
                    "the tunnel interface is down or missing",
                    f"Start the program that makes {name}; for WireGuard with wg-quick: "
                    f"sudo systemctl restart wg-quick@{name}.",
                    began,
                    name,
                )
            if not up:  # one problem, one message: nothing about its addresses
                for entry in self.cfg.tunnels[name]:
                    self._fails.pop(f"{name} to {entry}", None)
        own, no_ping = [], set()
        for (name, entry), answer in zip(asked, answers, strict=True):
            subject = f"{name} to {entry}"
            keys.add(f"{SOURCE}:{subject}")
            if answer is None:
                no_ping.add(subject)
                self._fails.pop(subject, None)
                continue
            host = tunnel_address(entry)[0]
            if is_own(host, links.own) or (answer.peer and is_own(answer.peer, links.own)):
                own.append(subject)
            out += await self._judge(
                subject,
                None if answer.error is None else self.redact(answer.error),
                "it answers",
                "the other side does not answer",
                OTHER_SIDE,
                began,
                name,
            )
        self.own_addresses, self.no_ping = own, no_ping
        if self.outside is not None:
            self.outside.keep(f"{SOURCE}:", keys)
        return out

    async def _judge(
        self,
        subject: str,
        error: str | None,
        fine: str,
        headline: str,
        advice: str,
        began: float,
        tunnel: str,
    ) -> list[Signal]:
        """A problem after `LOOKS` failures in a row. While the internet is away it belongs
        to that incident."""
        key = f"{SOURCE}:{subject}"
        outside = self.outside
        if error is None:
            self._fails.pop(subject, None)
            self._failed_in.pop(subject, None)
            if outside is not None:
                outside.forget(key)
            return [self._ok(subject, fine)]
        came_back = 0 if outside is None else outside.connection.recoveries
        if self._failed_in.get(subject, came_back) != came_back:
            self._fails.pop(subject, None)  # what failed while the connection was away
        self._failed_in[subject] = came_back
        fails = self._fails.get(subject, 0) + 1
        self._fails[subject] = fails
        if fails < LOOKS:
            return []
        marker = None
        if outside is not None and outside.connection.memory.worked:
            verdict = await outside.judge(key, began)
            if verdict == "report" and outside.connection.recoveries != came_back:
                verdict = "old"  # it came back while we asked
            if verdict == "old":
                self._fails.pop(subject, None)
            if verdict in ("old", "hold"):
                return []
            if verdict == "outage":
                marker = OUTAGE_MARKER
        return [
            self._signal(
                subject, headline, error, advice, Severity.MAJOR, marker=marker, tunnel=tunnel
            )
        ]
