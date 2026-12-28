"""One silent device is one problem (#92): which checks are on the same computer, and why
they are silent.

Two checks are on the same device when their addresses name the same host, or when their last
good answers came from the same address. Only other computers count: what runs here is joined
by its service already. When nothing answers at a device, and no check of it was reached in
this round, its failing checks get one cause marker, so that the engine makes one incident of
them: `tunnel:<interface>` when the tunnel on the way is silent too, else `device:<address>`.

Only the kernel is asked (ways, neighbour table), in a thread. A tunnel is asked at most once
a round, and only when something behind it is silent.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import sqlite3
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .. import tailscale
from ..config import VpnDetector as VpnSettings
from ..config import tunnel_address
from ..connection import Neighbours, Outside, is_public, read_neighbours, route_to
from ..models import DEVICE_MARKER, OUTAGE_MARKER, TUNNEL_MARKER, Signal, SignalStatus
from ..onethread import OneThread
from ..powerhold import on_this_computer
from ..store import Store, is_storage_error
from . import netcheck
from .network import interface_up
from .vpn import TAILSCALE_INTERFACE

log = logging.getLogger(__name__)

# What still fails this long after its device was reached again is a problem of its own.
BACK_S = 300.0
NAMED = 5
ASK_S = 5.0
_IFF_LOOPBACK = 0x8
_IFF_NOARP = 0x80
_REACHABLE = 0x02
_DEAD = 0x01 | 0x20  # INCOMPLETE, FAILED: it was asked and did not answer
# The kernel believes an answer for up to 45 s: before this, "the card still answers" can be
# what is left of the time when the device ran.
REACHABLE_AFTER_S = 60.0

CARD_SILENT = "Its network card does not answer, so it is switched off, asleep or not connected."
CARD_ANSWERS = (
    "Its network card still answers, so it hangs, or a firewall on it drops the question."
)


@dataclass(frozen=True)
class Seen:
    """One check of this round."""

    name: str
    host: str  # as the address of the check names it
    addresses: tuple[str, ...]  # as far as they are known
    reached: bool | None  # False: no connection came about. None: cannot be told
    ping: bool


@dataclass
class _Looked:
    local: set[str] = field(default_factory=set)  # addresses of this computer
    ways: dict[str, str] = field(default_factory=dict)  # address -> interface to it


def _listed(names: list[str]) -> str:
    if len(names) > NAMED:
        return f"{', '.join(names[:NAMED])} and {len(names) - NAMED} more"
    if len(names) > 1:
        return f"{', '.join(names[:-1])} and {names[-1]}"
    return names[0]


def _fail_too(names: list[str]) -> str:
    return f"{_listed(names)} fail{'s' if len(names) == 1 else ''} too."


class Devices:
    def __init__(
        self,
        store: Store,
        vpn: VpnSettings | None,
        outside: Outside | None = None,
        *,
        sys_net: Path = Path("/sys/class/net"),
        local: Callable[[str], bool] = on_this_computer,
        route: Callable[[str], tuple[int, bool]] = route_to,
        neighbours: Neighbours = read_neighbours,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store = store
        self.vpn = vpn
        self.outside = outside
        self.sys_net = sys_net
        self.local = local
        self.route = route
        self.neighbours = neighbours
        self.clock = clock
        self._thread: OneThread[_Looked] = OneThread("devices")
        self._table: OneThread[dict[str, tuple[str, bool]]] = OneThread("device neighbours")
        self._via: dict[str, str] = {}  # check -> interface of its last good answer
        self._up: dict[str, float] = {}  # check -> since when its device is reached
        self._answered: dict[str, float] = {}  # check -> when it was reached last
        self._started = clock()  # as good as an answer: what came before is not known
        self._tunnel_up: dict[str, float] = {}  # interface -> since when it answers
        self._markers: dict[str, str] = {}  # address -> marker, of the silent ones

    def marker_of(self, address: str) -> str:
        """For what else is on a silent server, such as a network folder."""
        return self._markers.get(address) or f"{DEVICE_MARKER}{address}"

    # -- the kernel, in a thread --------------------------------------------------------

    def _look(self, addresses: set[str]) -> _Looked:
        out = _Looked()
        for address in addresses:
            if self.local(address):
                out.local.add(address)
                continue
            try:
                index = self.route(address)[0]
                if index:
                    out.ways[address] = socket.if_indextoname(index)
            except (OSError, ValueError, struct.error):
                pass  # no way: nothing is remembered
        return out

    def _cards(self, asked: dict[str, tuple[str, ...]]) -> dict[str, tuple[str, bool]]:
        """For each marker (what the neighbour table says about its addresses, whether one
        of them is in a network of this computer). The table is read once for all."""
        table: dict[tuple[int, str], list[int]] = {}
        for index, address, state in self.neighbours():
            table.setdefault((index, address), []).append(state)
        return {marker: self._card(addresses, table) for marker, addresses in asked.items()}

    def _card(
        self, addresses: tuple[str, ...], table: dict[tuple[int, str], list[int]]
    ) -> tuple[str, bool]:
        found: set[str] = set()
        here = False
        for address in addresses:
            index, gateway = self.route(address)
            if not index or gateway:
                continue  # behind a router: the table says nothing about it
            here = True
            flags = self.sys_net / socket.if_indextoname(index) / "flags"
            if int(flags.read_text().strip(), 16) & (_IFF_NOARP | _IFF_LOOPBACK):
                continue  # such as a tunnel: there is no card to ask for
            states = table.get((index, str(ipaddress.ip_address(address.partition("%")[0]))), [])
            if any(s & _REACHABLE for s in states):
                return CARD_ANSWERS, here
            found.add(CARD_SILENT if all(s & _DEAD for s in states) else "")
        return CARD_SILENT if found == {CARD_SILENT} else "", here

    def _advice(
        self, card: tuple[str, bool], addresses: tuple[str, ...], answered_at: float
    ) -> str:
        """About a silent device. "" for what is somebody else's, out on the internet."""
        sentence, here = card
        if sentence == CARD_ANSWERS and self.clock() - answered_at < REACHABLE_AFTER_S:
            sentence = ""
        if sentence:
            return sentence
        here = here or any(not is_public(a) for a in addresses)
        return "Check that it is switched on." if here else ""

    # -- tunnels ------------------------------------------------------------------------

    def _is_tunnel(self, interface: str) -> bool:
        if self.vpn is None:
            return False
        if interface == TAILSCALE_INTERFACE and self.vpn.tailscale is not False:
            return True
        return interface in self.vpn.tunnels

    async def _ask_tunnel(self, interface: str) -> bool | None:
        """Whether something behind a tunnel answers. None: cannot be told."""
        assert self.vpn is not None
        if interface == TAILSCALE_INTERFACE and self.vpn.tailscale is not False:
            path = self.vpn.tailscale
            answer = await tailscale.ask(tailscale.SOCKET if path == "auto" else str(path))
            if answer.failure == tailscale.GONE:
                return False
            if answer.status and answer.status.state in (
                "Stopped",
                "NeedsLogin",
                "NeedsMachineAuth",
            ):
                return False
            if interface not in self.vpn.tunnels:
                return True if answer.status else None
        if not interface_up(interface, self.sys_net):
            return False

        async def one(entry: str) -> bool | None:
            host, port = tunnel_address(entry)
            if port is not None:
                return (await netcheck.tcp(host, port, ASK_S)).reached
            try:
                return (await netcheck.ping(host, ASK_S)).reached
            except netcheck.PingNotAllowed:
                return None

        answers = await asyncio.gather(*(one(e) for e in self.vpn.tunnels[interface]))
        if True in answers:
            return True
        return False if answers and None not in answers else None

    # -- the round ----------------------------------------------------------------------

    def _open_markers(self) -> dict[str, str]:
        try:
            return self.store.active_markers()
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return {}

    async def judge(self, checks: list[Seen], signals: list[Signal]) -> list[Signal]:
        names = {c.name for c in checks}
        self._via = {k: v for k, v in self._via.items() if k in names}
        self._up = {k: v for k, v in self._up.items() if k in names}
        wanted = {a for c in checks for a in c.addresses}
        try:
            looked = await self._thread.run(lambda: self._look(wanted), 3.0)
        except (OSError, TimeoutError, RuntimeError) as exc:
            # Nobody knows which addresses are this computer's: nothing is put together.
            log.debug("cannot ask the kernel about the devices: %s", exc)
            return signals

        for check in checks:
            if check.reached and (
                way := next(filter(None, map(looked.ways.get, check.addresses)), None)
            ):
                self._via[check.name] = way

        devices = self._group(
            [
                c
                for c in checks
                if c.host
                and (
                    any(a not in looked.local for a in c.addresses)
                    if c.addresses
                    else _remote(c.host)
                )
            ]
        )
        now = self.clock()
        failing = {
            s.subject: s
            for s in signals
            if s.source == "probe" and s.status is SignalStatus.FAILING and s.cause_marker is None
        }
        marked: dict[str, list[Seen]] = {}  # marker -> the failing checks that get it
        cards: dict[str, tuple[str, ...]] = {}  # marker -> addresses of its devices
        self._answered = {k: v for k, v in self._answered.items() if k in names}
        self._markers = {}
        answered: dict[str, float] = {}  # marker -> when one of its devices answered last
        through: list[tuple[list[Seen], list[str], str]] = []  # device, addresses, tunnel
        for device in devices:
            addresses = sorted({a for c in device for a in c.addresses})
            way = next((self._via[c.name] for c in device if c.name in self._via), "") or next(
                filter(None, map(looked.ways.get, addresses)), ""
            )
            through.append((device, addresses, way if self._is_tunnel(way) else ""))
        # All at once, so that many silent tunnels do not make the round much longer.
        silent = {
            tunnel
            for device, _, tunnel in through
            if tunnel
            and not any(c.reached for c in device)
            and any(c.reached is False for c in device)
        }
        asked = dict(zip(silent, await asyncio.gather(*map(self._ask_tunnel, silent)), strict=True))
        open_ = self._open_markers()
        used = set(open_.values())
        for device, addresses, tunnel in through:
            if any(c.reached for c in device):
                for check in device:
                    self._up.setdefault(check.name, now)
                    if check.reached:
                        self._answered[check.name] = now
                if tunnel:
                    self._tunnel_up.setdefault(tunnel, now)
                continue
            if not any(c.reached is False for c in device):
                continue
            for check in device:
                self._up.pop(check.name, None)
            if tunnel:
                if asked[tunnel]:
                    self._tunnel_up.setdefault(tunnel, now)
                elif asked[tunnel] is False:
                    self._tunnel_up.pop(tunnel, None)
            if tunnel and asked[tunnel] is False:
                down = self.outside is not None and self.outside.connection.down
                marker = OUTAGE_MARKER if down else f"{TUNNEL_MARKER}{tunnel}"
            else:
                candidates = [*addresses, *sorted({c.host for c in device})]
                marker = _open_marker(
                    open_,
                    used,
                    [c.name for c in device],
                    [f"{DEVICE_MARKER}{x}" for x in candidates],
                )
            last = max(self._answered.get(c.name, self._started) for c in device)
            answered[marker] = max(last, answered.get(marker, last))
            for address in addresses:
                self._markers[address] = marker
            found = [c for c in device if c.name in failing and c.reached is False]
            if found:
                marked.setdefault(marker, []).extend(found)
                cards[marker] = cards.get(marker, ()) + tuple(addresses)

        cards_said: dict[str, tuple[str, bool]] = {}
        wanted_cards = {m: a for m, a in cards.items() if m.startswith(DEVICE_MARKER)}
        if wanted_cards:
            try:
                cards_said = await self._table.run(lambda: self._cards(wanted_cards), 3.0)
            except (OSError, ValueError, struct.error, TimeoutError, RuntimeError) as exc:
                log.debug("cannot read the neighbour table: %s", exc)
        changed: dict[str, Signal] = {}
        leads: list[str] = []
        for marker, group in marked.items():
            # A ping has the title, when there is one. But what is told already in a problem
            # of its own opens nothing, so it cannot be first.
            group.sort(key=lambda c: (_told_apart(open_, c.name, marker), not c.ping))
            lead = group[0].name
            leads.append(lead)
            worst = max((failing[c.name].severity for c in group), key=lambda s: s.rank)
            after = ""
            if marker.startswith(TUNNEL_MARKER):
                after = "Check the tunnel and the computer or router at its other end."
            elif marker.startswith(DEVICE_MARKER):
                card = cards_said.get(marker, ("", False))
                after = self._advice(card, cards[marker], answered[marker])
            for check in group:
                signal = failing[check.name]
                others = [c.name for c in group if c.name != check.name]
                details = dict(signal.details)
                text = " ".join(filter(None, (_before(marker, others), after)))
                if marker != OUTAGE_MARKER and text:
                    details["more"] = text
                update: dict[str, object] = {"cause_marker": marker, "details": details}
                if check.name == lead and not _told_apart(open_, lead, marker):
                    update["severity"] = worst  # else the next one is "worse" at once
                changed[check.name] = signal.model_copy(update=update)

        out = []
        for signal in signals:
            if signal.source == "probe" and signal.status is SignalStatus.FAILING:
                signal = changed.get(signal.subject, signal)
                way = self._via.get(signal.subject, "")
                since = min(self._up.get(signal.subject, now), self._tunnel_up.get(way, now))
                if now - since >= BACK_S:
                    signal = signal.model_copy(update={"details": signal.details | {"alone": True}})
            out.append(signal)
        out.sort(key=lambda s: not (s.source == "probe" and s.subject in leads))
        return out

    def _group(self, checks: list[Seen]) -> list[list[Seen]]:
        parent: dict[str, str] = {}

        def root(key: str) -> str:
            while parent.setdefault(key, key) != key:
                parent[key] = key = parent[parent[key]]
            return key

        for check in checks:
            for address in check.addresses:
                parent[root(f"a {address}")] = root(f"h {check.host}")
        out: dict[str, list[Seen]] = {}
        for check in checks:
            out.setdefault(root(f"h {check.host}"), []).append(check)
        return list(out.values())


def _open_marker(
    open_: dict[str, str], used: set[str], names: list[str], candidates: list[str]
) -> str:
    """The marker that an open incident has already, so that it stays the same when the
    addresses that are known change, as after a restart. Else the first."""
    for name in names:
        if (marker := open_.get(f"probe:{name}", "")).startswith(DEVICE_MARKER):
            return marker
    return next((m for m in candidates if m in used), candidates[0])


def _told_apart(open_: dict[str, str], name: str, marker: str) -> bool:
    """Whether an open problem about this check exists that the others do not join."""
    key = f"probe:{name}"
    return key in open_ and open_[key] != marker


def _remote(host: str) -> bool:
    """For a name of which no address is known."""
    here = host in ("localhost", socket.gethostname().lower())
    return not (here or host.endswith(".localhost"))


def _before(marker: str, others: list[str]) -> str:
    if marker.startswith(TUNNEL_MARKER):
        what = f"Nothing behind the tunnel {marker.removeprefix(TUNNEL_MARKER)} answers"
    else:
        what = "Nothing on it answers"
    return f"{what}: {_fail_too(others)}" if others else ""
