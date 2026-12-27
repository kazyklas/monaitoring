"""Is the internet there, and if not, what is the first broken step?

One answer for everyone who asks: the network detector reports it, and the website checks and
name checks ask before they blame their own target. No database and no signals: `Memory` is
what has to survive a restart, and the network detector writes it down.

A look connects to port 443 of a well-known address and closes it again; nothing is sent.
Only when that fails, the link, the default route and the router are looked at. Nothing here
needs a right and nothing blocks the event loop.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import json
import logging
import re
import socket
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from .config import INTERNET_PORT as PORT
from .config import split_address
from .host import Route, default_routes
from .listeners import _HEADER, _NLM_F_REQUEST_DUMP, _NLMSG_DONE, _NLMSG_ERROR
from .models import utcnow
from .onethread import OneThread

log = logging.getLogger(__name__)

ADDRESSES4 = ("1.1.1.1", "9.9.9.9")
ADDRESSES6 = ("2606:4700:4700::1111", "2620:fe::9")
CONNECT_LIMIT_S = 5.0
# While it fails, the network detector looks this often.
FAILING_INTERVAL_S = 15.0
# It is down after this many failed looks in a row, at least this long after the first one,
# and up again after this many good ones.
LOOKS_TO_OPEN = 3
SECONDS_TO_OPEN = 45.0
LOOKS_TO_CLOSE = 2
MAX_AGE_S = 10.0  # an older answer is looked up again for whoever asks

# Never "the cable": interfaces of containers, virtual machines and tunnels.
_VIRTUAL = ("veth", "br-", "docker", "podman", "cni", "virbr", "tun", "tap")
_UNSAFE = re.compile(r"[^A-Za-z0-9_.@:-]")
_IFNAME = 15  # the longest name Linux allows

_NETLINK_ROUTE = 0
_NLM_F_REQUEST = 1
_RTM_NEWROUTE = 24
_RTM_GETROUTE = 26
_RTA_DST = 1
_RTA_OIF = 4
_RTA_GATEWAY = 5
_RTA_VIA = 18  # a gateway of the other family
_RTMSG = struct.Struct("=BBBBBBBBI")
_RTM_NEWNEIGH = 28
_RTM_GETNEIGH = 30
_NDA_DST = 1
_NDMSG = struct.Struct("=BxxxiHBB")
_DEAD = 0x01 | 0x20  # INCOMPLETE, FAILED: it was asked and did not answer
_OWN_TROUBLE = (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM)

Step = Literal["cable", "wifi", "off", "gone", "route", "router", "provider", "nothing"]
State = Literal["unknown", "ok", "doubt", "down", "unwatched"]
Connect = Callable[[str, int, float], Awaitable[bool]]
Neighbours = Callable[[], list[tuple[int, str, int]]]  # (interface index, address, state)
WayOut = Callable[[str], int]
# The link itself is broken: the own network behind it is cut off too.
LINK_STEPS = ("cable", "wifi", "off", "gone")


@dataclass(frozen=True)
class Finding:
    """The first broken step."""

    step: Step
    interface: str = ""
    gateway: str = ""

    def texts(self) -> tuple[str, str]:
        """(what is wrong, what to do)."""
        i, g = self.interface, self.gateway
        return {
            "cable": (
                f"The network cable of {i} is not connected.",
                "Check the cable and its plug at both ends.",
            ),
            "wifi": (
                f"The Wi-Fi connection of {i} is lost.",
                "Check that the access point is on and within reach.",
            ),
            "off": (
                f"The network interface {i} is switched off.",
                f"Switch it on again, for example with: ip link set {i} up",
            ),
            "gone": (
                f"The network interface {i} is gone.",
                "Check that the adapter is plugged in.",
            ),
            "route": (
                "This computer has no default route.",
                "Restart its network connection, or check that the router gives it an address.",
            ),
            "router": (
                f"The router ({g}) does not answer.",
                "Check its power, then switch it off and on.",
            ),
            "provider": (
                "The router answers, but nothing outside does.",
                "Look at the lamps of the router or modem. If other devices have no internet "
                "either, it is your provider.",
            ),
            "nothing": (
                "Nothing outside answers.",
                "Check the cable, the router or modem, and ask your provider.",
            ),
        }[self.step]


@dataclass
class Memory:
    """What survives a restart, in one `meta` row."""

    worked: bool = False  # outside has answered once
    interface: str = ""  # of the default route when outside last answered
    speeds: dict[str, int] = field(default_factory=dict)  # Mbit/s, the highest seen
    # interface -> {problem of its cable -> since when it is reported (ISO)}
    bad: dict[str, dict[str, str]] = field(default_factory=dict)

    def dump(self) -> str:
        return json.dumps(
            {
                "worked": self.worked,
                "interface": self.interface,
                "speeds": self.speeds,
                "bad": self.bad,
            },
            sort_keys=True,
        )

    @classmethod
    def load(cls, text: str | None) -> Memory:
        """Anything that does not look like what `dump` wrote counts as nothing."""
        try:
            data: Any = json.loads(text or "{}")
            return cls(
                worked=data.get("worked") is True,
                interface=clean_name(str(data.get("interface", ""))),
                speeds={
                    clean_name(str(k)): int(v) for k, v in dict(data.get("speeds", {})).items()
                },
                bad={
                    clean_name(str(k)): {str(a): str(b) for a, b in dict(v).items()}
                    for k, v in dict(data.get("bad", {})).items()
                },
            )
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            return cls()


def clean_name(name: str) -> str:
    return _UNSAFE.sub("", name)[:_IFNAME]


def virtual(name: str) -> bool:
    return name.startswith(_VIRTUAL)


async def tcp_connect(address: str, port: int, limit_s: float) -> bool:
    """Whether something answered: a connection, or a refusal. Nothing is sent over it."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            async with asyncio.timeout(limit_s):
                await asyncio.get_running_loop().sock_connect(sock, (address, port))
    except ConnectionRefusedError:
        return True
    except TimeoutError:
        return False
    except OSError as exc:
        if exc.errno in _OWN_TROUBLE:
            raise  # no file or memory left here: says nothing about the network
        return False
    return True


def parse_neighbours(data: bytes) -> tuple[list[tuple[int, str, int]], bool]:
    """The entries in one datagram of an RTM_GETNEIGH answer, and whether it was the end."""
    found: list[tuple[int, str, int]] = []
    at = 0
    while at + _HEADER.size <= len(data):
        length, kind, _flags, _seq, _pid = _HEADER.unpack_from(data, at)
        if length < _HEADER.size or at + length > len(data):
            raise ValueError("a cut answer")
        body = data[at + _HEADER.size : at + length]
        if kind == _NLMSG_DONE:
            return found, True
        if kind == _NLMSG_ERROR:
            raise OSError(errno.EIO, "netlink refused")
        if kind == _RTM_NEWNEIGH and len(body) >= _NDMSG.size:
            _family, index, state, _f, _t = _NDMSG.unpack_from(body)
            pos = _NDMSG.size
            while pos + 4 <= len(body):
                size, attribute = struct.unpack_from("=HH", body, pos)
                if size < 4 or pos + size > len(body):
                    break
                value = body[pos + 4 : pos + size]
                if attribute == _NDA_DST and len(value) in (4, 16):
                    found.append((index, str(ipaddress.ip_address(value)), state))
                pos += (size + 3) & ~3
        at += (length + 3) & ~3
    return found, False


def read_neighbours() -> list[tuple[int, str, int]]:
    """The neighbour (ARP and ND) table of the kernel. Raises OSError or ValueError."""
    found: list[tuple[int, str, int]] = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_ROUTE) as netlink:
        netlink.settimeout(1.0)
        netlink.send(
            _HEADER.pack(_HEADER.size + _NDMSG.size, _RTM_GETNEIGH, _NLM_F_REQUEST_DUMP, 1, 0)
            + _NDMSG.pack(0, 0, 0, 0, 0)
        )
        for _ in range(1000):
            entries, done = parse_neighbours(netlink.recv(65536))
            found += entries
            if done:
                break
    return found


def parse_route(data: bytes) -> tuple[int, bool]:
    """(interface index, whether a gateway is on the way) in the answer to an RTM_GETROUTE;
    index 0: there is no way."""
    length, kind, _flags, _seq, _pid = _HEADER.unpack_from(data)
    if kind == _NLMSG_ERROR:
        return 0, False
    pos = _HEADER.size + _RTMSG.size
    end = min(length, len(data))
    index, gateway = 0, False
    while kind == _RTM_NEWROUTE and pos + 4 <= end:
        size, attribute = struct.unpack_from("=HH", data, pos)
        if attribute == _RTA_OIF and size == 8 and pos + 8 <= end:
            index = int(struct.unpack_from("=I", data, pos + 4)[0])
        gateway = gateway or attribute in (_RTA_GATEWAY, _RTA_VIA)
        if size < 4:
            break
        pos += (size + 3) & ~3
    return index, gateway


def parse_way_out(data: bytes) -> int:
    """The interface index in the answer to an RTM_GETROUTE; 0: there is no way."""
    return parse_route(data)[0]


def route_to(address: str) -> tuple[int, bool]:
    """How this computer reaches an address, as `parse_route` says it. Only the kernel is
    asked, nothing is sent. Raises OSError."""
    packed = ipaddress.ip_address(address.partition("%")[0]).packed
    family = socket.AF_INET if len(packed) == 4 else socket.AF_INET6
    body = _RTMSG.pack(family, len(packed) * 8, 0, 0, 0, 0, 0, 0, 0)
    body += struct.pack("=HH", 4 + len(packed), _RTA_DST) + packed
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_ROUTE) as netlink:
        netlink.settimeout(1.0)
        netlink.send(
            _HEADER.pack(_HEADER.size + len(body), _RTM_GETROUTE, _NLM_F_REQUEST, 1, 0) + body
        )
        return parse_route(netlink.recv(65536))


def way_out(address: str) -> int:
    """The index of the interface through which this computer reaches an address, 0 when
    there is no way. Raises OSError."""
    return route_to(address)[0]


def _read(path: Path) -> str:
    return path.read_text(errors="replace").strip()


def link_state(sys_net: Path, name: str) -> Literal["up", "down", "off", "gone"]:
    """Whether the link of an interface is there. `carrier` cannot be read while the
    interface is switched off."""
    base = sys_net / name
    if not base.exists():
        return "gone"
    try:
        return "down" if _read(base / "carrier") == "0" else "up"
    except OSError as exc:
        return "off" if exc.errno == errno.EINVAL else "up"


def is_wifi(sys_net: Path, name: str) -> bool:
    return (sys_net / name / "wireless").exists() or (sys_net / name / "phy80211").exists()


class Connection:
    def __init__(
        self,
        memory: Memory | None = None,
        addresses: list[str] | None = None,
        *,
        proc: Path = Path("/proc"),
        sys_net: Path = Path("/sys/class/net"),
        connect: Connect | None = None,
        neighbours: Neighbours | None = None,
        way: WayOut | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.memory = memory or Memory()
        self.addresses = [split_address(a) for a in addresses or []]
        self.proc = proc
        self.sys_net = sys_net
        self._connect = connect
        self._neighbours = neighbours
        self._way = way
        self.clock = clock
        self._lock = asyncio.Lock()
        self._table: OneThread[list[tuple[int, str, int]]] = OneThread("neighbours")
        self._link: OneThread[tuple[str, bool]] = OneThread("link")
        self._turn = 0
        self._looked: float | None = None  # monotonic
        self.answered: bool | None = None  # the last look
        self.fails = 0  # failed looks in a row
        self.goods = 0  # good looks in a row
        self._first_fail = 0.0
        self.down = False
        self.since: datetime | None = None  # of the first failed look of this outage
        self.finding: Finding | None = None
        self.interface = ""  # the one in use when outside last answered
        # When the last failed stretch ended: a check that started before this saw it.
        self.back_at: float | None = None
        self.recoveries = 0

    @property
    def state(self) -> State:
        if self.answered is None:
            return "unknown"
        if not self.memory.worked:
            return "ok" if self.answered else "unwatched"
        if self.down:
            return "down"
        return "doubt" if self.fails else "ok"

    async def current(self, max_age_s: float = MAX_AGE_S) -> State:
        """The state, looked up again when it is older than `max_age_s`. Everyone who asks
        at the same time waits for the same look."""
        async with self._lock:
            if self._looked is None or self.clock() - self._looked > max_age_s:
                await self._look()
        return self.state

    async def look(self) -> State:
        async with self._lock:
            await self._look()
        return self.state

    async def _look(self) -> None:
        try:
            routes = default_routes(self.proc)
        except OSError:
            routes = None
        try:
            answered = await self._outside(routes or [])
        except OSError as exc:  # this program is out of something: keep what is known
            log.debug("cannot look outside: %s", exc)
            self._looked = self.clock()
            return
        finding = None if answered else await self._diagnose(routes)
        now = self.clock()
        self._looked = now
        self.answered = answered
        if answered:
            if self.fails:
                self.back_at = now
                self.recoveries += 1
            self.fails = 0
            self.goods += 1
            if routes:
                self.interface = clean_name(routes[0].interface)
                self.memory.interface = self.interface
            self.memory.worked = True
            if self.down and self.goods >= LOOKS_TO_CLOSE:
                self.down = False
            if not self.down:
                self.since = None
                self.finding = None
            return
        self.goods = 0
        self.finding = finding
        if not self.memory.worked:
            return  # never worked: perhaps there is meant to be no internet
        if not self.fails:
            self._first_fail = now
            if not self.down:
                self.since = utcnow()
        self.fails += 1
        if self.fails >= LOOKS_TO_OPEN and now - self._first_fail >= SECONDS_TO_OPEN:
            self.down = True

    def _targets(self, routes: list[Route]) -> list[tuple[str, int]]:
        if self.addresses:
            first, rest = self.addresses[:2], self.addresses[2:]
        else:
            families = {r.family for r in routes}
            if families == {6}:
                first, rest = [(a, PORT) for a in ADDRESSES6], []
            else:
                first = [(a, PORT) for a in ADDRESSES4]
                # Both families and IPv4 broken: IPv6 may still be fine.
                rest = [(ADDRESSES6[0], PORT)] if 6 in families else []
        # One of the first two in turn, the other one only when that fails.
        self._turn += 1
        if len(first) == 2 and self._turn % 2 == 0:
            first = [first[1], first[0]]
        return first + rest

    async def _outside(self, routes: list[Route]) -> bool:
        connect = self._connect or tcp_connect
        for address, port in self._targets(routes)[:3]:
            if await connect(address, port, CONNECT_LIMIT_S):
                return True
        return False

    async def _diagnose(self, routes: list[Route] | None) -> Finding:
        route = routes[0] if routes else None
        name = clean_name(route.interface if route else self.memory.interface)
        if name and not virtual(name):
            link, wifi = await self._link_of(name)
            if link == "down":
                return Finding("wifi" if wifi else "cable", name)
            if link in ("off", "gone"):
                return Finding("off" if link == "off" else "gone", name)
        if routes is None:
            return Finding("nothing", name)
        if route is None:
            return Finding("route", name)
        if route.gateway is None:  # PPP, a mobile stick, a VPN: there is no router to ask
            return Finding("nothing", name)
        if await self._router_dead(route.gateway, name):
            return Finding("router", name, route.gateway)
        return Finding("provider", name, route.gateway)

    async def _link_of(self, name: str) -> tuple[str, bool]:
        """In a thread: the files of a driver that crashed can block."""

        def read() -> tuple[str, bool]:
            return link_state(self.sys_net, name), is_wifi(self.sys_net, name)

        try:
            return await self._link.run(read, 3.0)
        except (OSError, TimeoutError, RuntimeError) as exc:
            log.debug("cannot read the link of %s: %s", name, exc)
            return "up", False

    async def cuts_off(self, address: str | None) -> bool:
        """Whether the broken link is also the way to an address of the own network. None:
        an own name that is not known here; it is asked for over the same link."""
        await self.current()
        finding = self.finding
        if finding is None or finding.step not in LINK_STEPS:
            return False
        if address is None:
            return True
        try:
            index = (self._way or way_out)(address)
        except (OSError, ValueError, struct.error) as exc:
            log.debug("cannot ask for the way to an address: %s", exc)
            return False
        return index in (0, self._index(finding.interface))

    def _index(self, name: str) -> int:
        try:
            return int(_read(self.sys_net / name / "ifindex"))
        except (OSError, ValueError):
            return 0

    async def _router_dead(self, gateway: str, name: str) -> bool:
        """Ask the neighbour table, directly after something was sent through the router."""
        try:
            table = await self._table.run(self._neighbours or read_neighbours, 3.0)
        except (OSError, ValueError, TimeoutError, RuntimeError) as exc:
            log.debug("cannot read the neighbour table: %s", exc)
            return False
        index = self._index(name)
        wanted = str(ipaddress.ip_address(gateway))
        states = [s for i, a, s in table if a == wanted and (not index or i == index)]
        return bool(states) and all(s & _DEAD for s in states)


class Outside:
    """What a check of something outside does with a failure while the connection is gone."""

    HOLD_S = 120.0  # never held back longer than this

    def __init__(self, connection: Connection) -> None:
        self.connection = connection
        self._held: dict[str, float] = {}

    async def judge(self, key: str, started: float) -> Literal["report", "hold", "outage", "old"]:
        """`started`: monotonic, when the failed check began.

        report: as always. hold: not sure yet, keep the count and say nothing. outage: part
        of the internet outage. old: it failed while the connection was away a moment ago."""
        c = self.connection
        state = await c.current()
        if state == "down":
            self._held.pop(key, None)
            return "outage"
        if c.back_at is not None and started < c.back_at:
            self._held.pop(key, None)
            return "old"
        if state == "doubt":
            since = self._held.setdefault(key, c.clock())
            if c.clock() - since < self.HOLD_S:
                return "hold"
            return "report"
        self._held.pop(key, None)
        return "report"

    def forget(self, key: str) -> None:
        self._held.pop(key, None)

    def holding(self, prefix: str) -> bool:
        return any(key.startswith(prefix) for key in self._held)

    def keep(self, prefix: str, keys: set[str]) -> None:
        """Forget what is not checked any more."""
        for key in [k for k in self._held if k.startswith(prefix) and k not in keys]:
            del self._held[key]


def is_public(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        parsed = parsed.ipv4_mapped
    return parsed.is_global and not parsed.is_multicast
