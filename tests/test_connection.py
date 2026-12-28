"""The connection to outside: where it is broken, one incident and one message for an outage.

The computer is made up: its routing tables, interfaces, neighbour table, clock and what
answers. Nothing here talks to a network."""

from __future__ import annotations

import asyncio
import errno
import shutil
import socket
import struct
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import connection as connection_module
from monaitoring.app import Monitor
from monaitoring.cables import Cables
from monaitoring.config import Config, NetworkDetector, split_address
from monaitoring.connection import (
    Connection,
    Memory,
    parse_neighbours,
    parse_route,
    parse_way_out,
    tcp_connect,
)
from monaitoring.detectors.network import META_NAME
from monaitoring.detectors.network import NetworkDetector as Network
from monaitoring.detectors.network import NetworkDetector as NetworkDet
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers.base import Message
from monaitoring.store import Store

V4 = "1.1.1.1", "9.9.9.9"
V6 = "2606:4700:4700::1111", "2620:fe::9"
REACHABLE, STALE, FAILED, INCOMPLETE = 2, 4, 0x20, 1


class World:
    """One made-up computer."""

    def __init__(self, path: Path) -> None:
        self.proc = path / "proc"
        self.sys = path / "sys"
        (self.proc / "net").mkdir(parents=True)
        self.sys.mkdir()
        self.now = 1000.0
        self.answering: set[str] = set(V4 + V6)
        self.refusing: set[str] = set()
        self.connects: list[tuple[str, int]] = []
        self.neighbours: list[tuple[int, str, int]] = []
        self.ifindex = 0
        self.v4: list[str] = []
        self.v6: list[str] = []
        self.card("eth0")
        self.route()
        self.neigh("192.0.2.1", REACHABLE)

    def clock(self) -> float:
        return self.now

    async def connect(self, address: str, port: int, limit_s: float) -> bool:
        self.connects.append((address, port))
        return address in self.answering or address in self.refusing

    def card(
        self,
        name: str,
        *,
        carrier: str = "1",
        wifi: bool = False,
        wired: bool = True,
        speed: int = 1000,
    ) -> Path:
        base = self.sys / name
        (base / "statistics").mkdir(parents=True, exist_ok=True)
        self.ifindex += 1
        for key, value in {
            "carrier": carrier,
            "ifindex": str(self.ifindex),
            "type": "1",
            "speed": str(speed),
            "carrier_changes": "1",
            "flags": "0x1003",
            "statistics/rx_crc_errors": "0",
            "statistics/rx_packets": "1000",
        }.items():
            (base / key).write_text(value + "\n")
        if wifi:
            (base / "wireless").mkdir(exist_ok=True)
        if wired:
            (base / "device").mkdir(exist_ok=True)
        return base

    def set(self, name: str, key: str, value: object) -> None:
        (self.sys / name / key).write_text(f"{value}\n")

    def route(
        self, name: str = "eth0", gateway: str | None = "192.0.2.1", metric: int = 100
    ) -> None:
        hop = "00000000"
        if gateway:
            hop = f"{struct.unpack('<I', socket.inet_aton(gateway))[0]:08X}"
        self.v4.append(f"{name}\t00000000\t{hop}\t0003\t0\t0\t{metric}\t00000000\t0\t0\t0")
        self._write()

    def route6(self, name: str = "eth0", gateway: str = "fd00::1") -> None:
        hop = socket.inet_pton(socket.AF_INET6, gateway).hex()
        zero = "0" * 32
        self.v6.append(f"{zero} 00 {zero} 00 {hop} 00000400 00000000 00000000 00000003 {name}")
        self._write()

    def no_route(self) -> None:
        self.v4, self.v6 = [], []
        self._write()

    def _write(self) -> None:
        head = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        (self.proc / "net" / "route").write_text(head + "".join(f"{r}\n" for r in self.v4))
        (self.proc / "net" / "ipv6_route").write_text("".join(f"{r}\n" for r in self.v6))

    def neigh(self, address: str, state: int, index: int = 1) -> None:
        self.neighbours = [n for n in self.neighbours if n[1] != address]
        self.neighbours.append((index, address, state))

    def outage(self) -> None:
        self.answering = set()

    def back(self) -> None:
        self.answering = set(V4 + V6)

    def connection(self, memory: Memory | None = None, **options: Any) -> Connection:
        return Connection(
            memory or Memory(worked=True, interface="eth0"),
            proc=self.proc,
            sys_net=self.sys,
            connect=self.connect,
            neighbours=lambda: list(self.neighbours),
            clock=self.clock,
            **options,
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


async def looks(c: Connection, world: World, number: int, apart: float = 15) -> str:
    state = c.state
    for _ in range(number):
        state = await c.look()
        world.now += apart
    return state


async def step(world: World, c: Connection | None = None) -> tuple[str, str]:
    c = c or world.connection()
    assert await looks(c, world, 4) == "down"
    assert c.finding is not None
    return c.finding.step, c.finding.texts()[0]


# -- where it is broken ------------------------------------------------------------------


async def test_all_works_asks_one_address_in_turn(world: World) -> None:
    c = world.connection()
    await looks(c, world, 3)
    assert c.state == "ok" and c.interface == "eth0"
    assert [a for a, _ in world.connects] == ["1.1.1.1", "9.9.9.9", "1.1.1.1"]
    assert {p for _, p in world.connects} == {443}


async def test_one_address_is_enough_and_a_refusal_answers(world: World) -> None:
    world.answering = {"9.9.9.9"}
    assert await world.connection().look() == "ok"
    world.answering, world.refusing = set(), {"1.1.1.1"}
    assert await world.connection().look() == "ok"


async def test_provider(world: World) -> None:
    world.outage()
    assert await step(world) == ("provider", "The router answers, but nothing outside does.")
    world.neigh("192.0.2.1", STALE)
    assert (await step(world))[0] == "provider"


@pytest.mark.parametrize("state", [FAILED, INCOMPLETE])
async def test_router(world: World, state: int) -> None:
    world.outage()
    world.neigh("192.0.2.1", state)
    assert await step(world) == ("router", "The router (192.0.2.1) does not answer.")


async def test_cable(world: World) -> None:
    world.outage()
    world.set("eth0", "carrier", 0)
    world.neigh("192.0.2.1", FAILED)
    assert await step(world) == ("cable", "The network cable of eth0 is not connected.")


async def test_wifi(world: World) -> None:
    world.outage()
    world.card("wlan0", carrier="0", wifi=True, wired=False)
    world.no_route()
    world.route("wlan0")
    assert await step(world) == ("wifi", "The Wi-Fi connection of wlan0 is lost.")


async def test_switched_off_and_gone(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    world.outage()
    real = connection_module._read

    def read(path: Path) -> str:
        if path.name == "carrier":
            raise OSError(errno.EINVAL, "Invalid argument")
        return real(path)

    monkeypatch.setattr(connection_module, "_read", read)
    assert await step(world) == ("off", "The network interface eth0 is switched off.")
    world.no_route()
    memory = Memory(worked=True, interface="usb0")
    assert (await step(world, world.connection(memory)))[0] == "gone"


async def test_route_gone_names_the_cable_it_used_before(world: World) -> None:
    c = world.connection(Memory())
    await c.look()
    assert c.memory.interface == "eth0"
    world.now += 60
    world.outage()
    world.no_route()
    assert (await step(world, c))[0] == "route"
    world.set("eth0", "carrier", 0)
    assert (await step(world, world.connection(Memory.load(c.memory.dump()))))[0] == "cable"


async def test_a_route_without_a_gateway_has_no_router_to_ask(world: World) -> None:
    world.outage()
    world.no_route()
    world.card("ppp0", wired=False)
    world.route("ppp0", gateway=None)
    assert await step(world) == ("nothing", "Nothing outside answers.")


async def test_a_tunnel_or_container_interface_is_never_the_cable(world: World) -> None:
    world.outage()
    world.no_route()
    world.card("tun0", carrier="0", wired=False)
    world.route("tun0", gateway=None)
    assert (await step(world))[0] == "nothing"


async def test_only_ipv6(world: World) -> None:
    world.no_route()
    world.route6()
    c = world.connection()
    await c.look()
    assert world.connects[-1][0] in V6
    world.outage()
    world.neigh("fd00::1", FAILED)
    assert (await step(world, c)) == ("router", "The router (fd00::1) does not answer.")


async def test_two_families_one_broken_is_no_outage(world: World) -> None:
    world.route6()
    world.answering = set(V6)
    c = world.connection()
    assert await looks(c, world, 5) == "ok"
    world.answering = set(V4)
    assert await looks(c, world, 5) == "ok"


async def test_two_default_routes(world: World) -> None:
    """A cable and Wi-Fi: as long as outside answers, a pulled cable is nothing."""
    world.card("wlan0", wifi=True, wired=False)
    world.route("wlan0", "198.51.100.1", metric=600)
    world.set("eth0", "carrier", 0)
    c = world.connection()
    assert await looks(c, world, 5) == "ok"
    world.outage()
    world.neigh("192.0.2.1", FAILED)
    assert (await step(world, c))[0] == "cable"  # of the route that is used first


async def test_own_addresses(world: World) -> None:
    world.answering = {"192.0.2.53"}
    c = world.connection(addresses=["192.0.2.7", "192.0.2.53:853"])
    assert await c.look() == "ok"
    assert world.connects == [("192.0.2.7", 443), ("192.0.2.53", 853)]


def test_split_address() -> None:
    assert split_address("192.0.2.1") == ("192.0.2.1", 443)
    assert split_address("192.0.2.1:53") == ("192.0.2.1", 53)
    assert split_address("2001:db8::1") == ("2001:db8::1", 443)
    assert split_address("[2001:db8::1]:53") == ("2001:db8::1", 53)
    for bad in ("example.org", "192.0.2.1:0", "192.0.2.1:x", "[2001:db8::1", "fe80::1%eth0", ""):
        with pytest.raises(ValueError):
            split_address(bad)
    with pytest.raises(ValueError):
        NetworkDetector(internet_addresses=["example.org"])
    assert NetworkDetector().internet


# -- when --------------------------------------------------------------------------------


@pytest.mark.parametrize("seconds", [20, 40])
async def test_a_short_break_is_silent(world: World, seconds: int) -> None:
    c = world.connection()
    await c.look()
    world.now += 60
    world.outage()
    for _ in range(seconds // 15 + 1):
        assert await c.look() == "doubt"
        world.now += 15
    world.back()
    assert await c.look() == "ok"


async def test_opens_after_three_looks_and_45_s_and_ends_after_two(world: World) -> None:
    c = world.connection()
    world.outage()
    for _ in range(10):  # many who ask, within a few seconds: not down yet
        await c.look()
        world.now += 1
    assert c.state == "doubt"
    world.now += 40
    assert await c.look() == "down"
    world.back()
    world.now += 15
    assert await c.look() == "down"
    world.now += 15
    assert await c.look() == "ok"


async def test_one_look_for_all_who_ask(world: World) -> None:
    c = world.connection()
    await asyncio.gather(*(c.current() for _ in range(30)))
    assert len(world.connects) == 1
    world.now += 11
    await c.current()
    assert len(world.connects) == 2


async def test_a_closed_network_is_never_reported(world: World) -> None:
    world.outage()
    c = world.connection(Memory())
    assert await looks(c, world, 20) == "unwatched"
    assert not c.memory.worked


def test_memory_that_cannot_be_read_counts_as_nothing() -> None:
    for text in (None, "", "[]", "5", "{", '{"speeds": 3}', '{"bad": {"a": 1}}'):
        assert Memory.load(text) == Memory(), text


async def test_tcp_connect_answers_for_a_connection_and_a_refusal() -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert await tcp_connect("127.0.0.1", port, 5)
    assert await tcp_connect("127.0.0.1", port, 5)  # refused now: something answered


def test_neighbour_answers() -> None:
    def message(kind: int, body: bytes) -> bytes:
        data = struct.pack("=IHHII", 16 + len(body), kind, 0, 1, 0) + body
        return data + b"\0" * (-len(data) % 4)

    entry = struct.pack("=BxxxiHBB", socket.AF_INET, 3, FAILED, 0, 0)
    entry += struct.pack("=HH", 8, 1) + socket.inet_aton("192.0.2.1")
    found, done = parse_neighbours(message(28, entry) + message(3, b"\0\0\0\0"))
    assert done and found == [(3, "192.0.2.1", FAILED)]
    with pytest.raises(ValueError):
        parse_neighbours(message(28, entry)[:-6])


def test_the_way_to_an_address() -> None:
    def answer(kind: int, body: bytes) -> bytes:
        return struct.pack("=IHHII", 16 + len(body), kind, 0, 1, 0) + body

    route = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 254, 0, 0, 1, 0)
    to = struct.pack("=HH4s", 8, 1, socket.inet_aton("192.168.1.5"))
    through = struct.pack("=HHI", 8, 4, 7)
    assert parse_way_out(answer(24, route + to + through)) == 7
    assert parse_route(answer(24, route + to + through)) == (7, False)
    router = struct.pack("=HH4s", 8, 5, socket.inet_aton("192.168.1.1"))
    assert parse_route(answer(24, route + to + router + through)) == (7, True)
    assert parse_way_out(answer(2, struct.pack("=i", -errno.ENETUNREACH) + b"\0" * 16)) == 0
    assert parse_way_out(answer(24, route + b"\0\0\0\0" * 4)) == 0  # nonsense, no endless loop


async def test_no_file_left_here_says_nothing_about_the_network(world: World) -> None:
    async def full(address: str, port: int, limit_s: float) -> bool:
        raise OSError(errno.EMFILE, "Too many open files")

    c = world.connection()
    assert await c.look() == "ok"
    c._connect = full
    assert await looks(c, world, 5) == "ok"


# -- one message for one outage ----------------------------------------------------------


class Channel:
    """A notifier that keeps what it got, or cannot be reached."""

    def __init__(self, name: str, *, pages: bool = False, up: bool = True) -> None:
        self.name, self.pages, self.up = name, pages, up
        self.min_severity = Severity.MINOR
        self.coalesce = not pages
        self.got: list[Message] = []

    async def send(self, message: Message) -> None:
        if not self.up:
            raise httpx.ConnectError("unreachable")
        self.got.append(message)


class Names:
    """The names of the made-up computer: what each leads to."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.found: dict[str, list[str]] = {}
        self.known: dict[str, str] = {}

    async def __call__(self, name: str) -> str | None:
        if name not in self.known or not self.world.answering:
            return "gaierror: Temporary failure in name resolution"
        self.found[name] = [self.known[name]]
        return None


class Setup:
    def __init__(
        self,
        world: World,
        probes: list[str],
        *,
        channels: list[Channel] | None = None,
        store: Store | None = None,
        **config: Any,
    ) -> None:
        self.world = world
        self.broken: set[str] = set()
        self.store = store or Store(":memory:")
        self.asked: list[str] = []
        data: dict[str, Any] = {
            "probes": [{"name": f"site{i}", "url": url} for i, url in enumerate(probes)],
            "detectors": {"journal": {"enabled": False}, "tls": {"enabled": False}},
        }
        data.update(config)
        data["server"] = {"state_dir": str(world.proc.parent / "state")}

        def answer(request: httpx.Request) -> httpx.Response:
            self.asked.append(str(request.url))
            host = request.url.host
            own = host.startswith(("192.168.", "127.", "own"))
            if str(request.url) in self.broken or (not own and not world.answering):
                raise httpx.ConnectError("unreachable")
            return httpx.Response(200)

        client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        self.monitor = Monitor(Config.model_validate(data), self.store, client)
        self.channels = channels or [Channel("chat")]
        self.monitor.outbox.notifiers = {c.name: c for c in self.channels}
        monitor = self.monitor
        connection = monitor.connection
        assert connection is not None
        connection.proc, connection.sys_net = world.proc, world.sys
        connection._connect = world.connect
        connection._neighbours = lambda: list(world.neighbours)
        connection.clock = world.clock
        detectors = {d.name: d for d in monitor.detectors}
        self.network = detectors["network"]
        assert isinstance(self.network, Network)
        self.network.proc, self.network.sys_net = world.proc, world.sys
        self.network.cables.sys_net = world.sys
        self.network.cables.clock = world.clock
        self.probes = monitor.probe_detector
        self.names = Names(world)
        if self.probes is not None:
            self.probes.names = self.names
        self.dns = detectors.get("dns")

    async def run(self, detector: Any) -> None:
        signals = await detector.check()
        for signal in signals:
            await self.monitor.emit(signal)

    async def turns(self, seconds: int) -> None:
        """Let time pass: each detector on its own interval, probes every 60 s."""
        due = getattr(self, "due", {})
        end = self.world.now + seconds
        while self.world.now < end:
            for detector in (self.network, self.probes, self.dns):
                if detector is None or due.get(detector.name, 0) > self.world.now:
                    continue
                await self.run(detector)
                due[detector.name] = self.world.now + detector.interval_s
            self.world.now += 5
        self.due = due

    def sweep(self, later: float = 3600) -> None:
        for event in self.monitor.engine.sweep(utcnow() + timedelta(seconds=later)):
            self.monitor.dispatch(event)

    async def deliver(self, later: float = 0) -> None:
        await self.monitor.outbox.deliver_pending(utcnow() + timedelta(seconds=later))

    def incidents(self) -> list[Any]:
        return sorted(self.store.list_incidents(limit=100), key=lambda i: i.id)

    def told(self, channel: int = 0) -> list[str]:
        return [f"{m.title} | {m.body}" for m in self.channels[channel].got]


OUTSIDE = ["http://1.1.1.1/", "https://shop.example.org/", "https://home.example.org/"]


def mixed(number: int) -> list[str]:
    """Websites outside and own services, by turns."""
    return [
        f"https://s{i}.example.org/" if i % 2 else f"http://192.168.1.{i + 10}/"
        for i in range(number)
    ]


async def test_one_message_for_30_checks(world: World) -> None:
    setup = Setup(world, mixed(30))
    for i in range(1, 30, 2):
        setup.names.known[f"s{i}.example.org"] = "1.0.0.1"
    await setup.turns(130)
    assert setup.incidents() == []

    world.outage()
    await setup.turns(400)
    [incident] = setup.incidents()
    assert incident.title == (
        "internet: no connection. The router answers, but nothing outside does."
    )
    assert incident.severity is Severity.CRITICAL
    assert len(incident.affected) == 16  # the internet and the 15 websites outside
    await setup.deliver()
    assert len(setup.told()) == 1
    assert "it is your provider" in setup.told()[0]

    world.back()
    await setup.turns(200)
    setup.sweep()
    await setup.deliver()
    [incident] = setup.incidents()
    assert incident.state is not IncidentState.OPEN
    assert len(setup.told()) == 2
    title, _, body = setup.told()[1].partition(" | ")
    assert title == "Internet is back"
    assert body.startswith("No internet from ") and body.endswith("15 checks were affected.")


async def test_an_own_service_that_fails_in_an_outage_is_another_problem(world: World) -> None:
    setup = Setup(world, ["http://192.168.1.5/", "http://own.example.org/", "http://1.1.1.1/"])
    setup.names.known["own.example.org"] = "192.168.1.6"
    await setup.turns(70)
    world.outage()
    setup.broken = {"http://192.168.1.5/"}
    await setup.turns(400)
    titles = sorted(i.title for i in setup.incidents())
    assert len(titles) == 2 and titles[0].startswith("internet:")
    assert titles[1].startswith("site0:")


async def test_what_the_broken_cable_cuts_off_at_home_belongs_to_the_outage(world: World) -> None:
    """A NAS behind the same cable joins and is not told on its own as the cable comes back;
    a service of this computer stays a problem of its own."""
    nas, here = "http://192.168.1.5/", "http://127.0.0.1:81/"
    setup = Setup(world, [nas, here, "http://1.1.1.1/"])
    connection = setup.monitor.connection
    assert connection is not None
    connection._way = lambda address: 1 if address.startswith("192.168.") else 42
    await setup.turns(130)
    world.outage()
    world.set("eth0", "carrier", 0)
    setup.broken = {nas, here}
    await setup.turns(400)
    outage, own = setup.incidents()
    assert "network cable of eth0" in outage.title and "site0" in outage.affected
    assert own.title.startswith("site1:")

    world.back()
    world.set("eth0", "carrier", 1)
    await setup.run(setup.network)
    assert setup.probes is not None
    await setup.run(setup.probes)  # the NAS needs a moment longer
    setup.broken = {here}
    await setup.turns(130)
    assert len(setup.incidents()) == 2
    assert setup.incidents()[0].state is IncidentState.RECOVERED


@pytest.mark.parametrize("network_first", [True, False])
async def test_the_order_does_not_matter(world: World, network_first: bool) -> None:
    setup = Setup(world, OUTSIDE)
    await setup.turns(130)
    world.outage()
    world.now += 60
    first, second = setup.network, setup.probes
    if not network_first:
        first, second = second, first
    for _ in range(8):
        await setup.run(first)
        await setup.run(second)
        world.now += 30
    [incident] = setup.incidents()
    assert incident.title.startswith("internet:") and len(incident.affected) == 4
    await setup.deliver()
    assert len(setup.told()) == 1


async def test_a_website_holds_its_failure_back_for_2_minutes_at_most(world: World) -> None:
    setup = Setup(world, ["http://1.1.1.1/"])
    assert setup.probes is not None
    await setup.run(setup.network)
    setup.broken = {"http://1.1.1.1/"}
    world.outage()
    # Looks are too close together in time to ever confirm: the connection stays in doubt.
    connection = setup.monitor.connection
    assert connection is not None
    world.now += 11
    for _ in range(2):
        await setup.run(setup.probes)
    assert setup.incidents() == [] and setup.probes.interval_s == 30
    connection.fails, connection.down = 1, False
    connection._looked = world.now = world.now + 121
    await setup.run(setup.probes)
    assert [i.title.split(":")[0] for i in setup.incidents()] == ["site0"]


async def test_a_website_that_stays_broken_gets_its_own_message(world: World) -> None:
    setup = Setup(world, OUTSIDE)
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    await setup.deliver()
    setup.broken = {"http://1.1.1.1/"}
    world.back()
    await setup.turns(40)  # internet is back; the websites have not all failed twice yet
    assert len(setup.incidents()) == 1
    await setup.turns(300)
    outage, own = setup.incidents()
    assert outage.state is IncidentState.RECOVERED
    assert own.title.startswith("site0:") and own.state is IncidentState.OPEN
    setup.sweep()
    await setup.deliver()
    told = setup.told()
    assert len(told) == 3, told
    assert any(t.startswith("site0:") for t in told[1:])
    assert any("3 checks were affected." in t for t in told[1:])

    # and it is over like any other
    setup.broken = set()
    await setup.turns(130)
    assert setup.incidents()[1].state is IncidentState.RECOVERED


async def test_a_dead_chat_gets_only_the_end_and_a_local_one_both(world: World) -> None:
    slack, local = Channel("slack", up=False), Channel("local")
    setup = Setup(world, OUTSIDE, channels=[slack, local])
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    await setup.deliver()
    assert not slack.got and len(local.got) == 1
    world.back()
    await setup.turns(200)
    setup.sweep()
    slack.up = True
    await setup.deliver(3600)
    await setup.deliver(3600)
    assert [t for t in setup.told(0) if "internet" in t.lower()] == setup.told(0)
    assert len(slack.got) == 1 and slack.got[0].title == "Internet is back"
    assert [m.title for m in local.got][-1] == "Internet is back"
    assert len([m for m in local.got if "slack" not in m.body.lower()]) == 2


async def test_a_far_chat_does_not_hear_of_the_outage_when_it_is_over(world: World) -> None:
    """It can be reached again before the end is certain. "No connection" is not true then;
    the message about the end says all of it. And during the outage the local channel is not
    told that the far one gets nothing: that is clear."""
    slack, local = Channel("slack", up=False), Channel("local")
    setup = Setup(world, OUTSIDE, channels=[slack, local])
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    for minutes in range(0, 60, 5):
        await setup.deliver(minutes * 60)
    assert len(setup.told(1)) == 1, setup.told(1)

    world.back()
    slack.up = True
    await setup.run(setup.network)  # one good look: not certain yet
    await setup.deliver(5000)
    assert setup.told(0) == []
    await setup.turns(200)
    await setup.deliver(10000)
    assert setup.told(0) == []
    setup.sweep(12000)
    await setup.deliver(15000)
    assert [t.partition(" | ")[0] for t in setup.told(0)] == ["Internet is back"]


@pytest.mark.parametrize("after_first_good_look", [False, True])
async def test_a_pager_that_could_not_be_reached_is_not_woken_afterwards(
    world: World, after_first_good_look: bool
) -> None:
    pager = Channel("pager", pages=True, up=False)
    setup = Setup(world, OUTSIDE, channels=[pager])
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    await setup.deliver()
    world.back()
    world.now += 2
    pager.up = True
    if not after_first_good_look:
        await setup.turns(200)
        setup.sweep()
    await setup.deliver(3600)
    await setup.turns(200)
    setup.sweep()
    await setup.deliver(7200)
    await setup.deliver(7200)
    assert [m.kind for m in pager.got] == ["recovered"]


async def test_a_pager_at_home_is_paged_during_the_outage(world: World) -> None:
    pager = Channel("pager", pages=True)
    setup = Setup(world, OUTSIDE, channels=[pager])
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    await setup.deliver()
    assert [m.kind for m in pager.got] == ["opened"]


async def test_no_model_is_asked_about_the_internet(world: World) -> None:
    setup = Setup(world, OUTSIDE, models={"default": {"provider": "openai", "model": "m"}})
    assert setup.monitor.diagnoser.enabled
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    assert not setup.monitor._running
    await setup.deliver()
    assert len(setup.told()) == 1  # not held back for a diagnosis


async def test_an_outage_while_monaitoring_restarts(world: World, tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    setup = Setup(world, OUTSIDE, store=store)
    await setup.turns(130)
    assert store.meta(META_NAME)
    world.outage()
    await setup.turns(300)
    await setup.deliver()
    again = Setup(world, OUTSIDE, store=store, channels=setup.channels)
    await again.turns(400)
    assert len(again.incidents()) == 1
    await again.deliver()
    assert len(again.told()) == 1
    world.back()
    await again.turns(200)
    again.sweep()
    await again.deliver()
    assert again.told()[-1].startswith("Internet is back")


async def test_booting_without_internet_waits_for_the_summary(world: World) -> None:
    setup = Setup(world, OUTSIDE)
    await setup.turns(130)
    again = Setup(world, OUTSIDE, store=setup.store, channels=setup.channels)
    settle = again.monitor.settle
    setup.store.add_host_event("boot", utcnow(), "host boot", "boot:x", "x")
    assert settle.active(utcnow())
    world.outage()
    await again.turns(300)
    await again.deliver()
    [incident] = again.incidents()
    assert incident.title.startswith("internet:") and again.told() == []
    world.back()
    await again.turns(200)
    again.sweep(1200)
    await again.deliver(1200)
    assert again.told() == []  # over before the quiet period ended


async def test_dns_names_join_and_a_website_noticing_first_is_fine(world: World) -> None:
    setup = Setup(
        world, OUTSIDE, detectors={"dns": {"names": ["example.org"]}, "journal": {"enabled": False}}
    )
    assert setup.dns is not None
    names = Names(world)
    names.known["example.org"] = "1.0.0.1"
    setup.dns.system = names

    async def nothing(name: str) -> str | None:
        return "timeout" if not world.answering else None

    setup.dns.local = setup.dns.public = nothing
    await setup.turns(130)
    world.outage()
    await setup.turns(400)
    [incident] = setup.incidents()
    assert {"example.org"} <= set(incident.affected)


async def test_nobody_outside_is_contacted_when_it_is_off(world: World) -> None:
    connects: list[str] = []

    async def count(address: str, port: int, limit_s: float) -> bool:
        connects.append(address)
        return False

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(connection_module, "tcp_connect", count)
        store = Store(":memory:")
        store.set_meta(META_NAME, Memory(worked=True).dump())
        config = Config.model_validate(
            {
                "probes": [{"name": "a", "url": "http://1.1.1.1/"}],
                "detectors": {"network": {"internet": False}},
            }
        )

        def answer(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("unreachable")

        client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        monitor = Monitor(config, store, client)
        for detector in monitor.detectors:
            if detector.name in ("network", "http-probe"):
                for _ in range(3):
                    for signal in await detector.check():
                        await monitor.emit(signal)
    assert connects == []
    assert monitor.connection is None


async def test_the_missing_route_is_only_the_reason(world: World) -> None:
    """With the check on there is one incident, and one from before the update ends quietly."""
    setup = Setup(world, [])
    await setup.monitor.emit(
        Signal(
            source="network",
            subject="default-route",
            status=SignalStatus.FAILING,
            message="no default route",
            severity=Severity.CRITICAL,
            cause_marker="network",
        )
    )
    await setup.deliver()
    await setup.turns(70)
    [old] = setup.incidents()
    assert old.state is IncidentState.RESOLVED
    await setup.deliver()
    assert len(setup.told()) == 1
    world.outage()
    world.no_route()
    await setup.turns(300)
    assert [i.title.split(":")[0] for i in setup.incidents()] == ["default-route", "internet"]


async def test_the_page_shows_the_new_step_without_a_second_message(world: World) -> None:
    setup = Setup(world, [])
    await setup.turns(130)
    world.outage()
    await setup.turns(120)
    await setup.deliver()
    world.set("eth0", "carrier", 0)
    await setup.turns(60)
    [incident] = setup.incidents()
    assert incident.title.endswith("The network cable of eth0 is not connected.")
    await setup.deliver()
    assert len(setup.told()) == 1


async def test_never_worked_says_so_in_coverage(world: World) -> None:
    world.outage()
    setup = Setup(world, [])
    await setup.turns(130)
    text = str(setup.monitor.coverage().model_dump())
    assert "no connection to the internet since monaitoring was installed; not watched" in text
    assert setup.incidents() == []


# -- the cable ---------------------------------------------------------------------------


class Bench:
    def __init__(self, world: World, memory: Memory | None = None) -> None:
        self.world = world
        self.memory = memory or Memory()
        self.cables = Cables(self.memory, world.sys, world.clock)
        self.resolved = False

    def look_at(self, name: str, resolved: Any = lambda n, s: False) -> Any:
        return self.cables.look(self.cables.read(self.cables.names([name])), resolved)

    def look(self, times: int = 1, apart: float = 60) -> str:
        message = ""
        for _ in range(times):
            cables, _gone = self.look_at("eth0", lambda name, since: self.resolved)
            message = cables[0].message if cables else ""
            self.world.now += apart
        return message


def test_a_slower_cable(world: World) -> None:
    bench = Bench(world)
    bench.look(3)
    world.set("eth0", "speed", 100)
    assert bench.look(2) == ""
    assert bench.look() == "runs with 100 Mbit/s instead of 1000. Probably a bad cable or plug."
    bench.resolved = True
    assert bench.look() == ""
    bench.resolved = False
    assert bench.look(5) == ""
    assert Memory.load(bench.memory.dump()).speeds == {"eth0": 100}


def test_not_in_the_first_two_minutes_of_a_link(world: World) -> None:
    bench = Bench(world, Memory(speeds={"eth0": 1000}))
    world.set("eth0", "speed", 100)
    assert bench.look(4, apart=30) == ""
    assert bench.look(3, apart=30) != ""


def test_a_speed_problem_survives_a_restart_and_ends(world: World) -> None:
    bench = Bench(world, Memory(speeds={"eth0": 1000}))
    world.set("eth0", "speed", 100)
    assert bench.look(6) != ""
    again = Bench(world, Memory.load(bench.memory.dump()))
    assert "1000" in again.look()
    world.set("eth0", "speed", 1000)
    assert again.look() == ""


def test_a_link_that_comes_and_goes(world: World) -> None:
    bench = Bench(world)
    bench.look(3)
    world.set("eth0", "carrier_changes", 7)
    assert bench.look().startswith("lost its connection 3 times in an hour.")
    assert bench.look(30) != ""
    again = Bench(world, Memory.load(bench.memory.dump()))
    assert again.look() != ""  # not looked for an hour yet
    assert again.look(61) == ""
    assert bench.look(35) == ""


def test_a_restart_of_the_driver_is_not_a_lost_link(world: World) -> None:
    bench = Bench(world)
    world.set("eth0", "carrier_changes", 100)
    bench.look(2)
    world.set("eth0", "carrier_changes", 1)
    assert bench.look() == ""
    world.set("eth0", "carrier_changes", 4)
    assert bench.look() == ""


def test_a_computer_that_sleeps_often_has_no_bad_cable(world: World) -> None:
    """Every sleep takes the link down and brings it back."""
    bench, slept = Bench(world), 0.0
    bench.cables._slept = 0.0
    bench.cables.asleep = lambda: slept
    for n in range(1, 7):
        assert bench.look(8) == ""
        slept += 3600
        world.set("eth0", "carrier_changes", 1 + 2 * n)


def test_damaged_packets_need_to_be_many(world: World) -> None:
    bench = Bench(world)
    bench.look()
    world.set("eth0", "statistics/rx_crc_errors", 99)
    assert bench.look() == ""
    world.set("eth0", "statistics/rx_crc_errors", 200)
    world.set("eth0", "statistics/rx_packets", 5_000_000)
    assert bench.look() == ""  # one in 25 000
    world.set("eth0", "statistics/rx_packets", 100_000)
    assert bench.look() == ""  # the packet counter went down: start again
    world.set("eth0", "statistics/rx_crc_errors", 400)
    assert bench.look().startswith("had 200 damaged packets in an hour.")
    assert bench.look(58) != ""
    assert bench.look(5) == ""


def test_only_a_real_wired_card(world: World) -> None:
    bench = Bench(world)
    for name, options in (("wlan0", {"wifi": True}), ("br0", {"wired": False}), ("veth1", {})):
        world.card(name, **options)  # type: ignore[arg-type]
        assert bench.look_at(name) == ([], [])
    bench.memory.bad["gone0"] = {"slow": datetime.now().astimezone().isoformat()}
    assert bench.look_at("") == ([], ["gone0"])


async def test_the_cable_is_a_minor_incident(world: World) -> None:
    setup = Setup(world, [])
    await setup.turns(200)
    world.set("eth0", "speed", 100)
    await setup.turns(300)
    [incident] = setup.incidents()
    assert incident.severity is Severity.MINOR
    assert incident.title.startswith("cable of eth0: runs with 100 Mbit/s")
    setup.monitor.engine.resolve_by_hand(incident.id, utcnow())
    await setup.turns(300)
    assert len(setup.incidents()) == 1


# -- a real network, closed in namespaces --------------------------------------------------


def test_in_a_closed_network() -> None:
    """What Linux really says when the router, the provider or the cable is gone."""
    tools = [shutil.which(t) for t in ("unshare", "nsenter", "ip", "mount")]
    if not all(tools):
        pytest.skip("unshare, nsenter, ip and mount are needed")
    isolate = [str(tools[0]), "-rnm"]
    probe = [*isolate, "mount", "-t", "sysfs", "sysfs", "/sys"]
    if subprocess.run(probe, capture_output=True, check=False, timeout=30).returncode:
        pytest.skip("user namespaces are not allowed here")
    script = Path(__file__).parent / "data" / "closed_network.py"
    done = subprocess.run(
        [*isolate, sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == [
        "all works: ok",
        "provider silent: provider",
        "provider answers: provider",
        "router dead: router",
        "cable out, the route stays: cable",
        "cable out, the route is gone: cable",
        "no route: route",
        "switched off: off",
    ]


async def test_one_failure_as_the_connection_returns_is_not_a_problem_of_its_own(
    world: World,
) -> None:
    setup = Setup(world, OUTSIDE)
    assert setup.probes is not None
    await setup.turns(130)
    world.outage()
    await setup.turns(300)
    # The network detector sees it first; a website still fails once.
    world.back()
    setup.broken = {"http://1.1.1.1/"}
    world.now += 15
    await setup.run(setup.network)
    world.now += 15
    await setup.run(setup.network)
    await setup.run(setup.probes)
    assert len(setup.incidents()) == 1
    setup.broken = set()
    await setup.turns(130)
    setup.sweep()
    [incident] = setup.incidents()
    assert incident.state is not IncidentState.OPEN


async def test_the_metric(world: World) -> None:
    setup = Setup(world, [], metrics={"enabled": True})
    name = "monaitoring_network_internet_up"
    assert setup.monitor.metrics.registry.get_sample_value(name) is None
    await setup.turns(130)
    assert setup.monitor.metrics.registry.get_sample_value(name) == 1
    world.outage()
    await setup.turns(60)
    assert setup.monitor.metrics.registry.get_sample_value(name) == 0


# -- the network detector: default route and VPN -----------------------------------------


async def test_network_default_route_and_vpn(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\nenp1\t00000000\t8A00000A\t0003\n"
    )
    sys_net = tmp_path / "sys"
    (sys_net / "tailscale0").mkdir(parents=True)
    (sys_net / "tailscale0" / "flags").write_text("0x1091\n")
    det = NetworkDet(NetworkDetector(vpn_interfaces=["tailscale0", "wg0"]), proc, sys_net)
    by_key = {s.key: s for s in await det.check()}
    assert by_key["network:default-route"].status is SignalStatus.OK
    assert by_key["network:vpn:tailscale0"].status is SignalStatus.OK
    assert by_key["network:vpn:wg0"].status is SignalStatus.FAILING
    (proc / "net" / "route").write_text("Iface\tDestination\tGateway\n")
    by_key = {s.key: s for s in await det.check()}
    assert by_key["network:default-route"].status is SignalStatus.FAILING
