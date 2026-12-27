"""Does my name still point to my home? (issue #92, step 3). The resolvers and the address
service are made up; nobody outside is asked."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest

from monaitoring import dashboard
from monaitoring.app import Monitor, _checked
from monaitoring.config import Config, NotifyRules
from monaitoring.config import NetworkDetector as Settings
from monaitoring.detectors import publicname
from monaitoring.detectors.publicname import PublicNameDetector, ask_service, make_lookup
from monaitoring.engine import Engine, EventKind
from monaitoring.models import Severity, SignalStatus, asks_no_model
from monaitoring.store import Store

NAME = "home.example.org"
HOME, OLD = "8.8.8.8", "8.8.4.4"  # public addresses of well-known services
HOME6 = "2001:4860:4860::8888"
START = datetime(2027, 3, 1, 2, 0, tzinfo=UTC)


class World:
    """The made-up resolvers, address service and clock."""

    def __init__(self, store: Store | None = None, names: tuple[str, ...] = (NAME,)) -> None:
        self.names = names
        self.apart: dict[str, list[str]] = {}  # name -> its own A records
        self.a: list[str] | None = [HOME]
        self.aaaa: list[str] | None = []
        self.home: str | None = HOME
        self.own: list[str] = ["192.0.2.5"]
        self.at = START
        self.store = store or Store(":memory:")
        self.detector = self.start()

    def start(self) -> PublicNameDetector:
        async def lookup(name: str, rdtype: str) -> list[str] | None:
            return self.apart.get(name, self.a) if rdtype == "A" else self.aaaa

        async def ask() -> str | None:
            return self.home

        return PublicNameDetector(
            Settings(public_names=list(self.names)),
            [],
            self.store,
            lookup=lookup,
            ask=ask,
            own=lambda: self.own,
            now=lambda: self.at,
        )

    async def looks(self, count: int = 1) -> list[Any]:
        """`count` looks, ten minutes apart; the signals of the last one."""
        out: list[Any] = []
        for _ in range(count):
            out = await self.detector.check()
            self.at += timedelta(minutes=10)
        return out


async def test_told_after_half_an_hour_and_recovered_at_once() -> None:
    world = World()
    engine = Engine(world.store, NotifyRules())
    assert [s.status for s in await world.looks()] == [SignalStatus.OK]
    world.a = [OLD]
    assert await world.looks(3) == []
    (signal,) = await world.looks()
    assert signal.message == "does not point to this home any more"
    assert signal.severity is Severity.MAJOR
    more = signal.details["more"]
    assert OLD in more and HOME in more and "Cloudflare" in more
    (event,) = engine.process(signal)
    assert event.kind is EventKind.OPENED and asks_no_model(event.incident)
    assert event.incident.title == f"{NAME}: does not point to this home any more"
    world.a = [OLD, HOME]  # one of them is enough
    assert [s.status for s in await world.looks()] == [SignalStatus.OK]


async def test_names_that_go_wrong_at_the_same_look_are_one_problem() -> None:
    late = "late.example.org"
    world = World(names=(NAME, "files.example.org", late))
    engine = Engine(world.store, NotifyRules())
    await world.looks()
    world.a = [OLD]
    world.apart[late] = [HOME]
    await world.looks(2)
    world.apart.clear()  # twenty minutes later, so for a reason of its own
    events = [e for _ in range(4) for s in await world.looks() for e in engine.process(s)]
    opened = [e.incident for e in events if e.kind is EventKind.OPENED]
    assert [i.title.partition(":")[0] for i in opened] == [NAME, late]
    subjects = [subject for _, subject, _ in world.store.subjects_of(opened[0].id)]
    assert subjects == [NAME, "files.example.org"]
    more = [s.details["more"] for s in world.store.signals_for(opened[0].id)]
    assert "Also wrong since then: files.example.org." in more[0]


async def test_never_right_and_no_record_at_all() -> None:
    world = World()
    world.a = []
    (signal,) = await world.looks(4)
    assert signal.message == "does not point to this home"
    assert "no address" in signal.details["more"] and "30 days" in signal.details["more"]


async def test_a_new_address_in_the_night_stays_silent() -> None:
    world = World()
    for _ in range(3):
        world.a = [OLD]
        assert await world.looks(3) == []
        world.a = [HOME]
        await world.looks()


@pytest.mark.parametrize("silent", ["service", "resolvers"])
async def test_no_answer_is_neither_right_nor_wrong(silent: str) -> None:
    world = World()
    world.a = [OLD]
    await world.looks(2)
    if silent == "service":
        world.home = None
    else:
        world.a = world.aaaa = None
    assert await world.looks(3) == []
    assert world.detector.why[NAME]
    world.a, world.aaaa, world.home = [OLD], [], HOME
    await world.looks()
    assert len(await world.looks()) == 1  # the two looks before still count


async def test_an_ipv6_address_counts_once_it_was_of_this_computers_network() -> None:
    world = World()
    world.own = ["192.0.2.5", "fe80::1", "fd00::1", HOME6]
    world.aaaa = ["2620:fe::9"]  # the router's own, as many routers publish it
    assert [s.status for s in await world.looks(5)] == [SignalStatus.OK]
    world.a = []
    assert await world.looks(5) == []
    assert "router" in world.detector.why[NAME]
    world.aaaa = ["2620:fe::9", "2001:4860:4860::1"]  # one that fits is enough
    assert [s.status for s in await world.looks()] == [SignalStatus.OK]
    world.a, world.aaaa = [HOME], ["2620:fe::9"]  # the provider gave other addresses
    world.detector = world.start()
    (signal,) = await world.looks(4)
    assert signal.details["records"] == ["2620:fe::9"]
    assert signal.details["home"] == ["2001:4860:4860::/64"]
    world.own = ["192.0.2.5"]  # nothing to compare with just now: not recovered
    assert await world.looks() == [] and "no public IPv6" in world.detector.why[NAME]


async def test_an_address_of_this_computer_needs_no_service() -> None:
    world = World()
    world.own, world.home = [HOME], None
    assert [s.status for s in await world.looks()] == [SignalStatus.OK]


async def test_a_restart_keeps_the_count_but_a_long_hole_does_not() -> None:
    world = World()
    world.a = [OLD]
    await world.looks(3)
    world.detector = world.start()  # after a crash
    assert len(await world.looks()) == 1
    publicname.forget(world.store)  # the name left the config, and came back
    world.detector = world.start()
    assert await world.looks() == []
    other = World()
    other.a = [OLD]
    await other.looks(3)
    other.at += timedelta(hours=8)  # the computer slept
    assert await other.looks() == []


class Service(BaseHTTPRequestHandler):
    routes: dict[str, tuple[int, str, str]] = {}  # path -> (status, body, location)

    def do_GET(self) -> None:
        status, body, location = self.routes[self.path]
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def service() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


async def test_what_counts_as_an_answer_of_the_address_service(service: str) -> None:
    elsewhere = service.replace("127.0.0.1", "localhost")
    Service.routes = {
        "/trace": (200, f"fl=1\nip={HOME}\nts=2\n", ""),
        "/plain": (200, f"{HOME}\n", ""),
        "/private": (200, "ip=192.168.1.2\n", ""),
        "/long": (200, f"ip={HOME}\n" + "x" * 5000, ""),
        "/here": (302, "", "/plain"),
        "/away": (302, "", f"{elsewhere}/plain"),
        "/error": (500, HOME, ""),
    }
    found = {path: await ask_service(service + path) for path in Service.routes}
    assert {path for path, address in found.items() if address == HOME} == {
        "/trace",
        "/plain",
        "/here",
    }
    assert set(found.values()) == {HOME, None}


async def test_an_address_service_that_never_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    release = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await release.wait()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    monkeypatch.setattr(publicname, "SERVICE_LIMIT_S", 0.3)
    port = server.sockets[0].getsockname()[1]
    async with asyncio.timeout(20):
        assert await ask_service(f"http://127.0.0.1:{port}/") is None
    release.set()
    server.close()
    await server.wait_closed()


class Resolver(asyncio.DatagramProtocol):
    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Any) -> None:
        query = dns.message.from_wire(data)
        answer = dns.message.make_response(query)
        name = query.question[0].name
        if str(name).startswith("gone."):
            answer.set_rcode(dns.rcode.NXDOMAIN)
        elif query.question[0].rdtype == dns.rdatatype.A:
            answer.answer.append(dns.rrset.from_text(name, 60, "IN", "CNAME", "x.example.org."))
            answer.answer.append(dns.rrset.from_text("x.example.org.", 60, "IN", "A", HOME))
        self.transport.sendto(answer.to_wire(), addr)


async def test_the_records_come_from_the_public_resolvers() -> None:
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Resolver, local_addr=("127.0.0.1", 0))
    with contextlib.closing(transport):
        port = transport.get_extra_info("sockname")[1]
        lookup = make_lookup(["127.0.0.1"], port=port)
        assert await lookup(NAME, "A") == [HOME]
        assert await lookup(NAME, "AAAA") == []
        assert await lookup("gone.example.org", "A") == []
    assert await make_lookup([])(NAME, "A") is None


def test_what_is_no_name_is_refused() -> None:
    assert Settings(public_names="Home.Example.ORG.").public_names == [NAME]
    for entry, said in (
        (HOME, "an address"),
        ("https://home.example.org", "web address"),
        ("localhost", "localhost"),
        ("*.example.org", "pattern"),
        ("home", "full name"),
    ):
        with pytest.raises(ValueError, match=said):
            Settings(public_names=[entry])
    assert Config().detectors.network.public_names == []


def test_a_model_never_reads_the_addresses() -> None:
    signal = publicname.Signal(
        source="address",
        subject=NAME,
        status=SignalStatus.FAILING,
        message="x",
        details={"records": [OLD], "home": [HOME, "2001:db8:1:2::/64"]},
    )
    scrub = publicname.without_addresses([signal])
    assert scrub is not None
    said = scrub(f"{OLD}, {HOME}. 2001:db8:1:2::/64 but 18.8.8.80 stays")
    assert said == "(address), (address). (address) but 18.8.8.80 stays"


async def test_the_app_shows_a_tile_and_keeps_the_addresses_from_a_model(tmp_path: Path) -> None:
    config = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "detectors": {"network": {"public_names": [NAME], "internet": False}},
        }
    )
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        monitor = Monitor(config, store, client, None)
        (detector,) = [d for d in monitor.detectors if isinstance(d, PublicNameDetector)]
        world = World(store)
        world.a = [OLD]
        await world.looks(3)
        detector.lookup, detector.ask = world.detector.lookup, world.detector.ask
        detector.now = world.detector.now
        (signal,) = await detector.check()
        (event,) = monitor.engine.process(signal)
        evidence = await monitor.collector.collect(event.incident, world.at)
        said = " ".join(evidence.values())
        assert "(address)" in said and OLD not in said and HOME not in said
        (area,) = [a for a in monitor.coverage(names=False).areas if a.id == "public_name"]
        assert area.state == "watching" and NAME not in area.detail
        (tile,) = [s for s in _services(monitor) if s.kind == "public name"]
        assert tile.name == NAME and tile.status == "down"


def _services(monitor: Monitor) -> list[Any]:
    return dashboard.services(monitor.store, monitor.now(), [], [], checked=_checked(monitor))
