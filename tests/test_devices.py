"""One silent device is one problem (#92): checks of one computer, behind a tunnel or not."""

from __future__ import annotations

import asyncio
import errno
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import NotifyRules, ProbeConfig, VpnDetector
from monaitoring.detectors import netcheck
from monaitoring.detectors.devices import CARD_ANSWERS, CARD_SILENT, Devices
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Incident, IncidentState, Signal, utcnow
from monaitoring.store import Store

from .helpers import free_port

NAS = "192.0.2.20"
FOUR = [
    {"name": "NAS", "url": f"ping://{NAS}"},
    {"name": "photos", "url": "http://nas.test:5000/"},
    {"name": "files", "url": "http://nas.test:5001/"},
    {"name": "smb", "url": f"tcp://{NAS}:445"},
]


class Names:
    """What the system's resolver said before."""

    def __init__(self, found: dict[str, str]) -> None:
        self.found = {name: [address] for name, address in found.items()}

    async def __call__(self, name: str) -> str | None:
        return None


class Home:
    """The checks and the engine, with devices that can be switched off."""

    def __init__(
        self,
        probes: list[dict[str, Any]],
        *,
        found: dict[str, str] | None = None,
        vpn: dict[str, Any] | None = None,
        sys_net: Path = Path("/sys/class/net"),
        way: str = "",
        table: list[tuple[int, str, int]] | None = None,
        store: Store | None = None,
    ) -> None:
        self.dark: set[str] = set()  # hosts that nothing answers at
        self.refusing: set[str] = set()  # names of checks that are refused
        self.asked: list[str] = []
        self.mono = 1000.0
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.names = {p["url"]: p["name"] for p in probes}
        self.events: list[Event] = []

        def web(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if request.url.host in self.dark:
                error = httpx.ConnectError("All connection attempts failed", request=request)
                error.__cause__ = OSError(errno.EHOSTUNREACH, "No route to host")
                raise error
            return httpx.Response(500 if self.names[url] in self.refusing else 200)

        self.devices = Devices(
            self.store,
            VpnDetector.model_validate(vpn or {"tailscale": False}),
            sys_net=sys_net,
            local=lambda a: False,
            route=lambda a: (1 if way or table is not None else 0, False),
            neighbours=lambda: table or [],
            clock=lambda: self.mono,
        )
        self.detector = HttpProbeDetector(
            [ProbeConfig.model_validate(p) for p in probes],
            httpx.AsyncClient(transport=httpx.MockTransport(web)),
            self.store,
            failures_to_open=1,
            names=Names({"nas.test": NAS} | (found or {})),
            devices=self.devices,
        )

    async def ping(self, host: str, timeout_s: float) -> netcheck.Answer:
        self.asked.append(host)
        if host in self.dark:
            return netcheck.Answer("no answer within 10 s", reached=False)
        return netcheck.Answer(peer=host, reached=True)

    async def tcp(self, host: str, port: int, timeout_s: float) -> netcheck.Answer:
        if host in self.dark:
            return netcheck.Answer("no answer within 10 s", reached=False)
        return netcheck.Answer(peer=host, reached=True)

    async def round(self, later: float = 60) -> list[Signal]:
        self.mono += later
        signals = await self.detector.check()
        self.events = [e for s in signals for e in self.engine.process(s)]
        return signals

    def open(self) -> list[Incident]:
        return self.store.list_incidents([IncidentState.OPEN], limit=50)


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    def make(probes: list[dict[str, Any]], **options: Any) -> Home:
        made = Home(probes, **options)
        monkeypatch.setattr(netcheck, "ping", made.ping)
        monkeypatch.setattr(netcheck, "tcp", made.tcp)
        return made

    return make


async def test_after_a_restart_the_name_of_a_silent_device_is_asked_for(home: Any) -> None:
    class Asked(Names):
        async def __call__(self, name: str) -> str | None:
            self.found[name] = [NAS]
            return None

    house: Home = home(FOUR)
    house.detector.names = Asked({})  # nothing is known yet
    house.dark |= {NAS, "nas.test"}
    await house.round()
    assert len(house.open()) == 1


async def test_a_device_that_is_off_is_one_problem_with_one_message(home: Any) -> None:
    # The ping is not first in the config: it has the title all the same.
    house: Home = home([*FOUR[1:], FOUR[0]])
    await house.round()
    house.dark |= {NAS, "nas.test"}
    await house.round()
    [told] = [e for e in house.events if e.notify]
    [incident] = house.open()
    assert incident.title == "NAS: no answer within 10 s"
    assert told.more == (
        "Nothing on it answers: photos, files and smb fail too. Check that it is switched on."
    )
    assert house.store.subject_message(incident.id, "probe:photos") == (
        "no connection: No route to host"
    )
    house.dark.clear()
    await house.round()
    assert not house.open()
    later = utcnow() + timedelta(hours=1)
    assert [e.kind for e in house.engine.sweep(later) if e.notify] == [EventKind.RECOVERED]


async def test_a_silent_port_of_a_device_that_answers_is_a_problem_of_its_own(home: Any) -> None:
    house: Home = home(FOUR)
    house.dark.add("nas.test")  # both websites are silent, the ping and the port answer
    await house.round()
    assert [i.cause_marker for i in house.open()] == [None, None]
    # An HTTP error is an answer too: the device is alive, whatever else is silent there.
    other: Home = home(FOUR[1:3])
    other.refusing.add("photos")
    await other.round()
    assert [i.cause_marker for i in other.open()] == [None]


async def test_the_same_address_is_one_device_and_two_addresses_are_two(home: Any) -> None:
    house: Home = home(
        [
            {"name": "a", "url": "http://one.test/"},
            {"name": "b", "url": f"ping://{NAS}"},
            {"name": "c", "url": "ping://192.0.2.30"},
        ],
        found={"one.test": NAS},
    )
    house.dark |= {"one.test", NAS, "192.0.2.30"}
    await house.round()
    assert sorted(i.title.split(":")[0] for i in house.open()) == ["b", "c"]


async def test_what_still_fails_five_minutes_after_the_device_is_back_is_told_alone(
    home: Any,
) -> None:
    house: Home = home(FOUR)
    house.dark |= {NAS, "nas.test"}
    await house.round()
    [device] = house.open()
    house.dark.clear()
    house.refusing.add("photos")  # its program does not start
    await house.round()
    await house.round(240)
    assert [i.id for i in house.open()] == [device.id]
    assert not [e for e in house.events if e.notify]
    await house.round(60)
    [own] = house.open()
    assert own.id != device.id and own.title.startswith("photos: ")
    assert house.store.get_incident(device.id).state is IncidentState.RECOVERED
    [opened] = [e for e in house.events if e.notify]
    assert opened.incident.id == own.id


async def test_a_later_failure_joins_the_device_however_old_it_is_also_after_a_restart(
    home: Any,
) -> None:
    store = Store(":memory:")
    first: Home = home(FOUR[1:2], store=store)
    first.dark.add("nas.test")
    await first.round()
    [device] = first.open()
    assert device.cause_marker == f"device:{NAS}"
    with store._tx() as c:
        c.execute("UPDATE incidents SET last_signal_at='2020-01-01T00:00:00+00:00'")
    # Started again: nothing is known of the address, but the open problem is found by name.
    again: Home = home(FOUR[1:3], store=store)
    again.detector.names = Names({})
    again.dark.add("nas.test")
    await again.round()
    again.detector.names = Names({"nas.test": NAS})
    await again.round()
    assert [i.id for i in again.open()] == [device.id]


@pytest.mark.parametrize(
    ("state", "sentence"),
    [(0x20, CARD_SILENT), (0x02, CARD_ANSWERS), (0x04, "Check that it is switched on.")],
    ids=["failed", "reachable", "stale"],
)
async def test_the_neighbour_table_says_which_silence(
    home: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: int, sentence: str
) -> None:
    (tmp_path / "eth0").mkdir()
    (tmp_path / "eth0" / "flags").write_text("0x1003\n")
    monkeypatch.setattr("socket.if_indextoname", lambda index: "eth0")
    house: Home = home(FOUR[:1], sys_net=tmp_path, table=[(1, NAS, state)])
    house.dark.add(NAS)
    signals = await house.round()
    assert signals[0].details["more"] == sentence


async def test_a_card_that_answered_a_moment_ago_is_not_said_to_answer(
    home: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "eth0").mkdir()
    (tmp_path / "eth0" / "flags").write_text("0x1003\n")
    monkeypatch.setattr("socket.if_indextoname", lambda index: "eth0")
    house: Home = home(FOUR[:1], sys_net=tmp_path, table=[(1, NAS, 0x02)])
    await house.round()
    house.dark.add(NAS)
    signals = await house.round(15)  # the kernel still believes the last answer
    assert signals[0].details["more"] == "Check that it is switched on."


async def test_a_silent_tunnel_takes_what_is_behind_it(
    home: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "wg0").mkdir()
    (tmp_path / "wg0" / "flags").write_text("0x1\n")
    monkeypatch.setattr("socket.if_indextoname", lambda index: "wg0")
    house: Home = home(
        [{"name": "a", "url": "ping://192.0.2.20"}, {"name": "b", "url": "ping://192.0.2.30"}],
        vpn={"tailscale": False, "tunnels": {"wg0": ["192.0.2.1"]}},
        sys_net=tmp_path,
        way="wg0",
    )
    await house.round()
    house.dark |= {"192.0.2.20", "192.0.2.30", "192.0.2.1"}
    house.asked.clear()
    await house.round()
    assert house.asked.count("192.0.2.1") == 1  # once for all of them
    [incident] = house.open()
    assert incident.cause_marker == "tunnel:wg0"
    assert [e.more for e in house.events if e.notify][0].startswith(
        "Nothing behind the tunnel wg0 answers: b fails too."
    )
    # The other side answers again, one device does not: after 5 minutes it is its own.
    house.dark = {"192.0.2.30"}
    await house.round()
    await house.round(300)
    [own] = house.open()
    assert own.cause_marker == "device:192.0.2.30"


async def test_tailscale_that_is_logged_out_takes_what_is_behind_it(
    home: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("socket.if_indextoname", lambda index: "tailscale0")
    house: Home = home(
        FOUR[:1],
        vpn={"tailscale": str(tmp_path / "no.sock")},  # no socket: it does not run
        way="tailscale0",
    )
    house.dark.add(NAS)
    await house.round()
    assert [i.cause_marker for i in house.open()] == ["tunnel:tailscale0"]


async def test_behind_a_proxy_a_website_says_nothing_about_who_is_silent(
    home: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:3128")
    house: Home = home(FOUR[1:3])
    house.dark.add("nas.test")
    await house.round()
    assert [i.cause_marker for i in house.open()] == [None, None]


async def test_a_website_says_why_it_had_no_connection() -> None:
    port = free_port()
    async with httpx.AsyncClient(trust_env=False) as client:
        detector = HttpProbeDetector(
            [ProbeConfig.model_validate({"name": "a", "url": f"http://127.0.0.1:{port}/"})],
            client,
            Store(":memory:"),
            failures_to_open=1,
        )
        [signal] = await detector.check()
    assert signal.message == f"nothing answers at port {port}"
    assert detector._reached == {"a": True}


async def test_a_server_that_takes_the_connection_and_says_nothing_is_reached() -> None:
    held: list[asyncio.StreamWriter] = []
    server = await asyncio.start_server(lambda r, w: held.append(w), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with httpx.AsyncClient(trust_env=False) as client:
        detector = HttpProbeDetector(
            [ProbeConfig.model_validate({"name": "a", "url": f"http://127.0.0.1:{port}/"})],
            client,
            Store(":memory:"),
            failures_to_open=1,
            timeout_s=0.5,
        )
        await detector.check()
    server.close()
    for writer in held:
        writer.close()
    assert detector._reached == {"a": True}


async def test_what_is_told_already_is_not_told_twice_when_the_whole_device_goes(
    home: Any,
) -> None:
    house: Home = home([{**FOUR[0], "severity": "minor"}, *FOUR[1:]])
    house.dark.add(NAS)  # its pings are blocked; the websites go by name and answer
    house.detector.probes = house.detector.probes[:3]
    await house.round()
    [ping] = house.open()
    house.dark.add("nas.test")
    await house.round()
    assert [e.incident.id for e in house.events if e.notify] != [ping.id]
    assert len([e for e in house.events if e.notify]) == 1
