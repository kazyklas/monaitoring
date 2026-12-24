"""Docker does not list the ports of a stopped container: they are read from its details."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from monaitoring import containers
from monaitoring.config import ContainersDetector, NotifyRules, ProbeConfig
from monaitoring.containers import ContainerClient, ContainerInfo
from monaitoring.detectors.containers import ContainerDetector
from monaitoring.engine import Engine
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store
from monaitoring.topology import Topology


class Docker:
    """As `moby` answers: the list has no ports for a container that does not run, the
    details have the ports it was created with."""

    def __init__(self, server: str = "Docker/27.0.0 (linux)") -> None:
        self.server = server
        self.items: dict[str, dict[str, Any]] = {}
        self.asked: list[str] = []
        self.was_asked = asyncio.Event()
        self.hang: set[str] = set()
        self.status: dict[str, int] = {}  # id: what the details answer instead

    def add(
        self,
        cid: str,
        state: str = "exited",
        bindings: Any = None,
        code: int = 1,
    ) -> None:
        self.items[cid] = {"state": state, "bindings": bindings, "code": code}

    def _entry(self, cid: str) -> dict[str, Any]:
        item = self.items[cid]
        ports = []
        if item["state"] == "running":
            for key, hosts in (item["bindings"] or {}).items():
                private, _, kind = key.partition("/")
                for h in hosts:
                    public = int(h["HostPort"] or 49153)
                    ports.append(
                        {
                            "IP": h["HostIp"] or "0.0.0.0",
                            "PrivatePort": int(private),
                            "PublicPort": public,
                            "Type": kind,
                        }
                    )
        status = "Up 1 hour" if item["state"] == "running" else f"Exited ({item['code']}) 1 h ago"
        return {
            "Id": cid,
            "Names": [f"/{cid}"],
            "State": item["state"],
            "Status": status,
            "Ports": ports,
        }

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        headers = {"server": self.server}
        path = request.url.path
        if path == "/containers/json":
            return httpx.Response(200, json=[self._entry(c) for c in self.items], headers=headers)
        cid = path.split("/")[2]
        self.asked.append(cid)
        self.was_asked.set()
        if cid in self.hang:
            await asyncio.Event().wait()
        if cid in self.status or cid not in self.items:
            return httpx.Response(self.status.get(cid, 404), headers=headers)
        return httpx.Response(
            200,
            headers=headers,
            json={
                "Id": cid,
                "State": {"OOMKilled": False},
                "RestartCount": 0,
                "HostConfig": {"PortBindings": self.items[cid]["bindings"]},
            },
        )


def client_for(docker: Docker) -> ContainerClient:
    client = ContainerClient(["http://docker.test"])
    client._clients["http://docker.test"] = httpx.AsyncClient(
        transport=httpx.MockTransport(docker), base_url="http://docker.test"
    )
    return client


def bind(port: str, host_ip: str = "", key: str = "80/tcp") -> dict[str, Any]:
    return {key: [{"HostIp": host_ip, "HostPort": port}]}


async def ports(client: ContainerClient) -> dict[str, tuple[tuple[str, int], ...]]:
    found: list[ContainerInfo] = await client.with_published_ports(await client.ps())
    return {c.name: c.ports for c in found}


async def test_after_a_restart_a_stopped_container_is_linked_to_its_website() -> None:
    docker = Docker()
    docker.add("web", "running", bind("8080", "127.0.0.1"))
    store = Store(":memory:")

    def start() -> tuple[ContainerDetector, Engine]:
        probes = [ProbeConfig(name="site", url="http://localhost:8080/")]
        topology = Topology(lambda: probes, list, "myhost")
        detector = ContainerDetector(
            ContainersDetector(), client_for(docker), store, topology.saw_containers
        )
        return detector, Engine(store, NotifyRules(), service_of=topology.service_of)

    async def check(detector: ContainerDetector, engine: Engine) -> list[Any]:
        return [e for s in await detector.check() for e in engine.process(s)]

    detector, engine = start()
    await check(detector, engine)
    docker.items["web"]["state"] = "exited"
    assert len(await check(detector, engine)) == 1

    detector, engine = start()  # monaitoring restarts
    await check(detector, engine)
    failed = Signal(
        source="probe",
        subject="site",
        status=SignalStatus.FAILING,
        message="connection refused",
        severity=Severity.MAJOR,
        ts=utcnow(),
    )
    engine.process(failed)
    [incident] = store.list_incidents()
    assert "web" in incident.title


async def test_the_details_are_asked_once() -> None:
    docker = Docker()
    docker.add("web", bindings=bind("8080"))
    docker.add("hostnet", bindings={})  # the host network
    docker.add("none", "created", None)
    docker.add("up", "running", bind("81"))
    client = client_for(docker)
    for _ in range(3):
        got = await ports(client)
    assert got == {
        "web": (("", 8080),),
        "hostnet": (),
        "none": (),
        "up": (("0.0.0.0", 81),),
    }
    assert sorted(docker.asked) == ["hostnet", "none", "web"]


async def test_only_fixed_tcp_ports_count() -> None:
    docker = Docker()
    docker.add(
        "web",
        bindings={
            "80/tcp": [
                {"HostIp": "127.0.0.1", "HostPort": "8080"},
                {"HostIp": "", "HostPort": ""},  # chosen at the start
                {"HostIp": "", "HostPort": "3000-3002"},  # one of these, chosen at the start
                {"HostIp": "", "HostPort": "99999999"},
                None,
            ],
            "53/udp": [{"HostIp": "", "HostPort": "53"}],
            "81/tcp": None,
        },
    )
    assert await ports(client_for(docker)) == {"web": (("127.0.0.1", 8080),)}


async def test_the_ports_of_the_last_run_win_over_the_settings() -> None:
    docker = Docker()
    docker.add("web", "running", bind(""))
    client = client_for(docker)
    await ports(client)
    docker.items["web"]["state"] = "exited"
    assert await ports(client) == {"web": (("0.0.0.0", 49153),)}
    assert docker.asked == []
    docker.items["web"] = {"state": "running", "bindings": bind("9000"), "code": 0}
    assert await ports(client) == {"web": (("0.0.0.0", 9000),)}


async def test_podman_is_not_asked() -> None:
    docker = Docker("Libpod/5.0.0 (linux)")
    docker.add("web", bindings=bind("8080"))
    await ports(client_for(docker))
    assert docker.asked == []


async def test_a_deleted_container_and_a_failed_call(monkeypatch: pytest.MonkeyPatch) -> None:
    docker = Docker()
    docker.add("gone", bindings=bind("1"))
    docker.add("broken", bindings=bind("2"))
    docker.status = {"gone": 404, "broken": 500}
    client = client_for(docker)
    assert await ports(client) == {"gone": (), "broken": ()}
    await ports(client)
    assert sorted(docker.asked) == ["broken", "gone"]  # not in every round
    del docker.items["gone"]
    docker.status = {}
    now = containers.time.monotonic()
    monkeypatch.setattr(containers.time, "monotonic", lambda: now + containers.ASK_AGAIN_S + 1)
    assert await ports(client) == {"broken": (("", 2),)}
    assert client._ask_after == {}


async def test_many_stopped_containers_are_asked_over_several_rounds() -> None:
    docker = Docker()
    for i in range(200):
        docker.add(f"c{i}", bindings=bind(str(1000 + i)), code=0)
    docker.add("crashed", bindings=bind("80"), code=1)
    client = client_for(docker)
    await ports(client)
    assert len(docker.asked) <= containers.LOOKUPS_PER_ROUND
    assert "crashed" in docker.asked  # the one that may have an incident comes first
    for _ in range(4):
        got = await ports(client)
    assert all(got.values())
    assert len(docker.asked) == 201
    docker.items = {}
    await ports(client)
    assert client._published == {}


async def test_calls_that_hang_do_not_stop_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(containers, "LOOKUP_TIMEOUT_S", 0.05)
    monkeypatch.setattr(containers, "LOOKUP_ROUND_S", 0.01)
    docker = Docker()
    for i in range(10):
        docker.add(f"c{i}", bindings=bind("80"))
    docker.hang = {f"c{i}" for i in range(9)}
    client = client_for(docker)
    await ports(client)
    assert len(docker.asked) == containers.LOOKUPS_AT_ONCE  # no new call after the time is up
    for _ in range(3):
        got = await ports(client)
    assert got["c9"] == (("", 80),)  # the others do not keep it waiting for ever
    assert len(docker.asked) == 10


async def test_a_stop_is_not_held_up_by_a_call_that_hangs() -> None:
    docker = Docker()
    docker.add("web", bindings=bind("80"))
    docker.hang = {"web"}
    client = client_for(docker)
    task = asyncio.create_task(ports(client))
    async with asyncio.timeout(30):
        await docker.was_asked.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
