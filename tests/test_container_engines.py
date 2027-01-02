"""Every container engine of the list is watched, and what ran is remembered (issue #98).

The engines are fake ones on unix sockets of their own, never the real ones.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import tempfile
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from monaitoring import containers, settle
from monaitoring.app import Monitor
from monaitoring.config import Config, ImagesConfig, NotifyRules, ServerConfig
from monaitoring.coverage import collect
from monaitoring.detectors import containers as detector_module
from monaitoring.detectors import resources
from monaitoring.detectors.containers import (
    BOOT_MESSAGE,
    LOST_MESSAGE,
    ContainerDetector,
)
from monaitoring.engine import Engine
from monaitoring.models import HostEvent
from monaitoring.notifiers import render
from monaitoring.store import Store


@dataclass
class Box:
    state: str = "running"
    code: int = 0
    policy: str = "no"
    error: str = ""
    oom: bool = False
    by_user: bool = False  # Podman: `StoppedByUser`
    # Docker: what was logged, as (seconds before the end, action, signal). None: a crash.
    events: list[tuple[float, str, str]] | None = None
    end: int = 1  # another number: another `FinishedAt`
    stop_signal: str = ""
    ident: str = ""  # its id, when the engine gives it a new one
    made: int = 0  # `Created`
    image: str = "img:1"  # what the list calls it: an id once the tag has moved
    labels: dict[str, str] | None = None
    removed_after: bool = False  # `--rm`
    started: int = 0  # `StartedAt`, counted like `end`: by default before every end


EPOCH = 1_700_000_000


def finished(box: Box) -> str:
    return datetime.fromtimestamp(EPOCH + box.end * 100, UTC).isoformat()


class Fake:
    """A Docker or Podman API on a real unix socket."""

    def __init__(self, path: Path, kind: str = "Docker", **boxes: Box) -> None:
        self.path = path
        self.kind = kind
        self.boxes = boxes
        self.mute = False  # accept, then never answer
        self.hanging = 0  # requests that are being left unanswered
        self.delay: dict[str, float] = {}  # "list" or "details": seconds
        self.asked: list[str] = []  # the containers whose details were asked
        self.answers = 0  # lists that were answered
        self.image = "sha256:" + "a" * 64
        self.tags = ["img:1"]  # the names that `image` has
        self.version = "5.0.0"
        self.events = ""  # or "refused", "empty", "garbage", "endless", "huge", "broken"
        self.questions: list[str] = []  # who was asked about: events and Podman's details
        self.server: asyncio.Server | None = None

    def id(self, name: str) -> str:
        box = self.boxes.get(name)
        return (box and box.ident) or f"{self.kind}-{self.path.stem}-{name}"

    def _entry(self, name: str) -> dict[str, Any]:
        box = self.boxes[name]
        status = f"Exited ({box.code}) 1 hour ago" if box.state == "exited" else "Up 1 hour"
        return {
            "Id": self.id(name),
            "Names": [f"/{name}"],
            "Image": box.image,
            "ImageID": "sha256:" + "a" * 64,
            "Created": box.made,
            "Labels": box.labels or {},
            "State": box.state,
            "Status": status,
        }

    def _answer(self, path: str) -> tuple[int, Any]:
        if path.startswith("/containers/json"):
            return 200, [self._entry(n) for n in self.boxes]
        if path.startswith("/images/json"):
            return 200, [{"Id": self.image, "RepoTags": self.tags}]
        wanted = path.split("/")[4 if path.startswith("/v4.0.0/") else 2]
        name = next((n for n in self.boxes if wanted in (n, self.id(n))), "")
        if not name:
            return 404, {}
        box = self.boxes[name]
        if "/logs" in path:
            return 200, f"a line of {self.kind} {name}"
        if path.startswith("/v4.0.0/libpod/"):
            said = {"Status": box.state} | ({"StoppedByUser": True} if box.by_user else {})
            return 200, {"State": said}
        return 200, {
            "Id": self.id(name),
            "Name": f"/{name}",
            "State": {
                "Status": box.state,
                "Error": box.error,
                "ExitCode": box.code,
                "OOMKilled": box.oom,
                "FinishedAt": finished(box),
                "StartedAt": datetime.fromtimestamp(EPOCH + box.started * 100, UTC).isoformat(),
            },
            "RestartCount": 0,
            "Config": {
                "Image": "img:1" if box.image.startswith("sha256:") else box.image,
                "StopSignal": box.stop_signal,
                "StopTimeout": 10,
            },
            "HostConfig": {
                "RestartPolicy": {"Name": box.policy},
                "AutoRemove": box.removed_after,
            },
        }

    def _events(self, path: str) -> tuple[int, str]:
        query = parse_qs(urlsplit(path).query)
        assert "until" in query and "since" in query  # without them the answer never ends
        [wanted] = json.loads(query["filters"][0])["container"]
        self.questions.append(wanted.rpartition("-")[2])
        if self.events in ("refused", "broken"):
            return (403 if self.events == "refused" else 500), ""
        if self.events == "garbage":
            return 200, "<html>no</html>\n"
        if self.events == "huge":
            return 200, "{}\n" * 400_000
        box = next(b for n, b in self.boxes.items() if self.id(n) == wanted)
        logged = box.events if box.events is not None else [(0, "die", "")]
        if self.events == "empty":
            logged = []
        end = EPOCH + box.end * 100
        lines = [
            {
                "Action": action,
                "timeNano": int((end - ago) * 1e9),
                "Actor": {"Attributes": {"signal": sent} if sent else {}},
            }
            for ago, action, sent in [(3600, "start", ""), *logged]
        ]
        return 200, "".join(json.dumps(line) + "\n" for line in lines)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            path = (await reader.readuntil(b"\r\n\r\n")).split()[1].decode()
            if self.mute:
                self.hanging += 1
                await reader.read()  # until the client gives up
                self.hanging -= 1
                return
            if path.startswith("/events") and self.events == "endless":
                wanted = parse_qs(urlsplit(path).query)["filters"][0]
                self.questions.append(json.loads(wanted)["container"][0].rpartition("-")[2])
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}\n")
                await writer.drain()
                await reader.read()  # until the client gives up
                return
            if path.startswith("/containers/json"):
                await asyncio.sleep(self.delay.get("list", 0))
                self.answers += self.delay.get("list", 0) > 0
            elif path.endswith("/json") and path.startswith("/containers/"):
                wanted = path.split("/")[2]
                self.asked.append(wanted.rpartition("-")[2])
                await asyncio.sleep(self.delay.get("details", 0))
            if path.startswith("/v4.0.0/libpod/"):
                self.questions.append(path.split("/")[4].rpartition("-")[2])
            code, data = self._events(path) if path.startswith("/events") else self._answer(path)
            body = data.encode() if isinstance(data, str) else json.dumps(data).encode()
            server = "Docker/29.0 (linux)" if self.kind == "Docker" else f"Libpod/{self.version}"
            writer.write(
                f"HTTP/1.1 {code} X\r\nServer: {server}\r\nConnection: close\r\n"
                f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        except ConnectionError:
            pass  # the client gave up
        finally:
            writer.close()

    async def start(self) -> None:
        self.path.unlink(missing_ok=True)
        self.server = await asyncio.start_unix_server(self._serve, str(self.path))

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        self.path.unlink(missing_ok=True)


@pytest.fixture
def folder(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setattr(containers, "LOOK_AGAIN_S", 0)
    # Not tmp_path: the path of a unix socket is limited to about 100 bytes.
    with tempfile.TemporaryDirectory() as name:
        yield Path(name)


@asynccontextmanager
async def running(*fakes: Fake) -> AsyncIterator[None]:
    for fake in fakes:
        await fake.start()
    try:
        yield
    finally:
        for fake in fakes:
            await fake.stop()


class Quiet:
    """The quiet time after a boot."""

    over = False

    def status(self, now: datetime) -> Any:
        return SimpleNamespace(active=not self.over, cause=CAUSE)

    def holding(self, now: datetime) -> bool:
        return not self.over

    def settling_for(self, severity: object, now: datetime) -> bool:
        return not self.over

    def night(self, now: datetime) -> None:
        return None

    def paused(self, now: datetime) -> None:
        return None

    def paused_by_hand(self, now: datetime) -> None:
        return None

    def ready(self, now: datetime) -> bool:
        return True

    def quiet_for(self, severity: object, now: datetime) -> bool:
        return not self.over

    def cause_of(self, now: datetime) -> None:
        return None


CAUSE = HostEvent(id=1, kind="boot", ts=datetime.now(UTC), detail="host boot")


class Boot:
    """A made-up /proc with the id of the boot and the time since."""

    def __init__(self, proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.proc = proc
        (proc / "sys/kernel/random").mkdir(parents=True)
        monkeypatch.setattr(settle, "PROC_DIR", proc)
        self.start("first", 10_000)

    def start(self, ident: str, uptime: float) -> None:
        (self.proc / "sys/kernel/random/boot_id").write_text(ident + "\n")
        self.after(uptime)

    def after(self, uptime: float) -> None:
        (self.proc / "uptime").write_text(f"{uptime} 1\n")


@pytest.fixture
def boot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Boot:
    return Boot(tmp_path / "proc", monkeypatch)


class Watch:
    """A monitor's container detector, feeding an engine of its own. A new one with the
    same store is a restart of monaitoring."""

    def __init__(self, state: Path, *fakes: Fake | Path, store: Store | None = None) -> None:
        cfg = Config(server=ServerConfig(state_dir=state), images=ImagesConfig(enabled=True))
        cfg.detectors.containers.sockets = [
            str(f.path if isinstance(f, Fake) else f) for f in fakes
        ]
        self.store = store or Store(":memory:")
        self.client = httpx.AsyncClient()
        self.monitor = Monitor(cfg, self.store, self.client)
        [self.detector] = [d for d in self.monitor.detectors if isinstance(d, ContainerDetector)]
        self.engine = Engine(self.store, NotifyRules())
        self.events: list[tuple[str, str]] = []

    async def check(self, times: int = 1, handed_over: bool = True) -> None:
        for _ in range(times):
            for signal in await self.detector.check():
                for e in self.engine.process(signal):
                    if e.kind.value != "updated":
                        self.events.append((e.kind.value, e.incident.title))
            if handed_over:
                self.detector.handed_over()

    def open(self) -> dict[str, str]:
        """key -> what it says, of everything that fails."""
        return {
            key: self.store.last_message(i, key) for i, key, _ in self.store.active_failing_keys("")
        }

    def incidents(self) -> int:
        return len({i for i, _k, _s in self.store.active_failing_keys("")})


def two(folder: Path) -> tuple[Fake, Fake]:
    return (
        Fake(folder / "docker.sock", web=Box(), db=Box()),
        Fake(folder / "podman.sock", "Podman", web=Box(), mail=Box()),
    )


async def test_two_engines_and_the_same_name_in_both(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        engines = watch.monitor.containers
        assert engines is not None
        assert [c.name for c in await engines.ps()] == ["web", "db", "web (podman)", "mail"]
        assert engines.describe() == (
            f"Docker at {docker.path} (2 containers); Podman at {podman.path} (2 containers)"
        )
        assert watch.monitor.topology.service_of("container", "web (podman)")
        podman.boxes["web"] = Box("exited", 3)
        await watch.check()
        assert watch.open() == {"container:web (podman)": "container exited with code 3"}
        # The name stays when Docker's container of that name is gone, and reaches Podman.
        del docker.boxes["web"]
        await watch.check()
        assert list(watch.open()) == ["container:web (podman)"]
        assert (await engines.inspect("web (podman)"))["State"]["ExitCode"] == 3
        assert await engines.logs("web (podman)") == ["a line of Podman web"]
        tools = watch.monitor.toolbox
        said = await tools._t_container_info({"name": "web (podman)"})
        assert "ExitCode=3" in said and "a line of Podman web" in said
        evidence = await watch.monitor.collector._container("web (podman)")()
        assert "a line of Podman web" in evidence
        with pytest.raises(httpx.HTTPStatusError):  # removed from Docker: not Podman's
            await engines.inspect("web")


async def test_three_engines_get_numbers(tmp_path: Path, folder: Path) -> None:
    fakes = [Fake(folder / f"{n}.sock", "Podman", web=Box()) for n in "abc"]
    async with running(*fakes):
        watch = Watch(tmp_path, *fakes)
        await watch.check()
        assert watch.monitor.containers is not None
        names = [c.name for c in await watch.monitor.containers.ps()]
        assert names == ["web", "web (podman)", "web (podman 2)"]


async def test_the_same_engine_twice_counts_once(tmp_path: Path, folder: Path) -> None:
    docker = Fake(folder / "podman.sock", "Podman", web=Box())
    link = folder / "docker.sock"
    link.symlink_to(docker.path)  # as podman-docker does
    proxy = Fake(folder / "proxy.sock", "Podman", web=Box())
    proxy.id = docker.id  # type: ignore[method-assign]  # a proxy in front of the same engine
    async with running(docker, proxy):
        watch = Watch(tmp_path, proxy.path, docker.path, link)
        await watch.check()
        engines = watch.monitor.containers
        assert engines is not None
        assert [c.name for c in await engines.ps()] == ["web"]
        assert engines.describe() == f"Podman at {proxy.path}"
        # The proxy stops: the socket behind it is used, and nothing is said.
        await proxy.stop()
        await watch.check(4)
        assert watch.open() == {} and watch.events == []
        # The engine stops: one alert, not two.
        await docker.stop()
        await watch.check(5)
        assert watch.incidents() == 1 and len(watch.events) == 1


async def test_an_empty_engine_twice_is_one_incident(tmp_path: Path, folder: Path) -> None:
    fakes = [Fake(folder / "proxy.sock"), Fake(folder / "docker.sock")]
    async with running(*fakes):
        watch = Watch(tmp_path, *fakes)
        await watch.check()
        for fake in fakes:
            fake.mute = True
        assert watch.monitor.containers is not None
        for client in watch.monitor.containers.clients:
            client.timeout_s = 0.1
        await watch.check(3)
        assert watch.incidents() == 1 and len(watch.events) == 1


async def test_an_engine_that_hangs_delays_nobody(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(containers, "PATIENCE_S", 0.05)
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        engines = watch.monitor.containers
        assert engines is not None
        first = engines.clients[0]
        assert first._client is not None
        first.timeout_s = first._client.timeout = 120  # type: ignore[assignment]
        docker.mute = True
        podman.boxes["mail"] = Box("exited", 2)
        await watch.check(4)
        assert docker.hanging == 1  # one request, not one for each check
        # No time limit is over yet: nothing has failed.
        assert watch.open() == {"container:mail": "container exited with code 2"}
        assert [c.name for c in await engines.ps()] == ["web (podman)", "mail"]
        await asyncio.wait_for(engines.aclose(), 5)
    async with running(docker, podman):
        docker.mute = False
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        engines = watch.monitor.containers
        assert engines is not None
        first = engines.clients[0]
        first.timeout_s = 0.1
        docker.mute = True
        for _ in range(100):  # each request that ran out of time counts once
            await watch.check()
            if watch.open():
                break
            await asyncio.sleep(0.15)
        assert list(watch.open()) == [f"container-engine:{docker.path}"]
        # Docker's containers are not called removed or recovered meanwhile.
        assert [kind for kind, _ in watch.events] == ["opened"]


async def test_one_engine_down_and_back(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        docker.boxes["db"] = Box("exited", 1)
        await watch.check()
        assert list(watch.open()) == ["container:db"]
        await docker.stop()
        podman.boxes["mail"] = Box("exited", 2)
        await watch.check(3)
        assert set(watch.open()) == {
            "container:db",  # nothing is said about it: not removed
            "container:mail",
            f"container-engine:{docker.path}",
        }
        docker.boxes["db"] = Box()
        docker.boxes["web"] = Box("exited", 0)
        await docker.start()
        await watch.check(3)
        assert watch.open() == {
            "container:mail": "container exited with code 2",
            "container:web": f"{LOST_MESSAGE}: it has no restart policy, so Docker does not "
            "start it again (set one, such as unless-stopped)",
        }
        # Docker stops again: it alerts again at once.
        await docker.stop()
        watch.events.clear()
        await watch.check(3)
        assert [kind for kind, _ in watch.events] == ["reopened"]


async def test_two_engines_down_are_two_incidents(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        await docker.stop()
        await podman.stop()
        await watch.check(3)
        assert watch.incidents() == 2


async def test_resolve_ends_an_engine_that_was_removed(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        await docker.stop()  # and its socket is gone
        await watch.check(3)
        [(incident, _key, _subject)] = watch.store.active_failing_keys("container-engine:")
        watch.engine.resolve_by_hand(incident, datetime.now(UTC))
        watch.events.clear()
        await watch.check(5)
        assert watch.open() == {} and watch.events == []
        assert watch.monitor.containers is not None
        assert watch.monitor.containers.describe() == f"Podman at {podman.path}"
        again = Watch(tmp_path, docker, podman, store=watch.store)
        await again.check(5)
        assert again.open() == {} and again.events == []


async def test_a_socket_without_permission_is_a_remark(tmp_path: Path, folder: Path) -> None:
    docker, _ = two(folder)
    locked = folder / "podman.sock"
    async with running(docker):
        with socket.socket(socket.AF_UNIX) as left:
            left.bind(str(locked))
            locked.chmod(0)
            if os.access(locked, os.R_OK | os.W_OK):
                pytest.skip("root ignores file permissions")
            watch = Watch(tmp_path, docker, locked)
            await watch.check()
            [area] = [a for a in collect(watch.monitor).areas if a.id == "containers"]
            assert (area.state, area.detail) == ("watching", "2 containers")
            assert str(locked) in area.reason and "read-only socket proxy" in area.fix
            [bare] = [a for a in collect(watch.monitor, names=False).areas if a.id == area.id]
            assert str(folder) not in bare.reason + bare.fix
            assert watch.monitor.containers is not None
            assert f"no permission for {locked}: " in watch.monitor.containers.describe()


async def test_what_is_watched_counts_each_engine(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        [area] = [a for a in collect(watch.monitor).areas if a.id == "containers"]
        assert area.detail == "2 containers in Docker, 2 containers in Podman"


async def test_the_name_with_the_engine_survives_a_restart(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        podman.boxes["web"] = Box("exited", 3)
        await watch.check(3)  # no longer remembered as running
        del docker.boxes["web"]
        again = Watch(tmp_path, docker, podman, store=watch.store)
        await again.check(2)
        assert list(again.open()) == ["container:web (podman)"]
        assert again.events == []


async def test_an_entry_that_left_the_config_is_closed(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker)
        await watch.check()
        docker.mute = True
        assert watch.monitor.containers is not None
        watch.monitor.containers.clients[0].timeout_s = 0.1
        await watch.check(3)
        assert list(watch.open()) == [f"container-engine:{docker.path}"]
        again = Watch(tmp_path, podman, store=watch.store)
        await again.check()
        assert f"container-engine:{docker.path}" not in again.open()


# -- a restart of monaitoring, and of the computer ----------------------------------------


async def test_a_restart_of_monaitoring(tmp_path: Path, folder: Path, boot: Boot) -> None:
    docker = Fake(folder / "docker.sock", crash=Box(), stop=Box(), gone=Box(), bad=Box())
    async with running(docker):
        watch = Watch(tmp_path, docker)
        docker.boxes["bad"] = Box()
        await watch.check()
        docker.boxes["bad"] = Box("exited", 1)
        await watch.check()
        assert list(watch.open()) == ["container:bad"]
        # While monaitoring is not running:
        docker.boxes["crash"] = Box("exited", 1)
        docker.boxes["stop"] = Box("exited", 0)
        del docker.boxes["gone"]
        again = Watch(tmp_path, docker, store=watch.store)
        await again.check(3)
        assert again.open() == {
            "container:bad": "container exited with code 1",
            "container:crash": "container exited with code 1",
        }
        assert len(again.events) == 1  # "bad" is not told a second time
        docker.boxes["crash"] = Box()
        docker.boxes["bad"] = Box()
        await again.check()
        assert again.open() == {}


@pytest.mark.parametrize(
    ("kind", "box", "why"),
    [
        ("Docker", Box("created", error="port is taken"), ": port is taken"),
        ("Docker", Box("exited", 137, policy="no"), ": it has no restart policy, so nothing"),
        ("Docker", Box("created", error="token=" + "t" * 20), ": token="),
        ("Docker", Box("exited", 2), ": exited with code 2"),
        ("Docker", Box("exited", 0, policy="always"), ""),
        (
            "Podman",
            Box("exited", 0, policy="always"),
            ": Podman starts containers after a boot only when",
        ),
    ],
)
async def test_a_container_that_does_not_come_back_after_a_boot(
    tmp_path: Path, folder: Path, boot: Boot, kind: str, box: Box, why: str
) -> None:
    fake = Fake(folder / "engine.sock", kind, web=Box(), temp=Box(), slow=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boot.start("second", 40)
        del fake.boxes["temp"]
        fake.boxes["web"] = box
        fake.boxes["slow"] = Box("created")
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check(3)
        assert again.open() == {}  # not 5 minutes after the boot yet
        # monaitoring restarts before that: what is waited for is kept.
        again = Watch(tmp_path, fake, store=watch.store)
        fake.boxes["slow"] = Box()
        boot.after(301)
        await again.check(3)
        [(key, said)] = again.open().items()
        assert key == "container:web"
        assert said.startswith(BOOT_MESSAGE + why) if why else said == BOOT_MESSAGE
        assert [k for k, _ in again.events] == ["opened"]
        assert "t" * 20 not in said
        # Once more monaitoring restarts: the same message is not sent again.
        third = Watch(tmp_path, fake, store=watch.store)
        await third.check(3)
        assert third.events == [] and list(third.open()) == ["container:web"]
        fake.boxes["web"] = Box()
        await third.check()
        assert third.open() == {}


async def test_after_a_boot_resolve_and_remove_end_it(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = Fake(folder / "docker.sock", one=Box(), two=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boot.start("second", 400)
        fake.boxes = {"one": Box("exited"), "two": Box("exited")}
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check(2)
        assert again.incidents() == 1 and len(again.open()) == 2
        del fake.boxes["two"]
        await again.check()
        assert list(again.open()) == ["container:one"]
        [(incident, _key, _subject)] = again.store.active_failing_keys("container:")
        again.engine.resolve_by_hand(incident, datetime.now(UTC))
        third = Watch(tmp_path, fake, store=watch.store)
        await third.check(3)
        assert third.open() == {} and third.events == []


async def test_containers_that_stop_before_monaitoring_does_are_remembered(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = Fake(folder / "docker.sock", web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = Box("exited", 0)  # the computer shuts down
        await watch.check()
        boot.start("second", 400)
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check()
        assert list(again.open()) == ["container:web"]


async def test_stopped_by_hand_is_forgotten_after_two_checks(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = Fake(folder / "docker.sock", web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = Box("exited", 0)
        await watch.check(2)
        boot.start("second", 400)
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check(2)
        assert again.open() == {}


async def test_an_engine_that_does_not_come_back_after_a_boot(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
    with socket.socket(socket.AF_UNIX) as left:
        left.bind(str(docker.path))  # the socket is there, nobody answers
        boot.start("second", 40)
        async with running(podman):
            again = Watch(tmp_path, docker, podman, store=watch.store)
            boot.after(301)
            await again.check(3)
            assert list(again.open()) == [f"container-engine:{docker.path}"]


async def test_nothing_is_written_when_nothing_changes(tmp_path: Path, folder: Path) -> None:
    fake = Fake(folder / "docker.sock", web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        writes: list[str] = []
        original = watch.store.set_meta
        watch.store.set_meta = lambda n, v: (writes.append(n), original(n, v))[1]  # type: ignore[method-assign]
        await watch.check(5)
        assert writes.count("containers") == 1


async def test_300_containers_in_each_engine(tmp_path: Path, folder: Path) -> None:
    many = {f"box{i}": Box() for i in range(300)}
    fakes = [
        Fake(folder / "docker.sock", **many),
        Fake(folder / "podman.sock", "Podman", **dict(many)),
    ]
    async with running(*fakes):
        watch = Watch(tmp_path, *fakes)
        await watch.check(2)
        assert watch.detector.watched == 600
        saved = json.loads(watch.store.meta("containers") or "{}")
        assert sum(len(e["running"]) for e in saved["engines"].values()) == 600
        assert watch.open() == {}


async def test_images_of_two_engines(tmp_path: Path, folder: Path) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        images = watch.monitor.images
        assert images is not None
        await images.refresh()
        report = images.report()
        assert report.error is None
        assert [(r.engine, r.containers, r.recreate) for r in report.images] == [
            ("Docker", ["web", "db"], []),
            ("Podman", ["web (podman)", "mail"], []),
        ]
        await docker.stop()
        await images.refresh()
        report = images.report()
        assert report.error and report.error.startswith("Docker: container API unreachable")
        assert [r.engine for r in report.images] == ["Podman"]


async def test_a_socket_that_left_the_config_blocks_nothing(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker)
        await watch.check()
        first = Watch(tmp_path, podman, store=watch.store)
        await first.check()
        podman.boxes["mail"] = Box("exited", 2)
        await first.check()
        assert "container:mail" in first.open()
        del podman.boxes["mail"]
        await first.check()
        assert "container:mail" not in first.open()


async def test_a_proxy_that_appears_later_takes_over_names_and_memory(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    direct = Fake(folder / "docker.sock", web=Box(), db=Box())
    proxy = Fake(folder / "proxy.sock", web=Box(), db=Box())
    proxy.id = direct.id  # type: ignore[method-assign]
    async with running(direct):
        watch = Watch(tmp_path, proxy.path, direct)
        await watch.check()
        async with running(proxy):
            await watch.check(2)
            assert watch.monitor.containers is not None
            assert [c.name for c in await watch.monitor.containers.ps()] == ["web", "db"]
            direct.boxes["db"] = proxy.boxes["db"] = Box("exited", 2)
            await watch.check()
            assert list(watch.open()) == ["container:db"]
            del direct.boxes["db"], proxy.boxes["db"]
            await watch.check()
            assert watch.open() == {}


async def test_killed_before_the_memory_was_saved_sends_nothing_twice(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = Fake(folder / "docker.sock", web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boot.start("second", 400)
        fake.boxes["web"] = Box("exited", 0)
        killed = Watch(tmp_path, fake, store=watch.store)
        await killed.check(handed_over=False)  # told, and gone before it saved
        assert [kind for kind, _ in killed.events] == ["opened"]
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check(3)
        assert again.events == [] and list(again.open()) == ["container:web"]


# -- an engine that is away, slow or gone ----------------------------------------------------


@pytest.mark.parametrize("away", ["hangs", "dead", "gone"])
@pytest.mark.parametrize("boot_id", ["first", "second"])
async def test_an_engine_that_is_away_recovers_nothing(
    tmp_path: Path, folder: Path, boot: Boot, away: str, boot_id: str
) -> None:
    docker = Fake(folder / "docker.sock", web=Box())
    podman = Fake(folder / "podman.sock", "Podman", mail=Box())
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        podman.boxes["mail"] = Box("exited", 3)
        await watch.check(3)  # nothing runs in Podman any more
        assert list(watch.open()) == ["container:mail"]
        boot.start(boot_id, 400)
        if away == "hangs":
            podman.mute = True
        else:
            await podman.stop()
        with socket.socket(socket.AF_UNIX) as left:
            if away == "dead":
                left.bind(str(podman.path))
            again = Watch(tmp_path, docker, podman, store=watch.store)
            assert again.monitor.containers is not None
            again.monitor.containers.clients[1].timeout_s = 0.1
            await again.check(4)
            assert "container:mail" in again.open()
            assert again.events == []
        await podman.stop()
        podman.mute = False
        await podman.start()
        await again.check(3)
        assert again.open() == {"container:mail": "container exited with code 3"}
        # Removed while the engine answers: that is an end.
        del podman.boxes["mail"]
        await again.check()
        assert again.open() == {}


async def test_resolve_on_a_gone_engine_ends_its_containers(tmp_path: Path, folder: Path) -> None:
    docker = Fake(folder / "docker.sock", web=Box())
    podman = Fake(folder / "podman.sock", "Podman", mail=Box())
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        podman.boxes["mail"] = Box("exited", 3)
        await watch.check()
        await podman.stop()
        await watch.check(3)
        [(incident, _k, _s)] = watch.store.active_failing_keys("container-engine:")
        watch.engine.resolve_by_hand(incident, datetime.now(UTC))
        watch.events.clear()
        await watch.check(3)
        assert watch.open() == {} and watch.events == []


@pytest.mark.parametrize("quiet", [False, True])
async def test_all_containers_that_did_not_come_back_are_named(
    tmp_path: Path, folder: Path, boot: Boot, quiet: bool
) -> None:
    fake = Fake(folder / "docker.sock", aaa=Box(), bbb=Box(), ccc=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boot.start("second", 400)
        fake.boxes = {n: Box("exited", 1) for n in ("aaa", "bbb", "ccc")}
        again = Watch(tmp_path, fake, store=watch.store)
        settle_ = Quiet() if quiet else None
        again.engine = Engine(again.store, NotifyRules(), settle=settle_)  # type: ignore[arg-type]
        await again.check(2)
        said = again.open()["container:aaa"]
        assert said == f"{BOOT_MESSAGE}: exited with code 1 (also bbb, ccc)"
        assert again.open()["container:bbb"] == f"{BOOT_MESSAGE}: exited with code 1"
        if settle_ is not None:
            assert again.engine.sweep(datetime.now(UTC)) == []
            settle_.over = True
            [summary] = again.engine.sweep(datetime.now(UTC))
            _title, body, _priority = render(summary)
            assert "(also bbb, ccc)" in body and "did not come back" in body
        else:
            assert "(also bbb, ccc)" in again.events[0][1]
        # One comes back: the text of the first one stays.
        fake.boxes["ccc"] = Box()
        await again.check()
        assert again.open()["container:aaa"] == said
        # A restart of monaitoring keeps it.
        third = Watch(tmp_path, fake, store=watch.store)
        await third.check()
        assert third.open()["container:aaa"] == said and third.events == []


@pytest.mark.parametrize("slow", ["details", "list"])
async def test_a_slow_engine_delays_nobody(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    monkeypatch.setattr(containers, "PATIENCE_S", 0.05)
    monkeypatch.setattr(detector_module, "INSPECT_BUDGET_S", 0.2)
    docker = Fake(folder / "docker.sock", **{f"d{i}": Box() for i in range(40)})
    podman = Fake(folder / "podman.sock", "Podman", mail=Box())
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        docker.delay[slow] = 0.1 if slow == "details" else 1.0
        docker.asked.clear()
        podman.boxes["mail"] = Box("exited", 3)
        await watch.check()
        assert watch.open() == {"container:mail": "container exited with code 3"}
        if slow == "details":
            assert 0 < len(docker.asked) < 40  # the rest waits
            for _ in range(8):
                await watch.check()
            assert set(docker.asked) == set(docker.boxes)  # each one gets its turn
        else:
            assert docker.answers == 0  # still not answered
            for _ in range(4):
                await asyncio.sleep(1.1)
                await watch.check()
            assert docker.answers > 2
        assert list(watch.open()) == ["container:mail"]  # slow is not "does not answer"


@pytest.mark.parametrize("socket_there", [False, True])
async def test_docker_that_does_not_start_after_a_boot(
    tmp_path: Path, folder: Path, boot: Boot, socket_there: bool
) -> None:
    docker = Fake(folder / "docker.sock", web=Box(), db=Box())
    podman = Fake(folder / "podman.sock", "Podman", mail=Box())
    empty = Fake(folder / "empty.sock", "Podman")
    async with running(docker, podman, empty):
        watch = Watch(tmp_path, docker, podman, empty)
        await watch.check()
        await docker.stop()
        await empty.stop()
        boot.start("second", 40)
        with socket.socket(socket.AF_UNIX) as left:
            if socket_there:
                left.bind(str(docker.path))
            again = Watch(tmp_path, docker, podman, empty, store=watch.store)
            await again.check(5)
            assert again.open() == {}  # the computer has only just started
            boot.after(301)
            await again.check(4)
            key = f"container-engine:{docker.path}"
            assert list(again.open()) == [key]
            assert again.open()[key].startswith(
                "Docker did not start again after the computer was started: "
                "2 containers ran there (db, web)"
            )
            assert [k for k, _ in again.events] == ["opened"]
            [area] = [a for a in collect(again.monitor).areas if a.id == "containers"]
            assert area.state == "failing"
            third = Watch(tmp_path, docker, podman, empty, store=watch.store)
            await third.check(4)
            assert third.events == []
        # It comes after all.
        await docker.start()
        docker.boxes["db"] = Box("exited", 1)
        await third.check(3)
        assert list(third.open()) == ["container:db"]


async def test_resolve_ends_a_docker_that_was_removed_before_a_boot(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    docker = Fake(folder / "docker.sock", web=Box())
    async with running(docker):
        watch = Watch(tmp_path, docker)
        await watch.check()
    boot.start("second", 400)
    again = Watch(tmp_path, docker, store=watch.store)
    await again.check(4)
    [(incident, _k, _s)] = again.store.active_failing_keys("container-engine:")
    again.engine.resolve_by_hand(incident, datetime.now(UTC))
    again.events.clear()
    await again.check(4)
    assert again.open() == {} and again.events == []
    boot.start("third", 400)
    third = Watch(tmp_path, docker, store=watch.store)
    await third.check(4)
    assert third.open() == {} and third.events == []


async def test_the_same_engine_twice_without_containers(tmp_path: Path, folder: Path) -> None:
    proxy, docker = Fake(folder / "proxy.sock"), Fake(folder / "docker.sock")
    async with running(proxy, docker):
        watch = Watch(tmp_path, proxy, docker)
        await watch.check()
        engines, images = watch.monitor.containers, watch.monitor.images
        assert engines is not None and images is not None
        await images.refresh()
        assert len(images.report().images) == 1
        assert engines.describe() == f"Docker at {proxy.path}"
        # Two engines after all, once they have containers of their own.
        proxy.boxes["one"] = Box()
        docker.boxes["two"] = Box()
        await watch.check(2)
        assert [c.name for c in await engines.ps()] == ["one", "two"]


async def test_two_empty_engines_with_other_images_stay_two(tmp_path: Path, folder: Path) -> None:
    a, b = Fake(folder / "a.sock"), Fake(folder / "b.sock")
    b.image = "sha256:" + "b" * 64
    async with running(a, b):
        watch = Watch(tmp_path, a, b)
        await watch.check()
        assert watch.monitor.containers is not None
        assert len(watch.monitor.containers.status()) == 2


@pytest.mark.parametrize("policy", ["no", "on-failure"])
async def test_the_advice_for_podman(tmp_path: Path, folder: Path, boot: Boot, policy: str) -> None:
    fake = Fake(folder / "podman.sock", "Podman", web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boot.start("second", 400)
        fake.boxes["web"] = Box("exited", 0, policy=policy)
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check()
        said = again.open()["container:web"]
        assert "set `--restart=always` and enable podman-restart.service" in said
        assert "Quadlet" in said and "unless-stopped" not in said


async def test_log_errors_of_one_of_two_same_names_join_no_container(
    tmp_path: Path, folder: Path
) -> None:
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        service_of = watch.monitor.topology.service_of
        # The log does not say which engine's `web` wrote the line.
        assert service_of("journal", "web (container)") is None
        assert service_of("journal", "mail (container)") == service_of("container", "mail")


async def test_the_mounts_of_every_engine(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert containers.PATIENCE_S < containers.MOUNTS_S < resources.USERS_S
    monkeypatch.setattr(containers, "PATIENCE_S", 0.05)
    monkeypatch.setattr(containers, "MOUNTS_S", 1.0)
    docker, podman = two(folder)
    async with running(docker, podman):
        watch = Watch(tmp_path, docker, podman)
        await watch.check()
        engines = watch.monitor.containers
        assert engines is not None
        docker.delay["list"] = 0.3  # a slow one is waited for: nobody asks a second time
        names = [name for name, _sources in await engines.mount_sources()]
        assert names == ["web", "db", "web (podman)", "mail"]
        docker.mute = True
        names = [name for name, _sources in await asyncio.wait_for(engines.mount_sources(), 5)]
        assert names == ["web (podman)", "mail"]


# -- stopped on purpose (issue #47) --------------------------------------------------------

STOP = [(10.0, "kill", "15"), (0.01, "kill", "9"), (0.0, "die", ""), (-0.01, "stop", "")]
POLITE = [(0.01, "kill", "15"), (0.0, "die", ""), (-0.01, "stop", "")]
KILL = [(0.01, "kill", "9"), (0.0, "die", "")]
CRASH = [(0.0, "die", "")]
HUP = [(3600.0 - 60, "kill", "1"), (0.0, "die", "")]  # reloaded, a crash an hour later


def podman(folder: Path, **boxes: Box) -> Fake:
    return Fake(folder / "podman.sock", "Podman", **boxes)


def docker(folder: Path, **boxes: Box) -> Fake:
    return Fake(folder / "docker.sock", **boxes)


async def ended(watch: Watch, fake: Fake, box: Box, times: int = 3, name: str = "web") -> None:
    await watch.check()
    fake.boxes[name] = box
    await watch.check(times)


@pytest.mark.parametrize("policy", ["no", "on-failure", "unless-stopped", "always"])
@pytest.mark.parametrize(
    ("kind", "box"),
    [
        ("Docker", Box("exited", 137, events=STOP)),
        ("Docker", Box("exited", 0, events=POLITE)),
        ("Docker", Box("exited", 1, events=[(0.0, "stop", "")])),  # stopped in a crash loop
        ("Docker", Box("exited", 137, events=KILL)),
        ("Docker", Box("exited", 131, events=KILL, stop_signal="SIGQUIT")),
        ("Podman", Box("exited", 137, by_user=True)),
        ("Podman", Box("exited", 0, by_user=True)),
    ],
    ids=["stop", "polite", "crash-loop", "kill", "own-signal", "podman", "podman-polite"],
)
async def test_a_stop_through_the_engine_says_nothing(
    tmp_path: Path, folder: Path, kind: str, box: Box, policy: str
) -> None:
    box = replace(box, policy=policy)
    fake = (docker if kind == "Docker" else podman)(folder, web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await ended(watch, fake, box)
        assert watch.open() == {} and watch.events == []
        # Once per end; Podman with the flag set: its details and its events.
        assert fake.questions == ["web"] * (2 if kind == "Podman" else 1)
        [saved] = json.loads(watch.store.meta("containers") or "")["engines"].values()
        assert saved["running"] == []


@pytest.mark.parametrize(
    ("policy", "kind", "box", "said"),
    [
        ("no", "Docker", Box("exited", 3, events=CRASH), "container exited with code 3"),
        ("no", "Docker", Box("exited", 137, events=CRASH), "container exited with code 137"),
        ("no", "Docker", Box("exited", 2, events=HUP), "container exited with code 2"),
        (
            "no",
            "Docker",
            Box("exited", 2, events=[(5.0, "kill", "1"), (0.0, "die", "")]),
            "container exited with code 2",
        ),
        (  # a `kill` long before the end did not end it
            "no",
            "Docker",
            Box("exited", 2, events=[(600.0, "kill", "15"), (0.0, "die", "")]),
            "container exited with code 2",
        ),
        (
            "no",
            "Docker",
            Box("exited", 137, oom=True, events=KILL),
            "container was killed (out of memory)",
        ),
        ("no", "Podman", Box("exited", 3), "container exited with code 3"),
        ("no", "Podman", Box("exited", 137), "container exited with code 137"),
        ("always", "Docker", Box("exited", 3, events=CRASH), "container exited with code 3"),
        (
            "always",
            "Docker",
            Box("exited", 137, oom=True, events=KILL),
            "container was killed (out of memory)",
        ),
    ],
    ids=[
        "crash", "kill-9", "hup-then-crash", "hup-just-before", "old-kill", "oom", "p3", "p137",
        "always-crash", "always-oom",
    ],
)  # fmt: skip
async def test_a_crash_is_still_reported(
    tmp_path: Path, folder: Path, policy: str, kind: str, box: Box, said: str
) -> None:
    fake = (docker if kind == "Docker" else podman)(folder, web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await ended(watch, fake, replace(box, policy=policy), times=1)
        # One that the engine starts again by itself is told only when it stays stopped.
        assert bool(watch.open()) is (policy == "no")
        await watch.check(3)
        assert watch.open() == {"container:web": said}
        assert [k for k, _ in watch.events] == ["opened"]
        assert len(fake.questions) <= 1


async def test_one_that_is_started_again_at_once_is_not_reported(
    tmp_path: Path, folder: Path
) -> None:
    fake = docker(folder, web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await ended(watch, fake, Box("exited", 1, policy="always"), times=1)
        fake.boxes["web"] = Box(policy="always")
        await watch.check(3)
        assert watch.open() == {} and watch.events == []


async def test_a_container_that_cannot_be_started(tmp_path: Path, folder: Path) -> None:
    fake = docker(folder, web=Box(), db=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = Box("exited", 128, policy="always", error="port\nis token=" + "t" * 20)
        fake.boxes["db"] = Box("exited", 0, policy="no", error="no such file")
        await watch.check(3)
        said = watch.open()
        assert said["container:db"] == "container could not be started: no such file"
        assert said["container:web"].startswith("container could not be started: port is token=")
        assert "t" * 20 not in said["container:web"]


@pytest.mark.parametrize("code", [0, 2, 137])
@pytest.mark.parametrize("policy", ["no", "always"])
async def test_docker_stop_closes_an_open_incident_without_recovered(
    tmp_path: Path, folder: Path, code: int, policy: str
) -> None:
    fake = docker(folder, web=Box(policy=policy))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        sick = dataclass_status(fake, "web")
        await watch.check()
        assert watch.open() == {"container:web": "container is unhealthy"}
        sick()
        watch.events.clear()
        fake.boxes["web"] = Box("exited", code, policy=policy, events=[(0.0, "stop", "")])
        await watch.check(3)
        assert watch.open() == {} and watch.events == []
        [incident] = watch.store.list_incidents()
        assert incident.state.value == "resolved"
        # Started again and it crashes: a new problem, told at once.
        fake.boxes["web"] = Box()
        await watch.check()
        fake.boxes["web"] = Box("exited", 1, end=2)
        await watch.check()
        assert [k for k, _ in watch.events] == ["opened"]


def dataclass_status(fake: Fake, name: str) -> Callable[[], None]:
    """Make one container unhealthy; the returned call makes it healthy again."""
    plain = fake._entry

    def entry(n: str) -> dict[str, Any]:
        found = plain(n)
        if n == name and fake.boxes[n].state == "running":
            found["Status"] = "Up 1 hour (unhealthy)"
        return found

    fake._entry = entry  # type: ignore[method-assign]
    return lambda: setattr(fake, "_entry", plain)


@pytest.mark.parametrize("answer", ["refused", "empty", "garbage", "huge"])
async def test_events_that_say_nothing(
    tmp_path: Path, folder: Path, answer: str, caplog: pytest.LogCaptureFixture
) -> None:
    boxes = {n: Box() for n in ("kept", "killed", "failed", "busy")}  # `busy` runs through
    fake = docker(folder, **boxes)
    fake.events = answer
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes = {
            "kept": Box("exited", 1, policy="unless-stopped"),
            "killed": Box("exited", 137),
            "failed": Box("exited", 1),
            "busy": Box(),
        }
        await watch.check()
        assert watch.open() == {"container:failed": "container exited with code 1"}
        await watch.check(3)
        assert watch.open() == {"container:failed": "container exited with code 1"}
        assert [k for k, _ in watch.events] == ["opened"]
        assert sorted(fake.questions) == ["failed", "kept", "killed"]
    refusals = [r for r in caplog.messages if "does not say who stopped" in r]
    assert len(refusals) == (answer in ("refused", "garbage", "huge"))


@pytest.mark.parametrize("answer", ["endless", "broken"])
async def test_a_question_that_fails_is_asked_again_and_swallows_no_crash(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr(containers, "EVENTS_TIMEOUT_S", 1.0)
    fake = docker(folder, web=Box(), db=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.events = answer
        fake.boxes = {"web": Box("exited", 1), "db": Box("exited", 1, policy="no")}
        await watch.check(2)
        assert watch.open() == {}
        fake.events = ""  # the engine answers again
        fake.boxes["db"].events = STOP
        await watch.check()
        assert watch.open() == {"container:web": "container exited with code 1"}
        # Never answered: after three checks it is judged without.
        fake.boxes["web"] = Box()
        await watch.check()
        fake.events = answer
        fake.boxes["web"] = Box("exited", 4, end=2)
        watch.events.clear()
        await watch.check(2)
        assert watch.open() == {}
        await watch.check(2)  # a reopened incident has the new words one check later
        assert watch.open() == {"container:web": "container exited with code 4"}


@pytest.mark.parametrize(
    ("version", "events"), [("4.3.1", ""), ("5.0.0", "refused"), ("4.7.0", "")]
)
async def test_podman_before_4_7_or_behind_a_proxy(
    tmp_path: Path, folder: Path, version: str, events: str
) -> None:
    fake = podman(folder, web=Box(), db=Box())
    fake.version = version
    if events:  # a proxy that refuses Podman's own API
        plain = fake._answer
        fake._answer = lambda p: (403, {}) if "libpod" in p else plain(p)  # type: ignore[method-assign]
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes = {
            "web": Box("exited", 137, policy="no", by_user=True),
            "db": Box("exited", 3, by_user=True),
        }
        await watch.check(3)
        asks = version >= "4.7" and not events
        said = {} if asks else {"container:db": "container exited with code 3"}
        assert watch.open() == said  # unknown: 137 says nothing, 3 is a crash
        assert bool(fake.questions) is (version >= "4.7")


async def test_stopped_while_monaitoring_was_down(tmp_path: Path, folder: Path) -> None:
    fake = docker(folder, web=Box(), db=Box())
    async with running(fake):
        first = Watch(tmp_path, fake)
        await first.check()
        fake.boxes = {"web": Box("exited", 137, events=STOP), "db": Box("exited", 1)}
        watch = Watch(tmp_path, fake, store=first.store)
        await watch.check(3)
        assert watch.open() == {"container:db": "container exited with code 1"}
        # Restarted with the incident open and the events gone: it stays as it is.
        fake.events = "empty"
        fake.boxes["db"] = Box("exited", 1, policy="always")
        watch = Watch(tmp_path, fake, store=first.store)
        watch.events.clear()
        await watch.check(3)
        assert watch.open() == {"container:db": "container exited with code 1"}
        assert watch.events == []


async def test_docker_stop_before_a_reboot(tmp_path: Path, folder: Path, boot: Boot) -> None:
    fake = docker(folder, web=Box(policy="unless-stopped"), mail=Box())
    async with running(fake):
        first = Watch(tmp_path, fake)
        await first.check()
        fake.boxes["web"] = Box("exited", 0, policy="unless-stopped", events=POLITE)
        fake.boxes["mail"] = Box("exited", 137, policy="unless-stopped", events=STOP)
        await first.check()
        boot.start("second", 10_000)
        watch = Watch(tmp_path, fake, store=first.store)
        await watch.check(3)
        assert watch.open() == {} and watch.events == []


async def test_a_hundred_stopped_at_once(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = docker(folder, **{f"box{i}": Box() for i in range(100)})
    async with running(fake):
        watch = Watch(tmp_path, fake)
        for _ in range(100):  # the running ones are asked in turn
            await watch.check()
            if len(set(fake.asked)) == 100:
                break
        fake.boxes = {n: Box("exited", 137, events=STOP) for n in fake.boxes}
        monkeypatch.setattr(detector_module, "INSPECT_BUDGET_S", 1.0)
        fake.delay["details"] = 0.05  # not all fit into one check
        await watch.check()
        assert len(fake.questions) < 100 and watch.open() == {}
        for _ in range(100):
            await watch.check()
            if len(fake.questions) == 100:
                break
        await watch.check(3)
        assert sorted(fake.questions) == sorted(fake.boxes)  # each once
        assert watch.open() == {} and watch.events == []


async def test_the_engine_that_has_the_container_is_asked(tmp_path: Path, folder: Path) -> None:
    one, other = two(folder)
    async with running(one, other):
        watch = Watch(tmp_path, one, other)
        await watch.check()
        other.boxes["web"] = Box("exited", 137, by_user=True)
        await watch.check(3)
        assert other.questions == ["web", "web"] and one.questions == []
        assert watch.open() == {}


async def test_the_evidence_says_how_it_ended(tmp_path: Path, folder: Path) -> None:
    fake = docker(folder, web=Box(), db=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = Box("exited", 137, events=STOP)
        await watch.check()
        asked = len(fake.questions)
        tools = watch.monitor.toolbox
        said = await tools._t_container_info({"name": "web"})
        assert "Ended=stopped on purpose through the engine" in said
        assert len(fake.questions) == asked  # known already
        fake.boxes["db"] = Box("exited", 1)  # not seen by the detector yet
        evidence = await watch.monitor.collector._container("db")()
        assert "Ended=by itself" in evidence


@pytest.mark.parametrize(
    ("logged", "code", "policy", "answer", "said"),
    [
        (["kill", "die"], 3, "no", "", "container exited with code 3"),  # reloaded, then crashed
        (["kill", "die"], 1, "always", "", "container exited with code 1"),
        (["kill", "kill", "die"], 137, "no", "", None),  # reloaded, then `podman kill`
        (["kill", "die"], 3, "no", "refused", None),  # the events cannot be read
    ],
    ids=["hup-crash", "hup-crash-always", "hup-kill", "no-events"],
)
async def test_podman_after_a_reload_signal(
    tmp_path: Path,
    folder: Path,
    logged: list[str],
    code: int,
    policy: str,
    answer: str,
    said: str | None,
) -> None:
    """Podman keeps `StoppedByUser` after any `podman kill`, also a HUP to reload."""
    fake = podman(folder, web=Box())
    fake.events = answer
    async with running(fake):
        watch = Watch(tmp_path, fake)
        events = [(0.0, action, "") for action in logged]
        await ended(watch, fake, Box("exited", code, policy, by_user=True, events=events))
        assert watch.open() == ({"container:web": said} if said else {})


async def test_one_that_is_started_from_outside_and_dies_each_time(
    tmp_path: Path, folder: Path
) -> None:
    """Every check finds a new end: the wait for the engine's restart is allowed once."""
    fake = docker(folder, web=Box(policy="unless-stopped"))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        for end in (2, 3):
            fake.boxes["web"] = Box("exited", 3, "unless-stopped", end=end)
            await watch.check()
        assert watch.open() == {"container:web": "container exited with code 3"}


@pytest.mark.parametrize("skew", [-3600, 3600])
async def test_the_events_of_an_engine_whose_clock_is_off(skew: int) -> None:
    asked: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(200)

    client = containers.ContainerClient("http://docker.test")
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(answer), base_url="http://docker.test"
    )
    client._skew = skew
    before = time.time()
    await client.events("a" * 64)
    # Its `Date` header has whole seconds, rounded down: one more, or the newest are cut off.
    assert float(asked[0].url.params["until"]) >= before + skew + 0.999
    await client.aclose()


async def test_events_that_never_answer_hold_up_one_question_per_check(
    tmp_path: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(containers, "EVENTS_TIMEOUT_S", 1.0)
    fake = docker(folder, **{f"c{i:02}": Box() for i in range(30)}, web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.events = "endless"
        fake.boxes = {n: Box("exited", 137) for n in fake.boxes} | {"web": Box("exited", 3)}
        for check in (1, 2, 3):
            assert watch.open() == {}
            await watch.check()
            assert len(fake.questions) == check  # not one for each container
        assert watch.open() == {"container:web": "container exited with code 3"}


# -- Docker was restarted between two checks (issue #321) ----------------------------------

RESTART_MESSAGE = "container did not come back after Docker was restarted"


def off(code: int = 0, policy: str = "no") -> Box:
    """Stopped by a restart of Docker: it keeps no events of the end."""
    return Box("exited", code, policy, events=[])


def again_running(policy: str = "no") -> Box:
    return Box(policy=policy, started=2)


def restarted() -> dict[str, Box]:
    """The seven containers of the issue, after the restart."""
    return {
        "web": off(0),
        "mail": off(143),
        "db": off(137),
        "onfail": off(0, "on-failure"),
        "three": off(3),
        "fails": again_running("on-failure"),
        "keeps": again_running("unless-stopped"),
    }


async def test_containers_that_stay_off_after_a_restart_of_docker(
    tmp_path: Path, folder: Path
) -> None:
    fake = docker(folder, **{name: Box(policy=box.policy) for name, box in restarted().items()})
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes = restarted()
        await watch.check()
        assert watch.open() == {}  # something else may still start them
        await watch.check()
        said = watch.open()
        assert sorted(said) == [f"container:{n}" for n in ("db", "mail", "onfail", "three", "web")]
        assert all(message.startswith(RESTART_MESSAGE) for message in said.values())
        no_policy = (
            ": it has no restart policy, so Docker does not start it again "
            "(set one, such as unless-stopped)"
        )
        assert said["container:three"] == RESTART_MESSAGE + no_policy
        assert "on-failure does not start it again after a clean end" in said["container:onfail"]
        assert "(also mail, db, onfail, three)" in said["container:web"]
        assert watch.incidents() == 1 and [kind for kind, _ in watch.events] == ["opened"]
        fake.boxes = {name: again_running() for name in fake.boxes}
        await watch.check()
        assert watch.open() == {}


async def test_one_that_ran_through_shows_that_docker_was_not_restarted(
    tmp_path: Path, folder: Path
) -> None:
    """A busy computer: the events of a stop are gone within a minute. The one that ran
    through may also be one that is not watched."""
    fake = docker(folder, web=Box(), busy=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        watch.monitor.config.detectors.containers.ignore = ["busy"]
        await watch.check()
        fake.boxes["web"] = off(0)
        await watch.check(4)
        assert watch.open() == {} and watch.events == []


async def test_one_that_is_started_after_a_restart_of_docker(tmp_path: Path, folder: Path) -> None:
    fake = docker(folder, web=Box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = off(0)
        await watch.check()
        fake.boxes["web"] = again_running()  # by a unit of systemd, say
        await watch.check(3)
        assert watch.open() == {} and watch.events == []


async def test_docker_restarted_while_monaitoring_was_off(tmp_path: Path, folder: Path) -> None:
    fake = docker(folder, web=Box(), db=Box())
    async with running(fake):
        first = Watch(tmp_path, fake)
        await first.check()
        fake.boxes = {"web": off(0), "db": off(143)}
        watch = Watch(tmp_path, fake, store=first.store)
        await watch.check(2, handed_over=False)  # killed before it saved what it told
        assert len(watch.open()) == 2 and len(watch.events) == 1
        for _ in range(2):
            watch = Watch(tmp_path, fake, store=first.store)
            await watch.check(3)
            assert watch.events == [] and len(watch.open()) == 2
            assert all(said.startswith(RESTART_MESSAGE) for said in watch.open().values())
        # An older version reads the same row: for it these did not come back after an outage.
        [saved] = json.loads(watch.store.meta("containers") or "")["engines"].values()
        assert saved["away"] == saved["restarted"] == ["db", "web"]


async def test_without_the_start_of_a_running_one_it_is_judged_as_before(
    tmp_path: Path, folder: Path
) -> None:
    fake = docker(folder, web=Box(), mute=Box())
    plain = fake._answer
    fake._answer = lambda p: (500, {}) if p == "/containers/mute/json" else plain(p)  # type: ignore[method-assign]
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = off(3)
        await watch.check(detector_module.ASK_TRIES - 1)
        assert watch.open() == {}
        await watch.check()
        assert watch.open() == {"container:web": "container exited with code 3"}


def test_a_signal_that_ended_it_is_a_trace() -> None:
    kill = {"Action": "kill", "timeNano": 1, "Actor": {"Attributes": {"signal": "15"}}}
    assert containers._from_events([kill], {}, "Docker") == containers.UNKNOWN
    assert containers._from_events([], {}, "Docker") == containers.NO_TRACE
    assert containers._from_events([], {}, "Podman") == containers.UNKNOWN
