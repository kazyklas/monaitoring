"""Shared fixtures: a real uvicorn server, started exactly the way `monaitoring run` does."""

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from monaitoring import app as app_module
from monaitoring import (
    appchanges,
    connection,
    drives,
    gpu,
    listeners,
    sensors,
    settle,
    tailscale,
    ups,
    volumes,
)
from monaitoring import config as config_module
from monaitoring.app import Monitor, create_app
from monaitoring.cli import server_config
from monaitoring.config import Config
from monaitoring.containers import ContainerClient, Engines
from monaitoring.detectors import battery, user_units
from monaitoring.listener import open_sockets
from monaitoring.store import Store


@pytest.fixture(autouse=True)
def _no_real_host_events(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """The settle watchers read /proc and /run/current-system. On a machine that booted or
    switched minutes ago that would hold every notification the tests expect; point them at
    an empty directory instead (settle tests pass their own paths)."""
    empty = tmp_path_factory.mktemp("no-host")
    monkeypatch.setattr(settle, "PROC_DIR", empty)
    monkeypatch.setattr(settle, "CURRENT_SYSTEM", empty / "current-system")
    monkeypatch.setattr(settle, "NIX_PROFILES", empty)


@pytest.fixture(autouse=True)
def _no_real_apps(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Snap and Flatpak of the machine that runs the tests are not theirs to ask
    (test_changes.py makes its own)."""
    empty = tmp_path_factory.mktemp("no-apps")
    monkeypatch.setattr(appchanges, "SNAPD_SOCKET", empty / "snapd.socket")
    monkeypatch.setattr(appchanges, "FLATPAK_DIR", empty / "flatpak")


@pytest.fixture(autouse=True)
def _no_evidence_by_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without an AI a new problem would read the system log and the values of the machine
    that runs the tests. A test that ends at once would hang there: Python 3.12 waits for
    ever for a program when the whole loop ends just as it is started (3.13 does not).
    test_evidence_without_ai.py switches it on again."""
    monkeypatch.setattr(app_module, "EVIDENCE_ALONE", 0)


@pytest.fixture(autouse=True)
def _no_real_graphics_card(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """The card of the machine that runs the tests is not theirs to see (test_gpu.py makes
    its own)."""
    empty = tmp_path_factory.mktemp("no-card")
    monkeypatch.setattr(gpu, "SYS_PCI", empty)
    monkeypatch.setattr(gpu, "SYS_MODULE", empty / "nvidia")
    monkeypatch.setattr(gpu, "NIXOS_SMI", empty / "nvidia-smi")
    monkeypatch.setattr(gpu, "UDEV", empty)


@pytest.fixture(autouse=True)
def _no_real_volumes(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Nor are its RAID arrays and file systems (test_storage.py makes its own)."""
    empty = tmp_path_factory.mktemp("no-volumes")
    monkeypatch.setattr(volumes, "SYS", empty)
    monkeypatch.setattr(volumes, "PROC", empty)
    monkeypatch.setattr(volumes, "UDEV", empty)


@pytest.fixture(autouse=True)
def _no_real_listeners(monkeypatch: pytest.MonkeyPatch) -> None:
    """A probe on 127.0.0.1 must not be matched with whatever listens on this machine."""
    monkeypatch.setattr(listeners, "read_listeners", lambda: [])


@pytest.fixture(autouse=True)
def _no_real_internet(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test connects to anybody outside (test_connection.py makes its own answers). Nothing
    answers, and it never did, so nothing is reported either."""

    async def nothing(address: str, port: int, limit_s: float) -> bool:
        return False

    monkeypatch.setattr(connection, "tcp_connect", nothing)
    monkeypatch.setattr(connection, "read_neighbours", list)
    monkeypatch.setattr(connection, "way_out", lambda address: 99)  # never the broken link


@pytest.fixture(autouse=True)
def _no_real_logind(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nor are its users (test_user_units.py has a stand-in)."""

    async def nobody() -> None:
        return None

    monkeypatch.setattr(user_units, "read_lingering", nobody)


@pytest.fixture(autouse=True)
def _no_real_drives(monkeypatch: pytest.MonkeyPatch) -> None:
    """The drives of the machine that runs the tests are not theirs to see."""
    monkeypatch.setattr(drives, "BUS_ADDRESS", "unix:path=/nonexistent/bus")


@pytest.fixture(autouse=True)
def _no_real_containers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nor are its containers (test_container_engines.py makes its own engines)."""
    monkeypatch.setattr(config_module, "ENGINE_SOCKETS", ("/nonexistent/engine.sock",))


@pytest.fixture(autouse=True)
def _no_real_ups(monkeypatch: pytest.MonkeyPatch) -> None:
    """A UPS or battery of the machine that runs the tests is not theirs to ask (test_power.py
    makes its own)."""

    async def nobody(kind: str, host: str, port: int) -> ups.Answer:
        return ups.Answer(failure=ups.ABSENT)

    monkeypatch.setattr(ups, "ask", nobody)
    monkeypatch.setattr(battery, "FOLDER", Path("/nonexistent/power_supply"))


@pytest.fixture(autouse=True)
def _no_real_tailscale(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Tailscale of the machine that runs the tests is not theirs to ask (test_vpn.py
    makes its own). A test that starts the program as a process of its own switches the
    detector off in its config."""
    monkeypatch.setattr(tailscale, "SOCKET", "/nonexistent/tailscaled.sock")


class FakeClient(ContainerClient):
    """An engine that is answered in the test, without a socket. Override `ps` & co."""

    def __init__(self) -> None:
        super().__init__("http://fake.test")


def engines_of(*clients: ContainerClient) -> Engines:
    engines = Engines([])
    engines.sockets = [c.entry for c in clients]
    engines.clients = list(clients)
    return engines


@pytest.fixture(autouse=True)
def _no_real_sensors(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Nor are its temperatures (test_sensors.py makes its own)."""
    empty = tmp_path_factory.mktemp("no-sensors")
    monkeypatch.setattr(sensors, "SYS_HWMON", empty)
    monkeypatch.setattr(sensors, "SYS_CPU", empty)
    monkeypatch.setattr(sensors, "PI_MODEL", empty / "model")


@dataclass
class Live:
    url: str
    app: FastAPI

    @property
    def monitor(self) -> Monitor:
        m: Monitor = self.app.state.monitor
        return m

    def token(self, name: str) -> str:
        return (self.monitor.config.server.state_dir / name).read_text().strip()


@asynccontextmanager
async def live_server(config: Config, **app_kwargs: object) -> AsyncIterator[Live]:
    """Run the app under a real uvicorn server on a free port (no ASGITransport shortcuts)."""
    app = create_app(config, start_background=False, store=Store(":memory:"), **app_kwargs)  # type: ignore[arg-type]
    server = uvicorn.Server(server_config(app, config, port=0))
    server.config.log_level = "warning"
    sockets = open_sockets(config.server, port=0)
    task = asyncio.create_task(server.serve(sockets=sockets))
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.01)
        else:
            raise RuntimeError("uvicorn did not start")
        port = server.servers[0].sockets[0].getsockname()[1]
        yield Live(f"http://127.0.0.1:{port}", app)
    finally:
        server.should_exit = True
        await task


LiveFactory = Callable[..., AsyncIterator[Live]]


def raw_client(**kwargs: object) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=10, **kwargs)  # type: ignore[arg-type]


# -- A raw HTTP server, for answers no well-behaved server would send --------------------

Handle = Callable[[str, asyncio.StreamWriter], Awaitable[None]]


@asynccontextmanager
async def _web_server(handle: Handle) -> AsyncIterator[str]:
    """A raw HTTP server, for answers no well-behaved server would send."""
    running: set[asyncio.Task[None]] = set()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        running.add(task)
        try:
            path = (await reader.readline()).split()[1].decode()
            while (await reader.readline()).strip():
                pass
            await handle(path, writer)
        except (ConnectionError, asyncio.CancelledError):
            pass  # the client hung up, or the test is over
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        server.close()
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


async def _drip(writer: asyncio.StreamWriter, data: bytes = b"x") -> None:
    while True:
        writer.write(data)
        await writer.drain()
        await asyncio.sleep(0.02)


@pytest.fixture
def web_server() -> Callable[[Handle], AbstractAsyncContextManager[str]]:
    """`async with web_server(handle) as base_url`; `handle` gets the path and the writer."""
    return _web_server


@pytest.fixture
def drip() -> Callable[..., Awaitable[None]]:
    """`await drip(writer)` keeps sending a few bytes for ever."""
    return _drip
