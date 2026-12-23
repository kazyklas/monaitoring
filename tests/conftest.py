"""Shared fixtures: a real uvicorn server, started exactly the way `monaitoring run` does."""

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from monaitoring import settle
from monaitoring.app import Monitor, create_app
from monaitoring.cli import server_config
from monaitoring.config import Config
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
    task = asyncio.create_task(server.serve())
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
