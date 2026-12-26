"""The container client and the detector: crashes, health, restart loops, logs and sockets."""

import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import ContainersDetector
from monaitoring.containers import ContainerClient, ContainerInfo, Engines, demux, usable_socket
from monaitoring.detectors.containers import ContainerDetector
from monaitoring.models import SignalStatus
from monaitoring.store import Store

from .conftest import FakeClient, engines_of


class FakeContainers(FakeClient):
    def __init__(self) -> None:
        super().__init__()
        self.items: list[ContainerInfo] = []
        self.restarts: dict[str, int] = {}
        self.oom: set[str] = set()

    async def ps(self) -> list[ContainerInfo]:
        return self.items

    async def inspect(self, name: str) -> dict[str, Any]:
        return {
            "RestartCount": self.restarts.get(name, 0),
            "State": {"OOMKilled": name in self.oom},
        }


def _c(name: str, state: str, status: str = "", code: int | None = None) -> ContainerInfo:
    return ContainerInfo(name, name, "img", state, status, code)


async def test_containers_crash_unhealthy_and_restart_loops() -> None:
    store = Store(":memory:")
    client = FakeContainers()
    det = ContainerDetector(ContainersDetector(restarts_to_open=3), engines_of(client), store)
    client.items = [
        _c("jellyfin", "running", "Up 1 hour"),
        _c("old", "exited", "Exited (1) 3 months ago", 1),  # never seen running: not ours to report
        _c("sonarr", "running", "Up 2 hours (unhealthy)"),
        _c("radarr", "running", "Up 1 min"),
    ]
    by_key = {s.key: s for s in await det.check()}
    assert by_key["container:jellyfin"].status is SignalStatus.OK
    assert "container:old" not in by_key
    assert by_key["container:sonarr"].message == "container is unhealthy"
    client.items[0] = _c("jellyfin", "exited", "Exited (137) 1 second ago", 137)
    client.oom.add("jellyfin")
    client.restarts["radarr"] = 3
    by_key = {s.key: s for s in await det.check()}
    assert by_key["container:jellyfin"].message == "container was killed (out of memory)"
    assert by_key["container:radarr"].message.startswith("container restarted 3 times")


async def test_container_stopped_cleanly_is_not_a_problem() -> None:
    client = FakeContainers()
    det = ContainerDetector(ContainersDetector(), engines_of(client), Store(":memory:"))
    client.items = [_c("job", "running")]
    await det.check()
    client.items = [_c("job", "exited", "Exited (0) now", 0)]
    assert [s.status for s in await det.check() if s.source == "container"] == []


def test_docker_log_frames_are_demultiplexed() -> None:
    frame = b"\x01\x00\x00\x00\x00\x00\x00\x06hello\n" + b"\x02\x00\x00\x00\x00\x00\x00\x04err\n"
    assert demux(frame) == "hello\nerr\n"
    assert demux(b"plain tty output\n") == "plain tty output\n"


async def test_container_logs_have_no_colours_and_cannot_turn_the_reading_direction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = ContainerClient("http://docker.test")
    text = "\x1b[31mERROR\x1b[0m\tcannot open report-\u202elmx.exe\u202c\nsecond line\r\n"

    async def answer(path: str, **params: str) -> httpx.Response:
        return httpx.Response(200, content=text.encode())

    monkeypatch.setattr(client, "_get", answer)
    assert await client.logs("web") == ["ERROR\tcannot open report-lmx.exe", "second line"]
    await client.aclose()


def test_container_client_skips_sockets_it_cannot_reach(tmp_path: Path) -> None:
    """A rootful /run/podman that a non-root user cannot traverse made stat raise and
    crashed startup; it must count as "no socket" instead."""
    import socket as socketlib

    locked = tmp_path / "locked"
    locked.mkdir()
    path = locked / "podman.sock"
    server = socketlib.socket(socketlib.AF_UNIX)
    server.bind(str(path))
    try:
        assert usable_socket(str(path))
        locked.chmod(0)
        if os.access(locked, os.X_OK):  # running as root: permissions do not apply
            pytest.skip("root ignores directory permissions")
        assert not usable_socket(str(path))
        assert not Engines([str(path)]).available
    finally:
        locked.chmod(0o700)
        server.close()
