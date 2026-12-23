"""The systemd watchdog: fed while monaitoring starts and while the event loop is alive."""

import asyncio
import os
import socket
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from monaitoring.app import create_app
from monaitoring.config import Config
from monaitoring.store import Store
from monaitoring.watchdog import Watchdog


@pytest.fixture
def systemd(tmp_path: Path) -> Iterator[tuple[str, socket.socket]]:
    """The socket systemd listens on."""
    path = str(tmp_path / "notify")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.bind(path)
        sock.settimeout(10)
        yield path, sock


def drain(sock: socket.socket) -> int:
    sock.setblocking(False)
    count = 0
    try:
        while True:
            assert sock.recv(100) == b"WATCHDOG=1"
            count += 1
    except BlockingIOError:
        return count
    finally:
        sock.settimeout(10)


def wait_until_quiet(sock: socket.socket, quiet_s: float) -> None:
    sock.settimeout(quiet_s)
    deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            sock.recv(100)
        raise AssertionError("the watchdog was still fed after 20 s")
    except TimeoutError:
        pass
    finally:
        sock.settimeout(10)


def test_fed_while_starting_and_only_with_a_fresh_beat_afterwards(
    systemd: tuple[str, socket.socket], capfd: pytest.CaptureFixture[str]
) -> None:
    path, sock = systemd
    dog = Watchdog(path, 0.4)
    dog.start()
    try:
        for _ in range(6):  # longer than the watchdog time, and nothing ever beat
            assert sock.recv(100) == b"WATCHDOG=1"
        dog.beat()  # the server runs, and then the loop hangs
        wait_until_quiet(sock, 1.0)
        dog.beat()  # it came back
        assert sock.recv(100) == b"WATCHDOG=1"
        dog.disarm()
        for _ in range(6):
            assert sock.recv(100) == b"WATCHDOG=1"
    finally:
        dog.close()
    said = capfd.readouterr().err
    assert said.count("monaitoring hangs") == 1
    assert "most recent call first" in said  # where every thread is


def test_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("NOTIFY_SOCKET", "WATCHDOG_USEC", "WATCHDOG_PID"):
        monkeypatch.delenv(name, raising=False)
    assert Watchdog.from_environment() is None
    monkeypatch.setenv("NOTIFY_SOCKET", "@/run/x")
    assert Watchdog.from_environment() is None  # no WatchdogSec
    monkeypatch.setenv("NOTIFY_SOCKET", "@/run/x")
    monkeypatch.setenv("WATCHDOG_USEC", "300000000")
    monkeypatch.setenv("WATCHDOG_PID", str(os.getpid()))
    dog = Watchdog.from_environment()
    assert dog is not None
    assert (dog.address, dog.every_s, dog.stale_s, dog.beat_s) == ("\0/run/x", 75, 150, 5)
    assert "NOTIFY_SOCKET" not in os.environ  # not for journalctl, git or claude
    monkeypatch.setenv("NOTIFY_SOCKET", "/run/x")
    monkeypatch.setenv("WATCHDOG_USEC", "300000000")
    monkeypatch.setenv("WATCHDOG_PID", "1")  # meant for another process
    assert Watchdog.from_environment() is None


def test_a_socket_that_is_gone_is_said_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    dog = Watchdog(str(tmp_path / "nothing"), 0.04)
    dog.start()
    time.sleep(0.2)
    dog.close()
    assert len([r for r in caplog.records if "watchdog" in r.getMessage()]) == 1


async def test_the_running_app_beats_and_stops_asking_at_shutdown(
    tmp_path: Path, systemd: tuple[str, socket.socket]
) -> None:
    dog = Watchdog(systemd[0], 0.8)
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    app = create_app(config, start_background=False, store=Store(":memory:"), watchdog=dog)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0)
        assert dog._beat is not None
    assert dog._beat is None
