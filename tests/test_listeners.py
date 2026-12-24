"""Which service listens on which port (listeners.py)."""

import errno
import socket
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring import listeners
from monaitoring.app import Monitor
from monaitoring.config import parse_config
from monaitoring.listeners import (
    KEPT_ENTRIES,
    KEPT_FOR,
    Listener,
    Memory,
    Socket,
    ask_kernel,
    parse_answer,
    read_listeners,
    unit_of,
)
from monaitoring.store import Store

NOW = datetime(2026, 1, 10, tzinfo=UTC)


def message(kind: int, body: bytes) -> bytes:
    raw = struct.pack("=IHHII", 16 + len(body), kind, 0, 0, 0) + body
    return raw + b"\0" * (-len(raw) % 4)


def attribute(kind: int, value: bytes) -> bytes:
    raw = struct.pack("=HH", 4 + len(value), kind) + value
    return raw + b"\0" * (-len(raw) % 4)


def diag(address: str, port: int, cgroup: int, *, v6only: bool | None = None) -> bytes:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    body = bytearray(72)
    body[0] = family
    body[4:6] = struct.pack(">H", port)
    packed = socket.inet_pton(family, address)
    body[8 : 8 + len(packed)] = packed
    extra = attribute(21, struct.pack("=Q", cgroup))
    if v6only is not None:
        extra += attribute(11, bytes([v6only]))
    return message(20, bytes(body) + extra)


def test_an_answer_with_two_messages() -> None:
    data = diag("127.0.0.1", 8080, 77) + diag("::", 443, 78, v6only=True)
    assert parse_answer(data) == (
        [Socket("127.0.0.1", 8080, 77), Socket("::", 443, 78, True)],
        False,
    )
    assert parse_answer(data + message(3, b"\0\0\0\0"))[1]
    assert parse_answer(diag("::ffff:127.0.0.1", 1, 2))[0][0].address == "127.0.0.1"


@pytest.mark.parametrize("cut", [1, 10, 20, 90])
def test_a_cut_answer(cut: int) -> None:
    with pytest.raises(ValueError):
        parse_answer(diag("127.0.0.1", 8080, 77)[:-cut] + b"")


@pytest.mark.parametrize("kind", [2, 3])  # an error, or an answer that ends with one
def test_an_error_message(kind: int) -> None:
    with pytest.raises(OSError) as raised:
        parse_answer(message(kind, struct.pack("=i", -errno.EPERM) + bytes(16)))
    assert raised.value.errno == errno.EPERM


@pytest.mark.parametrize(
    "failure",
    [PermissionError(errno.EPERM, "no"), OSError(errno.EAFNOSUPPORT, "no"), ValueError("broken")],
)
def test_it_never_raises(failure: Exception, tmp_path: Path) -> None:
    def ask() -> list[Socket]:
        raise failure

    (tmp_path / "cgroup.controllers").touch()
    assert read_listeners(tmp_path, ask) == []


def test_the_folder_of_a_socket_names_its_unit(tmp_path: Path) -> None:
    (tmp_path / "cgroup.controllers").touch()
    paths = {
        "system.slice/wiki.service": "wiki.service",
        "system.slice/wiki.service/worker": "wiki.service",
        "system.slice/docker.service": None,
        "system.slice/docker-abc.scope": None,
        "machine.slice/libpod-abc.scope/container": None,
        "init.scope": None,
        "user.slice/user-1000.slice/user@1000.service": None,
        "user.slice/user-1000.slice/user@1000.service/init.scope": None,
        "user.slice/user-1000.slice/user@1000.service/app.slice/sync.service": (
            "sync.service (user 1000)"
        ),
        "user.slice/user-1000.slice/user@1000.service/app.slice/run-r12.service": None,
        "user.slice/user-1000.slice/session-2.scope": None,
    }
    sockets = []
    for port, path in enumerate(paths, 1000):
        folder = tmp_path / path
        folder.mkdir(parents=True, exist_ok=True)
        sockets.append(Socket("0.0.0.0", port, folder.stat().st_ino))
    sockets.append(Socket("0.0.0.0", 1, 999_999_999))  # not in our tree
    found = {e.port: e.unit for e in read_listeners(tmp_path, lambda: sockets)}
    assert found == {port: unit or "" for port, unit in enumerate(paths.values(), 1000)}


def test_cgroup_v1_says_nothing(tmp_path: Path) -> None:
    folder = tmp_path / "wiki.service"
    folder.mkdir()
    sockets = [Socket("0.0.0.0", 80, folder.stat().st_ino)]
    assert read_listeners(tmp_path, lambda: sockets) == []


def test_a_name_that_is_no_unit_name() -> None:
    assert unit_of(("system.slice", "a b.service")) == ""
    assert unit_of(("system.slice", "x" * 300 + ".service")) == ""


def test_the_real_kernel() -> None:
    """The socket of this test is found, with the number of this test's cgroup folder."""
    try:
        own = next(
            ln[3:].strip()
            for ln in Path("/proc/self/cgroup").read_text().splitlines()
            if ln.startswith("0::")
        )
        folder = Path("/sys/fs/cgroup") / own.lstrip("/")
        number = folder.stat().st_ino
    except (OSError, StopIteration):
        pytest.skip("no cgroup v2 here")
    with socket.socket() as listening:
        listening.bind(("127.0.0.1", 0))
        listening.listen()
        port = listening.getsockname()[1]
        try:
            found = [s for s in ask_kernel() if s.port == port]
        except OSError as exc:
            pytest.skip(f"the kernel cannot be asked here ({type(exc).__name__})")
    assert [s.address for s in found] == ["127.0.0.1"]
    if not found[0].cgroup:
        pytest.skip("this kernel does not say the cgroup of a socket")
    assert found[0].cgroup == number


def entry(port: int, unit: str, address: str = "127.0.0.1", seen: datetime = NOW) -> Listener:
    return Listener(address, port, unit, False, seen)


def test_the_memory_is_there_after_a_restart() -> None:
    store = Store(":memory:")
    Memory(store, NOW).update([entry(8080, "wiki.service")], NOW)
    after = Memory(store, NOW + timedelta(days=1))
    after.update([], NOW + timedelta(days=1))
    assert [(e.port, e.unit, e.seen) for e in after.entries()] == [(8080, "wiki.service", NOW)]


def test_a_port_that_changed_hands() -> None:
    memory = Memory(Store(":memory:"), NOW)
    memory.update([entry(8080, "old.service")], NOW)
    memory.update([entry(8080, "new.service")], NOW)
    assert [e.unit for e in memory.entries()] == ["new.service"]
    memory.update([entry(8080, "")], NOW)  # now a program that is no service
    assert memory.entries() == []


def test_the_memory_has_limits() -> None:
    memory = Memory(Store(":memory:"), NOW)
    memory.update([entry(p, "a.service") for p in range(1, KEPT_ENTRIES + 100)], NOW)
    assert len(memory.entries()) == KEPT_ENTRIES
    memory.update([], NOW + KEPT_FOR + timedelta(seconds=1))
    assert memory.entries() == []


def test_the_memory_is_not_written_at_every_read(monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(":memory:")
    writes: list[str] = []
    real = store.set_meta
    monkeypatch.setattr(store, "set_meta", lambda n, v: (writes.append(n), real(n, v)))
    memory = Memory(store, NOW)
    for minutes in range(0, 65, 5):
        memory.update([entry(8080, "wiki.service")], NOW + timedelta(minutes=minutes))
    assert len(writes) == 2  # at first, and after an hour


@pytest.mark.parametrize(
    "text", ["not json", "[[1]]", "{}", "7", '[["a", 1, "b", 0, "2026-01-01T00:00:00+00:00"]]']
)
def test_a_memory_that_cannot_be_understood(text: str) -> None:
    store = Store(":memory:")
    store.set_meta(listeners.META_NAME, text)
    assert Memory(store, NOW).entries() == []


async def test_a_unit_that_systemd_dropped_from_its_list_still_exists() -> None:

    class Units:
        async def unit_properties(self, unit: str) -> dict[str, object]:
            return {"LoadState": "not-found" if unit == "removed.service" else "loaded"}

    store = Store(":memory:")
    Memory(store).update(
        [entry(1, "stopped.service"), entry(2, "removed.service")], datetime.now(UTC)
    )
    async with httpx.AsyncClient() as client:
        monitor = Monitor(parse_config({}), store, client, Units())  # type: ignore[arg-type]
        monitor.topology.saw_units(["other.service"])
        await monitor.refresh_listeners()
    assert [e.unit for p in (1, 2) for e in monitor.topology._usable(p)] == ["stopped.service"]
