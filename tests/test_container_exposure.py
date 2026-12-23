"""The start check: a container API open to the network, or one that does not answer."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from monaitoring.containers import check_container_api, own_addresses

# 127.0.0.2 stands in for a network address of the machine: nothing is opened to anybody.
OTHER = "127.0.0.2"


@asynccontextmanager
async def container_api(*hosts: str, status: int = 200) -> AsyncIterator[int]:
    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(f"HTTP/1.1 {status} x\r\nContent-Length: 2\r\n\r\n[]".encode())
        await writer.drain()
        writer.close()

    servers = [await asyncio.start_server(answer, hosts[0], 0)]
    port = servers[0].sockets[0].getsockname()[1]
    servers += [await asyncio.start_server(answer, h, port) for h in hosts[1:]]
    try:
        yield port
    finally:
        for server in servers:
            server.close()


async def test_a_proxy_open_to_the_network_is_warned_about(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with container_api("127.0.0.1", OTHER) as port:
        with caplog.at_level(logging.WARNING):
            await check_container_api([f"http://127.0.0.1:{port}"], addresses=[OTHER], attempts=1)
    assert f"also answers on {OTHER}" in caplog.text


@pytest.mark.parametrize("hosts,status", [(("127.0.0.1",), 200), (("127.0.0.1", OTHER), 403)])
async def test_no_warning_when_the_network_gets_nothing(
    hosts: tuple[str, ...], status: int, caplog: pytest.LogCaptureFixture
) -> None:
    async with container_api(*hosts, status=status) as port:
        with caplog.at_level(logging.WARNING):
            await check_container_api([f"http://127.0.0.1:{port}"], addresses=[OTHER], attempts=1)
    assert not caplog.records


async def test_another_machine_and_socket_files_are_not_checked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with container_api(OTHER) as port:
        with caplog.at_level(logging.WARNING):
            await check_container_api(
                ["/run/proxy/api.sock", f"http://192.0.2.1:{port}"], addresses=[OTHER], attempts=1
            )
    assert not caplog.records


async def test_a_proxy_that_starts_late_is_still_checked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with container_api("127.0.0.1") as port:
        pass  # a free port: nothing listens on it now

    async def start_later() -> None:
        await asyncio.sleep(0.2)
        for host in ("127.0.0.1", OTHER):
            servers.append(await asyncio.start_server(_ok, host, port))

    servers: list[asyncio.Server] = []
    task = asyncio.create_task(start_later())
    with caplog.at_level(logging.WARNING):
        await check_container_api(
            [f"http://127.0.0.1:{port}"], addresses=[OTHER], attempts=20, wait_s=0.1
        )
    await task
    for server in servers:
        server.close()
    assert f"also answers on {OTHER}" in caplog.text


async def _ok(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await reader.readuntil(b"\r\n\r\n")
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]")
    await writer.drain()
    writer.close()


async def test_only_dead_loopback_addresses_are_warned_about(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with container_api("127.0.0.1") as port:
        pass  # nothing listens on it now
    with caplog.at_level(logging.WARNING):
        await check_container_api([f"http://u:secret@127.0.0.1:{port}"], addresses=[], attempts=1)
    assert len(caplog.records) == 1
    assert '["/run/proxy/api.sock"]' in caplog.text
    assert "secret" not in caplog.text


@pytest.mark.parametrize("other", ["/run/podman/podman.sock", "http://192.0.2.1:2375"])
async def test_a_dead_address_beside_another_entry_is_not_warned_about(
    other: str, caplog: pytest.LogCaptureFixture
) -> None:
    async with container_api("127.0.0.1") as port:
        pass
    with caplog.at_level(logging.WARNING):
        await check_container_api([f"http://127.0.0.1:{port}", other], addresses=[], attempts=1)
    assert not caplog.records


async def test_a_failing_check_is_logged_and_does_not_raise(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom() -> list[str]:
        raise RuntimeError("strange /proc")

    monkeypatch.setattr("monaitoring.containers.own_addresses", boom)
    await check_container_api(["http://127.0.0.1:1"])
    assert "start check of the container API failed" in caplog.text


def test_own_addresses_skip_lines_they_cannot_read(tmp_path: Path) -> None:
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "fib_trie").write_bytes(
        b"  |--\n     /32 host LOCAL\n  |-- nonsense\n     /32 host LOCAL\n"
        b"\xff\n  |-- 192.0.2.7\n     /32 host LOCAL\n"
    )
    (tmp_path / "net" / "if_inet6").write_text(
        "\nshort\nzz 02 40 00 80 eth0\n20010db8000000000000000000000007 02 40 00 80 eth0\n"
    )
    assert own_addresses(tmp_path) == ["192.0.2.7", "2001:db8::7"]


def test_own_addresses_are_the_ones_that_are_not_loopback(tmp_path: Path) -> None:
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "fib_trie").write_text(
        "Main:\n"
        "  +-- 0.0.0.0/0 3 0 5\n"
        "     |-- 0.0.0.0\n"
        "        /0 universe UNICAST\n"
        "     |-- 127.0.0.1\n"
        "        /32 host LOCAL\n"
        "     |-- 192.0.2.7\n"
        "        /32 host LOCAL\n"
        "Local:\n"
        "     |-- 192.0.2.7\n"
        "        /32 host LOCAL\n"
        "     |-- 192.0.2.255\n"
        "        /32 link BROADCAST\n"
    )
    (tmp_path / "net" / "if_inet6").write_text(
        "00000000000000000000000000000001 01 80 10 80       lo\n"
        "fe800000000000000000000000000001 02 40 20 80     eth0\n"
        "20010db8000000000000000000000007 02 40 00 80     eth0\n"
    )
    assert own_addresses(tmp_path) == ["192.0.2.7", "2001:db8::7"]
    assert own_addresses(tmp_path / "missing") == []
