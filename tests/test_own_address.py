"""Issue #62: monaitoring's own calls are answered with every `listen` and `allowed_hosts`."""

import asyncio
import logging
import os
import socket
import sys
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, suppress
from pathlib import Path

import httpx
import pytest
import yaml

from monaitoring import listener
from monaitoring.cli import main
from monaitoring.config import Config, ServerAddress, ServerConfig
from monaitoring.listener import ListenError, close, open_sockets, start_listening, urls
from monaitoring.store import Store

from .conftest import Handle, live_server, raw_client
from .helpers import free_port

ENTRY_POINT = Path(sys.executable).parent / "monaitoring"
PINNED = {"allowed_hosts": ["mon.example.org"]}


def write_config(tmp_path: Path, **server: object) -> Path:
    path = tmp_path / "config.yaml"
    off = {"systemd": {"enabled": False}, "resources": {"enabled": False}}
    for name in ("pressure", "network", "vpn", "journal", "containers", "tls", "probes", "dns"):
        off[name] = {"enabled": False}
    server.setdefault("state_dir", str(tmp_path / "state"))
    path.write_text(yaml.safe_dump({"server": server, "detectors": off}))
    return path


async def run_cli(*args: str) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if k != "MONAITORING_URL"}
    proc = await asyncio.create_subprocess_exec(
        str(ENTRY_POINT), *args, stderr=asyncio.subprocess.PIPE, env=env
    )
    _, err = await asyncio.wait_for(proc.communicate(), 60)
    assert proc.returncode is not None
    return proc.returncode, err.decode()


async def report(config: Path, tmp_path: Path) -> tuple[int, str]:
    token = tmp_path / "state" / "hook-token"
    return await run_cli(
        "report", "nginx.service", "--config", str(config), "--token-file", str(token)
    )


WebServer = Callable[[Handle], AbstractAsyncContextManager[str]]


class Running:
    """The real program, with everything it wrote to standard error."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self.log = ""

    async def read(self) -> None:
        assert self.proc.stderr is not None
        while line := await self.proc.stderr.readline():
            self.log += line.decode()

    async def stop(self) -> None:
        with suppress(ProcessLookupError):
            self.proc.terminate()
        await asyncio.wait_for(self.proc.wait(), 30)


async def start(config: Path, url: str) -> tuple[Running, asyncio.Task[None]]:
    running = Running(
        await asyncio.create_subprocess_exec(
            str(ENTRY_POINT), "run", "--config", str(config), stderr=asyncio.subprocess.PIPE
        )
    )
    reader = asyncio.create_task(running.read())
    async with raw_client() as client:
        for _ in range(600):
            assert running.proc.returncode is None, running.log
            try:
                await client.get(f"{url}/api/health")
                return running, reader
            except httpx.TransportError:
                await asyncio.sleep(0.1)
    await running.stop()
    raise AssertionError(f"monaitoring did not answer:\n{running.log}")


@pytest.mark.parametrize("listen", ["127.0.0.1", "127.0.0.2", "192.0.2.1"])
async def test_a_report_arrives_whatever_listen_and_allowed_hosts_say(
    listen: str, tmp_path: Path
) -> None:
    port = free_port()
    config = write_config(tmp_path, listen=listen, port=port, **PINNED)
    own = "127.0.0.2" if listen == "127.0.0.2" else "127.0.0.1"
    running, reader = await start(config, f"http://{own}:{port}")
    try:
        code, err = await report(config, tmp_path)
        assert code == 0, err
        assert (await run_cli("health", "--config", str(config)))[0] == 0
    finally:
        await running.stop()
        await reader
    missing = "this computer does not have the address 192.0.2.1 now"
    assert (missing in running.log) == (listen == "192.0.2.1"), running.log


async def test_a_port_in_use_is_one_sentence_before_anything_starts(tmp_path: Path) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        config = write_config(tmp_path, port=port)
        code, err = await run_cli("run", "--config", str(config))
    assert code == 1
    assert f"port {port} on 127.0.0.1 is already in use" in err
    assert "Traceback" not in err
    assert not (tmp_path / "state" / "monaitoring.db").exists()


async def test_the_400_page_says_what_to_do(tmp_path: Path) -> None:
    config = Config.model_validate({"server": {**PINNED, "state_dir": str(tmp_path)}})
    async with live_server(config) as live, raw_client() as client:
        refused = await client.get(f"{live.url}/", headers={"Host": "other.example.org:9130"})
        assert refused.status_code == 400
        assert refused.headers["content-type"] == "text/plain; charset=utf-8"
        assert refused.headers["x-content-type-options"] == "nosniff"
        assert 'does not answer to the name "other.example.org"' in refused.text
        assert "  allowed_hosts: [other.example.org]" in refused.text


async def test_the_log_names_a_refused_name_once_and_at_most_twenty(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = Config.model_validate({"server": {**PINNED, "state_dir": str(tmp_path)}})
    caplog.set_level(logging.WARNING, "monaitoring.hosts")
    async with live_server(config) as live, raw_client() as client:
        for n in [0, 0, *range(1, 30)]:
            page = await client.get(f"{live.url}/", headers={"Host": f"my_name{n}.test"})
            assert f"allowed_hosts: [my_name{n}.test]" in page.text
        bad = await client.get(f"{live.url}/", headers={"Host": "<b>x.test"})
    lines = [r.getMessage() for r in caplog.records if r.name == "monaitoring.hosts"]
    assert len(lines) == 20 and sum('"my_name0.test"' in line for line in lines) == 1
    assert "<b>" not in bad.text and "the name in this request" in bad.text


def bound(sockets: list[socket.socket]) -> list[str]:
    return [str(sock.getsockname()[0]) for sock in sockets]


@pytest.mark.parametrize(
    ("listen", "addresses"),
    [
        ("127.0.0.1", ["127.0.0.1"]),
        ("127.0.0.2", ["127.0.0.2"]),
        # Addresses no computer has: nothing but 127.0.0.1 is reachable.
        ("192.0.2.1", ["192.0.2.1", "127.0.0.1"]),
        ("2001:db8::1", ["2001:db8::1", "127.0.0.1"]),
    ],
)
def test_which_addresses_are_opened(listen: str, addresses: list[str]) -> None:
    if ":" in listen:
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            pytest.skip("this computer has no IPv6")
    for _ in range(5):  # the free port of one address can be taken on the other one
        sockets = open_sockets(ServerAddress(listen=listen), port=0)
        if len(sockets) == len(addresses):
            break
        close(sockets)
    try:
        start_listening(sockets)
        assert bound(sockets) == addresses
        assert len({sock.getsockname()[1] for sock in sockets}) == 1
        port = sockets[0].getsockname()[1]
        if "127.0.0.1" in addresses:
            assert urls(sockets) == [f"http://127.0.0.1:{port}"]
    finally:
        close(sockets)


def test_a_taken_port_on_the_extra_loopback_is_only_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        sockets = open_sockets(ServerAddress(listen="192.0.2.1", port=port))
        close(sockets)
    assert len(sockets) == 1
    assert f"port {port} on 127.0.0.1 is already in use" in caplog.text
    assert "until then only on" not in caplog.text  # nothing to point at


def test_localhost_where_ipv6_is_switched_off_is_no_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Common in containers: `localhost` is 127.0.0.1 and ::1, and only the first is there."""
    port = free_port()
    names = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
    ]
    real = listener._bind

    def bind(address: listener._Address) -> tuple[socket.socket, bool]:
        return (socket.socket(), True) if address.host == "::1" else real(address)

    monkeypatch.setattr(listener, "_bind", bind)
    with monkeypatch.context() as patch:
        patch.setattr(socket, "getaddrinfo", lambda *_, **__: names)
        sockets = open_sockets(ServerAddress(listen="localhost", port=port))
    close(sockets)
    assert len(sockets) == 2 and not caplog.records


def test_a_name_that_cannot_be_resolved_is_one_sentence() -> None:
    with pytest.raises(ListenError, match="cannot find an address"):
        open_sockets(ServerAddress(listen="no-such-host.invalid"))


def test_check_config_warns_about_an_address_this_computer_lacks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as done:
        main(["check-config", str(write_config(tmp_path, listen="192.0.2.1"))])
    assert done.value.code == 0
    err = capsys.readouterr().err
    assert "warning: server.listen: this computer does not have the address 192.0.2.1" in err


async def test_report_says_why_it_failed(tmp_path: Path, web_server: WebServer) -> None:
    hook = tmp_path / "hook"
    hook.write_text("t" * 20)

    async def say(url: str) -> str:
        code, err = await run_cli("report", "a.service", "--url", url, "--token-file", str(hook))
        assert code == 1 and "Traceback" not in err and "t" * 20 not in err, err
        assert err.count("\n") == 1
        return err

    async def refuse(path: str, writer: asyncio.StreamWriter) -> None:
        body = ('{"detail": "no, ' + "t" * 20 + "\\n" + "x " * 500 + '"}').encode()
        writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        await writer.drain()

    async with web_server(refuse) as url:
        err = await say(url)
    assert f"{url} answered 401: no, [redacted] x x" in err
    assert len(err.split("answered 401: ")[1].strip()) <= 300

    async with live_server(Config.model_validate({"server": server_in(tmp_path)})) as live:
        port = live.url.rsplit(":", 1)[1]
        err = await say(f"http://127.0.0.1:{port}")
        assert "answered 401" in err
    err = await say(f"http://127.0.0.1:{free_port()}")
    assert "cannot reach http://127.0.0.1:" in err and "is monaitoring running?" in err
    assert "cannot send to 127.0.0.1" in await say("127.0.0.1")


def server_in(tmp_path: Path) -> dict[str, object]:
    return {**PINNED, "state_dir": str(tmp_path / "state")}


# -- public names in allowed_hosts and IPv6 loopback -------------------------------------


async def test_public_allowed_hosts_do_not_lock_out_the_local_hook(tmp_path: Path) -> None:
    config = Config(server=ServerConfig(state_dir=tmp_path, allowed_hosts=["mon.example.org"]))
    async with live_server(config) as live:
        hook = {"Authorization": f"Bearer {live.token('hook-token')}"}
        async with raw_client() as c:
            r = await c.post(f"{live.url}/internal/unit-failed/nginx.service", headers=hook)
            assert r.status_code == 202
            public = await c.get(f"{live.url}/api/health", headers={"Host": "mon.example.org"})
            assert public.status_code == 200
            evil = await c.get(f"{live.url}/api/health", headers={"Host": "rebind.example"})
            assert evil.status_code == 400


async def test_ipv6_loopback_host_header_is_accepted(tmp_path: Path) -> None:
    from monaitoring.app import create_app

    app = create_app(
        Config(server=ServerConfig(state_dir=tmp_path, listen="::1")),
        start_background=False,
        store=Store(":memory:"),
    )
    async with app.router.lifespan_context(app):
        tr = httpx.ASGITransport(app=app, client=("::1", 1))
        async with httpx.AsyncClient(transport=tr, base_url="http://[::1]:9130") as c:
            assert (await c.get("/api/health")).status_code == 200


# -- the tools of claude-code (issue #62) ------------------------------------------------


async def test_the_tools_address_is_answered_when_listen_is_another_address(
    tmp_path: Path,
) -> None:
    """Issue #62: claude-code lost its tools when `listen` and `allowed_hosts` were set."""
    server = ServerConfig(state_dir=tmp_path, listen="127.0.0.2", allowed_hosts=["mon.test"])
    async with live_server(Config(server=server)) as live, raw_client() as client:
        port = int(live.url.rsplit(":", 1)[1])
        url = server.model_copy(update={"port": port}).local_url()
        refused = await client.post(f"{url}/internal/mcp", json={})
        assert refused.status_code == 401, refused.text  # past the Host check
