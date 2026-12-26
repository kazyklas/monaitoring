"""Checks that are not websites (issue #93): a TCP port and a ping, and for websites headers
of their own and HEAD."""

from __future__ import annotations

import asyncio
import socket
import struct
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import ConfigError, ProbeConfig, parse_config
from monaitoring.detectors import netcheck
from monaitoring.detectors.http_probe import NO_HEADERS, HttpProbeDetector
from monaitoring.discovery import Discovery
from monaitoring.fetch import _same_place
from monaitoring.models import SignalStatus
from monaitoring.redact import RedactorCache
from monaitoring.references import check_references
from monaitoring.setup_guide import _typed_url
from monaitoring.store import Store

from .conftest import live_server
from .test_evidence_websites import collect

VALUE = "v" * 24  # what a token would be


class Received(list[str]):
    def __init__(self) -> None:
        super().__init__()
        self.one = asyncio.Event()  # the first connection has been read


@asynccontextmanager
async def server(
    answer: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
) -> AsyncIterator[tuple[int, Received]]:
    """(port, what each connection sent)."""
    got = Received()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            got.append((await reader.readuntil(b"\r\n\r\n")).decode())
            writer.write(answer)
            await writer.drain()
        except asyncio.IncompleteReadError as exc:
            got.append(exc.partial.decode())
        finally:
            got.one.set()
            writer.close()

    listening = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield listening.sockets[0].getsockname()[1], got
    finally:
        listening.close()


async def check(*probes: dict[str, Any], **options: Any) -> dict[str, Any]:
    """The signal of each check, down after one failure."""
    async with httpx.AsyncClient() as client:
        detector = HttpProbeDetector(
            [ProbeConfig.model_validate({"name": f"p{n}", **p}) for n, p in enumerate(probes)],
            client,
            Store(":memory:"),
            **{"failures_to_open": 1, **options},
        )
        return {s.subject: s for s in await detector.check()}


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_the_forms_of_the_addresses() -> None:
    for url in ("tcp://db.test:5432", "tcp://[2001:db8::1]:22", "ping://192.0.2.7"):
        assert str(ProbeConfig(name="x", url=url).url) == url
    # Odd, but it worked before there were other kinds: such a config must still start.
    assert str(ProbeConfig(name="x", url="http:/a.test").url) == "http://a.test/"
    assert _typed_url("tcp://nas.test:445") == ["tcp://nas.test:445"]  # `monaitoring init`


@pytest.mark.parametrize(
    ("keys", "said"),
    [
        ({"url": "postgres://db.test"}, "starts with https://, http://, tcp:// or ping://"),
        ({"url": "tcp:db.test:22"}, "write it like"),
        ({"url": "tcp://db.test"}, "write the port"),
        ({"url": "ping://db.test:80"}, "a ping has no port"),
        ({"url": "ping://db.test", "expect_status": 200}, "only works with http"),
        ({"url": "http://a.test", "method": "head", "expect_text": "x"}, "gets no page"),
        ({"url": "http://a.test", "method": "POST"}, "GET, HEAD"),
        ({"url": "http://a.test", "headers": {"Host": VALUE}}, "sets this header itself"),
    ],
)
def test_the_errors_of_the_config(keys: dict[str, Any], said: str) -> None:
    with pytest.raises(ConfigError, match=said) as caught:
        parse_config({"probes": [{"name": "x", **keys}]})
    assert VALUE not in str(caught.value)


async def test_a_port_is_up_when_it_takes_a_connection_and_nothing_is_sent() -> None:
    closed = free_port()
    async with server() as (port, got):
        said = await check({"url": f"tcp://127.0.0.1:{port}"}, {"url": f"tcp://127.0.0.1:{closed}"})
        async with asyncio.timeout(30):
            await got.one.wait()
    assert got == [""]
    assert said["p0"].status is SignalStatus.OK
    assert said["p1"].message == f"nothing answers at port {closed}"
    assert said["p1"].details["status_code"] is None


async def test_a_port_that_never_answers_and_a_name_that_is_not_there(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def never(host: str, port: int, **_: Any) -> Any:
        if host == "gone.test":
            raise socket.gaierror(-2, "Name or service not known")
        await asyncio.Event().wait()

    monkeypatch.setattr(asyncio, "open_connection", never)
    said = await check(
        {"url": "tcp://192.0.2.1:22", "timeout_s": 0.1}, {"url": "tcp://gone.test:22"}
    )
    assert said["p0"].message == "no answer within 0.1 s"
    assert said["p1"].message == "the name gone.test cannot be resolved"
    assert said["p1"].cause_marker == "dns"


Replies = Callable[[bytes], "bytes | None"]


@pytest.fixture
def pinged(monkeypatch: pytest.MonkeyPatch) -> Any:
    """A stand-in for the device: the ping socket is a UDP one to a thread of ours, so that
    this works where the kernel gives no ping socket."""
    opened: list[socket.socket] = []

    def device(reply: Replies) -> None:
        far = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        far.bind(("127.0.0.1", 0))
        far.setblocking(False)
        opened.append(far)

        def answer() -> None:
            packet, sender = far.recvfrom(100)
            if (back := reply(packet)) is not None:
                far.sendto(back, sender)

        asyncio.get_running_loop().add_reader(far.fileno(), answer)

        class Near(socket.socket):
            def connect(self, address: Any) -> None:
                super().connect(far.getsockname())

        def make(family: int) -> socket.socket:
            sock = Near(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            return sock

        monkeypatch.setattr(netcheck, "_icmp_socket", make)

    yield device
    for sock in opened:
        sock.close()


def echo(packet: bytes, data: bytes | None = None) -> bytes:
    sequence = struct.unpack("!H", packet[6:8])[0]
    return struct.pack("!BBHHH", 0, 0, 0, 1, sequence) + (data or packet[8:])


async def test_one_lost_ping_is_normal(pinged: Any) -> None:
    seen: list[bytes] = []

    def second(packet: bytes) -> bytes | None:
        seen.append(packet)
        return echo(packet) if len(seen) == 2 else None

    pinged(second)
    answer = await netcheck.ping("192.0.2.7", 1.5)
    assert answer.error is None and answer.peer == "192.0.2.7"
    assert len(seen) == 2


@pytest.mark.parametrize("reply", [lambda p: None, lambda p: echo(p, b"x" * 16)])
async def test_no_answer_and_a_foreign_one(pinged: Any, reply: Replies) -> None:
    pinged(reply)
    said = await check({"url": "ping://192.0.2.7", "timeout_s": 0.3})
    assert said["p0"].message == "no answer within 0.3 s"


async def test_a_real_ping_to_this_computer() -> None:
    if not netcheck.ping_allowed():
        pytest.skip("net.ipv4.ping_group_range gives this user no ping socket")
    assert (await netcheck.ping("127.0.0.1", 10)).error is None


async def test_pings_that_are_not_allowed_are_no_fault_of_the_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*_: Any, **__: Any) -> Any:
        raise PermissionError(13, "Permission denied")

    cfg = parse_config({"probes": [{"name": "printer", "url": "ping://192.0.2.7"}]})
    store = Store(":memory:")
    with monkeypatch.context() as patched:
        patched.setattr(netcheck.socket, "socket", refused)
        async with httpx.AsyncClient() as client:
            detector = HttpProbeDetector(cfg.probes, client, store, failures_to_open=1)
            assert await detector.check() == []
        problems = check_references(cfg)
    assert store.probe_history("printer", 1) == [] and detector.last_ok == {}
    [problem] = [p for p in problems if p.key == "probes[0].url"]
    assert "net.ipv4.ping_group_range" in problem.text and "tcp://" in problem.text


def test_a_port_check_that_would_lock_us_out_of_a_database() -> None:
    urls = ("tcp://db.test:3306", "tcp://127.0.0.1:3306", "tcp://db.test:5432")
    cfg = parse_config({"probes": [{"name": u, "url": u} for u in urls]})
    [problem] = [p for p in check_references(cfg) if p.level == "warning"]
    assert problem.key == "probes[0].url" and "max_connect_errors" in problem.text


async def test_headers_go_with_the_check_and_not_to_another_port(tmp_path: Path) -> None:
    file = tmp_path / "headers"
    file.write_text(f"X-Api-Key: {VALUE}\n")
    async with server() as (other, elsewhere):
        moved = (
            f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/\r\n"
            "Content-Length: 0\r\n\r\n"
        ).encode()
        async with server(moved) as (port, first):
            probe = {
                "url": f"http://127.0.0.1:{port}/",
                "headers": {"Authorization": f"Bearer {VALUE}", "User-Agent": "mine"},
                "headers_file": str(file),
            }
            said = await check(probe)
    assert said["p0"].status is SignalStatus.OK
    assert f"X-Api-Key: {VALUE}" in first[0] and f"Bearer {VALUE}" in first[0]
    assert VALUE not in elsewhere[0] and "mine" not in elsewhere[0]


def test_where_private_headers_may_follow_a_redirect() -> None:
    def follows(before: str, after: str) -> bool:
        return _same_place(httpx.URL(before), httpx.URL(after))

    assert follows("http://a.test/x", "http://a.test/y")
    assert follows("http://a.test/", "https://a.test/")  # the usual move to https
    assert not follows("https://a.test/", "http://a.test/")
    assert not follows("http://a.test/", "https://a.test:8443/")
    assert not follows("https://a.test/", "https://b.test/")


async def test_an_unreadable_headers_file_means_no_request(tmp_path: Path) -> None:
    async with server() as (port, got):
        said = await check(
            {"url": f"http://127.0.0.1:{port}/", "headers_file": str(tmp_path / "missing")}
        )
    assert said["p0"].message == NO_HEADERS and got == []


async def test_head_asks_with_head() -> None:
    async with server() as (port, got):
        await check({"url": f"http://127.0.0.1:{port}/", "method": "HEAD"})
    assert got[0].startswith("HEAD / ")


async def test_header_values_reach_neither_settings_nor_the_model(tmp_path: Path) -> None:
    file = tmp_path / "headers"
    file.write_text(f"X-Api-Key: {VALUE}\n")
    echoed = f"<p>you sent Bearer-{'w' * 24} and {VALUE}</p>".encode()
    probe = {
        "name": "wiki",
        "url": "http://wiki.test/",
        "headers": {"X-Other": "w" * 24, "X-Forwarded-Host": "wiki.test"},
        "headers_file": str(file),
    }
    asked: list[str] = []

    def page(request: httpx.Request) -> httpx.Response:
        asked.append(request.headers["x-api-key"])
        return httpx.Response(502, headers={"Content-Type": "text/html"}, content=echoed)

    cfg = parse_config({"probes": [probe]})
    redactor = RedactorCache.from_config(cfg)
    async with httpx.AsyncClient(transport=httpx.MockTransport(page)) as client:
        parts = await collect(
            probe["url"],  # type: ignore[arg-type]
            config={"probes": [probe]},
            http=client,
        )
    assert asked == [VALUE]  # the model reads the page that the check gets
    text = redactor()("\n".join(parts.values()))
    assert "the page says" in text and VALUE not in text and "w" * 24 not in text
    assert "wiki.test" in text  # this header holds no secret
    assert "sends headers of its own" in text  # http_check does not

    data = {"server": {"state_dir": str(tmp_path)}, "auth": {"read": "open"}, "probes": [probe]}
    async with live_server(parse_config(data)) as live, httpx.AsyncClient() as http:
        settings = (await http.get(f"{live.url}/api/settings")).text
    assert "wiki" in settings and VALUE not in settings and "w" * 24 not in settings


async def test_the_model_reads_what_was_tried() -> None:
    parts = await collect("tcp://db.test:5432", message="nothing answers at port 5432", status=None)
    text = "\n".join(parts.values())
    assert "only opens a TCP connection to db.test port 5432" in text


async def test_a_port_check_does_not_replace_the_page_that_discovery_finds() -> None:
    route = {
        "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:8096"}]}],
        "match": [{"host": ["media.example.org"]}],
    }
    caddy = {"apps": {"http": {"servers": {"s": {"routes": [route]}}}}}
    cfg = parse_config(
        {
            "discovery": {"caddy": {"enabled": True}},
            "probes": [{"name": "port", "url": "tcp://127.0.0.1:8096"}],
        }
    )
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json=caddy))
    async with httpx.AsyncClient(transport=transport) as client:
        found = await Discovery(cfg.discovery, client).refresh(cfg.probes)
    assert [str(p.url) for p in found] == ["http://127.0.0.1:8096/"]


async def test_a_headers_file_without_a_header_means_no_request(tmp_path: Path) -> None:
    file = tmp_path / "headers"
    file.write_text("# the token goes here\n")
    async with server() as (port, got):
        said = await check({"url": f"http://127.0.0.1:{port}/", "headers_file": str(file)})
    assert said["p0"].message == NO_HEADERS and got == []
