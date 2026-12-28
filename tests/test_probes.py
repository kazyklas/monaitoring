"""Website checks and the checks that are not websites (issue #93): a TCP port and a ping,
headers of their own, HEAD, a text to look for, a certificate of the device's own and more
patience."""

from __future__ import annotations

import asyncio
import http.server
import socket
import ssl
import struct
import threading
import warnings
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import clients
from monaitoring.app import Monitor
from monaitoring.config import Config, ConfigError, NotifyRules, ProbeConfig, parse_config
from monaitoring.detectors import TLS_IGNORED, netcheck
from monaitoring.detectors.http_probe import NO_HEADERS, HttpProbeDetector
from monaitoring.discovery import Discovery
from monaitoring.engine import Engine
from monaitoring.fetch import _same_place
from monaitoring.models import IncidentState, SignalStatus
from monaitoring.redact import RedactorCache
from monaitoring.references import check_references
from monaitoring.setup_guide import _typed_url
from monaitoring.store import Store

from .conftest import live_server
from .helpers import OPENSSL, free_port, openssl, toolbox
from .test_evidence_websites import collect
from .test_trust import UNKNOWN, home, install, web  # noqa: F401  (the last three: fixtures)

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


# -- what one website check may add: a text, a certificate, more patience ----------------


def answer(body: bytes, status: str = "200 OK", kind: str = "text/html") -> bytes:
    head = f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n"
    return head.encode() + body


async def messages(web_server: Any, pages: dict[str, bytes], **keys: str) -> dict[str, str]:
    """What the check of each page says, with these keys."""

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(pages[path.strip("/")])
        await writer.drain()

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        probes = [
            ProbeConfig.model_validate({"name": n, "url": f"{base}/{n}", **keys}) for n in pages
        ]
        check = HttpProbeDetector(probes, client, Store(":memory:"), failures_to_open=1)
        return {s.subject: s.message for s in await check.check()}


async def test_the_status_decides_first_and_then_the_text(web_server: Any) -> None:
    pages = {
        "fine": answer(b"<h1>Welcome</h1>"),
        "other": answer(b"<h1>welcome</h1>"),  # capitals count
        "error": answer(b"Welcome, database error"),
        "broken": answer(b"database error", "500 Oops"),
    }
    said = await messages(web_server, pages, expect_text="Welcome", reject_text="database error")
    assert said == {
        "fine": "probe ok",
        "other": 'the page does not say "Welcome"',
        "error": 'the page says "database error"',
        "broken": "HTTP 500",
    }


async def test_only_the_first_256_kib_are_read(web_server: Any) -> None:
    pages = {
        "near": answer(b"a" * 200_000 + b"Welcome" + b"a" * 100_000),
        "far": answer(b"a" * 280_000 + b"Welcome" + b"a" * 20_000),
    }
    said = await messages(web_server, pages, expect_text="Welcome")
    assert said["near"] == "probe ok"
    assert said["far"] == (
        'the page does not say "Welcome" in its first 256 KiB; it is longer, so the text '
        "may stand further down"
    )


async def test_the_page_is_read_as_it_says_it_is_written(web_server: Any) -> None:
    text = "Zähler läuft"
    pages = {
        "latin": answer(text.encode("latin-1"), kind="text/html; charset=iso-8859-1"),
        "unsaid": answer(b"\xff\xfe " + text.encode()),  # bad bytes are no error
        # What a website could name: no codec of text, and one that would take very long
        "base64": answer(text.encode(), kind="text/html; charset=base64"),
        "punycode": answer(text.encode(), kind="text/html; charset=punycode"),
        "utf16": answer(text.encode(), kind="text/html; charset=utf-16"),  # gives up
    }
    said = await messages(web_server, pages, expect_text=text)
    assert said == dict.fromkeys(pages, "probe ok")


async def test_a_stream_that_never_ends_is_over_when_the_text_is_there(
    web_server: Any, drip: Any
) -> None:
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nWel")
        await writer.drain()
        await asyncio.sleep(0.05)  # the text stands across two pieces
        writer.write(b"come\n")
        await drip(writer)

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        probe = ProbeConfig.model_validate({"name": "log", "url": base, "expect_text": "Welcome"})
        check = HttpProbeDetector([probe], client, Store(":memory:"), timeout_s=3600)
        [signal] = await asyncio.wait_for(check.check(), 30)
    assert signal.message == "probe ok"


async def test_a_page_that_breaks_off_is_not_quoted(web_server: Any) -> None:
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfrom a stranger\r\n")
        await writer.drain()

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        probe = ProbeConfig.model_validate({"name": "a", "url": base, "expect_text": "Welcome"})
        check = HttpProbeDetector([probe], client, Store(":memory:"), failures_to_open=1)
        [signal] = await check.check()
    assert signal.message == "RemoteProtocolError: the page could not be read to its end"


async def test_one_website_has_its_own_patience(web_server: Any) -> None:
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(1)
        writer.write(answer(b"ok"))

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        probes = [
            ProbeConfig.model_validate({"name": "slow", "url": base, "timeout_s": 60}),
            ProbeConfig.model_validate({"name": "usual", "url": base}),
            ProbeConfig.model_validate({"name": "strict", "url": base, "failures_to_open": 1}),
        ]
        store = Store(":memory:")
        check = HttpProbeDetector(probes, client, store, timeout_s=0.1, failures_to_open=2)
        assert check.longest_s == 60  # the whole round may take this long
        first = {s.subject: s.status for s in await check.check()}
        second = {s.subject: s.status for s in await check.check()}
    ok, failing = SignalStatus.OK, SignalStatus.FAILING
    assert first == {"slow": ok, "strict": failing}
    assert second == {"slow": ok, "strict": failing, "usual": failing}


def monitor_of(
    folder: Path, store: Store, probes: list[dict[str, str]], both: clients.Clients
) -> Monitor:
    config = parse_config(
        {
            "server": {"state_dir": str(folder)},
            "probes": probes,
            "detectors": {"probes": {"failures_to_open": 1}},
        }
    )
    return Monitor(config, store, both.checks, unverified_client=both.unverified)


async def test_a_device_with_its_own_certificate(
    home: Path,  # noqa: F811
    install: Callable[[Path], None],  # noqa: F811
    tmp_path: Path,
) -> None:
    store = Store(":memory:")
    both = clients.app_clients()
    async with web(home, "device") as port:
        router = {"name": "router", "url": f"https://localhost:{port}/"}
        strict = monitor_of(tmp_path, store, [router], both)
        assert strict.probe_detector is not None and strict.tls is not None
        [signal] = await strict.probe_detector.check()
        assert signal.message.startswith(UNKNOWN)
        for found in await strict.tls.check():
            await strict.emit(found)
        [open_] = store.list_incidents()

        lax = monitor_of(tmp_path, store, [router | {"tls": "ignore"}], both)
        assert lax.probe_detector is not None and lax.tls is not None
        [signal] = await lax.probe_detector.check()
        assert signal.message == "probe ok"
        assert lax.tls.targets() == [] and await lax.tls.check() == []
        lax.close_unwatched()  # the problem of the certificate ends with it
    closed = store.get_incident(open_.id)
    assert closed is not None and closed.state is IncidentState.RESOLVED
    assert TLS_IGNORED in str(store.signals_for(open_.id))
    await both.aclose()


async def test_the_ai_and_the_evidence_open_it_the_same_way(web_server: Any) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("certificate refused", request=request)

    accepting = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="router page"))
    )
    tools = toolbox(refuse, probe_urls=["https://router.test/", "https://wiki.test/"])
    tools.unverified, tools.unverified_urls = accepting, lambda: ["https://router.test/"]
    assert "router page" in await tools.call("http_check", {"url": "https://router.test/health"})
    assert "ConnectError" in await tools.call("http_check", {"url": "https://wiki.test/"})

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(answer(b"<p>disk is full</p>"))

    async with web_server(handle) as base:
        probe = {"name": "wiki", "url": f"{base}/", "tls": "ignore", "reject_text": "is full"}
        async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as strict:
            async with httpx.AsyncClient() as lax:
                parts = await collect(
                    f"{base}/",
                    status=200,
                    http=strict,
                    unverified=lax,
                    config={"probes": [probe]},
                )
    # The status was right: what is wrong is on the page.
    assert "> disk is full" in parts["probe_history"]
    assert "answers fine again" not in parts["probe_history"]


async def test_an_added_probe_of_a_discovered_website_is_not_watched_twice() -> None:
    routes = {
        "apps": {
            "http": {
                "servers": {
                    "s": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{"host": ["router.example.org"]}],
                                "handle": [
                                    {
                                        "handler": "reverse_proxy",
                                        "upstreams": [{"dial": "127.0.0.1:8080"}],
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        }
    }
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json=routes))
    )
    cfg = Config.model_validate({"discovery": {"caddy": {"enabled": True}}})
    discovery = Discovery(cfg.discovery, client)
    assert [p.name for p in await discovery.refresh([])] == ["router"]
    own = ProbeConfig.model_validate(
        {"name": "r", "url": "http://127.0.0.1:8080/", "tls": "ignore"}
    )
    assert await discovery.refresh([own]) == []


@asynccontextmanager
async def rude(send: bytes = b"", reset: bool = False) -> AsyncIterator[int]:
    """A port that reads the first bytes, maybe sends something, and hangs up."""

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(5000)
        writer.write(send)
        if reset:
            now = struct.pack("ii", 1, 0)
            writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, now)
        writer.close()

    listening = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield listening.sockets[0].getsockname()[1]
    finally:
        listening.close()


def alert(number: int) -> bytes:
    """A TLS alert: what a server says when it gives up."""
    return bytes([21, 3, 3, 0, 2, 2, number])


async def said_of(url: str, **keys: str) -> Any:
    both = clients.app_clients()
    detector = HttpProbeDetector(
        [ProbeConfig.model_validate({"name": "nas", "url": url, **keys})],
        both.checks,
        Store(":memory:"),
        unverified=both.unverified,
        failures_to_open=1,
    )
    try:
        return (await detector.check())[0]
    finally:
        await both.aclose()


PLAIN = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
NO_NAME = "the server refuses the secure connection: often it has no certificate for this address"
CLOSED = "port {port} closed the connection without an answer"


@pytest.mark.parametrize(
    ("scheme", "serves", "said"),
    [
        ("https", {"send": PLAIN}, "port {port} does not speak HTTPS: try http:// in the address"),
        ("http", {"reset": True}, CLOSED + "; does it want https://?"),
        ("http", {}, CLOSED + "; does it want https://?"),
        ("https", {"reset": True}, CLOSED + "; look at the log of the service"),
        ("https", {}, CLOSED + "; look at the log of the service"),
        # Some answer a plain request on their TLS port like this.
        (
            "http",
            {"send": alert(70)},
            "port {port} does not answer like a web server; does it want https://?",
        ),
        ("https", {"send": alert(80)}, NO_NAME),
        ("https", {"send": alert(112)}, "the server does not know this address: check the address"),
        (
            "https",
            {"send": alert(70)},
            'the device only speaks an old, weak encryption: "tls: ignore" accepts it',
        ),
        (
            "https",
            {"send": alert(40)},
            "the server refuses the secure connection: it has no certificate for this address, "
            'or only old encryption, which "tls: ignore" accepts',
        ),
        # A reason that has no words of its own.
        (
            "https",
            {"send": alert(116)},
            "the secure connection failed: tlsv13 alert certificate required",
        ),
    ],
)
async def test_why_there_is_no_connection_in_plain_words(
    scheme: str, serves: dict[str, Any], said: str
) -> None:
    async with rude(**serves) as port:
        signal = await said_of(f"{scheme}://127.0.0.1:{port}/")
    assert signal.message == said.format(port=port)
    assert signal.details["error"]  # the text of the program, for the AI


async def test_websites_with_a_name_that_is_not_there_are_one_incident(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def nowhere(*args: Any, **kwargs: Any) -> Any:
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", nowhere)
    async with httpx.AsyncClient(trust_env=False) as client:
        probes = [ProbeConfig(name=n, url=f"http://{n}.test/") for n in ("a", "b")]  # type: ignore[arg-type]
        detector = HttpProbeDetector(probes, client, Store(":memory:"), failures_to_open=1)
        signals = await detector.check()
    assert [s.message for s in signals] == [
        "the name a.test cannot be resolved",
        "the name b.test cannot be resolved",
    ]
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    for signal in signals:
        engine.process(signal)
    assert len(store.list_incidents()) == 1


@pytest.fixture
def printer(tmp_path: Path) -> ssl.SSLContext:
    """An old device: TLS 1.0, a short key and a signature with SHA-1."""
    if OPENSSL is None:
        pytest.skip("needs the openssl program")
    openssl(
        tmp_path,
        *("req", "-x509", "-newkey", "rsa:1024", "-nodes", "-sha1", "-days", "9"),
        *("-keyout", "k", "-out", "c", "-subj", "/CN=printer"),
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1
        ctx.load_cert_chain(tmp_path / "c", tmp_path / "k")
    except (ssl.SSLError, ValueError):
        pytest.skip("this OpenSSL cannot serve TLS 1.0")
    return ctx


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        pass


class Quiet(http.server.ThreadingHTTPServer):
    def handle_error(self, request: Any, client_address: Any) -> None:
        pass  # the handshake that is refused


async def test_an_old_device_is_watched_with_tls_ignore(printer: ssl.SSLContext) -> None:
    # Not an asyncio server: that one does not send the alert which says why it refuses.
    device = Quiet(("127.0.0.1", 0), Page)
    device.socket = printer.wrap_socket(device.socket, server_side=True)
    thread = threading.Thread(target=device.serve_forever, daemon=True)
    thread.start()
    url = f"https://127.0.0.1:{device.server_address[1]}/"
    try:
        strict = await said_of(url)
        lax = await said_of(url, tls="ignore")
    finally:
        await asyncio.to_thread(device.shutdown)
        device.server_close()
    assert (
        strict.message == 'the device only speaks an old, weak encryption: "tls: ignore" accepts it'
    )
    assert lax.message == "probe ok"
