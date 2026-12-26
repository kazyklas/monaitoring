"""What one website check may add (issue #93): a text to look for, a certificate of the
device's own, and more patience."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from monaitoring import clients
from monaitoring.app import Monitor
from monaitoring.config import Config, ProbeConfig, parse_config
from monaitoring.detectors import TLS_IGNORED
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.discovery import Discovery
from monaitoring.models import IncidentState, SignalStatus
from monaitoring.store import Store

from .test_evidence_websites import collect
from .test_m3_tools import toolbox
from .test_trust import UNKNOWN, home, install, web  # noqa: F401  (the last three: fixtures)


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
