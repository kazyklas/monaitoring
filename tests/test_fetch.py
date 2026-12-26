"""The hard time and size limits on requests to user-configured addresses (issue #32)."""

import asyncio
import zlib

import httpx
import pytest

from monaitoring import forges
from monaitoring.config import DiscoveryConfig, ProviderConfig
from monaitoring.containers import ContainerClient
from monaitoring.discovery import Discovery
from monaitoring.fetch import INCOMPLETE, DeadlineExceeded, ResponseTooLarge, fetch
from monaitoring.forges import ForgeApi, ForgeError, PullRequest
from monaitoring.images import RegistryError, list_tags, parse_reference
from monaitoring.providers import AnthropicProvider, OpenAIProvider, ProviderError

OK_HEAD = b"HTTP/1.1 200 OK\r\n\r\n"


def gzipped(data: bytes) -> bytes:
    squeeze = zlib.compressobj(wbits=31)
    return squeeze.compress(data) + squeeze.flush()


async def test_a_body_that_never_ends_is_refused_or_cut(web_server, drip) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(OK_HEAD)
        await drip(writer, b"x" * 1024)

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        with pytest.raises(ResponseTooLarge):
            await fetch(client, "GET", base, deadline_s=30, max_bytes=4096)
        resp = await fetch(client, "GET", base, deadline_s=30, max_bytes=4096, truncate=True)
        assert resp.text == "x" * 4096
        assert INCOMPLETE not in resp.extensions


async def test_a_header_with_other_letters_than_ascii(web_server) -> None:  # type: ignore[no-untyped-def]
    # A website that sends one is not down (it was reported as such).
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write("HTTP/1.1 200 OK\r\nX-Town: Plze\u0148\r\nETag: a\r\n\r\nok".encode())

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        resp = await fetch(client, "GET", base, deadline_s=30, max_bytes=4096)
    assert resp.text == "ok" and resp.headers["x-town"] == "Plze\u0148"
    assert resp.headers["etag"] == "a"


@pytest.mark.parametrize("status", ["200 OK", "302 Found\r\nLocation: /elsewhere"])
async def test_a_slow_body_is_returned_as_far_as_it_got(status: str, web_server) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(f"HTTP/1.1 {status}\r\n\r\nstart".encode())
        await writer.drain()
        await asyncio.sleep(3600)

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        resp = await fetch(client, "GET", base, deadline_s=1, max_bytes=4096, truncate=True)
        assert resp.text == "start" and resp.extensions[INCOMPLETE]
        with pytest.raises(DeadlineExceeded, match="no complete answer within 1 s"):
            await fetch(client, "GET", base, deadline_s=1, max_bytes=4096)


async def test_redirects_share_the_time_limit_and_have_an_end(web_server) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n")

    async with web_server(handle) as base, httpx.AsyncClient(max_redirects=3) as client:
        with pytest.raises(httpx.TooManyRedirects):
            await fetch(
                client,
                "GET",
                base,
                deadline_s=30,
                max_bytes=0,
                truncate=True,
                follow_redirects=True,
            )


async def test_cancelling_a_fetch_is_not_a_timeout(web_server, drip) -> None:  # type: ignore[no-untyped-def]
    asked = asyncio.Event()

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(OK_HEAD)
        asked.set()
        await drip(writer)

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        task = asyncio.create_task(
            fetch(client, "GET", base, deadline_s=30, max_bytes=1 << 20, truncate=True)
        )
        await asked.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def test_compressed_bodies_are_unpacked_within_the_limit(web_server) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        body = gzipped(b"x" * 100_000 if path == "/big" else b'{"a": 1}') + b"trailing"
        head = f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {len(body)}\r\n\r\n"
        writer.write(head.encode() + body)
        await writer.drain()

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        resp = await fetch(client, "GET", base + "/small", deadline_s=30, max_bytes=4096)
        assert resp.json() == {"a": 1}
        with pytest.raises(ResponseTooLarge):
            await fetch(client, "GET", base + "/big", deadline_s=30, max_bytes=4096)


async def test_discovery_and_registry_survive_endless_answers(web_server, drip) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(OK_HEAD)
        await drip(writer, b" " * 65536)

    async with web_server(handle) as base:
        cfg = DiscoveryConfig.model_validate({"caddy": {"enabled": True, "admin_url": base}})
        async with httpx.AsyncClient() as client:
            discovery = Discovery(cfg, client)
            assert await asyncio.wait_for(discovery.refresh([]), 30) == []
        assert discovery.errors == {"caddy": "ResponseTooLarge"}

    def endless(request: httpx.Request) -> httpx.Response:
        raise DeadlineExceeded("no complete answer within 15 s", request=request)

    ref = parse_reference("ghcr.io/example/app:1.0")
    assert ref is not None
    async with httpx.AsyncClient(transport=httpx.MockTransport(endless)) as client:
        with pytest.raises(RegistryError, match="failed: no complete answer within 15 s"):
            await list_tags(client, ref)


# -- a reply that comes a few bytes at a time (httpx restarts its timeout with every byte, #37)


HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n"


@pytest.fixture
async def trickling(web_server, drip):  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(HEAD)
        await drip(writer, b" ")

    async with web_server(handle) as base:
        yield base


async def test_container_api(trickling: str) -> None:
    client = ContainerClient(trickling, timeout_s=0.3)
    with pytest.raises(httpx.ReadTimeout):
        await client.ps()
    assert client.problem == "no answer in 0.3 s"
    await client.aclose()


async def test_forge_api(trickling: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(forges, "OPEN_LIMIT_S", 0.3)
    api = ForgeApi("github", trickling, ("owner", "repo"))
    async with httpx.AsyncClient() as http:
        with pytest.raises(ForgeError, match="TimeoutError"):
            await api.open(http, PullRequest("b", "main", "t", "x"), "t" * 20)


def model(provider: str, url: str) -> ProviderConfig:
    return ProviderConfig(
        provider=provider,  # type: ignore[arg-type]
        url=url,  # type: ignore[arg-type]
        model="m",
        timeout_s=0.3,
    )


async def test_openai_compatible_model_server(trickling: str) -> None:
    async with httpx.AsyncClient() as http:
        provider = OpenAIProvider(model("openai", trickling), http)
        with pytest.raises(ProviderError, match="no answer from .* within 0.3 s"):
            await provider.complete("s", [{"role": "user", "content": "q"}], json_output=False)


async def test_anthropic(trickling: str, monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k" * 20)
    provider = AnthropicProvider(model("anthropic", trickling))
    with pytest.raises(ProviderError, match="run took longer than 0.3 s"):
        await provider.complete("s", [{"role": "user", "content": "q"}], json_output=False)
