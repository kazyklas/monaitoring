"""A reply that comes a few bytes at a time must not outlast the configured limit: the
timeouts of httpx restart with every byte (issue #37)."""

import asyncio

import httpx
import pytest

from monaitoring import forges
from monaitoring.config import ProviderConfig
from monaitoring.containers import ContainerClient
from monaitoring.forges import ForgeApi, ForgeError, PullRequest
from monaitoring.providers import AnthropicProvider, OpenAIProvider, ProviderError

HEAD = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n"


@pytest.fixture
async def trickling(web_server, drip):  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(HEAD)
        await drip(writer, b" ")

    async with web_server(handle) as base:
        yield base


async def test_container_api(trickling: str) -> None:
    client = ContainerClient([trickling], timeout_s=0.3)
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
