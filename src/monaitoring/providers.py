"""Model providers. Each one turns (system, messages) into text; diagnosis parses it.

- `openai`: any OpenAI-compatible chat completions API (Ollama, llama.cpp server, vLLM,
  LM Studio, OpenAI, OpenRouter), over plain HTTP.
- `anthropic`: the Anthropic API through the official SDK (`pip install
  monaitoring[anthropic]`), imported only when configured.

API keys are read from `api_key_file` at call time, so they never sit in the config file
and a rotated key needs no restart. Errors carry status codes and class names only.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .config import ModelConfig

log = logging.getLogger(__name__)


class ProviderError(Exception):
    """A model call failed. The message is safe to store and show (no URLs, no keys)."""


@dataclass(frozen=True)
class Completion:
    text: str
    tokens: int | None


class Provider(Protocol):
    name: str
    model: str

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion: ...


def _read_key(cfg: ModelConfig) -> str | None:
    if cfg.api_key_file is None:
        return None
    try:
        return cfg.api_key_file.read_text().strip() or None
    except OSError as exc:
        raise ProviderError(f"cannot read api_key_file ({type(exc).__name__})") from None


class OpenAIProvider:
    name = "openai"

    def __init__(self, cfg: ModelConfig, client: httpx.AsyncClient) -> None:
        self.cfg = cfg
        self.model = cfg.model or ""
        self.client = client
        self.url = str(cfg.url).rstrip("/") + "/chat/completions"
        # Some servers reject `response_format`; remember that after the first refusal.
        self._json_mode = True

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
            "temperature": 0.2,
            "max_tokens": self.cfg.max_tokens,
            "stream": False,
        }
        headers = {}
        key = _read_key(self.cfg)
        if key:
            headers["Authorization"] = f"Bearer {key}"
        use_json = json_output and self._json_mode
        if use_json:
            body["response_format"] = {"type": "json_object"}
        try:
            resp = await self.client.post(
                self.url, json=body, headers=headers, timeout=self.cfg.timeout_s
            )
            if use_json and resp.status_code in (400, 422):
                self._json_mode = False
                body.pop("response_format")
                resp = await self.client.post(
                    self.url, json=body, headers=headers, timeout=self.cfg.timeout_s
                )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise ProviderError(f"HTTP {exc.response.status_code}") from None
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError(type(exc).__name__) from None
        try:
            text = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ProviderError("unexpected response shape") from None
        usage = data.get("usage") or {}
        tokens = usage.get("total_tokens")
        return Completion(text=str(text), tokens=int(tokens) if tokens is not None else None)


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, cfg: ModelConfig) -> None:
        self.cfg = cfg
        self.model = cfg.model or ""

    def _sdk(self) -> Any:
        try:
            import anthropic
        except ImportError:
            raise ProviderError(
                "the anthropic provider needs the SDK: install monaitoring[anthropic]"
            ) from None
        return anthropic

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion:
        anthropic = self._sdk()
        key = _read_key(self.cfg)
        client = anthropic.AsyncAnthropic(
            api_key=key,  # None: the SDK resolves ANTHROPIC_API_KEY / an `ant auth login` profile
            base_url=str(self.cfg.url) if self.cfg.url else None,
            timeout=self.cfg.timeout_s,
        )
        try:
            response = await client.beta.messages.create(
                model=self.model,
                max_tokens=max(self.cfg.max_tokens, 16000),
                system=system,
                messages=messages,
                output_config={"effort": "high"},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.APIStatusError as exc:
            raise ProviderError(f"HTTP {exc.status_code}") from None
        except anthropic.APIError as exc:  # connection, timeout, response validation
            raise ProviderError(type(exc).__name__) from None
        finally:
            await client.close()
        if response.stop_reason == "refusal":
            raise ProviderError("model declined the request")
        text = "".join(b.text for b in response.content if b.type == "text")
        usage = response.usage
        tokens = (usage.input_tokens or 0) + (usage.output_tokens or 0)
        return Completion(text=text, tokens=tokens)


def build_provider(cfg: ModelConfig, client: httpx.AsyncClient) -> Provider:
    if cfg.provider == "anthropic":
        return AnthropicProvider(cfg)
    return OpenAIProvider(cfg, client)
