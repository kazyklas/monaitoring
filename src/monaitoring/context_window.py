"""How much text an OpenAI-compatible model server can read at once: its "context window".

Ollama cuts a longer prompt at the beginning without a word, so monaitoring asks before it
sends. Ollama names the window of a loaded model only, so a model that is not loaded is
loaded first. The answer comes from `context_tokens`, else from the server (`GET {url}/models`, or
Ollama's `GET /api/ps`), else from a guess by the address. A refusal of the server, or an
answer that shows that the prompt was cut, lowers it. All of it is kept in memory only.

Sizes are estimates. Logs are dear: two characters are about one token (dates, numbers and
ids). Plain English is about four.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from .config import ProviderConfig
from .fetch import fetch

LOG_CHARS = 2  # characters for one token of text from the host, to be on the safe side
PROSE_CHARS = 3.5  # of our own instructions
TOOL_CHARS = 3  # of tool definitions (JSON)
SPARE_TOKENS = 100  # for what a server adds around the messages
ASSUMED_LOCAL = 8_192
ASSUMED_HOSTED = 128_000
ASSUMED_OLLAMA = 4_096  # its default on most computers, until the model is loaded
BELIEVED = 1_024  # a server that names a smaller window is not believed
SMALLEST = 2_048
FORGET_S = 24 * 3600
ASK_S = 5.0
MAX_LIST_BYTES = 8 * 1024 * 1024  # a hosted list of models is large
_KEYS = ("context_length", "max_model_len", "context_window")


@dataclass
class _Load:
    """One load of a model, and how many wait for it."""

    task: asyncio.Task[None]
    waiting: int = 0


# By (server, model): tier 1, tier 2 and fallbacks may name the same one.
_LOADS: dict[tuple[str, str], _Load] = {}


@dataclass(frozen=True)
class Window:
    size: int  # tokens
    source: str  # config, server, assumed, refusal, cut

    @property
    def assumed(self) -> bool:
        return self.source == "assumed"

    def answer(self, max_tokens: int) -> int:
        """What is sent as `max_tokens`. A known window: never over a third of it. A guess
        must not take room from the answer: then `max_tokens` as it is."""
        return max_tokens if self.assumed else min(max_tokens, self.size // 3)

    def reserve(self, max_tokens: int) -> int:
        """What the text leaves free for the answer."""
        if self.assumed and self.size > ASSUMED_OLLAMA:
            return min(max_tokens, self.size // 2)
        return min(max_tokens, self.size // 3)


def _number(value: Any) -> int | None:
    """A believable size of a window, else None (a bool is no number)."""
    if type(value) is not int or not BELIEVED <= value < 100_000_000:
        return None
    return value


def _from_models(data: Any, model: str) -> tuple[int | None, str]:
    """(window, kind of server) from the answer of `GET /models`."""
    entries = data.get("data") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return None, ""
    found = [e for e in entries if isinstance(e, dict)]
    mine = [e for e in found if e.get("id") in (model, f"{model}:latest")]
    # llama.cpp serves one model, whatever name the request has.
    if not mine and len(found) == 1 and found[0].get("owned_by") == "llamacpp":
        mine = found
    if not mine:
        return None, ""
    entry = mine[0]
    meta = entry.get("meta")
    kind = "llama.cpp" if entry.get("owned_by") == "llamacpp" else ""
    # Never `n_ctx_train`: that is only what the model could, not what the server does.
    values = [entry.get(k) for k in _KEYS]
    values.append(meta.get("n_ctx") if isinstance(meta, dict) else None)
    numbers = [n for v in values if (n := _number(v)) is not None]
    return (min(numbers) if numbers else None), kind


def _loaded(data: Any, model: str) -> list[dict[str, Any]]:
    """The entries of the list of `GET /api/ps` that are our model."""
    names = (model, f"{model}:latest")
    return [
        e
        for e in data["models"]
        if isinstance(e, dict) and (e.get("name") in names or e.get("model") in names)
    ]


def _from_ps(data: Any, model: str) -> tuple[int | None, str]:
    """The same from Ollama's `GET /api/ps`, which lists the loaded models."""
    entries = data.get("models") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return None, ""
    mine = _loaded(data, model)
    return (_number(mine[0].get("context_length")) if mine else None), "ollama"


class ContextWindow:
    """The window of one provider."""

    def __init__(
        self, cfg: ProviderConfig, client: httpx.AsyncClient, clock: Callable[[], float]
    ) -> None:
        self.cfg = cfg
        self.client = client
        self.clock = clock
        self.base = str(cfg.url).rstrip("/")
        self.kind = "ollama" if httpx.URL(self.base).port == 11434 else ""
        self._server: tuple[int, float] | None = None  # what the server says
        self._lower: tuple[int, str, float] | None = None  # learned from a refusal or a cut
        self._models_silent: float | None = None  # `/models` says nothing: do not ask again
        self._no_ps: float | None = None  # there is no `/api/ps`: not Ollama
        self._listed = False  # `/api/ps` answered with its list
        self._not_loaded = False  # the list did not have our model
        # The server counts only a part of a prompt (a cache), so a low count says nothing.
        self.own_count = False

    def _fresh(self, since: float) -> bool:
        return self.clock() - since < FORGET_S

    def known(self) -> Window:
        """Without asking anybody."""
        if self.cfg.context_tokens is not None:
            window = Window(self.cfg.context_tokens, "config")
        elif self._server is not None and self._fresh(self._server[1]):
            window = Window(self._server[0], "server")
        else:
            assumed = ASSUMED_HOSTED if self.cfg.hosted() else ASSUMED_LOCAL
            if self._listed:
                assumed = ASSUMED_OLLAMA
            window = Window(assumed, "assumed")
        if self._lower is not None and self._fresh(self._lower[2]):
            tokens, source, _ = self._lower
            if tokens < window.size:
                return Window(tokens, source)
        return window

    async def get(self, headers: dict[str, str], load_s: float = 0) -> Window:
        """Asks the server first, when that is needed. With `load_s`, an Ollama that has
        not loaded the model is asked to, and waited for that long."""
        window = self.known()
        if window.source == "assumed":
            await self.ask(headers)
            if self._not_loaded and load_s > 0:
                await self._load(headers, load_s)
            window = self.known()
        return window

    async def _load(self, headers: dict[str, str], seconds: float) -> None:
        """Waits for the one load of this model. The last one who stops waiting, out of
        time or cancelled by a stop, ends it."""
        key = (self._root(), self.cfg.model or "")
        load = _LOADS.get(key)
        if load is None or load.task.done() or load.task.get_loop() != asyncio.get_running_loop():
            load = _LOADS[key] = _Load(asyncio.create_task(self._ask_to_load(headers)))
        load.waiting += 1
        try:
            done, _ = await asyncio.wait({load.task}, timeout=seconds)
        finally:
            load.waiting -= 1
            if not load.waiting:
                load.task.cancel()  # does nothing to one that is done
                if _LOADS.get(key) is load:
                    del _LOADS[key]
        if done:
            await self.ask(headers)

    async def _ask_to_load(self, headers: dict[str, str]) -> None:
        """A request without a prompt: Ollama loads the model and answers. Never fails."""
        try:
            await fetch(
                self.client,
                "POST",
                f"{self._root()}/api/generate",
                headers=headers,
                json={"model": self.cfg.model},
                deadline_s=self.cfg.timeout_s,
                max_bytes=64 * 1024,
            )
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError):
            pass  # the assumed window stays

    def _root(self) -> str:
        return self.base.removesuffix("/v1")

    def learn(self, tokens: int, source: str) -> None:
        if tokens >= BELIEVED:
            self._lower = (tokens, source, self.clock())

    def forget(self) -> None:
        """The server was not there: it may come back with another window."""
        self._server = self._lower = self._models_silent = self._no_ps = None
        self._listed = self._not_loaded = self.own_count = False

    async def ask(self, headers: dict[str, str]) -> int | None:
        """What the server says now; kept when it says something. Never fails."""
        found: int | None = None
        self._not_loaded = False
        if self._models_silent is None or not self._fresh(self._models_silent):
            found, kind = _from_models(
                await self._get(f"{self.base}/models", headers), self.cfg.model or ""
            )
            self.kind = kind or self.kind
            self._models_silent = None if found else self.clock()
        if found is None and self._may_be_ollama():
            listed = await self._get(f"{self._root()}/api/ps", headers)
            found, kind = _from_ps(listed, self.cfg.model or "")
            self._not_loaded = bool(kind) and not _loaded(listed, self.cfg.model or "")
            self.kind = kind or self.kind
            self._listed = self._listed or bool(kind)
            # An Ollama that was slow once is still Ollama.
            self._no_ps = None if self.kind == "ollama" else self.clock()
        if found is not None:
            self._server = (found, self.clock())
        return found

    def _may_be_ollama(self) -> bool:
        if not self.base.endswith("/v1") or (self.cfg.hosted() and self.kind != "ollama"):
            return False  # a hosted service is not Ollama; no key to a path it does not have
        return self._no_ps is None or not self._fresh(self._no_ps)

    async def _get(self, url: str, headers: dict[str, str]) -> Any:
        try:
            resp = await fetch(
                self.client,
                "GET",
                url,
                headers=headers,
                deadline_s=ASK_S,
                max_bytes=MAX_LIST_BYTES,
            )
            if not resp.is_success:
                return None
            return json.loads(resp.content)
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, ValueError, RecursionError):
            return None

    def way_out(self) -> str:
        """How a person gives the model more room, in one sentence."""
        if self.cfg.context_tokens is not None:
            return "raise `context_tokens`, and give the server at least that much"
        server = {
            "ollama": "set OLLAMA_CONTEXT_LENGTH for Ollama",
            "llama.cpp": "start llama.cpp with a larger `-c`",
        }.get(
            self.kind,
            "give the server a larger context (Ollama: OLLAMA_CONTEXT_LENGTH; llama.cpp: -c)",
        )
        return f"{server}, or set `context_tokens` to what it really has"
