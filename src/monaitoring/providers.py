"""Model providers. Each one turns (system, messages) into text; diagnosis parses it.

- `openai`: any OpenAI-compatible API (Ollama, llama.cpp server, vLLM, LM Studio, OpenAI,
  OpenRouter), over plain HTTP: chat completions, or OpenAI's Responses API when a server
  asks for it (the two shapes are in openai_shapes.py). A server that refuses a part of the
  request (`max_tokens`, `temperature`, JSON mode, function calling) gets it again without
  that part; without tools it answers in one pass over the evidence.
- `anthropic`: the Anthropic API through the official SDK (`pip install
  monaitoring[anthropic]`), imported only when configured.
- `claude-code`: the Claude Code CLI in headless mode (`claude -p`), with no built-in
  tools at all and monaitoring's read-only tools served to it over MCP.

With a ToolSession, a provider lets the model call monaitoring's read-only tools (see
tools.py); the session enforces the call budget and records every call.

API keys are read from `api_key_file` (or the variable named by `api_key_env`) at call
time, so they never sit in the config file and a rotated key file needs no restart. Errors
of the `openai` and `anthropic` providers say what happened, the server's own words (redacted,
without key and address, see model_errors.py) and what to do.

A tier can list `fallbacks`; the Diagnoser tries them in order when a provider fails.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import signal
import stat
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from . import model_errors
from .config import ProviderConfig, ServerConfig
from .context_window import (
    LOG_CHARS,
    PROSE_CHARS,
    SMALLEST,
    SPARE_TOKENS,
    TOOL_CHARS,
    ContextWindow,
    Window,
)
from .fetch import INCOMPLETE, fetch
from .files import read_secret_file
from .journaloutput import reap_killed
from .notifiers.base import parse_retry_after
from .openai_shapes import SHAPES, Conversation, NoAnswer
from .redact import Redactor
from .tools import ToolSession
from .trust import http_trust

log = logging.getLogger(__name__)

MAX_ROUNDS_EXTRA = 3  # model turns allowed beyond one per tool call
# The `openai` provider:
MAX_REPLY_BYTES = 8 * 1024 * 1024  # far above any answer; an endless one must not fill memory
MAX_CHANGES = 5  # requests sent again with something left out, per call
FORGET_S = 24 * 3600  # then a left-out part is tried again: the server may have been updated
# Some servers take `max_tokens` out of the context, so a small model may have room for a
# short answer only. Tried once when the limit is refused: it was the default before 4000.
SHORT_ANSWER = 1500
BUSY = (429, 502, 503, 504)
BUSY_WAIT_S = 5  # without a Retry-After
MAX_BUSY_WAIT_S = 20
# The `anthropic` provider:
ANTHROPIC_MIN_TOKENS = 16000  # thinking counts against the limit too
ANTHROPIC_BUSY = (429, 500, 502, 503, 529)  # not 504: that is a time-out, never sent again
# The same trouble, told inside a stream that had already answered 200.
ANTHROPIC_BUSY_TYPES = ("rate_limit_error", "api_error", "overloaded_error")
ANTHROPIC_SPEND_CAP = "enforced_spend_limit_reached"  # a 429 that waiting does not end
MAX_STREAM_BYTES = 32 * 1024 * 1024  # events of the longest answer are far below this
CACHE = {"type": "ephemeral"}  # kept by the API for 5 minutes, renewed by every read


class ProviderError(Exception):
    """A model call failed. The message is safe to store and show (no URLs, no keys; at
    most the host and port of the model server)."""

    # What the run cost all the same, when the provider was told.
    tokens: int | None = None
    kinds: dict[str, int] | None = None


class TooLong(ProviderError):
    """The server refused the prompt as too long. Send less."""

    def __init__(
        self, message: str, tokens: int | None = None, kinds: dict[str, int] | None = None
    ) -> None:
        super().__init__(message)
        self.tokens = tokens  # what this try cost all the same
        self.kinds = kinds


@dataclass(frozen=True)
class Completion:
    text: str
    tokens: int | None  # everything processed: input, cache writes, cache reads, output
    # The shorter text did not confirm that the server cut: the first answer holds.
    keep_first: bool = False
    # The tokens by kind (metrics.TOKEN_KINDS), from a provider that counts them apart.
    kinds: dict[str, int] | None = None


class TextCut(ProviderError):
    """The server seems to have cut the prompt without saying so."""

    def __init__(self, message: str, first: Completion | None, guess: Window | None) -> None:
        super().__init__(message)
        self.first = first  # the answer to the long prompt, when it is one
        # None: the server names its window. Else a guess, which a second answer confirms.
        self.guess = guess


class NeedsRoom(ProviderError):
    """The answer was cut off, and prompt plus a longer answer do not fit: send less."""

    def __init__(self, message: str, answer: int, tokens: int | None) -> None:
        super().__init__(message)
        self.answer = answer
        self.tokens = tokens


@dataclass(frozen=True)
class Again:
    """Why the same question is asked a second time."""

    answer: int | None = None  # `max_tokens`, doubled after a cut-off answer
    guess: Window | None = None  # the window that a cut suggests
    has_first: bool = False


class Provider(Protocol):
    name: str
    model: str

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion: ...


async def ask_for_a_word(provider: Provider) -> None:
    """The smallest question there is, to see that a model answers. Raises ProviderError."""
    await provider.complete(
        "This is a test of the connection.",
        [{"role": "user", "content": "Answer with one word: ok"}],
        json_output=False,
    )


async def word_error(build: Callable[[], Provider], redact: Callable[[str], str]) -> str | None:
    """The test of one model: what went wrong, redacted, or None."""
    try:
        await ask_for_a_word(build())
    except ProviderError as exc:
        return redact(str(exc))
    except Exception as exc:  # the other models are still to be asked
        log.error("the test of a model failed unexpectedly: %s", type(exc).__name__)
        return f"failed ({type(exc).__name__}); please report this as a bug"
    return None


def _read_key(cfg: ProviderConfig) -> str | None:
    if cfg.api_key_file is None:
        if cfg.api_key_env is None:
            return None
        key = os.environ.get(cfg.api_key_env, "").strip()
        if not key:
            # Named but missing is a setup error; failing lets the next fallback run.
            raise ProviderError(f"environment variable {cfg.api_key_env} is not set")
        return key
    try:
        return read_secret_file(cfg.api_key_file) or None
    except (OSError, UnicodeError) as exc:
        raise ProviderError(f"cannot read api_key_file ({type(exc).__name__})") from None


def _add(total: int | None, more: Any) -> int | None:
    """A server that counts no tokens, or says nonsense, adds none."""
    if not isinstance(more, int | float) or not 0 <= more < 1e9:  # False also for NaN
        return total
    return (total or 0) + int(more)


def _counted(usage: Any) -> int | None:
    """The tokens of the prompt as the server counted them, with those from its cache."""
    if not isinstance(usage, dict):
        return None
    counted = _add(None, usage.get("prompt_tokens"))
    details = usage.get("prompt_tokens_details")
    if counted is not None and isinstance(details, dict):
        counted = _add(counted, details.get("cached_tokens"))
    return counted


def _split_usage(usage: Any) -> dict[str, int]:
    """The tokens of one answer by kind, as far as the server tells them. The cached ones are
    part of the input; a server that reports more of them than that counts them apart."""
    if not isinstance(usage, dict):
        return {}
    # The names of chat/completions, else those of the Responses API.
    chat = "prompt_tokens" in usage or "completion_tokens" in usage
    before, after = ("prompt", "completion") if chat else ("input", "output")
    prompt = _add(None, usage.get(f"{before}_tokens"))
    output = _add(None, usage.get(f"{after}_tokens"))
    if not prompt and not output:
        return {}
    details = usage.get(f"{before}_tokens_details")
    details = details if isinstance(details, dict) else {}
    cached = _add(None, details.get("cached_tokens"))
    prompt, cached = prompt or 0, cached or 0
    fresh = prompt - cached if cached <= prompt else prompt
    written = 0 if chat else _add(None, details.get("cache_write_tokens")) or 0
    written = written if written <= fresh else 0
    return {
        "input": fresh - written,
        "cache_write": written,
        "cache_read": cached,
        "output": output or 0,
    }


@dataclass
class _Used:
    """What the requests of one run cost, as far as the server tells."""

    tokens: int | None = None
    kinds: dict[str, int] = field(default_factory=dict)

    def add(self, usage: Any) -> None:
        self.tokens = _add(
            self.tokens, usage.get("total_tokens") if isinstance(usage, dict) else None
        )
        for kind, count in _split_usage(usage).items():
            self.kinds[kind] = self.kinds.get(kind, 0) + count

    def completion(self, text: str, *, keep_first: bool = False) -> Completion:
        return Completion(text, self.tokens, keep_first=keep_first, kinds=dict(self.kinds) or None)


def _complete_json(text: str) -> bool:
    """Whether the outermost object of an answer is closed."""
    start = text.find("{")
    if start == -1:
        return False
    try:
        json.JSONDecoder().raw_decode(text, start)
    except (ValueError, RecursionError):
        return False
    return True


def _without_thinking(text: str) -> str:
    """An answer without its `<think>` blocks, also one that never ended."""
    out, at = [], 0
    while (start := text.find("<think>", at)) != -1:
        out.append(text[at:start])
        end = text.find("</think>", start)
        if end == -1:
            return "".join(out).strip()
        at = end + len("</think>")
    return "".join([*out, text[at:]]).strip()


class OpenAIProvider:
    name = "openai"

    def __init__(
        self,
        cfg: ProviderConfig,
        client: httpx.AsyncClient,
        redact: Callable[[str], str] | None = None,
    ) -> None:
        self.cfg = cfg
        self.model = cfg.model or ""
        self.client = client
        self.url = str(cfg.url).rstrip("/")  # the shape adds the path
        self.redact = redact or Redactor()
        self.clock: Callable[[], float] = time.monotonic
        self.sleep = asyncio.sleep
        # Parts of a request this server refused and then worked without, with the time,
        # by interface: what one refuses says nothing about the other. ("chat", "api") is
        # chat/completions itself: with `api: auto`, the Responses API is used instead.
        self._left_out: dict[tuple[str, str], float] = {}
        self.window_of = ContextWindow(cfg, client, lambda: self.clock())
        self._said_small = False

    def _headers(self, key: str | None) -> dict[str, str]:
        return {"Authorization": f"Bearer {key}"} if key else {}

    async def window(self, load_s: float = 0) -> Window:
        """What the server can read at once. Asks it when nothing is known; with `load_s`
        an Ollama loads the model first, if it has to."""
        try:
            key = _read_key(self.cfg)
        except ProviderError:
            return self.window_of.known()  # the call itself says what is wrong
        return await self.window_of.get(self._headers(key), load_s)

    def say_small(self) -> None:
        """Once: this server takes only a part of the evidence, and what to do."""
        if not self._said_small:
            self._said_small = True
            url = httpx.URL(str(self.cfg.url))
            window = self.window_of.known()
            size = (
                f"did not say how much it reads at once, so {window.size} tokens are assumed"
                if window.source == "assumed"
                else f"reads only {window.size} tokens at once"
            )
            log.warning(
                "the model server at %s %s: the AI sees only a part of the evidence; %s",
                model_errors.host_port(url),
                size,
                self.window_of.way_out(),
            )

    async def _cut(
        self,
        counted: int | None,
        sent: int,
        window: Window,
        headers: dict[str, str],
    ) -> tuple[bool, Window | None]:
        """Did the server drop a part of a prompt of `sent` characters? (yes or no, and the
        window to try when the server names none).

        A low count alone says little: a server with a cache may count only what was new.
        A window that the server names, and that is too small for the prompt, says it. With
        only a guess of a window, one try with less text tells (see `_confirms`)."""
        if not counted or counted >= sent // 4 * 1.2:
            return False, None  # nothing is missing; the common case
        stated = window.size if window.source == "server" else await self.window_of.ask(headers)
        if stated is not None:
            # Ollama cuts to about half of its window.
            if sent // LOG_CHARS <= stated or counted > max(stated * 0.6, sent // 8):
                return False, None
            self.window_of.learn(stated, "cut")
            return True, None
        # A try with less text costs one request, once: the second count tells.
        if not window.assumed or self.window_of.own_count or counted >= sent // 4 * 0.8:
            return False, None
        return True, Window(max(SMALLEST, counted), "cut")

    def _confirms(self, counted: int | None, sent: int, guess: Window) -> bool:
        """Is the count of the shorter prompt that of all of it? Then the longer one was
        cut. Else the server counts differently, and is not asked twice again."""
        if counted and counted >= sent // 4 * 0.8:
            self.window_of.learn(guess.size, guess.source)
            return True
        self.window_of.own_count = True
        return False

    async def _send(
        self, url: str, body: dict[str, Any], headers: dict[str, str]
    ) -> httpx.Response:
        try:
            resp = await fetch(
                self.client,
                "POST",
                url,
                json=body,
                headers=headers,
                deadline_s=self.cfg.timeout_s,
                max_bytes=MAX_REPLY_BYTES,
                truncate=True,  # keeps the status of a refusal whose body never ends
            )
        except (httpx.HTTPError, TimeoutError) as exc:
            if not isinstance(exc, httpx.ReadTimeout):
                self.window_of.forget()
            raise ProviderError(model_errors.transport_error(exc, self.cfg)) from None
        if resp.is_success:
            if resp.extensions.get(INCOMPLETE):
                late = httpx.ReadTimeout("incomplete")
                raise ProviderError(model_errors.transport_error(late, self.cfg))
            if len(resp.content) >= MAX_REPLY_BYTES:
                raise ProviderError(
                    f"the answer is larger than {MAX_REPLY_BYTES // 1024 // 1024} MiB; "
                    "check `url`, it normally ends with /v1"
                )
        return resp

    async def _post(
        self, url: str, body: dict[str, Any], headers: dict[str, str]
    ) -> httpx.Response:
        """One request, sent once more after a wait when the server is busy. A stop of the
        program cancels the wait."""
        resp = await self._send(url, body, headers)
        if resp.status_code not in BUSY or b"insufficient_quota" in resp.content:
            return resp  # a used-up quota does not come back by waiting
        wait = parse_retry_after(resp.headers.get("retry-after"))
        await self.sleep(BUSY_WAIT_S if wait is None else min(wait, MAX_BUSY_WAIT_S))
        return await self._send(url, body, headers)

    def _error(self, resp: httpx.Response, key: str | None, nowhere: int = 0) -> ProviderError:
        """`nowhere`: the status with which /responses said that it is not there."""
        words, codes = model_errors.read(resp.content)
        status = resp.status_code
        said = model_errors.clean(words, self.redact, self.cfg, key)
        low = f"{words} {codes}".lower()
        if model_errors.context_error(status, low):
            if named := model_errors.context_limit(low):
                self.window_of.learn(named, "refusal")
            return TooLong(
                model_errors.message(
                    f"the evidence does not fit into the model (HTTP {status})",
                    said,
                    "give the model a larger context or lower `max_tokens`",
                )
            )
        if model_errors.output_limit_error(low):
            advice = "lower `max_tokens`"
        elif nowhere and model_errors.names_responses(status, low):
            advice = f"/responses then answered HTTP {nowhere}; check `url` and `model`"
        else:
            advice = model_errors.hint(status, words, codes, self.cfg)
        return ProviderError(model_errors.message(f"HTTP {status}", said, advice))

    def _refused(
        self,
        resp: httpx.Response,
        conv: Conversation,
        body: dict[str, Any],
        changed: set[str],
        may_change: bool,
        nowhere: int,
    ) -> str | None:
        """What to leave out after this refusal, or None when leaving out cannot help.
        "api": the whole interface. `may_change`: no tool was called yet in this run.
        `nowhere`: not 0 when /responses was tried and is not there."""
        words, codes = model_errors.read(resp.content)
        # The model's name is no part of the refusal ("model 'tool-llm' not found").
        name = rf"(?<![\w-]){re.escape(self.model.lower())}(?![\w-])"
        low = re.sub(name, " ", f"{words} {codes}".lower())
        status = resp.status_code
        # First of all: nothing of the request is at fault, so nothing is left out.
        if (
            conv.api == "chat"
            and self.cfg.api == "auto"
            and not nowhere
            and model_errors.names_responses(status, low)
        ):
            return "api" if may_change else None
        if model_errors.context_error(status, low) or model_errors.output_limit_error(low):
            return None
        if not (
            status in (400, 422)
            # LiteLLM, and llama.cpp without --jinja
            or (status == 500 and ("does not support parameters" in low or "--jinja" in low))
            or (status == 404 and "support tool" in low)  # OpenRouter
        ):
            return None
        parts = conv.parts(body)
        present = {feature: sent for feature, _, sent in parts}
        present["tools"] = present["tools"] and may_change
        named = False
        for feature, pattern, _ in parts:
            found = pattern.search(low) is not None
            named = named or found
            if found and present[feature] and feature not in changed:
                return feature
        if named or status not in (400, 422):
            return None
        # Nothing we know is named: first the tools, then the JSON mode.
        for feature in ("tools", "response_format"):
            if present[feature] and feature not in changed:
                return feature
        return None

    @staticmethod
    def _no_room(resp: httpx.Response) -> bool:
        """Is `max_tokens`, with the prompt or alone, more than the model can take?"""
        low = " ".join(model_errors.read(resp.content)).lower()
        return model_errors.context_error(resp.status_code, low) or model_errors.output_limit_error(
            low
        )

    def _remember(self, api: str, changed: set[str], off: set[str]) -> None:
        """Called when a request without the `changed` parts was accepted."""
        for feature in sorted(changed):
            if feature in off:
                self._left_out[api, feature] = self.clock()
                log.info("model server %s: left out %s for 24 h", self.model, feature)
            else:  # back to `max_tokens`
                self._left_out.pop((api, feature), None)

    async def complete(
        self,
        system: str,
        messages: list[dict[str, str]],
        *,
        json_output: bool,
        tools: ToolSession | None = None,
        again: Again | None = None,
    ) -> Completion:
        used = _Used()
        try:
            return await self._complete(
                system,
                messages,
                used,
                json_output=json_output,
                tools=tools,
                again=again,
            )
        except ProviderError as exc:
            exc.tokens, exc.kinds = used.tokens, dict(used.kinds) or None
            raise

    async def _complete(
        self,
        system: str,
        messages: list[dict[str, str]],
        used: _Used,
        *,
        json_output: bool,
        tools: ToolSession | None,
        again: Again | None,
    ) -> Completion:
        key = _read_key(self.cfg)
        headers = self._headers(key)
        window = await self.window_of.get(headers)
        if again and again.guess:
            window = again.guess
        first = True
        now = self.clock()
        self._left_out = {f: t for f, t in self._left_out.items() if now - t < FORGET_S}
        api = self.cfg.api
        if api == "auto":
            api = "responses" if ("chat", "api") in self._left_out else "chat"
        conv = SHAPES[api](system, messages)
        off = {f for a, f in self._left_out if a == conv.api}
        # The refusal that sent us to /responses, and what it was about, until that answered.
        sent_on: tuple[httpx.Response, Conversation, dict[str, Any], set[str], set[str]] | None
        sent_on = None
        nowhere = 0  # the status of a /responses that is not there
        changed: set[str] = set()  # left out in this call, not yet proven to be the cause
        changes = 0
        limit = window.answer(self.cfg.max_tokens)
        doubled = just_doubled = False
        if again and again.answer:
            limit, doubled, just_doubled = again.answer, True, True
        rounds = (tools.max_calls if tools else 0) + MAX_ROUNDS_EXTRA
        while rounds > 0:
            specs = tools.specs() if tools is not None and "tools" not in off else []
            use_tools = bool(specs)
            exhausted = tools is not None and tools.exhausted
            body = conv.body(self.model, limit, off, specs, exhausted, json_output)
            tools_chars = len(json.dumps(body["tools"])) if use_tools else 0
            if conv.grown:  # results of tools have been added
                # The same estimates as the room for the evidence (diagnosis.py).
                fixed = len(system) / PROSE_CHARS + tools_chars / TOOL_CHARS + SPARE_TOKENS
                answer = window.reserve(self.cfg.max_tokens) if window.assumed else limit
                room = window.size - answer - fixed
                conv.trim(max(0, int(room * LOG_CHARS)))
            resp = await self._post(self.url + conv.path, body, headers)
            if not resp.is_success:
                if sent_on is not None and resp.status_code in (404, 405):
                    # A proxy, for example, that only passes on the words of OpenAI. Then the
                    # refusal is one like any other: without the tools there is an answer.
                    nowhere = resp.status_code
                    log.warning(
                        "the model server at %s asks for /responses, which it does not have "
                        "(HTTP %s): the AI answers without its tools",
                        model_errors.host_port(httpx.URL(self.url)),
                        nowhere,
                    )
                    resp, conv, body, off, changed = sent_on
                    sent_on = None
                elif conv.api == "responses" and resp.status_code in (404, 405):
                    self._left_out.pop(("chat", "api"), None)  # gone: ask chat again
                may_change = not (tools and tools.calls)
                feature = self._refused(resp, conv, body, changed, may_change, nowhere)
                if feature == "api":
                    sent_on = (resp, conv, body, off, changed)
                    just_doubled = False  # this interface has not refused a limit yet
                    conv = SHAPES["responses"](system, messages)
                    off = {f for a, f in self._left_out if a == conv.api}
                    changed = set()
                    continue
                # Most likely twice the limit is more than the model allows.
                if just_doubled and resp.status_code in (400, 422):
                    raise self._cut_off(limit // 2, refused=True)
                if limit > SHORT_ANSWER and self._no_room(resp):
                    limit = SHORT_ANSWER
                    continue
                if feature is None or changes >= MAX_CHANGES:
                    raise self._error(resp, key, nowhere)
                changes += 1
                changed.add(feature)
                off ^= {feature}
                continue
            self._remember(conv.api, changed, off)
            changed = set()
            just_doubled = False
            try:
                # No NaN or Infinity: they could not be sent back with the tool calls.
                data = json.loads(resp.content, parse_constant=lambda _: None)
            except (ValueError, RecursionError):
                raise ProviderError(
                    "the answer of the server is not JSON; check `url`, it normally ends with /v1"
                ) from None
            usage = data.get("usage") if isinstance(data, dict) else None
            used.add(usage)
            try:
                reply = conv.read(data)
            except NoAnswer as exc:
                words = model_errors.clean(exc.words, self.redact, self.cfg, key)
                raise ProviderError(model_errors.message(exc.what, words, exc.advice)) from None
            except (KeyError, IndexError, TypeError, AttributeError):
                if isinstance(data, dict) and data.get("error"):
                    words, _ = model_errors.read(resp.content)
                    raise ProviderError(
                        model_errors.message(
                            "the server answered with an error",
                            model_errors.clean(words, self.redact, self.cfg, key),
                            "look at the log of the model server",
                        )
                    ) from None
                raise ProviderError(
                    "unexpected response shape; check `url`, it normally ends with /v1"
                ) from None
            if sent_on is not None:
                sent_on = None
                self._left_out["chat", "api"] = self.clock()
                log.info("model server %s: uses /responses for 24 h", self.model)
            text, calls, cut = reply.text, reply.calls, reply.cut
            sent = conv.size() + tools_chars
            if first:
                first = False
                counted = _counted(usage)
                if again and again.guess:
                    if not self._confirms(counted, sent, again.guess) and again.has_first:
                        return used.completion("", keep_first=True)
                elif conv.checks_cut and not (again and again.answer):
                    was_cut, guess = await self._cut(counted, sent, window, headers)
                    if was_cut:
                        usable = not calls and not cut
                        raise TextCut(
                            "the model server cut the evidence without saying so; "
                            f"{self.window_of.way_out()}",
                            used.completion(text) if usable else None,
                            guess,
                        )
            if cut:
                visible = _without_thinking(text)
                if json_output and _complete_json(visible):
                    return used.completion(text)
                if not json_output and visible and not calls:
                    note = f"(The answer was cut off at max_tokens ({limit}).)"
                    return used.completion(f"{visible}\n\n{note}")
                if doubled:
                    raise self._cut_off(limit, small=limit // 2 < self.cfg.max_tokens)
                prompt = sent // LOG_CHARS + SPARE_TOKENS
                if not window.assumed and not conv.grown:
                    if prompt + limit * 2 > window.size:
                        small = limit < self.cfg.max_tokens
                        message = str(self._cut_off(limit, small=small))
                        raise NeedsRoom(message, limit * 2, used.tokens)
                doubled = just_doubled = True
                limit *= 2
                continue
            if not calls or not use_tools or tools is None:
                return used.completion(text)
            rounds -= 1
            results = []
            for call in calls:
                if call.arguments is None:
                    result = "error: arguments must be a JSON object"
                else:
                    result, _ok = await tools.call(call.name, call.arguments)
                results.append(result)
            conv.add(results)
        raise ProviderError("model kept calling tools without answering")

    @staticmethod
    def _cut_off(limit: int, refused: bool = False, small: bool = False) -> ProviderError:
        # `small`: the window, not `max_tokens`, set the limit.
        larger = refused or small
        advice = "give the model a larger context" if larger else "raise `max_tokens`"
        return ProviderError(
            f"the answer was cut off at max_tokens ({limit}); "
            f"{advice} or take a model that thinks less"
        )


def _transport_library() -> Any:
    """The HTTP library under the Anthropic SDK: `httpx2` since its 1.0, `httpx` before."""
    try:
        import httpx2

        return httpx2
    except ImportError:
        return httpx


class _Cap:
    """Ends the body of a response after MAX_STREAM_BYTES: a server that never stops must
    not fill the memory. The status of a refusal is kept."""

    def __init__(self) -> None:
        self.hit = False

    async def hook(self, response: Any) -> None:
        inner = response.stream
        cap = self

        class Limited(_transport_library().AsyncByteStream):  # type: ignore[misc]
            async def __aiter__(self) -> Any:
                size = 0
                async for chunk in inner:
                    size += len(chunk)
                    if size > MAX_STREAM_BYTES:
                        cap.hit = True
                        return
                    yield chunk

            async def aclose(self) -> None:
                await inner.aclose()

        response.stream = Limited()


def _usage(usage: Any, kinds: dict[str, int]) -> None:
    """Adds up what one response processed. After a server-side fallback `iterations` has
    every attempt, the declined one too, which is billed."""
    for entry in getattr(usage, "iterations", None) or [usage]:
        for kind, name in (
            ("input", "input_tokens"),
            ("cache_write", "cache_creation_input_tokens"),
            ("cache_read", "cache_read_input_tokens"),
            ("output", "output_tokens"),
        ):
            kinds[kind] = _add(kinds.get(kind, 0), getattr(entry, name, None)) or 0


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, cfg: ProviderConfig, redact: Callable[[str], str] | None = None) -> None:
        self.cfg = cfg
        self.model = cfg.model or ""
        self.redact = redact or Redactor()
        self.sleep = asyncio.sleep
        # Parts of a request that the API refused for this model: "effort", "fallbacks".
        self._left_out: set[str] = set()

    def _sdk(self) -> Any:
        try:
            import anthropic
        except ImportError:
            raise ProviderError(
                "the anthropic provider needs the SDK: install monaitoring[anthropic]"
            ) from None
        return anthropic

    async def complete(
        self,
        system: str,
        messages: list[dict[str, str]],
        *,
        json_output: bool,
        tools: ToolSession | None = None,
    ) -> Completion:
        """One run. `timeout_s` limits all of it: requests, the tool calls between them and
        the one more try for a busy API. A request that timed out is never sent again."""
        anthropic = self._sdk()
        key = _read_key(self.cfg)
        cap = _Cap()
        client = anthropic.AsyncAnthropic(
            api_key=key,  # None: the SDK resolves ANTHROPIC_API_KEY / an `ant auth login` profile
            base_url=str(self.cfg.url) if self.cfg.url else None,
            timeout=self.cfg.timeout_s,
            max_retries=0,  # the SDK would send a timed-out, maybe billed, request again
            http_client=anthropic.DefaultAsyncHttpxClient(
                verify=http_trust(), event_hooks={"response": [cap.hook]}
            ),
        )
        key = key or client.api_key  # also one the SDK found itself, to strip it from errors
        # For the words of an error: the address that is really used.
        where = self.cfg.model_copy(update={"url": str(client.base_url)})
        specs = tools.specs() if tools is not None else []
        tool_defs = [
            {"name": s.name, "description": s.description, "input_schema": s.parameters}
            for s in specs
        ]
        # A write to the cache costs more than plain input, so only where something reads it
        # again: the next step of a tool run, or the next question in the chat. A diagnosis
        # in one pass has no second request.
        cached = bool(tool_defs) or not json_output
        limit = max(self.cfg.max_tokens, ANTHROPIC_MIN_TOKENS)
        effort = self.cfg.effort or ("high" if json_output else "low")
        msgs = self._start(messages, cached)
        kinds: dict[str, int] = {}
        rounds = (tools.max_calls if tools else 0) + MAX_ROUNDS_EXTRA
        deadline = asyncio.get_running_loop().time() + self.cfg.timeout_s
        heard: list[bool] = []
        try:
            async with asyncio.timeout_at(deadline):
                while rounds > 0:
                    kwargs: dict[str, Any] = {
                        "model": self.model,
                        "max_tokens": limit,
                        "system": system,
                        "messages": msgs,
                    }
                    if "effort" not in self._left_out:
                        kwargs["output_config"] = {"effort": effort}
                    if "fallbacks" not in self._left_out:
                        kwargs["betas"] = ["server-side-fallback-2026-07-01"]
                        kwargs["fallbacks"] = "default"
                    if cached:
                        kwargs["cache_control"] = CACHE  # for the part that grows
                    if tool_defs:
                        kwargs["tools"] = tool_defs
                        if tools is not None and tools.exhausted:
                            kwargs["tool_choice"] = {"type": "none"}
                    response = await self._request(
                        anthropic, client, kwargs, where, key, deadline, cap, heard
                    )
                    if isinstance(response, str):  # refused as too long, in these words
                        raise self._too_long(response, kinds)
                    _usage(response.usage, kinds)
                    text = self._text_of(response)
                    if response.stop_reason == "model_context_window_exceeded":
                        if json_output and _complete_json(text):
                            return self._done(text, kinds)
                        raise self._too_long("model_context_window_exceeded", kinds)
                    if response.stop_reason == "refusal":
                        raise ProviderError(self._declined(response))
                    if response.stop_reason == "max_tokens":
                        if json_output and _complete_json(text):
                            return self._done(text, kinds)
                        if not json_output and text:
                            note = f"(The answer was cut off at max_tokens ({limit}).)"
                            return self._done(f"{text}\n\n{note}", kinds)
                        raise ProviderError(
                            f"the answer was cut off at max_tokens ({limit}); "
                            f"raise `max_tokens` above {limit} or set a lower `effort`"
                        )
                    rounds -= 1
                    content = self._echo(response.content)
                    if response.stop_reason == "pause_turn":
                        msgs.append({"role": "assistant", "content": content})
                        continue
                    uses = [b for b in content if b.type == "tool_use"]
                    if response.stop_reason != "tool_use" or not uses or tools is None:
                        return self._done(text, kinds)
                    # Append the turn unchanged (thinking blocks included), then all results
                    # in one user message.
                    msgs.append({"role": "assistant", "content": content})
                    results = []
                    for block in uses:
                        result, ok = await tools.call(block.name, block.input)
                        results.append(
                            {
                                "type": "tool_result",
                                "tool_use_id": block.id,
                                "content": result,
                                "is_error": not ok,
                            }
                        )
                    msgs.append({"role": "user", "content": results})
        except TimeoutError:
            failed = ProviderError(self._too_slow(where, bool(heard)))
            raise self._costing(failed, kinds) from None
        except ProviderError as exc:
            raise self._costing(exc, kinds) from None
        finally:
            await client.close()
        raise self._costing(ProviderError("model kept calling tools without answering"), kinds)

    @staticmethod
    def _start(messages: list[dict[str, str]], cached: bool) -> list[dict[str, Any]]:
        """The messages of a first request. The evidence is in the first one; its mark lets
        later steps, and later questions about the same incident, read it from the cache."""
        msgs: list[dict[str, Any]] = [dict(m) for m in messages]
        if msgs:
            block: dict[str, Any] = {"type": "text", "text": msgs[0]["content"]}
            if cached:
                block["cache_control"] = CACHE
            msgs[0]["content"] = [block]
        return msgs

    @staticmethod
    def _too_long(why: str, kinds: dict[str, int]) -> TooLong:
        return TooLong(
            f"the evidence does not fit into the model ({why}); "
            "take a model with a larger context or lower `max_tool_calls`",
            sum(kinds.values()) if kinds else None,
            dict(kinds) or None,
        )

    @staticmethod
    def _costing(exc: ProviderError, kinds: dict[str, int]) -> ProviderError:
        """A failed run has cost what its answers before the failure said."""
        if kinds:
            exc.tokens, exc.kinds = sum(kinds.values()), dict(kinds)
        return exc

    @staticmethod
    def _done(text: str, kinds: dict[str, int]) -> Completion:
        return Completion(text=text, tokens=sum(kinds.values()), kinds=kinds)

    @staticmethod
    def _text_of(response: Any) -> str:
        # After a fallback in the middle of a stream the next model continues the text.
        return "".join(b.text for b in response.content if b.type == "text")

    @staticmethod
    def _echo(content: list[Any]) -> list[Any]:
        """A turn as it is sent back. Of the model that declined in the middle of it, only
        the text goes back; its tool calls and thinking are left out."""
        last = max((i for i, b in enumerate(content) if b.type == "fallback"), default=-1)
        gone = ("tool_use", "thinking", "redacted_thinking")
        return [b for i, b in enumerate(content) if i > last or b.type not in gone]

    @staticmethod
    def _declined(response: Any) -> str:
        category = getattr(getattr(response, "stop_details", None), "category", None)
        named = f" ({category})" if re.fullmatch(r"[a-z_]{1,40}", str(category or "")) else ""
        return f"model declined the request{named}; add `fallbacks` with another model"

    def _too_slow(self, where: ProviderConfig, heard: bool) -> str:
        if not heard:
            return model_errors.transport_error(TimeoutError(), where)
        return (
            f"run took longer than {self.cfg.timeout_s:g} s; "
            "raise `timeout_s` or set a lower `effort`"
        )

    async def _request(
        self,
        anthropic: Any,
        client: Any,
        kwargs: dict[str, Any],
        where: ProviderConfig,
        key: str | None,
        deadline: float,
        cap: _Cap,
        heard: list[bool],
    ) -> Any:
        """One request, streamed so that a long answer is not an idle connection that a
        router or proxy drops. A busy API gets it once more, after the wait it asks for,
        and one that does not take a part of it gets it again without that part. A string,
        with the API's words, when it says that the prompt is too long."""
        library = _transport_library()
        again = True
        while True:  # ends: each part is left out once, a busy API is asked again once
            response = None
            try:
                async with client.beta.messages.stream(**kwargs) as stream:
                    heard.append(True)
                    response = await stream.get_final_message()
            except anthropic.APIStatusError as exc:
                words, codes = self._said(exc)
                if model_errors.context_error(exc.status_code, words.lower()) or (
                    exc.status_code == 413
                ):
                    said = model_errors.clean(words, self.redact, where, key)
                    return f"HTTP {exc.status_code}: {said}" if said else f"HTTP {exc.status_code}"
                if exc.status_code == 400 and self._leave_out(words.lower(), kwargs):
                    continue
                wait = self._wait(exc) if again else None
                if wait is None or wait >= deadline - asyncio.get_running_loop().time():
                    raise self._refusal(exc, words, codes, where, key) from None
                log.info("anthropic %s: busy, asking again in %.0f s", self.model, wait)
                await self.sleep(wait)
                again = False
                continue
            except anthropic.APITimeoutError:
                raise ProviderError(self._too_slow(where, bool(heard))) from None
            except anthropic.APIConnectionError as exc:
                raise ProviderError(self._unreachable(exc, where)) from None
            except library.TimeoutException:  # in the middle of a stream it comes bare
                raise ProviderError(self._too_slow(where, bool(heard))) from None
            except library.RequestError as exc:
                raise ProviderError(self._unreachable(exc, where)) from None
            except anthropic.AnthropicError as exc:
                raise ProviderError(type(exc).__name__) from None
            except (ValueError, RuntimeError, AssertionError) as exc:
                # What the SDK raises for events it cannot put together.
                log.info("anthropic %s: unreadable answer (%s)", self.model, type(exc).__name__)
            if cap.hit:
                raise ProviderError(
                    f"the answer is larger than {MAX_STREAM_BYTES // 1024 // 1024} MiB; check `url`"
                )
            # A stream that ends early gives a message without a reason to stop.
            if response is None or response.stop_reason is None:
                raise ProviderError(
                    "the answer of the API ended early or cannot be read; "
                    "check `url` and any proxy on the way"
                )
            return response

    def _leave_out(self, words: str, kwargs: dict[str, Any]) -> bool:
        """Takes out of a refused request what the API names and this model does not take,
        and remembers it. False when there is nothing of that kind in the request."""
        if "output_config" in kwargs and re.search(r"\beffort\b|output_config", words):
            part = "effort"
            del kwargs["output_config"]
        elif "fallbacks" in kwargs and re.search(r"\bfallbacks\b", words):
            part = "fallbacks"
            del kwargs["fallbacks"], kwargs["betas"]  # the beta is only for them
        else:
            return False
        if part not in self._left_out:  # one line, also when two runs learn it at once
            self._left_out.add(part)
            if part == "effort" and self.cfg.effort:
                log.warning(
                    "anthropic %s: the model does not take `effort`, so the one in the config "
                    "is not used; remove the line",
                    self.model,
                )
            else:
                log.info("anthropic %s: the API does not take %s, left out", self.model, part)
        return True

    def _unreachable(self, exc: Exception, where: ProviderConfig) -> str:
        """The words of the `openai` provider for the same trouble with the connection."""
        cause = exc.__cause__ or exc
        if type(cause).__name__ == "ConnectError":  # of httpx2, which model_errors does not know
            exc = httpx.ConnectError(str(cause))
            exc.__cause__ = cause
        text = model_errors.transport_error(exc, where)
        # There is no model server of the user's own to look at.
        host = httpx.URL(str(where.url)).host
        for theirs in ("is the model server running?", "look at the log of the model server"):
            text = text.replace(theirs, f"check `url` and that {host} can be reached")
        return text

    @staticmethod
    def _said(exc: Any) -> tuple[str, str]:
        body = exc.body
        raw = body if isinstance(body, str) else json.dumps(body, default=str)
        return model_errors.read(raw.encode()) if body is not None else ("", "")

    @staticmethod
    def _wait(exc: Any) -> float | None:
        """Seconds before the one more try; None when trying again cannot help."""
        headers = exc.response.headers
        busy = exc.status_code in ANTHROPIC_BUSY or (
            exc.status_code == 200 and getattr(exc, "type", None) in ANTHROPIC_BUSY_TYPES
        )
        if not busy or headers.get("x-should-retry") == "false":
            return None
        if getattr(exc, "error_code", None) == ANTHROPIC_SPEND_CAP:
            return None
        wait = parse_retry_after(headers.get("retry-after"))
        return float(BUSY_WAIT_S) if wait is None else wait

    def _refusal(
        self, exc: Any, words: str, codes: str, where: ProviderConfig, key: str | None
    ) -> ProviderError:
        status = exc.status_code
        said = model_errors.clean(words, self.redact, where, key)
        low = words.lower()
        kind = getattr(exc, "type", None)
        if (
            status == 402
            or "credit balance" in low
            or getattr(exc, "error_code", None) == ANTHROPIC_SPEND_CAP
        ):
            advice = "check the plan and the bill in the Claude Console"
        elif "data retention" in low:
            advice = "set `model: claude-opus-5-5`, or turn on 30-day retention"
        elif status == 401:
            advice = "check the key: `api_key_file`, `api_key_env` or the `ant auth login`"
        elif status == 403:
            advice = "check what this key may use in the Claude Console"
        elif status == 404:
            advice = "check `model` and `url`"
        elif status == 429 or kind == "rate_limit_error":
            advice = model_errors.hint(429, words, codes, where)
        elif status == 504:
            advice = "try again later, or set a lower `effort`"
        elif status >= 500 or kind in ANTHROPIC_BUSY_TYPES:
            advice = "try again later, or add `fallbacks`"
        else:
            advice = "check `model` and `effort`, and the account in the Claude Console"
        # An error inside a stream has the status of its start, 200.
        what = f"HTTP {status}" if status != 200 else "the API answered with an error"
        return ProviderError(model_errors.message(what, said, advice))


class McpSessions:
    """Tool sessions reachable over monaitoring's MCP endpoint, one random token each.

    The token exists for the length of one claude-code run and is the only way in; the
    endpoint serves nothing without it."""

    def __init__(self) -> None:
        self._by_token: dict[str, ToolSession] = {}

    def open(self, session: ToolSession) -> str:
        token = secrets.token_urlsafe(32)
        self._by_token[token] = session
        return token

    def close(self, token: str) -> None:
        self._by_token.pop(token, None)

    def get(self, token: str) -> ToolSession | None:
        for known, session in self._by_token.items():
            if secrets.compare_digest(known, token):
                return session
        return None


def _transcript(messages: list[dict[str, str]]) -> str:
    """claude -p takes one prompt; a follow-up chat is replayed as a transcript."""
    if len(messages) == 1:
        return messages[0]["content"]
    parts = []
    for m in messages:
        who = "Assistant" if m["role"] == "assistant" else "User"
        parts.append(f"## {who}\n{m['content']}")
    parts.append("## Assistant\n(answer the last user message)")
    return "\n\n".join(parts)


# Variables the CLI ranks above a /login (its authentication precedence). With config_dir
# they are dropped from the CLI's environment: an ANTHROPIC_API_KEY meant for the
# `anthropic` provider would otherwise silently bill the API instead of the subscription.
_CLI_CREDENTIAL_VARS = (
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CONFIG_DIR",
)


# Only the login is taken from the CLI's config folder, nothing else in it: a real
# ~/.claude has hooks (shell commands the CLI runs on SessionStart, UserPromptSubmit, ...),
# plugins, skills, an apiKeyHelper, a CLAUDE.md and auto-memory. Hooks would run commands
# on the host from monaitoring's process; CLAUDE.md and memory would leak into the
# diagnosis prompt. Checked against CLI 2.1.337 with a hostile folder and project:
# --restricted alone and --setting-sources "" alone each stop the hooks, CLAUDE.md and
# memory while the OAuth login is still read; both are passed, plus an explicit
# disableAllHooks and no slash commands, so one regression upstream does not undo it.
# Not --safe-mode (it also drops --mcp-config servers, i.e. monaitoring's tools) and not
# --bare (it never reads the OAuth login, so a subscription would not work).
ISOLATION_FLAGS = (
    "--restricted",
    "--setting-sources",
    "",
    "--settings",
    '{"disableAllHooks": true}',
    "--disable-slash-commands",
)


SEED_HASH_FILE = ".monaitoring-seed.sha256"

# Below the state dir: one private folder per run, for what must not be a program argument
# (every user of the machine can read those).
_RUNS_DIR = "claude-run"


def _tmp_run_prefix(state_dir: Path) -> str:
    """The name of a run's folder below the temporary folder. It holds a hash of the state
    dir, so that a start removes its own leftovers and never another monitor's files."""
    digest = hashlib.sha256(os.fsencode(state_dir.absolute())).hexdigest()[:12]
    return f"monaitoring-run-{digest}-"


def _remove_folder(folder: Path) -> None:
    try:
        shutil.rmtree(folder)
    except (FileNotFoundError, NotADirectoryError):
        pass  # nothing there
    except OSError as exc:
        log.warning(
            "claude-code: cannot remove %s (%s); if it is there, delete it by hand",
            folder,
            type(exc).__name__,
        )


def _file_state(path: Path) -> str:
    """ "readable", "unreadable" or "missing", from metadata and access() only."""
    try:
        if not path.is_file():
            return "missing"
    except OSError:
        return "unreadable"  # a folder on the way is closed to us
    return "readable" if os.access(path, os.R_OK) else "unreadable"


def _folder_problem(path: Path) -> str | None:
    """Why `config_dir` cannot be used as a folder; None also while it is not there yet."""
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{exc.strerror or type(exc).__name__}; check its rights"
    if not stat.S_ISDIR(mode):
        return "it is not a folder; move it away"
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        return "monaitoring may not read and write it; change its owner or rights"
    return None


def _usable_login(raw: bytes) -> bool:
    """Whether a credentials file holds a login that can still be refreshed. The CLI
    blanks the tokens of a login it found dead; copying that would log the service out."""
    try:
        data = json.loads(raw)
    except ValueError:
        return False
    oauth = data.get("claudeAiOauth") if isinstance(data, dict) else None
    return isinstance(oauth, dict) and bool(oauth.get("refreshToken"))


def _write_private(path: Path, data: bytes) -> None:
    """Atomic write, mode 0600, owned by this process's user: a temp file in the same
    folder, fsync, rename. A reader (the CLI) never sees half a file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".monaitoring-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


SEED_MAX_BYTES = 64 * 1024  # a login is about 0.5 KiB; anything far bigger is not one
# systemd hands credentials over under this path; they may be links into its own store.
SYSTEMD_CREDENTIALS = "/run/credentials/"


def _read_seed(seed: Path) -> bytes:
    """The seed's bytes: a regular file, not a symlink (so a link cannot point the copy at
    some other file), at most SEED_MAX_BYTES. Errors name the problem, never the contents."""

    def refuse(why: str) -> ProviderError:
        return ProviderError(f"claude-code: credentials_seed_file {why}")

    flags = os.O_RDONLY | os.O_NONBLOCK  # a pipe must not be waited for
    if not str(seed).startswith(SYSTEMD_CREDENTIALS):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(seed, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise refuse("is a symlink") from None
        raise refuse(f"cannot be read ({type(exc).__name__})") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise refuse("is not a regular file")
    with os.fdopen(fd, "rb") as f:
        if st.st_size > SEED_MAX_BYTES:
            raise refuse(f"is larger than {SEED_MAX_BYTES // 1024} KiB")
        raw = f.read(SEED_MAX_BYTES + 1)
    if len(raw) > SEED_MAX_BYTES:  # grew between fstat and read
        raise refuse(f"is larger than {SEED_MAX_BYTES // 1024} KiB")
    return raw


def seed_credentials(config_dir: Path, seed: Path) -> bool:
    """Copy the login in `seed` to `config_dir/.credentials.json` when the folder has none,
    or when the seed holds a different login than the one last copied. Returns whether it
    copied.

    Runs before every claude-code call: reading a small file is cheap, and it means a fresh
    login on the seed's side (a re-login after the two copies' shared refresh token got
    spent) reaches the service at its next run, without a restart. The copy the CLI
    refreshed itself is kept while the seed is unchanged. Only a SHA-256 of the seed is
    kept (in SEED_HASH_FILE), and the seed is never written to. Errors name the problem,
    never the contents."""
    raw = _read_seed(seed)
    digest = hashlib.sha256(raw).hexdigest()
    cred = config_dir / ".credentials.json"
    marker = config_dir / SEED_HASH_FILE
    try:
        config_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        have = cred.exists() or cred.is_symlink()
        last = marker.read_text().strip() if marker.exists() else None
    except OSError as exc:
        raise ProviderError(f"claude-code: cannot use config_dir ({type(exc).__name__})") from None
    if have and last == digest:
        return False
    if not _usable_login(raw):
        if have:
            return False  # a logged-out seed never replaces a working copy
        raise ProviderError("claude-code: credentials_seed_file holds no usable login")
    try:
        _write_private(cred, raw)
        _write_private(marker, (digest + "\n").encode())
    except OSError as exc:
        raise ProviderError(
            f"claude-code: cannot write the login to config_dir ({type(exc).__name__})"
        ) from None
    log.info("claude-code: copied the login from credentials_seed_file into config_dir")
    return True


def check_config_dir(path: Path) -> None:
    """Refuse a Claude Code config folder the CLI cannot use safely, before running it.

    The CLI refreshes a subscription login by writing a new `.credentials.json` (a rename,
    mode 0600, owned by whoever writes it), and the server rotates the refresh token on use.
    So the folder must be writable (on a read-only mount the first refresh consumes the
    refresh token without saving the new one, which logs out every user of the folder),
    and the file must belong to the user monaitoring runs as (a rewrite by another user
    would leave the owner unable to read their own login). Only metadata is read here;
    the file's contents are never opened, logged or shown."""
    try:
        if not path.is_dir():
            raise ProviderError("claude-code: config_dir is missing or not a directory")
        cred = path / ".credentials.json"
        st = cred.lstat()
    except FileNotFoundError:
        raise ProviderError(
            "claude-code: no login in config_dir (no .credentials.json); "
            "run `claude auth login` with CLAUDE_CONFIG_DIR set to it"
        ) from None
    except OSError as exc:
        raise ProviderError(f"claude-code: cannot read config_dir ({type(exc).__name__})") from None
    if stat.S_ISLNK(st.st_mode):
        raise ProviderError("claude-code: .credentials.json in config_dir is a symlink")
    if not stat.S_ISREG(st.st_mode):
        raise ProviderError("claude-code: .credentials.json in config_dir is not a file")
    if st.st_uid != os.geteuid():
        raise ProviderError(
            "claude-code: .credentials.json in config_dir belongs to another user; "
            "run monaitoring as that user or give it a login of its own"
        )
    if not os.access(cred, os.R_OK | os.W_OK) or not os.access(path, os.W_OK | os.X_OK):
        raise ProviderError(
            "claude-code: config_dir is not writable; the CLI must save refreshed logins there"
        )


def credential_source(cfg: ProviderConfig) -> str:
    """Where a provider's credentials come from, for the settings page. Never the secret."""
    if cfg.config_dir is not None:
        if cfg.credentials_seed_file is not None:
            return f"config folder {cfg.config_dir}, seeded from {cfg.credentials_seed_file}"
        return f"config folder {cfg.config_dir}"
    if cfg.api_key_file is not None:
        return "key file"
    if cfg.api_key_env is not None:
        return f"environment variable {cfg.api_key_env}"
    if cfg.provider == "claude-code":
        return "the CLI's own login"
    if cfg.provider == "anthropic":
        return "ANTHROPIC_API_KEY or an ant profile"
    return "no key"


class ClaudeCodeProvider:
    """Runs `claude -p` with no built-in tools (no shell, no file access, no web) and only
    monaitoring's read-only tools, over MCP on the local API. The prompt goes on stdin; the
    system prompt and the MCP configuration, with the run's key, go in private files.

    Credentials, in this order: `config_dir` (a Claude Code config folder with a
    subscription login, passed as CLAUDE_CONFIG_DIR); `api_key_file` / `api_key_env` holding
    an API key (sk-ant-api...) or a long-lived token from `claude setup-token`; else the
    CLI's own login for the user monaitoring runs as. `config_dir` excludes the key options
    (config.py), and with it inherited credential variables are dropped, so the folder's
    login is what the CLI uses (it would otherwise prefer ANTHROPIC_API_KEY)."""

    name = "claude-code"

    def __init__(self, cfg: ProviderConfig, server: ServerConfig, mcp: McpSessions) -> None:
        self.cfg = cfg
        self.model = cfg.model or "default"
        self.server = server
        self.mcp = mcp
        # For Settings and the startup check: no secrets, only the CLI's own messages.
        self.last_error: str | None = None
        self.cli_version: str | None = None

    def _exe(self) -> str | None:
        return shutil.which(self.cfg.command or "claude")  # None if it is not there

    async def probe(self) -> None:
        """Ask the CLI for its version (at startup), so Settings can show it."""
        exe = self._exe()
        if not exe:
            return
        try:
            proc = await asyncio.create_subprocess_exec(
                exe,
                "--version",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                cwd=self._cwd(),
            )
        except OSError:
            return
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), 15)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            return
        lines = out.decode(errors="replace").strip().splitlines()
        if proc.returncode == 0 and lines:
            self.cli_version = lines[0][:80]

    def status(self) -> dict[str, Any]:
        """What Settings and the startup warning show: is the CLI there, is the seed
        readable, is there a login copy, what failed last, and what to do about it. File
        metadata only, never contents."""
        cfg = self.cfg
        exe = self._exe()
        problems: list[str] = []
        if exe is None:
            problems.append("the `claude` CLI is not installed or not on PATH")
        seed: str | None = None
        if cfg.credentials_seed_file is not None:
            seed = _file_state(cfg.credentials_seed_file)
            if seed != "readable":
                problems.append(f"credentials_seed_file is {seed}")
        copy: str | None = None
        if cfg.config_dir is not None:
            copy = _file_state(cfg.config_dir / ".credentials.json")
            if why := _folder_problem(cfg.config_dir):
                problems.append(f"cannot use config_dir {cfg.config_dir}: {why}")
            elif copy == "missing" and seed is None:
                problems.append("config_dir has no login yet")
        return {
            "cli": exe,
            "version": self.cli_version,
            "config_dir": str(cfg.config_dir) if cfg.config_dir else None,
            "seed": seed,
            "copy": copy,
            "last_error": self.last_error,
            "problems": problems,
            "hint": self._hint(problems),
        }

    def _hint(self, problems: list[str]) -> str | None:
        cfg = self.cfg
        if self._exe() is None:
            return (
                "install Claude Code where the service runs it: the NixOS module adds "
                "pkgs.claude-code (unfree, needs allowUnfree); the container image does not "
                "bundle it, mount the binary and set `command`"
            )
        if cfg.credentials_seed_file is not None and problems:
            return (
                "check the seed: services.monaitoring.claudeCredentialsFile on NixOS, the "
                "read-only mount of your .credentials.json in a container"
            )
        err = (self.last_error or "").lower()
        login_lost = any(
            s in err for s in ("not logged in", "oauth", "expired", "authenticat", "no login")
        )
        if not (login_lost or problems):
            return None
        if cfg.credentials_seed_file is not None:
            return (
                "log in again on your machine (claude auth login); the service copies the "
                "new login at its next run. A `claude setup-token` token never expires this way"
            )
        if cfg.config_dir is not None:
            return (
                f"log in as the service user: CLAUDE_CONFIG_DIR={cfg.config_dir} claude auth "
                "login, or use a `claude setup-token` token in api_key_file"
            )
        return "run `claude setup-token` and put the token in api_key_file"

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.cfg.config_dir is not None:
            if self.cfg.credentials_seed_file is not None:
                seed_credentials(self.cfg.config_dir, self.cfg.credentials_seed_file)
            check_config_dir(self.cfg.config_dir)
            for var in _CLI_CREDENTIAL_VARS:
                env.pop(var, None)
            env["CLAUDE_CONFIG_DIR"] = str(self.cfg.config_dir)
            return env
        key = _read_key(self.cfg)
        if key:
            var = "CLAUDE_CODE_OAUTH_TOKEN" if key.startswith("sk-ant-oat") else "ANTHROPIC_API_KEY"
            env[var] = key
        return env

    async def complete(
        self,
        system: str,
        messages: list[dict[str, str]],
        *,
        json_output: bool,
        tools: ToolSession | None = None,
    ) -> Completion:
        try:
            got = await self._complete(system, messages, json_output=json_output, tools=tools)
        except ProviderError as exc:
            self.last_error = str(exc).removeprefix("claude-code: ")
            raise
        self.last_error = None
        return got

    async def _complete(
        self,
        system: str,
        messages: list[dict[str, str]],
        *,
        json_output: bool,
        tools: ToolSession | None,
    ) -> Completion:
        exe = self._exe()
        if not exe:
            raise ProviderError("claude-code: the `claude` CLI is not installed or not on PATH")
        token = self.mcp.open(tools) if tools is not None else None
        folder: Path | None = None
        try:
            config = None
            if token is not None:
                config = {
                    "mcpServers": {
                        "monaitoring": {
                            "type": "http",
                            "url": f"{self.server.local_url()}/internal/mcp",
                            "headers": {"Authorization": f"Bearer {token}"},
                        }
                    }
                }
            folder = self._run_files(system, config)
            argv = [
                exe,
                "-p",
                "--output-format",
                "json",
                "--no-session-persistence",
                "--tools",
                "",  # no built-in tools: no Bash, no file edits, no web
                "--strict-mcp-config",
                *ISOLATION_FLAGS,
                "--system-prompt-file",
                str(folder / "system.txt"),
                "--max-turns",
                str((tools.max_calls if tools else 0) + MAX_ROUNDS_EXTRA),
            ]
            if self.cfg.model:
                argv += ["--model", self.cfg.model]
            if config is not None:
                argv += ["--mcp-config", str(folder / "mcp.json")]
                argv += ["--allowedTools", "mcp__monaitoring"]
            out = await self._run(argv, _transcript(messages))
        finally:
            if token is not None:
                self.mcp.close(token)
            if folder is not None:
                _remove_folder(folder)
        try:
            data = json.loads(out)
        except ValueError:
            raise ProviderError("claude-code: output is not JSON") from None
        if not isinstance(data, dict):
            raise ProviderError("claude-code: unexpected output")
        usage = data.get("usage")
        kinds: dict[str, int] = {}
        for kind, name in (
            ("input", "input_tokens"),
            ("cache_write", "cache_creation_input_tokens"),
            ("cache_read", "cache_read_input_tokens"),
            ("output", "output_tokens"),
        ):
            count = _add(None, usage.get(name) if isinstance(usage, dict) else None)
            kinds[kind] = count or 0
        tokens = sum(kinds.values()) or None
        if data.get("is_error"):
            # A failed login reports subtype "success" with the reason in `result` (e.g.
            # "Not logged in", "OAuth session expired"): the CLI's own message, no secret.
            subtype = str(data.get("subtype") or "error")
            reason = str(data.get("result") or "") if subtype == "success" else subtype
            failed = ProviderError(f"claude-code: {(reason or 'error')[:120]}")
            failed.tokens, failed.kinds = tokens, kinds if tokens else None
            raise failed
        return Completion(
            text=str(data.get("result") or ""), tokens=tokens, kinds=kinds if tokens else None
        )

    def _run_files(self, system: str, mcp_config: dict[str, Any] | None) -> Path:
        """A new folder (0700) with `system.txt` and `mcp.json` (0600 from the start), below
        the state dir, else below the temporary folder. Not in `claude-cwd`: the CLI looks
        for project files there. The caller removes it."""
        files = {"system.txt": system}
        if mcp_config is not None:
            files["mcp.json"] = json.dumps(mcp_config)
        # Absolute: the CLI runs in another working directory.
        state_dir = self.server.state_dir.absolute()
        why = ""
        for in_state_dir in (True, False):
            folder: Path | None = None
            try:
                if in_state_dir:
                    (state_dir / _RUNS_DIR).mkdir(mode=0o700, exist_ok=True)
                    folder = Path(tempfile.mkdtemp(dir=state_dir / _RUNS_DIR))
                else:
                    folder = Path(tempfile.mkdtemp(prefix=_tmp_run_prefix(state_dir)))
                for name, text in files.items():
                    fd = os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as f:
                        f.write(text.encode(errors="replace"))
                return folder
            except OSError as exc:
                why = exc.strerror or type(exc).__name__
                if folder is not None:
                    _remove_folder(folder)
        raise ProviderError(
            f"claude-code: cannot write the files for the run ({why}); check the free space "
            "and the rights of server.state_dir and of the temporary folder"
        )

    @staticmethod
    def remove_leftovers(state_dir: Path) -> None:
        """Remove the files of runs that a killed monitor left behind. Only at the start of
        the program: later they may belong to a run of the other tier."""
        _remove_folder(state_dir.absolute() / _RUNS_DIR)
        prefix = _tmp_run_prefix(state_dir)
        try:
            tmp = tempfile.gettempdir()
        except FileNotFoundError:  # our container with Docker has none, so nothing is in it
            return
        try:
            with os.scandir(tmp) as entries:
                for entry in entries:
                    if (
                        entry.name.startswith(prefix)
                        and entry.is_dir(follow_symlinks=False)
                        and entry.stat(follow_symlinks=False).st_uid == os.geteuid()
                    ):
                        _remove_folder(Path(entry.path))
        except OSError as exc:
            log.warning("claude-code: cannot look for old files (%s)", type(exc).__name__)

    def _cwd(self) -> str:
        """An empty working directory of its own, so the CLI finds no project `.claude/`
        or CLAUDE.md where it starts (it also walks up to /, which the flags cover). Stable,
        so a shared config folder does not collect one project entry per run."""
        if self.server.state_dir.is_dir():
            cwd = self.server.state_dir / "claude-cwd"
            try:
                cwd.mkdir(mode=0o700, exist_ok=True)
                return str(cwd)
            except OSError:
                pass
        return tempfile.gettempdir()

    async def _run(self, argv: list[str], prompt: str) -> str:
        cwd = self._cwd()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._env(),
                cwd=cwd,
                # A process group of its own: a wrapper script's children end with it.
                start_new_session=True,
            )
        except OSError as exc:
            raise ProviderError(f"claude-code: cannot start ({type(exc).__name__})") from None
        try:
            out, err = await asyncio.wait_for(proc.communicate(prompt.encode()), self.cfg.timeout_s)
        except BaseException as exc:  # also a cancelled run: it must not go on by itself
            with suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)  # before anything is awaited
            await reap_killed(proc, "claude")
            if isinstance(exc, TimeoutError):
                raise ProviderError("claude-code: timed out") from None
            raise
        if proc.returncode != 0 and not out.strip():
            log.warning("claude-code exited %s: %s", proc.returncode, err.decode()[-300:])
            raise ProviderError(f"claude-code: exit status {proc.returncode}")
        return out.decode(errors="replace")


def build_provider(
    cfg: ProviderConfig,
    client: httpx.AsyncClient,
    *,
    server: ServerConfig | None = None,
    mcp: McpSessions | None = None,
    redact: Callable[[str], str] | None = None,
) -> Provider:
    if cfg.provider == "anthropic":
        return AnthropicProvider(cfg, redact)
    if cfg.provider == "claude-code":
        return ClaudeCodeProvider(cfg, server or ServerConfig(), mcp or McpSessions())
    return OpenAIProvider(cfg, client, redact)
