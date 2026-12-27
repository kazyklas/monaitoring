"""The `openai` provider against servers that refuse, are busy, cut answers off or are not
there at all (issue #66). Error texts are copied from the servers; each says from where."""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from monaitoring.config import Config, ModelConfig
from monaitoring.context_window import ContextWindow, Window
from monaitoring.diagnosis import Diagnoser
from monaitoring.engine import Engine
from monaitoring.evidence import Fitted, fit
from monaitoring.models import DiagnosisRecord, Severity, Signal, SignalStatus, utcnow
from monaitoring.providers import Completion, OpenAIProvider, ProviderError
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.tools import ToolSession

from .helpers import tool_reply, toolbox

MESSAGES = [{"role": "user", "content": "q"}]
Handler = Callable[[list[dict[str, Any]]], httpx.Response]

# Texts of real servers.
# OpenAI, answer for reasoning models to the deprecated field (as reported by many users;
# the reference of the API marks `max_tokens` deprecated).
OPENAI_MAX_TOKENS = (
    "Unsupported parameter: 'max_tokens' is not supported with this model. "
    "Use 'max_completion_tokens' instead."
)
# OpenAI, reasoning models.
OPENAI_TEMPERATURE = (
    "Unsupported value: 'temperature' does not support 0.2 with this model. "
    "Only the default (1) value is supported."
)
# OpenAI, gpt-5.4 and later (community.openai.com, several bug trackers).
OPENAI_TOOLS = (
    "Function tools with reasoning_effort are not supported for gpt-5.4 in "
    "/v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort "
    "to 'none'."
)
# LiteLLM, litellm/utils.py, UnsupportedParamsError.
LITELLM_PARAMS = (
    "litellm.UnsupportedParamsError: openai does not support parameters: ['temperature'], "
    "for model=m. To drop these, set `litellm.drop_params=True`."
)
# LM Studio (lmstudio-bug-tracker reports), {"error": "..."}.
LMSTUDIO_FORMAT = "'response_format.type' must be 'json_schema' or 'text'"
# Ollama, server/images.py errCapabilities + errCapabilityTools.
OLLAMA_TOOLS = "registry.ollama.ai/library/m:latest does not support tools"
# llama.cpp, tools/server/server-common.cpp.
LLAMACPP_TOOLS = "tools param requires --jinja flag"
# vLLM, vllm/renderers/online_renderer.py.
VLLM_TOOLS = (
    '"auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set'
)
TOO_LONG = [
    # llama.cpp, tools/server/server-context.cpp
    "request (9000 tokens) exceeds the available context size (8192 tokens), try increasing it",
    "input (9000 tokens) is larger than the max context size (8192 tokens). skipping",
    # Ollama, server/routes.go
    "the input length exceeds the context length",
    # vLLM, vllm/renderers/params.py
    "This model's maximum context length is 8192 tokens. However, your prompt contains 9000 "
    "input tokens, which exceeds this limit even without any output tokens.",
    # OpenAI / vLLM: names max_tokens too
    "'max_tokens' or 'max_completion_tokens' is too large: 4000. This model's maximum context "
    "length is 8192 tokens and your request has 5000 input tokens (4000 > 8192 - 5000).",
    # LM Studio
    "The number of tokens to keep from the initial prompt is greater than the context length.",
    # LiteLLM, litellm/exceptions.py
    "litellm.ContextWindowExceededError: prompt is too long",
]
# Ollama, server/routes.go.
OLLAMA_NO_MODEL = "model 'qwen4' not found"
# vLLM, vllm/entrypoints/serve/engine/serving.py.
VLLM_NO_MODEL = "The model `qwen4` does not exist."


class Spec:
    name, description = "unit_logs", "d"
    parameters: dict[str, Any] = {"type": "object", "properties": {}}


class Tools(ToolSession):
    def __init__(self) -> None:
        self.max_calls, self.calls = 3, []

    def specs(self) -> list[Any]:
        return [Spec]

    @property
    def exhausted(self) -> bool:
        return False


def ok(content: str | None = "{}", finish: str = "stop") -> httpx.Response:
    choice = {"message": {"content": content}, "finish_reason": finish}
    return httpx.Response(200, json={"choices": [choice], "usage": {"total_tokens": 1}})


def refuse(status: int, text: str, **extra: Any) -> httpx.Response:
    """The shape of OpenAI, vLLM, llama.cpp and Ollama's /v1."""
    return httpx.Response(status, json={"error": {"message": text, **extra}})


class Server:
    def __init__(self, handler: Handler, redact: Callable[[str], str] | None = None, **cfg: Any):
        self.sent: list[dict[str, Any]] = []
        self.headers: list[httpx.Headers] = []
        self.waits: list[float] = []
        self.now = 0.0

        def handle(request: httpx.Request) -> httpx.Response:
            self.sent.append(json.loads(request.content))
            self.headers.append(request.headers)
            return handler(self.sent)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
        config = ModelConfig(**({"model": "qwen4", "context_tokens": 100_000} | cfg))
        self.provider = OpenAIProvider(config, client, redact=redact)
        self.provider.clock = lambda: self.now

        async def sleep(seconds: float) -> None:
            self.waits.append(seconds)

        self.provider.sleep = sleep

    async def ask(self, *, json_output: bool = True, tools: bool = True) -> Completion:
        return await self.provider.complete(
            "s", MESSAGES, json_output=json_output, tools=Tools() if tools else None
        )

    async def error(self, **kwargs: Any) -> str:
        with pytest.raises(ProviderError) as err:
            await self.ask(**kwargs)
        return str(err.value)


def once(response: httpx.Response) -> Handler:
    return lambda sent: response if len(sent) == 1 else ok()


def when(key: str, response: httpx.Response) -> Handler:
    return lambda sent: response if key in sent[-1] else ok()


# -- what is left out ----------------------------------------------------------------------


async def test_max_completion_tokens_from_the_second_request_on() -> None:
    server = Server(when("max_tokens", refuse(400, OPENAI_MAX_TOKENS)))
    assert (await server.ask()).text == "{}"
    assert server.sent[-1]["max_completion_tokens"] == 4000
    assert "max_tokens" not in server.sent[-1] and "tools" in server.sent[-1]
    await server.ask()
    assert len(server.sent) == 3 and "max_completion_tokens" in server.sent[-1]


async def test_and_back_to_max_tokens_after_a_server_change() -> None:
    old = [False]

    def handler(sent: list[dict[str, Any]]) -> httpx.Response:
        bad = "max_completion_tokens" if old[0] else "max_tokens"
        return refuse(400, f"Unsupported parameter: '{bad}'") if bad in sent[-1] else ok()

    server = Server(handler)
    await server.ask()
    old[0] = True
    await server.ask()
    await server.ask()
    assert "max_tokens" in server.sent[-1] and len(server.sent) == 5


@pytest.mark.parametrize(
    ("status", "text", "left_out"),
    [
        (400, OPENAI_TEMPERATURE, "temperature"),
        (500, LITELLM_PARAMS, "temperature"),
        (400, OLLAMA_TOOLS, "tools"),
        (400, LLAMACPP_TOOLS, "tools"),
        (500, LLAMACPP_TOOLS, "tools"),
        (400, VLLM_TOOLS, "tools"),
    ],
)
async def test_the_text_decides_what_is_left_out(status: int, text: str, left_out: str) -> None:
    server = Server(when(left_out, refuse(status, text)))
    assert (await server.ask()).text == "{}"
    assert len(server.sent) == 2 and left_out not in server.sent[-1]
    if left_out != "tools":
        assert "tools" in server.sent[-1]
    await server.ask()
    assert len(server.sent) == 3 and left_out not in server.sent[-1]


async def test_only_json_mode_is_left_out() -> None:
    server = Server(when("response_format", httpx.Response(400, json={"error": LMSTUDIO_FORMAT})))
    await server.ask(tools=False)
    await server.ask(tools=False)
    assert len(server.sent) == 3 and "response_format" not in server.sent[-1]
    assert "temperature" in server.sent[-1]


async def test_a_feature_is_tried_again_after_24_hours() -> None:
    server = Server(when("tools", refuse(400, OLLAMA_TOOLS)))
    await server.ask()
    server.now = 24 * 3600 - 1
    await server.ask()
    assert len(server.sent) == 3
    server.now = 24 * 3600 + 1
    await server.ask()
    assert len(server.sent) == 5 and "tools" in server.sent[3]


async def test_nothing_is_remembered_when_the_request_still_fails() -> None:
    server = Server(lambda sent: refuse(400, "something else") if len(sent) <= 3 else ok())
    assert "something else" in await server.error()
    assert len(server.sent) == 3
    await server.ask()
    assert "tools" in server.sent[-1] and "max_tokens" in server.sent[-1]


async def test_requests_are_limited() -> None:
    everything = "max_tokens max_completion_tokens temperature response_format tools"
    server = Server(lambda sent: refuse(400, everything))
    await server.error()
    assert len(server.sent) <= 6


@pytest.mark.parametrize("text", TOO_LONG)
async def test_a_too_long_prompt_drops_nothing(text: str) -> None:
    server = Server(lambda sent: refuse(400, text) if len(sent) <= 2 else ok())
    error = await server.error()
    assert error.startswith("the evidence does not fit into the model (HTTP 400): ")
    assert "max_tokens" in error.rsplit("; ", 1)[-1]
    # Only the length of the answer is tried once more.
    assert [body.pop("max_tokens") for body in server.sent] == [4000, 1500]
    assert server.sent[0] == server.sent[1]
    await server.ask()
    # A window that the refusal named is learned: the answer gets a third of it.
    room = 8192 // 3 if "8192" in text else 4000
    assert "tools" in server.sent[-1] and server.sent[-1]["max_tokens"] == room


async def test_a_small_model_has_room_for_a_short_answer_only() -> None:
    # vLLM and OpenAI take `max_tokens` out of the context.
    room = 3192

    def handler(sent: list[dict[str, Any]]) -> httpx.Response:
        asked = sent[-1]["max_tokens"]
        return refuse(400, TOO_LONG[4]) if asked > room else ok(content, finish)

    content, finish = "{}", "stop"
    server = Server(handler)
    assert (await server.ask()).text == "{}"
    assert [body["max_tokens"] for body in server.sent] == [4000, 1500]
    content, finish = '{"summary": "half', "length"
    assert "max_tokens (3000)" in await server.error()
    room = 2000
    assert "max_tokens (1500); give the model a larger context" in await server.error()
    server = Server(handler, max_tokens=1000)
    content, finish = "{}", "stop"
    room = 500
    assert "does not fit" in await server.error() and len(server.sent) == 1


@pytest.mark.parametrize(
    "text",
    [
        # OpenAI
        "max_tokens is too large: 8000. This model supports at most 4096 completion tokens.",
        # vLLM, vllm/renderers/params.py
        "max_tokens=8000 cannot be greater than max_model_len=4096. Please request fewer "
        "output tokens.",
    ],
)
async def test_a_limit_above_what_the_model_allows(text: str) -> None:
    server = Server(lambda sent: refuse(400, text))
    assert (await server.error()).endswith("; lower `max_tokens`")
    assert [body["max_tokens"] for body in server.sent] == [4000, 1500]


# -- answers that were cut off -------------------------------------------------------------


async def test_a_cut_off_answer_with_complete_json_is_taken() -> None:
    server = Server(lambda sent: ok('<think>{</think>{"summary": "x"} and th', "length"))
    assert '"summary"' in (await server.ask()).text
    assert len(server.sent) == 1


async def test_a_cut_off_answer_is_asked_again_with_twice_the_limit() -> None:
    server = Server(lambda sent: ok('{"a": {"b": 1}, "c', "length") if len(sent) == 1 else ok())
    assert await server.ask() == Completion("{}", 2)
    assert [s["max_tokens"] for s in server.sent] == [4000, 8000]
    await server.ask()
    assert server.sent[-1]["max_tokens"] == 4000


@pytest.mark.parametrize("content", ['{"a": {"b": 1}, "c', "", None, "<think>thinking {}"])
async def test_an_answer_cut_off_twice(content: str | None) -> None:
    server = Server(lambda sent: ok(content, "length"))
    error = await server.error()
    assert error.startswith("the answer was cut off at max_tokens (8000); ")
    assert len(server.sent) == 2


async def test_twice_the_limit_is_refused() -> None:
    server = Server(
        lambda sent: ok("", "length") if len(sent) == 1 else refuse(400, "max_tokens is too large")
    )
    assert (await server.error()).startswith("the answer was cut off at max_tokens (4000); ")


async def test_the_chat_shows_a_cut_off_answer() -> None:
    server = Server(lambda sent: ok("The disk is", "length"))
    text = (await server.ask(json_output=False)).text
    assert text == "The disk is\n\n(The answer was cut off at max_tokens (4000).)"
    assert len(server.sent) == 1


async def test_the_chat_tries_again_when_the_model_only_thought() -> None:
    server = Server(lambda sent: ok("", "length"))
    assert "(8000)" in await server.error(json_output=False)


# -- busy servers --------------------------------------------------------------------------


@pytest.mark.parametrize("status", [429, 502, 503, 504])
async def test_a_busy_server_is_asked_once_more(status: int) -> None:
    # llama.cpp, tools/server/server-http.cpp: 503 "Loading model".
    server = Server(once(refuse(status, "Loading model")))
    assert (await server.ask()).text == "{}"
    assert server.waits == [5]


@pytest.mark.parametrize(
    ("header", "wait"),
    [("2", 2), ("3600", 20), ("Wed, 21 Oct 2015 07:28:00 GMT", 0), ("nan", 5), ("inf", 5)],
)
async def test_retry_after(header: str, wait: float) -> None:
    server = Server(once(httpx.Response(429, headers={"Retry-After": header})))
    await server.ask()
    assert server.waits == [wait]


async def test_a_server_that_stays_busy() -> None:
    server = Server(lambda sent: refuse(503, "Loading model"))
    error = await server.error()
    assert error.startswith("HTTP 503: Loading model; ") and len(server.sent) == 2
    assert "tools" in server.sent[-1]


async def test_a_used_up_quota_is_not_waited_for() -> None:
    # OpenAI, error codes guide: `error.type` is `insufficient_quota`.
    text = "You exceeded your current quota, please check your plan and billing details."
    server = Server(lambda sent: refuse(429, text, type="insufficient_quota"))
    error = await server.error()
    assert server.waits == [] and len(server.sent) == 1
    assert error.endswith("check the plan and the bill at the provider")


async def test_a_stop_during_the_wait_ends_at_once() -> None:
    server = Server(lambda sent: httpx.Response(503, headers={"Retry-After": "20"}))
    waiting = asyncio.Event()

    async def sleep(seconds: float) -> None:
        waiting.set()
        await asyncio.sleep(seconds)

    server.provider.sleep = sleep
    task = asyncio.create_task(server.ask())
    await asyncio.wait_for(waiting.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)


# -- what the error says -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("response", "cfg", "expected"),
    [
        (
            refuse(404, OLLAMA_NO_MODEL),
            {},
            "HTTP 404: model 'qwen4' not found; run `ollama pull qwen4` where Ollama runs",
        ),
        (
            refuse(404, VLLM_NO_MODEL),
            {"url": "http://llm.test:8000/v1"},
            "HTTP 404: The model `qwen4` does not exist; check `model`",
        ),
        (
            httpx.Response(404, text="404 page not found"),
            {},
            "HTTP 404: 404 page not found; check `url`, it normally ends with /v1",
        ),
        (
            # FastAPI's own 404
            httpx.Response(404, json={"detail": "Not Found"}),
            {},
            "HTTP 404: Not Found; check `url`, it normally ends with /v1",
        ),
        (
            # llama.cpp, server-http.cpp
            refuse(401, "Invalid API Key"),
            {},
            "HTTP 401: Invalid API Key; check `api_key_file`",
        ),
        (httpx.Response(403), {}, "HTTP 403; check `api_key_file`"),
        (
            httpx.Response(500, text="<html><body>proxy error</body></html>"),
            {},
            "HTTP 500; look at the log of the model server",
        ),
    ],
)
async def test_error_texts(response: httpx.Response, cfg: dict[str, Any], expected: str) -> None:
    server = Server(lambda sent: response, **cfg)
    assert await server.error() == expected
    # The diagnoser redacts it once more: the hint must survive that.
    assert Redactor.from_config(Config())(expected) == expected


async def test_a_list_of_details() -> None:
    detail = [{"loc": ["body", "temperature"], "msg": "Extra inputs are not permitted"}]
    server = Server(when("temperature", httpx.Response(422, json={"detail": detail})))
    await server.ask()
    assert "temperature" not in server.sent[-1] and "tools" in server.sent[-1]


async def test_no_key_and_no_address_in_an_error(tmp_path: Any) -> None:
    key = tmp_path / "key"
    key.write_text("k" * 20)
    text = (
        f"bad key {'k' * 20} at http://llm.example.org:8000/v1/chat/completions "
        "(llm.example.org:8000, llm.example.org) password=hunter2222 myvalue123\nsee "
        "https://docs.test/x " + "word " * 100
    )
    server = Server(
        lambda sent: refuse(401, text),
        redact=Redactor([("NAME", "myvalue123")]),
        url="http://user:" + "p" * 12 + "@llm.example.org:8000/v1",
        api_key_file=key,
    )
    error = await server.error()
    for secret in ("k" * 20, "llm.example.org", "pppp", "hunter2222", "myvalue123", "https:"):
        assert secret not in error
    assert "«redacted:NAME»" in error and "\n" not in error
    reason = error.removeprefix("HTTP 401: ").rsplit("; ", 1)[0]
    assert len(reason) <= 200 and reason.endswith("word…")


async def test_redacted_before_it_is_cut() -> None:
    server = Server(
        lambda sent: refuse(500, "x" * 190 + " myvalue1234567890"),
        redact=Redactor([("N", "myvalue1234567890")]),
    )
    assert "myval" not in await server.error()


@pytest.mark.parametrize("usage", [None, [], "3", {"total_tokens": "3"}, {"total_tokens": 1e300}])
async def test_a_strange_token_count_does_not_lose_the_answer(usage: Any) -> None:
    choice = {"message": {"content": [{"type": "text", "text": "{"}, {"text": "}"}, 5]}}
    server = Server(lambda sent: httpx.Response(200, json={"choices": [choice], "usage": usage}))
    assert await server.ask() == Completion("{}", None)


@pytest.mark.parametrize(
    "calls", [[5], ["x"], 5, [{}], [{"function": None}], [{"function": ["unit_logs"]}], {"a": 1}]
)
async def test_a_strange_tool_call_is_an_error_with_a_text(calls: Any) -> None:
    message = {"content": None, "tool_calls": calls}
    server = Server(lambda sent: httpx.Response(200, json={"choices": [{"message": message}]}))
    assert (await server.error()).startswith("unexpected response shape; ")


@pytest.mark.parametrize("arguments", ['{"unit": "a"}', {"unit": "a"}])
async def test_arguments_as_a_text_or_as_an_object(arguments: Any) -> None:
    asked: list[Any] = []

    class Asked(Tools):
        async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
            asked.append((name, args))
            return "a line", True

    call = {"id": "1", "function": {"name": "unit_logs", "arguments": arguments}}
    first = {"choices": [{"message": {"tool_calls": [call]}, "finish_reason": "tool_calls"}]}
    server = Server(once(httpx.Response(200, json=first)))
    out = await server.provider.complete("s", MESSAGES, json_output=True, tools=Asked())
    assert out.text == "{}" and asked == [("unit_logs", {"unit": "a"})]
    assert server.sent[-1]["messages"][-1]["content"] == "a line"


async def test_an_error_in_a_200_answer() -> None:
    # OpenRouter, docs "Errors": errors during generation come with status 200.
    server = Server(lambda sent: httpx.Response(200, json={"error": {"message": "overloaded"}}))
    assert "overloaded" in await server.error()


def failing(exc: Exception, url: str = "http://127.0.0.1:11434/v1") -> Server:
    def handler(sent: list[dict[str, Any]]) -> httpx.Response:
        raise exc

    return Server(handler, url=url, timeout_s=7)


def caused(exc: Exception, cause: BaseException) -> Exception:
    exc.__cause__ = cause
    return exc


@pytest.mark.parametrize(
    ("exc", "url", "expected"),
    [
        (
            httpx.ConnectError("All connection attempts failed"),
            "http://127.0.0.1:11434/v1",
            "nothing answers at 127.0.0.1:11434; is Ollama running?",
        ),
        (
            httpx.ConnectError("x"),
            "http://[::1]:8000/v1",
            "nothing answers at [::1]:8000; is the model server running?",
        ),
        (
            httpx.ReadTimeout("x"),
            "http://llm.test/v1",
            "no answer from llm.test:80 within 7 s; raise `timeout_s` or take a smaller model",
        ),
        (
            caused(httpx.ConnectError("x"), socket.gaierror(-2, "Name or service not known")),
            "https://llm.test/v1",
            "the name llm.test cannot be resolved; check `url`",
        ),
        (
            caused(httpx.ConnectError("x"), ssl.SSLCertVerificationError("self-signed")),
            "https://llm.test/v1",
            "the certificate of llm.test:443 is not accepted; give the server a certificate "
            "that this computer trusts, or check `url`",
        ),
    ],
)
async def test_no_connection(exc: Exception, url: str, expected: str) -> None:
    assert await failing(exc, url).error() == expected


async def test_nothing_listens() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    async with httpx.AsyncClient() as client:
        provider = OpenAIProvider(ModelConfig(url=f"http://127.0.0.1:{port}/v1"), client)
        with pytest.raises(ProviderError) as err:
            await provider.complete("s", MESSAGES, json_output=False)
    assert str(err.value) == f"nothing answers at 127.0.0.1:{port}; is the model server running?"


async def test_an_answer_that_never_ends_is_not_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("monaitoring.providers.MAX_REPLY_BYTES", 1000)
    server = Server(lambda sent: ok("x" * 2000))
    assert "larger than" in await server.error()


async def test_a_short_model_name_is_taken_out_as_a_word_only() -> None:
    server = Server(when("max_tokens", refuse(400, OPENAI_MAX_TOKENS)), model="m")
    assert (await server.ask()).text == "{}"


async def test_a_fallback_gets_the_clean_request() -> None:
    first = Server(lambda sent: refuse(400, "something else"))
    second = Server(lambda sent: ok())
    store = Store(":memory:")
    created = store.create_incident(
        fingerprint="f",
        title="t",
        severity=Severity.MAJOR,
        opened_at=utcnow(),
        key="probe:x",
        subject="x",
        message="m",
        cause_marker=None,
        user_state=None,
    )
    diagnoser = Diagnoser(Config(), store, first.provider, fallbacks={1: [second.provider]})
    assert await diagnoser.diagnose(created, {}, 1, utcnow()) is not None
    assert len(first.sent) == 2 and len(second.sent) == 1
    assert {"max_tokens", "temperature", "response_format"} <= set(second.sent[0])


# -- the size of the prompt (issue #70) -----------------------------------------------------


class Model:
    """A model server with a window. It counts two characters for one token. `kind` says what
    it does with a prompt that is too long: cut it like Ollama, or refuse it."""

    def __init__(
        self,
        kind: str,
        window: int,
        *,
        cache: str = "",
        models: Any = None,
        url: str = "http://127.0.0.1:8080/v1",
        **cfg: Any,
    ) -> None:
        self.kind, self.window, self.cache, self.models = kind, window, cache, models
        self.sent: list[dict[str, Any]] = []
        self.asked: list[str] = []
        # An Ollama has the model loaded from the first question on, or after `/api/generate`.
        self.loads: list[dict[str, Any]] = []
        self.load = "ok"  # or "unknown": 404
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle))
        self.config = Config(
            models={"default": {"url": url, "model": "m", "tools": False} | cfg}  # type: ignore[arg-type]
        )
        assert self.config.models.default is not None
        self.provider = OpenAIProvider(self.config.models.default, client)
        self.store = Store(":memory:")
        self.diagnoser = Diagnoser(self.config, self.store, self.provider)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            path = request.url.path
            self.asked.append(path)
            if path == "/v1/models":
                if self.models is not None:
                    return httpx.Response(200, content=self.models)
                if self.kind == "llama.cpp":
                    entry = {"id": "/srv/m.gguf", "owned_by": "llamacpp"}
                    meta = {"n_ctx": self.window, "n_ctx_train": 131072}
                    return httpx.Response(200, json={"data": [entry | {"meta": meta}]})
                return httpx.Response(200, json={"data": [{"id": "m"}]})
            if path == "/api/ps" and self.kind == "ollama":
                loaded = [{"name": "m:latest", "context_length": self.window}]
                there = self.sent or (self.loads and self.load == "ok")
                return httpx.Response(200, json={"models": loaded if there else []})
            return httpx.Response(404)
        if request.url.path == "/api/generate":
            self.loads.append(json.loads(request.content))
            if self.load == "unknown":
                return httpx.Response(404, json={"error": "model not found"})
            return httpx.Response(200, json={"done": True, "done_reason": "load"})
        body = json.loads(request.content)
        self.sent.append(body)
        real = sum(len(m["content"] or "") for m in body["messages"]) // 2
        if real > self.window and self.kind != "ollama":
            text = TOO_LONG[0 if self.kind == "llama.cpp" else 3]
            return refuse(400, text.replace("8192", str(self.window)))
        usage: dict[str, Any] = {"prompt_tokens": real, "total_tokens": real}
        if real > self.window:
            usage["prompt_tokens"] = self.window // 2 + 2
        usage["total_tokens"] = 50
        if self.cache == "part":
            usage["prompt_tokens"] = 12
        elif self.cache == "cuts" and real > 2048:
            usage["prompt_tokens"] = 1026  # half of its window, which it names nowhere
        if self.cache == "details":
            usage["prompt_tokens_details"] = {"cached_tokens": usage["prompt_tokens"] - 40}
            usage["prompt_tokens"] = 40
        elif self.cache == "silent" and len(self.sent) > 1:
            usage["prompt_tokens"] = 40  # counts only what was new, and does not say so
        choice = {"message": {"content": ANSWER}, "finish_reason": "stop"}
        return httpx.Response(200, json={"choices": [choice], "usage": usage})

    async def diagnose(self, lines: int = 300) -> tuple[DiagnosisRecord, str]:
        """(the stored run, the last prompt the model got)"""
        signal = Signal(
            source="systemd",
            subject="app.service",
            status=SignalStatus.FAILING,
            message="failed",
            severity=Severity.MAJOR,
            ts=utcnow(),
        )
        [event, *_] = Engine(self.store, self.config.notify_rules).process(signal) or [None]
        incident = event.incident if event else self.store.list_incidents()[0]
        log = "\n".join(
            f"2026-01-01T10:{i // 60:02d}:{i % 60:02d}+0000 myhost app[1]: "
            f"step {chr(97 + i % 26)}{chr(97 + i // 26 % 26)} went by as it should, nothing to do"
            for i in range(lines)
        )
        parts = {"unit_logs": f"## app.service\n{log}\nFATAL: the key file is not there"}
        await self.diagnoser.diagnose(incident, parts, 1, utcnow())
        prompt = self.sent[-1]["messages"][-1]["content"] if self.sent else ""
        return self.store.diagnoses_for(incident.id)[-1], prompt


ANSWER = json.dumps(
    {
        "summary": "s",
        "confidence": 0.8,
        "evidence": [{"source": "unit_logs", "quote": "FATAL: the"}],
    }
)


def seen(run: DiagnosisRecord) -> dict[str, Any]:
    assert run.status == "done", run.error
    assert run.result is not None and run.quote_check is not None
    assert run.quote_check["missing"] == []
    return run.result.get("seen") or {}


async def test_a_server_that_cuts_is_noticed_and_asked_again(
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = Model("ollama", 2048)
    server.load = "unknown"  # it cannot be loaded: the assumption stays
    run, prompt = await server.diagnose()
    assert len(server.sent) == 2  # 4096 assumed, cut, then what /api/ps says
    assert len(prompt) // 2 + server.sent[-1]["max_tokens"] <= 2048
    assert server.sent[-1]["max_tokens"] == 2048 // 3
    assert "FATAL: the key file is not there" in prompt and "lines left out]" in prompt
    note = seen(run)
    assert note["window"] == 2048 and note["source"] == "server" and 1 < note["percent"] < 40
    await server.diagnose()
    assert len(server.sent) == 3  # known now
    warnings = [r.getMessage() for r in caplog.records if "tokens at once" in r.getMessage()]
    assert len(warnings) == 1 and "OLLAMA_CONTEXT_LENGTH" in warnings[0]


async def test_an_ollama_without_the_model_loaded_gets_4096_at_the_first_call() -> None:
    server = Model("ollama", 4096)
    server.load = "unknown"  # it cannot be loaded: the assumption stays
    run, prompt = await server.diagnose()
    assert len(server.sent) == 1 and len(prompt) // 2 < 4096
    # A guess takes no room from the answer: models that think first need it.
    assert server.sent[0]["max_tokens"] == 4000
    assert seen(run)["window"] == 4096 and seen(run)["source"] == "assumed"


async def test_an_ollama_loads_the_model_first_and_says_its_window() -> None:
    server = Model("ollama", 16_384)
    run, prompt = await server.diagnose()
    assert server.loads == [{"model": "m"}] and len(server.sent) == 1
    assert server.provider.window_of.known() == Window(16_384, "server")
    assert server.asked.count("/api/ps") == 2
    await server.diagnose()
    assert len(server.loads) == 1


@pytest.mark.parametrize("kind", ["vllm", "llama.cpp"])
async def test_only_an_ollama_is_asked_to_load(kind: str) -> None:
    server = Model(kind, 100_000)
    await server.diagnose(50)
    assert server.loads == []


class Loading:
    """An Ollama that takes a while to load: `ready` lets the load finish."""

    def __init__(self) -> None:
        self.ready = asyncio.Event()
        self.started = self.ended = 0
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/generate":
            self.started += 1
            try:
                await self.ready.wait()
            finally:
                self.ended += 1
            return httpx.Response(200, json={"done_reason": "load"})
        if request.url.path == "/api/ps":
            entry = {"name": "m:latest", "context_length": 16_384}
            loaded = [entry] if self.ready.is_set() else []
            return httpx.Response(200, json={"models": loaded})
        return httpx.Response(200, json={"data": [{"id": "m"}]})

    def window(self) -> ContextWindow:
        cfg = ModelConfig(url="http://127.0.0.1:8080/v1", model="m")  # type: ignore[arg-type]
        return ContextWindow(cfg, self.client, time.monotonic)


async def settle(done: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not done():  # noqa: ASYNC110 -- a count, not an event
            await asyncio.sleep(0.001)


async def test_a_model_is_loaded_once_for_all_who_wait() -> None:
    server = Loading()
    tasks = [asyncio.create_task(server.window().get({}, 30)) for _ in range(2)]
    await settle(lambda: server.started > 0)
    server.ready.set()
    assert await asyncio.gather(*tasks) == [Window(16_384, "server")] * 2
    assert server.started == 1


async def test_a_load_that_takes_too_long_leaves_the_assumption() -> None:
    server = Loading()
    assert await server.window().get({}, 0.05) == Window(4096, "assumed")
    await settle(lambda: server.ended == 1)  # nobody waits for it, so it is ended


async def test_a_stop_ends_the_load_at_once() -> None:
    server = Loading()
    one, two = (asyncio.create_task(server.window().get({}, 30)) for _ in range(2))
    await settle(lambda: server.started == 1)
    one.cancel()
    await asyncio.wait({one})
    assert server.ended == 0  # the other still waits
    two.cancel()
    await settle(lambda: server.ended == 1)


async def test_loading_counts_against_the_time_of_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("monaitoring.diagnosis.MIN_TRY_S", 0.5)
    server = Model("ollama", 16_384, timeout_s=1.5)

    async def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/generate":
            await asyncio.sleep(60)
        return server.handle(request)

    server.provider.client = server.provider.window_of.client = httpx.AsyncClient(
        transport=httpx.MockTransport(handle)
    )
    started = time.monotonic()
    run, _ = await server.diagnose(50)
    # The load got the time but for what the question needs, and the question was asked.
    assert run.status == "done" and len(server.sent) == 1
    assert 0.9 < time.monotonic() - started < 30
    assert server.provider.window_of.known() == Window(4096, "assumed")


async def test_the_text_is_shortened_off_the_event_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    where: list[bool] = []

    def noted(parts: dict[str, str], limit: int) -> Fitted:
        where.append(threading.current_thread() is threading.main_thread())
        return fit(parts, limit)

    monkeypatch.setattr("monaitoring.diagnosis.fit", noted)
    server = Model("vllm", 100_000)
    await server.diagnose()
    assert where == [False]


async def test_a_configured_window_that_is_too_large_is_noticed() -> None:
    server = Model("ollama", 4096, context_tokens=32_000)
    run, prompt = await server.diagnose(600)
    assert len(server.sent) == 2 and len(prompt) // 2 < 4096
    assert seen(run)["window"] == 4096


@pytest.mark.parametrize("kind", ["llama.cpp", "vllm"])
async def test_a_refusal_as_too_long_sends_less(kind: str) -> None:
    models = b"<html>" if kind == "llama.cpp" else None  # it says nothing before
    server = Model(kind, 3000, models=models)
    run, prompt = await server.diagnose()
    assert seen(run)["window"] == 3000 and seen(run)["source"] == "refusal"
    assert "FATAL: the key file is not there" in prompt
    assert len(server.sent) == 3  # as is, with a short answer, then shorter text


async def test_the_window_of_llama_cpp_is_asked_before() -> None:
    server = Model("llama.cpp", 3000)
    run, _ = await server.diagnose()
    assert len(server.sent) == 1 and server.asked == ["/v1/models"]
    assert seen(run)["window"] == 3000 and seen(run)["source"] == "server"


async def test_a_refusal_without_a_number_gets_half_twice_at_most() -> None:
    server = Model("llama.cpp", 8192, models=b"{}", context_tokens=100_000)
    server.kind, server.window = "vllm", 8192
    sizes: list[int] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sizes.append(len(json.loads(request.content)["messages"][-1]["content"]))
        return refuse(400, TOO_LONG[2])

    server.provider.client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    run, _ = await server.diagnose(3000)
    assert run.status == "failed" and "does not fit into the model" in str(run.error)
    # Each size twice: with the whole answer, and with the short one.
    first, second, third = sizes[::2]
    assert second <= first // 2 + 500 and third <= second // 2 + 500 and len(sizes) == 6


@pytest.mark.parametrize("cache", ["details", "silent"])
async def test_a_server_with_a_cache_is_not_taken_for_one_that_cuts(cache: str) -> None:
    server = Model("vllm", 100_000, cache=cache)
    for _ in range(3):
        run, _prompt = await server.diagnose(50)
        assert seen(run) == {}
    # A server that does not say what was in its cache is asked once more, once.
    assert len(server.sent) == 3 + (cache == "silent")
    assert server.provider.window_of.known().source == "assumed"


@pytest.mark.parametrize("cfg", [{}, {"context_tokens": 32_768}], ids=["guess", "configured"])
async def test_a_server_that_counts_only_a_part_is_asked_twice_once_at_most(
    cfg: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    server = Model("vllm", 100_000, cache="part", **cfg)
    run, prompt = await server.diagnose()
    calls = 1 if cfg else 2  # a known window that the text fits says that nothing was cut
    assert len(server.sent) == calls
    note = seen(run)
    assert note.get("source") != "cut" and server.provider.window_of.known().source != "cut"
    if cfg:
        assert note == {}
    else:
        assert run.tokens == 2 * 50  # the thrown-away answer counts too
        assert note["window"] == 8192
    await server.diagnose()
    assert len(server.sent) == calls + 1  # not again on the next incident
    assert not [r for r in caplog.records if "2048" in r.getMessage()]


async def test_a_cut_that_the_second_answer_confirms_is_remembered() -> None:
    server = Model("vllm", 100_000, cache="cuts")  # names no window, drops text
    run, _ = await server.diagnose()
    assert len(server.sent) == 2
    assert seen(run)["source"] == "cut" and server.provider.window_of.known().size == 2048
    assert run.tokens == 2 * 50


async def test_the_first_answer_stays_when_the_confirming_try_fails() -> None:
    server = Model("vllm", 100_000, cache="cuts")

    def down_after_one(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and server.sent:
            return httpx.Response(401, json={"error": "no"})
        return server.handle(request)

    server.provider.client = httpx.AsyncClient(transport=httpx.MockTransport(down_after_one))
    run, _ = await server.diagnose()
    assert run.status == "done" and run.tokens == 50
    assert server.provider.window_of.known().source == "assumed"


@pytest.mark.parametrize(
    "answer",
    [
        b"<html>",
        b"[]",
        b'{"data": 3}',
        b'{"data": [null, {"id": "m", "context_length": "many", "meta": 4}]}',
        b'{"data": [{"id": "m", "context_length": true, "max_model_len": -1}]}',
        b'{"data": [{"id": "other", "context_length": 4096}]}',
        b'{"data": [{"id": "m", "meta": {"n_ctx_train": 4096}}]}',
        b"[" * 100_000,
    ],
)
async def test_nonsense_about_the_window_never_fails_a_diagnosis(answer: bytes) -> None:
    server = Model("vllm", 100_000, models=answer)
    run, _ = await server.diagnose(50)
    assert seen(run) == {}
    assert server.provider.window_of.known() == Window(8192, "assumed")


async def test_the_smallest_window_of_the_list_wins() -> None:
    entry = {"id": "m", "context_length": 32768, "max_model_len": 16384, "meta": {"n_ctx": 3000}}
    server = Model("vllm", 3000, models=json.dumps({"data": [entry]}).encode())
    run, _ = await server.diagnose()
    assert seen(run)["window"] == 3000 and len(server.sent) == 1


async def test_what_was_learned_is_forgotten_after_a_day_and_when_the_server_was_away() -> None:
    server = Model("llama.cpp", 3000)
    now = [0.0]
    server.provider.clock = lambda: now[0]
    await server.diagnose()
    of = server.provider.window_of
    assert of.known() == Window(3000, "server")
    now[0] += 24 * 3600
    assert of.known() == Window(8192, "assumed")
    await server.diagnose()
    assert of.known().source == "server"
    of.forget()
    assert of.known().source == "assumed"


async def test_a_hosted_server_gets_no_question_about_ollama() -> None:
    server = Model("vllm", 200_000, url="https://llm.invalid.example.net/v1")
    await server.diagnose(50)
    assert server.asked == ["/v1/models"]
    assert server.provider.window_of.known() == Window(128_000, "assumed")


async def test_old_tool_results_make_room_and_the_evidence_stays() -> None:
    sent: list[list[dict[str, Any]]] = []

    class Big(Tools):
        max_calls = 9

        async def call(self, name: str, arguments: Any) -> tuple[str, bool]:
            return f"result {len(sent)} " + "y" * 3000, True

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(404)
        sent.append(json.loads(request.content)["messages"])
        if len(sent) == 4:
            return ok()
        call = {"id": str(len(sent)), "function": {"name": "unit_logs", "arguments": "{}"}}
        return httpx.Response(200, json={"choices": [{"message": {"tool_calls": [call]}}]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    provider = OpenAIProvider(ModelConfig(model="m", context_tokens=4096), client)
    await provider.complete(
        "s", [{"role": "user", "content": "e" * 2000}], json_output=True, tools=Big()
    )
    results = [m["content"] for m in sent[-1] if m["role"] == "tool"]
    assert results[0] == "(left out: too long)" and results[-1].endswith("yyy")
    assert sent[-1][1]["content"] == "e" * 2000
    assert sum(len(m.get("content") or "") for m in sent[-1][1:]) // 2 < 4096


@pytest.mark.parametrize("need", [1000, 3000, 7000])
async def test_an_unknown_window_leaves_the_answer_as_long_as_before(need: int) -> None:
    server = Server(lambda sent: ok() if sent[-1]["max_tokens"] > need else ok("", "length"))
    server.provider = OpenAIProvider(ModelConfig(model="m"), server.provider.client)
    await server.ask(tools=False)
    assert [b["max_tokens"] for b in server.sent] == [4000, 8000][: len(server.sent)]


async def test_a_longer_answer_gets_a_shorter_text_when_the_window_is_known() -> None:
    server = Model("llama.cpp", 6000)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return Model.handle(server, request)
        body = json.loads(request.content)
        server.sent.append(body)
        return ok(ANSWER) if len(server.sent) > 1 else ok("<think>hmm", "length")

    server.provider.client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    server.provider.window_of.client = server.provider.client
    run, _ = await server.diagnose()
    first, second = server.sent
    assert (first["max_tokens"], second["max_tokens"]) == (2000, 4000)
    # Counted as the program does: its own instructions 3.5 characters a token, the rest 2.
    size = [
        len(own["content"]) / 3.5 + sum(len(m["content"]) for m in rest) / 2
        for own, *rest in (b["messages"] for b in server.sent)
    ]
    assert size[1] + 4000 <= 6000 < size[0] + 4000 and run.status == "done"


async def test_all_tries_together_get_timeout_s(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("monaitoring.diagnosis.MIN_TRY_S", 0.2)
    server = Model("llama.cpp", 8192, models=b"{}", timeout_s=0.6)
    calls: list[int] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(404)
        calls.append(1)
        await asyncio.sleep(0.5)
        return refuse(400, TOO_LONG[2])

    server.provider.client = httpx.AsyncClient(transport=httpx.MockTransport(handle))
    server.provider.window_of.client = server.provider.client
    run, _ = await server.diagnose()
    # One request and its short answer use the time: no halving starts after it.
    assert run.status == "failed" and len(calls) <= 2


async def test_the_earlier_diagnosis_in_the_chat_leaves_room(tmp_path: Any) -> None:
    server = Model("llama.cpp", 4096)
    await server.diagnose()
    [incident] = server.store.list_incidents()
    big = {"summary": "s " * 1500, "probable_cause": "c " * 1500, "suggested_fix": ["f " * 250] * 6}
    run = server.store.diagnoses_for(incident.id)[-1]
    server.store.finish_diagnosis(run.id, status="done", duration_ms=1, result=big)
    server.store.save_evidence(incident.id, {"unit_logs": "FATAL: no key\n" * 40}, utcnow())
    for question in ("why?", "and what now? " * 200):
        server.store.add_message(incident.id, "user", question, utcnow())
        await server.diagnoser.answer(incident, question)
        body = server.sent[-1]
        assert sum(len(m["content"]) for m in body["messages"]) // 2 + body["max_tokens"] <= 4096
        context = body["messages"][1]["content"]
        assert "FATAL: no key" in context
        if question == "why?":
            earlier = context.split("Earlier diagnosis:")[1]
            assert "summary: s" in earlier and "probable_cause: c" in earlier
            assert len(earlier) <= 4096 // 2


async def test_a_server_that_names_a_tiny_window_is_not_believed() -> None:
    entry = {"id": "m", "context_length": 300}
    server = Model("vllm", 100_000, models=json.dumps({"data": [entry]}).encode())
    await server.diagnose(20)
    assert server.provider.window_of.known() == Window(8192, "assumed")


# -- the tool loop -----------------------------------------------------------------------


async def test_openai_runs_tools_then_answers() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if len(bodies) == 1:
            return httpx.Response(200, json=tool_reply("unit_status", {"unit": "finance.service"}))
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 5}}
        )

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    session = toolbox().session(5)
    out = await p.complete(
        "sys", [{"role": "user", "content": "go"}], json_output=True, tools=session
    )
    assert out == Completion("{}", 15)
    assert bodies[0]["tools"] and "response_format" not in bodies[0]
    tool_msg = bodies[1]["messages"][-1]
    assert tool_msg["role"] == "tool" and "ActiveState=failed" in tool_msg["content"]
    assert [c.name for c in session.calls] == ["unit_status"]


async def test_openai_server_without_tools_gets_one_pass() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if "tools" in body:
            return httpx.Response(400, json={"error": "tools not supported"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    out = await p.complete("s", [], json_output=True, tools=toolbox().session(5))
    assert out.text == "{}"
    assert "tools" not in bodies[-1] and bodies[-1].get("response_format")
    await p.complete("s", [], json_output=True, tools=toolbox().session(5))
    assert len(bodies) == 3  # remembered: no second refusal


async def test_openai_tool_loop_ends_when_budget_is_spent() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if body.get("tool_choice") == "none":
            return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
        return httpx.Response(200, json=tool_reply("resource_snapshot", {}))

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    session = toolbox().session(2)
    assert (await p.complete("s", [], json_output=True, tools=session)).text == "{}"
    assert len(session.calls) == 2 and bodies[-1]["tool_choice"] == "none"
