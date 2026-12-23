"""The `openai` provider against servers that refuse, are busy, cut answers off or are not
there at all (issue #66). Error texts are copied from the servers; each says from where."""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from monaitoring.config import Config, ModelConfig
from monaitoring.diagnosis import Diagnoser
from monaitoring.models import Severity, utcnow
from monaitoring.providers import Completion, OpenAIProvider, ProviderError
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.tools import ToolSession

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
        config = ModelConfig(**({"model": "qwen4"} | cfg))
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
        (400, OPENAI_TOOLS, "tools"),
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
    assert "tools" in server.sent[-1] and server.sent[-1]["max_tokens"] == 4000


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
