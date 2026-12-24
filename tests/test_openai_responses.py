"""The `openai` provider and OpenAI's Responses API (issue #175), against a small server that
behaves like OpenAI's pages say and is strict about it."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from monaitoring.config import ModelConfig
from monaitoring.providers import Completion, OpenAIProvider, ProviderError, TooLong
from monaitoring.tools import ToolSession

DAY = 24 * 3600
MESSAGES = [{"role": "user", "content": "q"}]
# OpenAI, gpt-5.4 and later (community.openai.com, several bug trackers).
NAMES_IT = (
    "Function tools with reasoning_effort are not supported for gpt-5.4 in "
    "/v1/chat/completions. To use function tools, use /v1/responses or set reasoning_effort "
    "to 'none'."
)


class Spec:
    name, description = "unit_logs", "The log of a unit."
    parameters: dict[str, Any] = {
        "type": "object",
        "properties": {"unit": {"type": "string"}, "lines": {"type": "integer"}},
        "required": ["unit"],
    }


class Tools(ToolSession):
    def __init__(self, result: str = "a line") -> None:
        self.max_calls, self.calls = 15, []
        self.result = result

    def specs(self) -> list[Any]:
        return [Spec]

    @property
    def exhausted(self) -> bool:
        return False

    async def call(self, name: str, arguments: dict[str, Any]) -> tuple[str, bool]:
        self.calls.append((name, arguments))  # type: ignore[arg-type]
        return f"{self.result} {len(self.calls)}", True


def refuse(status: int, text: str, **extra: Any) -> httpx.Response:
    return httpx.Response(status, json={"error": {"message": text, **extra}})


def message(text: str) -> dict[str, Any]:
    part = {"type": "output_text", "text": text, "annotations": []}
    return {"type": "message", "id": "msg_1", "role": "assistant", "content": [part]}


def reasoning(n: int) -> dict[str, Any]:
    return {"type": "reasoning", "id": f"rs_{n}", "summary": [], "encrypted_content": "e" * 40}


def call(n: int, unit: str = "a.service") -> dict[str, Any]:
    return {
        "type": "function_call",
        "id": f"fc_{n}",
        "call_id": f"call_{n}",
        "name": "unit_logs",
        "arguments": json.dumps({"unit": unit}),
        "status": "completed",
    }


def usage(inp: int, out: int, cached: int = 0) -> dict[str, Any]:
    return {
        "input_tokens": inp,
        "input_tokens_details": {"cached_tokens": cached},
        "output_tokens": out,
        "output_tokens_details": {"reasoning_tokens": out // 2},
        "total_tokens": inp + out,
    }


def answer(*output: dict[str, Any], status: str = "completed", **extra: Any) -> httpx.Response:
    body = {
        "id": "resp_1",
        "object": "response",
        "status": status,
        "error": None,
        "incomplete_details": None,
        "output": list(output),
        "usage": usage(10, 2),
    } | extra
    return httpx.Response(200, json=body)


def final(text: str = "{}") -> httpx.Response:
    return answer(reasoning(9), message(text))


def cut_off(*output: dict[str, Any]) -> httpx.Response:
    details = {"reason": "max_output_tokens"}
    return answer(*output, status="incomplete", incomplete_details=details)


def chat_ok() -> httpx.Response:
    choice = {"message": {"content": "{}"}, "finish_reason": "stop"}
    return httpx.Response(200, json={"choices": [choice], "usage": {"total_tokens": 1}})


def _shape(item: dict[str, Any]) -> dict[str, Any]:
    """What of an item must not change: the text of a tool result may be shortened."""
    if item.get("type") == "function_call_output":
        return {k: v for k, v in item.items() if k != "output"}
    return item


class Strict:
    """POST /responses as the pages describe it, refusing whatever it does not know. `turns`
    are the answers in order; the last one stays. POST /chat/completions is refused in words
    that name the Responses API, unless `chat` says something else."""

    FIELDS = {
        "model",
        "input",
        "max_output_tokens",
        "store",
        "include",
        "tools",
        "tool_choice",
        "text",
    }

    def __init__(self, *turns: httpx.Response, chat: Callable[[], httpx.Response] | None = None):
        self.turns = list(turns) or [final()]
        self.chat = chat or (lambda: refuse(400, NAMES_IT))
        self.paths: list[str] = []
        self.chat_sent: list[bytes] = []
        self.sent: list[dict[str, Any]] = []
        self.wrong: list[str] = []
        self._last: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None

    def handle(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(404)
        self.paths.append(request.url.path)
        if request.url.path.endswith("/chat/completions"):
            self.chat_sent.append(request.content)
            return self.chat()
        if not request.url.path.endswith("/v1/responses"):
            return httpx.Response(404)
        body = json.loads(request.content)
        self.sent.append(body)
        if problem := self._problem(body):
            self.wrong.append(problem)
            return refuse(400, problem)
        response = self.turns.pop(0) if len(self.turns) > 1 else self.turns[0]
        if response.status_code == 200 and isinstance(response.json(), dict):
            output = response.json().get("output")
            status = response.json().get("status")
            if isinstance(output, list) and status == "completed":
                self._last = (copy.deepcopy(body["input"]), output)
        return httpx.Response(
            response.status_code, content=response.content, headers=response.headers
        )

    def _problem(self, body: dict[str, Any]) -> str | None:
        if unknown := set(body) - self.FIELDS:
            return f"Unknown parameter: {sorted(unknown)}"
        if body.get("store") is not False:
            return "store must be false"
        if not isinstance(body.get("max_output_tokens"), int):
            return "max_output_tokens is missing"
        if body.get("include", ["reasoning.encrypted_content"]) != ["reasoning.encrypted_content"]:
            return "Invalid value: include"
        for tool in body.get("tools", []):
            if set(tool) != {"type", "name", "description", "parameters", "strict"}:
                return "Unknown or missing field in tools[0]"
            if tool["type"] != "function" or tool["strict"] is not False:
                return "Invalid schema: strict mode needs every parameter in required"
        items = body.get("input")
        if not isinstance(items, list) or not items:
            return "input must be a list"
        if body.get("text"):
            if body["text"] != {"format": {"type": "json_object"}}:
                return "Invalid value: text.format"
            said = " ".join(str(i.get("content")) for i in items if "role" in i)
            if "json" not in said.lower():
                return "input must contain the word json to use text.format json_object"
        calls = [i for i in items if i.get("type") == "function_call"]
        results = [i for i in items if i.get("type") == "function_call_output"]
        for item in results:
            if set(item) != {"type", "call_id", "output"} or not isinstance(item["output"], str):
                return "Invalid function_call_output"
        if [c["call_id"] for c in calls] != [r["call_id"] for r in results]:
            return "No tool call found for function call output, or one has no output"
        ours = [i for i in items if "type" not in i]
        if any(set(i) != {"role", "content"} for i in ours):
            return "Invalid message"
        if calls:  # a next round: the whole output of the answer before, unchanged and in order
            assert self._last
            before, output = self._last
            expected = before + output
            expected += [
                {"type": "function_call_output", "call_id": o["call_id"]}
                for o in output
                if o["type"] == "function_call"
            ]
            if list(map(_shape, items)) != list(map(_shape, expected)):
                return "Items of the answer before were changed or left out"
        elif len(ours) != len(items):
            return "Item not allowed"
        return None


class Server:
    def __init__(self, strict: Strict, **cfg: Any):
        self.strict = strict
        self.now = 0.0
        self.waits: list[float] = []
        client = httpx.AsyncClient(transport=httpx.MockTransport(strict.handle))
        base = {"model": "m", "context_tokens": 100_000, "url": "http://llm.test:8000/v1"}
        self.provider = OpenAIProvider(ModelConfig(**(base | cfg)), client)
        self.provider.clock = lambda: self.now

        async def sleep(seconds: float) -> None:
            self.waits.append(seconds)

        self.provider.sleep = sleep

    async def ask(
        self, *, json_output: bool = True, tools: ToolSession | None = None
    ) -> Completion:
        return await self.provider.complete(
            "Answer as JSON.", MESSAGES, json_output=json_output, tools=tools
        )

    async def error(self, **kwargs: Any) -> str:
        with pytest.raises(ProviderError) as err:
            await self.ask(**kwargs)
        return str(err.value)


def paths(strict: Strict) -> list[str]:
    return [p.removeprefix("/v1/") for p in strict.paths]


# -- the run with tools --------------------------------------------------------------------


async def test_a_run_with_two_calls_and_then_one() -> None:
    strict = Strict(
        answer(reasoning(1), message("I look."), call(1), call(2, "b.service")),
        answer(reasoning(2), call(3)),
        final('{"cause": "x"}'),
    )
    tools = Tools()
    got = await Server(strict).ask(tools=tools)
    assert strict.wrong == []
    assert got.text == '{"cause": "x"}'
    assert [a["unit"] for _, a in tools.calls] == ["a.service", "b.service", "a.service"]
    assert paths(strict) == ["chat/completions", "responses", "responses", "responses"]
    first, last = strict.sent[0], strict.sent[-1]
    assert first["input"] == [{"role": "system", "content": "Answer as JSON."}, *MESSAGES]
    assert first["store"] is False and all(s["store"] is False for s in strict.sent)
    assert first["tool_choice"] == "auto" and "temperature" not in first
    assert first["max_output_tokens"] == 4000
    outputs = [i for i in last["input"] if i.get("type") == "function_call_output"]
    assert [(o["call_id"], o["output"]) for o in outputs] == [
        ("call_1", "a line 1"),
        ("call_2", "a line 2"),
        ("call_3", "a line 3"),
    ]


async def test_json_mode_without_tools() -> None:
    strict = Strict()
    await Server(strict).ask()
    assert strict.wrong == []
    assert strict.sent[0]["text"] == {"format": {"type": "json_object"}}
    assert "tools" not in strict.sent[0]


async def test_old_results_are_shortened_and_the_items_of_the_server_are_not() -> None:
    strict = Strict(*[answer(reasoning(n), call(n)) for n in range(1, 4)], final())
    await Server(strict, context_tokens=4096).ask(tools=Tools("y" * 3000))
    assert strict.wrong == []
    results = [i for i in strict.sent[-1]["input"] if i.get("type") == "function_call_output"]
    assert results[0]["output"] == "(left out: too long)"
    assert results[-1]["output"].endswith("y 3")


# -- which interface -----------------------------------------------------------------------


async def test_the_change_is_remembered_for_a_day() -> None:
    strict = Strict()
    server = Server(strict)
    await server.ask(tools=Tools())
    server.now = DAY - 1
    await server.ask(tools=Tools())
    assert paths(strict) == ["chat/completions", "responses", "responses"]
    server.now = DAY + 1
    await server.ask(tools=Tools())
    assert paths(strict)[3:] == ["chat/completions", "responses"]


@pytest.mark.parametrize("status", [400, 403, 404, 422])
async def test_a_refusal_that_names_the_other_interface_drops_nothing(status: int) -> None:
    strict = Strict(chat=lambda: refuse(status, NAMES_IT))
    await Server(strict).ask(tools=Tools())
    assert paths(strict) == ["chat/completions", "responses"]
    assert "tools" in strict.sent[0] and "include" in strict.sent[0]
    assert "tools" in json.loads(strict.chat_sent[0])


async def test_the_words_responses_api_are_enough() -> None:
    strict = Strict(chat=lambda: refuse(400, "This model needs the Responses API."))
    await Server(strict).ask(tools=Tools())
    assert paths(strict) == ["chat/completions", "responses"]


@pytest.mark.parametrize("status", [404, 405])
async def test_no_responses_there_means_an_answer_without_tools(
    status: int, caplog: pytest.LogCaptureFixture
) -> None:
    answers = [refuse(400, NAMES_IT), chat_ok(), chat_ok(), refuse(400, NAMES_IT), chat_ok()]
    strict = Strict(
        httpx.Response(status, json={"detail": "Not Found"}), chat=lambda: answers.pop(0)
    )
    server = Server(strict)
    await server.ask(tools=Tools())
    first = ["chat/completions", "responses", "chat/completions"]
    assert paths(strict) == first
    assert ["tools" in json.loads(b) for b in strict.chat_sent] == [True, False]
    assert "response_format" in json.loads(strict.chat_sent[1])  # nothing else is left out
    [line] = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert "asks for /responses" in line and f"HTTP {status}" in line and "llm.test" in line
    await server.ask(tools=Tools())  # remembered, like every part that is refused
    assert paths(strict) == [*first, "chat/completions"]
    server.now = DAY + 1
    await server.ask(tools=Tools())
    assert paths(strict) == [*first, "chat/completions", *first]


async def test_no_responses_there_and_no_answer_without_tools() -> None:
    only = "This model is only supported in v1/responses and not in v1/chat/completions."
    strict = Strict(httpx.Response(404), chat=lambda: refuse(404, only))
    error = await Server(strict).error(tools=Tools())
    assert error == (
        f"HTTP 404: {only[:-1]}; /responses then answered HTTP 404; check `url` and `model`"
    )
    assert paths(strict) == ["chat/completions", "responses"]


async def test_no_responses_there_and_later_another_error() -> None:
    answers = [refuse(400, NAMES_IT), refuse(401, "Incorrect API key provided.")]
    strict = Strict(httpx.Response(404), chat=lambda: answers.pop(0))
    error = await Server(strict).error(tools=Tools())
    assert error.startswith("HTTP 401: Incorrect API key") and "/responses" not in error


async def test_remembered_responses_that_are_gone_are_forgotten() -> None:
    strict = Strict(final(), httpx.Response(404, text="404 page not found"))
    server = Server(strict)
    await server.ask(tools=Tools())
    await server.error(tools=Tools())
    await server.error(tools=Tools())
    assert paths(strict)[2:] == [
        "responses",
        *("chat/completions", "responses", "chat/completions"),
    ]


async def test_no_change_after_the_first_call_of_a_tool() -> None:
    call_ = {"id": "1", "function": {"name": "unit_logs", "arguments": '{"unit": "a"}'}}
    first = {"choices": [{"message": {"tool_calls": [call_]}}]}
    answers = [httpx.Response(200, json=first), refuse(400, NAMES_IT)]
    strict = Strict(chat=lambda: answers.pop(0))
    error = await Server(strict).error(tools=Tools())
    assert error.startswith("HTTP 400: ")
    assert paths(strict) == ["chat/completions", "chat/completions"]


async def test_api_chat_stays_with_chat() -> None:
    answers = [refuse(400, NAMES_IT), chat_ok()]
    strict = Strict(chat=lambda: answers.pop(0))
    await Server(strict, api="chat").ask(tools=Tools())
    assert paths(strict) == ["chat/completions"] * 2  # as before: one pass, without tools
    assert "tools" not in json.loads(strict.chat_sent[1])


async def test_api_responses_never_asks_chat() -> None:
    strict = Strict()
    await Server(strict, api="responses").ask(tools=Tools())
    assert paths(strict) == ["responses"] and strict.wrong == []


async def test_api_responses_where_there_is_none() -> None:
    strict = Strict(httpx.Response(404, text="404 page not found"))
    error = await Server(strict, api="responses").error()
    assert error == (
        "HTTP 404: 404 page not found; check `url`; a server without /responses needs `api: auto`"
    )
    assert paths(strict) == ["responses"]


async def test_the_address_keeps_the_path_of_url() -> None:
    strict = Strict()
    await Server(strict, url="http://llm.test:8000/openai/v1/", api="responses").ask()
    assert strict.paths == ["/openai/v1/responses"]


def test_api_is_for_openai_only_and_a_fallback_does_not_take_it() -> None:
    with pytest.raises(ValueError, match="api is for the openai provider only"):
        ModelConfig(provider="anthropic", api="responses")
    cfg = ModelConfig(api="responses", fallbacks=[{"model": "other"}])  # type: ignore[list-item]
    assert cfg.fallbacks[0].api == "auto"


# -- the same rules as for chat ------------------------------------------------------------


async def test_a_cut_off_answer_is_asked_again_with_twice_the_limit() -> None:
    strict = Strict(cut_off(reasoning(1), message('{"a": "')), final())
    got = await Server(strict, api="responses").ask()
    assert got.text == "{}" and got.tokens == 24
    assert [s["max_output_tokens"] for s in strict.sent] == [4000, 8000]


async def test_cut_off_twice() -> None:
    strict = Strict(cut_off(reasoning(1)))
    error = await Server(strict, api="responses").error()
    assert error.startswith("the answer was cut off at max_tokens (8000); ")
    assert len(strict.sent) == 2


async def test_a_limit_above_what_the_model_allows() -> None:
    text = "Invalid 'max_output_tokens': integer above maximum value. Expected <= 2000"
    strict = Strict(refuse(400, text), final())
    await Server(strict, api="responses").ask()
    assert [s["max_output_tokens"] for s in strict.sent] == [4000, 1500]


async def test_a_busy_server_is_asked_once_more() -> None:
    strict = Strict(refuse(503, "busy"), final())
    server = Server(strict, api="responses")
    assert (await server.ask()).text == "{}"
    assert server.waits == [5] and len(strict.sent) == 2


async def test_a_used_up_quota() -> None:
    text = "You exceeded your current quota, please check your plan and billing details."
    strict = Strict(refuse(429, text, type="insufficient_quota"))
    server = Server(strict, api="responses")
    error = await server.error()
    assert server.waits == [] and len(strict.sent) == 1
    assert error.endswith("check the plan and the bill at the provider")


async def test_a_prompt_that_is_too_long() -> None:
    text = "Your input exceeds the context window of this model. Please adjust your input."
    strict = Strict(refuse(400, text, code="context_length_exceeded"))
    with pytest.raises(TooLong, match="does not fit into the model"):
        await Server(strict, api="responses").ask(tools=Tools())
    assert all("tools" in s for s in strict.sent)


@pytest.mark.parametrize(
    "part", ["include", "tools"], ids=["encrypted reasoning refused", "tools refused"]
)
async def test_a_part_that_is_refused_is_left_out(part: str) -> None:
    text = {
        "include": "Unsupported parameter: 'include' is not supported with this model.",
        "tools": "This model does not support tools.",
    }[part]
    strict = Strict(refuse(400, text), final())
    server = Server(strict, api="responses")
    await server.ask(tools=Tools())
    await server.ask(tools=Tools())
    assert [part in s for s in strict.sent] == [True, False, False]
    assert all(s["store"] is False for s in strict.sent)


async def test_what_chat_leaves_out_says_nothing_about_responses() -> None:
    answers = [refuse(400, "Unsupported parameter: 'tools'"), chat_ok(), refuse(400, NAMES_IT)]
    strict = Strict(chat=lambda: answers.pop(0))
    server = Server(strict)
    await server.ask(tools=Tools())  # chat: without tools from now on
    await server.ask(tools=Tools())  # now it names the other interface
    assert "tools" in strict.sent[0]


async def test_a_failed_answer() -> None:
    error = {"code": "server_error", "message": "The model failed to respond."}
    strict = Strict(answer(status="failed", error=error))
    assert await Server(strict, api="responses").error() == (
        "the server answered with an error: The model failed to respond; "
        "look at the log of the model server"
    )


async def test_a_failed_answer_without_words_quotes_nothing() -> None:
    strict = Strict(answer(message("a line of the evidence"), status="failed"))
    assert await Server(strict, api="responses").error() == (
        "the server answered with an error; look at the log of the model server"
    )


async def test_the_model_refuses() -> None:
    part = {"type": "refusal", "refusal": "I cannot help with that, password=hunter2222"}
    strict = Strict(answer({"type": "message", "role": "assistant", "content": [part]}))
    with pytest.raises(ProviderError) as err:
        await Server(strict, api="responses").ask()
    assert str(err.value).startswith("the model refused to answer: I cannot help with that")
    assert "hunter2222" not in str(err.value) and err.value.tokens == 12


async def test_stopped_by_the_content_filter() -> None:
    details = {"reason": "content_filter"}
    strict = Strict(answer(status="incomplete", incomplete_details=details))
    error = await Server(strict, api="responses").error()
    assert error.startswith("the content filter of the server stopped the answer; ")
    assert len(strict.sent) == 1


async def test_unknown_items_are_sent_back_and_not_read() -> None:
    new = {"type": "something_new", "id": "x", "text": "not the answer"}
    strict = Strict(answer(new, call(1)), answer(new, message('{"a": 1}')))
    got = await Server(strict, api="responses").ask(tools=Tools())
    assert strict.wrong == [] and got.text == '{"a": 1}'
    assert new in strict.sent[1]["input"]


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"output": None},
        {"output": "text"},
        {"output": [5]},
        {"output": [{"type": "message"}]},
        {"output": [{"type": "function_call", "name": "unit_logs"}]},
        {"choices": [{"message": {"content": "{}"}}]},
        [],
    ],
)
async def test_an_unexpected_shape(body: Any) -> None:
    strict = Strict(httpx.Response(200, json=body))
    error = await Server(strict, api="responses").error(tools=Tools())
    assert error.startswith("unexpected response shape; ")


async def test_tokens_written_to_the_cache() -> None:
    counts = usage(100, 20, cached=30)
    counts["input_tokens_details"]["cache_write_tokens"] = 50
    strict = Strict(answer(message("{}"), usage=counts))
    got = await Server(strict, api="responses").ask()
    assert got.kinds == {"input": 20, "cache_write": 50, "cache_read": 30, "output": 20}


async def test_the_tokens_of_two_rounds() -> None:
    strict = Strict(
        answer(call(1), usage=usage(100, 20)),
        answer(message("{}"), usage=usage(150, 30, cached=100)),
    )
    got = await Server(strict, api="responses").ask(tools=Tools())
    assert got.tokens == 300
    assert got.kinds == {"input": 150, "cache_write": 0, "cache_read": 100, "output": 50}


# -- servers that never name it ------------------------------------------------------------


async def test_a_server_that_never_names_it_gets_the_requests_of_before() -> None:
    """The bodies as the version before this change wrote them, key for key."""
    cut = {"choices": [{"message": {"content": "{"}, "finish_reason": "length"}]}
    made = [{"id": "1", "function": {"name": "unit_logs", "arguments": '{"unit": "a"}'}}]
    tool_call = {"choices": [{"message": {"tool_calls": made}}]}
    answers = [
        refuse(400, "Unsupported value: 'temperature' does not support 0.2"),
        httpx.Response(200, json=cut),
        httpx.Response(200, json=tool_call),
        chat_ok(),
    ]
    strict = Strict(chat=lambda: answers.pop(0))
    await Server(strict).ask(tools=Tools())
    assert paths(strict) == ["chat/completions"] * 4

    messages = [{"role": "system", "content": "Answer as JSON."}, *MESSAGES]
    function = {
        "name": Spec.name,
        "description": Spec.description,
        "parameters": Spec.parameters,
    }
    tools = [{"type": "function", "function": function}]

    def body(msgs: list[Any], limit: int, temperature: bool = True) -> bytes:
        out: dict[str, Any] = {"model": "m", "messages": msgs, "stream": False}
        out["max_tokens"] = limit
        if temperature:
            out["temperature"] = 0.2
        out |= {"tools": tools, "tool_choice": "auto"}
        return httpx.Request("POST", "http://llm.test", json=out).content

    grown = [
        *messages,
        {"role": "assistant", "content": None, "tool_calls": made},
        {"role": "tool", "tool_call_id": "1", "content": "a line 1"},
    ]
    assert strict.chat_sent == [
        body(messages, 4000),
        body(messages, 4000, temperature=False),
        body(messages, 8000, temperature=False),
        body(grown, 8000, temperature=False),
    ]
