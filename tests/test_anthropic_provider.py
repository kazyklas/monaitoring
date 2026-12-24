"""The `anthropic` provider against a stand-in for the Messages API that streams. No test
calls the real API or needs a key."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

import pytest

from monaitoring import providers
from monaitoring.config import ModelConfig, ProviderConfig, parse_config
from monaitoring.diagnosis import Diagnoser
from monaitoring.engine import Engine
from monaitoring.metrics import Metrics
from monaitoring.models import Incident, Severity, Signal, SignalStatus, utcnow
from monaitoring.providers import AnthropicProvider, ProviderError, TooLong
from monaitoring.store import Store

pytest.importorskip("anthropic")

EVIDENCE = (
    '#1: finance\n\n<evidence part="logs">\n' + "evidence line\n" * 400 + "</evidence>\n\n"
    "Return the JSON object now."
)
USAGE = {
    "input_tokens": 3,
    "cache_creation_input_tokens": 100,
    "cache_read_input_tokens": 1000,
    "output_tokens": 1,
}


@dataclass
class Reply:
    stop: str | None = "end_turn"
    text: str = '{"summary": "x"}'
    tool: bool = False
    status: int = 200
    error: str = ""
    kind: str = "invalid_request_error"
    headers: dict[str, str] = field(default_factory=dict)
    extra: list[dict[str, Any]] = field(default_factory=list)  # blocks before the text
    hang: bool = False  # never answers
    endless: bool = False  # never stops sending
    stream_error: str = ""  # an error event after a 200
    cut: bool = False  # the connection closes in the middle


TOOL = Reply(stop="tool_use", tool=True)


def events(reply: Reply, number: int) -> bytes:
    def event(name: str, data: dict[str, Any]) -> bytes:
        return f"event: {name}\ndata: {json.dumps({'type': name, **data})}\n\n".encode()

    message = {"id": f"m{number}", "type": "message", "role": "assistant", "model": "m"}
    message |= {"content": [], "stop_reason": None, "stop_sequence": None, "usage": USAGE}
    out = event("message_start", {"message": message})
    if reply.stream_error:
        return out + event("error", {"error": {"type": reply.stream_error, "message": "busy"}})
    if reply.tool:
        block = {"type": "tool_use", "id": f"t{number}", "name": "unit_logs", "input": {}}
        delta = {"type": "input_json_delta", "partial_json": "{}"}
    else:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": reply.text}
    for index, start in enumerate([*reply.extra, block]):
        out += event("content_block_start", {"index": index, "content_block": start})
        if start is block:
            out += event("content_block_delta", {"index": index, "delta": delta})
        out += event("content_block_stop", {"index": index})
    if reply.cut:
        return out
    out += event(
        "message_delta",
        {"delta": {"stop_reason": reply.stop, "stop_sequence": None}, "usage": USAGE},
    )
    return out + event("message_stop", {})


class Api:
    def __init__(self) -> None:
        self.replies: list[Reply] = []
        self.raw: list[bytes] = []
        self.url = ""

    @property
    def bodies(self) -> list[dict[str, Any]]:
        return [json.loads(r) for r in self.raw]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with suppress(ConnectionError, asyncio.IncompleteReadError):
            head = (await reader.readuntil(b"\r\n\r\n")).decode().lower()
            size = int(head.split("content-length:")[1].split("\r\n")[0])
            self.raw.append(await reader.readexactly(size))
            reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
            if reply.hang:
                await reader.read()  # until the client gives up
                return
            if reply.status != 200:
                body = json.dumps(
                    {"type": "error", "error": {"type": reply.kind, "message": reply.error}}
                ).encode()
                extra = "".join(f"{k}: {v}\r\n" for k, v in reply.headers.items())
                writer.write(
                    f"HTTP/1.1 {reply.status} X\r\nContent-Type: application/json\r\n{extra}"
                    f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n".encode()
                    + body
                )
            else:
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                    b"Connection: close\r\n\r\n" + events(reply, len(self.raw))
                )
                while reply.endless:
                    writer.write(b'event: ping\ndata: {"type": "ping"}\n\n' * 100)
                    await writer.drain()
            await writer.drain()
        writer.close()


@pytest.fixture
async def api(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Api]:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "k" * 20)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    fake = Api()
    server = await asyncio.start_server(fake.serve, "127.0.0.1", 0)
    fake.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    yield fake
    server.close()


class Tools:
    def __init__(self, max_calls: int = 5) -> None:
        self.max_calls = max_calls
        self.calls: list[str] = []

    @property
    def exhausted(self) -> bool:
        return len(self.calls) >= self.max_calls

    def specs(self) -> list[Any]:
        parameters = {"type": "object", "properties": {}}
        spec = type("S", (), {"name": "unit_logs", "description": "d", "parameters": parameters})
        return [spec]

    async def call(self, name: str, args: Any) -> tuple[str, bool]:
        self.calls.append(name)
        return "a log line", True


def provider(api: Api, **keys: Any) -> AnthropicProvider:
    cfg = ProviderConfig(provider="anthropic", url=api.url, **{"timeout_s": 30} | keys)
    made = AnthropicProvider(cfg)

    async def no_wait(seconds: float) -> None:
        waited.append(seconds)

    waited: list[float] = []
    made.sleep = no_wait  # type: ignore[assignment]
    made.waited = waited  # type: ignore[attr-defined]
    return made


async def ask(made: AnthropicProvider, **keys: Any) -> Any:
    return await made.complete(
        "system", [{"role": "user", "content": EVIDENCE}], **{"json_output": True} | keys
    )


async def failure(made: AnthropicProvider, **keys: Any) -> str:
    with pytest.raises(ProviderError) as err:
        await ask(made, **keys)
    return str(err.value)


async def test_every_step_reads_the_same_first_bytes_from_the_cache(api: Api) -> None:
    api.replies = [TOOL, TOOL, Reply()]
    out = await ask(provider(api), tools=Tools(max_calls=2))
    assert out.text == '{"summary": "x"}' and len(api.raw) == 3
    first = api.bodies[0]
    mark = {"type": "ephemeral"}
    for raw, body in zip(api.raw, api.bodies, strict=True):
        assert body["cache_control"] == mark and body["stream"] is True
        assert body["messages"][0]["content"] == [
            {"type": "text", "text": EVIDENCE, "cache_control": mark}
        ]
        for part in (first["tools"], first["system"], first["messages"][0]):
            sent = json.dumps(part, separators=(",", ":"), ensure_ascii=False).encode()
            assert sent in raw
    assert api.bodies[2]["tool_choice"] == {"type": "none"}
    assert "parsed_output" not in api.raw[2].decode()
    assert out.kinds == {"input": 9, "cache_write": 300, "cache_read": 3000, "output": 3}
    assert out.tokens == 3312


async def test_one_pass_writes_nothing_to_the_cache_but_the_chat_does(api: Api) -> None:
    api.replies = [Reply()]
    await ask(provider(api))
    assert b"cache_control" not in api.raw[0]
    await ask(provider(api), json_output=False)
    await ask(provider(api), json_output=False)
    assert b"cache_control" in api.raw[1] and api.raw[1] == api.raw[2]


@pytest.mark.parametrize(
    ("set_to", "diagnosis", "chat"), [(None, "high", "low"), ("medium", "medium", "medium")]
)
async def test_effort(api: Api, set_to: str | None, diagnosis: str, chat: str) -> None:
    api.replies = [Reply()]
    await ask(provider(api, effort=set_to))
    await ask(provider(api, effort=set_to), json_output=False)
    assert [b["output_config"]["effort"] for b in api.bodies] == [diagnosis, chat]


def test_effort_goes_to_anthropic_fallbacks_only() -> None:
    tier = ModelConfig(
        provider="anthropic",
        effort="low",
        fallbacks=[{"provider": "openai"}, {"provider": "anthropic"}],
    )
    assert [c.effort for c in tier.chain()] == ["low", None, "low"]
    assert parse_config({}).models.default is None


@pytest.mark.parametrize("tools", [None, Tools()])
async def test_a_slow_answer_is_asked_for_once(api: Api, tools: Tools | None) -> None:
    api.replies = [Reply(hang=True)]
    said = await failure(provider(api, timeout_s=0.5), tools=tools)
    assert said.startswith("no answer from 127.0.0.1:") and "timeout_s" in said
    assert len(api.raw) == 1


async def test_the_limit_is_for_the_whole_run(api: Api) -> None:
    class Slow(Tools):
        async def call(self, name: str, args: Any) -> tuple[str, bool]:
            await asyncio.sleep(60)
            raise AssertionError

    api.replies = [TOOL]
    said = await failure(provider(api, timeout_s=1), tools=Slow())
    assert said.startswith("run took longer than 1 s; ")


@pytest.mark.parametrize("status", [429, 500, 502, 503, 529])
async def test_a_busy_api_is_asked_once_more(api: Api, status: int) -> None:
    api.replies = [Reply(status=status, headers={"retry-after": "3"}), Reply()]
    made = provider(api)
    assert (await ask(made)).text
    assert len(api.raw) == 2 and made.waited == [3]  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    ("reply", "requests"),
    [
        (Reply(status=529, error="Overloaded", kind="overloaded_error"), 2),
        (Reply(status=504, error="t", kind="timeout_error"), 1),
        (Reply(status=400, error="bad"), 1),
        (Reply(status=429, headers={"retry-after": "3600"}), 1),  # past the time limit
        (Reply(status=500, headers={"x-should-retry": "false"}), 1),
        (Reply(stream_error="overloaded_error"), 2),
    ],
)
async def test_how_often_a_refused_request_is_sent(api: Api, reply: Reply, requests: int) -> None:
    api.replies = [reply]
    await failure(provider(api))
    assert len(api.raw) == requests


@pytest.mark.parametrize(
    ("status", "words", "advice"),
    [
        (400, "Your credit balance is too low", "check the plan and the bill"),
        (400, "your workspace must have data retention enabled.", "claude-opus-5-5"),
        (401, "invalid x-api-key", "check the key"),
        (403, "not allowed to use this model", "check what this key may use"),
        (404, "model: nope", "check `model`"),
        (400, "bad thing", "check `model` and `effort`"),
    ],
)
async def test_the_reason_is_in_the_error(api: Api, status: int, words: str, advice: str) -> None:
    api.replies = [Reply(status=status, error=words)]
    said = await failure(provider(api))
    assert said.startswith(f"HTTP {status}: {words.rstrip('.')}; ") and advice in said


async def test_the_reason_is_redacted_and_short(api: Api) -> None:
    api.replies = [Reply(status=400, error=f"key {'k' * 20} at {api.url}/v1 " + "long " * 200)]
    said = await failure(provider(api))
    assert "k" * 20 not in said and "127.0.0.1" not in said
    assert len(said) < 350


async def test_an_error_inside_the_stream(api: Api) -> None:
    api.replies = [Reply(stream_error="overloaded_error")]
    said = await failure(provider(api))
    assert said == "the API answered with an error: busy; try again later, or add `fallbacks`"


async def test_cut_off(api: Api) -> None:
    api.replies = [Reply(stop="max_tokens", text='{"summary": "x')]
    said = await failure(provider(api))
    assert said.startswith("the answer was cut off at max_tokens (16000); ")
    api.replies = [Reply(stop="max_tokens")]  # the JSON is whole
    assert (await ask(provider(api))).text == '{"summary": "x"}'
    api.replies = [Reply(stop="max_tokens", text="Half a")]
    out = await ask(provider(api), json_output=False)
    assert out.text == "Half a\n\n(The answer was cut off at max_tokens (16000).)"


async def test_a_cut_off_tool_call_is_not_run(api: Api) -> None:
    api.replies = [Reply(stop="max_tokens", tool=True)]
    tools = Tools()
    assert "cut off" in await failure(provider(api), tools=tools)
    assert tools.calls == []


async def test_refused(api: Api) -> None:
    api.replies = [Reply(stop="refusal", text="")]
    assert await failure(provider(api)) == (
        "model declined the request; add `fallbacks` with another model"
    )


async def test_after_a_fallback_the_declined_tool_call_is_left_out(api: Api) -> None:
    before = {"type": "tool_use", "id": "gone", "name": "unit_logs", "input": {}}
    other = {"type": "fallback", "from": {"model": "a"}, "to": {"model": "b"}}
    api.replies = [Reply(stop="tool_use", tool=True, extra=[before, other]), Reply()]
    tools = Tools()
    await ask(provider(api), tools=tools)
    assert len(tools.calls) == 1
    assert b'"gone"' not in api.raw[1] and b'"fallback"' in api.raw[1]


@pytest.mark.parametrize(
    ("reply", "tokens"),
    [
        (Reply(status=400, error="prompt is too long: 1200000 tokens > 1000000 maximum"), None),
        (Reply(status=413, error="request too large"), None),
        (Reply(stop="model_context_window_exceeded", text='{"summary": "'), 1104),
    ],
)
async def test_too_long_is_left_to_the_diagnoser(
    api: Api, reply: Reply, tokens: int | None
) -> None:
    api.replies = [reply]
    with pytest.raises(TooLong, match="does not fit into the model") as err:
        await ask(provider(api))
    assert len(api.raw) == 1 and err.value.tokens == tokens
    assert sum((err.value.kinds or {}).values()) == (tokens or 0)


WINDOW_FULL = Reply(stop="model_context_window_exceeded", text='{"summary": "')
REFUSED_AS_LONG = Reply(status=400, error="prompt is too long: 1200000 tokens > 1000000 maximum")


def diagnoser(api: Api, **keys: Any) -> tuple[Diagnoser, Store, Incident]:
    """The real diagnoser and provider, with one incident that has a long log."""
    config = parse_config({"models": {"default": {"provider": "anthropic", "url": api.url} | keys}})
    store = Store(":memory:")
    made = Diagnoser(config, store, AnthropicProvider(config.models.default))
    made.metrics = Metrics(config)
    signal = Signal(
        source="systemd",
        subject="app.service",
        status=SignalStatus.FAILING,
        message="failed",
        severity=Severity.MAJOR,
        ts=utcnow(),
    )
    [event, *_] = Engine(store, config.notify_rules).process(signal)
    log = "\n".join(f"step {i} went by as it should, nothing to do" for i in range(2000))
    store.save_evidence(event.incident.id, {"unit_logs": log}, utcnow())
    return made, store, event.incident


def by_kind(made: Diagnoser) -> float:
    assert made.metrics is not None
    family = made.metrics.diagnosis_tokens_by_kind.collect()[0]
    return sum(s.value for s in family.samples if s.name.endswith("_total"))


def evidence_sent(body: dict[str, Any]) -> str:
    return str(body["messages"][0]["content"][0]["text"])


@pytest.mark.parametrize(("too_long", "tokens"), [(REFUSED_AS_LONG, 1104), (WINDOW_FULL, 2208)])
async def test_a_too_long_text_is_built_again(api: Api, too_long: Reply, tokens: int) -> None:
    api.replies = [too_long, Reply()]
    made, store, incident = diagnoser(api)
    await made.diagnose(incident, store.evidence_for(incident.id), 1, utcnow())
    [run] = store.diagnoses_for(incident.id)
    assert run.status == "done" and run.result is not None
    first, second = (evidence_sent(b) for b in api.bodies[:2])
    assert len(second) < len(first) * 0.6 and "left out" in second
    assert run.result["seen"]["source"] == "refusal" and run.result["seen"]["percent"] < 70
    # A diagnosis in one pass marks nothing, the shorter text like the first one.
    assert b"cache_control" not in api.raw[1]
    # What was thrown away is counted too, in all and by kind.
    assert run.tokens == tokens
    assert by_kind(made) == run.tokens


async def test_a_text_that_stays_too_long_fails_after_two_halvings(api: Api) -> None:
    api.replies = [REFUSED_AS_LONG]
    made, store, incident = diagnoser(api)
    await made.diagnose(incident, store.evidence_for(incident.id), 1, utcnow())
    [run] = store.diagnoses_for(incident.id)
    assert run.status == "failed" and "does not fit into the model" in (run.error or "")
    sizes = [len(evidence_sent(b)) for b in api.bodies]
    assert len(sizes) == 3 and sizes[0] > sizes[1] > sizes[2]


async def test_the_chat_builds_a_shorter_text_too(api: Api) -> None:
    api.replies = [REFUSED_AS_LONG, Reply(text="Restart it.")]
    made, store, incident = diagnoser(api)
    for role, text in (("user", "what now?"), ("assistant", "Look."), ("user", "and then?")):
        store.add_message(incident.id, role, text, utcnow())
    assert await made.answer(incident, "and then?") == "Restart it."
    first, second = api.bodies
    assert len(evidence_sent(second)) < len(evidence_sent(first)) * 0.6
    assert second["messages"][0]["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert second["messages"][1:] == first["messages"][1:]  # the talk is kept


async def test_all_tries_share_the_time(api: Api) -> None:
    api.replies = [REFUSED_AS_LONG, Reply(hang=True)]
    made, store, incident = diagnoser(api, timeout_s=4)
    clock = asyncio.get_running_loop().time
    started = clock()
    await made.diagnose(incident, store.evidence_for(incident.id), 1, utcnow())
    assert clock() - started < 4 + 2
    [run] = store.diagnoses_for(incident.id)
    assert run.status == "failed" and len(api.raw) == 2
    assert "longer than 4 s" in (run.error or "") or "within 4 s" in (run.error or "")


NO_EFFORT = Reply(status=400, error="output_config.effort: Extra inputs are not permitted")
NO_FALLBACKS = Reply(status=400, error="fallbacks: Extra inputs are not permitted")


@pytest.mark.parametrize(
    ("refusals", "gone"),
    [
        ([NO_EFFORT], {"output_config"}),
        (
            [Reply(status=400, error="This model does not support the effort parameter.")],
            {"output_config"},
        ),
        ([NO_FALLBACKS], {"fallbacks"}),
        (
            [Reply(status=400, error="'m' does not support the `fallbacks` parameter.")],
            {"fallbacks"},
        ),
        ([NO_EFFORT, NO_FALLBACKS], {"output_config", "fallbacks"}),
    ],
)
async def test_a_part_the_model_does_not_take_is_left_out(
    api: Api, refusals: list[Reply], gone: set[str]
) -> None:
    api.replies = [*refusals, Reply()]
    made = provider(api)
    assert (await ask(made)).text == '{"summary": "x"}'
    assert (await ask(made)).text == '{"summary": "x"}'  # remembered: one request
    assert len(api.raw) == len(refusals) + 2
    for body in api.bodies[len(refusals) :]:
        assert {"output_config", "fallbacks"} - set(body) == gone


@pytest.mark.parametrize("set_to", ["low", None])
async def test_the_log_says_once_that_effort_is_not_used(
    api: Api, caplog: pytest.LogCaptureFixture, set_to: str | None
) -> None:
    api.replies = [NO_EFFORT, Reply()]
    made = provider(api, effort=set_to)
    await ask(made)
    await ask(made)
    said = [r for r in caplog.records if "does not take `effort`" in r.getMessage()]
    assert len(said) == (1 if set_to else 0)


async def test_a_refusal_that_does_not_go_away_ends(api: Api) -> None:
    api.replies = [Reply(status=400, error="effort and fallbacks: no")]
    assert "HTTP 400" in await failure(provider(api))
    assert len(api.raw) == 3


async def test_a_stream_that_ends_early(api: Api) -> None:
    api.replies = [Reply(cut=True)]
    assert "ended early" in await failure(provider(api))


async def test_an_endless_answer(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(providers, "MAX_STREAM_BYTES", 2 * 1024 * 1024)
    api.replies = [Reply(endless=True, cut=True)]
    assert "larger than 2 MiB" in await failure(provider(api))


async def test_nothing_answers(api: Api) -> None:
    made = provider(api)
    made.cfg = ProviderConfig(provider="anthropic", url="http://127.0.0.1:1", timeout_s=30)
    assert (await failure(made)).startswith("nothing answers at 127.0.0.1:1; check `url`")
