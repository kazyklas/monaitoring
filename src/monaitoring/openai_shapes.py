"""The two shapes of OpenAI's API, for the `openai` provider: chat completions, which every
OpenAI-compatible server knows, and the Responses API, which OpenAI's newest models need
for tools.

A shape is one conversation: it builds the request, reads the answer and adds the results
of the tools. Everything else (a busy server, parts that are left out, a cut-off answer,
the sizes, the error texts, the count of tokens) is written once, in providers.py.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, ClassVar

from . import model_errors
from .tools import ToolSpec

TOO_LONG_MARK = "(left out: too long)"  # instead of an old tool result
OTHER_MODEL = "take another model or add `fallbacks`"


@dataclass(frozen=True)
class Call:
    id: str
    name: str
    arguments: dict[str, Any] | None  # None: not a JSON object


@dataclass(frozen=True)
class Answer:
    text: str
    calls: list[Call] = field(default_factory=list)
    cut: bool = False  # cut off at the limit of the answer


class NoAnswer(Exception):
    """The answer says why there is none: what happened, the server's words, what to do."""

    def __init__(self, what: str, words: str = "", advice: str = OTHER_MODEL) -> None:
        super().__init__(what)
        self.what, self.words, self.advice = what, words, advice


def _storable(text: str) -> str:
    return text.encode("utf-8", "replace").decode()  # half an emoji cannot be stored


def _text(content: Any) -> str:
    """The words of an answer. Some servers send them in parts."""
    if isinstance(content, list):
        parts = [p.get("text") for p in content if isinstance(p, dict)]
        content = "".join(p for p in parts if isinstance(p, str))
    return _storable(content) if isinstance(content, str) else ""


def _arguments(raw: Any) -> dict[str, Any] | None:
    """Of a tool call: JSON in a text, or with some servers the object itself."""
    try:
        args = json.loads(raw or "{}") if not isinstance(raw, dict) else raw
    except (TypeError, ValueError, RecursionError):
        return None
    return args if isinstance(args, dict) else None


class Conversation:
    """`items` is what is sent: the system text, the messages, then what the run added."""

    api: ClassVar[str]
    path: ClassVar[str]
    # Is it noticed when the server cut the prompt without a word? Only local servers do.
    checks_cut: ClassVar[bool] = False
    result_key: ClassVar[str]  # where the text of a tool result is

    def __init__(self, system: str, messages: list[dict[str, str]]) -> None:
        self.items: list[dict[str, Any]] = [{"role": "system", "content": system}, *messages]
        self.grown = False  # have results of tools been added?

    def body(
        self,
        model: str,
        limit: int,
        off: set[str],
        specs: list[ToolSpec],
        exhausted: bool,
        json_output: bool,
    ) -> dict[str, Any]:
        """The request, without the parts in `off`."""
        raise NotImplementedError

    def parts(self, body: dict[str, Any]) -> list[tuple[str, re.Pattern[str], bool]]:
        """What a refusal can name, in the order in which it is left out: (the part, the
        words for it, was it sent)."""
        raise NotImplementedError

    def read(self, data: Any) -> Answer:
        """Raises NoAnswer, or KeyError and the like for a wrong shape."""
        raise NotImplementedError

    def add(self, results: list[str]) -> None:
        """The answer that was read last, and one result for each of its calls."""
        raise NotImplementedError

    def _chars(self, item: dict[str, Any]) -> int:
        raise NotImplementedError

    def _is_result(self, item: dict[str, Any]) -> bool:
        raise NotImplementedError

    def size(self) -> int:
        """Characters of everything that is sent."""
        return sum(map(self._chars, self.items))

    def trim(self, room_chars: int) -> None:
        """Replaces the oldest tool results with one line until the run fits, and cuts the
        newest when that is not enough. The question, the evidence and what the server sent
        stay."""
        key = self.result_key
        over = self.size() - self._chars(self.items[0]) - room_chars
        results = [m for m in self.items if self._is_result(m)]
        for m in results[:-1]:
            if over <= 0:
                return
            if len(m[key]) > len(TOO_LONG_MARK):
                over -= len(m[key]) - len(TOO_LONG_MARK)
                m[key] = TOO_LONG_MARK
        if over > 0 and results:
            last = results[-1]
            keep = len(last[key]) - over - len(TOO_LONG_MARK) - 1
            # The end of a log says the most.
            last[key] = f"{TOO_LONG_MARK}\n{last[key][-keep:]}" if keep > 0 else TOO_LONG_MARK


class Chat(Conversation):
    """`POST {url}/chat/completions`."""

    api = "chat"
    path = "/chat/completions"
    checks_cut = True
    result_key = "content"

    def body(
        self,
        model: str,
        limit: int,
        off: set[str],
        specs: list[ToolSpec],
        exhausted: bool,
        json_output: bool,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"model": model, "messages": self.items, "stream": False}
        # "max_tokens" left out means: send `max_completion_tokens` instead.
        body["max_completion_tokens" if "max_tokens" in off else "max_tokens"] = limit
        if "temperature" not in off:
            body["temperature"] = 0.2
        if specs:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": s.name,
                        "description": s.description,
                        "parameters": s.parameters,
                    },
                }
                for s in specs
            ]
            body["tool_choice"] = "none" if exhausted else "auto"
        if json_output and not specs and "response_format" not in off:
            body["response_format"] = {"type": "json_object"}
        return body

    def parts(self, body: dict[str, Any]) -> list[tuple[str, re.Pattern[str], bool]]:
        parts = []
        for feature, pattern in model_errors.FEATURES:
            sent = feature in body
            if feature == "max_tokens":  # only the field that was sent
                name = "max_tokens" if "max_tokens" in body else "max_completion_tokens"
                pattern, sent = re.compile(rf"\b{name}\b"), True
            parts.append((feature, pattern, sent))
        return parts

    def read(self, data: Any) -> Answer:
        choice = data["choices"][0]
        message = choice["message"]
        text = _text(message.get("content"))
        calls = []
        for call in message.get("tool_calls") or []:
            function = call["function"]
            name = str(function.get("name") or "")
            calls.append(Call(call.get("id", ""), name, _arguments(function.get("arguments"))))
        self._last = (text, message.get("tool_calls"))
        return Answer(text, calls, choice.get("finish_reason") == "length")

    def add(self, results: list[str]) -> None:
        text, made = self._last
        self.items.append({"role": "assistant", "content": text or None, "tool_calls": made})
        for call, result in zip(made, results, strict=True):
            self.items.append(
                {"role": "tool", "tool_call_id": call.get("id", ""), "content": result}
            )
        self.grown = True

    def _chars(self, item: dict[str, Any]) -> int:
        calls = item.get("tool_calls")
        return len(item.get("content") or "") + (len(json.dumps(calls)) if calls else 0)

    def _is_result(self, item: dict[str, Any]) -> bool:
        return item.get("role") == "tool"


class Responses(Conversation):
    """`POST {url}/responses`. Nothing is kept at the server (`store: false`), so every
    request carries the whole conversation, with everything the server sent before,
    unchanged: a reasoning model needs its thoughts back."""

    api = "responses"
    path = "/responses"
    result_key = "output"

    def body(
        self,
        model: str,
        limit: int,
        off: set[str],
        specs: list[ToolSpec],
        exhausted: bool,
        json_output: bool,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": model,
            "input": self.items,
            "max_output_tokens": limit,  # the thinking of the model counts too
            "store": False,
        }
        if "include" not in off:
            body["include"] = ["reasoning.encrypted_content"]
        if specs:
            # Without `strict: false` strict mode is tried, which wants every parameter.
            body["tools"] = [
                {
                    "type": "function",
                    "name": s.name,
                    "description": s.description,
                    "parameters": s.parameters,
                    "strict": False,
                }
                for s in specs
            ]
            body["tool_choice"] = "none" if exhausted else "auto"
        if json_output and not specs and "response_format" not in off:
            body["text"] = {"format": {"type": "json_object"}}
        return body

    def parts(self, body: dict[str, Any]) -> list[tuple[str, re.Pattern[str], bool]]:
        words = dict(model_errors.FEATURES)
        return [
            # Named so that nothing else is left out in its place.
            ("max_tokens", model_errors.OUTPUT_FIELD, False),
            ("include", model_errors.INCLUDE, "include" in body),
            ("response_format", model_errors.TEXT_FORMAT, "text" in body),
            ("tools", words["tools"], "tools" in body),
        ]

    def read(self, data: Any) -> Answer:
        error = data.get("error")
        if error or data.get("status") == "failed":
            # Only the words of the error: the rest of the body can quote the evidence.
            words = error.get("message") if isinstance(error, dict) else error
            raise NoAnswer(
                "the server answered with an error",
                words[: model_errors.MAX_SCANNED] if isinstance(words, str) else "",
                "look at the log of the model server",
            )
        output = data["output"]
        if not isinstance(output, list):
            raise TypeError("output is no list")
        texts, refusals, calls = [], [], []
        for item in output:
            kind = item.get("type")
            if kind == "function_call":
                name = str(item.get("name") or "")
                calls.append(Call(item["call_id"], name, _arguments(item.get("arguments"))))
            elif kind == "message":
                for part in item["content"]:
                    if part.get("type") == "output_text":
                        texts.append(part.get("text"))
                    elif part.get("type") == "refusal":
                        refusals.append(part.get("refusal"))
        text = _storable("".join(t for t in texts if isinstance(t, str)))
        cut = False
        if data.get("status") == "incomplete":
            details = data.get("incomplete_details")
            reason = details.get("reason") if isinstance(details, dict) else None
            if reason == "content_filter":
                raise NoAnswer("the content filter of the server stopped the answer")
            if reason not in (None, "max_output_tokens"):
                why = str(reason)[: model_errors.MAX_SCANNED]
                raise NoAnswer("the server did not finish the answer", why)
            cut = True
        if refusals and not text and not calls:
            words = " ".join(r for r in refusals if isinstance(r, str))
            raise NoAnswer("the model refused to answer", words[: model_errors.MAX_SCANNED])
        self._last = (output, calls)
        return Answer(text, calls, cut)

    def add(self, results: list[str]) -> None:
        output, calls = self._last
        self.items.extend(output)  # also what was not read
        for call, result in zip(calls, results, strict=True):
            self.items.append(
                {"type": "function_call_output", "call_id": call.id, "output": result}
            )
        self.grown = True

    def _chars(self, item: dict[str, Any]) -> int:
        if item.get("type") == "function_call_output":
            return len(item["output"])
        if "type" not in item:  # a message of ours
            return len(item.get("content") or "")
        # Of the server, thoughts included: too high rather than too low.
        return len(json.dumps(item))

    def _is_result(self, item: dict[str, Any]) -> bool:
        return item.get("type") == "function_call_output"


SHAPES: dict[str, type[Conversation]] = {Chat.api: Chat, Responses.api: Responses}
