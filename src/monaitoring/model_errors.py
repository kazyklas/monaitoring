"""What an OpenAI-compatible model server said when it refused, and what a person can do.

The words of the server are text from outside: they can hold the key, the address and the
prompt. `clean()` is the only way from them into an error.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
from collections.abc import Callable, Iterable
from typing import Any

import httpx

from .config import ProviderConfig
from .trust import causes

MAX_REASON = 200  # characters of the server's words in an error
MAX_SCANNED = 16 * 1024  # of them are looked at (redaction runs on the event loop)

_CONTEXT = re.compile(
    r"maximum (context|model) length|context[ _-]?(window|length|size|limit)"
    r"|contextwindowexceeded|exceed\w*[^.]{0,60}\bcontext\b"
    r"|(prompt|input|context|request|messages?)\b[^.]{0,40}\btoo (long|large)\b"
    r"|too many (input |prompt )?tokens"
)
_OUTPUT_LIMIT = re.compile(
    r"max(_completion|_output)?_tokens\b[^.]{0,80}?"
    r"(too (large|high|big)|cannot be greater|must be (less|at most)|supports at most)"
    r"|max_output_tokens\b[^.]{0,80}?above maximum"  # the Responses API
)
# The size a refusal names: "context size (8192 tokens)", "maximum context length is 8192".
_WINDOW = re.compile(
    r"(?:context (?:size|length|window)|n_ctx)(?: is| of)?[\s\"':=(]{0,4}(\d{3,8})"
)
# What a refusal can name, in the order in which it is left out.
FEATURES = (
    ("max_tokens", re.compile(r"\bmax(_completion)?_tokens\b")),
    ("temperature", re.compile(r"\btemperature\b")),
    ("response_format", re.compile(r"response_format|json[ _-](object )?mode|json_object")),
    (
        "tools",
        re.compile(r"\btools?\b|tool_choice|tool[ _-](choice|calls?|calling|use)|function.?call"),
    ),
)
# The same for the Responses API, where the fields have other names.
OUTPUT_FIELD = re.compile(r"\bmax_output_tokens\b")
INCLUDE = re.compile(r"encrypted[ _]content|['\"`]include['\"`]|\binclude\[|\bbody\.include\b")
TEXT_FORMAT = re.compile(r"text\.format|response_format|json[ _-](object )?mode|json_object")
# A refusal of chat/completions that says where to go instead.
_RESPONSES = re.compile(r"\bv1/responses\b|\bresponses api\b")
_NO_MODEL = re.compile(r"not found|does not exist|no such|unknown model|not a valid|invalid model")
# Starts only at the start of a run, so that "a.a.a. ..." is not scanned from every letter.
_URL = re.compile(r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.IGNORECASE)


def read(content: bytes) -> tuple[str, str]:
    """(the server's words, its error codes) from the body of a refusal. An HTML page (a
    proxy) says nothing useful and gives no words."""
    text = content.decode("utf-8", errors="replace").strip()
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict):
        words, codes = _from_json(data)
        if words:
            return words[:MAX_SCANNED], codes[:200]
    return ("" if text.startswith("<") else text[:MAX_SCANNED]), ""


def _from_json(data: dict[str, Any]) -> tuple[str, str]:
    error = data.get("error")
    if isinstance(error, dict):  # OpenAI, vLLM, llama.cpp, LiteLLM, OpenRouter
        words = [error.get("message")]
        meta = error.get("metadata")
        if isinstance(meta, dict):
            words.append(meta.get("raw"))  # OpenRouter: what its provider said
        codes = " ".join(str(error[k]) for k in ("type", "code") if error.get(k))
        return ": ".join(w for w in words if isinstance(w, str) and w), codes
    if isinstance(error, str):  # Ollama, LM Studio
        return error, ""
    if isinstance(data.get("message"), str):  # older vLLM
        return data["message"], str(data.get("type") or "")
    detail = data.get("detail")  # servers made with FastAPI
    if isinstance(detail, str):
        return detail, ""
    if isinstance(detail, list):
        found = []
        for item in detail[:5]:
            if isinstance(item, dict) and isinstance(item.get("msg"), str):
                loc = item.get("loc")
                where = ".".join(str(p) for p in loc) + ": " if isinstance(loc, list) else ""
                found.append(where + item["msg"])
        return ", ".join(found), ""
    return "", ""


def clean(words: str, redact: Callable[[str], str], cfg: ProviderConfig, key: str | None) -> str:
    """One line of at most MAX_REASON characters: redacted first, then cut, without the key
    and without the address."""
    text = words
    if key and len(key) >= 8:  # "ollama" or "x", dummy keys, would eat plain words
        text = text.replace(key, "(key)")
    text = redact(text)
    text = _URL.sub("(address)", text)
    for part in _address_parts(cfg):
        text = text.replace(part, "(address)")
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    if len(text) > MAX_REASON:
        cut = text[: MAX_REASON - 1]
        space = cut.rfind(" ")
        text = (cut[:space] if space > MAX_REASON // 2 else cut) + "…"
    return text.rstrip(" .;:,")


def _address_parts(cfg: ProviderConfig) -> Iterable[str]:
    if cfg.url is None:
        return []
    url = httpx.URL(str(cfg.url))
    parts = [url.password, host_port(url)]
    if "." in url.host or ":" in url.host:  # a short name like "llm" is also a plain word
        parts.append(url.host)
    return [p for p in parts if p]


def host_port(url: httpx.URL) -> str:
    """Never more of the address than this: the rest can hold a password."""
    host = f"[{url.host}]" if ":" in url.host else url.host
    return f"{host}:{url.port or (443 if url.scheme == 'https' else 80)}"


def context_error(status: int, text: str) -> bool:
    """Is it about the length of the prompt? Then no feature of the request is at fault."""
    return status in (400, 413, 422, 500) and _CONTEXT.search(text) is not None


def context_limit(text: str) -> int | None:
    """The size of the context that a refusal names, if it does."""
    found = _WINDOW.search(text)
    return int(found[1]) if found else None


def output_limit_error(text: str) -> bool:
    """`max_tokens` itself is above what the model allows."""
    return _OUTPUT_LIMIT.search(text) is not None


def names_responses(status: int, text: str) -> bool:
    """Does this refusal send us to the Responses API? Such a refusal often names the tools
    or `reasoning_effort` too: then nothing of the request is at fault."""
    return status in (400, 403, 404, 422) and _RESPONSES.search(text) is not None


def message(what: str, words: str, hint: str) -> str:
    """First what happened, then the words of the server, then one hint."""
    return f"{what}: {words}; {hint}" if words else f"{what}; {hint}"


def hint(status: int, words: str, codes: str, cfg: ProviderConfig) -> str:
    model = cfg.model or ""
    low = words.lower()
    if status in (401, 403):
        if cfg.api_key_file is None and cfg.api_key_env is not None:
            return "check the key in the variable named by `api_key_env`"
        return "check `api_key_file`"
    if status in (400, 404) and _NO_MODEL.search(low) and "model" in low:
        url = httpx.URL(str(cfg.url))
        if url.port == 11434 or re.search(r"model ['\"][^'\"]+['\"] not found", low):
            return f"run `ollama pull {model}` where Ollama runs"
        return "check `model`"
    if status in (404, 405) and cfg.api == "responses":
        return "check `url`; a server without /responses needs `api: auto`"
    if status == 404 or 300 <= status < 400:
        return "check `url`, it normally ends with /v1"
    if status == 429:
        if "insufficient_quota" in codes or "insufficient_quota" in low:
            return "the quota is used up: check the plan and the bill at the provider"
        return "wait a few minutes, or add `fallbacks` if the server often gets too many requests"
    if status in (502, 503, 504):
        return "try again when the server is less busy or has loaded the model"
    if status in (400, 422):
        return "check `model` and `url`, and the log of the model server"
    return "look at the log of the model server"


def transport_error(exc: Exception, cfg: ProviderConfig) -> str:
    """What to say when no answer came at all."""
    url = httpx.URL(str(cfg.url))
    at = host_port(url)
    if isinstance(exc, httpx.ConnectTimeout):
        return (
            f"nothing answered at {at} within {cfg.timeout_s:g} s; "
            "check `url` and that the server runs"
        )
    if isinstance(exc, httpx.TimeoutException | TimeoutError):
        return (
            f"no answer from {at} within {cfg.timeout_s:g} s; "
            "raise `timeout_s` or take a smaller model"
        )
    found = list(causes(exc))
    if any(isinstance(c, ssl.SSLCertVerificationError) for c in found) or (
        "CERTIFICATE_VERIFY_FAILED" in str(exc)
    ):
        return (
            f"the certificate of {at} is not accepted; give the server a certificate that "
            "this computer trusts, or check `url`"
        )
    if any(isinstance(c, ssl.SSLError) for c in found):
        return f"no TLS connection to {at}; check whether `url` starts with http or https"
    if any(isinstance(c, socket.gaierror) for c in found):
        return f"the name {url.host} cannot be resolved; check `url`"
    if isinstance(exc, httpx.ConnectError):
        server = "Ollama" if url.port == 11434 else "the model server"
        return f"nothing answers at {at}; is {server} running?"
    return (
        f"the connection to {at} broke ({type(exc).__name__}); look at the log of the model server"
    )
