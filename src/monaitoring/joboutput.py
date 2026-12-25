"""The output of a job as it is kept: its end, cleaned, and without secrets.

Used by the monitor for what arrives and by `monaitoring job` before it sends. Standard
library and redact.py only, so that the wrapper starts fast.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from .models import DIRECTION

MAX_OUTPUT_BYTES = 10_000  # of one run
MAX_OUTPUT_LINES = 50  # what `monaitoring job` sends
# Read before the redaction and the cut: a secret that the start of this window splits is
# far from what is kept.
WINDOW_BYTES = 64 * 1024

_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])")
_CONTROL = re.compile(rf"[\x00-\x08\x0b-\x1f\x7f-\x9f{DIRECTION}]")
_KEY_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")


def _decode(data: bytes, truncated: bool) -> str:
    if truncated:
        # Whole lines only: half a line can hold half a secret that nothing recognises.
        newline = data.find(b"\n")
        if 0 <= newline < len(data) - 1:
            data = data[newline + 1 :]
        else:
            found = re.search(rb"\s", data[:-1])
            data = data[found.end() :] if found else data
        start = 0
        while start < min(len(data), 3) and 0x80 <= data[start] < 0xC0:  # half a character
            start += 1
        data = data[start:]
    return data.decode("utf-8", errors="replace")


def _tidy(text: str) -> str:
    """What a terminal would show: of a progress line only its last state, no colours."""
    text = _ESCAPES.sub("", text.replace("\r\n", "\n"))
    if "\r" in text:
        text = "\n".join(line.rstrip("\r").rpartition("\r")[2] for line in text.split("\n"))
    text = _CONTROL.sub("", text)
    # The end of a key whose start was cut off: what is before it is the key itself.
    end = _KEY_END.search(text)
    if end and "PRIVATE KEY-----" not in text[: end.start()]:
        text = "[part of a private key left out]" + text[end.end() :]
    return text


def _last(text: str, max_bytes: int, max_lines: int | None) -> str:
    text = text.strip("\n")
    if max_lines is not None:
        text = "\n".join(text.split("\n")[-max_lines:])
    data = text.encode("utf-8", errors="replace")
    if len(data) > max_bytes:
        text = data[-max_bytes:].decode("utf-8", errors="ignore")
    return text


def clean_output(
    data: bytes,
    redact: Callable[[str], str],
    *,
    truncated: bool = False,
    tokens: Iterable[str] = (),
    max_lines: int | None = None,
) -> str:
    """The end of `data` (the newest bytes of the output; `truncated`: there was more before),
    redacted and then cut."""
    if len(data) > WINDOW_BYTES:
        data, truncated = data[-WINDOW_BYTES:], True
    text = _tidy(_decode(data, truncated))
    for token in tokens:
        text = text.replace(token, "«redacted:token»")
    return _last(redact(text), MAX_OUTPUT_BYTES, max_lines)
