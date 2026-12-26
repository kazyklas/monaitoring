"""How a `webhook` channel proves who sends: the bearer token, the signature in the form of
Standard Webhooks (https://www.standardwebhooks.com/) and the headers from a file.

The rules are here once, for the channel that sends and for the check of the config. Nothing
here logs or puts a value into an error text.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

# Shorter keys can be guessed; Standard Webhooks asks for at least 192 bits.
MIN_KEY_BYTES = 24
MAKE_KEY = 'echo "whsec_$(openssl rand -base64 32)"'
_NAME = re.compile(r"[A-Za-z0-9-]+")
# Printable ASCII and tabs: anything else makes the HTTP library fail at every send.
_VALUE = re.compile(r"[\x20-\x7e\t]+")
# Set by monaitoring itself or by the HTTP library.
_OWN = {"host", "content-length", "content-type", "transfer-encoding"}


def usable_value(value: str | None) -> bool:
    """Whether a token can be sent in a header."""
    return bool(value) and _VALUE.fullmatch(value or "") is not None


def signing_key(text: str) -> bytes | None:
    """The key in a `secret_file`: base64, with or without `whsec_` before it, as the
    libraries of the receivers read it. None when it is not a good one."""
    try:
        key = base64.b64decode(text.strip().removeprefix("whsec_"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return key if len(key) >= MIN_KEY_BYTES else None


def signature(key: bytes, message_id: str, timestamp: int, body: bytes) -> str:
    content = f"{message_id}.{timestamp}.".encode() + body
    return "v1," + base64.b64encode(hmac.new(key, content, hashlib.sha256).digest()).decode()


def parse_headers(
    text: str, *, with_token: bool
) -> tuple[list[tuple[str, str]], list[tuple[int, str]]]:
    """The lines `Name: value` of a `headers_file`, and for each line that cannot be used its
    number and why. The reason never holds anything of the line: the values are secrets, and
    a line that is wrong may be a value as a whole."""
    headers: list[tuple[str, str]] = []
    bad: list[tuple[int, str]] = []
    seen: set[str] = set()
    for number, line in enumerate(text.split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, colon, value = line.partition(":")
        value = value.strip()
        low = name.lower()
        if not colon or not _NAME.fullmatch(name):
            why = "it is not `Name: value`, with only letters, digits and `-` in the name"
        elif low in _OWN or low.startswith("webhook-"):
            why = "monaitoring sets this header itself"
        elif low == "authorization" and with_token:
            why = "`token` sets `Authorization` too; keep only one of them"
        elif low in seen:
            why = "this header is in an earlier line too"
        elif not _VALUE.fullmatch(value):
            why = "the value is empty or has characters other than plain ASCII"
        else:
            seen.add(low)
            headers.append((name, value))
            continue
        bad.append((number, why))
    return headers, bad
