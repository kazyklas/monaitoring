"""Redaction: secrets never reach a prompt, the store or the dashboard.

Two layers. Values read from the files in `redact.files` are replaced wherever they appear
(`«redacted:NAME»`, NAME being the env key or the file name), which catches secrets with no
recognisable shape. Patterns then catch the usual shapes: bearer tokens, API keys, passwords
in URLs, private keys, and `*_SECRET=` / `password: ...` style assignments.

Everything is cleaned at the entrance (`Monitor.emit()` for signals), before it is stored or
sent. The redactor is kept in memory (`RedactorCache`); the files are looked at again at most
every 60 s, so a rotated secret is picked up without a restart.

Watched things (`source`, `subject`) are never redacted: they are the identity of a problem.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MIN_VALUE_LEN = 6  # shorter values ("true", "8080") would redact half the logs
MAX_FILE_BYTES = 256 * 1024
RECHECK_S = 60  # how often the files are looked at for changes
MAX_DEPTH = 20  # deeper nesting is dropped, so a hostile payload cannot exhaust the stack

# Every pattern runs in time proportional to the text: redaction runs on the event loop and a
# log line can be anything. So no pattern may scan the same characters from many starting
# points. Start at the key word or a literal, and consume a scanned run even when it turns out
# to be no secret (the replacement then puts it back unchanged).
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
# Starts at "://", not at the scheme. The password may contain "/" (base64 secrets do); a
# rare URL with "@" in its path then loses its port and path to the mark, which is the safe
# way to be wrong.
_URL_PASSWORD = re.compile(
    r"(?P<pre>(?<=[a-z0-9+.-])://[^\s:/@]++:)(?P<val>[^\s@]++)(?P<at>@?)", re.I
)
_BEARER = re.compile(r"(?P<pre>\b(?:bearer|token)\s++)[A-Za-z0-9._~+/=-]{12,}+", re.I)
_AUTH_HEADER = re.compile(
    r"(?P<pre>\bauthorization\s*+[:=]\s*+)(?:(?:basic|bearer)\s*+)?\S++", re.I
)
_SECRET_WORDS = (
    r"(?:secret|password|passwd|pwd|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|credential)"
)
# The same names as keys of structured data ({"password": "..."}), where no "=" shows it.
_SECRET_KEY = re.compile(_SECRET_WORDS + r"|authorization", re.I)
# A number is only a secret when the name ends with the word: "tokens: 512" is a useful count.
_SECRET_NUMBER_KEY = re.compile(r"(?:" + _SECRET_WORDS + r"|authorization)\Z", re.I)
_ASSIGN = re.compile(
    r"(?P<name>" + _SECRET_WORDS + r"[\w.-]*+)"
    r"(?:(?P<sep>[\"']?\s*+[:=]\s*+[\"']?)(?P<val>[^\s\"',;&]{4,}+))?",
    re.I,
)
# Text without any of these (casefolded) cannot match `_ASSIGN`. None contains an "i", which
# Unicode case rules would make harder.
_ASSIGN_HINTS = ("secret", "passw", "pwd", "token", "key", "cred")
_KNOWN_TOKENS = re.compile(
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}+|gh[pousr]_[A-Za-z0-9]{30,}+"
    r"|github_pat_[A-Za-z0-9_]{30,}+|xox[abprs]-[A-Za-z0-9-]{10,}+|AKIA[0-9A-Z]{16}"
    r"|tk_[a-z0-9]{20,}+)"
)
# Without `rest` it is not a JWT; the run is consumed all the same, so it is scanned once.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}+(?P<rest>\.[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+)?")


def _mark(name: str) -> str:
    return f"«redacted:{name}»"


def read_secret_values(path: Path) -> list[tuple[str, str]]:
    """(name, value) pairs from an env-style file, or the whole file as one secret."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            log.warning("redact: %s is larger than %d bytes, skipped", path, MAX_FILE_BYTES)
            return []
        text = path.read_text(errors="replace")
    except OSError as exc:
        log.warning("redact: cannot read %s (%s)", path, type(exc).__name__)
        return []
    pairs: list[tuple[str, str]] = []
    env_like = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$", stripped)
        if not match:
            continue
        env_like = True
        value = match.group(2).strip().strip("'\"")
        if len(value) >= MIN_VALUE_LEN:
            pairs.append((match.group(1), value))
    whole = text.strip()
    if not env_like and len(whole) >= MIN_VALUE_LEN:
        pairs.append((path.name, whole))
        pairs += [(path.name, ln.strip()) for ln in whole.splitlines() if len(ln.strip()) >= 12]
    return pairs


class Redactor:
    def __init__(self, values: Iterable[tuple[str, str]] = ()) -> None:
        # Longest first, so a value that contains another is replaced whole.
        unique = {value: name for name, value in values if len(value) >= MIN_VALUE_LEN}
        self._values = sorted(unique.items(), key=lambda kv: -len(kv[0]))

    @classmethod
    def from_files(cls, files: Iterable[Path]) -> Redactor:
        values: list[tuple[str, str]] = []
        for path in files:
            values += read_secret_values(path)
        return cls(values)

    def __call__(self, text: str) -> str:
        for value, name in self._values:
            if value in text:
                text = text.replace(value, _mark(name))
        if "PRIVATE KEY" in text:
            text = _PRIVATE_KEY.sub(_mark("private-key"), text)
        low = text.casefold()  # quick checks: most text holds none of the key words
        if "://" in text:
            text = _URL_PASSWORD.sub(_url_sub, text)
        if "author" in low:
            text = _AUTH_HEADER.sub(lambda m: m.group("pre") + _mark("authorization"), text)
        if "bearer" in low or "token" in low:
            text = _BEARER.sub(lambda m: m.group("pre") + _mark("token"), text)
        text = _known_tokens(text)
        if any(hint in low for hint in _ASSIGN_HINTS):
            text = _ASSIGN.sub(_assign_sub, text)
        return text

    def data(
        self, value: Any, *, secret: bool = False, number: bool = False, depth: int = 0
    ) -> Any:
        """A copy of JSON-like data with every string redacted, keys included. A string under
        a key such as `password` is replaced whole (the value alone has no shape), and so is a
        number under a key that ends with such a word."""
        if isinstance(value, str):
            if secret and len(value) >= 4 and not value.startswith("«redacted:"):
                return _mark("secret")
            return self(value)
        if isinstance(value, dict | list | tuple) and depth >= MAX_DEPTH:
            return "(nested too deeply)"
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                name = key if isinstance(key, str) else ""
                out[self(key) if isinstance(key, str) else key] = self.data(
                    item,
                    secret=secret or bool(_SECRET_KEY.search(name)),
                    number=bool(_SECRET_NUMBER_KEY.search(name)),
                    depth=depth + 1,
                )
            return out
        if isinstance(value, list | tuple):
            return [self.data(v, secret=secret, number=number, depth=depth + 1) for v in value]
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int | float):
            return _mark("secret") if number else value
        return self(str(value))  # stored as its text, so clean that

    def around(self, text: str, subjects: Iterable[str]) -> str:
        """Redact a text composed as "... <subject>: <message>" without touching that prefix:
        in "ask-password.service: unit failed" the word after the colon is not a password."""
        # Only those in the text: a pattern of every subject ever seen takes seconds.
        found = {s for s in subjects if s and f"{s}: " in text}
        prefixes = [re.escape(f"{s}: ") for s in sorted(found, key=len, reverse=True)]
        if not prefixes:
            return self(text)
        parts = re.split(f"({'|'.join(prefixes)})", text)
        return "".join(part if i % 2 else self(part) for i, part in enumerate(parts))


class RedactorCache:
    """One `Redactor` for the whole monitor. Calling the cache returns it, built again only
    when a file has changed. The files are looked at no more than every `RECHECK_S`."""

    def __init__(self, files: list[Path], clock: Callable[[], float] = time.monotonic) -> None:
        self.files = files
        self.clock = clock
        self._checked = clock()
        self._signature = self._stat()
        self._redactor = Redactor.from_files(files)

    def __call__(self) -> Redactor:
        now = self.clock()
        if now - self._checked >= RECHECK_S:
            self._checked = now
            signature = self._stat()
            if signature != self._signature:
                # Taken before reading: a write during the read is seen by the next check.
                self._signature = signature
                self._redactor = Redactor.from_files(self.files)
        return self._redactor

    def _stat(self) -> list[tuple[int, int, int, int] | None]:
        out: list[tuple[int, int, int, int] | None] = []
        for path in self.files:
            try:
                st = path.stat()
            except OSError:
                out.append(None)
            else:  # ino and ctime: replaced files and changed permissions count too
                out.append((st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino))
        return out


def _url_sub(match: re.Match[str]) -> str:
    if not match.group("at"):
        return match.group(0)
    return match.group("pre") + _mark("url-password") + "@"


def _known_tokens(text: str) -> str:
    spans = [m.span() for m in _KNOWN_TOKENS.finditer(text)]
    if "eyJ" in text:
        # Searched on their own and merged: one kind of token can lie inside another.
        spans += [m.span() for m in _JWT.finditer(text) if m.group("rest")]
    if not spans:
        return text
    out: list[str] = []
    done = 0
    for start, end in sorted(spans):
        if start >= done:
            out += [text[done:start], _mark("token")]
        done = max(done, end)
    return "".join(out) + text[done:]


def _assign_sub(match: re.Match[str]) -> str:
    value = match.group("val")
    if value is None or value.startswith("«redacted:"):
        return match.group(0)
    return match.group("name") + match.group("sep") + _mark("secret")
