"""Redaction: secrets never reach a prompt, the store or the dashboard.

Two layers. Values read from the files in `redact.files` are replaced wherever they appear
(`«redacted:NAME»`, NAME being the env key or the file name), which catches secrets with no
recognisable shape. Patterns then catch the usual shapes: bearer tokens, API keys, passwords
in URLs, private keys, and `*_SECRET=` / `password: ...` style assignments.

The redactor is rebuilt from the files on every collection, so a rotated secret is picked up
without a restart.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from pathlib import Path

log = logging.getLogger(__name__)

MIN_VALUE_LEN = 6  # shorter values ("true", "8080") would redact half the logs
MAX_FILE_BYTES = 256 * 1024

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
# The password may contain "/" (base64 secrets do); a rare URL with "@" in its path then
# loses its port and path to the mark, which is the safe way to be wrong.
_URL_PASSWORD = re.compile(r"(?P<pre>\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@]+(?=@)", re.I)
_BEARER = re.compile(r"(?P<pre>\b(?:bearer|token)\s+)[A-Za-z0-9._~+/=-]{12,}", re.I)
_AUTH_HEADER = re.compile(r"(?P<pre>\bauthorization\s*[:=]\s*)(?:basic|bearer)?\s*\S+", re.I)
_ASSIGN = re.compile(
    r"(?P<pre>\b[\w.-]*(?:secret|password|passwd|pwd|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|credential)s?[\w.-]*[\"']?\s*[:=]\s*[\"']?)"
    r"(?P<val>[^\s\"',;&]{4,})",
    re.I,
)
_KNOWN_TOKENS = re.compile(
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}"
    r"|tk_[a-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)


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
        text = _PRIVATE_KEY.sub(_mark("private-key"), text)
        text = _URL_PASSWORD.sub(lambda m: m.group("pre") + _mark("url-password"), text)
        text = _AUTH_HEADER.sub(lambda m: m.group("pre") + _mark("authorization"), text)
        text = _BEARER.sub(lambda m: m.group("pre") + _mark("token"), text)
        text = _KNOWN_TOKENS.sub(_mark("token"), text)
        text = _ASSIGN.sub(_assign_sub, text)
        return text


def _assign_sub(match: re.Match[str]) -> str:
    if match.group("val").startswith("«redacted:"):
        return match.group(0)
    return match.group("pre") + _mark("secret")
