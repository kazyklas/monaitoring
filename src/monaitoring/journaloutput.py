"""What `journalctl` prints, read in pieces with a limit, and made into clean text.

Any program can write a very large field into the journal, so the output is never held whole:
a line over the limit is scanned for the few small fields and dropped, and one read stops at a
total size. Memory stays flat whatever the journal holds.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from contextlib import suppress
from dataclasses import dataclass, field

from .models import DIRECTION

log = logging.getLogger(__name__)

# journald itself allows 48 KiB for a line of standard output.
MAX_MESSAGE_BYTES = 64 * 1024
# In JSON a message with control characters is a list of numbers, up to 4 characters a byte.
MAX_JSON_LINE = 5 * MAX_MESSAGE_BYTES
MAX_TEXT_LINE = MAX_MESSAGE_BYTES + 1024  # the message, and the date, host and name before it
MAX_OUTPUT_BYTES = 16 * 1024 * 1024  # kept of one read
KILL_WAIT_S = 5.0
_CHUNK = 64 * 1024
_HEAD = 512  # of a long line of text: enough for the date, the host and the name
_OVERLAP = 600  # longer than any field looked for, so none is missed between two pieces
_STDERR_BYTES = 4096
LEFT_OUT = "(line of more than 64 KiB, left out)"

# A quote inside a JSON string is escaped, so a message cannot fake one of these.
_FIELD = re.compile(
    rb'"(__REALTIME_TIMESTAMP|_SYSTEMD_UNIT|_SYSTEMD_USER_UNIT|_SYSTEMD_OWNER_UID'
    rb'|SYSLOG_IDENTIFIER|_TRANSPORT|CONTAINER_NAME|MESSAGE_ID)"'
    rb':\s?"((?:[^"\\]|\\.){0,256})"'
)
# Colours and other terminal sequences, then whatever control characters are left.
_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-_])")
_CONTROL = re.compile(rf"[\x00-\x08\x0b-\x1f\x7f-\x9f{DIRECTION}]")


def clean(text: str) -> str:
    """Without terminal colours, control characters and those that turn the reading direction.
    Tabs and newlines stay."""
    if text.isprintable():
        return text
    return _CONTROL.sub("", _ESCAPES.sub("", text))


@dataclass
class LongLine:
    """A line over the limit: what is left of it."""

    head: bytes = b""
    fields: dict[str, str] = field(default_factory=dict)


@dataclass
class Output:
    lines: list[bytes | LongLine] = field(default_factory=list)
    returncode: int = 0
    errors: str = ""  # the start of stderr
    truncated: str = ""  # "size" or "lines": there was more than a limit allows


class _Line:
    """The line being read. Over the limit it keeps only a tail and the fields found."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.reset()

    def reset(self) -> None:
        self.parts: list[bytes] = []
        self.size = 0
        self.long: LongLine | None = None
        self.tail = b""

    def add(self, piece: bytes) -> None:
        self.size += len(piece)
        if self.long is None:
            self.parts.append(piece)
            if self.size <= self.limit:
                return
            piece, self.parts = b"".join(self.parts), []
            self.long = LongLine(head=piece[:_HEAD])
        data = self.tail + piece
        for match in _FIELD.finditer(data):
            with suppress(ValueError):
                value = json.loads(b'"' + match[2] + b'"', strict=False)
                self.long.fields[match[1].decode()] = str(value)
        self.tail = data[-_OVERLAP:]

    def finish(self) -> bytes | LongLine:
        line = self.long if self.long is not None else b"".join(self.parts)
        self.reset()
        return line


async def _collect(
    stream: asyncio.StreamReader, out: Output, max_line: int, max_lines: int
) -> None:
    line = _Line(max_line)
    kept = 0

    def take() -> bool:
        nonlocal kept
        if not line.size:
            return True
        done = line.finish()
        kept += len(done) if isinstance(done, bytes) else _HEAD
        if kept > MAX_OUTPUT_BYTES:
            out.truncated = "size"
        elif len(out.lines) >= max_lines:
            out.truncated = "lines"
        else:
            out.lines.append(done)
        return not out.truncated

    while chunk := await stream.read(_CHUNK):
        start = 0
        while (end := chunk.find(b"\n", start)) >= 0:
            line.add(chunk[start:end])
            if not take():
                return
            start = end + 1
        line.add(chunk[start:])
    take()


async def _head(stream: asyncio.StreamReader, limit: int) -> bytes:
    """The first `limit` bytes; the rest is read and thrown away so the writer never blocks."""
    kept = b""
    while chunk := await stream.read(_CHUNK):
        kept += chunk[: limit - len(kept)]
    return kept


def kill(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        with suppress(ProcessLookupError):
            proc.kill()


async def reap_killed(proc: asyncio.subprocess.Process, name: str) -> None:
    """Wait for a child that has ended or been killed, but not for ever: a process stuck on a
    dead disk cannot be killed."""

    async def drain() -> None:
        assert proc.stdout is not None and proc.stderr is not None
        # wait() also waits for the pipes to close, which they only do once they are empty.
        await asyncio.gather(_head(proc.stdout, 0), _head(proc.stderr, 0))
        await proc.wait()

    try:
        await asyncio.wait_for(drain(), KILL_WAIT_S)
    except TimeoutError:
        log.warning("a killed %s (pid %s) did not end", name, proc.pid)


async def run_bounded(
    argv: list[str],
    *,
    timeout_s: float,
    max_line: int,
    max_lines: int,
    env: dict[str, str] | None = None,
) -> Output:
    """Run a fixed read-only command (never through a shell) and keep at most `max_lines`
    lines and `MAX_OUTPUT_BYTES`. Raises OSError; TimeoutError is one. The child is gone
    when this returns, also when the caller is cancelled."""
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL,
        env=env,
    )
    assert proc.stdout is not None and proc.stderr is not None
    out = Output()
    errors = asyncio.ensure_future(_head(proc.stderr, _STDERR_BYTES))
    try:
        async with asyncio.timeout(timeout_s):
            await _collect(proc.stdout, out, max_line, max_lines)
            if not out.truncated:
                out.errors = (await errors).decode(errors="replace").strip()
                out.returncode = await proc.wait()
    finally:
        kill(proc)  # before anything is awaited: a second cancel must not leave it running
        errors.cancel()
        await asyncio.wait([errors])
        await reap_killed(proc, os.path.basename(argv[0]))
    return out
