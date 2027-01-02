"""Programs that a check runs (`checks.commands`): the trust test before every start, and the
run itself. Nothing here is reachable from the API, the dashboard or the model; checks.py
calls it for the entries of the config file, and only when `checks.allow_commands` is true.

The start is `exec` of one absolute path with a list of arguments, never a shell. The
program gets an empty environment (PATH, LANG and an empty HOME, nothing of monaitoring),
no stdin, the root folder as its working folder, its own session and a lower priority. At
the timeout its whole process group gets SIGTERM, and after 2 s SIGKILL. Its output is read
up to 4 kB and the rest is thrown away, so a program that writes for ever cannot block us.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import stat
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

PROGRAM_PATH = "/usr/bin:/bin:/run/current-system/sw/bin"
OUT_BYTES = 4096  # the output kept; the rest of a long output is read and dropped
STOP_S = 2.0  # from SIGTERM to SIGKILL of a program that does not end at its timeout
KILL_WAIT_S = 1.0  # a program that does not end even after SIGKILL (a dead disk) is left
CHUNK = 65536
MESSAGE_MAX = 200  # characters of the message that a failing program gives
NIX_STORE = Path("/nix/store")  # the one folder that may be writable for its group


@dataclass(frozen=True)
class ProgramRun:
    """What one run gave. `code` is the exit code, or None when there is none (a timeout, a
    signal, a program that cannot start). `line` is the first line of the output, or of the
    errors when the output is empty; it is not redacted yet."""

    code: int | None
    line: str
    reason: str  # "" or why there is no exit code, in words


def why_not_trusted(program: str, owners: frozenset[int] | None = None) -> str | None:
    """Why a program must not be started, or None when it may be. Looked at before every
    start: the rights of a folder can change after a start. Only the name of the program is
    ever put into a reason, never its folder (the config path is not shown). `owners`: the
    user ids that may own the files; None means root and the user of the service."""
    name = os.path.basename(program)
    try:
        real = Path(os.path.realpath(program))  # a link is allowed when its target is fine
        found = os.stat(real)
        # From / down to the folder of the program, and to the folder of the link: who can
        # write there could make the link lead to another program.
        folders = dict.fromkeys([*reversed(Path(program).parents), *reversed(real.parents)])
        checked = [(folder, os.stat(folder)) for folder in folders]
    except OSError as exc:
        return f"{name} cannot be read: {exc.strerror or type(exc).__name__}"
    if not stat.S_ISREG(found.st_mode):
        return f"{name} is not a regular file (or a link to one)"
    uids = owners if owners is not None else frozenset({0, os.geteuid()})
    for folder, info in [*checked, (real, found)]:
        if info.st_uid not in uids:
            return f"{name}: a file or folder above it is not owned by root or by monaitoring"
        if folder == NIX_STORE and info.st_uid == 0 and info.st_mode & stat.S_ISVTX:
            # /nix/store is writable for its group by design, with the sticky bit: only the
            # owners of the files in it can change them. Nothing else is allowed that way.
            if info.st_mode & stat.S_IWOTH:
                return f"{name}: a file or folder above it is writable by others"
            continue
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"{name}: a file or folder above it is writable by a group or by others"
    return None


def _group_signal(pid: int, sig: signal.Signals) -> None:
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        pass  # the group is gone already
    except PermissionError:
        log.warning("a check's program could not be signalled")


async def _head(stream: asyncio.StreamReader) -> bytes:
    """The first OUT_BYTES; the rest is read and dropped, so the writer never waits."""
    kept = bytearray()
    while chunk := await stream.read(CHUNK):
        if len(kept) < OUT_BYTES:
            kept += chunk[: OUT_BYTES - len(kept)]
    return bytes(kept)


def _first_line(raw: bytes) -> str:
    return raw.split(b"\n", 1)[0].decode("utf-8", "replace")


async def run_program(argv: list[str], *, timeout_s: float, home: Path) -> ProgramRun:
    """Run one program that has passed `why_not_trusted`. Never raises for a program that
    fails: a timeout, a signal, a missing file or a folder that cannot be made are results."""
    try:
        await asyncio.to_thread(home.mkdir, parents=True, exist_ok=True)
        # The file that was looked at, not the link: it cannot be changed in between. The
        # program still sees the name of the config (some do different work for each name).
        real = await asyncio.to_thread(os.path.realpath, argv[0])
        proc = await asyncio.create_subprocess_exec(
            *argv,
            executable=real,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd="/",
            env={"PATH": PROGRAM_PATH, "LANG": "C.UTF-8", "HOME": str(home)},
            start_new_session=True,  # its own process group: all of it can be stopped
        )
        # From here and not with `preexec_fn`, which can hang in a program with threads.
        with suppress(OSError):
            os.setpriority(os.PRIO_PROCESS, proc.pid, 10)
    except OSError as exc:
        return ProgramRun(None, "", f"cannot start ({exc.strerror or type(exc).__name__})")
    assert proc.stdout is not None and proc.stderr is not None
    readers = asyncio.gather(_head(proc.stdout), _head(proc.stderr))
    code: int | None = None
    reason = ""
    out = err = b""
    ended = False  # the program ended by itself and its group is gone
    try:
        async with asyncio.timeout(timeout_s):
            await proc.wait()
        rc = proc.returncode
        # What the program left behind (a child of it) must not keep the pipes open.
        _group_signal(proc.pid, signal.SIGKILL)
        ended = True
        done, _ = await asyncio.wait({readers}, timeout=STOP_S)
        if done:
            out, err = readers.result()
        if rc is not None and rc >= 0:
            code = rc
        else:
            reason = f"stopped by signal {-(rc or 0)}"
    except TimeoutError:
        reason = f"timed out after {timeout_s:g} s"
    finally:
        if not ended:
            await _stop(proc)
        readers.cancel()  # a no-op when they have ended
        await asyncio.gather(readers, return_exceptions=True)
    line = _first_line(out) or _first_line(err)
    return ProgramRun(code, line, reason)


async def _stop(proc: asyncio.subprocess.Process) -> None:
    """The whole group ends: SIGTERM, then SIGKILL after STOP_S, so nothing is left behind.
    Also when the monitor stops: this runs in the cancelled task as well."""
    _group_signal(proc.pid, signal.SIGTERM)
    with suppress(TimeoutError):
        await asyncio.wait_for(proc.wait(), STOP_S)
    _group_signal(proc.pid, signal.SIGKILL)
    try:
        await asyncio.wait_for(proc.wait(), KILL_WAIT_S)
    except TimeoutError:
        log.warning("a check's program (pid %s) did not end", proc.pid)


def message_of(line: str, redact: Callable[[str], str]) -> str:
    """The message of a program: its first line without the performance data after `|`,
    redacted, without control characters, then cut. Redaction comes before the cut, so a
    secret that stands at the end of the cut part is not shown in part."""
    text = redact(line.split("|", 1)[0])
    text = "".join(char if char.isprintable() else " " for char in text).strip()
    return text[:MESSAGE_MAX]
