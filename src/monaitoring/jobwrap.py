"""`monaitoring job NAME -- command`: run a command and tell monaitoring how it went.

The command comes first, always. When monaitoring is off, slow or refuses, it runs as if we
were not there, and one line on stderr says so. Its output goes through unchanged and at
once, its exit code is ours, and SIGTERM, SIGINT and SIGHUP are passed on to it. The command
line itself is never sent: it can hold passwords.

Standard library and two small modules of ours, so that it starts fast.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import selectors
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from types import FrameType
from typing import Any
from urllib.parse import urlsplit

from .joboutput import MAX_OUTPUT_LINES, WINDOW_BYTES, clean_output
from .redact import Redactor

START_S = 2.0  # the start message; the command does not wait for it
END_TRIES = 3
END_S = 30.0  # for all tries of the end message together
DRAIN_S = 1.0  # after the command ended, for what is still in the pipes
PASSED_ON = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
CGROUP = "/proc/self/cgroup"
_SERVICE = re.compile(r"[A-Za-z0-9:_.\\@-]{1,240}\.service")


def say(text: str) -> None:
    with contextlib.suppress(OSError, ValueError):  # no stderr is no reason to stop
        print(f"monaitoring job: {text}", file=sys.stderr, flush=True)


class ReportError(Exception):
    """One line for a person; `again`: another try may work."""

    def __init__(self, text: str, *, again: bool) -> None:
        super().__init__(text)
        self.again = again


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # the token is for this address only


@dataclass
class Reporter:
    base: str  # the address of monaitoring
    hook_key: str  # the hook token
    fields: dict[str, Any]  # name, run id and the numbers of the job

    def send(self, event: str, timeout: float, **more: Any) -> dict[str, Any]:
        shown = self.base
        try:
            parts = urlsplit(self.base)
            if parts.username or parts.password:
                shown = f"{parts.scheme}://{parts.hostname}"
            handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
            if _is_local(parts.hostname or ""):
                handlers.append(urllib.request.ProxyHandler({}))  # never through a proxy
            request = urllib.request.Request(
                f"{self.base.rstrip('/')}/internal/job",
                data=json.dumps(self.fields | {"event": event} | more).encode(),
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.hook_key}",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.build_opener(*handlers).open(request, timeout=timeout) as answer:
                found = json.loads(answer.read(64 * 1024))
            return found if isinstance(found, dict) else {}
        except urllib.error.HTTPError as exc:
            why = _detail(exc).replace(self.hook_key, "[redacted]")
            if exc.code == 401:
                why += "; check --token-file"
            elif exc.code in (404, 405):
                why += "; is this the address of a monaitoring that knows jobs?"
            raise ReportError(
                f"{shown} answered {exc.code}: {why}", again=exc.code >= 500
            ) from None
        except (OSError, http.client.HTTPException) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            raise ReportError(
                f"cannot reach {shown}: {reason}; is monaitoring running?", again=True
            ) from None
        except ValueError:  # its text can quote the header, and with it the token
            raise ReportError(
                f"cannot use the answer of {shown}; check the address and the token file",
                again=False,
            ) from None


def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _detail(answer: urllib.error.HTTPError) -> str:
    try:
        text = answer.read(64 * 1024).decode(errors="replace")
    except (OSError, http.client.HTTPException):
        return str(answer.reason)
    with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
        text = str(json.loads(text)["detail"])
    text = "".join(c if c.isprintable() else " " for c in Redactor()(text))
    return " ".join(text.split())[:300] or str(answer.reason)


@dataclass
class _Call:
    """One message in a thread of its own, so that a server that trickles its answer can
    hold us up no longer than we want."""

    reporter: Reporter
    event: str
    timeout: float
    more: dict[str, Any] = field(default_factory=dict)
    answer: dict[str, Any] | None = None
    error: ReportError | None = None

    def start(self) -> _Call:
        self.deadline = time.monotonic() + self.timeout
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        return self

    def _run(self) -> None:
        try:
            self.answer = self.reporter.send(self.event, self.timeout, **self.more)
        except ReportError as exc:
            self.error = exc
        except Exception as exc:  # the command must not suffer from a bug of ours
            self.error = ReportError(f"could not report: {type(exc).__name__}", again=False)

    def wait(self) -> None:
        self.thread.join(max(0.0, self.deadline - time.monotonic()))
        if self.thread.is_alive():
            self.error = ReportError(
                f"no answer from monaitoring within {self.timeout:.0f} s", again=True
            )


def report_end(reporter: Reporter, more: dict[str, Any], hurry: Callable[[], bool]) -> _Call:
    """Three tries within END_S; one short one when somebody wants us to end."""
    deadline = time.monotonic() + END_S
    for attempt in range(1, END_TRIES + 1):
        left = deadline - time.monotonic()
        timeout = START_S if hurry() else min(left, END_S / END_TRIES - 1)
        call = _Call(reporter, "end", max(1.0, timeout), more).start()
        call.wait()
        if call.error is None or not call.error.again or attempt == END_TRIES or hurry():
            break
        time.sleep(1)
    return call


def own_unit() -> str | None:
    """The systemd service whose command we are. It fails when the job fails, and both are
    one problem. None when cron, a shell or a script is in between: that service is about
    more than this job."""
    if os.getppid() != 1:
        return None
    try:
        with open(CGROUP, encoding="utf-8") as f:
            name = f.read(64 * 1024).strip().rpartition("/")[2]
    except (OSError, UnicodeError):
        return None
    return name if _SERVICE.fullmatch(name) else None


# -- the command -------------------------------------------------------------------------------


class _Signals:
    """Passes SIGTERM, SIGINT and SIGHUP on to the command while it runs."""

    def __init__(self) -> None:
        self.command: subprocess.Popen[bytes] | None = None
        self.got: list[int] = []
        self.ended = False
        self.hurry = False  # a signal after the command ended
        self._before: dict[int, Any] = {}

    def __enter__(self) -> _Signals:
        for sig in PASSED_ON:
            if signal.getsignal(sig) is not signal.SIG_IGN:  # nohup stays nohup
                self._before[sig] = signal.signal(sig, self._pass_on)
        return self

    def __exit__(self, *exc: object) -> None:
        for sig, handler in self._before.items():
            signal.signal(sig, handler)

    def started(self, command: subprocess.Popen[bytes]) -> None:
        self.command = command
        for sig in self.got:
            command.send_signal(sig)

    def _pass_on(self, sig: int, frame: FrameType | None) -> None:
        if self.ended:
            self.hurry = True
            return
        if self.command is None:
            self.got.append(sig)
        elif not (sig == signal.SIGINT and _typed_at_the_terminal()):
            self.command.send_signal(sig)


def _typed_at_the_terminal() -> bool:
    """Ctrl+C reaches the whole foreground group by itself: twice would be once too often."""
    try:
        return os.tcgetpgrp(0) == os.getpgrp()
    except OSError:
        return False


class _Tail:
    """The newest bytes of the output, stdout and stderr together."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def add(self, chunk: bytes) -> None:
        self.data += chunk
        if len(self.data) > 2 * WINDOW_BYTES:
            del self.data[:-WINDOW_BYTES]
            self.truncated = True


def _write(fd: int, data: bytes) -> bool:
    """All of `data` to `fd`; False when nobody takes it any more."""
    view = memoryview(data)
    while view:
        try:
            view = view[os.write(fd, view) :]
        except BlockingIOError:
            with selectors.DefaultSelector() as ready:
                ready.register(fd, selectors.EVENT_WRITE)
                ready.select()
        except OSError:
            return False
    return True


def _forward(command: subprocess.Popen[bytes], tail: _Tail) -> None:
    """Pass the output on until the command has ended. A program that it left behind may
    hold the pipes open for ever; we do not wait for that one."""
    assert command.stdout and command.stderr
    with selectors.DefaultSelector() as pipes:
        pipes.register(command.stdout, selectors.EVENT_READ, 1)
        pipes.register(command.stderr, selectors.EVENT_READ, 2)
        drain_until: float | None = None
        while pipes.get_map():
            if drain_until is None and command.poll() is not None:
                drain_until = time.monotonic() + DRAIN_S
            ready = pipes.select(0.2 if drain_until is None else 0)
            if drain_until is not None and (not ready or time.monotonic() > drain_until):
                break
            for key, _ in ready:
                chunk = os.read(key.fd, 65536)
                tail.add(chunk)
                if not chunk or not _write(key.data, chunk):
                    pipes.unregister(key.fileobj)
                    key.fileobj.close()  # type: ignore[union-attr]  # then it gets SIGPIPE


def _clock() -> float:
    """Seconds that also count while the computer sleeps."""
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def _execute(argv: list[str], signals: _Signals, tail: _Tail) -> int:
    """Run the command; its exit code as a shell would give it."""
    try:
        # close_fds=False: what was handed to us (a lock of `flock`) is handed on.
        command = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=False
        )
    except OSError as exc:
        why = "not found" if isinstance(exc, FileNotFoundError) else exc.strerror or "cannot run"
        say(f"{argv[0]}: {why}")
        tail.add(f"the command could not be started: {why}\n".encode())
        return 127 if isinstance(exc, FileNotFoundError) else 126
    with command:
        signals.started(command)
        _forward(command, tail)
        command.wait()
    code = command.returncode
    return 128 - code if code < 0 else code


def run(argv: list[str], reporter: Reporter | None) -> int:
    """Run `argv`, tell `reporter` about its start and end, and give back its exit code."""
    tail = _Tail()
    with _Signals() as signals:
        start = _Call(reporter, "start", START_S).start() if reporter else None
        began = _clock()
        try:
            code = _execute(argv, signals, tail)
        finally:
            signals.ended = True
        took = max(0.0, _clock() - began)
        if reporter and start:
            start.wait()  # the end must not arrive before the start
            _tell_end(reporter, start, code, took, tail, signals)
    return code


def _tell_end(
    reporter: Reporter, start: _Call, code: int, took: float, tail: _Tail, signals: _Signals
) -> None:
    try:
        output = clean_output(
            bytes(tail.data), Redactor(), truncated=tail.truncated, max_lines=MAX_OUTPUT_LINES
        )
        more = {"exit_code": code, "duration_s": round(took, 3), "output": output}
        end = report_end(reporter, more, lambda: signals.hurry)
    except Exception as exc:  # a bug of ours must not change how the job ended
        say(f"could not report: {type(exc).__name__}")
        return
    if end.error is not None:
        say(str(end.error))
        return
    for answer in (start.answer, end.answer):
        if answer and answer.get("new") and answer.get("every_s") is None:
            say("without --every only failures of this job are noticed, not a missing run")
            return


def new_run_id() -> str:
    return secrets.token_hex(8)
