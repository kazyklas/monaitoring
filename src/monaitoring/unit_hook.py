"""What to do with a report from the `OnFailure=` hook.

A service that systemd restarts goes through `failed` on every crash (systemd 254,
`RestartMode=normal`), so a report alone does not say that it is down. monaitoring waits a
moment and asks systemd. A service that runs again, a job that works or has finished, and one
that was stopped by hand are only counted: the scan opens the incident when that keeps
happening. One that is still not back after a minute is down. A
failed unit is reported at once, and so is every unit when systemd cannot be asked: a lost
alert is worse than one too many.

Waiting reports live in memory. A unit that stays failed is found by the scan after a restart
of monaitoring.
"""

from __future__ import annotations

import asyncio
import logging
import re
import signal
import time
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from .detectors.systemd import UnitScanDetector

log = logging.getLogger(__name__)

SETTLE_S: float = 2.0  # before the first question: systemd has decided what to do by then
POLL_S: float = 2.0
RESTART_WAIT_S: float = 60.0  # not running this long after a crash is down

UNKNOWN_REASON = "unit entered failed state"
RUNNING_STATES = {"active", "reloading", "refreshing"}

# The values of MONITOR_SERVICE_RESULT (the `Result` property), in easy words. `timeout`
# covers starting, stopping and RuntimeMaxSec=, so it must not name one of them.
RESULTS = {
    "exit-code": "exited with an error",
    "signal": "was killed by a signal",
    "core-dump": "crashed",
    "oom-kill": "ran out of memory",
    "timeout": "took too long and was stopped",
    "watchdog": "stopped answering (watchdog)",
    "start-limit-hit": "was started too often, systemd gave up",
    "protocol": "did not start the way systemd expects",
    "resources": "could not be started, systemd lacked a resource",
    "exec-condition": "did not meet its start condition",
}
EXIT_CODES = ("exited", "killed", "dumped")  # ExecMainCode 1, 2, 3 (CLD_*)
_STATUS = re.compile(r"[0-9]{1,3}|[A-Z][A-Z0-9+]{1,11}")


@dataclass(frozen=True)
class ExitInfo:
    """How the service ended, as far as we know. Only known values get in."""

    result: str | None = None
    code: str | None = None
    status: str | None = None  # an exit status, or the name of a signal


def exit_info(result: str | None, code: str | None, status: str | None) -> ExitInfo:
    """Check what the hook sent. A value we do not know is dropped, never the report."""
    return ExitInfo(
        result if result in RESULTS else None,
        code if code in EXIT_CODES else None,
        status if status and len(status) <= 12 and _STATUS.fullmatch(status) else None,
    )


def _from_properties(props: dict[str, object]) -> ExitInfo:
    """The same from D-Bus, for a report unit that sent nothing (an older one)."""
    code_number, status = props.get("ExecMainCode"), props.get("ExecMainStatus")
    code = None
    if isinstance(code_number, int) and 1 <= code_number <= len(EXIT_CODES):
        code = EXIT_CODES[code_number - 1]
    text = None
    if code == "exited":
        text = str(status)
    elif code is not None and isinstance(status, int):
        try:
            text = signal.Signals(status).name.removeprefix("SIG")
        except ValueError:
            text = str(status)
    return exit_info(str(props.get("Result")), code, text)


def reason(sent: ExitInfo, props: dict[str, object]) -> str | None:
    """Why the unit failed, in easy words, or None if nobody knows."""
    asked = _from_properties(props)
    # systemd giving up says more than how the last run ended.
    gave_up = asked.result == "start-limit-hit"
    info = asked if gave_up or sent.result is None else sent
    if info.result is None:
        return None
    if info.result == "start-limit-hit" and props.get("NRestarts"):
        return "crashes again and again, systemd gave up"
    if info.result == "exit-code" and info.code == "exited" and (info.status or "").isdigit():
        return f"exited with code {info.status}"
    if info.result in ("signal", "core-dump") and info.status and not info.status.isdigit():
        return f"{RESULTS[info.result].removesuffix(' by a signal')} (signal {info.status})"
    return RESULTS[info.result]


def _is_auto_restart(sub_state: str) -> bool:
    """Also `auto-restart-queued`, and the step before it, in which systemd says `failed`."""
    return sub_state.startswith("auto-restart") or sub_state.endswith("-before-auto-restart")


@dataclass
class _Waiting:
    info: ExitInfo
    last_report: float
    reports: int = 1


class UnitReports:
    """One waiting task per reported unit."""

    def __init__(
        self,
        properties: Callable[[str], Awaitable[dict[str, object] | None]],
        scan: UnitScanDetector,
        failed: Callable[[str, str], Awaitable[None]],
        spawn: Callable[[Coroutine[Any, Any, None]], None],
    ) -> None:
        self._properties = properties
        self._scan = scan
        self._failed = failed
        self._spawn = spawn
        self._waiting: dict[str, _Waiting] = {}
        scan.reporting = self._waiting  # the scan leaves these units to us

    def report(self, unit: str, info: ExitInfo) -> None:
        waiting = self._waiting.get(unit)
        if waiting is None:
            waiting = self._waiting[unit] = _Waiting(info, time.monotonic())
            self._spawn(self._follow(unit, waiting))
            return
        waiting.reports += 1  # it crashed again
        waiting.last_report = time.monotonic()
        if info.result is not None:
            waiting.info = info

    async def _follow(self, unit: str, waiting: _Waiting) -> None:
        try:
            try:
                message = await self._decide(unit, waiting)
            except Exception:
                log.exception("could not check %s, so it is reported as failed", unit)
                message = reason(waiting.info, {}) or UNKNOWN_REASON
            finally:
                # Before the incident is opened: a report that comes now starts a new wait.
                self._waiting.pop(unit, None)
            if message is not None:
                await self._failed(unit, message)
        except Exception:
            log.exception("could not open an incident for %s", unit)

    async def _decide(self, unit: str, waiting: _Waiting) -> str | None:
        """The message of the incident to open, or None if systemd restarts the unit."""
        await asyncio.sleep(SETTLE_S)
        while True:
            reports = waiting.reports
            props = await self._properties(unit)
            if props is None:  # no D-Bus, or no answer
                return reason(waiting.info, {}) or UNKNOWN_REASON
            active, sub = str(props.get("ActiveState")), str(props.get("SubState"))
            # A oneshot job stays `activating` for as long as it works.
            working = active == "activating" and props.get("Type") == "oneshot"
            running = active in RUNNING_STATES or (working and not _is_auto_restart(sub))
            # Waiting for the restart, or starting. A start can hang for longer than the
            # window of the restart count, so it gets the same minute as the waiting.
            restarting = not running and (_is_auto_restart(sub) or active == "activating")
            # `inactive` with a remembered run (ExecMainCode): it finished, or somebody
            # stopped it. Without one systemd has forgotten the unit (`systemd-run
            # --collect`), and the hook said that it failed.
            over = not restarting and active == "inactive" and bool(props.get("ExecMainCode"))
            if not (running or restarting or over or active == "deactivating"):
                return reason(waiting.info, props) or UNKNOWN_REASON
            count = props.get("NRestarts")
            if isinstance(count, int):
                if over or (working and running):
                    self._scan.count_job(unit, count, over=over)
                elif running or restarting:
                    self._scan.note_restart(unit, count)
            if running or over:
                if waiting.reports == reports:
                    log.debug("%s failed, systemd does not call it failed: only counted", unit)
                    return None
                # Another report came while we asked: the answer may be older than it.
            elif time.monotonic() - waiting.last_report >= RESTART_WAIT_S:
                why = reason(waiting.info, props) or "crashed"
                return f"{why}, not back after {RESTART_WAIT_S:g} s"
            await asyncio.sleep(POLL_S)
