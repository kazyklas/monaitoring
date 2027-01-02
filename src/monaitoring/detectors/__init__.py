"""Detectors turn raw sources into Signals. Plain code, no AI.

Contract: on every check, report `ok` for healthy subjects, not only `failing` for broken
ones. The incident engine ignores an `ok` for something that is not failing, and that is
what lets an incident clear after a restart of monaitoring itself.

A check that raises or takes too long counts as failed (see selfwatch.py): a detector that
cannot look because its source is missing returns nothing instead.

A detector with `together = True` has all signals of a check taken before any message is
written, for signals that belong to one incident.

A detector may have a `pause(seconds)` method, which replaces the sleep between two checks.

A detector may have a `handed_over()` method. It is called after the engine has taken all
signals of a check, so a detector can then save how far it got.

Two more optional parts let a problem end when nothing looks after its subject any more
(`Monitor.close_unwatched`, at the start and after each look at the proxies):

- `sources`, a class attribute: the beginnings of the keys that this check reports, for
  example `("probe:",)`. Every detector class has it, also an empty one, and is listed in
  `app.DETECTOR_CLASSES`: open problems of a check that does not run are closed.
- `not_watched(key)`, for a check that looks after things from the config: why this key
  (one of its sources) is not watched any more, as a short sentence for the history, or
  None when it is watched or the check cannot say. Do not guess it from the last result: a
  probe with its first failure and an unreachable TLS host report nothing, and are watched.

A `first_delay_s` attribute puts off the first check after the start by that long.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Protocol

from ..models import Signal
from ..selfwatch import check_limit

log = logging.getLogger(__name__)

# Why a problem was closed without "Recovered": the line in its history.
NOT_IN_CONFIG = "not watched any more: no check has this name now"
IN_IGNORE_UNITS = "not watched any more: it is in ignore_units"
CHECK_OFF = "not watched any more: this check is switched off or cannot run here"
IN_IGNORE_CONTAINERS = "not watched any more: it is in detectors.containers.ignore"
APP_GONE = "not watched any more: this app is not in the config"
ROUTE_GONE = "not watched any more: the proxy has had no route for it for 24 hours"
HOST_IGNORED = "not watched any more: it is in the ignore list of discovery"
TLS_IGNORED = "not watched any more: its website has `tls: ignore`"

Emit = Callable[[Signal], Awaitable[None]]
# (detector name, seconds the check took, whether it ran without crashing, why not)
Observe = Callable[[str, float, bool, BaseException | None], None]


class Detector(Protocol):
    name: str
    interval_s: float

    async def check(self) -> list[Signal]: ...


async def run_periodic(
    detector: Detector,
    emit: Emit,
    observe: Observe | None = None,
    limit_s: float | None = None,
    emit_together: Callable[[list[Signal]], Awaitable[None]] | None = None,
) -> None:
    """Run a detector forever. A crashing check is logged and retried, never fatal.

    A check that takes longer than `limit_s` is cancelled and counts as failed. An error
    while the signals are handed over is not a failed check: the check did its work.
    The interval is measured start to start, so a slow check does not stretch the period.
    """
    limit = limit_s if limit_s is not None else check_limit(detector.interval_s)
    failing = ""  # the kind of error of the last run, so that one problem is logged once
    if delay := getattr(detector, "first_delay_s", 0):
        await asyncio.sleep(delay)
    while True:
        started = time.monotonic()
        error: Exception | None = None
        signals: list[Signal] = []
        try:
            try:
                async with asyncio.timeout(limit) as deadline:
                    signals = await detector.check()
            except TimeoutError:
                if not deadline.expired():
                    raise  # the check's own timeout
                raise TimeoutError(f"no answer within {limit:.0f} s") from None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            error = exc
            if type(exc).__name__ != failing:
                log.exception("detector %s failed", detector.name)
            else:
                log.debug("detector %s failed again (%s)", detector.name, failing)
            failing = type(exc).__name__
        else:
            if failing:
                log.info("detector %s works again", detector.name)
            failing = ""
        if observe is not None:
            observe(detector.name, time.monotonic() - started, error is None, error)
        try:
            if emit_together is not None and getattr(detector, "together", False):
                await emit_together(signals)
            else:
                for signal in signals:
                    await emit(signal)
            handed_over = getattr(detector, "handed_over", None)
            if error is None and handed_over is not None:
                handed_over()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("detector %s: a result could not be handled", detector.name)
        pause = getattr(detector, "pause", asyncio.sleep)
        await pause(max(1.0, detector.interval_s - (time.monotonic() - started)))
