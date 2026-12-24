"""Detectors turn raw sources into Signals. Plain code, no AI.

Contract: on every check, report `ok` for healthy subjects, not only `failing` for broken
ones. The incident engine ignores an `ok` for something that is not failing, and that is
what lets an incident clear after a restart of monaitoring itself.

A check that raises or takes too long counts as failed (see selfwatch.py): a detector that
cannot look because its source is missing returns nothing instead.

A detector may have a `handed_over()` method. It is called after the engine has taken all
signals of a check, so a detector can then save how far it got.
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

Emit = Callable[[Signal], Awaitable[None]]
# (detector name, seconds the check took, whether it ran without crashing, why not)
Observe = Callable[[str, float, bool, BaseException | None], None]


class Detector(Protocol):
    name: str
    interval_s: float

    async def check(self) -> list[Signal]: ...


async def run_periodic(
    detector: Detector, emit: Emit, observe: Observe | None = None, limit_s: float | None = None
) -> None:
    """Run a detector forever. A crashing check is logged and retried, never fatal.

    A check that takes longer than `limit_s` is cancelled and counts as failed. An error
    while the signals are handed over is not a failed check: the check did its work.
    The interval is measured start to start, so a slow check does not stretch the period.
    """
    limit = limit_s if limit_s is not None else check_limit(detector.interval_s)
    failing = ""  # the kind of error of the last run, so that one problem is logged once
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
            for signal in signals:
                await emit(signal)
            handed_over = getattr(detector, "handed_over", None)
            if error is None and handed_over is not None:
                handed_over()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("detector %s: a result could not be handled", detector.name)
        await asyncio.sleep(max(1.0, detector.interval_s - (time.monotonic() - started)))
