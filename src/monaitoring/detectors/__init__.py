"""Detectors turn raw sources into Signals. Plain code, no AI.

Contract: on every check, report `ok` for healthy subjects, not only `failing` for broken
ones. The incident engine ignores an `ok` for something that is not failing, and that is
what lets an incident clear after a restart of monaitoring itself.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Protocol

from ..models import Signal

log = logging.getLogger(__name__)

Emit = Callable[[Signal], Awaitable[None]]
# (detector name, seconds the check took, whether it ran without crashing)
Observe = Callable[[str, float, bool], None]


class Detector(Protocol):
    name: str
    interval_s: float

    async def check(self) -> list[Signal]: ...


async def run_periodic(detector: Detector, emit: Emit, observe: Observe | None = None) -> None:
    """Run a detector forever. A crashing check is logged and retried, never fatal.

    The interval is measured start to start, so a slow check does not stretch the period.
    """
    while True:
        started = time.monotonic()
        ok = False
        try:
            signals = await detector.check()
            ok = True
            for signal in signals:
                await emit(signal)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("detector %s failed", detector.name)
        if observe is not None:
            observe(detector.name, time.monotonic() - started, ok)
        await asyncio.sleep(max(1.0, detector.interval_s - (time.monotonic() - started)))
