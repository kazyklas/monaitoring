"""HTTP probes: GET each URL; open after N consecutive failures, clear on first success."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Final

import httpx

from ..clients import MAX_PROBES_AT_ONCE
from ..config import ProbeConfig
from ..fetch import DeadlineExceeded, fetch
from ..models import Signal, SignalStatus, utcnow
from ..store import Store
from ..trust import refusal

log = logging.getLogger(__name__)

_DNS_HINTS: Final = (
    "name or service not known",
    "temporary failure in name resolution",
    "nodename nor servname",
    "no address associated",
)


class HttpProbeDetector:
    name = "http-probe"

    def __init__(
        self,
        probes: list[ProbeConfig],
        client: httpx.AsyncClient,
        store: Store,
        *,
        interval_s: float = 60,
        failures_to_open: int = 2,
        timeout_s: float = 10,
        observe: Callable[[str, float, bool], None] | None = None,
        redact: Callable[[str], str] = str,
    ) -> None:
        self.redact = redact
        self.probes = probes
        self.client = client
        self.store = store
        self.interval_s = interval_s
        self.failures_to_open = failures_to_open
        self.timeout_s = timeout_s  # for the whole check of one URL, redirects included
        self._slots = asyncio.Semaphore(MAX_PROBES_AT_ONCE)
        self._streak: dict[str, int] = {}
        self._crashed: set[str] = set()  # probes whose crash is already in the log
        self.observe = observe  # (probe name, seconds, ok), for the metrics
        self.last_ok: dict[str, bool] = {}  # result of each probe's latest check

    async def check(self) -> list[Signal]:
        # Concurrent, so a few hung probes cannot push detection past the 2 minute goal.
        probes = list(self.probes)
        results = await asyncio.gather(
            *(self._check_in_turn(p) for p in probes), return_exceptions=True
        )
        signals: list[Signal] = []
        for probe, group in zip(probes, results, strict=True):
            if isinstance(group, list):
                signals += group
            elif isinstance(group, Exception):  # e.g. the store: the others still count
                log.error("probe %s: result lost", probe.name, exc_info=group)
            else:
                raise group
        return signals

    async def _check_in_turn(self, probe: ProbeConfig) -> list[Signal]:
        async with self._slots:
            return await self._check_one(probe)

    async def _check_one(self, probe: ProbeConfig) -> list[Signal]:
        url = str(probe.url)
        started = time.perf_counter()
        status: int | None = None
        error: str | None = None
        try:
            # The status decides, so the body is not read: a stream that never ends is up.
            resp = await fetch(
                self.client,
                "GET",
                url,
                deadline_s=self.timeout_s,
                max_bytes=0,
                truncate=True,
                follow_redirects=True,
            )
            status = resp.status_code
            self._crashed.discard(probe.name)
            ok = (
                status == probe.expect_status
                if probe.expect_status
                else status <= probe.max_ok_status
            )
            if not ok:
                error = f"HTTP {status}"
        except DeadlineExceeded as exc:
            ok = False
            error = str(exc)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            ok = False
            detail = str(exc)
            error = refusal(exc) or (
                f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
            )
        except Exception as exc:
            # A bug or an odd reply: fail this probe only, and do not let it look like an
            # answer of the site. Logged once until the check works again, not every round.
            ok = False
            error = f"the check itself failed: {type(exc).__name__}"
            if probe.name not in self._crashed:
                self._crashed.add(probe.name)
                log.exception("probe %s: the check itself failed", probe.name)
        latency = (time.perf_counter() - started) * 1000
        now = utcnow()
        self.last_ok[probe.name] = ok
        if self.observe is not None:
            self.observe(probe.name, latency / 1000, ok)
        if error is not None:
            error = self.redact(error)  # stored and shown without passing emit()
        self.store.add_probe_result(probe.name, now, ok, latency, status, error)

        if ok:
            self._streak[probe.name] = 0
            # Always report ok; the engine ignores it unless something was failing.
            return [
                Signal(
                    source="probe",
                    subject=probe.name,
                    status=SignalStatus.OK,
                    message="probe ok",
                    severity=probe.severity,
                    ts=now,
                )
            ]

        streak = self._streak.get(probe.name, 0) + 1
        self._streak[probe.name] = streak
        if streak < self.failures_to_open:
            return []
        lowered = (error or "").lower()
        return [
            Signal(
                source="probe",
                subject=probe.name,
                status=SignalStatus.FAILING,
                message=error or "probe failed",
                severity=probe.severity,
                ts=now,
                cause_marker="dns" if any(h in lowered for h in _DNS_HINTS) else None,
                details={"url": url, "status_code": status, "latency_ms": round(latency, 1)},
            )
        ]
