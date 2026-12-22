"""HTTP probes: GET each URL; open after N consecutive failures, clear on first success."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Final

import httpx

from ..config import ProbeConfig
from ..models import Signal, SignalStatus, utcnow
from ..store import Store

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
        observe: Callable[[str, float, bool], None] | None = None,
    ) -> None:
        self.probes = probes
        self.client = client
        self.store = store
        self.interval_s = interval_s
        self.failures_to_open = failures_to_open
        self._streak: dict[str, int] = {}
        self.observe = observe  # (probe name, seconds, ok), for the metrics
        self.last_ok: dict[str, bool] = {}  # result of each probe's latest check

    async def check(self) -> list[Signal]:
        # Concurrent, so a few hung probes cannot push detection past the 2 minute goal.
        results = await asyncio.gather(*(self._check_one(p) for p in self.probes))
        return [s for group in results for s in group]

    async def _check_one(self, probe: ProbeConfig) -> list[Signal]:
        url = str(probe.url)
        started = time.perf_counter()
        status: int | None = None
        error: str | None = None
        try:
            resp = await self.client.get(url, follow_redirects=True)
            status = resp.status_code
            ok = (
                status == probe.expect_status
                if probe.expect_status
                else status <= probe.max_ok_status
            )
            if not ok:
                error = f"HTTP {status}"
        except httpx.HTTPError as exc:
            ok = False
            detail = str(exc)
            error = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
        latency = (time.perf_counter() - started) * 1000
        now = utcnow()
        self.last_ok[probe.name] = ok
        if self.observe is not None:
            self.observe(probe.name, latency / 1000, ok)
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
