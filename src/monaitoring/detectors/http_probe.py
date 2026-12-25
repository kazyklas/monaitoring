"""HTTP probes: GET each URL; open after N consecutive failures, clear on first success."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
import urllib.request
from collections.abc import Awaitable, Callable
from typing import Final
from urllib.parse import urlsplit

import httpx

from ..clients import MAX_PROBES_AT_ONCE
from ..config import ProbeConfig
from ..connection import Outside, is_public
from ..fetch import PEER, DeadlineExceeded, fetch
from ..models import OUTAGE_MARKER, Severity, Signal, SignalStatus, utcnow
from ..store import Store
from ..trust import refusal
from . import NOT_IN_CONFIG
from .dns import SystemResolver
from .network import held_interval, with_internet

log = logging.getLogger(__name__)

_DNS_HINTS: Final = (
    "name or service not known",
    "temporary failure in name resolution",
    "nodename nor servname",
    "no address associated",
)


def _asked(exc: Exception, url: str) -> tuple[str, int]:
    """(host, port) of the request that failed: after a redirect it is not that of `url`."""
    parts = urlsplit(url)
    if isinstance(exc, httpx.RequestError):
        try:
            parts = urlsplit(str(exc.request.url))
        except RuntimeError:  # no request was attached
            pass
    return parts.hostname or "", parts.port or 443


class HttpProbeDetector:
    name = "http-probe"
    sources = ("probe:",)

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
        outside: Outside | None = None,
        names: Callable[[str], Awaitable[str | None]] | None = None,
        certificate: Callable[[str, int], Awaitable[tuple[str, bool] | None]] | None = None,
    ) -> None:
        # (host, port) -> (cause marker, expired), as the certificate check sees it
        self.certificate = certificate
        self.redact = redact
        self.probes = probes
        self.client = client
        self.store = store
        self.interval_s = interval_s
        self._configured_s = interval_s
        self.outside = outside
        self.names = names or SystemResolver(timeout_s=3)
        self._peers: dict[str, str] = {}  # url -> who sent its last good answer
        # URLs of the own network that failed while the link was broken, until they answer
        self._cut_off: set[str] = set()
        # probe -> how often the connection had come back when it last failed
        self._failed_in: dict[str, int] = {}
        # Behind a proxy the address that answers is the proxy's, not the website's.
        self._proxied = bool({"http", "https"} & urllib.request.getproxies().keys())
        self.failures_to_open = failures_to_open
        self.timeout_s = timeout_s  # for the whole check of one URL, redirects included
        self._slots = asyncio.Semaphore(MAX_PROBES_AT_ONCE)
        self._streak: dict[str, int] = {}
        self._crashed: set[str] = set()  # probes whose crash is already in the log
        self.observe = observe  # (probe name, seconds, ok), for the metrics
        self.last_ok: dict[str, bool] = {}  # result of each probe's latest check

    def not_watched(self, key: str) -> str | None:
        name = key.removeprefix("probe:")
        return None if any(p.name == name for p in self.probes) else NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        # Concurrent, so a few hung probes cannot push detection past the 2 minute goal.
        probes = list(self.probes)
        if self.outside is not None:
            self.outside.keep("probe:", {f"probe:{p.name}" for p in probes})
            urls = {str(p.url) for p in probes}
            self._peers = {u: a for u, a in self._peers.items() if u in urls}
            self._cut_off &= urls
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
        if self.outside is None:
            return signals
        self.interval_s = held_interval(self._configured_s, self.outside, "probe:")
        return with_internet(self.outside.connection, signals)

    async def _needs_the_internet(self, outside: Outside, url: str) -> bool:
        """Whether a URL can fail because the internet is gone. It leads out of the own
        network: a public address in it, or the last good answer came from one, or its name
        resolves to one or not at all. Or the broken link is also the way to it."""
        host = (urlsplit(url).hostname or "").partition("%")[0]
        try:
            found = [str(ipaddress.ip_address(host))]
        except ValueError:
            if peer := self._peers.get(url):
                found = [peer]
            elif await self.names(host) is not None:
                return True
            else:
                found = getattr(self.names, "found", {}).get(host, [])
        if any(is_public(a) for a in found):
            return True
        if found and await outside.connection.cuts_off(found[0]):
            self._cut_off.add(url)
        return url in self._cut_off

    async def _check_in_turn(self, probe: ProbeConfig) -> list[Signal]:
        async with self._slots:
            return await self._check_one(probe)

    async def _check_one(self, probe: ProbeConfig) -> list[Signal]:
        url = str(probe.url)
        began = 0.0 if self.outside is None else self.outside.connection.clock()
        started = time.perf_counter()
        status: int | None = None
        error: str | None = None
        refused: tuple[str, int] | None = None  # whose certificate made it fail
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
            elif self.outside is not None and not self._proxied:
                if peer := resp.extensions.get(PEER):
                    self._peers[url] = peer
        except DeadlineExceeded as exc:
            ok = False
            error = str(exc)
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            ok = False
            detail = str(exc)
            error = refusal(exc)
            if error is not None:
                refused = _asked(exc, url)
            else:
                error = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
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
            if self.outside is not None:
                self.outside.forget(f"probe:{probe.name}")
                self._failed_in.pop(probe.name, None)
                self._cut_off.discard(url)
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

        outside = self.outside
        came_back = 0 if outside is None else outside.connection.recoveries
        if outside is not None:
            before = self._failed_in.get(probe.name, came_back)
            self._failed_in[probe.name] = came_back
            if before != came_back and await self._needs_the_internet(outside, url):
                # The connection was away since: what failed then does not count now.
                self._streak[probe.name] = 0
        streak = self._streak.get(probe.name, 0) + 1
        self._streak[probe.name] = streak
        if streak < self.failures_to_open:
            return []
        lowered = (error or "").lower()
        marker = "dns" if any(h in lowered for h in _DNS_HINTS) else None
        if outside is not None and outside.connection.memory.worked:
            if await self._needs_the_internet(outside, url):
                verdict = await outside.judge(f"probe:{probe.name}", began)
                if verdict == "report" and outside.connection.recoveries != came_back:
                    verdict = "old"  # it came back while we asked
                if verdict == "old":
                    self._streak[probe.name] = 0
                if verdict in ("old", "hold"):
                    return []
                if verdict == "outage":
                    marker = OUTAGE_MARKER
        severity = probe.severity
        if marker is None and refused is not None and self.certificate is not None:
            # Twelve websites behind one expired certificate are one problem.
            if found := await self.certificate(*refused):
                marker, expired = found
                # What the owner set below `major` is not important, and stays so.
                if expired and severity.rank >= Severity.MAJOR.rank:
                    severity = Severity.CRITICAL  # as the certificate check says
        return [
            Signal(
                source="probe",
                subject=probe.name,
                status=SignalStatus.FAILING,
                message=error or "probe failed",
                severity=severity,
                ts=now,
                cause_marker=marker,
                details={"url": url, "status_code": status, "latency_ms": round(latency, 1)},
            )
        ]
