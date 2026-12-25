"""DNS detector: system resolver vs public resolvers. Flags names the host cannot resolve.

When the system resolver fails, it also asks the configured nameserver directly with
dnspython, to tell a malformed reply (the router EDNS0 bug from the design) from a
timeout or NXDOMAIN.
"""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Awaitable, Callable
from datetime import datetime
from typing import Any

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.resolver

from ..config import DnsDetector as DnsSettings
from ..connection import Outside, is_public
from ..models import OUTAGE_MARKER, Severity, Signal, SignalStatus, utcnow
from . import NOT_IN_CONFIG
from .network import held_interval, with_internet

Resolve = Callable[[str], Awaitable[str | None]]
"""Returns None on success, or an error description."""

MALFORMED = "FormError"


class SystemResolver:
    """getaddrinfo through the C library, as the host's programs resolve names.

    `wait_for` cannot stop the worker thread, so a hung resolver would pile up one thread
    per check. Instead one lookup per name stays in flight until it ends.
    """

    def __init__(self, timeout_s: float = 5) -> None:
        self.timeout_s = timeout_s
        self._inflight: dict[str, asyncio.Future[Any]] = {}
        self.found: dict[str, list[str]] = {}  # the addresses of each name that resolved

    async def __call__(self, name: str) -> str | None:
        fut = self._inflight.get(name)
        if fut is None or fut.done():
            loop = asyncio.get_running_loop()
            lookup: asyncio.Future[Any] = asyncio.ensure_future(
                loop.getaddrinfo(name, None, type=socket.SOCK_STREAM)
            )
            lookup.add_done_callback(_swallow)
            self._inflight[name] = fut = lookup
        try:
            answer = await asyncio.wait_for(asyncio.shield(fut), self.timeout_s)
        except TimeoutError:
            return "TimeoutError: lookup still pending"
        except OSError as exc:
            return f"{type(exc).__name__}: {exc}"
        if len(self.found) >= 1000 and name not in self.found:
            self.found.clear()
        self.found[name] = [str(info[4][0]) for info in answer]
        return None


def _swallow(fut: asyncio.Future[Any]) -> None:
    if not fut.cancelled():
        fut.exception()  # mark retrieved: a late failure must not log "never retrieved"


def make_resolver(servers: list[str] | None, port: int = 53) -> Resolve:
    """Ask nameservers directly; `servers=None` means the ones in the host's /etc/resolv.conf.

    This sends the query itself instead of using `Resolver.resolve`, because that silently
    ignores a reply it cannot parse and just times out, which hides exactly the failure we
    want to name. The query carries EDNS0 like a modern stub resolver's; the design's router
    bug (malformed EDNS0 replies) only shows up when it is asked for.
    """

    async def resolve(name: str) -> str | None:
        nameservers = servers
        if nameservers is None:
            try:
                host = dns.resolver.Resolver(configure=True)
            except dns.exception.DNSException as exc:  # no resolv.conf, or no nameservers
                return f"{type(exc).__name__}: {exc}"
            nameservers = [str(ns) for ns in host.nameservers]
        errors: list[str] = []
        for server in nameservers:
            error = await _ask(server, port, name)
            if error is None:
                return None
            errors.append(error)
        malformed = [e for e in errors if e.startswith(MALFORMED)]
        return (malformed or errors or ["NoNameservers: none configured"])[0]

    return resolve


async def _ask(server: str, port: int, name: str) -> str | None:
    query = dns.message.make_query(name, "A", use_edns=0)
    try:
        response = await dns.asyncquery.udp(query, server, timeout=3, port=port)
    except dns.exception.FormError as exc:  # also ShortHeader, TrailingJunk, BadEDNS ...
        return f"{MALFORMED}: {type(exc).__name__}: {exc}"
    except (dns.exception.DNSException, OSError) as exc:
        return f"{type(exc).__name__}: {exc}"
    rcode = response.rcode()
    if rcode != dns.rcode.NOERROR:
        return f"{dns.rcode.to_text(rcode)}"
    if not response.answer:
        return "NoAnswer"
    return None


class DnsDetector:
    name = "dns"
    sources = ("dns:",)

    def __init__(
        self,
        cfg: DnsSettings,
        *,
        system: Resolve | None = None,
        local: Resolve | None = None,
        public: Resolve | None = None,
        outside: Outside | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s: float = cfg.interval_s
        self.outside = outside
        # name -> how often the connection had come back when it last failed
        self._failed_in: dict[str, int] = {}
        # Own names that failed while the link was broken, until they resolve again
        self._cut_off: set[str] = set()
        self.system = system or SystemResolver()
        self.local = local or make_resolver(None)
        self.public = public or make_resolver(cfg.public_resolvers)
        self._streak: dict[str, int] = {}
        self.checked = False  # a check has run to its end
        # name -> when it was looked up last and whether that worked, for its tile
        self.looks: dict[str, tuple[datetime, bool]] = {}

    def not_watched(self, key: str) -> str | None:
        return None if key.removeprefix("dns:") in self.cfg.names else NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        results = await asyncio.gather(*(self._check_name(n) for n in self.cfg.names))
        self.checked = True
        signals = [s for group in results for s in group]
        if self.outside is None:
            return signals
        self.interval_s = held_interval(self.cfg.interval_s, self.outside, "dns:")
        return with_internet(self.outside.connection, signals)

    async def _needs_the_internet(self, outside: Outside, name: str) -> bool:
        """A name that last led to private addresses is one of an own service. The one who
        knows it is often the router, so it fails too while the link is broken."""
        found = getattr(self.system, "found", {}).get(name)
        if found is None or any(is_public(a) for a in found):
            return True
        if await outside.connection.cuts_off(None):
            self._cut_off.add(name)
        return name in self._cut_off

    async def _check_name(self, name: str) -> list[Signal]:
        now = utcnow()
        started = time.monotonic() if self.outside is None else self.outside.connection.clock()
        sys_err = await self.system(name)
        self.looks[name] = (utcnow(), sys_err is None)
        if sys_err is None:
            self._streak[name] = 0
            if self.outside is not None:
                self.outside.forget(f"dns:{name}")
                self._failed_in.pop(name, None)
                self._cut_off.discard(name)
            return [
                Signal(
                    source="dns",
                    subject=name,
                    status=SignalStatus.OK,
                    message="resolves",
                    ts=now,
                    cause_marker="dns",
                )
            ]
        outside = self.outside
        came_back = 0 if outside is None else outside.connection.recoveries
        if outside is not None:
            before = self._failed_in.get(name, came_back)
            self._failed_in[name] = came_back
            if before != came_back and await self._needs_the_internet(outside, name):
                self._streak[name] = 0  # what failed while the connection was away
        streak = self._streak.get(name, 0) + 1
        self._streak[name] = streak
        if streak < self.cfg.failures_to_open:
            return []
        watched = outside is not None and outside.connection.memory.worked
        if outside is not None and watched and await self._needs_the_internet(outside, name):
            verdict = await outside.judge(f"dns:{name}", started)
            if verdict == "report" and outside.connection.recoveries != came_back:
                verdict = "old"  # it came back while we asked
            if verdict == "old":
                self._streak[name] = 0
            if verdict in ("old", "hold"):
                return []
            if verdict == "outage":
                return [
                    Signal(
                        source="dns",
                        subject=name,
                        status=SignalStatus.FAILING,
                        message="no answer: there is no connection to the internet",
                        severity=Severity.MAJOR,
                        ts=now,
                        cause_marker=OUTAGE_MARKER,
                        details={"system_error": sys_err},
                    )
                ]

        local_err, pub_err = await asyncio.gather(self.local(name), self.public(name))
        if pub_err is not None:
            message = "name does not resolve anywhere"
        elif local_err and MALFORMED in local_err:
            message = "system resolver returns malformed replies, public resolvers work"
        else:
            message = "system resolver fails, public resolvers work"
        return [
            Signal(
                source="dns",
                subject=name,
                status=SignalStatus.FAILING,
                message=message,
                severity=Severity.MAJOR,
                ts=now,
                cause_marker="dns",
                details={
                    "system_error": sys_err,
                    "local_error": local_err,
                    "public_error": pub_err,
                },
            )
        ]
