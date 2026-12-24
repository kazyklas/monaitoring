"""DNS detector: system resolver vs public resolvers. Flags names the host cannot resolve.

When the system resolver fails, it also asks the configured nameserver directly with
dnspython, to tell a malformed reply (the router EDNS0 bug from the design) from a
timeout or NXDOMAIN.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable
from typing import Any

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.resolver

from ..config import DnsDetector as DnsSettings
from ..models import Severity, Signal, SignalStatus, utcnow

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
            await asyncio.wait_for(asyncio.shield(fut), self.timeout_s)
        except TimeoutError:
            return "TimeoutError: lookup still pending"
        except OSError as exc:
            return f"{type(exc).__name__}: {exc}"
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

    def __init__(
        self,
        cfg: DnsSettings,
        *,
        system: Resolve | None = None,
        local: Resolve | None = None,
        public: Resolve | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.system = system or SystemResolver()
        self.local = local or make_resolver(None)
        self.public = public or make_resolver(cfg.public_resolvers)
        self._streak: dict[str, int] = {}
        self.checked = False  # a check has run to its end

    async def check(self) -> list[Signal]:
        results = await asyncio.gather(*(self._check_name(n) for n in self.cfg.names))
        self.checked = True
        return [s for group in results for s in group]

    async def _check_name(self, name: str) -> list[Signal]:
        now = utcnow()
        sys_err = await self.system(name)
        if sys_err is None:
            self._streak[name] = 0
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
        streak = self._streak.get(name, 0) + 1
        self._streak[name] = streak
        if streak < self.cfg.failures_to_open:
            return []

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
