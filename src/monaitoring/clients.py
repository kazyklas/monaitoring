"""The only place that makes HTTP clients.

No client keeps cookies. Cookies do not know ports, so one shared jar sent the session of
one app on a machine to every other app there, and made monaitoring a visitor who stays
signed in for ever. `fetch()` keeps them for the redirects of one call, and no longer.

The app has a client for each job, so that one job cannot use up the connections of another:
slow probes must not hold back an alert. Websites with `tls: ignore` have one of their own,
because httpx decides about certificates for a whole client. A client has no time limit of
its own to rely on: each caller sets one for its request.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from http.cookiejar import DefaultCookiePolicy
from typing import Any

import httpx

from . import __version__, clock
from .fetch import peer_of
from .trust import http_trust, lax_context

log = logging.getLogger(__name__)

# What people find in the access log of an app that monaitoring checks.
CHECK_USER_AGENT = f"monaitoring/{__version__} (+https://github.com/kazyklas/monaitoring)"
# No connection is kept: every check connects like a new visitor, so a port that takes no
# new connections, or a name that has a new address, is noticed.
CHECK_LIMITS = httpx.Limits(max_connections=500, max_keepalive_connections=0)
# Probes that run at once; the others wait their turn before their time limit starts. No
# request may queue inside the client's pool: with hundreds queued, httpx's pool keeps the
# event loop busy for seconds. The rest of the connections is for the other checks.
MAX_PROBES_AT_ONCE = 400


_SENT = "monaitoring_sent"
_hook_failed = False


async def _sent(request: httpx.Request) -> None:
    request.extensions[_SENT] = (time.time(), time.monotonic())


async def _received(response: httpx.Response) -> None:
    """Every answer says what time the server thinks it is (clock.py). Never raises."""
    global _hook_failed
    try:
        sent = response.request.extensions.get(_SENT)
        date = response.headers.get("date")
        if sent is None or date is None or (address := peer_of(response)) is None:
            return
        clock.MEASUREMENTS.add(
            response.request.url.host,
            address,
            date,
            response.headers.get("age", ""),
            sent,
            (time.time(), time.monotonic()),
        )
    except Exception:  # a request must not fail because of this
        if not _hook_failed:
            _hook_failed = True
            log.exception("could not read the time of an answer")


def new_client(**options: Any) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` that stores no cookies and trusts what this computer trusts."""
    hooks = options.pop("event_hooks", {})
    hooks = {
        "request": [_sent, *hooks.get("request", [])],
        "response": [_received, *hooks.get("response", [])],
    }
    client = httpx.AsyncClient(**{"verify": http_trust(), "event_hooks": hooks, **options})
    client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    return client


def ignore_late_answers(loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """What the loop of the app does with an error in a callback: what asyncio does, except for
    one that is none. anyio waits for a unix socket with `add_reader(socket, future.set_result)`.
    When a request to a container engine is given up in the moment in which its answer arrives,
    for example at a stop, that future is cancelled already, and asyncio would write a traceback
    although nothing is wrong."""
    late = isinstance(context.get("exception"), asyncio.InvalidStateError)
    if not (late and "Future.set_result" in str(context.get("message"))):
        loop.default_exception_handler(context)


@dataclass(frozen=True)
class Clients:
    checks: httpx.AsyncClient  # probes, http_check, route discovery, the image registry
    send: httpx.AsyncClient  # notifiers, the heartbeat, pull requests
    ai: httpx.AsyncClient  # the model provider
    # Like `checks`, but it accepts any certificate and old encryption: for `tls: ignore`
    unverified: httpx.AsyncClient

    async def aclose(self) -> None:
        for client in (self.checks, self.send, self.ai, self.unverified):
            try:
                await client.aclose()
            except Exception:  # the others, and the database, are still to be closed
                log.exception("could not close an HTTP client")


def app_clients() -> Clients:
    checks: dict[str, Any] = {"limits": CHECK_LIMITS, "headers": {"User-Agent": CHECK_USER_AGENT}}
    return Clients(
        checks=new_client(**checks),
        send=new_client(),
        ai=new_client(),
        unverified=new_client(**checks, verify=lax_context()),
    )
