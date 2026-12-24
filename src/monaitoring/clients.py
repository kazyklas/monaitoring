"""The only place that makes HTTP clients.

No client keeps cookies. Cookies do not know ports, so one shared jar sent the session of
one app on a machine to every other app there, and made monaitoring a visitor who stays
signed in for ever. `fetch()` keeps them for the redirects of one call, and no longer.

The app has three clients, so that one job cannot use up the connections of another: slow
probes must not hold back an alert. A client has no time limit of its own to rely on: each
caller sets one for its request.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from http.cookiejar import DefaultCookiePolicy
from typing import Any

import httpx

from . import __version__
from .trust import http_trust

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


def new_client(**options: Any) -> httpx.AsyncClient:
    """An `httpx.AsyncClient` that stores no cookies and trusts what this computer trusts."""
    client = httpx.AsyncClient(**{"verify": http_trust(), **options})
    client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
    return client


@dataclass(frozen=True)
class Clients:
    checks: httpx.AsyncClient  # probes, http_check, route discovery, the image registry
    send: httpx.AsyncClient  # notifiers, the heartbeat, pull requests
    ai: httpx.AsyncClient  # the model provider

    async def aclose(self) -> None:
        for client in (self.checks, self.send, self.ai):
            try:
                await client.aclose()
            except Exception:  # the others, and the database, are still to be closed
                log.exception("could not close an HTTP client")


def app_clients() -> Clients:
    return Clients(
        checks=new_client(limits=CHECK_LIMITS, headers={"User-Agent": CHECK_USER_AGENT}),
        send=new_client(),
        ai=new_client(),
    )
