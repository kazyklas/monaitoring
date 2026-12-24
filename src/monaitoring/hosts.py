"""Which `Host` headers are answered (`server.allowed_hosts`).

The check defends against DNS rebinding: a web page of an attacker makes the browser of a
person send requests here, under a *name* of the attacker. An IP address cannot be abused
that way, so it is always answered, and monaitoring's own calls always work.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import ServerConfig, is_loopback

log = logging.getLogger(__name__)

# A request can name any host: these bound what it can put into the log and the memory.
MAX_NAMES_LOGGED = 20
_HOST = re.compile(r"(?:\[(?P<v6>[^\[\]]*)\]|(?P<name>[^:\[\]]*))(?::[0-9]*)?\Z")
# With "_", which names of containers often have.
_PLAIN_NAME = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*\Z")


def _is_ip(text: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(text).version == version
    except ValueError:
        return False


class HostNames:
    """The names this server is answered under."""

    def __init__(self, server: ServerConfig) -> None:
        allowed = server.allowed_hosts  # already lower case and without ports (config.py)
        self.names = {"localhost", server.listen.lower().rstrip("."), *allowed}
        self.suffixes = tuple(name[1:] for name in allowed if name.startswith("*."))
        # From `allowed_hosts` alone: `public_url` adds a name and takes none away.
        self.any_name = "*" in allowed or (not allowed and not is_loopback(server.listen))
        if server.public_url:
            self.names.add(urlsplit(server.public_url).hostname or "localhost")

    def answers(self, header: str) -> tuple[bool, str]:
        """Whether this `Host` is answered, and its name if it is plain enough to repeat."""
        match = _HOST.match(header.strip())
        if match is None:
            return False, ""
        if (v6 := match["v6"]) is not None:
            return _is_ip(v6, 6), ""
        name = match["name"].lower().removesuffix(".")
        if name and (
            _is_ip(name, 4)
            or name in self.names
            or name.endswith(".localhost")
            or (self.suffixes and name.endswith(self.suffixes))
        ):
            return True, name
        plain = len(name) <= 253 and _PLAIN_NAME.match(name)
        return False, name if plain else ""


class HostMiddleware(HostNames):
    def __init__(self, app: ASGIApp, server: ServerConfig) -> None:
        super().__init__(server)
        self.app = app
        self._logged: set[str] = set()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if self.any_name or scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        answered, name = self.answers(Headers(scope=scope).get("host", ""))
        if answered:
            await self.app(scope, receive, send)
            return
        self._log(name)
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        called = f'the name "{name}"' if name else "the name in this request"
        response = PlainTextResponse(
            f"monaitoring does not answer to {called}.\n\n"
            "If this is the address of your dashboard, add the name to the config file and "
            "restart monaitoring:\n\n"
            "server:\n"
            f"  allowed_hosts: [{name or 'monaitoring.example.org'}]\n",
            status_code=400,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        await response(scope, receive, send)

    def _log(self, name: str) -> None:
        """Once per name: behind a proxy, people often see only the proxy's error page."""
        if name in self._logged or len(self._logged) >= MAX_NAMES_LOGGED:
            return
        self._logged.add(name)
        called = f'the name "{name}"' if name else "a Host header that is not a plain name"
        log.warning(
            "refused a request for %s; if this is the address of your dashboard, add it to "
            "server.allowed_hosts and restart monaitoring",
            called,
        )
