"""What is in front of every route: the login for reading (`auth.read: login`) and the
protection headers on every answer.

Both are plain ASGI, so that live streams pass through untouched. Reading is closed by
default: the check looks at the route that would answer, and only the routes in OPEN answer
without a login. A route that is added later is closed until it is put on that list.
"""

from __future__ import annotations

from collections.abc import Iterable

from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .limits import LINK_TOKEN_KEY

LOGIN_REQUIRED = "login required"  # the dashboard shows its login page on this
STREAM = "/api/stream"

# The routes that answer without a login, each with the reason.
OPEN = {
    "/api/health": "the health check of the container; shows only status and version then",
    "/api/session": "the login itself",
    "/metrics": "has its own token (metrics.token_file)",
    "/internal/unit-failed/{unit}": "has the hook token",
    "/api/events": "has the app tokens",
    "/ping": "the token is the login, and nothing can be read",
    "/ping/{rest:path}": "the same",
    "/a": "the signed link of a message is the login: one action on one problem",
    "/internal/job": "has the hook token",
    "/internal/mcp": "has the key of a running diagnosis",
    "/themes/{name}": "files of the dashboard: no data",
    "/{path:path}": "files of the dashboard: no data, and they show the login page",
}

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'"
)


class SecurityHeaders:
    """The outermost layer, around the error handler too, so that no answer goes without."""

    def __init__(self, app: ASGIApp, frame_ancestors: Iterable[str] = ()) -> None:
        self.app = app
        self.headers = {
            "Content-Security-Policy": " ".join([CONTENT_SECURITY_POLICY, *frame_ancestors]),
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "same-origin",
        }

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                # The page of a link in a message brings stricter ones of its own.
                own = scope.get(LINK_TOKEN_KEY) is not None
                for name, value in self.headers.items():
                    if not (own and name in headers):
                        headers[name] = value
            await send(message)

        await self.app(scope, receive, with_headers)


class HeadLikeGet:
    """Answers HEAD like GET. Many watchers outside ask that way, and FastAPI's 405 would tell
    them that monaitoring is down."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] == "HEAD":
            if scope["path"] == STREAM:  # it never ends, and nobody would read it
                refused = JSONResponse({"detail": "Method Not Allowed"}, 405, {"Allow": "GET"})
                await refused(scope, receive, send)
                return
            # A copy: the server leaves out the body because it still sees HEAD.
            scope = {**scope, "method": "GET"}
        await self.app(scope, receive, send)


def _route_of(scope: Scope) -> str | None:
    """The path of the route that will answer, as it is declared."""
    for route in scope["app"].routes:
        if route.matches(scope)[0] is Match.FULL:
            path: str | None = getattr(route, "path", None)
            return path
    return None


class ReadGate:
    """Refuses everything but the OPEN routes without a login, while `read` is `login`."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        monitor = scope["app"].state.monitor
        if monitor.config.read_mode != "login" or _route_of(scope) in OPEN:
            await self.app(scope, receive, send)
            return
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        request = Request(scope)
        headers: dict[str, str] | None = None
        try:
            if monitor.auth.viewer(request) is not None:
                await self.app(scope, receive, send)
                return
            # A refused proxy login is logged; who makes a change is also told why.
            why = monitor.auth.proxy_refusal(request, monitor.redact)
            detail = why if why and scope["method"] not in ("GET", "HEAD") else LOGIN_REQUIRED
            status = 401
        except HTTPException as exc:  # too many wrong tokens
            status, detail = exc.status_code, exc.detail
            headers = dict(exc.headers or {})
        await JSONResponse({"detail": detail}, status, headers)(scope, receive, send)
