"""Limits for callers who may not be logged in: the size of a request body, and how often an
address may send a wrong admin token.

The body limit is applied before routing so it also covers unauthenticated callers.

FastAPI parses a JSON body before a handler can check the token, and neither uvicorn nor a
typical reverse proxy limits it, so anyone who can reach the port could make the process
buffer whatever they send.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Callable
from urllib.parse import quote

from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_WRONG = 10  # wrong tokens from one address in WINDOW_S, then 429 until it ends
WINDOW_S = 60.0
MAX_ADDRESSES = 1000
MAX_BODY_BYTES = 64 * 1024
LIMITED_PREFIXES = ("/api/", "/internal/")


PING_TOKEN_KEY = "monaitoring.ping"  # in the ASGI scope: the token of /ping/TOKEN


# The same for /a/LINK, the signed links in messages (message_links.py).
LINK_TOKEN_KEY = "monaitoring.link"


class PingPaths:
    """Takes the token out of the path of `/ping/TOKEN/...` and of `/a/LINK` before anything
    else sees it, so that it is in no log: the access log of the server reads the same scope.
    Also forgives doubled and closing slashes; a redirect would let `curl` count the ping as
    sent."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            parts = [part for part in scope["path"].split("/") if part]
            if parts and parts[0] in ("ping", "a"):
                key = PING_TOKEN_KEY if parts[0] == "ping" else LINK_TOKEN_KEY
                scope[key] = parts[1] if len(parts) > 1 else ""
                scope["path"] = "/".join(["", parts[0], *parts[2:]])
                scope["raw_path"] = quote(scope["path"]).encode()
        await self.app(scope, receive, send)


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(LIMITED_PREFIXES):
            await self.app(scope, receive, send)
            return

        declared = dict(scope["headers"]).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.max_bytes:
            await self._refuse(send)
            return

        received = 0
        refused = False

        async def limited_receive() -> Message:
            nonlocal received, refused
            if refused:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:  # chunked uploads have no Content-Length
                    # Answer now and tell the app the client is gone. Raising instead would be
                    # caught by FastAPI's body parsing and turned into a 400.
                    refused = True
                    await self._refuse(send)
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            if not refused:  # the 413 has gone out; whatever the app says next is moot
                await send(message)

        await self.app(scope, limited_receive, guarded_send)

    async def _refuse(self, send: Send) -> None:
        body = b'{"detail":"request body too large"}'
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class WrongGuesses:
    """Wrong admin tokens per address, in a window that starts with the first one. Only in
    memory: a restart forgets, and at most MAX_ADDRESSES are kept (the oldest go first)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._seen: OrderedDict[str, tuple[float, int]] = OrderedDict()  # start, count

    def __len__(self) -> int:
        return len(self._seen)

    def wait(self, key: str) -> int:
        """Seconds for which `key` is refused; 0 when it is not."""
        start, count = self._seen.get(key, (0.0, 0))
        left = start + WINDOW_S - self._clock()
        return math.ceil(left) if count >= MAX_WRONG and left > 0 else 0

    def add(self, key: str) -> int:
        """Count one wrong token; how many there were in this window."""
        now = self._clock()
        start, count = self._seen.pop(key, (now, 0))
        if now - start >= WINDOW_S:
            start, count = now, 0
        self._seen[key] = (start, count + 1)
        while len(self._seen) > MAX_ADDRESSES:
            self._seen.popitem(last=False)
        return count + 1
