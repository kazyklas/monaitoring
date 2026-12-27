"""HTTP requests with a hard limit on time and size.

httpx's timeout applies to each connect and each read, so a server that keeps sending a few
bytes never hits it, and `client.get()` keeps the whole body in memory, unpacked. One camera
stream or live log page would then hang or fill up whoever asked. Everything that reads from
an address the user configured can use `fetch()` instead.

Both limits raise `httpx.HTTPError` subclasses, so callers that already handle a failed
request handle these too.

The clients keep no cookies (`clients.py`). `fetch()` keeps them for the redirects of one
call, like a browser that starts empty each time: a site which redirects until its cookie
comes back, or through a sign-in page, still answers.
"""

from __future__ import annotations

import asyncio
import zlib
from collections.abc import Awaitable, Callable, Mapping

import httpx

INCOMPLETE = "incomplete"  # set in `Response.extensions` when a truncated body ran out of time
PEER = "peer"  # set in `Response.extensions`: the address that answered, when it can be told


class DeadlineExceeded(httpx.TimeoutException):
    """The request as a whole took too long."""


class ResponseTooLarge(httpx.HTTPError):
    """The body is larger than the caller is willing to read."""


async def fetch(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    deadline_s: float,
    max_bytes: int,
    truncate: bool = False,
    follow_redirects: bool = False,
    headers: Mapping[str, str] | None = None,
    params: Mapping[str, str] | None = None,
    json: object = None,
    enough: Callable[[httpx.Response, bytes], bool] | None = None,
    private: Mapping[str, str] | None = None,
    connected: Callable[[], None] | None = None,
) -> httpx.Response:
    """One request, finished within `deadline_s` seconds, redirects included.

    At most `max_bytes` of the (unpacked) body are read. A longer body raises
    `ResponseTooLarge`, or is cut off with `truncate`. With `truncate`, a body that is still
    coming at the deadline is returned as far as it got: the status is already known.
    `max_bytes=0` with `truncate` does not read the body at all.

    `enough` is asked once the headers are there (with `b""`) and after each piece of the
    body (with that piece). When it says True, nothing more is read: for a caller that knows
    what it looks for, so that a stream that never ends does not take until the deadline.

    `private` headers (tokens of a website check) are sent like `headers`, but only as long as
    the redirects stay at the same host and port, or go from `http` to `https` on the
    usual ports of one host. Elsewhere they are left out, and do not come back.

    `connected` is called when a connection came about, also when the request fails after
    that.

    A redirect gets the cookies that were set earlier in this call, by the usual rules for
    domain, path and `Secure`. They are forgotten when the call ends.
    """
    sent = dict(headers or {})
    kept = dict(private or {})
    sent.update(kept)
    if max_bytes:
        # Unpacked here, piece by piece: httpx would unpack a small "zip bomb" in one go.
        sent["Accept-Encoding"] = "identity"
    request = client.build_request(
        method, url, headers=sent, params=params, json=json, timeout=deadline_s
    )
    answered: httpx.Response | None = None  # the final reply, once its headers are here
    peer: str | None = None  # who sent it
    body = bytearray()
    cookies = httpx.Cookies()  # of this call only
    try:
        async with asyncio.timeout(deadline_s) as deadline:
            for _ in range(client.max_redirects + 1):
                if connected is not None:
                    request.extensions["trace"] = _watch(connected)
                response = await client.send(request, stream=True, follow_redirects=False)
                try:
                    # Followed by hand: httpx reads the whole body of every redirect.
                    if follow_redirects and response.next_request is not None:
                        _keep_cookies(cookies, response)
                        before = request.url
                        request = response.next_request
                        if kept and _same_place(before, request.url):
                            request.headers.update(kept)  # httpx drops some by itself
                        elif kept:
                            for name in kept:
                                request.headers.pop(name, None)
                                if name.lower() in client.headers:  # User-Agent
                                    request.headers[name] = client.headers[name]
                            kept = {}
                        cookies.set_cookie_header(request)  # leaves a caller's own alone
                        continue
                    answered = response
                    peer = peer_of(response)  # now: the connection is still open
                    if max_bytes and not (enough and enough(response, b"")):
                        await _read(response, body, max_bytes, truncate, enough)
                    return _finished(response, body, peer=peer)
                finally:
                    await response.aclose()
            raise httpx.TooManyRedirects("exceeded maximum allowed redirects", request=request)
    except TimeoutError:
        if not deadline.expired():
            raise
        if truncate and max_bytes and answered is not None:
            return _finished(answered, body, incomplete=True, peer=peer)
        raise DeadlineExceeded(
            f"no complete answer within {deadline_s:g} s", request=request
        ) from None


def _watch(connected: Callable[[], None]) -> Callable[..., Awaitable[None]]:
    async def trace(event: str, info: object) -> None:
        if event in ("connection.connect_tcp.complete", "connection.connect_unix_socket.complete"):
            connected()

    return trace


def _same_place(before: httpx.URL, after: httpx.URL) -> bool:
    """Whether a redirect stays where private headers may go."""
    if before.host != after.host:
        return False
    if before.scheme == after.scheme:
        return before.port == after.port
    # `port` is None for the usual port of the scheme.
    return (before.scheme, after.scheme) == ("http", "https") and before.port == after.port is None


def _keep_cookies(cookies: httpx.Cookies, response: httpx.Response) -> None:
    cookies.extract_cookies(response)
    # httpx cannot put other letters than ASCII into a header: without this, such a cookie
    # would end the whole call.
    for c in list(cookies.jar):
        if not f"{c.name}{c.value or ''}".isascii():
            cookies.jar.clear(c.domain, c.path, c.name)


async def _read(
    response: httpx.Response,
    body: bytearray,
    max_bytes: int,
    truncate: bool,
    enough: Callable[[httpx.Response, bytes], bool] | None,
) -> None:
    encoding = response.headers.get("content-encoding", "").strip().lower()
    unpack = None
    if encoding in ("gzip", "x-gzip", "deflate"):  # sent although we asked for no packing
        unpack = zlib.decompressobj(wbits=47)  # 47: gzip or zlib header, detected
    unknown = unpack is None and encoding not in ("", "identity")
    stream = response.stream  # not aiter_raw(): that refuses an already read (mocked) reply
    assert isinstance(stream, httpx.AsyncByteStream)
    async for chunk in stream:
        if unknown and chunk:  # an empty body (HEAD) with such a header is fine
            raise httpx.DecodingError("unexpected content encoding", request=response.request)
        if unpack is not None:
            try:
                chunk = unpack.decompress(chunk, max_bytes - len(body) + 1)
            except zlib.error:
                raise httpx.DecodingError("broken compression", request=response.request) from None
        before = len(body)
        body += chunk
        over = len(body) > max_bytes
        if over:
            if not truncate:
                raise ResponseTooLarge(f"answer larger than {max_bytes // 1024 // 1024} MiB")
            del body[max_bytes:]
        if (enough and enough(response, bytes(body[before:]))) or over:
            return
        if unpack is not None and unpack.eof:
            return  # anything after the end would only pile up in `unused_data`


def peer_of(response: httpx.Response) -> str | None:
    stream = response.extensions.get("network_stream")
    if stream is None:
        return None
    try:
        address = stream.get_extra_info("server_addr")
    except OSError:
        return None
    return str(address[0]) if address else None


def _finished(
    response: httpx.Response,
    body: bytearray,
    *,
    incomplete: bool = False,
    peer: str | None = None,
) -> httpx.Response:
    """A plain, already-read response, so `.json()`, `.text` and `raise_for_status()` work."""
    headers = [
        (k, v)
        # As bytes: httpx decodes other letters than ASCII, but cannot encode them again.
        for k, v in response.headers.raw
        if k.lower() not in (b"content-encoding", b"content-length", b"transfer-encoding")
    ]
    return httpx.Response(
        response.status_code,
        headers=headers,
        content=bytes(body),
        request=response.request,
        extensions=({INCOMPLETE: True} if incomplete else {}) | ({PEER: peer} if peer else {}),
    )
