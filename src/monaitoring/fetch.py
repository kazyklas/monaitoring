"""HTTP requests with a hard limit on time and size.

httpx's timeout applies to each connect and each read, so a server that keeps sending a few
bytes never hits it, and `client.get()` keeps the whole body in memory, unpacked. One camera
stream or live log page would then hang or fill up whoever asked. Everything that reads from
an address the user configured can use `fetch()` instead.

Both limits raise `httpx.HTTPError` subclasses, so callers that already handle a failed
request handle these too.
"""

from __future__ import annotations

import asyncio
import zlib
from collections.abc import Mapping

import httpx

INCOMPLETE = "incomplete"  # set in `Response.extensions` when a truncated body ran out of time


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
) -> httpx.Response:
    """One request, finished within `deadline_s` seconds, redirects included.

    At most `max_bytes` of the (unpacked) body are read. A longer body raises
    `ResponseTooLarge`, or is cut off with `truncate`. With `truncate`, a body that is still
    coming at the deadline is returned as far as it got: the status is already known.
    `max_bytes=0` with `truncate` does not read the body at all.
    """
    sent = dict(headers or {})
    if max_bytes:
        # Unpacked here, piece by piece: httpx would unpack a small "zip bomb" in one go.
        sent["Accept-Encoding"] = "identity"
    request = client.build_request(method, url, headers=sent, params=params, timeout=deadline_s)
    answered: httpx.Response | None = None  # the final reply, once its headers are here
    body = bytearray()
    try:
        async with asyncio.timeout(deadline_s) as deadline:
            for _ in range(client.max_redirects + 1):
                response = await client.send(request, stream=True, follow_redirects=False)
                try:
                    # Followed by hand: httpx reads the whole body of every redirect.
                    if follow_redirects and response.next_request is not None:
                        request = response.next_request
                        continue
                    answered = response
                    if max_bytes:
                        await _read(response, body, max_bytes, truncate)
                    return _finished(response, body)
                finally:
                    await response.aclose()
            raise httpx.TooManyRedirects("exceeded maximum allowed redirects", request=request)
    except TimeoutError:
        if not deadline.expired():
            raise
        if truncate and max_bytes and answered is not None:
            return _finished(answered, body, incomplete=True)
        raise DeadlineExceeded(
            f"no complete answer within {deadline_s:g} s", request=request
        ) from None


async def _read(response: httpx.Response, body: bytearray, max_bytes: int, truncate: bool) -> None:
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
        body += chunk
        if len(body) > max_bytes:
            if not truncate:
                raise ResponseTooLarge(f"answer larger than {max_bytes // 1024 // 1024} MiB")
            del body[max_bytes:]
            return
        if unpack is not None and unpack.eof:
            return  # anything after the end would only pile up in `unused_data`


def _finished(
    response: httpx.Response, body: bytearray, *, incomplete: bool = False
) -> httpx.Response:
    """A plain, already-read response, so `.json()`, `.text` and `raise_for_status()` work."""
    headers = [
        (k, v)
        for k, v in response.headers.multi_items()
        if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")
    ]
    return httpx.Response(
        response.status_code,
        headers=headers,
        content=bytes(body),
        request=response.request,
        extensions={INCOMPLETE: True} if incomplete else {},
    )
