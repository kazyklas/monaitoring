"""The checks of `probes`: GET each URL (or connect to a port, or ping a host, netcheck.py);
open after N consecutive failures, clear on first success."""

from __future__ import annotations

import asyncio
import codecs
import ipaddress
import logging
import os
import socket
import ssl
import time
import urllib.request
from collections.abc import Awaitable, Callable
from typing import Final
from urllib.parse import urlsplit

import httpx

from ..clients import MAX_PROBES_AT_ONCE
from ..config import ProbeConfig
from ..connection import Outside, is_public
from ..fetch import INCOMPLETE, PEER, DeadlineExceeded, fetch
from ..models import OUTAGE_MARKER, Severity, Signal, SignalStatus, utcnow
from ..powerhold import on_this_computer
from ..store import Store
from ..trust import refusal
from . import NOT_IN_CONFIG, netcheck
from .devices import Devices, Seen
from .dns import SystemResolver
from .network import held_interval, with_internet

log = logging.getLogger(__name__)

TEXT_BYTES = 256 * 1024  # of a page, to look for `expect_text` and `reject_text`
# The website names its character set. These take far longer the longer the page is, which
# would hold up everything else.
_SLOW_CODECS: Final = ("idna", "punycode", "undefined", "utf-7")


def page_codec(response: httpx.Response) -> str:
    """The character set that the page says it has, else UTF-8."""
    try:
        name = codecs.lookup(response.charset_encoding or "utf-8").name
        b"a".decode(name, "replace")  # not every codec makes text out of bytes
    except (LookupError, ValueError):
        return "utf-8"
    return "utf-8" if name in _SLOW_CODECS else name


NO_HEADERS = (
    "headers_file cannot be read, is empty or has a bad line, so nothing was asked; "
    "`monaitoring check-config` says more"
)


def is_web(probe: ProbeConfig) -> bool:
    return probe.url.scheme in ("http", "https")


def status_ok(probe: ProbeConfig, status: int) -> bool:
    if probe.expect_status:
        return status == probe.expect_status
    return status <= probe.max_ok_status


class PageText:
    """Looks for the texts of a probe in an answer while it arrives: `fetch(enough=...)`."""

    def __init__(self, probe: ProbeConfig) -> None:
        self.probe = probe
        self.answered_at: float | None = None  # when the status was there
        self._found = False
        self._rejected = False
        self._longer = False  # than `TEXT_BYTES`
        self._read = 0
        self._tail = ""  # of what was looked at: a text can stand across two pieces
        self._decoder: codecs.IncrementalDecoder | None = None

    def __call__(self, response: httpx.Response, piece: bytes) -> bool:
        if self._decoder is None:
            self.answered_at = time.perf_counter()
            self._decoder = codecs.getincrementaldecoder(page_codec(response))("replace")
        if not status_ok(self.probe, response.status_code):
            return True  # the status decides; the page does not matter
        room = TEXT_BYTES - self._read
        self._longer |= len(piece) > room
        piece = piece[:room]
        self._read += len(piece)
        try:
            decoded = self._decoder.decode(piece)
        except UnicodeError:  # some character sets give up, also when told to replace
            self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
            decoded = self._decoder.decode(piece)
        text = self._tail + decoded
        expect, reject = self.probe.expect_text, self.probe.reject_text
        self._found |= expect is not None and expect in text
        self._rejected |= reject is not None and reject in text
        self._tail = text[-200:]  # the longest text that can be looked for
        return self._longer or self._rejected or (self._found and reject is None)

    def problem(self, response: httpx.Response, deadline_s: float) -> str | None:
        """What is wrong with a page whose status was right."""
        if self._rejected:
            return f'the page says "{self.probe.reject_text}"'
        if self.probe.expect_text is None or self._found:
            return None
        text = f'the page does not say "{self.probe.expect_text}"'
        if self._longer:
            return (
                f"{text} in its first {TEXT_BYTES // 1024} KiB; it is longer, so the text "
                "may stand further down"
            )
        if INCOMPLETE in response.extensions:
            return f"{text}; it was still not complete after {deadline_s:g} s"
        return text


def page_text_of(probe: ProbeConfig) -> PageText | None:
    """None for a probe that only looks at the status: then no byte of the page is read."""
    return PageText(probe) if probe.expect_text or probe.reject_text else None


def _causes(exc: BaseException) -> list[BaseException]:
    """The error and everything behind it, also each address that was tried."""
    out: list[BaseException] = []
    todo = [exc]
    while todo and len(out) < 50:
        found = todo.pop(0)
        out.append(found)
        todo += getattr(found, "exceptions", ())
        if behind := found.__cause__ or found.__context__:
            todo.append(behind)
    return out


# `ssl.SSLError.reason`, by what is wrong. Versions of OpenSSL differ in the reason that they
# give, so most rows name several (seen with OpenSSL 3.5.9, the others from its list of reasons).
_NOT_HTTPS: Final = frozenset(
    {"WRONG_VERSION_NUMBER", "UNKNOWN_PROTOCOL", "PACKET_LENGTH_TOO_LONG", "RECORD_LAYER_FAILURE"}
)
_TOO_OLD: Final = frozenset(
    {
        "TLSV1_ALERT_PROTOCOL_VERSION",
        "TLSV1_ALERT_INSUFFICIENT_SECURITY",
        "UNSUPPORTED_PROTOCOL",
        "WRONG_SSL_VERSION",
        "VERSION_TOO_LOW",
        "UNSAFE_LEGACY_RENEGOTIATION_DISABLED",
        "DH_KEY_TOO_SMALL",
        "WRONG_SIGNATURE_TYPE",
        "EE_KEY_TOO_SMALL",
        "CA_KEY_TOO_SMALL",
        "CA_MD_TOO_WEAK",
    }
)
_REFUSES_NAME: Final = frozenset({"TLSV1_ALERT_INTERNAL_ERROR"})
_UNKNOWN_NAME: Final = frozenset({"TLSV1_UNRECOGNIZED_NAME"})
# No common cipher, but some servers also say this for a name that they do not serve.
_NO_AGREEMENT: Final = frozenset(
    {"SSLV3_ALERT_HANDSHAKE_FAILURE", "SSL_TLS_ALERT_HANDSHAKE_FAILURE"}
)
_OLD: Final = 'the device only speaks an old, weak encryption: "tls: ignore" accepts it'


def _secure_words(reason: str, host: str, port: int, lax: bool) -> str:
    """What a TLS error means. `lax`: the check has `tls: ignore`."""
    try:
        ipaddress.ip_address(host.partition("%")[0])
        name = "this address"
    except ValueError:
        name = f"the name {host}"
    no_certificate = (
        f"the server refuses the secure connection: often it has no certificate for {name}"
    )
    if reason in _NOT_HTTPS:
        return f"port {port} does not speak HTTPS: try http:// in the address"
    if reason in _TOO_OLD:
        if lax:
            return 'the encryption of the device does not fit, also not with "tls: ignore"'
        return _OLD
    if reason in _REFUSES_NAME:
        return no_certificate
    if reason in _UNKNOWN_NAME:
        return f"the server does not know {name}: check the address"
    if reason in _NO_AGREEMENT:
        if lax:
            return no_certificate
        return (
            f"the server refuses the secure connection: it has no certificate for {name}, "
            'or only old encryption, which "tls: ignore" accepts'
        )
    return f"the secure connection failed: {reason.lower().replace('_', ' ')}"


def _no_connection(
    exc: Exception, url: str, timeout_s: float, *, lax: bool = False, proxied: bool = False
) -> tuple[bool | None, str | None]:
    """(reached, words) for a request that got no answer. `url`: what was asked. Words as the
    port check says them; None: the error stays as it is."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    causes = _causes(exc)
    if any(isinstance(e, socket.gaierror) for e in causes):
        # With a proxy, only its name is looked up here.
        return None, f"the name {'of the proxy' if proxied else host} cannot be resolved"
    if any(isinstance(e, ConnectionRefusedError) for e in causes):
        return True, f"nothing answers at {'the proxy' if proxied else f'port {port}'}"
    for e in causes:
        if isinstance(e, ssl.SSLCertVerificationError):
            return True, None  # `refusal()` has the words
        if isinstance(e, ssl.SSLError) and not isinstance(e, ssl.SSLEOFError) and e.reason:
            return True, _secure_words(e.reason, host, port, lax)
    plain = parts.scheme == "http" and not proxied
    if any(type(e).__module__.startswith("h11") for e in causes):  # it read no HTTP
        hint = "; does it want https://?" if plain else ""
        return True, f"port {port} does not answer like a web server{hint}"
    if isinstance(exc, httpx.RemoteProtocolError) or any(
        isinstance(e, ConnectionError | ssl.SSLError) for e in causes
    ):
        if proxied:
            return True, "the connection was closed without an answer"
        hint = "does it want https://?" if plain else "look at the log of the service"
        return True, f"port {port} closed the connection without an answer; {hint}"
    if isinstance(exc, httpx.ConnectTimeout | DeadlineExceeded):
        return False, f"no answer within {timeout_s:g} s"
    for e in causes:
        if isinstance(e, OSError) and e.errno in netcheck.SILENT_ERRNOS:
            return False, f"no connection: {os.strerror(e.errno)}"
    return None, None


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
        unverified: httpx.AsyncClient | None = None,
        devices: Devices | None = None,
    ) -> None:
        self.devices = devices
        # probe -> whether a connection came about in the last check (None: cannot be told)
        self._reached: dict[str, bool | None] = {}
        # (host, port) -> (cause marker, expired), as the certificate check sees it
        self.certificate = certificate
        self.redact = redact
        self.probes = probes
        self.client = client
        # For the probes with `tls: ignore`. Without one they are verified like all others.
        self.unverified = unverified or client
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
        self.pings_refused: set[str] = set()  # probes that the kernel gives no ping socket

    @property
    def longest_s(self) -> float:
        """The longest that one check may take."""
        return max([self.timeout_s, *(p.timeout_s for p in self.probes if p.timeout_s)])

    def not_watched(self, key: str) -> str | None:
        name = key.removeprefix("probe:")
        return None if any(p.name == name for p in self.probes) else NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        # Concurrent, so a few hung probes cannot push detection past the 2 minute goal.
        probes = list(self.probes)
        self._reached = {}
        self.pings_refused &= {p.name for p in probes}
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
        if self.devices is not None:
            await self._look_up(probes)
            signals = await self.devices.judge([self._seen(p) for p in probes], signals)
        if self.outside is None:
            return signals
        self.interval_s = held_interval(self._configured_s, self.outside, "probe:")
        return with_internet(self.outside.connection, signals)

    def elsewhere(self, name: str) -> bool:
        """Whether a website or device is on another computer, as far as the checks know
        its address: nothing is looked up for this."""
        url = next((str(p.url) for p in self.probes if p.name == name), "")
        host, found = self._known(url)
        if not found:
            here = host in ("localhost", socket.gethostname().lower())
            return not (here or host.endswith(".localhost"))
        return not all(on_this_computer(a) for a in found)

    async def _look_up(self, probes: list[ProbeConfig]) -> None:
        """The addresses of silent names that are not known, as after a restart: without
        one, a check by name and a check by address would be two devices."""
        hosts = set()
        for probe in probes:
            host, found = self._known(str(probe.url))
            if host and not found and self._reached.get(probe.name) is False:
                hosts.add(host)
        await asyncio.gather(*(self.names(host) for host in hosts))

    def _known(self, url: str) -> tuple[str, list[str]]:
        """(host, its addresses as far as they are known): nothing is looked up."""
        host = (urlsplit(url).hostname or "").partition("%")[0]
        try:
            return host, [str(ipaddress.ip_address(host))]
        except ValueError:
            if peer := self._peers.get(url):
                return host, [peer]
            return host, list(getattr(self.names, "found", {}).get(host, []))

    def _seen(self, probe: ProbeConfig) -> Seen:
        url = str(probe.url)
        host, found = self._known(url)
        reached = self._reached.get(probe.name)
        if self._proxied and is_web(probe):
            found, host, reached = [], "", None  # the proxy says nothing about who is silent
        return Seen(probe.name, host.lower(), tuple(found), reached, url.startswith("ping:"))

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

    def judge_from_the_start(self, name: str) -> None:
        """The address of a check changed: its earlier results say nothing about the new one,
        so it needs its failures again before it alerts."""
        for table in (self.last_ok, self._streak, self._failed_in, self._reached):
            table.pop(name, None)
        self.pings_refused.discard(name)
        if self.outside is not None:
            self.outside.forget(f"probe:{name}")

    async def _check_in_turn(self, probe: ProbeConfig) -> list[Signal]:
        async with self._slots:
            return await self._check_one(probe)

    async def _check_web(
        self,
        probe: ProbeConfig,
        page: PageText | None,
        headers: dict[str, str],
        timeout_s: float,
        connected: Callable[[], None],
    ) -> tuple[bool, int, str | None]:
        """(ok, status, what is wrong) of an http(s) check. Errors of the request are raised."""
        url = str(probe.url)
        # Without a text to look for, the status decides and the body is not read: a
        # stream that never ends is up.
        resp = await fetch(
            self.unverified if probe.tls == "ignore" else self.client,
            probe.method,
            url,
            deadline_s=timeout_s,
            max_bytes=0 if page is None else TEXT_BYTES + 1,  # one more: is it longer?
            truncate=True,
            follow_redirects=True,
            enough=page,
            private=headers,
            connected=connected,
        )
        connected()
        status = resp.status_code
        if not status_ok(probe, status):
            return False, status, f"HTTP {status}"
        if page is not None and (error := page.problem(resp, timeout_s)) is not None:
            return False, status, error
        if not self._proxied:
            if peer := resp.extensions.get(PEER):
                self._peers[url] = peer
        return True, status, None

    async def _check_net(self, probe: ProbeConfig, timeout_s: float) -> netcheck.Answer | None:
        """A tcp:// or ping:// check. None: pings are not allowed (references.py says so)."""
        parts = urlsplit(str(probe.url))
        host = parts.hostname or ""
        if parts.scheme == "tcp":
            return await netcheck.tcp(host, parts.port or 0, timeout_s)
        try:
            answer = await netcheck.ping(host, timeout_s)
        except netcheck.PingNotAllowed:
            self.pings_refused.add(probe.name)
            self.last_ok.pop(probe.name, None)
            self._streak.pop(probe.name, None)
            if self.outside is not None:
                self.outside.forget(f"probe:{probe.name}")
            return None
        self.pings_refused.discard(probe.name)
        return answer

    async def _check_one(self, probe: ProbeConfig) -> list[Signal]:
        url = str(probe.url)
        began = 0.0 if self.outside is None else self.outside.connection.clock()
        started = time.perf_counter()
        status: int | None = None
        error: str | None = None
        ok = False
        refused: tuple[str, int] | None = None  # whose certificate made it fail
        timeout_s = probe.timeout_s or self.timeout_s
        page = page_text_of(probe)
        headers: dict[str, str] | None = None
        answer: netcheck.Answer | None = None
        connections: list[bool] = []
        raw: str | None = None  # the text of the program, for the details
        unresolved = False
        try:
            if not is_web(probe):
                answer = await self._check_net(probe, timeout_s)
                if answer is None:  # pings are not allowed: nothing is known about the device
                    return []
                ok, error = answer.error is None, answer.error
                self._reached[probe.name] = answer.reached
                if ok and answer.peer:
                    self._peers[url] = answer.peer
            elif (headers := probe.request_headers()) is None:
                ok, error = False, NO_HEADERS
            else:
                ok, status, error = await self._check_web(
                    probe, page, headers, timeout_s, lambda: connections.append(True)
                )
        except DeadlineExceeded as exc:
            ok = False
            error = str(exc)
            if not connections:
                self._reached[probe.name], words = _no_connection(exc, url, timeout_s)
                error = words or error
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            ok = False
            detail = str(exc)
            error = refusal(exc)
            words = None
            read = page is not None and page.answered_at is not None
            if isinstance(exc, httpx.HTTPError) and not read:
                asked = url
                if isinstance(exc, httpx.RequestError):
                    asked = str(exc.request.url)
                reached, words = _no_connection(
                    exc,
                    asked,
                    timeout_s,
                    lax=probe.tls == "ignore",
                    proxied=self._proxied
                    and not urllib.request.proxy_bypass(urlsplit(asked).hostname or ""),
                )
                if not connections:
                    self._reached[probe.name] = reached
                causes = _causes(exc)
                unresolved = any(isinstance(e, socket.gaierror) for e in causes)
                raw = next(
                    (f"{type(e).__name__}: {e}" for e in causes if str(e)), type(exc).__name__
                )
            if error is not None:
                refused = _asked(exc, url)
                self._reached[probe.name] = True
            elif words is not None:
                error = words
            else:
                error = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
                if read:
                    # The detail can quote the page, which is text from a stranger.
                    error = f"{type(exc).__name__}: the page could not be read to its end"
        except Exception as exc:
            # A bug or an odd reply: fail this probe only, and do not let it look like an
            # answer of the site. Logged once until the check works again, not every round.
            ok = False
            error = f"the check itself failed: {type(exc).__name__}"
            if probe.name not in self._crashed:
                self._crashed.add(probe.name)
                log.exception("probe %s: the check itself failed", probe.name)
        else:
            self._crashed.discard(probe.name)
        if connections:
            self._reached[probe.name] = True
        # The time until the status is there, also when the page is read after it.
        answered = page.answered_at if page is not None and status is not None else None
        latency = ((answered or time.perf_counter()) - started) * 1000
        if answer is not None and answer.seconds is not None:
            latency = answer.seconds * 1000  # of the ping that was answered, not the lost ones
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
        if streak < (probe.failures_to_open or self.failures_to_open):
            return []
        unresolved = unresolved or (answer is not None and answer.unresolved)
        marker = "dns" if unresolved else None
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
                details={"url": url, "status_code": status, "latency_ms": round(latency, 1)}
                # Redacted, then cut: a cut secret no longer looks like one.
                | ({"error": self.redact(raw)[:300]} if raw else {}),
            )
        ]
