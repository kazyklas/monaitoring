"""TLS: expiry of the certificates behind every https probe target.

One certificate is one problem, however many websites use it: the failing signals of all of
them carry the same cause marker and the same text (see `TlsDetector.check`).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import ssl
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from ..config import TlsDetector as TlsSettings
from ..models import CERT_MARKER, Severity, Signal, SignalStatus, utcnow
from ..trust import clock_note, trust_context, why_refused
from . import NOT_IN_CONFIG


@dataclass(frozen=True)
class CertStatus:
    target: str  # host:port
    expires: datetime | None
    error: str | None
    issuer: str = ""
    names: tuple[str, ...] = ()  # that the certificate is for, at most MAX_NAMES
    fingerprint: str = ""  # SHA-256 of the certificate; "" when it could not be read
    all_names: frozenset[str] = frozenset()  # every name, to tell a renewed certificate
    title_name: str = ""  # the name that a message calls the certificate by
    code: int = 0  # why it was rejected (`ssl.SSLCertVerificationError.verify_code`)

    def days_left(self, now: datetime) -> float | None:
        return (self.expires - now).total_seconds() / 86400 if self.expires else None

    def expired(self, now: datetime) -> bool:
        return self.code == _EXPIRED or (self.expires is not None and self.expires <= now)

    def marker(self, now: datetime) -> str | None:
        """The cause that all hosts with this certificate share. Another reason to refuse it
        (a wrong name) is a problem of its own: a renewal does not solve it."""
        if not self.fingerprint:
            return None
        marker = f"{CERT_MARKER}{self.fingerprint[:16]}"
        return marker if self.error is None or self.expired(now) else f"{marker}:rejected"


MAX_NAMES = 5
NAME_CHARS = 100
_NOT_YET_VALID = 9  # X509_V_ERR_CERT_NOT_YET_VALID
MAJOR_DAYS = 3  # fewer days left than this is major
MIN_WAIT_S = 60  # between two checks, also when a limit is nearer
PROBLEM_WAIT_S = 300  # between two checks while a certificate has a problem
_HOSTS_IN_TEXT = 2
_EXPIRED, _OTHER_NAME = 10, (62, 64)  # X509_V_ERR_..., which `ssl` has no names for
_NO_CHECK_TIME = 0x200000  # X509_V_FLAG_NO_CHECK_TIME, which `ssl` has no name for


def _who(cert: Any) -> tuple[str, tuple[str, ...]]:
    """(issuer, names) of what `getpeercert()` returns."""
    issuer = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    shown = ", ".join(
        v for k in ("organizationName", "commonName") if (v := issuer.get(k)) is not None
    )
    names = [str(v)[:NAME_CHARS] for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return shown[:NAME_CHARS], tuple(names[:MAX_NAMES])


def _facts(writer: asyncio.StreamWriter) -> dict[str, Any]:
    """What the certificate of an open connection says about itself, as fields of a
    `CertStatus`."""
    cert = writer.get_extra_info("peercert") or {}
    issuer, names = _who(cert)
    every = [str(v) for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    ssl_object = writer.get_extra_info("ssl_object")
    der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
    not_after = cert.get("notAfter")
    return {
        "expires": (
            datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC) if not_after else None
        ),
        "issuer": issuer,
        "names": names,
        "fingerprint": hashlib.sha256(der).hexdigest() if der else "",
        "all_names": frozenset(n.lower() for n in every),
        "title_name": next((n for n in every if "*" in n), every[0] if every else "")[:NAME_CHARS],
    }


async def _rejected(host: str, port: int, timeout_s: float) -> dict[str, Any]:
    """The same for a certificate that is expired or for another name: the chain is still
    checked, the date and the name are not. One that no known authority signed fails that
    too: then only its fingerprint is read, to see which hosts show the same one. Nothing
    is sent over either connection, and nothing that is read there is trusted."""
    strict = trust_context()
    strict.check_hostname = False
    strict.verify_flags |= _NO_CHECK_TIME
    blind = trust_context()
    blind.check_hostname = False
    blind.verify_mode = ssl.CERT_NONE  # `getpeercert()` then gives the bytes and no fields
    return await _look(host, port, strict, timeout_s) or await _look(host, port, blind, timeout_s)


async def _look(host: str, port: int, ctx: ssl.SSLContext, timeout_s: float) -> dict[str, Any]:
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout_s
        )
    except (OSError, TimeoutError, ssl.SSLError):
        return {}
    try:
        return _facts(writer)
    finally:
        writer.close()


def time_left(days: float) -> str:
    """ "20 days", and in the last two days "20 hours": "0 days" says nothing."""
    if days >= 2:
        return f"{days:.0f} days"
    hours = max(1, round(days * 24))
    return f"{hours} hour{'s' if hours != 1 else ''}"


def describe(group: list[CertStatus], now: datetime) -> str:
    """What is wrong with the one certificate that these hosts show, and how many they are."""
    first = group[0]
    name = first.title_name or first.target.rpartition(":")[0]
    if first.expired(now):
        text = f"certificate for {name} has expired"
    elif first.error:
        why = (
            "it is for another name"
            if first.code in _OTHER_NAME
            else first.error.removeprefix("certificate rejected: ")
        )
        text = f"certificate for {name} is rejected: {why}"
    else:
        text = f"certificate for {name} expires in {time_left(first.days_left(now) or 0)}"
    return text


@functools.cache
def _context() -> ssl.SSLContext:
    return trust_context()


async def fetch_cert(host: str, port: int, timeout_s: float = 10) -> CertStatus:
    target = f"{host}:{port}"
    ctx = _context()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout_s
        )
    except ssl.SSLCertVerificationError as exc:
        error = f"certificate rejected: {why_refused(exc)}"
        if exc.verify_code == _NOT_YET_VALID:
            error = f"{error} {clock_note()}"
        facts = await _rejected(host, port, timeout_s)
        return replace(CertStatus(target, None, error, code=exc.verify_code), **facts)
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return CertStatus(target, None, f"{type(exc).__name__}: {exc}"[:200])
    try:
        return CertStatus(target, error=None, **_facts(writer))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


def https_targets(urls: Iterable[str]) -> set[tuple[str, int]]:
    """The certificates behind these URLs, as (host, port)."""
    out: set[tuple[str, int]] = set()
    for url in urls:
        parts = urlsplit(url)
        if parts.scheme == "https" and parts.hostname:
            out.add((parts.hostname, parts.port or 443))
    return out


class TlsDetector:
    name = "tls"
    sources = ("tls:",)
    together = True  # all signals go to the engine first, so one message names every site

    def __init__(
        self,
        cfg: TlsSettings,
        urls: Callable[[], list[str]],
        fetch: Callable[[str, int], Awaitable[CertStatus]] | None = None,
        severities: Callable[[], Iterable[tuple[str, Severity]]] = tuple,
    ) -> None:
        # (url, severity) of each website: what its owner set below `major` is a limit
        self.severities = severities
        # target -> (cause marker, expired) of what the last check reported as failing
        self.reported: dict[str, tuple[str | None, bool]] = {}
        self._bad: set[str] = set()  # targets whose certificate had a problem when last read
        self._sooner = asyncio.Event()
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.urls = urls
        self.fetch = fetch or fetch_cert
        self.status: dict[str, CertStatus] = {}  # for the digest and the dashboard

    def targets(self, only: str = "") -> list[tuple[str, int]]:
        """With `only`, a host name: what the URLs that hold it lead to (much quicker)."""
        return sorted(https_targets(url for url in self.urls() if only in url.lower()))

    def not_watched(self, key: str) -> str | None:
        target = key.removeprefix("tls:")
        host = target.rpartition(":")[0]
        watched = target in {f"{h}:{p}" for h, p in self.targets(host)}
        return None if watched else NOT_IN_CONFIG

    async def certificate(self, host: str, port: int) -> tuple[str, bool] | None:
        """For a website check that the certificate of `host` made fail: (cause marker,
        whether it has expired). None when this check sees nothing wrong with it. It looks
        again unless it already knows what is wrong, so the order of the two checks does not
        matter."""
        now = utcnow()
        r = self.status.get(f"{host}:{port}")
        rejected = r is not None and "rejected" in (r.error or "")
        if r is None or not (rejected or r.expired(now)):
            r = await self.fetch(host, port)
        if not (r.error or r.expired(now)) or (marker := r.marker(now)) is None:
            return None
        return marker, r.expired(now)

    async def check(self) -> list[Signal]:
        started = time.monotonic()
        targets = self.targets()
        results = await asyncio.gather(*(self.fetch(h, p) for h, p in targets))
        now = utcnow()
        self.status = {r.target: r for r in results}
        for r in results:
            if self._failing(r, now):
                self._bad.add(r.target)
            elif r.error is None:
                self._bad.discard(r.target)  # unreachable ones stay as they were
        self._bad &= {r.target for r in results}
        self.interval_s = self._wait(results, now, time.monotonic() - started)
        self._sooner.set()  # also a check that was not the periodic one counts
        self.reported = {
            r.target: (r.marker(now), r.expired(now)) for r in results if self._failing(r, now)
        }
        limits = self._limits()
        groups: dict[str, list[CertStatus]] = {}  # the failing hosts of one certificate
        for r in results:
            if self._failing(r, now) and (marker := r.marker(now)):
                groups.setdefault(marker, []).append(r)
        texts = {m: self._shared_text(m, group, results, now) for m, group in groups.items()}
        out: list[Signal] = []
        for r in results:
            days = r.days_left(now)
            if r.error and "rejected" not in r.error:
                continue  # unreachable: the HTTP probe reports that, not this detector
            if not r.error and days is None:
                continue
            failing = self._failing(r, now)
            marker = r.marker(now) if failing else None
            shared = texts.get(marker or "", "")
            sev = Severity.MINOR
            if failing and r.expired(now):
                sev = Severity.CRITICAL  # browsers refuse it: the sites are down
            elif r.error or (failing and days is not None and days < MAJOR_DAYS):
                sev = Severity.MAJOR
            limit = limits.get(r.target)
            if limit is not None and sev.rank > limit.rank:
                sev = limit
            out.append(
                Signal(
                    source="tls",
                    subject=r.target,
                    status=SignalStatus.FAILING if failing else SignalStatus.OK,
                    message=shared or r.error or self._own_text(r, now),
                    title=shared,
                    severity=sev,
                    ts=now,
                    cause_marker=marker,
                    details={
                        "expires": r.expires.isoformat() if r.expires else None,
                        **({"issuer": r.issuer} if r.issuer else {}),
                        **({"names": list(r.names)} if r.names else {}),
                    },
                )
            )
        return out

    def _limits(self) -> dict[str, Severity]:
        """target -> the highest severity of its websites, if that is below `major`."""
        highest: dict[str, Severity] = {}
        for url, severity in self.severities():
            for host, port in https_targets([url]):
                target = f"{host}:{port}"
                if target not in highest or severity.rank > highest[target].rank:
                    highest[target] = severity
        return {t: s for t, s in highest.items() if s.rank < Severity.MAJOR.rank}

    async def pause(self, seconds: float) -> None:
        """The pause between two periodic checks. A check in between that found a problem
        (a website failed on its certificate) shortens it."""
        loop = asyncio.get_running_loop()
        end = loop.time() + seconds
        self._sooner.clear()
        while (left := end - loop.time()) > 0:
            try:
                async with asyncio.timeout(left):
                    await self._sooner.wait()
            except TimeoutError:
                return
            self._sooner.clear()
            end = min(end, loop.time() + self.interval_s)

    def _failing(self, r: CertStatus, now: datetime) -> bool:
        if r.error:
            return "rejected" in r.error
        days = r.days_left(now)
        return days is not None and days < self.cfg.warn_days

    def _own_text(self, r: CertStatus, now: datetime) -> str:
        """For a certificate that was accepted, on one host."""
        days = r.days_left(now) or 0
        if r.expired(now):
            return "certificate has expired"
        if days < self.cfg.warn_days:
            return f"certificate expires in {time_left(days)}"
        return f"certificate valid for {days:.0f} days"

    def _shared_text(
        self, marker: str, group: list[CertStatus], results: list[CertStatus], now: datetime
    ) -> str:
        """The one title of a certificate that several hosts use, or that a host still uses
        after it was renewed. "" for one host with nothing more to say. `group` and
        `results` are in the order of the targets, so the text does not depend on who
        answered first."""
        first = group[0]
        renewed = not marker.endswith(":rejected") and any(
            r.error is None
            and r.all_names == first.all_names != frozenset()
            and r.fingerprint != first.fingerprint
            and r.expires is not None
            and first.expires is not None
            and r.expires > first.expires
            for r in results
        )
        if len(group) == 1 and not renewed:
            return ""
        text = describe(group, now)
        if not renewed:
            return f"{text} (used by {len(group)} sites)"
        hosts = ", ".join(r.target for r in group[:_HOSTS_IN_TEXT])
        if len(group) > _HOSTS_IN_TEXT:
            hosts += f" and {len(group) - _HOSTS_IN_TEXT} more"
        verb, what = ("uses", "that server") if len(group) == 1 else ("use", "those servers")
        return f"{text}: renewed, but {hosts} still {verb} the old one: reload {what}"

    def _wait(self, results: list[CertStatus], now: datetime, spent_s: float) -> float:
        """Seconds from the start of this check to the next one: the moment at which the
        first certificate becomes worse, but at most the configured interval, and at most
        5 minutes while one has a problem."""
        usual = self.cfg.interval_s
        if self._bad:  # so that a renewed certificate is seen soon
            usual = min(usual, PROBLEM_WAIT_S)
        limits = (
            r.expires - timedelta(days=days)
            for r in results
            if r.expires is not None and r.error is None
            for days in (self.cfg.warn_days, MAJOR_DAYS, 0)
        )
        nearest = min((at for at in limits if at > now), default=None)
        if nearest is None:
            return usual
        # One second late rather than early. The pause is counted from the start.
        wait = (nearest - now).total_seconds() + spent_s + 1
        return min(usual, max(MIN_WAIT_S, wait))
