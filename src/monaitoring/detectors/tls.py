"""TLS: expiry of the certificates behind every https probe target."""

from __future__ import annotations

import asyncio
import functools
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import certifi

from ..config import TlsDetector as TlsSettings
from ..models import Severity, Signal, SignalStatus, utcnow


@dataclass(frozen=True)
class CertStatus:
    target: str  # host:port
    expires: datetime | None
    error: str | None
    issuer: str = ""
    names: tuple[str, ...] = ()  # that the certificate is for, at most MAX_NAMES

    def days_left(self, now: datetime) -> float | None:
        return (self.expires - now).total_seconds() / 86400 if self.expires else None


MAX_NAMES = 5
NAME_CHARS = 100
_NO_CHECK_TIME = 0x200000  # X509_V_FLAG_NO_CHECK_TIME, which `ssl` has no name for


def _who(cert: Any) -> tuple[str, tuple[str, ...]]:
    """(issuer, names) of what `getpeercert()` returns."""
    issuer = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    shown = ", ".join(
        v for k in ("organizationName", "commonName") if (v := issuer.get(k)) is not None
    )
    names = [str(v)[:NAME_CHARS] for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    return shown[:NAME_CHARS], tuple(names[:MAX_NAMES])


async def _rejected(host: str, port: int, timeout_s: float) -> tuple[str, tuple[str, ...]]:
    """Issuer and names of a certificate that is expired or for another name: the chain is
    still checked, the date and the name are not. Nothing is sent over the connection.
    One that no known authority signed says nothing."""
    ctx = ssl.create_default_context()
    _load_trust(ctx)
    ctx.check_hostname = False
    # Python 3.13 and newer also refuse an authority for a missing optional field.
    ctx.verify_flags = (ctx.verify_flags & ~ssl.VERIFY_X509_STRICT) | _NO_CHECK_TIME
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout_s
        )
    except (OSError, TimeoutError, ssl.SSLError):
        return "", ()
    try:
        return _who(writer.get_extra_info("peercert") or {})
    finally:
        writer.close()


SYSTEM_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Arch, NixOS
    "/etc/pki/tls/certs/ca-bundle.crt",  # Fedora
    "/etc/ssl/cert.pem",
)


@functools.cache
def trust_context() -> ssl.SSLContext:
    """The system's trust store as a bundle file, plus certifi's. OpenSSL's default paths
    find nothing on some systems (NixOS keeps a bundle but no hashed directory), which
    would reject every certificate."""
    ctx = ssl.create_default_context()
    _load_trust(ctx)
    return ctx


def _load_trust(ctx: ssl.SSLContext) -> None:
    for bundle in SYSTEM_BUNDLES:
        try:
            ctx.load_verify_locations(cafile=bundle)
            break
        except OSError:  # missing or unreadable; try the next one
            continue
    ctx.load_verify_locations(cafile=certifi.where())


async def fetch_cert(host: str, port: int, timeout_s: float = 10) -> CertStatus:
    target = f"{host}:{port}"
    ctx = trust_context()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout_s
        )
    except ssl.SSLCertVerificationError as exc:
        error = f"certificate rejected: {exc.verify_message}"
        return CertStatus(target, None, error, *await _rejected(host, port, timeout_s))
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        return CertStatus(target, None, f"{type(exc).__name__}: {exc}"[:200])
    try:
        cert = writer.get_extra_info("peercert") or {}
        not_after = cert.get("notAfter")
        expires = (
            datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), UTC) if not_after else None
        )
        return CertStatus(target, expires, None, *_who(cert))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass


class TlsDetector:
    name = "tls"

    def __init__(
        self,
        cfg: TlsSettings,
        urls: Callable[[], list[str]],
        fetch: Callable[[str, int], Awaitable[CertStatus]] | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.urls = urls
        self.fetch = fetch or fetch_cert
        self.status: dict[str, CertStatus] = {}  # for the digest and the dashboard

    def targets(self) -> list[tuple[str, int]]:
        out: set[tuple[str, int]] = set()
        for url in self.urls():
            parts = urlsplit(url)
            if parts.scheme == "https" and parts.hostname:
                out.add((parts.hostname, parts.port or 443))
        return sorted(out)

    async def check(self) -> list[Signal]:
        targets = self.targets()
        results = await asyncio.gather(*(self.fetch(h, p) for h, p in targets))
        now = utcnow()
        self.status = {r.target: r for r in results}
        out: list[Signal] = []
        for r in results:
            days = r.days_left(now)
            if r.error and "rejected" not in r.error:
                continue  # unreachable: the HTTP probe reports that, not this detector
            if r.error:
                failing, msg, sev = True, r.error, Severity.MAJOR
            elif days is None:
                continue
            elif days < self.cfg.warn_days:
                failing = True
                msg = f"certificate expires in {max(0, days):.0f} days"
                sev = Severity.MAJOR if days < 3 else Severity.MINOR
            else:
                failing, msg, sev = False, f"certificate valid for {days:.0f} days", Severity.MINOR
            out.append(
                Signal(
                    source="tls",
                    subject=r.target,
                    status=SignalStatus.FAILING if failing else SignalStatus.OK,
                    message=msg,
                    severity=sev,
                    ts=now,
                    details={
                        "expires": r.expires.isoformat() if r.expires else None,
                        **({"issuer": r.issuer} if r.issuer else {}),
                        **({"names": list(r.names)} if r.names else {}),
                    },
                )
            )
        return out
