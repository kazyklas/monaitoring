"""Which certificate authorities are trusted: the same ones for website checks, messages, the
AI and the certificate check.

They are the ones this computer trusts, so an authority of one's own works everywhere as soon
as it is installed there, and the list of `certifi`, for systems that have none. With
SSL_CERT_FILE or SSL_CERT_DIR set, only what these name counts, as for curl.
"""

from __future__ import annotations

import functools
import logging
import os
import ssl
import warnings
from collections.abc import Iterator

import certifi

from .clock import today

log = logging.getLogger(__name__)

SYSTEM_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Arch, NixOS
    "/etc/pki/tls/certs/ca-bundle.crt",  # Fedora
    "/etc/ssl/cert.pem",
)
_EXPIRED, _NOT_YET_VALID = 10, 9  # X509_V_ERR_..., which `ssl` has no names for
_OTHER_NAME = (62, 64)  # host name, IP address
# Signed by itself, by an unknown authority, or by one the server did not send.
_UNKNOWN = (18, 19, 20, 21)
_WEAK = (66, 67, 68)  # a short key of it or of its authority, an old signature


def trust_context() -> ssl.SSLContext:
    """A new context. Share one only among connections of one protocol: httpx writes the name
    of its own into it (ALPN), and a mail server may hang up on that."""
    ctx = _of_the_environment() or _of_this_computer()
    # Python 3.13 and newer also refuse an authority for a missing optional field. curl and
    # browsers do not, and many authorities that people made for their home lack it.
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _of_this_computer() -> ssl.SSLContext:
    ctx = ssl.create_default_context()  # the places that OpenSSL knows
    # They are empty on some systems (NixOS has a file, but not the folder that OpenSSL wants),
    # which would refuse every certificate.
    for bundle in SYSTEM_BUNDLES:
        try:
            ctx.load_verify_locations(cafile=bundle)
            break
        except OSError:  # missing, unreadable or broken; try the next one
            continue
    ctx.load_verify_locations(cafile=certifi.where())
    return ctx


def _of_the_environment() -> ssl.SSLContext | None:
    file, folder = (os.environ.get(name) or None for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"))
    if file is None and folder is None:
        return None
    try:
        if folder is not None:
            os.listdir(folder)  # OpenSSL would only miss it when it meets a certificate
        return ssl.create_default_context(cafile=file, capath=folder)
    except OSError as exc:  # also a file without certificates
        _warn_once(exc.strerror or type(exc).__name__)
        return None


@functools.cache
def _warn_once(why: str) -> None:
    log.warning(
        "SSL_CERT_FILE or SSL_CERT_DIR is set but cannot be used (%s); using the authorities "
        "that this computer trusts",
        why,
    )


@functools.cache
def http_trust() -> ssl.SSLContext:
    """The one context of all HTTP clients: reading the lists takes a while."""
    return trust_context()


def lax_context() -> ssl.SSLContext:
    """For `tls: ignore`: any certificate, and also the old encryption of old devices. A newer
    server still gets the newest that it speaks."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def old_versions() -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # TLS 1.0, on purpose
            ctx.minimum_version = ssl.TLSVersion.TLSv1

    def old_ciphers() -> None:
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # also short keys and SHA-1

    def old_renegotiation() -> None:
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT

    for allow in (old_versions, old_ciphers, old_renegotiation):
        try:
            allow()
        except (ssl.SSLError, ValueError) as exc:  # this OpenSSL does not have it
            log.warning("`tls: ignore` cannot accept all old devices: %s", exc)
    return ctx


def causes(exc: BaseException) -> Iterator[BaseException]:
    """The exception and what led to it, the nearest first."""
    todo: list[BaseException] = [exc]
    for _ in range(20):
        if not todo:
            return
        cur = todo.pop(0)
        yield cur
        todo += [e for e in (cur.__cause__, cur.__context__) if e is not None]
        if isinstance(cur, BaseExceptionGroup):
            todo += cur.exceptions


def clock_note() -> str:
    """For a certificate that is "not valid yet": often the clock here is what is wrong."""
    return f"(or the clock of this computer is wrong, it shows {today()})"


def why_refused(exc: ssl.SSLCertVerificationError) -> str:
    """OpenSSL's words, except where only experts know them ("EE certificate key too weak")."""
    return "its key or signature is too weak" if exc.verify_code in _WEAK else exc.verify_message


def refusal(exc: BaseException) -> str | None:
    """What is wrong with the certificate, if that is why there is no connection."""
    for cause in causes(exc):
        if isinstance(cause, ssl.SSLCertVerificationError):
            code, why = cause.verify_code, why_refused(cause)
            if code == _EXPIRED:
                return "the certificate has expired"
            if code == _NOT_YET_VALID:
                return f"the certificate is not valid yet {clock_note()}"
            if code in _OTHER_NAME:
                return "the certificate is for another name"
            if code in _UNKNOWN:
                return (
                    f"the certificate is not signed by an authority that this computer trusts "
                    f"({why})"
                )
            return f"the certificate is refused ({why})"
    return None
