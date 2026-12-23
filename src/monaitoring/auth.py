"""Authentication for the HTTP API.

Reading is open (the API listens on loopback by default). Anything that changes state needs
either the admin token, or an identity header set by a trusted reverse proxy. The
`OnFailure` hook has its own token, so reachability of the port is never the credential.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
from collections.abc import Callable
from pathlib import Path

from fastapi import HTTPException, Request

from .config import AuthConfig

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def load_or_create_token(path: Path) -> str:
    """Read a secret from `path`, creating it (mode 0600) on first start."""
    try:
        token = path.read_text().strip()
        if token:
            return token
    except FileNotFoundError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(token + "\n")
    log.info("created %s", path)
    return token


PROXY_SECRET_HEADER = "x-monaitoring-proxy-secret"


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def _not_a_name(identity: str) -> bool:
    """What a proxy sends when its variable is not set: Caddy without a login step passes
    the placeholder on as text (`{http.auth.user.id}`), Apache sends `(null)`."""
    return (
        (identity.startswith("{") and identity.endswith("}"))
        or (identity.startswith("%{") and "}" in identity)
        or identity == "(null)"
    )


def _client_ip(request: Request) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if request.client is None:
        return None
    try:
        ip = ipaddress.ip_address(request.client.host)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped  # a dual-stack listener reports IPv4 clients as ::ffff:a.b.c.d
    return ip


class Auth:
    def __init__(self, cfg: AuthConfig, state_dir: Path) -> None:
        admin = load_or_create_token(cfg.admin_token_file or state_dir / "admin-token")
        hook = load_or_create_token(cfg.hook_token_file or state_dir / "hook-token")
        self._admin = _digest(admin)
        self._hook = _digest(hook)
        self._networks: list[Network] = [
            ipaddress.ip_network(n, strict=False) for n in cfg.trusted_proxies
        ]
        self._identity_header = cfg.identity_header
        self._logged: set[str] = set()  # reasons for a refused proxy login, one line each
        self._proxy_secret: bytes | None = None
        if cfg.identity_header:
            secret = load_or_create_token(cfg.proxy_secret_file or state_dir / "proxy-secret")
            self._proxy_secret = _digest(secret)

    @staticmethod
    def _matches(expected: bytes, token: str) -> bool:
        return bool(token) and hmac.compare_digest(expected, _digest(token))

    def admin_actor(self, request: Request) -> str | None:
        """Who is making a state-changing call, or None if they are not allowed to."""
        if self._matches(self._admin, bearer(request)):
            return "admin-token"
        if self._identity_header and self._proxy_secret is not None:
            # The peer address must be the real TCP peer: the server runs with proxy_headers
            # off, so X-Forwarded-For can never stand in for it. The secret keeps other local
            # processes from claiming an identity.
            ip = _client_ip(request)
            secret = request.headers.get(PROXY_SECRET_HEADER, "")
            names = self._names(request)
            identity = names[0] if len(names) == 1 else ""
            if (
                ip
                and identity
                and not _not_a_name(identity)
                and any(ip in net for net in self._networks)
                and self._matches(self._proxy_secret, secret)
            ):
                return identity[:200]
        return None

    def _names(self, request: Request) -> list[str]:
        """The different user names in the request. More than one: the proxy added its header
        to the one the client sent, and nobody can say which of them is right."""
        sent = request.headers.getlist(self._identity_header or "")
        return list(dict.fromkeys(name.strip() for name in sent))

    def proxy_refusal(self, request: Request, redact: Callable[[str], str]) -> str | None:
        """Why the login of the user's own proxy was refused, for a request that
        `admin_actor` turned down. Only a request with the right proxy secret is told
        anything, so the answer cannot help to guess the secret."""
        if not self._identity_header or self._proxy_secret is None:
            return None
        secret = request.headers.get(PROXY_SECRET_HEADER)
        if secret is None:
            return None
        if not self._matches(self._proxy_secret, secret):
            self._log_once(
                "secret",
                "a request has a wrong or empty X-Monaitoring-Proxy-Secret; the proxy must "
                "send the text of the proxy-secret file",
            )
            return None
        ip = _client_ip(request)
        if ip is None:
            return None
        if not any(ip in net for net in self._networks):
            why = f"the proxy's address {ip} is not in auth.trusted_proxies"
            self._log_once("address", why)
            return f"{why}; add it there and restart monaitoring"
        names = self._names(request)
        if len(names) > 1:
            why = f"the proxy sent more than one user name in {self._identity_header}"
            self._log_once("names", why)
            return f"{why}; it must replace the header that the client sent, not add another"
        identity = names[0] if names else ""
        if not identity:
            why = f"the proxy sent no user name in {self._identity_header}"
            self._log_once("name", why)
            return f"{why}; check that the proxy asks for a login and passes the name on"
        if _not_a_name(identity):
            # Text from outside: redacted, then cut, and no control characters in the log.
            shown = "".join(c for c in redact(identity) if c.isprintable())[:80]
            why = f"the proxy sent {shown} instead of a user name"
            self._log_once("placeholder", why)
            return f"{why}; add the login step to its config"
        return None

    def _log_once(self, reason: str, text: str) -> None:
        """Anybody can send requests, so each reason is logged once and not per request."""
        if reason not in self._logged:
            self._logged.add(reason)
            log.warning("proxy login refused: %s (logged once)", text)

    def hook_ok(self, request: Request) -> bool:
        return self._matches(self._hook, bearer(request))


def check_same_origin(request: Request) -> None:
    """Reject cross-site browser requests: Origin, when sent, must name this host."""
    origin = request.headers.get("origin")
    if origin is None:
        return
    host = request.headers.get("host", "")
    if origin.split("://", 1)[-1] != host:
        raise HTTPException(403, "cross-origin request refused")
