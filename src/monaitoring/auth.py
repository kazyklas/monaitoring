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
            identity = request.headers.get(self._identity_header, "").strip()
            if (
                ip
                and identity
                and any(ip in net for net in self._networks)
                and self._matches(self._proxy_secret, secret)
            ):
                return identity[:200]
        return None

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
