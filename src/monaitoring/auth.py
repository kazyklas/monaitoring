"""Authentication for the HTTP API.

Anything that changes state needs either the admin token, or an identity header set by a
trusted reverse proxy. The `OnFailure` hook has its own token, so reachability of the port is
never the credential. Reading is open unless `auth.read: login` is set; then it needs one of
the same, or the cookie of a session (security.py closes the routes).

A session cookie only opens reading. A browser sends a cookie to every port of a host, so
another program on `http://server:8080` sees it; what it could do with it must stay small.
The cookie holds a version, an end time and a random part, signed with a key that is derived
from the admin token. There is no list of sessions: a new admin token ends every session,
and a restart ends none.

A secret file that cannot be used does not end the program: monaitoring goes on and nobody
gets in that way, until the file is fixed. It is tried again every RETRY_S seconds.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import stat
import time
from collections.abc import Callable
from pathlib import Path

from fastapi import HTTPException, Request

from . import message_links
from .config import AuthConfig
from .files import read_secret_file
from .limits import MAX_WRONG, WINDOW_S, WrongGuesses

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

RETRY_S = 15.0
SESSION_S = 30 * 24 * 3600  # from the login; it is not extended
_SESSION_PURPOSE = b"monaitoring session cookie, version 1"
_LINK_PURPOSE = b"monaitoring message link, version 1"
_CHECKED = "monaitoring.checked"  # one request is counted once, however often it is checked


def load_or_create_token(path: Path) -> str:
    """Read a secret from `path`, creating it (mode 0600) on first start. Raises `OSError`
    or `UnicodeError` when that is not possible."""
    try:
        mode = path.stat().st_mode
        if stat.S_ISDIR(mode):
            raise IsADirectoryError(errno.EISDIR, "it is a folder, not a file", str(path))
        if not stat.S_ISREG(mode):  # reading a pipe would wait for ever
            raise OSError(errno.EINVAL, "it is not a regular file", str(path))
        token = read_secret_file(path)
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


def why_not(exc: OSError | UnicodeError) -> str:
    """The reason a file cannot be used, without its path or anything from inside it."""
    if isinstance(exc, UnicodeError):
        return "it is not text"
    return exc.strerror or type(exc).__name__


PROXY_SECRET_HEADER = "x-monaitoring-proxy-secret"


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


class _Secret:
    """The secret in a file. While the file cannot be used, nothing matches it."""

    def __init__(self, path: Path, meanwhile: str) -> None:
        self.path = path
        self._meanwhile = meanwhile  # what does not work without it, for the log
        self._digest: bytes | None = None
        self._signing_key: bytes | None = None  # for the cookies of the admin token
        self.link_key: bytes | None = None  # for the links in messages
        self._problem: str | None = None
        self.load()

    @property
    def usable(self) -> bool:
        return self._digest is not None

    def load(self) -> None:
        try:
            token = load_or_create_token(self.path)
        except (OSError, UnicodeError) as exc:
            why = why_not(exc)
            if why != self._problem:
                log.error(
                    "cannot use %s: %s. %s until you fix or remove it. monaitoring is trying "
                    "again every %.0f s.",
                    self.path,
                    why,
                    self._meanwhile,
                    RETRY_S,
                )
            self._problem = why
            return
        if self._problem is not None:
            log.info("%s can be used now", self.path)
        self._digest = _digest(token)
        self._signing_key = hmac.digest(token.encode(), _SESSION_PURPOSE, "sha256")
        self.link_key = hmac.digest(token.encode(), _LINK_PURPOSE, "sha256")

    def sign(self, text: str) -> str | None:
        """The signature of `text`, or None while the file cannot be used."""
        if self._signing_key is None:
            return None
        return hmac.digest(self._signing_key, text.encode(), "sha256").hex()

    def matches(self, token: str) -> bool:
        if self._digest is None or not token:
            return False
        return hmac.compare_digest(self._digest, _digest(token))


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


def _plain_ip(text: str) -> str | None:
    """An entry of X-Forwarded-For as an address: also with a port, never with a zone (which
    may hold any character, and this goes into the log)."""
    text = text.strip()
    if text.startswith("["):
        text = text[1:].partition("]")[0]
    elif text.count(":") == 1:
        text = text.partition(":")[0]
    try:
        ip = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(ip)


def counted_as(address: str) -> str:
    """One IPv6 network (/64) is usually one machine with any number of addresses."""
    if ":" not in address:
        return address
    return str(ipaddress.ip_network(f"{address}/64", strict=False))


class Auth:
    def __init__(self, cfg: AuthConfig, state_dir: Path, port: int = 9130) -> None:
        # The port is in the name: a browser shares cookies between the ports of a host.
        self.cookie = f"monaitoring_{port}"
        self.guesses = WrongGuesses()
        self._admin = _Secret(
            cfg.admin_token_file or state_dir / "admin-token", "Nobody can use the admin token"
        )
        self._hook = _Secret(
            cfg.hook_token_file or state_dir / "hook-token",
            "Reports of failed units (OnFailure=) are refused",
        )
        self._networks: list[Network] = [
            ipaddress.ip_network(n, strict=False) for n in cfg.trusted_proxies
        ]
        self._identity_header = cfg.identity_header
        self._logged: set[str] = set()  # reasons for a refused proxy login, one line each
        self._proxy_secret: _Secret | None = None
        if cfg.identity_header:
            self._proxy_secret = _Secret(
                cfg.proxy_secret_file or state_dir / "proxy-secret",
                "Logins through your proxy are refused",
            )

    @property
    def admin_file(self) -> Path | None:
        """Where the admin token can be read, for the log of the start."""
        return self._admin.path if self._admin.usable else None

    async def repair(self) -> None:
        """Try the files that cannot be used again, until every one can."""
        files = [s for s in (self._admin, self._hook, self._proxy_secret) if s is not None]
        while broken := [s for s in files if not s.usable]:
            await asyncio.sleep(RETRY_S)
            for secret in broken:
                secret.load()

    def admin_actor(self, request: Request) -> str | None:
        """Who is making a state-changing call, or None if they are not allowed to. A session
        cookie is not enough (see the module text)."""
        proxy = self._proxy_identity(request)
        trusted = proxy is not None or self._has_session(request)
        if self._admin_token(request, bearer(request), trusted=trusted):
            return "admin-token"
        return proxy

    def viewer(self, request: Request) -> str | None:
        """Who may read: a proxy login, a session or the admin token. None for anybody else."""
        if proxy := self._proxy_identity(request):
            return proxy
        if self._has_session(request):
            return "admin-token"
        if self._admin_token(request, bearer(request), trusted=False):
            return "admin-token"
        return None

    def login(self, request: Request, given: str) -> str | None:
        """The value of a new session cookie for the right admin token, else None."""
        trusted = self._proxy_identity(request) is not None or self._has_session(request)
        if not self._admin_token(request, given.strip(), trusted=trusted):
            return None
        return self.new_session()

    @property
    def token_usable(self) -> bool:
        return self._admin.usable

    def _has_session(self, request: Request) -> bool:
        return self.session_ok(request.cookies.get(self.cookie, ""))

    def new_session(self, now: float | None = None) -> str | None:
        ends = int((time.time() if now is None else now) + SESSION_S)
        text = f"v1.{ends}.{secrets.token_urlsafe(16)}"
        signature = self._admin.sign(text)
        return f"{text}.{signature}" if signature else None

    def sign_link(self, text: str) -> str | None:
        """For the links in messages (message_links.py); not the key of the cookies."""
        key = self._admin.link_key
        return message_links.signature(key, text) if key else None

    def session_ok(self, value: str) -> bool:
        if not value or len(value) > 200:
            return False
        text, _, signature = value.rpartition(".")
        expected = self._admin.sign(text)
        if expected is None or not hmac.compare_digest(expected.encode(), signature.encode()):
            return False
        version, _, rest = text.partition(".")
        ends = rest.partition(".")[0]  # signed, so these are our own digits
        return version == "v1" and time.time() < int(ends)

    def client_address(self, request: Request) -> str:
        """Who sends this, for counting wrong tokens and for the log. Never for rights: the
        last entry of X-Forwarded-For counts only when a trusted proxy sent it."""
        ip = _client_ip(request)
        if ip is None:
            return "unknown"
        if any(ip in net for net in self._networks):
            sent = ",".join(request.headers.getlist("x-forwarded-for"))
            if behind := _plain_ip(sent.rsplit(",", 1)[-1]):
                return behind
        return _plain_ip(str(ip)) or "unknown"

    def _admin_token(self, request: Request, given: str, *, trusted: bool) -> bool:
        """Whether `given` is the admin token. Anybody who is not `trusted` (a session or a
        proxy login) is slowed down after MAX_WRONG wrong ones, then also with the right
        one, or guessing would just go on. While the file cannot be used nothing is counted:
        the owner's right token must not look like a guess."""
        if not given or not self._admin.usable:
            return False
        checked: tuple[str, bool] | None = request.scope.get(_CHECKED)
        if checked is not None and checked[0] == given:
            return checked[1]
        if trusted:
            return self._admin.matches(given)
        address = self.client_address(request)
        key = counted_as(address)
        if wait := self.guesses.wait(key):
            raise HTTPException(
                429,
                f"too many wrong admin tokens; try again in {wait} seconds",
                headers={"Retry-After": str(wait)},
            )
        right = self._admin.matches(given)
        request.scope[_CHECKED] = (given, right)
        if not right:
            count = self.guesses.add(key)
            # The line that fail2ban looks for (the docs have the pattern). At most
            # MAX_WRONG of them in a window: from then on nothing is compared any more.
            log.warning("wrong admin token from %s", address)
            if count == MAX_WRONG:
                log.warning(
                    "too many wrong admin tokens from %s; refused for up to %.0f s",
                    address,
                    WINDOW_S,
                )
        return right

    def _proxy_identity(self, request: Request) -> str | None:
        if not self._identity_header or self._proxy_secret is None:
            return None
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
            and self._proxy_secret.matches(secret)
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
        if self._proxy_secret is None or not self._proxy_secret.usable:
            return None  # the log says already why nobody gets in that way
        secret = request.headers.get(PROXY_SECRET_HEADER)
        if secret is None:
            return None
        if not self._proxy_secret.matches(secret):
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
        return self._hook.matches(bearer(request))


def check_same_origin(request: Request) -> None:
    """Reject cross-site browser requests: Origin, when sent, must name this host."""
    origin = request.headers.get("origin")
    if origin is None:
        return
    host = request.headers.get("host", "")
    if origin.split("://", 1)[-1] != host:
        raise HTTPException(403, "cross-origin request refused")
