"""YAML configuration. Everything has a default.

Unknown keys are ignored with a warning rather than rejected, so rolling back to an older
version with a newer config still starts. Typos are caught by the warning. The texts for
people, with the line of the file, are made in config_errors.py.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import re
import stat
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from itertools import count
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from pydantic import (
    AnyUrl,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    HttpUrl,
    PrivateAttr,
    StringConstraints,
    UrlConstraints,
    ValidationError,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)

from . import config_errors
from .config_errors import ConfigError, unknown_keys
from .files import MAX_SECRET_BYTES, read_limited, read_secret_file
from .models import Severity
from .promtext import FormatError, parse_selector
from .short_forms import Words, written_bytes, written_out, written_seconds
from .webhook_auth import HEADER_NAME, header_problem, parse_headers

__all__ = ["Config", "ConfigError", "load_config", "load_server_address", "unknown_keys"]

log = logging.getLogger(__name__)

# Sections the design describes but this version does not implement yet. Accepted silently.
RESERVED_KEYS: set[str] = set()

# Upper limits that no real use reaches; they stop a typing mistake from switching a check off.
_HOUR, _DAY, _WEEK, _MONTH = 3600, 86400, 7 * 86400, 30 * 86400
MAX_RETENTION_DAYS = 3650

INTERNET_PORT = 443  # of an address in detectors.network.internet_addresses without one

Token = Annotated[str, StringConstraints(min_length=16, max_length=256)]
LinkName = Annotated[str, StringConstraints(min_length=1, max_length=256)]


def split_address(entry: str) -> tuple[str, int]:
    """`1.2.3.4`, `1.2.3.4:53`, `2001:db8::1` or `[2001:db8::1]:53`. Raises ValueError for
    anything else: names are not allowed, a look must not depend on looking one up."""
    host, port = entry.strip(), INTERNET_PORT
    if host.startswith("["):
        host, sep, rest = host[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"not an address: {entry!r}")
        if rest:
            port = int(rest[1:])
    elif host.count(":") == 1:
        host, _, number = host.partition(":")
        port = int(number)
    if "%" in host or not 0 < port < 65536:
        raise ValueError(f"not an address: {entry!r}")
    return str(ipaddress.ip_address(host)), port


_HOST_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")


def ups_address(entry: str, port: int) -> tuple[str, int]:
    """`nas.test`, `192.0.2.5:3493` or `[2001:db8::1]:3493`: (host, port). Raises ValueError."""
    host = entry.strip()
    if host.startswith("["):
        host, sep, rest = host[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError("not an address")
        if rest:
            port = int(rest[1:])
        host = str(ipaddress.ip_address(host))
    elif host.count(":") > 1:
        host = str(ipaddress.ip_address(host))
    else:
        host, sep, number = host.partition(":")
        if sep:
            port = int(number)
        if not _HOST_NAME.fullmatch(host) or host in ("auto", "true", "false"):
            raise ValueError("not an address")
    if not 0 < port < 65536:
        raise ValueError("not an address")
    return host, port


class _Section(BaseModel):
    # Never echo input values in validation errors: they can be tokens.
    # `.nan` and `.inf` are numbers to YAML, and would slip through or switch a check off.
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True, allow_inf_nan=False)

    @model_validator(mode="before")
    @classmethod
    def _short_forms(cls, data: Any) -> Any:
        return written_out(cls, data) if isinstance(data, dict) else data


class ServerAddress(_Section):
    """Where the API listens. Split out because `monaitoring report` needs only this."""

    listen: str = "127.0.0.1"  # "" means every address
    port: int = Field(default=9130, ge=1, le=65535)

    @field_validator("listen")
    @classmethod
    def _only_the_address(cls, value: str) -> str:
        written, value = value, value.strip()
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]
        if written and not value:  # a typo must not open the dashboard to every address
            raise ValueError('write an address, or "" for every address')
        # A colon is only right inside an IPv6 address; everything else is a port.
        if "/" in value or (":" in value and not _is_ip(value)):
            raise ValueError(
                "write only the address, without http:// and without a port (that is `server.port`)"
            )
        return value

    def local_host(self) -> str:
        """Where monaitoring reaches itself: a loopback address in `listen`, else 127.0.0.1,
        which it then listens on as well (listener.py)."""
        if self.listen.lower() == "localhost":
            return "localhost"
        if _is_ip(self.listen) and ipaddress.ip_address(self.listen).is_loopback:
            return self.listen
        return "127.0.0.1"

    def local_url(self) -> str:
        host = self.local_host()
        return f"http://[{host}]:{self.port}" if ":" in host else f"http://{host}:{self.port}"


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def is_loopback(listen: str) -> bool:
    """Whether `server.listen` keeps the API on this computer."""
    name = listen.lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    return _is_ip(name) and ipaddress.ip_address(name).is_loopback


_ORIGIN = re.compile(
    r"https?://[a-z0-9-]+(?:\.[a-z0-9-]+)*(?::(?P<port>[0-9]{1,5}))?", re.IGNORECASE | re.ASCII
)


def _origin(entry: str) -> str:
    """One entry of `frame_ancestors`. It is written into a header, so only this shape."""
    match = _ORIGIN.fullmatch(entry.removesuffix("/"))
    if match is None or int(match["port"] or 1) > 65535:
        raise ValueError(
            "write each entry as scheme, name and port, for example http://myhost:7575 "
            "(no path, no blanks, no IPv6 address)"
        )
    return match[0].lower()


def _host_name(entry: str) -> str:
    """One entry of `allowed_hosts`, also as people paste it (`https://name:9130/path`)."""
    name = entry.strip().lower()
    name = name.split("://", 1)[-1]
    name = re.split(r"[/?#]", name, maxsplit=1)[0].rsplit("@", 1)[-1]
    if name.startswith("["):
        name = name[1:].split("]", 1)[0]
    elif not _is_ip(name):
        name = re.sub(r":[0-9]*\Z", "", name)
    if re.search(r"[\s,;]", name):
        raise ValueError(
            "write each name as an entry of its own: [one.example.org, two.example.org]"
        )
    if "*" in name and name != "*":
        rest = name.removeprefix("*.")
        if rest == name or "*" in rest or not rest.strip("."):
            raise ValueError(
                "`*` is only allowed alone (any name) or as `*.` at the start, for example "
                "*.example.org"
            )
    return name.removesuffix(".")


# The pages of the dashboard, as they can be at the end of a pasted address.
_DASHBOARD_PAGE = re.compile(r"(/(incidents(/[0-9]+)?|settings|digest|images|services(/.*)?))?\Z")
_URL_HOST = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*\Z")
_WRITE_IT_AS = "write it as https://monaitoring.example.org"


def dashboard_url(text: str) -> str:
    """The address of the dashboard as people paste it, in its one clean form: scheme and
    name in lower case, no default port, no slash and no page of the dashboard at the end.
    The messages of the errors never repeat the value: it may hold a password."""
    text = text.strip()
    if not re.match(r"(?i)https?://", text):
        raise ValueError(f"start it with https:// or http://; {_WRITE_IT_AS}")
    if "?" in text or "#" in text:
        raise ValueError(f"leave out everything from `?` or `#` on; {_WRITE_IT_AS}")
    broken = f"this is not a web address; {_WRITE_IT_AS}"
    if re.search(r"[\s\\]", text):
        raise ValueError(broken)
    try:
        parts = urlsplit(text)
    except ValueError:
        raise ValueError(broken) from None
    netloc = parts.netloc.rpartition("@")[2]
    if not netloc.startswith("[") and netloc.count(":") > 1:
        raise ValueError(f"{broken} (an IPv6 address goes in [brackets])")
    bad_port = f"the port is a number from 1 to 65535; {_WRITE_IT_AS}"
    try:
        port = parts.port
    except ValueError:
        raise ValueError(bad_port) from None
    if "@" in parts.netloc:
        raise ValueError(f"leave out the user name and password; {_WRITE_IT_AS}")
    host = (parts.hostname or "").removesuffix(".")
    if parts.netloc.startswith("["):
        if not _is_ip(host) or "%" in host:
            raise ValueError(broken)
        host = f"[{ipaddress.ip_address(host).compressed}]"
    else:
        if not host.isascii():
            try:  # the form in which browsers ask for it (Python's own codec has old rules)
                host = httpx.URL(scheme="http", host=host).raw_host.decode()
            except (httpx.InvalidURL, UnicodeError):
                raise ValueError(broken) from None
        if len(host) > 253 or not _URL_HOST.match(host):
            raise ValueError(broken)
    if port == 0:
        raise ValueError(bad_port)
    address = host.strip("[]")
    if _is_ip(address) and ipaddress.ip_address(address).is_unspecified:
        raise ValueError(
            "nobody can open 0.0.0.0 or [::]; write the name or address that you type to "
            "open the dashboard"
        )
    if _DASHBOARD_PAGE.sub("", parts.path.rstrip("/"), count=1):
        raise ValueError(
            "the dashboard does not work below a path; give it a name or a port of its own "
            "and write the address without the path"
        )
    scheme = parts.scheme.lower()
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + (f":{port}" if port not in (None, default) else "")


SYSTEM_STATE_DIR = Path("/var/lib/monaitoring")


@dataclass
class ServerOptions:
    """What `monaitoring run` puts into the `server:` section before it is checked, so that
    everything that is worked out from it is right (`claude.config_dir`, say)."""

    state_dir: Path | None = None  # --state-dir: wins over the file and the environment
    port: int | None = None  # --port: the same
    fallback_state_dir: Path | None = None  # only if nobody else chose a folder
    fell_back: bool = False  # set when the fallback was used


_server_options: ContextVar[ServerOptions | None] = ContextVar("server_options", default=None)


@contextmanager
def server_options(options: ServerOptions) -> Iterator[None]:
    """For the config that is loaded inside this block."""
    before = _server_options.set(options)
    try:
        yield
    finally:
        _server_options.reset(before)


def chosen_by_environment() -> str:
    """$MONAITORING_STATE_DIR (the container image), else $STATE_DIRECTORY (systemd sets it
    for `StateDirectory=`, colon-separated if there are several), else empty."""
    systemd = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    return os.environ.get("MONAITORING_STATE_DIR") or systemd


def default_state_dir() -> Path:
    """What the environment says, else the system path. So no install method needs
    `server.state_dir` in its config."""
    return Path(chosen_by_environment() or SYSTEM_STATE_DIR)


class ServerConfig(ServerAddress):
    state_dir: Path = Field(default_factory=default_state_dir)

    @model_validator(mode="before")
    @classmethod
    def _from_the_command_line(cls, data: Any) -> Any:
        options = _server_options.get()
        if options is None or not isinstance(data, dict):
            return data
        data = dict(data)
        if options.state_dir is not None:
            data["state_dir"] = options.state_dir
        elif (
            options.fallback_state_dir is not None
            and "state_dir" not in data
            and not chosen_by_environment()
        ):
            data["state_dir"] = options.fallback_state_dir
            options.fell_back = True
        if options.port is not None:
            data["port"] = options.port
        return data

    # Names the API answers to besides IP addresses and localhost, e.g. a reverse proxy's
    # public name (defeats DNS rebinding, see hosts.py). Empty on a non-loopback listen = any.
    allowed_hosts: list[str] = Field(default_factory=list)
    # Where people open the dashboard: the links in messages. Its name is answered like one
    # of `allowed_hosts`.
    public_url: str | None = None
    # Dashboard themes: CSS-variable files; `theme.css` in here is loaded on every page
    # (/etc/monaitoring/themes on a native install, /config/themes in the container).
    themes_dir: Path | None = None
    # Who may show the dashboard inside a frame, besides itself: a start page such as
    # Homarr, Homepage or Home Assistant. Goes into the Content-Security-Policy header.
    frame_ancestors: Annotated[list[str], Words] = Field(default_factory=list, max_length=20)
    # Websites, ports, pings and DNS names can be added and changed in the dashboard. false:
    # the dashboard only shows them, and the checks that were added there are not used.
    edit_in_dashboard: bool = True

    @field_validator("frame_ancestors")
    @classmethod
    def _origins(cls, entries: list[str]) -> list[str]:
        return [_origin(entry) for entry in entries]

    @field_validator("allowed_hosts")
    @classmethod
    def _host_names(cls, entries: list[str]) -> list[str]:
        # An entry that ends up empty stays: an empty list would mean "any name".
        return [_host_name(entry) for entry in entries]

    @field_validator("public_url")
    @classmethod
    def _clean_public_url(cls, value: str | None) -> str | None:
        if not value or not value.strip():
            return None
        return dashboard_url(value)

    # Set when `public_url` still held the address of the example, for references.py.
    _example_public_url: bool = PrivateAttr(default=False)

    @model_validator(mode="after")
    def _no_example_address(self) -> ServerConfig:
        if self.public_url and is_placeholder(self.public_url):  # a dead link is worse than none
            self.public_url = None
            self._example_public_url = True
        return self

    @property
    def example_public_url(self) -> bool:
        return self._example_public_url


class AuthConfig(_Section):
    """State-changing actions need an admin token, or an identity header from a trusted proxy."""

    # Whether reading needs a login too. Not set: see `Config.read_mode`. Written as `open`
    # it was chosen on purpose, and nothing warns about it.
    read: Literal["open", "login"] | None = None
    admin_token_file: Path | None = None  # default: <state_dir>/admin-token (generated)
    hook_token_file: Path | None = None  # default: <state_dir>/hook-token (generated)
    # Identity from a reverse proxy is trusted only when ALL of these hold: the TCP peer is in
    # `trusted_proxies`, the request carries the proxy secret (X-Monaitoring-Proxy-Secret, from
    # `proxy_secret_file`, default <state_dir>/proxy-secret), and the identity header is set.
    # The proxy must set that header itself, replacing whatever the client sent.
    trusted_proxies: Annotated[list[str], Words] = Field(default_factory=list)  # IPs or CIDRs
    identity_header: str | None = None  # e.g. Remote-User
    proxy_secret_file: Path | None = None

    @model_validator(mode="after")
    def _proxy_auth_is_complete(self) -> AuthConfig:
        if self.identity_header and not self.trusted_proxies:
            raise ValueError("identity_header needs trusted_proxies (the proxy's address)")
        return self


_HOST_NAME = re.compile(r"[^\s/?#@\[\]:%\\]+")
# What only says something about a web page.
_WEB_KEYS = (
    "expect_status",
    "max_ok_status",
    "expect_text",
    "reject_text",
    "tls",
    "method",
    "headers",
    "headers_file",
)


def _probe_url(value: object) -> object:
    """`tcp://host:port` and `ping://host` in one form. All others are read by pydantic."""
    if not isinstance(value, str | AnyUrl | HttpUrl):
        return value
    text = str(value).strip()
    scheme, found, rest = text.partition(":")
    scheme = scheme.lower()
    if not found or scheme not in ("tcp", "ping"):
        return value
    example = "tcp://db.home:5432" if scheme == "tcp" else "ping://192.0.2.7"
    broken = f"write it like {example} (an IPv6 address goes in [brackets])"
    if not rest.startswith("//"):
        raise ValueError(broken)
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise ValueError(broken) from None
    netloc = parts.netloc
    if "@" in netloc or parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(f"leave out everything but the host and the port; {broken}")
    if netloc.startswith("["):
        if not _is_ip(host):
            raise ValueError(broken)
        host = f"[{host}]"
    elif netloc.count(":") > 1 or not _HOST_NAME.fullmatch(host):
        raise ValueError(broken)
    else:
        try:  # a name with other letters goes into the form that DNS knows
            host = host.encode("idna").decode()
        except UnicodeError:
            raise ValueError("this is not a host name: a part of it is empty or too long") from None
    if scheme == "tcp":
        if not port:
            raise ValueError(f"write the port too, like {example}")
        return f"tcp://{host}:{port}"
    if port is not None or netloc.endswith(":"):
        raise ValueError("a ping has no port; leave it out, or use tcp://host:port")
    return f"ping://{host}"


def headers_text(path: Path) -> str | None:
    """What a `headers_file` holds, with all its lines, so that their numbers are right.
    None when it cannot be read."""
    try:
        return read_limited(path, MAX_SECRET_BYTES).decode("utf-8-sig")
    except (OSError, UnicodeError):
        return None


class ProbeConfig(_Section):
    name: str = Field(min_length=1, max_length=100)
    # http(s)://, tcp://host:port (the port takes a connection) or ping://host
    url: Annotated[
        AnyUrl,
        UrlConstraints(max_length=2083, allowed_schemes=["http", "https", "tcp", "ping"]),
        BeforeValidator(_probe_url),
    ]
    severity: Severity = Severity.MAJOR
    expect_status: int | None = Field(default=None, ge=100, le=999)  # None: up to max_ok_status
    max_ok_status: int = Field(default=399, ge=200, le=599)
    # Where a person opens this service (the dashboard shows it as a link). Replaces the
    # URL found by discovery. Not probed.
    link: HttpUrl | None = None
    # Checks with the same group stand together on the dashboard, below the other services.
    group: str | None = Field(default=None, min_length=1, max_length=40)
    # A text that the page must hold, or must not hold. Only with one of them is the page read.
    expect_text: str | None = Field(default=None, min_length=1, max_length=200)
    reject_text: str | None = Field(default=None, min_length=1, max_length=200)
    # ignore: for a device that signed its own certificate. It is then not checked at all.
    tls: Literal["verify", "ignore"] = "verify"
    # HEAD asks for the status only. No POST: a check must not change anything.
    method: Literal["GET", "HEAD"] = "GET"
    # Sent with every check, for a page that needs a token. The values are secrets: they
    # are left out of messages, logs and what the AI reads. `headers_file` has one
    # `Name: value` in each line, is read at every check and wins over `headers`.
    headers: dict[str, str] = Field(default_factory=dict, max_length=50)
    headers_file: Path | None = None
    # None: the value of `detectors.probes`. One minute at most: news about all other websites
    # wait for the slowest check of a round, and a longer round would also come less often.
    timeout_s: float | None = Field(default=None, gt=0, le=60)
    failures_to_open: int | None = Field(default=None, ge=1, le=1000)
    # The service behind the URL, so that a failed probe joins the incident of its
    # container or unit. Only needed when monaitoring does not find it by itself.
    unit: str | None = Field(default=None, min_length=1, max_length=256)
    container: str | None = Field(default=None, min_length=1, max_length=128)
    # Set by the merge of the dashboard's checks (dashboard_checks.py), never by the file.
    _from_dashboard: bool = PrivateAttr(default=False)

    @field_validator("unit")
    @classmethod
    def _service_unit(cls, unit: str | None) -> str | None:
        if unit is None or unit.endswith(".service"):
            return unit
        others = ("socket", "timer", "mount", "automount", "target", "scope", "path")
        if unit.endswith(tuple(f".{kind}" for kind in (*others, "slice", "device", "swap"))):
            raise ValueError("`unit` must be a .service unit")
        return f"{unit}.service"

    @field_validator("method", mode="before")
    @classmethod
    def _capitals(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @field_validator("headers")
    @classmethod
    def _sendable(cls, headers: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, value in headers.items():
            if why := header_problem(name, value.strip(), probe=True):
                # The name is shown only when it is one: else it may be a value.
                shown = f"`{name}`: " if HEADER_NAME.fullmatch(name) else ""
                raise ValueError(f"{shown}{why}")
            if name.lower() in (other.lower() for other in out):
                raise ValueError(f"`{name}` is there twice")
            out[name] = value.strip()
        return out

    @model_validator(mode="after")
    def _one_of(self) -> ProbeConfig:
        if self.unit and self.container:
            raise ValueError("a probe takes `unit` or `container`, not both")
        if self.url.scheme in ("tcp", "ping"):
            if extra := [k for k in _WEB_KEYS if k in self.model_fields_set]:
                raise ValueError(f"`{extra[0]}` only works with http:// and https://; take it out")
        if self.method == "HEAD" and (self.expect_text or self.reject_text):
            raise ValueError(
                "`method: HEAD` gets no page, so `expect_text` and `reject_text` cannot "
                "work; take out `method` or the text"
            )
        return self

    def request_headers(self) -> dict[str, str] | None:
        """The headers of a check, the file read now. None: the file cannot be used, and
        the check must not ask without it."""
        out = {name.lower(): (name, value) for name, value in self.headers.items()}
        if self.headers_file is not None:
            text = headers_text(self.headers_file)
            found, bad = parse_headers(text or "", probe=True)
            if bad or not found:  # no header at all: the file is being written
                return None
            out |= {name.lower(): (name, value) for name, value in found}
        return dict(out.values())


class ProbesDetector(_Section):
    enabled: bool = True
    interval_s: float = Field(default=60, ge=1, le=_WEEK)
    failures_to_open: int = Field(default=2, ge=1, le=1000)
    timeout_s: float = Field(default=10, gt=0, le=_HOUR)


class DnsDetector(_Section):
    enabled: bool = True
    # Empty by default: an offline-by-design host must not alert forever on a made-up name.
    names: Annotated[list[str], Words] = Field(default_factory=list)
    public_resolvers: Annotated[list[str], Words] = Field(
        default_factory=lambda: ["1.1.1.1", "9.9.9.9"]
    )
    interval_s: float = Field(default=60, ge=1, le=_WEEK)
    failures_to_open: int = Field(default=2, ge=1, le=1000)


class SystemdDetector(_Section):
    """Failed-unit scan, recovery and crash-loop detection, all over D-Bus."""

    enabled: bool = True
    interval_s: float = Field(default=30, ge=1, le=_WEEK)
    restarts_to_open: int = Field(default=3, ge=2, le=1000)
    restart_window_s: int = Field(default=600, ge=60, le=_DAY)
    # Without a restart counter (old systemd), a unit must sit in auto-restart this many
    # polls in a row to count as a crash loop.
    auto_restart_polls: int = Field(default=3, ge=2, le=1000)
    # Units (fnmatch patterns) that are known to be broken and must never be reported,
    # neither by the scan nor by the OnFailure hook.
    ignore_units: Annotated[list[str], Words] = Field(default_factory=list)
    # Services of normal users (`systemctl --user`). "auto": of the users whose services may
    # run without them being logged in ("lingering"). true: of every user.
    user_units: Literal["auto"] | bool = "auto"


class ResourcesDetector(_Section):
    """Disk, memory, GPU temperature and kernel OOM kills."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=1, le=_WEEK)
    # "auto": every disk of this computer. A list: only these mount points (or folders, for
    # the disk they are on); with "auto" in it, these too, such as a network drive. The disk
    # of the state directory is always watched.
    disks: Literal["auto"] | list[str] = "auto"
    # With "auto": mount points that are not wanted, as shell patterns.
    disks_ignore: list[str] = Field(default_factory=list)
    # A disk is full when more than this share is in use and less than disk_free_gb is free
    # (0: the share alone decides).
    disk_percent: float = Field(default=90, gt=0, le=100)
    disk_free_gb: float = Field(default=100, ge=0, le=1_000_000)
    memory_percent: float = Field(default=95, gt=0, le=100)
    # Over the limit at every reading for this long before it is a problem; 0: at once.
    disk_for_s: int = Field(default=120, ge=0, le=86400)
    memory_for_s: int = Field(default=300, ge=0, le=86400)
    gpu_temp_c: float = Field(default=85, gt=0, le=200)
    gpu_slowdown: bool = True  # an NVIDIA card slows down: too hot, or too little power
    # Off by default: a local AI server fills the memory of the card on purpose.
    gpu_memory_percent: float | None = Field(default=None, ge=50, le=100)
    oom: bool = True  # report OOM kills from the kernel journal


class StorageDetector(_Section):
    """RAID (md), ZFS and Btrfs that lost a drive, and errors of file systems."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=5, le=_WEEK)


class DrivesDetector(_Section):
    """What drives say about their own health, asked from UDisks2."""

    enabled: bool = True
    interval_s: float = Field(default=600, ge=10, le=_DAY)
    wear_percent: int = Field(default=90, ge=50, le=100)
    # Names as on the dashboard, as shell patterns, for drives that are not wanted.
    ignore: list[str] = Field(default_factory=list)


class CrashesDetector(_Section):
    """The computer restarted without a shutdown, programs that crashed, and what the kernel
    says about itself and the hardware."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=5, le=_WEEK)
    # Rules that are switched off; the names are in crashrules.RULE_NAMES.
    ignore: Annotated[list[str], Words] = Field(default_factory=list)
    ignore_units: Annotated[list[str], Words] = Field(default_factory=list)  # fnmatch


class SensorsDetector(_Section):
    """Temperatures and fans of the computer, from /sys/class/hwmon."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=10, le=3600)
    # How long something must be too hot, or a fan stand still.
    for_s: int = Field(default=300, ge=0, le=86400)
    # A number of your own for a sensor, in °C: {"k10temp/Tctl": 90}.
    limits: dict[str, Annotated[float, Field(ge=30, le=125)]] = Field(default_factory=dict)
    # Sensors and fans that are not wanted, as shell patterns: ["nct6798/*"]. Names can
    # have spaces ("coretemp/Package id 0").
    ignore: list[str] = Field(default_factory=list)
    # Fans that must never stop: ["nct6798/fan2"]. Others are learned.
    fans: list[str] = Field(default_factory=list)


class PressureDetector(_Section):
    """Swap and pressure (PSI): the share of time in which programs had to wait."""

    enabled: bool = True
    interval_s: float = Field(default=30, ge=5, le=300)
    # Memory: time in which everything waited (full), averaged over 60 s.
    memory_percent: float = Field(default=10, gt=0, le=100)
    memory_critical_percent: float = Field(default=40, gt=0, le=100)
    memory_for_s: int = Field(default=180, ge=0, le=86400)
    # Drives: the same (full), averaged over 300 s.
    io_percent: float = Field(default=40, gt=0, le=100)
    io_for_s: int = Field(default=600, ge=0, le=86400)
    # Processor: time in which at least one program waited (some), averaged over 300 s.
    cpu_percent: float = Field(default=60, gt=0, le=100)
    cpu_for_s: int = Field(default=900, ge=0, le=86400)
    swap: bool = True  # swap almost full while pages still move in or out
    swap_percent: float = Field(default=90, gt=0, le=100)
    # Under half of a limit for this long before a problem clears.
    clear_s: int = Field(default=300, ge=0, le=86400)


class TlsDetector(_Section):
    """Certificate expiry of every https probe target."""

    enabled: bool = True
    interval_s: float = Field(default=6 * 3600, ge=60, le=_MONTH)
    warn_days: int = Field(default=14, ge=1, le=MAX_RETENTION_DAYS)


_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


def _public_name(entry: str) -> str:
    """One name of `public_names`, as DNS knows it. The errors say what to write instead."""
    name = entry.strip().lower().removesuffix(".")
    wrong = "write only the name, for example home.example.org"
    if "://" in name or "/" in name or "@" in name:
        raise ValueError(f"this is a web address: {wrong}")
    if _is_ip(name.strip("[]")):
        raise ValueError(f"this is an address, not a name: {wrong}")
    if "*" in name:
        raise ValueError(f"a pattern cannot be looked up: {wrong}")
    if name == "localhost" or name.endswith(".localhost"):
        raise ValueError(f"localhost is every computer itself: {wrong}")
    if ":" in name:
        raise ValueError(f"leave out the port: {wrong}")
    try:
        name = name.encode("idna").decode()
    except UnicodeError:
        raise ValueError(f"this is not a name: {wrong}") from None
    parts = name.split(".")
    if len(name) > 253 or len(parts) < 2 or not all(map(_LABEL.fullmatch, parts)):
        raise ValueError(f"this is not a full name: {wrong}")
    return name


class DomainsDetector(_Section):
    """Expiry of the domain names that the owner writes, as the public registry tells it."""

    enabled: bool = True
    # Each name is a question to a registry outside, once a day. Nothing is asked while empty.
    names: Annotated[list[str], Words] = Field(default_factory=list, max_length=50)
    # Minor this many days before a name runs out, the same as for certificates.
    warn_days: int = Field(default=14, ge=1, le=MAX_RETENTION_DAYS)

    @field_validator("names")
    @classmethod
    def _names(cls, entries: list[str]) -> list[str]:
        return list(dict.fromkeys(_public_name(entry) for entry in entries))


class NetworkDetector(_Section):
    """Internet, default route, cable, and optionally that VPN interfaces are up."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=1, le=_WEEK)
    # Interfaces that must exist and be up, e.g. tailscale0, wg0.
    vpn_interfaces: Annotated[list[str], Words] = Field(default_factory=list)
    # Connect to an address outside at each check, to tell "no internet" from a broken
    # server. false: never contact anybody outside.
    internet: bool = True
    # Instead of 1.1.1.1 and 9.9.9.9: addresses or address:port, no names.
    internet_addresses: Annotated[list[str], Words] = Field(default_factory=list, max_length=8)
    # Names that must point to this home (dynamic DNS). Empty: nothing is asked.
    public_names: Annotated[list[str], Words] = Field(default_factory=list, max_length=20)
    # Tells this computer its address on the internet: the address alone, or a line `ip=…`.
    address_service: str = "https://1.1.1.1/cdn-cgi/trace"

    @field_validator("public_names")
    @classmethod
    def _names(cls, entries: list[str]) -> list[str]:
        return list(dict.fromkeys(_public_name(entry) for entry in entries))

    @field_validator("address_service")
    @classmethod
    def _service(cls, value: str) -> str:
        try:
            parts = urlsplit(value.strip())
            usable = parts.scheme in ("http", "https") and bool(parts.hostname)
            _ = parts.port  # a wrong port raises
        except ValueError:
            usable = False
        if not usable or "@" in parts.netloc:
            raise ValueError(
                "write a web address without a user name, for example https://api.ipify.org"
            )
        return value.strip()

    @field_validator("internet_addresses")
    @classmethod
    def _addresses(cls, entries: list[str]) -> list[str]:
        for entry in entries:
            split_address(entry)
        return entries


class JournalDetector(_Section):
    """Error bursts and known-bad patterns in the journal (priority <= err)."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=5, le=_WEEK)
    window_s: int = Field(default=300, ge=60, le=_WEEK)
    errors_to_open: int = Field(default=10, ge=1, le=100_000)
    # Case-insensitive substrings that open an incident on their own.
    patterns: list[str] = Field(
        default_factory=lambda: ["Name or service not known", "Out of memory", "I/O error"]
    )
    ignore_units: Annotated[list[str], Words] = Field(default_factory=list)  # fnmatch
    # Podman's and Docker's journald log drivers write every line a container prints on
    # stderr at priority err, so access logs (health checks) and INFO lines looked like
    # errors. level: count a container line only if its own level is error or worse (or it
    # starts a traceback or panic); count: every line, like any other unit; ignore: none.
    # `patterns` match container lines in every mode.
    container_stderr: Literal["level", "count", "ignore"] = "level"
    # An incident clears after this long without a burst of its own lines (of any lines if
    # it is `info`) and without a pattern match; see detectors/journal.py.
    quiet_s: int = Field(default=900, ge=60, le=_MONTH)


# Where an engine is looked for. The tests put another place here.
ENGINE_SOCKETS = (
    "/run/proxy/api.sock",  # the socket proxy of packaging/container/compose.yaml
    "/run/podman/podman.sock",
    "/var/run/docker.sock",
)


class ContainersDetector(_Section):
    """Podman or Docker through their (docker-compatible) API on a unix socket. Mount the
    socket read-only, or better, point this at a read-only socket proxy."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=1, le=_WEEK)
    # Every entry that works is used; while one has no socket, monaitoring keeps looking (the
    # engine may start later). An http(s) URL is used as-is (a proxy).
    sockets: list[str] = Field(default_factory=lambda: list(ENGINE_SOCKETS))
    restarts_to_open: int = Field(default=3, ge=1, le=1000)
    restart_window_s: int = Field(default=600, ge=60, le=_DAY)
    # A container that uses this share of its own memory limit for 5 minutes; 0: never.
    memory_limit_percent: int = Field(default=95, ge=0, le=100)
    ignore: Annotated[list[str], Words] = Field(default_factory=list)  # container names, fnmatch


class UpkeepDetector(_Section):
    """A wrong clock, a needed restart, waiting and ending security updates."""

    enabled: bool = True
    interval_s: float = Field(default=_HOUR, ge=60, le=86400)
    clock: bool = True
    # A needed restart becomes a problem after this many days; 0: never.
    restart_after_days: int = Field(default=30, ge=0, le=3650)
    support_end: bool = True
    updates: bool = True
    # A waiting security update becomes a problem after this many days; 0: never.
    updates_after_days: int = Field(default=14, ge=0, le=3650)
    # Once a day, ask GitHub whether a newer release of monaitoring exists (newversion.py).
    # The only request that leaves the computer for this; off by default.
    new_version: bool = False


class AccountsDetector(_Section):
    """New users and new administrator rights (detectors/accounts.py)."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=10, le=_HOUR)


class LoginsDetector(_Section):
    """A login over SSH from a network that was not seen before (detectors/logins.py)."""

    enabled: bool = False
    interval_s: float = Field(default=60, ge=10, le=_HOUR)
    # Addresses or networks that are always fine, besides the private ones.
    known: Annotated[list[str], Words] = Field(default_factory=list, max_length=1000)


NUT_PORT = 3493
APCUPSD_PORT = 3551


class PowerDetector(_Section):
    """A UPS that NUT (upsd) or apcupsd knows, and the battery of a laptop. Only reads."""

    enabled: bool = True
    interval_s: float = Field(default=30, ge=5, le=300)  # 10 s while on battery
    # A laptop. "auto": messages once it was plugged in for 7 days without sleeping.
    battery: Literal["auto", True, False] = "auto"
    # "auto": 127.0.0.1 with the usual port, quiet when nobody is there. false: not asked.
    # Else addresses (host or host:port).
    nut: Annotated[Literal["auto", False] | list[str], Words] = "auto"
    apcupsd: Annotated[Literal["auto", False] | list[str], Words] = "auto"

    @field_validator("nut", "apcupsd")
    @classmethod
    def _addresses(cls, value: Literal["auto", False] | list[str]) -> Any:
        if isinstance(value, list):
            if len(value) > 8:
                raise ValueError("at most 8 addresses")
            for entry in value:
                try:
                    ups_address(entry, 1)
                except ValueError:
                    raise ValueError(
                        "not an address: write a name or address, or host:port"
                    ) from None
        return value


def tunnel_address(entry: str) -> tuple[str, int | None]:
    """`10.0.0.1` (asked by ping) or `10.0.0.1:22` (asked by TCP): (host, port or None).
    Raises ValueError."""
    host, port = ups_address(entry, 1)
    return host, port if ups_address(entry, 2)[1] == port else None


# A name that Linux takes for an interface.
_INTERFACE = re.compile(r"[^\s/]{1,15}")


class VpnDetector(_Section):
    """Tailscale, and tunnels with an address on the other side (detectors/vpn.py)."""

    enabled: bool = True
    interval_s: float = Field(default=60, ge=10, le=_HOUR)
    # "auto": the usual socket, quiet when there is none. false: not asked. Else its path.
    tailscale: Literal["auto", False] | str = "auto"
    # Interface -> addresses on the other side that always answer.
    tunnels: dict[str, list[str]] = Field(default_factory=dict, max_length=16)

    @field_validator("tailscale")
    @classmethod
    def _socket(cls, value: Any) -> Any:
        if isinstance(value, str) and value != "auto" and not value.startswith("/"):
            raise ValueError("write auto, false or the full path of the socket")
        return value

    @field_validator("tunnels")
    @classmethod
    def _tunnels(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for name, entries in value.items():
            if not _INTERFACE.fullmatch(name) or name in (".", "..", "Tailscale"):
                raise ValueError("not the name of an interface, such as wg0")
            if len(entries) > 8:
                raise ValueError("at most 8 addresses for one interface")
            for entry in entries:
                try:
                    tunnel_address(entry)
                except ValueError:
                    raise ValueError(
                        "not an address: write 10.0.0.1, or 10.0.0.1:22 to ask by TCP"
                    ) from None
        return {name: list(dict.fromkeys(e.strip() for e in v)) for name, v in value.items()}


class MachinesDetector(_Section):
    """Virtual machines: libvirt, through `virsh --readonly`. Off until switched on, because
    a question can wake a sleeping libvirt."""

    libvirt: bool = False
    # The connection of virsh. Its test driver (`test:///path/to/file.xml`) is for tests.
    uri: str = Field(default="qemu:///system", max_length=300)
    ignore: Annotated[list[str], Words] = Field(default_factory=list)  # machine names, fnmatch

    @field_validator("uri")
    @classmethod
    def _uri(cls, value: str) -> str:
        if "://" not in value or any(c.isspace() for c in value):
            raise ValueError("write a libvirt address such as qemu:///system, without spaces")
        return value


class DetectorsConfig(_Section):
    probes: ProbesDetector = Field(default_factory=ProbesDetector)
    dns: DnsDetector = Field(default_factory=DnsDetector)
    systemd: SystemdDetector = Field(default_factory=SystemdDetector)
    resources: ResourcesDetector = Field(default_factory=ResourcesDetector)
    storage: StorageDetector = Field(default_factory=StorageDetector)
    drives: DrivesDetector = Field(default_factory=DrivesDetector)
    crashes: CrashesDetector = Field(default_factory=CrashesDetector)
    pressure: PressureDetector = Field(default_factory=PressureDetector)
    sensors: SensorsDetector = Field(default_factory=SensorsDetector)
    tls: TlsDetector = Field(default_factory=TlsDetector)
    network: NetworkDetector = Field(default_factory=NetworkDetector)
    domains: DomainsDetector = Field(default_factory=DomainsDetector)
    journal: JournalDetector = Field(default_factory=JournalDetector)
    containers: ContainersDetector = Field(default_factory=ContainersDetector)
    machines: MachinesDetector = Field(default_factory=MachinesDetector)
    upkeep: UpkeepDetector = Field(default_factory=UpkeepDetector)
    logins: LoginsDetector = Field(default_factory=LoginsDetector)
    accounts: AccountsDetector = Field(default_factory=AccountsDetector)
    power: PowerDetector = Field(default_factory=PowerDetector)
    vpn: VpnDetector = Field(default_factory=VpnDetector)


class ProxyDiscovery(_Section):
    enabled: bool = False
    # Path probed on each discovered host; per-host overrides for apps whose / errors.
    path: str = Field(default="/", pattern=r"^/")
    paths: dict[str, str] = Field(default_factory=dict)  # host -> path, e.g. llama: /health
    ignore: Annotated[list[str], Words] = Field(default_factory=list)  # host names, fnmatch
    severity: Severity = Severity.MAJOR


class CaddyDiscovery(ProxyDiscovery):
    admin_url: HttpUrl = HttpUrl("http://127.0.0.1:2019")


class TraefikDiscovery(ProxyDiscovery):
    api_url: HttpUrl = HttpUrl("http://127.0.0.1:8080")


class DiscoveryConfig(_Section):
    """Probe targets found in a reverse proxy's routes, refreshed periodically."""

    interval_s: float = Field(default=300, ge=10, le=_WEEK)
    caddy: CaddyDiscovery = Field(default_factory=CaddyDiscovery)
    traefik: TraefikDiscovery = Field(default_factory=TraefikDiscovery)


NotifierType = Literal[
    "ntfy",
    "webhook",
    "gotify",
    "apprise",
    "pagerduty",
    "incidentio",
    "jsm",
    "splunk_oncall",
    "slack",
    "discord",
    "teams",
    "telegram",
    "pushover",
    "matrix",
    "email",
]

# Types whose `url` (or `url_file`) is required: the endpoint itself, often with the secret
# inside it (Slack, Discord, Teams and Splunk On-Call webhook URLs are credentials).
_NEEDS_URL = {
    "ntfy",
    "webhook",
    "gotify",
    "incidentio",
    "splunk_oncall",
    "slack",
    "discord",
    "teams",
    "matrix",
}
# Types whose main secret is `token` / `token_file`.
_NEEDS_TOKEN = {
    "gotify": "an application token",
    "pagerduty": "the Events API v2 integration key",
    "incidentio": "the alert source's secret token",
    "jsm": "the integration's API key",
    "telegram": "the bot token",
    "pushover": "the application API token",
    "matrix": "an access token",
}
_EMAIL = r"^[^@\s<>\",;]+@[^@\s<>\",;]+$"
# On-call tools: one alert per incident, triggered and resolved; `min_severity` defaults to
# major for them.
PAGING_TYPES = frozenset({"pagerduty", "incidentio", "jsm", "splunk_oncall"})


# Values that the example config and the docs have printed: an entry still holding one must not
# start sending. The first set is never meant literally. The second is only a danger on ntfy.sh,
# where anyone can read a topic; on a person's own server it can be a real topic.
_PLACEHOLDERS = {"your-topic", "changeme"}
_PUBLIC_PLACEHOLDERS = {"my-secret-topic", "my-topic", "my-long-random-topic"}
_PLACEHOLDER_DOMAINS = ("example.org", "example.com")
MIN_NTFY_SH_TOPIC = 16  # `monaitoring gen-token --topic` makes one this long


def is_placeholder(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False  # not ours to judge: the notifier reports a URL it cannot use
    if any(host == d or host.endswith(f".{d}") for d in _PLACEHOLDER_DOMAINS):
        return True
    names = {p.lower() for p in (host, *parts.path.split("/"))}
    # Apprise's `ntfy://<topic>`, with nothing after it, means ntfy.sh.
    public = host == "ntfy.sh" or (parts.scheme in ("ntfy", "ntfys") and not parts.path.strip("/"))
    return bool(names & (_PLACEHOLDERS | _PUBLIC_PLACEHOLDERS if public else _PLACEHOLDERS))


SHORT_TOPIC = (
    f"an ntfy.sh topic is shorter than {MIN_NTFY_SH_TOPIC} characters: others can guess "
    "it and read your alerts; `monaitoring gen-token --topic` makes a safe one"
)


def short_topic(channel: str, url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False  # a broken address fails at send time
    topic = parts.path.strip("/").rpartition("/")[2]
    # No topic at all is an error, which references.py reports.
    return channel == "ntfy" and host == "ntfy.sh" and 0 < len(topic) < MIN_NTFY_SH_TOPIC


def _read_secret(value: str | None, path: Path | None) -> str | None:
    """`*_file` wins over the inline value; read on every send, so rotation needs no restart."""
    if path is not None:
        try:
            return read_secret_file(path) or None
        except (OSError, UnicodeError):
            return None
    return value


class NotifierConfig(_Section):
    """One notification channel. One flat class for every type, so an existing entry keeps
    working unchanged; the validator checks that each type has what it needs."""

    type: NotifierType
    # What messages, Settings and metrics call this entry; unique. Default: the type, then
    # `ntfy-2`, `ntfy-3` (notifier_ids.notifier_names).
    name: str | None = None
    # The endpoint: ntfy topic URL, webhook URL, Gotify / Matrix server URL, Slack, Discord or
    # Teams webhook, Splunk On-Call REST endpoint, incident.io alert source URL. Optional
    # for pagerduty, jsm and telegram, where it replaces the public API (PagerDuty's EU
    # region, Opsgenie, a self-hosted Bot API server).
    url: HttpUrl | None = None
    url_file: Path | None = None  # like `url`, read at send time (webhook URLs are secrets)
    # Lowest severity this notifier gets. Default minor; major for the on-call tools.
    min_severity: Severity = Severity.MINOR
    # Like `server.public_url`, for this channel only. Wins over it.
    base_url: str | None = None
    # "Seen" and "Mute 8 h" in the message (message_links.TYPES). Not set: yes, but no for
    # apprise and for a topic on ntfy.sh without a token. `notify_rules.action_links` false
    # wins.
    action_links: bool | None = None
    # The type's secret: ntfy access token, Gotify app token, PagerDuty integration key,
    # incident.io alert source token, JSM API key, Telegram bot token, Pushover app token,
    # Matrix access token, the bearer token of a webhook.
    token: str | None = None
    token_file: Path | None = None  # like `token`, read at send time
    # webhook: the key that signs each message, and more headers to send (webhook_auth.py).
    # Both only from a file and read at send time.
    secret_file: Path | None = None
    headers_file: Path | None = None
    # apprise: notification URLs (tgram://..., discord://..., mailto://...). Each becomes a
    # channel of its own (`Config._one_url_each`).
    urls: list[str] = Field(default_factory=list)
    # On-call tools: the alert's source and part of its dedup key. Default: the host name.
    source: str | None = Field(default=None, min_length=1, max_length=100)
    # telegram: a numeric chat id (-100... for channels and groups) or @channelname.
    chat_id: str | None = Field(default=None, pattern=r"^(-?\d{1,20}|@[A-Za-z0-9_]{4,32})$")
    thread_id: int | None = Field(default=None, ge=1, le=2**63 - 1)  # telegram forum topic
    # pushover: the user or group key (a secret, so `user_key_file` is preferred).
    user_key: str | None = None
    user_key_file: Path | None = None
    device: str | None = Field(default=None, max_length=100)  # pushover: only these devices
    # matrix: the room to post in; the account must have joined it. `!id:server`, and only
    # `!id` since version 12 of the rooms.
    room_id: str | None = Field(default=None, pattern=r"^!\S+$")
    # email (SMTP)
    smtp_host: str | None = Field(default=None, min_length=1, max_length=253)
    smtp_port: int | None = Field(default=None, ge=1, le=65535)  # default 587 / 465 / 25
    smtp_security: Literal["starttls", "tls", "none"] = "starttls"
    username: str | None = None
    password: str | None = None
    password_file: Path | None = None
    from_address: str | None = Field(default=None, pattern=_EMAIL)
    to: Annotated[list[Annotated[str, StringConstraints(pattern=_EMAIL)]], Words] = Field(
        default_factory=list, max_length=50
    )
    timeout_s: float = Field(default=15, ge=1, le=120)  # per request or SMTP session
    _position: int = PrivateAttr(default=0)

    @property
    def position(self) -> int:
        """Which entry of the file this comes from."""
        return self._position

    @field_validator("name")
    @classmethod
    def _plain_name(cls, name: str | None) -> str | None:
        if name is not None and not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", name):
            raise ValueError("use 1 to 40 letters, digits, '.', '_' or '-' (no spaces)")
        return name

    @field_validator("chat_id", mode="before")
    @classmethod
    def _number_as_text(cls, value: Any) -> Any:
        """Telegram shows a chat id as a number. Only this key takes one: YAML reads `0123`
        as 83 and `12:30` as 750, so elsewhere a wrong value would be taken in silence."""
        if type(value) is int and abs(value) < 10**20:
            return str(value)
        return value

    @model_validator(mode="before")
    @classmethod
    def _default_min_severity(cls, data: Any) -> Any:
        """On-call tools page a person: by default only major and critical incidents reach
        them, so a burst of journal errors does not wake anyone at 3 am. An explicit
        `min_severity` always wins; every other type keeps `minor`."""
        if isinstance(data, dict) and data.get("min_severity") is None:
            paging = data.get("type") in tuple(PAGING_TYPES)  # also when it is a list
            data = {**data, "min_severity": Severity.MAJOR if paging else Severity.MINOR}
        return data

    @model_validator(mode="after")
    def _complete(self) -> NotifierConfig:
        t = self.type
        if t == "apprise" and not self.urls:
            raise ValueError("apprise needs `urls`")
        if t in _NEEDS_URL and self.url is None and self.url_file is None:
            raise ValueError(f"{t} needs `url` or `url_file`")
        if t in _NEEDS_TOKEN and not (self.token or self.token_file):
            raise ValueError(f"{t} needs `token` or `token_file` ({_NEEDS_TOKEN[t]})")
        if t == "telegram" and self.chat_id is None:
            raise ValueError("telegram needs `chat_id`")
        if t == "pushover" and not (self.user_key or self.user_key_file):
            raise ValueError("pushover needs `user_key` or `user_key_file`")
        if t == "matrix" and self.room_id is None:
            raise ValueError("matrix needs `room_id`")
        if t == "email":
            if not self.smtp_host or not self.from_address or not self.to:
                raise ValueError("email needs `smtp_host`, `from_address` and `to`")
            has_password = bool(self.password or self.password_file)
            if has_password and self.smtp_security == "none":
                raise ValueError(
                    "email: smtp_security `none` would send the password in clear text; "
                    "use `starttls` or `tls`"
                )
            if has_password and not self.username:
                raise ValueError("email: `password` needs `username`")
        return self

    @model_validator(mode="after")
    def _not_the_example(self) -> NotifierConfig:
        urls = [str(self.url)] if self.url is not None else []
        urls += self.urls
        if self.smtp_host is not None:
            urls.append(f"smtp://{self.smtp_host}")
        for url in urls:
            if not is_placeholder(url):
                continue
            if self.type == "ntfy" or url.startswith(("ntfy://", "ntfys://")):
                raise ValueError("this is the address from the example, put your own topic here")
            raise ValueError("this is still the address from the example, put your own here")
        return self

    @model_validator(mode="after")
    def _warn_about_url(self) -> NotifierConfig:
        """A warning, not an error: existing setups with a short topic must keep starting. The
        address is not named (it is a secret). Loading opens no file that the config names:
        what a `url_file` holds is looked at by references.py, which it wins over `url`."""
        if self.url_file is None and self.url is not None and short_topic(self.type, str(self.url)):
            log.warning("config: %s", SHORT_TOPIC)
        return self

    def secret_token(self) -> str | None:
        return _read_secret(self.token, self.token_file)

    def secret_url(self) -> str | None:
        """The endpoint, from `url_file` if set. None when the file cannot be read."""
        if self.url_file is not None:
            value = _read_secret(None, self.url_file)
            if value is None or not value.startswith(("https://", "http://")):
                return None
            return value
        return str(self.url) if self.url is not None else None

    def signing_text(self) -> str | None:
        """What `secret_file` holds. None when there is none or it cannot be read."""
        return _read_secret(None, self.secret_file)

    def headers_text(self) -> str | None:
        """What `headers_file` holds. None when there is none or it cannot be read."""
        return None if self.headers_file is None else headers_text(self.headers_file)

    def secret_user_key(self) -> str | None:
        return _read_secret(self.user_key, self.user_key_file)

    def secret_password(self) -> str | None:
        return _read_secret(self.password, self.password_file)

    def secrets(self) -> tuple[str | None, ...]:
        """Every secret this entry holds, for scrubbing error details."""
        signing = self.signing_text()
        headers, _ = parse_headers(self.headers_text() or "", with_token=False)
        return (
            signing,
            signing.removeprefix("whsec_") if signing else None,
            *(value for _, value in headers),
            self.secret_token(),
            self.secret_url(),
            self.secret_user_key(),
            self.secret_password(),
            self.chat_id,  # not a key, but the error texts are shown to everybody
        )


class AppConfig(_Section):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    token: Token
    max_severity: Severity = Severity.MAJOR  # events are clamped to this
    rate_limit_per_min: int = Field(default=60, ge=1, le=100_000)
    # Push-style: auto-recover after this much silence; null: never.
    expire_after_s: int | None = Field(default=3600, ge=60, le=MAX_RETENTION_DAYS * _DAY)

    @field_validator("token")
    @classmethod
    def _not_the_example(cls, value: str) -> str:
        """`<paste the generated token>` is long enough to pass, and everyone can read it."""
        if any(c.isspace() for c in value) or (value.startswith("<") and value.endswith(">")):
            raise ValueError("this is not a token, make one with `monaitoring gen-token`")
        return value


MAX_JOBS = 200
# What a job may be called: it is in addresses, titles and metric labels. Not only dots, and
# no space at an end.
JOB_NAME = re.compile(r"(?!\.+\Z)[A-Za-z0-9._-](?:[A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-])?\Z")
# A token is a part of the address /ping/TOKEN: only characters that need no escaping.
PING_TOKEN = re.compile(r"[A-Za-z0-9._~-]{16,256}\Z")
# Seconds: the smallest and largest of `every`, `grace` and `max_runtime`.
_YEAR = 366 * _DAY
JOB_LIMITS = {"every": (60, _YEAR), "grace": (300, _YEAR), "max_runtime": (60, _YEAR)}


def job_duration(key: str, value: object) -> int:
    """`1d`, `6h`, `90m` or a number of seconds as seconds, within the limits of `key`.
    Raises `ValueError` with a sentence for a person."""
    lowest, highest = JOB_LIMITS[key]
    seconds = written_seconds(value)
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        raise ValueError("write a time such as 30m, 6h, 1d or 30d")
    if not lowest <= seconds <= highest:
        least = f"{lowest // 60} minute{'s' if lowest != 60 else ''}"
        raise ValueError(f"write a time of at least {least} and at most 366d")
    return int(seconds)


class JobConfig(_Section):
    """A job that is expected to report: a backup, a script, a cron line (jobs.py)."""

    name: str = Field(min_length=1, max_length=64)
    # How often it should run well; None: only failures are noticed.
    every: int | None = Field(default=None, ge=JOB_LIMITS["every"][0], le=_YEAR)
    # None: a quarter of `every`, 5 minutes to 12 hours.
    grace: int | None = Field(default=None, ge=JOB_LIMITS["grace"][0], le=_YEAR)
    # A run that takes longer is reported.
    max_runtime: int | None = Field(default=None, ge=JOB_LIMITS["max_runtime"][0], le=_YEAR)
    severity: Severity = Severity.MAJOR
    token: Token | None = None  # for the address /ping/TOKEN; or token_file
    token_file: Path | None = None
    # A folder, or a pattern of files: the newest match says when the job ran (jobfiles.py).
    files: str | None = Field(default=None, max_length=1024)
    # An empty or smaller newest file is a failed run; not used for folders.
    min_size: int | None = Field(default=None, ge=1, le=1024**4)

    @field_validator("name")
    @classmethod
    def _plain_name(cls, value: str) -> str:
        if not JOB_NAME.match(value):
            raise ValueError("use letters, digits, spaces and . _ - only, at most 64")
        return value

    @field_validator("min_size", mode="before")
    @classmethod
    def _size(cls, value: Any) -> Any:
        if value is None or (isinstance(value, int) and not isinstance(value, bool)):
            return value
        size = written_bytes(value)
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError("write a size such as 500K, 10M or 1.5G")
        return size

    @field_validator("files")
    @classmethod
    def _files(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith("/") or "\n" in value:
            raise ValueError("write an absolute path, such as /srv/backup/phone")
        if "**" in value:
            raise ValueError("write no ** in files: one * stands for one part of the path")
        return value

    @model_validator(mode="after")
    def _files_need(self) -> JobConfig:
        if self.files is None:
            if self.min_size is not None:
                raise ValueError("min_size needs files: the folder or pattern of the backup")
            return self
        if self.every is None:
            raise ValueError("a job with files needs every: how often a new file should come")
        if self.token is not None or self.token_file is not None or self.max_runtime is not None:
            raise ValueError(
                "files cannot be used with token, token_file or max_runtime: a report must not "
                "hide that no file came"
            )
        return self

    @field_validator("every", "grace", "max_runtime", mode="before")
    @classmethod
    def _times(cls, value: Any, info: ValidationInfo) -> Any:
        return None if value is None else job_duration(str(info.field_name), value)

    @field_validator("token")
    @classmethod
    def _usable_token(cls, value: str | None) -> str | None:
        if value is not None and not PING_TOKEN.match(value):
            raise ValueError("this is not a token, make one with `monaitoring gen-token`")
        return value


def _remind_after(value: Any) -> int:
    """One time of `remind_critical` or `remind_major`, with a sentence for a person."""
    seconds = written_seconds(value)
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        raise ValueError("write a time such as 30m, 6h or 1d")
    if not 600 <= seconds <= _YEAR:
        raise ValueError("write a time of at least 10 minutes and at most 366d")
    return int(seconds)


RemindAfter = Annotated[int, BeforeValidator(_remind_after), Field(ge=600, le=_YEAR)]


_DAY_NAMES = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
WEEKDAYS = tuple(name[:3] for name in _DAY_NAMES)  # as `datetime.weekday()` counts


def _time_range(value: Any) -> str:
    """ "22:00-7:00" as "22:00-07:00", for `quiet_hours` and `pauses`."""
    clock = r"([01]?\d|2[0-3]):([0-5]\d)"
    found = re.fullmatch(rf"\s*{clock}\s*-\s*{clock}\s*", str(value))
    if found:
        h1, m1, h2, m2 = (int(x) for x in found.groups())
        if (h1, m1) != (h2, m2):
            return f"{h1:02}:{m1:02}-{h2:02}:{m2:02}"
    raise ValueError(
        'write two different times as start-end, for example "22:00-07:00" (24-hour clock)'
    )


class PlannedPause(_Section):
    """A pause that the clock starts, every week or every day (settle.py)."""

    time: str  # "03:00-04:30", local time
    # The days on which it begins; None: every day.
    days: list[str] | None = None
    reason: str = Field(default="", max_length=200)

    @field_validator("time", mode="before")
    @classmethod
    def _two_times(cls, value: Any) -> str:
        return _time_range(value)

    @field_validator("days", mode="before")
    @classmethod
    def _weekdays(cls, value: Any) -> list[str] | None:
        if value is None:
            return None
        items = [value] if isinstance(value, str) else value
        found: set[int] = set()
        for item in items if isinstance(items, list) else []:
            word = item.strip().lower() if isinstance(item, str) else ""
            if word not in WEEKDAYS and word not in _DAY_NAMES:
                found.clear()
                break
            found.add(WEEKDAYS.index(word[:3]))
        if found:
            return [WEEKDAYS[i] for i in sorted(found)]
        raise ValueError(
            "write days as mon, tue, wed, thu, fri, sat or sun, or leave days out for every day"
        )

    def words(self) -> str:
        """As a person reads it: "Sunday 03:00–04:30 (weekly backup)"."""
        days = ", ".join(_DAY_NAMES[WEEKDAYS.index(d)].title() for d in self.days or [])
        times = self.time.replace("-", "–")
        reason = f" ({self.reason})" if self.reason else ""
        return f"{days or 'Every day'} {times}{reason}"


class NotifyRules(_Section):
    reopen_window_s: int = Field(default=30 * 60, ge=0, le=_WEEK)
    # The 2nd reopen within the window counts as flapping: one notice, then silence.
    flap_threshold: int = Field(default=2, ge=1, le=100)
    flap_window_s: int = Field(default=3600, ge=60, le=_WEEK)
    cause_window_s: int = Field(default=5 * 60, ge=0, le=_DAY)
    # A recovery push waits this long, so a service that bounces back and forth in
    # minutes never leaves the user's last push saying "Recovered" while it is down.
    # It doubles with every recent reopen (capped at reopen_window_s).
    recovery_holddown_s: int = Field(default=120, ge=0, le=_DAY)
    # Keep retrying a notification (backoff capped at 15 min), also after refusals, for this
    # long, then give up and report it in /api/health.
    delivery_ttl_s: int = Field(default=_DAY, ge=60, le=_MONTH)
    # "Seen" and "Mute 8 h" in messages, without a login (message_links.py).
    action_links: bool = True
    # "22:00-07:00", local time: below critical nothing is sent then (settle.py).
    quiet_hours: str | None = None
    # Pauses that come back, for example for a backup every Sunday night (settle.py).
    pauses: list[PlannedPause] = Field(default_factory=list, max_length=20)
    # When an open problem that nobody acknowledged is said again, counted from the last
    # message that said it is down. An empty list: never.
    remind_critical: list[RemindAfter] = Field(
        default_factory=lambda: [_HOUR, 6 * _HOUR, _DAY, 3 * _DAY, _WEEK], max_length=10
    )
    remind_major: list[RemindAfter] = Field(default_factory=lambda: [_DAY, _WEEK], max_length=10)

    @field_validator("quiet_hours", mode="before")
    @classmethod
    def _two_times(cls, value: Any) -> Any:
        return None if value is None else _time_range(value)

    @field_validator("remind_critical", "remind_major")
    @classmethod
    def _in_order(cls, times: list[int]) -> list[int]:
        return sorted(set(times))


class PriceConfig(_Section):
    """What a model costs, per million tokens, in any currency. Only for the estimate that
    Settings and the daily summary show."""

    input: float = Field(ge=0, le=100_000)
    output: float = Field(ge=0, le=100_000)
    # Not set: the price of `input`, so the estimate is too high rather than too low.
    cache_read: float | None = Field(default=None, ge=0, le=100_000)
    cache_write: float | None = Field(default=None, ge=0, le=100_000)


class ProviderConfig(_Section):
    """One model endpoint. `openai` covers any OpenAI-compatible server: local ones (Ollama,
    llama.cpp, vLLM, LM Studio) and hosted ones (OpenAI, OpenRouter, Groq, Mistral, Gemini's
    OpenAI endpoint, ...); `anthropic` is the Anthropic Messages API; `claude-code` runs the
    Claude Code CLI headless (a Claude subscription) with monaitoring's read-only tools
    served over MCP."""

    provider: Literal["openai", "anthropic", "claude-code"] = "openai"
    # openai: the server's /v1 base (default: Ollama on loopback). anthropic: leave unset.
    url: HttpUrl | None = None
    # openai only: which of OpenAI's two interfaces is used. "auto": chat/completions, which
    # local servers know; the Responses API only when a refusal of the server names it.
    api: Literal["auto", "chat", "responses"] = "auto"
    # Defaults: qwen4 (openai), claude-opus-5-6 (anthropic).
    model: str | None = Field(default=None, min_length=1, max_length=200)
    api_key_file: Path | None = None  # read at call time; never stored in the config itself
    # Or the name of an environment variable that holds the key (e.g. OPENAI_API_KEY, from a
    # systemd EnvironmentFile). `api_key_file` wins when both are set.
    api_key_env: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
    # A busy local server may queue the request.
    timeout_s: float = Field(default=120, gt=0, le=_DAY)
    # openai only (anthropic asks for at least 16000, claude-code sets none). A cap, not a
    # price: only used tokens are paid. Models that think first spend them on thinking too.
    max_tokens: int = Field(default=4000, ge=100, le=10_000_000)
    # openai only: what the server can read at once, input and answer together. Not set:
    # monaitoring asks the server, else assumes 8192 (local) or 128000 (hosted).
    context_tokens: int | None = Field(default=None, ge=2048, le=100_000_000)
    # Read-only tools (unit_logs, http_check, ...). "auto": on for tier 2, off for tier 1,
    # where small local models do better with one pass over the evidence; but when tier 1 may
    # propose NixOS fixes (nixos.pr_tiers), "auto" gives it the nixos_* tools, and only those.
    tools: bool | Literal["auto"] = "auto"
    # anthropic only: how much the model thinks and writes. Unset: "high" for a diagnosis,
    # "low" for a question in the chat; set, it counts for both.
    effort: Literal["low", "medium", "high"] | None = None
    max_tool_calls: int = Field(default=15, ge=0, le=1000)
    # Not set: no amount of money is shown. Never for claude-code (a subscription).
    price_per_million: PriceConfig | None = None
    # claude-code only: the CLI to run (default: `claude` on PATH).
    command: str | None = None
    # claude-code only: a Claude Code config folder holding a subscription login
    # (`.credentials.json`, made with `claude auth login`). The CLI runs with
    # CLAUDE_CONFIG_DIR set to it and refreshes the login in place, so the folder must be
    # writable and owned by the user monaitoring runs as. Not with api_key_file/api_key_env.
    config_dir: Path | None = None
    # claude-code only: a `.credentials.json` to copy into config_dir (e.g. your own login,
    # mounted read-only, or delivered by the NixOS module; a regular file, not a symlink,
    # at most 64 KiB). Copied when the folder has none,
    # or when this file holds a new login; never written to. Without config_dir, the copy
    # goes to <server.state_dir>/claude.
    credentials_seed_file: Path | None = None

    @model_validator(mode="after")
    def _provider_defaults(self) -> ProviderConfig:
        if self.context_tokens is not None and self.provider != "openai":
            raise ValueError("context_tokens is for the openai provider only")
        if self.api != "auto" and self.provider != "openai":
            raise ValueError("api is for the openai provider only")
        if self.credentials_seed_file is not None:
            if self.provider != "claude-code":
                raise ValueError("credentials_seed_file is for the claude-code provider only")
            if not self.credentials_seed_file.is_absolute():
                raise ValueError("credentials_seed_file must be an absolute path")
            if self.api_key_file is not None or self.api_key_env is not None:
                raise ValueError(
                    "credentials_seed_file cannot be combined with api_key_file or api_key_env"
                )
        if self.config_dir is not None:
            if self.provider != "claude-code":
                raise ValueError("config_dir is for the claude-code provider only")
            if not self.config_dir.is_absolute():
                raise ValueError("config_dir must be an absolute path")
            if self.api_key_file is not None or self.api_key_env is not None:
                # Both set is ambiguous: the CLI would prefer the key over the folder's login.
                raise ValueError("config_dir cannot be combined with api_key_file or api_key_env")
        if self.provider == "openai":
            self.url = self.url or HttpUrl("http://127.0.0.1:11434/v1")
            self.model = self.model or "qwen4"
        elif self.provider == "anthropic":
            self.model = self.model or "claude-opus-5-6"
        return self  # claude-code: the CLI's default model unless `model` is set

    def hosted(self) -> bool:
        """Does what this provider is given leave the host's own network?"""
        if self.provider != "openai":
            return True
        host = ((self.url.host if self.url else None) or "").strip("[]").rstrip(".").lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            own = (".local", ".lan", ".internal", ".home.arpa", ".ts.net")
            return "." in host and not host.endswith(own)
        # False also for Tailscale's 100.64.0.0/10.
        return address.is_global

    def uses_tools(self, tier: int) -> bool:
        if self.provider == "claude-code":
            return True  # its whole point; it has no other way to see the host
        return tier == 2 if self.tools == "auto" else bool(self.tools)


# Limits a fallback takes from its tier unless it sets them itself.
_INHERITED = ("timeout_s", "max_tokens", "tools", "max_tool_calls", "effort")


class ModelConfig(ProviderConfig):
    """A tier: one provider, plus `fallbacks` tried in order when it fails (an error, a
    timeout, no login, a used-up subscription, an unusable reply). E.g. the Claude
    subscription first, then an OpenAI key, then a local model."""

    fallbacks: list[ProviderConfig] = Field(default_factory=list, max_length=5)
    # Runs per UTC day that monaitoring starts by itself. Not set: 50 for models that can
    # cost money (`hosted()`), no limit for models at home.
    daily_budget: int | None = Field(default=None, ge=0, le=1_000_000)

    @model_validator(mode="after")
    def _inherit_limits(self) -> ModelConfig:
        for fb in self.fallbacks:
            for key in _INHERITED:
                if key == "effort" and fb.provider != "anthropic":
                    continue  # it would do nothing there, and be reported as if written
                if key not in fb.model_fields_set:
                    setattr(fb, key, getattr(self, key))
        return self

    def chain(self) -> list[ProviderConfig]:
        """This tier's providers, in the order they are tried."""
        return [self, *self.fallbacks]


class EscalationConfig(ModelConfig):
    """Tier 2: off unless configured. Runs on low confidence, critical severity, a repeat of
    the same fingerprint within 24 h, or on request."""

    min_confidence: float = Field(default=0.6, ge=0, le=1)
    # Runs per UTC day; fallbacks are free.
    daily_budget: int = Field(default=20, ge=0, le=1_000_000)
    timeout_s: float = Field(default=300, gt=0, le=_DAY)  # the whole run, tool calls included


class ModelsConfig(_Section):
    default: ModelConfig | None = None
    escalation: EscalationConfig | None = None


class DiagnosisConfig(_Section):
    # The language of the sentences that the AI writes. The name becomes part of the question.
    language: str = "English"
    # Whom the AI writes for: "expert" knows Linux, "simple" does not.
    level: Literal["expert", "simple"] = "expert"
    # Hold the "opened" push this long for the diagnosis, then send it plain. At most a day.
    notify_wait_s: float = Field(default=90, ge=0, le=_DAY)
    # What the model may open with http_check: watched websites and the ports of the problem
    # ("probes"), those and every address on loopback ("loopback"), or nothing ("off").
    http_check: Literal["probes", "loopback", "off"] = "probes"

    @field_validator("language")
    @classmethod
    def _only_a_name(cls, value: str) -> str:
        value = value.strip()
        # Letters of any script with their marks (Hindi needs them); no line break.
        kinds = [unicodedata.category(c)[0] for c in value]
        plain = all(k in "LM" or c in " -()（）" for c, k in zip(value, kinds, strict=True))
        if len(value) > 40 or "L" not in kinds or not plain:
            raise ValueError(
                "write the name of a language, for example Czech: letters, spaces, hyphens "
                "and brackets, at most 40 characters"
            )
        return value

    @field_validator("http_check", mode="before")
    @classmethod
    def _yaml_off(cls, value: Any) -> Any:
        return "off" if value is False else value  # YAML reads a bare `off` as false


class RedactConfig(_Section):
    # Secrets in these files (KEY=value env files, or whole secret files) are replaced by
    # «redacted:name» before anything is stored, shown, sent or given to a model. Clearly
    # harmless values stay (redact.py).
    files: list[Path] = Field(default_factory=list)
    # Every value in the files, also harmless ones such as LOG_LEVEL=warning.
    values_from_all_keys: bool = False
    # E-mail addresses lose the part before the "@". Unset: when a configured model is hosted.
    emails: bool | None = None


class DigestConfig(_Section):
    """A daily summary push: incidents of the last 24 h, warnings, disks, certificates."""

    enabled: bool = False
    at: str = Field(default="08:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")  # host local time
    # Also send on a quiet day ("all good"), so a missing digest means something is wrong.
    when_quiet: bool = True


class HeartbeatConfig(_Section):
    """Pings an outside dead-man's switch (healthchecks.io, Uptime Kuma push) while
    monaitoring is healthy. When notifications are being dropped, a notifier is not working
    or one of the checks stopped working it stops pinging, so the outside service raises the
    alarm. The URL is a secret, like a
    notifier URL."""

    url: HttpUrl | None = None
    url_file: Path | None = None  # file holding the URL, read at ping time
    interval_s: float = Field(default=60, ge=10, le=_WEEK)


Forge = Literal["github", "gitlab", "gitea"]


def detect_forge(host: str) -> Forge | None:
    """The forge behind a repository host, when the name gives it away."""
    host = host.lower()
    if host == "github.com":
        return "github"
    if host == "gitlab.com" or "gitlab" in host:
        return "gitlab"
    if host == "codeberg.org" or "gitea" in host or "forgejo" in host:
        return "gitea"
    return None


Tier = Literal[1, 2]
TIERS: tuple[Tier, ...] = (1, 2)


class NixosConfig(_Section):
    """The NixOS configuration repository this host is built from. The model may read it
    (as evidence and through read-only tools), and with `pr_enabled` the models of the tiers
    in `pr_tiers` (both by default, fallbacks included) may open a pull request (GitHub,
    Gitea/Forgejo) or merge request (GitLab) with a proposed fix on a new branch, one per
    incident across all tiers. Nothing is ever applied to the host, and the default branch is
    never pushed to."""

    enabled: bool = False
    # https URL (GitHub, GitLab or Gitea/Forgejo for pull requests), or file:// for a
    # repository on this host. Credentials never go in the URL: use token_file.
    repo: str | None = Field(default=None, max_length=500)
    branch: str | None = None  # default: the remote's default branch
    # Where this host's configuration lives in the repository, e.g. hosts/myhost. A hint for
    # the model; the whole repository stays readable (shared modules live elsewhere).
    path: str | None = Field(default=None, max_length=300)
    # A token for a private repository and for pull requests, read at use time. GitHub: a
    # fine-grained token with Contents and Pull requests read/write on this repository.
    # GitLab: a project access token (Developer) with the `api` scope. Gitea/Forgejo: an
    # access token with repository read/write.
    token_file: Path | None = None
    pr_enabled: bool = False
    # Which tiers may propose a fix (with pr_enabled): 1 (the default model) and 2 (the
    # escalation model), each with its fallbacks. Tier 1 on `tools: auto` then gets the
    # nixos_* tools, and only those.
    pr_tiers: Annotated[list[Tier], Words] = Field(
        default_factory=lambda: list(TIERS), min_length=1
    )
    # Where pull requests are opened. Default: detected from the repository host
    # (github.com, gitlab.com or a host with "gitlab" in it, codeberg.org or a host with
    # "gitea"/"forgejo" in it); set it for any other self-hosted instance.
    forge: Forge | None = None
    # The forge's API root, for self-hosted instances where it is not the usual one:
    # https://api.github.com (or https://HOST/api/v3), https://HOST/api/v4 (GitLab),
    # https://HOST/api/v1 (Gitea/Forgejo).
    api_url: HttpUrl | None = None
    max_prs_per_day: int = Field(default=3, ge=1, le=50)
    # No new request while so many of monaitoring are still open and wait for a review.
    max_open_prs: int = Field(default=5, ge=1, le=50)
    refresh_s: float = Field(default=900, ge=60, le=_MONTH)  # how often the checkout is fetched

    @field_validator("repo")
    @classmethod
    def _repo_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        try:
            parts = urlsplit(value)
        except ValueError:
            raise ValueError("repo must be an https:// or file:// URL") from None
        if parts.scheme not in ("https", "file"):
            raise ValueError("repo must be an https:// or file:// URL")
        if parts.scheme == "https" and not parts.hostname:
            raise ValueError("repo needs a host")
        if parts.username or parts.password:
            raise ValueError("no credentials in repo: put the token in token_file")
        if parts.query or parts.fragment:
            raise ValueError("repo must not have a query or fragment")
        return value

    @field_validator("pr_tiers")
    @classmethod
    def _sorted_tiers(cls, value: list[Tier]) -> list[Tier]:
        return sorted(set(value))

    def may_propose(self, tier: int) -> bool:
        """May this tier's models (fallbacks included) open a pull request with a fix?"""
        return self.enabled and self.pr_enabled and tier in self.pr_tiers

    @field_validator("branch")
    @classmethod
    def _branch_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if (
            not re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", value)
            or value.startswith(("-", "/"))
            or ".." in value
        ):
            raise ValueError("branch must be a plain branch name, e.g. main")
        return value

    @field_validator("path")
    @classmethod
    def _relative(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().strip("/")
        if "\x00" in value or any(p in ("..", ".git") for p in value.split("/")):
            raise ValueError("path must be relative to the repository root")
        return value or None

    @model_validator(mode="after")
    def _complete(self) -> NixosConfig:
        if self.enabled and not self.repo:
            raise ValueError("nixos.enabled needs `repo`")
        if self.pr_enabled:
            if not self.enabled:
                raise ValueError("nixos.pr_enabled needs nixos.enabled")
            if not (self.repo or "").startswith("https://"):
                raise ValueError("nixos.pr_enabled needs an https:// repo")
            if self.token_file is None:
                raise ValueError("nixos.pr_enabled needs token_file (a token that can push)")
            forge = self.effective_forge()
            if forge is None:
                raise ValueError(
                    "nixos.pr_enabled: cannot tell the forge from the repo host; "
                    "set nixos.forge to github, gitlab or gitea"
                )
            segments = self.repo_segments()
            if len(segments) < 2 or (forge != "gitlab" and len(segments) != 2):
                raise ValueError(
                    "nixos.repo must be https://HOST/OWNER/REPO"
                    + (" (or HOST/GROUP/.../PROJECT)" if forge == "gitlab" else "")
                )
        if self.api_url is not None and self.api_url.scheme != "https":
            raise ValueError("nixos.api_url must be https://")
        return self

    def repo_segments(self) -> list[str]:
        """owner/repo (or GitLab group/subgroup/project) from the repository URL."""
        path = urlsplit(self.repo or "").path.strip("/").removesuffix(".git")
        return [seg for seg in path.split("/") if seg]

    def effective_forge(self) -> Forge | None:
        return self.forge or detect_forge(urlsplit(self.repo or "").hostname or "")


class MetricsConfig(_Section):
    """Prometheus / OpenMetrics exposition on GET /metrics, for Prometheus, VictoriaMetrics,
    Grafana Alloy or an OpenTelemetry Collector (prometheus receiver) to scrape."""

    enabled: bool = False
    # A bearer token the scraper must send (Prometheus: `authorization.credentials_file`).
    # Unset = open to everybody who reaches the port, also with `auth.read: login`.
    token_file: Path | None = None

    def token(self) -> str | None:
        """Read on every scrape, so rotation needs no restart. An unreadable or empty file
        locks the endpoint rather than opening it."""
        if self.token_file is None:
            return None
        try:
            return read_secret_file(self.token_file)
        except (OSError, UnicodeError):
            return ""


class ImagesConfig(_Section):
    """The Images page: the container images on this host (through the sockets of
    `detectors.containers`), the containers using each, containers still running an older
    image than their tag points to, and, opt-in, whether the registry has a newer image for
    the tag or a newer version tag. Nothing is pulled or changed; the registry check sends
    HEAD requests for manifests, reads tag lists and, for a newer major, asks when that
    image was built."""

    enabled: bool = False
    interval_s: float = Field(default=300, ge=30, le=_WEEK)  # local image list refresh
    # Opt-in: ask the registry (Docker Hub, GHCR, Quay, ...) for the tag's current digest.
    # The only part of this feature that talks to the internet.
    registry_check: bool = False
    # Between two registry checks of one image tag (12 h by default).
    check_interval_s: float = Field(default=43200, ge=3600, le=7 * 86400)
    # With registry_check, a version tag (postgres:16.4) also gets the newest version in its
    # major (16.6) and in a higher one (17.2). False hides the new majors: they usually need
    # a migration, a bump in the same major usually does not.
    majors: bool = True
    ignore: Annotated[list[str], Words] = Field(default_factory=list)  # images, fnmatch


class SettleConfig(_Section):
    """A quiet period after the host boots or a NixOS configuration is activated (switch or
    test). Detectors keep running and incidents still open (red on the dashboard), but
    nothing is sent and no model runs until it ends; then whatever is still failing is
    announced in one summary, and things that recovered meanwhile stay silent."""

    enabled: bool = True
    # After a host boot (the kernel's boot time; a restart of monaitoring is not a boot).
    boot_s: int = Field(default=900, ge=0, le=6 * 3600)
    # After a NixOS switch: only changed units restart, and most are back within seconds.
    rebuild_s: int = Field(default=300, ge=0, le=6 * 3600)
    # Incidents that open this long after a boot or rebuild are tagged with it (dashboard,
    # evidence for the model), also once the quiet period is over.
    attribute_s: int = Field(default=1800, ge=0, le=24 * 3600)
    # Critical incidents notify (and page) during the quiet period as usual.
    notify_critical: bool = False

    def window(self, kind: str) -> int:
        """Seconds of quiet after a host event of this kind."""
        return self.boot_s if kind == "boot" else self.rebuild_s


class RetentionConfig(_Section):
    """How long history is kept, in days. None, written as `forever`: nothing is deleted."""

    probe_days: int | None = Field(default=7, ge=1, le=MAX_RETENTION_DAYS)
    probe_hourly_days: int | None = Field(default=90, ge=1, le=MAX_RETENTION_DAYS)
    incident_days: int | None = Field(default=365, ge=1, le=MAX_RETENTION_DAYS)

    @field_validator("probe_days", "probe_hourly_days", "incident_days", mode="before")
    @classmethod
    def _forever(cls, value: Any) -> Any:
        # A key with nothing behind it must not mean "forever": nobody wrote that.
        if value is None:
            raise ValueError("nothing is written here. Add the value, or remove the line.")
        if isinstance(value, bool):  # `yes` would be 1 day: nearly the whole history deleted
            raise ValueError("write a number of days, for example 14 or 14d, or forever.")
        if isinstance(value, str) and value.strip().lower() == "forever":
            return None
        return value

    @field_serializer("probe_days", "probe_hourly_days", "incident_days", when_used="json")
    def _as_written(self, days: int | None) -> int | str:
        return "forever" if days is None else days


class HistoryConfig(_Section):
    """The history of memory, processor, disks and temperatures (history.py)."""

    enabled: bool = True
    days: int = Field(default=30, ge=1, le=365)  # how long the hourly values are kept


CHECK_WATCH_MAX = 100
CHECK_FOR_S = (60, _DAY)  # `for`: how long a value must stay out of range
CHECK_VALID_FOR_S = (60, _YEAR)  # a result file: how long its answer counts


def check_seconds(value: Any, lowest: int, highest: int) -> int:
    """`30m`, `2h` or a number of seconds, within the limits. Raises `ValueError` with a
    sentence for a person."""
    seconds = written_seconds(value)
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        raise ValueError("write a time such as 30s, 10m, 2h or 1d")
    if not lowest <= seconds <= highest:
        raise ValueError(f"write a time of at least {lowest} seconds and at most {highest} s")
    return int(seconds)


def one_line_name(value: str) -> str:
    """A name on one line, without spaces at the ends (its length is in the field)."""
    if value != value.strip():
        raise ValueError("write a name without spaces at the start or the end")
    if value.startswith(("file ", "exporter ", "program ")):
        raise ValueError(
            'a name cannot start with "file ", "exporter " or "program ": monaitoring uses them'
        )
    if any(unicodedata.category(char)[0] == "C" for char in value):
        raise ValueError("write a name on one line, without control characters")
    return value


class WatchedValue(_Section):
    """One number from a Prometheus exporter that is already running (checks.py)."""

    name: str = Field(min_length=1, max_length=80)
    prometheus: HttpUrl  # the address of the `/metrics` page
    metric: str = Field(min_length=1, max_length=300)  # `name` or `name{label="value"}`
    above: float | None = Field(default=None, ge=-1e12, le=1e12)  # a problem above this
    below: float | None = Field(default=None, ge=-1e12, le=1e12)  # a problem below this
    equals: float | None = Field(default=None, ge=-1e12, le=1e12)  # a problem when equal
    # The value must stay out of range this long before it is told.
    hold_s: int = Field(default=300, alias="for", ge=CHECK_FOR_S[0], le=CHECK_FOR_S[1])
    severity: Severity = Severity.MAJOR

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return one_line_name(value)

    @field_validator("prometheus")
    @classmethod
    def _address(cls, value: HttpUrl) -> HttpUrl:
        if value.username or value.password:
            raise ValueError("write the address without a user name or password")
        return value

    @field_validator("metric")
    @classmethod
    def _selector(cls, value: str) -> str:
        try:
            parse_selector(value)
        except FormatError:
            raise ValueError(
                'write one metric with its labels, such as tank_level_percent{tank="roof"}'
            ) from None
        return value

    @field_validator("hold_s", mode="before")
    @classmethod
    def _hold(cls, value: Any) -> Any:
        return check_seconds(value, *CHECK_FOR_S)

    @model_validator(mode="after")
    def _one_comparison(self) -> WatchedValue:
        given = [x for x in (self.above, self.below, self.equals) if x is not None]
        if len(given) != 1:
            raise ValueError("write exactly one of above, below or equals")
        return self


CHECK_COMMAND_MAX = 50
CHECK_EVERY_S = (60, _DAY)  # `every`: how often a program runs
CHECK_TIMEOUT_S = (1, 300)  # `timeout`: when a program that does not end is stopped


class CommandCheck(_Section):
    """One program that prints a result, in the Nagios style (checks.py). It runs only when
    `checks.allow_commands` is true, and its arguments are never shown anywhere."""

    name: str = Field(min_length=1, max_length=80)
    command: list[str] = Field(min_length=1, max_length=CHECK_COMMAND_MAX)  # program, args
    every_s: int = Field(default=300, alias="every", ge=CHECK_EVERY_S[0], le=CHECK_EVERY_S[1])
    timeout_s: int = Field(
        default=30, alias="timeout", ge=CHECK_TIMEOUT_S[0], le=CHECK_TIMEOUT_S[1]
    )
    # Exit code 2 is critical unless this says otherwise; exit codes 0 and 1 are fixed.
    severity: Severity | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        return one_line_name(value)

    @model_validator(mode="before")
    @classmethod
    def _short_forms(cls, data: Any) -> Any:
        # Replaces the short forms of _Section: a text must not become a list of words, a
        # shell line would then run as if it were split up.
        if isinstance(data, dict) and isinstance(data.get("command"), str):
            raise ValueError(
                "write a list: no shell is used, so pipes and $NAMES do not work, such as "
                "[/usr/lib/nagios/plugins/check_ink, -H, printer.example.org]"
            )
        return written_out(cls, data) if isinstance(data, dict) else data

    @field_validator("command", mode="before")
    @classmethod
    def _command(cls, value: Any) -> Any:
        if not isinstance(value, list) or not value or not isinstance(value[0], str):
            return value  # the type check of pydantic says what is wrong
        if not value[0].startswith("/"):
            raise ValueError("write the program with its absolute path, such as /usr/bin/true")
        if any(isinstance(arg, str) and "\x00" in arg for arg in value):
            raise ValueError("write each part of the command without NUL characters")
        return value

    @field_validator("every_s", "timeout_s", mode="before")
    @classmethod
    def _seconds(cls, value: Any, info: ValidationInfo) -> int:
        lowest, highest = CHECK_EVERY_S if info.field_name == "every_s" else CHECK_TIMEOUT_S
        return check_seconds(value, lowest, highest)

    @model_validator(mode="after")
    def _timeout_is_shorter(self) -> CommandCheck:
        if self.timeout_s >= self.every_s:
            raise ValueError("write a timeout that is shorter than every")
        return self


class ChecksConfig(_Section):
    """Your own checks (checks.py): result files that any script writes into `dir`, values of
    Prometheus exporters from `watch`, and programs from `commands`. Programs run only when
    `allow_commands` is true; the file is the only place where they can be set."""

    dir: Path | None = None  # None: <server.state_dir>/checks.d
    watch: list[WatchedValue] = Field(default_factory=list, max_length=CHECK_WATCH_MAX)
    allow_commands: bool = False  # off: the commands are listed, and nothing is started
    commands: list[CommandCheck] = Field(default_factory=list, max_length=CHECK_COMMAND_MAX)

    @field_validator("dir")
    @classmethod
    def _absolute(cls, value: Path | None) -> Path | None:
        if value is not None and not value.is_absolute():
            raise ValueError("write an absolute path, such as /var/lib/monaitoring/checks.d")
        return value

    @model_validator(mode="after")
    def _unique_names(self) -> ChecksConfig:
        names = [entry.name for entry in self.watch] + [entry.name for entry in self.commands]
        if len(set(names)) != len(names):
            raise ValueError("duplicate check name, give each check its own name")
        return self


class Config(_Section):
    server: ServerConfig = Field(default_factory=ServerConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    probes: list[ProbeConfig] = Field(default_factory=list)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    notify: list[NotifierConfig] = Field(default_factory=list)
    notify_rules: NotifyRules = Field(default_factory=NotifyRules)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    history: HistoryConfig = Field(default_factory=HistoryConfig)
    apps: list[AppConfig] = Field(default_factory=list)
    jobs: list[JobConfig] = Field(default_factory=list, max_length=MAX_JOBS)
    models: ModelsConfig = Field(default_factory=ModelsConfig)
    diagnosis: DiagnosisConfig = Field(default_factory=DiagnosisConfig)
    redact: RedactConfig = Field(default_factory=RedactConfig)
    site_notes: Path | None = None  # free text about this host, given to the model
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)
    digest: DigestConfig = Field(default_factory=DigestConfig)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    nixos: NixosConfig = Field(default_factory=NixosConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
    images: ImagesConfig = Field(default_factory=ImagesConfig)
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    settle: SettleConfig = Field(default_factory=SettleConfig)
    # Dashboard links per service name (`jellyfin`, `nas.service`, a container name): one URL
    # or a list. Replaces the links found by discovery for that service; [] hides them.
    links: dict[LinkName, list[HttpUrl]] = Field(default_factory=dict)

    @property
    def read_mode(self) -> Literal["open", "login"]:
        """Whether reading needs a login. The one line that decides what `auth.read` means
        while it is not set; the maintainer may make it a login on a server that the network
        can reach:
        `return self.auth.read or ("open" if is_loopback(self.server.listen) else "login")`
        """
        return self.auth.read or "open"

    @property
    def exposed(self) -> bool:
        """The network can read the dashboard, and nobody decided that."""
        return (
            self.auth.read is None
            and self.read_mode == "open"
            and not is_loopback(self.server.listen)
        )

    @field_validator("links")
    @classmethod
    def _few_links(cls, links: dict[str, list[HttpUrl]]) -> dict[str, list[HttpUrl]]:
        for name, urls in links.items():
            if len(urls) > 10:
                raise ValueError(f"{name}: at most 10 URLs, remove some")
        return links

    @field_validator("probes")
    @classmethod
    def _unique_probe_names(cls, probes: list[ProbeConfig]) -> list[ProbeConfig]:
        seen: set[str] = set()
        for probe in probes:
            if probe.name in seen:
                raise ValueError(f"duplicate probe name {probe.name!r}, give each its own name")
            seen.add(probe.name)
        return probes

    @field_validator("notify")
    @classmethod
    def _unique_notifier_names(cls, entries: list[NotifierConfig]) -> list[NotifierConfig]:
        names = [n.name for n in entries if n.name is not None]
        double = next((n for n in names if names.count(n) > 1), None)
        if double is not None:
            raise ValueError(f"two entries are called '{double}', each needs its own name")
        return entries

    @field_validator("notify")
    @classmethod
    def _one_url_each(cls, entries: list[NotifierConfig]) -> list[NotifierConfig]:
        """Each of the `urls` of an apprise entry becomes a channel of its own. As one
        channel, an address that is broken would keep every message waiting, and the others
        would get it again at each try."""
        taken = {n.name for n in entries}
        channels = []
        for position, entry in enumerate(entries):
            parts = [entry]
            if entry.type == "apprise":
                parts = [entry.model_copy(update={"urls": [url]}) for url in entry.urls]
            for part in parts[1:]:
                if entry.name is not None:  # else they are `apprise`, `apprise-2`, as always
                    names = (f"{entry.name}-{n}" for n in count(2))
                    part.name = next(name for name in names if name not in taken)
                    taken.add(part.name)
            for part in parts:
                part._position = position
            channels += parts
        return channels

    @field_validator("notify")
    @classmethod
    def _clean_base_urls(cls, entries: list[NotifierConfig]) -> list[NotifierConfig]:
        """Never an error: `base_url` took any text before, and an update must not keep
        monaitoring from starting. What cannot be cleaned stays; references.py warns."""
        for entry in entries:
            if entry.base_url:
                with contextlib.suppress(ValueError):
                    entry.base_url = dashboard_url(entry.base_url)
        return entries

    @field_validator("apps")
    @classmethod
    def _unique_app_names(cls, apps: list[AppConfig]) -> list[AppConfig]:
        names = [a.name for a in apps]
        if len(set(names)) != len(names):
            raise ValueError("duplicate app name, give each app its own name")
        tokens = [a.token for a in apps]
        if len(set(tokens)) != len(tokens):
            raise ValueError("two apps share a token, make one each with `monaitoring gen-token`")
        return apps

    @field_validator("jobs")
    @classmethod
    def _unique_job_names(cls, jobs: list[JobConfig]) -> list[JobConfig]:
        names = [j.name for j in jobs]
        if len(set(names)) != len(names):
            raise ValueError("duplicate job name, give each job its own name")
        tokens = [j.token for j in jobs if j.token is not None]
        if len(set(tokens)) != len(tokens):
            raise ValueError("two jobs share a token, make one each with `monaitoring gen-token`")
        return jobs

    @model_validator(mode="after")
    def _warn_pr_tier_without_tools(self) -> Config:
        """A tier allowed to propose fixes whose models all have `tools: false` never can. A
        warning, not an error: `pr_tiers` covers both tiers by default, and an existing config
        with `tools: false` on tier 1 must keep starting."""
        tiers: dict[int, tuple[str, ModelConfig | None]] = {
            1: ("models.default", self.models.default),
            2: ("models.escalation", self.models.escalation),
        }
        for tier, (key, model) in tiers.items():
            if model is None or not self.nixos.may_propose(tier):
                continue
            if all(p.tools is False and p.provider != "claude-code" for p in model.chain()):
                log.warning(
                    "config: nixos.pr_tiers includes tier %d, but %s has tools: false, so it "
                    "cannot propose fixes; set tools: auto (or true), or remove %d from pr_tiers",
                    tier,
                    key,
                    tier,
                )
        return self

    @model_validator(mode="after")
    def _default_claude_config_dir(self) -> Config:
        """A claude-code provider with a seed file but no config_dir keeps its copy of the
        login in <state_dir>/claude (an explicit config_dir wins)."""
        for p in self.claude_code_providers():
            if p.credentials_seed_file is not None and p.config_dir is None:
                p.config_dir = (self.server.state_dir / "claude").absolute()
        return self

    def redacts_emails(self) -> bool:
        """`redact.emails`, or else: is any configured provider a hosted one?"""
        if self.redact.emails is not None:
            return self.redact.emails
        tiers = [self.models.default, self.models.escalation]
        return any(p.hosted() for t in tiers if t for p in t.chain())

    def claude_code_providers(self) -> list[ProviderConfig]:
        """Every claude-code provider in both tiers, fallbacks included."""
        tiers = [self.models.default, self.models.escalation]
        return [p for t in tiers if t for p in t.chain() if p.provider == "claude-code"]

    @model_validator(mode="after")
    def _redact_repo_token(self) -> Config:
        """The repository token is redacted like any other secret file, everywhere."""
        token = self.nixos.token_file
        if token is not None and token not in self.redact.files:
            self.redact.files.append(token)
        return self


def parse_config(data: Any) -> Config:
    return _parse(data, None)


def _parse(data: Any, document: config_errors.Document | None) -> Config:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise _not_sections(data, document)
    for text in config_errors.warnings(Config, data, document, RESERVED_KEYS):
        log.warning("%s", text if document else f"config: {text}")
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise config_errors.validation_error(Config, data, exc, document) from None


def _not_sections(data: Any, document: config_errors.Document | None) -> ConfigError:
    where = "config"
    if document is not None and document.node is not None:
        where = f"{document.path}, line {document.node.start_mark.line + 1}"
    held = "a list" if isinstance(data, list) else "a single value"
    text = (
        "the file must be a YAML mapping, with sections such as `notify:` at the start of a "
        f"line, but it holds {held}. Write a section name first, and a space after each colon."
    )
    return ConfigError(f"{where}: {text}", public=[text])


def parse_config_text(text: str) -> Config:
    """A config that is not in a file yet, loaded as `run` would load it."""
    document = config_errors.load_document(Path("config.yaml"), Config, text)
    return _parse(document.data, document)


def load_server_address(path: Path) -> ServerAddress:
    """Read `server.listen` and `server.port` only, ignoring the rest of the file.

    The OnFailure hook must keep working when an unrelated part of the config is invalid
    (a short app token, say): monaitoring itself reports that at startup.
    """
    data = config_errors.load_data(path, config_errors.read_text(path))
    server = data.get("server") if isinstance(data, dict) else None
    try:
        return ServerAddress.model_validate(server if isinstance(server, dict) else {})
    except ValidationError as exc:
        fields = ", ".join(f"server.{err['loc'][0]}" for err in exc.errors() if err["loc"])
        raise ConfigError(
            f"invalid {fields or 'server'} in {path} (check-config says why)"
        ) from None


def load_hook_file(path: Path) -> Path:
    """Where the hook token of the monitor with this config is. Only the keys that say so are
    read, so that `monaitoring job` works when another part of the config is wrong."""
    data = config_errors.load_data(path, config_errors.read_text(path))
    data = data if isinstance(data, dict) else {}
    server, auth = data.get("server"), data.get("auth")
    if isinstance(auth, dict) and isinstance(file := auth.get("hook_token_file"), str) and file:
        return Path(file)
    state = server.get("state_dir") if isinstance(server, dict) else None
    return Path(state if isinstance(state, str) and state else SYSTEM_STATE_DIR) / "hook-token"


def load_admin_file(path: Path) -> Path:
    """Where the admin token of the monitor with this config is, read like `load_hook_file`
    (for `monaitoring pause`)."""
    data = config_errors.load_data(path, config_errors.read_text(path))
    data = data if isinstance(data, dict) else {}
    server, auth = data.get("server"), data.get("auth")
    if isinstance(auth, dict) and isinstance(file := auth.get("admin_token_file"), str) and file:
        return Path(file)
    state = server.get("state_dir") if isinstance(server, dict) else None
    return (Path(state) if isinstance(state, str) and state else default_state_dir()) / (
        "admin-token"
    )


def load_config(path: Path | None, *, check_rights: bool = True) -> Config:
    return load_config_document(path, check_rights=check_rights)[0]


def load_config_document(
    path: Path | None, *, check_rights: bool = True
) -> tuple[Config, config_errors.Document | None]:
    """The config and the file as it was parsed, for the lines. Read once: a config that
    comes from a pipe cannot be read a second time."""
    if path is None:
        return Config(), None
    text = config_errors.read_text(path)
    document = config_errors.load_document(path, Config, text)
    data = document.data
    try:
        mode = path.stat().st_mode
    except OSError:  # gone since it was read
        mode = 0
    if stat.S_ISREG(mode):  # a pipe cannot be read a second time to compare
        document.digest = config_errors.checksum(text)
    secrets = ("apps", "jobs", "notify", "heartbeat")
    holds = isinstance(data, dict) and any(data.get(k) for k in secrets)
    if check_rights and holds and mode & 0o007:
        log.warning(
            "config %s is readable by other users but holds secrets (app tokens, notifier "
            "URLs); run: chmod 0640 and give the service's group read access",
            path,
        )
    return _parse(data, document), document
