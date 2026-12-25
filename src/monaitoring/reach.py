"""What the AI may reach through monaitoring's tools: `http_check` addresses and `dns_check` names.

Text in logs can come from strangers, and a model may follow it. A request or a name lookup
can carry data out of the house, or start something on a local port without a login. So both
tools only reach what monaitoring watches, what belongs to the problem at hand, and (names
only) what the model was given to read. Plain functions, no I/O: an address or a name in, the
decision out.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import unquote, urlsplit

from .config import is_loopback

HEALTH_PATHS = (
    "/",
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/livez",
    "/api/health",
    "/ping",
    "/status",
)
LISTED = 15  # addresses named in a refusal
LISTED_CHARS = 200  # a longer address is not named: it could not be cut safely
_DEFAULT_PORTS = {"http": 80, "https": 443}
# One machine under three names, for comparing addresses.
_LOOPBACK = ("127.0.0.1", "localhost", "::1")
# Names that systems point to loopback besides `localhost` and `*.localhost`.
_LOOPBACK_NAMES = ("localhost.localdomain", "ip6-localhost", "ip6-loopback")
_NETLOC = re.compile(r"(\[[0-9A-Fa-f:.]*\]|[A-Za-z0-9_.-]+)(?::([0-9]{0,5}))?")
# A last label like this makes a resolver read the whole host as an IP address.
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
# What belongs to a name: letters, digits, "-", "_" and "."; and "…", which marks a line that
# was cut, so that half of a name never counts as a name.
_NAME = re.compile(r"[\w.…-]+")


class Refused(Exception):
    """The reason goes back to the model."""


@dataclass(frozen=True)
class Address:
    scheme: str
    host: str  # lower case, no dot at the end, IPv6 without brackets
    port: int
    path: str
    query: str = ""

    def url(self, *, query: bool = True) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        tail = f"?{self.query}" if query and self.query else ""
        return f"{self.scheme}://{host}{port}{self.path}{tail}"


@dataclass(frozen=True)
class Problem:
    """What belongs to the incident of a run."""

    probe_urls: tuple[str, ...] = ()  # the websites of this problem
    ports: tuple[tuple[str, int], ...] = ()  # published by its containers: (address, port)
    upstreams: tuple[str, ...] = ()  # "host:port" behind a proxy route of its websites


@dataclass(frozen=True)
class Machine:
    """This computer, and where monaitoring itself listens on it."""

    port: int = 9130
    names: frozenset[str] = frozenset()  # what it is called, its addresses included
    addresses: tuple[str, ...] = ()  # its own ones: a port published everywhere is there too

    @classmethod
    def of(cls, port: int, names: Iterable[str], addresses: Iterable[str] = ()) -> Machine:
        own = tuple(sorted(_canonical(a) for a in addresses))
        every = frozenset(name_key(_canonical(n)) for n in (*names, *own) if n)
        return cls(port, every, own)

    def is_here(self, host: str) -> bool:
        """`host` in any usual spelling, or in the old ones of an IPv4 address."""
        if is_loopback(host) or host in _LOOPBACK_NAMES or host in self.names:
            return True
        ip = _ip(host)
        if ip is None:
            try:  # 127.1, 0x7f000001, 2130706433: parsed only, nothing is looked up
                ip = ipaddress.ip_address(socket.inet_aton(host))
            except (OSError, ValueError):
                return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return ip.is_loopback or ip.is_unspecified or str(ip) in self.names


def _ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def _canonical(host: str) -> str:
    ip = _ip(host)
    return host if ip is None else str(ip)


def name_key(name: str) -> str:
    """Capital letters and a dot at the end make no difference to a name."""
    return name.rstrip(".").lower()


# -- http_check -----------------------------------------------------------------------------


def parse_url(url: str, machine: Machine) -> Address:
    """The address a model asked for, or `Refused`. Nothing in it is interpreted: a spelling
    that another program could read differently is refused instead."""
    if any(not "!" <= c <= "~" for c in url) or "\\" in url:
        raise Refused("not a plain URL: spaces, backslashes and control characters are refused")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise Refused("not a URL") from None
    scheme = parts.scheme
    if scheme not in _DEFAULT_PORTS or not parts.netloc:
        raise Refused("only http(s) URLs")
    if "@" in parts.netloc:
        raise Refused("URLs with credentials are not allowed")
    found = _NETLOC.fullmatch(parts.netloc)
    if found is None:
        raise Refused("not a plain host name or IP address")
    port = int(found[2]) if found[2] else _DEFAULT_PORTS[scheme]
    if not 0 < port <= 65535:
        raise Refused("not a port number")
    host = found[1].lower()
    bracketed = host.startswith("[")
    host = host[1:-1] if bracketed else host.removesuffix(".")
    ip = _ip(host)
    odd = (
        not isinstance(ip, ipaddress.IPv6Address) or ip.ipv4_mapped is not None
        if bracketed
        else (ip is None and _NUMBER.fullmatch(host.rsplit(".", 1)[-1]) is not None)
        or any(not label for label in host.split("."))
    )
    if port == machine.port and machine.is_here(host):
        raise Refused("this is monaitoring itself, which http_check never opens")
    if odd:
        raise Refused("not the usual spelling of an IP address or host name")
    return Address(scheme, _canonical(host), port, parts.path or "/", parts.query)


def _watched(url: str) -> Address | None:
    """A probe's address, as the config or discovery gave it (its credentials stay out)."""
    try:
        parts = urlsplit(url)
        host = name_key(parts.hostname or "")
        if parts.scheme not in _DEFAULT_PORTS or not host:
            return None
        port = parts.port or _DEFAULT_PORTS[parts.scheme]
    except ValueError:
        return None
    return Address(parts.scheme, _canonical(host), port, parts.path or "/", parts.query)


def same_site(url: str, watched: Iterable[str]) -> bool:
    """Whether `url` has the scheme, host and port of one of the `watched` addresses."""

    def site(address: str) -> tuple[str, str, int] | None:
        found = _watched(address)
        return None if found is None else (found.scheme, found.host, found.port)

    asked = site(url)
    return asked is not None and any(site(other) == asked for other in watched)


def _key(host: str) -> str:
    return _LOOPBACK[0] if host in _LOOPBACK else host


def _website(asked: Address, watched: list[Address]) -> Address | None:
    """`asked` as a watched website allows it, on the host the website is watched at: another
    loopback address may be another program."""
    # The same spelling of the host first.
    for probe in sorted(watched, key=lambda p: p.host != asked.host):
        if (probe.scheme, _key(probe.host), probe.port) != (
            asked.scheme,
            _key(asked.host),
            asked.port,
        ):
            continue
        same = (asked.path, asked.query) == (probe.path, probe.query)
        plain = not asked.query and (asked.path == probe.path or asked.path in HEALTH_PATHS)
        if same or plain:
            return replace(asked, host=probe.host)
    return None


def _targets(published: str, machine: Machine) -> list[str]:
    """Where a port published on `published` is reached: loopback first."""
    ip = _ip(published)
    if published and (ip is None or not ip.is_unspecified):
        return [_canonical(published)]
    families = (4, 6) if not published else (ip.version,) if ip else ()
    out = [a for a, v in (("127.0.0.1", 4), ("::1", 6)) if v in families]
    own = (a for a in machine.addresses if (i := _ip(a)) and i.version in families)
    return [*out, *own]


def _upstream(netloc: str) -> tuple[str, int] | None:
    """ "host:port" of a proxy route, as discovery keeps it."""
    host, _, number = netloc.rpartition(":")
    if not number.isdigit():
        return None
    host = name_key(host.strip("[]"))
    if host in ("", "none", "0.0.0.0", "::"):  # ":8096" in a proxy's config
        host = "127.0.0.1"
    return _canonical(host), int(number)


def _of_problem(asked: Address, problem: Problem, machine: Machine) -> Address | None:
    """A health path on a port of the problem, or on the address behind its proxy route."""
    if asked.query or asked.path not in HEALTH_PATHS:
        return None
    places: list[tuple[list[str], int]] = [
        (_targets(address, machine), port) for address, port in problem.ports
    ]
    for upstream in problem.upstreams:
        if found := _upstream(upstream):
            places.append(([found[0]], found[1]))
    for targets, port in places:
        if port != asked.port:
            continue
        if asked.host in targets:
            return asked
        if asked.host in _LOOPBACK:
            for target in targets:
                if target in _LOOPBACK:
                    return replace(asked, host=target)
    return None


def _on_loopback(host: str) -> bool:
    """`localhost` or an address of loopback. Not `name.localhost`: many systems ask a DNS
    server for it, and the name would be one that the model made up."""
    ip = _ip(host)
    return host == "localhost" or (ip is not None and ip.is_loopback)


def allowed_addresses(watched: Iterable[str], problem: Problem, machine: Machine) -> list[str]:
    """What a refusal names: without queries, this problem's first."""
    own = [a for url in problem.probe_urls if (a := _watched(url))]
    for address, port in problem.ports:
        if targets := _targets(address, machine):
            own.append(Address("http", targets[0], port, "/"))
    for upstream in problem.upstreams:
        if found := _upstream(upstream):
            own.append(Address("http", found[0], found[1], "/"))
    every = own + [a for url in watched if (a := _watched(url))]
    shown = dict.fromkeys(
        a.url(query=False)
        for a in every
        if not (a.port == machine.port and machine.is_here(a.host))
    )
    return [url for url in shown if len(url) <= LISTED_CHARS][:LISTED]


def http_address(
    url: str,
    *,
    loopback: bool,
    watched: Iterable[str],
    problem: Problem,
    machine: Machine,
) -> str:
    """The URL to request for what the model asked, put together from the checked parts, or
    `Refused`. `loopback`: also every port and path on loopback."""
    watched = list(watched)
    asked = parse_url(url, machine)
    probes = [a for u in (*problem.probe_urls, *watched) if (a := _watched(u))]
    found = _website(asked, probes) or _of_problem(asked, problem, machine)
    if found is None and loopback and _on_loopback(asked.host):
        found = asked
    if found is not None:
        return found.url()
    listed = allowed_addresses(watched, problem, machine)
    also = " or an address on loopback" if loopback else ""
    raise Refused(
        "not allowed: only a watched website or a port of this problem, with its own path or "
        f"a health path such as /health{also}. "
        + (f"Allowed: {', '.join(listed)}" if listed else "No address is allowed right now.")
    )


# -- dns_check ------------------------------------------------------------------------------


def names_in(text: str) -> set[str]:
    """Every name that stands as a whole in `text`."""
    # A dot at the end of a sentence belongs to the sentence.
    return {name_key(found) for found in _NAME.findall(text)}


def _strings(value: Any) -> Iterator[str]:
    todo = [value]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            todo += [*item.keys(), *item.values()]
        elif isinstance(item, list):
            todo += item


def names_in_arguments(arguments: Any) -> set[str]:
    out: set[str] = set()
    for text in _strings(arguments):
        out |= names_in(text) | names_in(unquote(text))
    return out


class Given:
    """The names the model of one run was given to read. What it wrote itself does not count,
    and neither does that coming back to it: a refusal or "nothing found for x" repeats x."""

    def __init__(self) -> None:
        self._text: set[str] = set()  # of the request
        self._results: set[str] = set()  # of the tools
        self._said: set[str] = set()  # in arguments before it was given

    def sent(self, text: str) -> None:
        """The request as it goes out now, without the rules and the model's own words."""
        self._text = names_in(text)

    def called(self, arguments: Any) -> None:
        self._said |= names_in_arguments(arguments) - self._text - self._results

    def answered(self, result: str) -> None:
        """The result of a call that worked."""
        self._results |= names_in(result) - self._said

    def __contains__(self, name: str) -> bool:
        key = name_key(name)
        return key in self._text or key in self._results
