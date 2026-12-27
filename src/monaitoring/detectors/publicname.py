"""Public names: does my name still point to my home? (dynamic DNS, issue #92)

For the names in `detectors.network.public_names` only. A name is asked at the public
resolvers, never at the system's one: at home the router often answers with the address
inside. An A record must be an address of this computer, or the one that the address service
tells over IPv4. An AAAA record is only compared when the name had one in the /64 of this
computer before: many routers publish their own address, which lies in another network. A
name is reported after half an hour of wrong looks, so that a new address in the night stays
silent. Names that go wrong at the same look are one problem. No answer is never right and
never wrong.

The addresses are private: they are in the message, never in a log, and not in what a model
reads (`without_addresses`).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import sqlite3
from collections.abc import Awaitable, Callable, Container, Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import urljoin, urlsplit

import dns.asyncquery
import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import httpx

from ..clients import CHECK_USER_AGENT, new_client
from ..config import NetworkDetector as NetworkSettings
from ..connection import Outside, is_public
from ..containers import own_addresses
from ..fetch import fetch
from ..models import PUBLIC_NAME_SOURCE, Severity, Signal, SignalStatus, utcnow
from ..store import Store, is_storage_error
from ..trust import http_trust
from . import NOT_IN_CONFIG

log = logging.getLogger(__name__)

META = "public_names"  # in `meta`
INTERVAL_S = 600.0
TELL_AFTER = timedelta(minutes=30)
TELL_LOOKS = 4
# A timer is never exact: the fourth look may come a moment before the half hour is over.
_SLACK = timedelta(minutes=1)
# Wrong looks with a longer hole between them (the computer slept) do not add up.
_GAP = timedelta(hours=1)
SERVICE_LIMIT_S = 10.0
SERVICE_MOST_BYTES = 4096
_REDIRECTS = 3
_SHOWN = 4  # addresses of one name in a message, and other names

# (name, "A" or "AAAA") -> the addresses; [] when there is none; None when nobody answered.
Lookup = Callable[[str, str], Awaitable[list[str] | None]]
# -> the address of this home on the internet, or None
Ask = Callable[[], Awaitable[str | None]]


def make_lookup(servers: list[str], port: int = 53) -> Lookup:
    async def lookup(name: str, rdtype: str) -> list[str] | None:
        wanted = dns.rdatatype.from_text(rdtype)
        for server in servers:
            try:
                query = dns.message.make_query(name, wanted, use_edns=0)
                answer, _ = await dns.asyncquery.udp_with_fallback(
                    query, server, timeout=3, port=port
                )
            except (dns.exception.DNSException, OSError, ValueError, EOFError):
                continue  # the next resolver
            if answer.rcode() == dns.rcode.NXDOMAIN:
                return []
            if answer.rcode() != dns.rcode.NOERROR:
                continue
            return [r.address for rrset in answer.answer if rrset.rdtype == wanted for r in rrset]
        return None

    return lookup


def read_address(text: str) -> str | None:
    """The public IPv4 address in the answer of an address service: a line `ip=…`, or the
    address alone."""
    lines = [line.strip() for line in text.splitlines()]
    found = next((line[3:] for line in lines if line.startswith("ip=")), text).strip()
    try:
        address = ipaddress.IPv4Address(found)
    except ValueError:
        return None
    return str(address) if is_public(str(address)) else None


async def ask_service(url: str) -> str | None:
    """Over IPv4 and without a proxy of the environment, or the answer would be another
    address. A redirect is only followed to the same host."""
    transport = httpx.AsyncHTTPTransport(local_address="0.0.0.0", verify=http_trust())
    try:
        async with (
            asyncio.timeout(SERVICE_LIMIT_S),
            new_client(
                transport=transport, trust_env=False, headers={"User-Agent": CHECK_USER_AGENT}
            ) as client,
        ):
            for _ in range(_REDIRECTS + 1):
                response = await fetch(
                    client,
                    "GET",
                    url,
                    deadline_s=SERVICE_LIMIT_S,
                    max_bytes=SERVICE_MOST_BYTES,
                )
                if not response.is_redirect:
                    return read_address(response.text) if response.is_success else None
                target = urljoin(url, response.headers.get("location", ""))
                old, new = urlsplit(url), urlsplit(target)
                if new.hostname != old.hostname or (old.scheme, new.scheme) == ("https", "http"):
                    return None
                url = target
    except (httpx.HTTPError, httpx.InvalidURL, TimeoutError, OSError, ValueError) as exc:
        log.debug("the address service does not answer: %s", type(exc).__name__)
    return None


Verdict = Literal["right", "wrong", "unknown"]


@dataclass(frozen=True)
class Look:
    verdict: Verdict
    why: str = ""  # unknown: why
    records: tuple[str, ...] = ()  # wrong: the addresses of the name that do not fit
    home: tuple[str, ...] = ()  # wrong: what this home has instead
    empty: bool = False  # wrong: the name has no address at all
    own_ipv6: bool = False  # it has an IPv6 address in a network of this computer


NO_RESOLVER = "No public resolver answers."
NO_SERVICE = "The address service gives no public address."
NO_IPV6 = "This computer has no public IPv6 address to compare the one of the name (AAAA) with."
OTHER_IPV6 = (
    "The name has only an IPv6 address (AAAA) of another network than this computer. It may be "
    "the one of your router, so it cannot be compared."
)
OFFLINE = "There is no connection to the internet."
# What to do about each reason; being offline is told elsewhere.
FIXES = {
    NO_RESOLVER: "Check detectors.dns.public_resolvers.",
    NO_SERVICE: "Check detectors.network.address_service.",
    NO_IPV6: "Give the name an A record, and no AAAA record while you have no IPv6.",
    OTHER_IPV6: "Give the name an A record too, or the address of this computer.",
}


def home_networks(addresses: Iterable[str]) -> list[ipaddress.IPv6Network]:
    """The /64 of each global IPv6 address of this computer."""
    found = []
    for text in addresses:
        if ":" in text and is_public(text):
            found.append(ipaddress.IPv6Network(f"{text}/64", strict=False))
    return list(dict.fromkeys(found))


async def look_at(
    names: list[str],
    lookup: Lookup,
    ask: Ask,
    own: Callable[[], list[str]] = own_addresses,
    ours: Container[str] = (),
) -> dict[str, Look]:
    """One look at all names. `ours`: those that had an IPv6 address of this computer's network
    before. The address service is asked at most once, and not at all when no name has an A
    record, or this computer itself has the address, as a rented server does."""

    async def records(name: str) -> tuple[list[str] | None, list[str] | None]:
        return await asyncio.gather(lookup(name, "A"), lookup(name, "AAAA"))

    found = dict(zip(names, await asyncio.gather(*map(records, names)), strict=True))
    mine = own()
    here = {a for a in mine if ":" not in a and is_public(a)}
    told = await ask() if any(a and here.isdisjoint(a) for a, _ in found.values()) else None
    networks = home_networks(mine)
    out: dict[str, Look] = {}
    for name, (four, six) in found.items():
        if four is None or six is None:
            out[name] = Look("unknown", NO_RESOLVER)
            continue
        if not four and not six:
            out[name] = Look("wrong", empty=True)
            continue
        # One address that fits is enough, for both kinds.
        fits4 = told in four or not here.isdisjoint(four)
        fits6 = any(ipaddress.ip_address(a) in n for a in six for n in networks)
        wrong: list[str] = []
        instead: list[str] = []
        if four and told and not fits4:
            wrong += four[:_SHOWN]
            instead.append(told)
        if six and networks and not fits6 and name in ours:
            wrong += six[:_SHOWN]
            instead += [str(n) for n in networks[:_SHOWN]]
        if wrong:
            look = Look("wrong", records=tuple(wrong), home=tuple(instead), own_ipv6=fits6)
        elif four and not fits4:
            look = Look("unknown", NO_SERVICE, own_ipv6=fits6)
        elif six and not fits6 and (name in ours or not four):
            look = Look("unknown", OTHER_IPV6 if networks else NO_IPV6)
        else:
            look = Look("right", own_ipv6=fits6)
        out[name] = look
    return out


@dataclass
class _Name:
    was_right: bool = False
    since: str = ""  # of the first wrong look (ISO); "": right at the last look
    last: str = ""  # of the newest wrong look, until it is told
    looks: int = 0
    told: bool = False
    own_ipv6: bool = False  # it had an IPv6 address of this computer's network


def _load(text: str | None) -> dict[str, _Name]:
    try:
        return {str(k): _Name(**v) for k, v in json.loads(text or "{}").items()}
    except (ValueError, TypeError, AttributeError, RecursionError):
        return {}  # damaged: the check starts anew


ADVICE = "Look at the dynamic DNS program or the router setting."
PROXY = (
    "If the name goes through a proxy or tunnel such as Cloudflare, it never points to your "
    "home: take it out of detectors.network.public_names."
)
DELETED = (
    "Some free providers delete names that nobody confirms for 30 days: check at yours that "
    "the name is still there."
)


def _text(look: Look, since: datetime, others: list[str]) -> str:
    then = since.astimezone()
    start = f"Wrong since {then.day} {then:%b} {then:%H:%M}"
    also = ""
    if others:
        more = f" and {len(others) - _SHOWN} more" if len(others) > _SHOWN else ""
        also = f"Also wrong since then: {', '.join(others[:_SHOWN])}{more}. "
    if look.empty:
        return f"{start}: public DNS has no address for this name. {also}{ADVICE} {DELETED}"
    return (
        f"{start}: public DNS says {', '.join(look.records)}, but this home has "
        f"{', '.join(look.home)}. {also}{ADVICE} {PROXY}"
    )


def forget(store: Store) -> None:
    """No name is configured: a name that is added again starts anew."""
    try:
        if store.meta(META) not in (None, "{}"):
            store.set_meta(META, "{}")
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise


class PublicNameDetector:
    name = "publicname"
    sources = (f"{PUBLIC_NAME_SOURCE}:",)

    def __init__(
        self,
        cfg: NetworkSettings,
        public_resolvers: list[str],
        store: Store,
        *,
        outside: Outside | None = None,
        lookup: Lookup | None = None,
        ask: Ask | None = None,
        own: Callable[[], list[str]] = own_addresses,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.names = cfg.public_names
        self.interval_s = INTERVAL_S
        self.store = store
        self.outside = outside
        self.lookup = lookup or make_lookup(public_resolvers)
        self.ask = ask or (lambda: ask_service(cfg.address_service))
        self.own = own
        self.now = now
        self.checked = False
        self.why: dict[str, str] = {}  # name -> why it cannot be judged just now
        # name -> when it was judged last and whether it was right, for its tile
        self.looks: dict[str, tuple[datetime, bool]] = {}
        self._state: dict[str, _Name] | None = None
        self._saved = ""

    def not_watched(self, key: str) -> str | None:
        return None if key.removeprefix(self.sources[0]) in self.names else NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        if self.outside is not None:
            if await self.outside.connection.current() in ("doubt", "down"):
                self.why = {n: OFFLINE for n in self.names}
                self.checked = True
                return []
        state = self._read()
        ours = {name for name, entry in state.items() if entry.own_ipv6}
        found = await look_at(self.names, self.lookup, self.ask, self.own, ours)
        now = self.now()
        out = []
        told: list[tuple[str, _Name, Look, datetime]] = []
        self.why = {}
        for name, look in found.items():
            entry = state.setdefault(name, _Name())
            entry.own_ipv6 = entry.own_ipv6 or look.own_ipv6
            if look.verdict == "unknown":
                self.why[name] = look.why
                continue
            self.looks[name] = (now, look.verdict == "right")
            if look.verdict == "right":
                state[name] = _Name(was_right=True, own_ipv6=entry.own_ipv6)
                out.append(self._signal(name, SignalStatus.OK, "points to this home", now))
                continue
            since = self._count(entry, now)
            if entry.told:
                told.append((name, entry, look, since))
        for name, entry, look, since in told:
            # Names that went wrong at the same look have one cause: one problem, one message.
            others = [n for n, e, _, _ in told if e.since == entry.since and n != name]
            message = "does not point to this home" + (" any more" if entry.was_right else "")
            signal = self._signal(name, SignalStatus.FAILING, message, now)
            signal.severity = Severity.MAJOR
            signal.cause_marker = f"{PUBLIC_NAME_SOURCE}:{entry.since}"
            signal.details = {
                "records": list(look.records),
                "home": list(look.home),
                "since": since.isoformat(),
                "more": _text(look, since, others),
            }
            out.append(signal)
        self._save(state)
        self.checked = True
        return out

    def _signal(self, name: str, status: SignalStatus, message: str, now: datetime) -> Signal:
        return Signal(
            source=PUBLIC_NAME_SOURCE, subject=name, status=status, message=message, ts=now
        )

    def _count(self, entry: _Name, now: datetime) -> datetime:
        """Count a wrong look; returns since when the name is wrong."""
        try:
            since = datetime.fromisoformat(entry.since)
            last = datetime.fromisoformat(entry.last or entry.since)
            broken = not entry.told and (now < last or now - last > _GAP)
        except (ValueError, TypeError):
            broken = True
        if broken:
            since, entry.since, entry.looks, entry.told = now, now.isoformat(), 0, False
        if not entry.told:  # once told, nothing changes: no write at every look
            entry.looks += 1
            entry.last = now.isoformat()
            entry.told = entry.looks >= TELL_LOOKS and now - since >= TELL_AFTER - _SLACK
        return since

    def _read(self) -> dict[str, _Name]:
        if self._state is None:
            try:
                text = self.store.meta(META)
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                return {}  # again at the next look
            self._saved = text or ""
            self._state = _load(text)
        return self._state

    def _save(self, state: dict[str, _Name]) -> None:
        """Only what is in the config, and only when it changed."""
        kept: dict[str, Any] = {n: asdict(e) for n, e in state.items() if n in self.names}
        text = json.dumps(kept, sort_keys=True)
        if self._state is None or text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next look
        self._saved = text


def without_addresses(signals: Iterable[Any]) -> Callable[[str], str] | None:
    """For what a model reads about such a problem: the addresses of the name and of this
    home are left out. None when there is none."""
    texts: set[str] = set()
    for signal in signals:
        if signal.source != PUBLIC_NAME_SOURCE:
            continue
        for key in ("records", "home"):
            listed = signal.details.get(key)
            texts.update(t for t in listed or () if isinstance(t, str) and t)
    if not texts:
        return None
    # The longest first, and not inside a longer number or address.
    either = "|".join(re.escape(t) for t in sorted(texts, key=len, reverse=True))
    pattern = re.compile(rf"(?<![0-9A-Fa-f.:])(?:{either})(?![0-9A-Fa-f]|[.:][0-9A-Fa-f])")
    return lambda text: pattern.sub("(address)", text)
