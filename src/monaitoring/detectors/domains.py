"""Domain names: when does a name I own run out? (issue #324)

For the names in `detectors.domains.names` only. Each name is asked once a day at its
registry, over RDAP (JSON over https, RFC 9082 and 9083). The server of each ending comes
from IANA's list, which is read once a week and kept for the endings in use only. A name
whose registry gives no date, or no server at all, cannot be watched: that is said in the
log and on the "What is watched" page, never as a problem of the owner.

A name that runs out is a problem. A failed question is never one: the last answer stays,
and the name is asked again after 1 hour, then every 6 hours. Only a new answer can say that
the name was renewed. Everything is kept in `meta`, so a restart asks nothing it has asked
today already.

Only the name of the domain goes out. Every address, also after a redirect, must be https
and must not resolve to a private, loopback or link-local address.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import socket
import sqlite3
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

import httpx

from ..clients import CHECK_USER_AGENT, new_client
from ..config import DomainsDetector as DomainsSettings
from ..connection import is_public
from ..fetch import fetch
from ..models import DOMAIN_SOURCE, Severity, Signal, SignalStatus, utcnow
from ..store import Store, is_storage_error
from . import NOT_IN_CONFIG

log = logging.getLogger(__name__)

META = "domains"  # in `meta`: the answers of the names, and the list of registries
IANA_URL = "https://data.iana.org/rdap/dns.json"
INTERVAL_S = 3600.0  # the names that are due are asked; the others are only judged
DAY = timedelta(days=1)
RETRY_FIRST = timedelta(hours=1)  # after one failed question
RETRY_LATER = timedelta(hours=6)  # after two or more in a row
LIST_AGE = timedelta(days=7)  # how old IANA's list may be before it is read again
SILENT = timedelta(days=7)  # no answer for this long (and at least 3 tries) is said
SILENT_TRIES = 3
GAP_S = 2.0  # between two questions, so that the names are spread out
LIMIT_S = 15.0  # for one question, redirects included
MAX_BYTES = 1024 * 1024
MAX_REDIRECTS = 3
MAJOR_DAYS = 3
STOP = ("redemption period", "pending delete")  # the registry takes the name away
RENEW = "auto renew period"  # past the date, but the registry renews it and waits for payment
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class Refused(Exception):
    """A question that must not be asked, or an answer that cannot be used."""


# What a question may fail with: the network, a registry's answer, a bad address. Anything
# else is a bug in this code and must be raised, not taken for a failed registry.
EXPECTED = (httpx.HTTPError, httpx.InvalidURL, OSError, TimeoutError, ValueError, Refused)


@dataclass
class Name:
    """The last answer of one name, as `meta` keeps it. Only what we made ourselves."""

    expires: str = ""  # ISO date of the end; "" when the registry tells none
    stop: bool = False  # the registry takes the name away
    renew: bool = False  # past the date, but renewed by the registry
    asked: str = ""  # when the last answer came
    tried: str = ""  # when the last question was started
    fails: int = 0  # failed questions since the last answer
    since: str = ""  # the first of them
    unknown: bool = False  # the registry answered that it does not know the name
    answered_as: str = ""  # the name that answered: the name itself, or a shorter one


@dataclass
class Registries:
    fetched: str = ""  # when IANA's list was read; "" when never
    tried: str = ""
    servers: dict[str, str] = field(default_factory=dict)  # ending -> RDAP base; "" = none


@dataclass
class State:
    names: dict[str, Name] = field(default_factory=dict)
    lists: Registries = field(default_factory=Registries)


def parse_date(value: object) -> datetime | None:
    """`2027-01-11T04:00:00Z`, with fractions or an offset. Without an offset it is UTC."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        when = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def read_answer(body: object) -> tuple[datetime | None, bool, bool]:
    """From an RDAP answer: (end date, taken away, renewed). Anything odd counts as missing."""
    if not isinstance(body, dict):
        return None, False, False
    expires = None
    events = body.get("events")
    for event in events if isinstance(events, list) else ():
        if isinstance(event, dict) and event.get("eventAction") == "expiration":
            expires = parse_date(event.get("eventDate"))
            if expires is not None:
                break
    statuses = body.get("status")
    words = (
        [s.lower() for s in statuses if isinstance(s, str)] if isinstance(statuses, list) else []
    )
    stop = any(any(word in s for word in STOP) for s in words)
    return expires, stop, any(RENEW in s for s in words)


def parse_servers(body: object, wanted: set[str]) -> dict[str, str] | None:
    """IANA's list, for the endings in `wanted` only. None when the list is not one."""
    services = body.get("services") if isinstance(body, dict) else None
    if not isinstance(services, list) or not services:
        return None
    found: dict[str, str] = {}
    for entry in services:
        if not (isinstance(entry, list) and len(entry) == 2):
            continue
        endings, urls = entry
        if not (isinstance(endings, list) and isinstance(urls, list)):
            continue
        base = next((u for u in urls if isinstance(u, str) and u), "")
        if base and not base.endswith("/"):
            base += "/"
        for ending in endings:
            if isinstance(ending, str) and ending.lower() in wanted:
                found[ending.lower()] = base
    return {ending: found.get(ending, "") for ending in wanted}


def candidates(name: str) -> list[str]:
    """The name, then without its first part while more than two parts are left."""
    parts = name.split(".")
    out = [name]
    while len(parts) > 2:
        parts = parts[1:]
        out.append(".".join(parts))
    return out


def judge(
    expires: datetime | None,
    stop: bool,
    renew: bool,
    now: datetime,
    warn_days: int,
    answered_after: bool,
) -> tuple[Severity | None, str]:
    """(severity, what is said) of a name. None: it is fine. The text names no domain.

    "Ran out" is said only from an answer that came after the date: a registry often renews
    a name on the day it ends, and an older answer cannot know that."""
    if stop:
        return Severity.CRITICAL, (
            "is being taken away by the registry. Renew it at your provider now, "
            "or somebody else can buy it."
        )
    if expires is None:
        return None, ""
    when = _day(expires, now)
    if expires <= now:
        if not answered_after:
            return Severity.MAJOR, (
                f"should have run out on {when}, but the registry does not answer. "
                "Check at your provider that it was renewed."
            )
        if renew:
            return None, ""  # the registry renews it and waits for the payment
        return Severity.CRITICAL, (
            f"ran out on {when}. Renew it at your provider now: the websites and mail "
            "under it stop working."
        )
    days = (expires - now) / DAY
    if days > warn_days:
        return None, ""
    severity = Severity.MAJOR if days <= MAJOR_DAYS else Severity.MINOR
    left = max(1, math.ceil(days))
    unit = "day" if left == 1 else "days"
    return severity, (
        f"runs out in {left} {unit} ({when}). Check at your provider that it renews by itself "
        "and that the payment works."
    )


def _day(when: datetime, now: datetime) -> str:
    """`11 Jan`, and the year when it is not the year of now: `30 Aug 2031`."""
    text = f"{when.day} {MONTHS[when.month - 1]}"
    return text if when.year == now.year else f"{text} {when.year}"


def _stamp(text: str) -> datetime | None:
    return parse_date(text) if text else None


def _answered_after(entry: Name) -> bool:
    """Whether the last answer came after the date it gave."""
    answered, expires = _stamp(entry.asked), _stamp(entry.expires)
    return answered is not None and expires is not None and answered > expires


def _due(stamp: str, wait: timedelta, now: datetime) -> bool:
    """Whether `wait` has passed since `stamp`. A stamp in the future (the clock went
    back) or none at all is due: the next question sets it right."""
    when = _stamp(stamp)
    if when is None:
        return True
    gap = now - when
    return gap < timedelta(0) or gap >= wait


async def target_problem(url: str) -> str | None:
    """Why `url` must not be asked, or None. Checked for every address, also a redirect's."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        return "only an https address without a login is asked"
    return await _resolved(parts.hostname)


async def _resolved(host: str) -> str | None:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return "the registry's name does not resolve"
    addresses = {str(info[4][0]) for info in infos}
    if not addresses or not all(is_public(a) for a in addresses):
        return "the registry's name points to an address that is not public"
    return None


async def get_json(url: str) -> tuple[int, object]:
    """One https GET with at most 3 redirects, each checked, 1 MB and 15 s in all."""
    async with (
        asyncio.timeout(LIMIT_S),
        new_client(
            trust_env=False, headers={"User-Agent": CHECK_USER_AGENT, "Accept": "application/json"}
        ) as client,
    ):
        for _ in range(MAX_REDIRECTS + 1):
            if (problem := await target_problem(url)) is not None:
                raise Refused(problem)
            response = await fetch(client, "GET", url, deadline_s=LIMIT_S, max_bytes=MAX_BYTES)
            if not response.is_redirect:
                return response.status_code, _parsed(response)
            location = response.headers.get("location", "")
            if not location:
                raise Refused("a redirect without a place")
            url = urljoin(url, location)
    raise Refused("too many redirects")


def _parsed(response: httpx.Response) -> object:
    if not response.is_success:
        return None
    try:
        return json.loads(response.content)
    except (ValueError, RecursionError):  # nonsense or nested too deep: no answer
        return None


UNKNOWN_NOW = "the registry does not know this name any more"
UNKNOWN_SPELLING = "the registry does not know this name: check the spelling"
NO_ANSWER = "the registry did not answer: it is asked again later"
LIST_UNREAD = "the list of registries of IANA could not be read yet: it is tried again"


class DomainsDetector:
    name = "domains"
    sources = (f"{DOMAIN_SOURCE}:",)

    def __init__(
        self,
        cfg: DomainsSettings,
        store: Store,
        *,
        get: Callable[[str], Awaitable[tuple[int, object]]] = get_json,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.cfg = cfg
        self.names = cfg.names
        self.interval_s = INTERVAL_S
        self.store = store
        self.get = get
        self.now = now
        self.checked = False
        self.why: dict[str, str] = {}  # name -> why it cannot be judged just now
        self.silent: dict[str, datetime] = {}  # name -> since when no answer came
        # names whose registry tells no date, or no server: not a failure of monaitoring
        self.undated: set[str] = set()
        self._state: State | None = None
        self._saved = ""
        self._said: set[str] = set()  # the reasons that went to the log already

    def not_watched(self, key: str) -> str | None:
        return None if key.removeprefix(self.sources[0]) in self.names else NOT_IN_CONFIG

    async def check(self) -> list[Signal]:
        self.why, self.silent, self.undated = {}, {}, set()
        if not self.names:  # nothing is asked and nothing is said
            self.checked = True
            return []
        state = self._read()
        now = self.now()
        await self._read_registries(state, now)
        self._save(state)  # a stop in the middle keeps what came before it
        out: list[Signal] = []
        asked = False
        for name in self.names:
            entry = state.names.setdefault(name, Name())
            ending = name.rpartition(".")[2]
            server = state.lists.servers.get(ending)
            if server is None:
                self.why[name] = LIST_UNREAD
            elif not server:
                self._undated(name, f"the registry of .{ending} tells nobody when a name runs out")
            elif self._due(entry, now):
                if asked:
                    await asyncio.sleep(GAP_S)  # one question at a time, spread out
                asked = True
                await self._ask_name(name, server, entry, now)
            since = _stamp(entry.since)
            if since is not None and entry.fails >= SILENT_TRIES and now - since >= SILENT:
                self.silent[name] = since
            if entry.asked and entry.unknown:
                self._reason(name, UNKNOWN_NOW if entry.expires else UNKNOWN_SPELLING)
            elif entry.asked and not entry.expires:
                self._undated(name, f"the registry of .{ending} does not say when a name runs out")
            if entry.fails and not entry.asked:  # until the first answer, in every check
                self._reason(name, NO_ANSWER)
                self.undated.discard(name)
            expires = _stamp(entry.expires) if entry.asked else None
            if entry.asked and (expires or entry.stop):
                out.append(self._signal(name, entry, expires, now))
            self._save(state)
        self.checked = True
        return out

    def _reason(self, name: str, text: str) -> None:
        self.why[name] = text
        if f"{name}|{text}" not in self._said:  # once, not at every check
            self._said.add(f"{name}|{text}")
            log.info("domain %s: %s", name, text)

    def _undated(self, name: str, text: str) -> None:
        """A registry that tells no date, or no server: not a failure of monaitoring."""
        self.undated.add(name)
        self._reason(name, text)

    def _due(self, entry: Name, now: datetime) -> bool:
        if entry.fails:  # a failed question: after 1 hour, then every 6 hours
            return _due(entry.tried, RETRY_FIRST if entry.fails == 1 else RETRY_LATER, now)
        expires = _stamp(entry.expires)
        if expires is not None and expires <= now:
            if not _answered_after(entry):
                return True  # should have run out: asked at once, until an answer says so
            return _due(entry.asked, RETRY_LATER, now)  # ran out: every 6 hours
        if entry.stop:
            return _due(entry.asked, RETRY_LATER, now)  # taken away: every 6 hours
        return _due(entry.asked, DAY, now)  # once a day; a restart keeps the day

    def _signal(self, name: str, entry: Name, expires: datetime | None, now: datetime) -> Signal:
        severity, text = judge(
            expires,
            entry.stop,
            entry.renew,
            now,
            self.cfg.warn_days,
            _answered_after(entry),
        )
        if severity is None and expires is not None:
            text = (
                "the registry renews it and waits for the payment"
                if expires <= now
                else f"runs out on {_day(expires, now)}"
            )
        return Signal(
            source=DOMAIN_SOURCE,
            subject=name,
            status=SignalStatus.OK if severity is None else SignalStatus.FAILING,
            message=text,
            severity=severity or Severity.MINOR,
            ts=now,
            details={"expires": entry.expires} if entry.expires else {},
        )

    async def _read_registries(self, state: State, now: datetime) -> None:
        """IANA's list, once a week; again after an hour when an ending is not in it yet."""
        lists = state.lists
        endings = {name.rpartition(".")[2] for name in self.names}
        if all(e in lists.servers for e in endings) and not _due(lists.fetched, LIST_AGE, now):
            return
        if not _due(lists.tried, RETRY_FIRST, now):
            return
        lists.tried = now.isoformat()
        try:
            status, body = await self.get(IANA_URL)
        except EXPECTED as exc:
            log.info("IANA's list of registries could not be read: %s", type(exc).__name__)
            return
        servers = parse_servers(body, endings) if status == 200 else None
        if servers is None:
            log.info("IANA's list of registries is not usable (answer %s)", status)
            return
        lists.servers, lists.fetched = servers, now.isoformat()

    async def _ask_name(self, name: str, server: str, entry: Name, now: datetime) -> None:
        entry.tried = now.isoformat()
        try:
            answer = await self._rdap(server, name, entry)
        except EXPECTED as exc:
            entry.fails += 1
            entry.since = entry.since or now.isoformat()
            if entry.fails == 1:
                log.info("domain %s: the registry did not answer (%s)", name, type(exc).__name__)
            return
        entry.fails, entry.since = 0, ""
        entry.asked = now.isoformat()
        if answer is None:  # an answer, and it keeps the date of the last one
            entry.unknown = True
            return
        candidate, (expires, entry.stop, entry.renew) = answer
        entry.unknown, entry.answered_as = False, candidate
        entry.expires = expires.isoformat() if expires else ""

    async def _rdap(
        self, server: str, name: str, entry: Name
    ) -> tuple[str, tuple[datetime | None, bool, bool]] | None:
        """The answer for the name, or for the name without its first parts. None: unknown.

        A name that had a date asks only the name that answered then: a 404 must not give
        the date of a shorter name (example.org.uk and org.uk)."""
        options = [entry.answered_as] if entry.answered_as and entry.expires else candidates(name)
        for index, candidate in enumerate(options):
            if index:
                await asyncio.sleep(GAP_S)
            status, body = await self.get(f"{server}domain/{candidate}")
            if status in (400, 404):
                continue
            if status != 200 or not isinstance(body, dict):
                raise Refused(f"the registry answered {status}")
            return candidate, read_answer(body)
        return None

    def _read(self) -> State:
        if self._state is None:
            try:
                text = self.store.meta(META)
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                return State()  # again at the next check
            self._saved = text or ""
            self._state = _load(text)
        return self._state

    def _save(self, state: State) -> None:
        """Only the names of the config and the endings they use, and only when it changed."""
        endings = {name.rpartition(".")[2] for name in self.names}
        state.names = {n: e for n, e in state.names.items() if n in self.names}
        state.lists.servers = {e: s for e, s in state.lists.servers.items() if e in endings}
        text = json.dumps(asdict(state), sort_keys=True)
        if self._state is None or text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next check
        self._saved = text


_TYPES: dict[str, type] = {
    "expires": str,
    "asked": str,
    "tried": str,
    "since": str,
    "fails": int,
    "stop": bool,
    "renew": bool,
    "unknown": bool,
    "answered_as": str,
}


def _name(raw: object) -> Name | None:
    """One name of `meta`, when every field has the type we wrote. Else it is asked again."""
    if not isinstance(raw, dict):
        return None
    entry = Name(**{k: v for k, v in raw.items() if k in _TYPES})
    if all(isinstance(getattr(entry, k), t) for k, t in _TYPES.items()):
        return entry
    return None


def _load(text: str | None) -> State:
    """What `meta` holds. Whatever is not what we wrote is dropped, never raised."""
    try:
        raw: object = json.loads(text) if text else {}
    except (ValueError, RecursionError):
        return State()
    if not isinstance(raw, dict):
        return State()
    listed: object = raw.get("names")
    names: dict[str, Name] = {}
    for n, e in listed.items() if isinstance(listed, dict) else ():
        if isinstance(n, str) and (entry := _name(e)) is not None:
            names[n] = entry
    lists: object = raw.get("lists")
    if not isinstance(lists, dict):
        return State(names=names)
    fetched, tried = lists.get("fetched"), lists.get("tried")
    servers: object = lists.get("servers")
    known: dict[str, str] = {}
    if isinstance(servers, dict):
        known = {e: s for e, s in servers.items() if isinstance(e, str) and isinstance(s, str)}
    if not (isinstance(fetched, str) and isinstance(tried, str)):
        return State(names=names)  # the list is read again
    return State(names=names, lists=Registries(fetched=fetched, tried=tried, servers=known))
