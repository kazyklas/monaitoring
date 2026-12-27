"""Logins over SSH from a network that was not seen before.

Only the lines "Accepted ... for USER from ADDRESS" of the SSH server itself count: any
program can write such a text into the log, but not the fields that say who wrote it. The
failed attempts are thousands of lines a day, so they are not read all the time: only for a
login that is new, once, for its address and the 10 minutes before.

For the daily summary the failed logins are counted once an hour, as connections that did
not get in: OpenSSH writes up to four lines for one try.

Each user and network is told once and then known. What is known is kept in one row of
`meta`, saved only after the engine has the signals of a check, so a kill between the two
sends the same signal again, which joins its incident.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import sqlite3
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ..config import LoginsDetector as LoginsSettings
from ..containers import own_addresses
from ..host import Journal, JournalError
from ..models import LOGIN_SOURCE, Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from .journalwatch import LogPosition, LogRead, logged_at

log = logging.getLogger(__name__)

SOURCE = LOGIN_SOURCE
META = "logins"
TTL_S = 24 * 3600
FIELDS = ("_SYSTEMD_UNIT", "_UID", "SYSLOG_IDENTIFIER", "MESSAGE")
MATCHES = ("_UID=0", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session")
GREP = r"^Accepted [^ ]+ for "
LINES = 5000  # of one read: the newest
LEARN_DAYS = (30, 7, 1, 1, 1)  # one try each: a log that is too slow is read for less time
QUIET = timedelta(days=7)  # what the log must cover before a new network is told
ATTACK = timedelta(minutes=10)
ATTACK_FAILURES = 20
MOST_USERS = 50
MOST_NETWORKS = 200  # of one user
MOST_SIGNALS = 20  # of one check
SEARCH_S = 30.0  # for all searches of one check: a check that takes too long tells nothing
YIELD_EVERY = 500
HOUR = timedelta(hours=1)
PIECES = 6  # reads of one hour, each of at most LINES
COUNT_S = 20.0  # for catching up in one check, and for the reads of one hour
COUNT_TRIES = 3  # then an hour that cannot be read is counted as far as it was
# The lines that say that somebody tried to log in, and those that say that it worked after
# all: a key agent offers some keys in vain first.
TRIED = (
    r"^(?:Failed [\w/.-]+ for |Invalid user |Accepted [^ ]+ for "
    r"|(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting)"
    r" (?:authenticating|invalid) user "
    r"|(?:error: )?maximum authentication attempts exceeded for )"
)

# A session scope too: journald asks for the unit when the line arrives, and the process of
# sshd may be in the new session by then. Only root's processes pass `_UID` there.
_SERVER = re.compile(r"sshd?(?:@.*)?\.service|session-\w+\.scope")
_ADDRESS = r"(?P<address>[0-9A-Fa-f:.]+(?:%[\w.-]+)?)"
_ACCEPTED = re.compile(
    rf"Accepted (?P<method>[\w./@-]+) for (?P<user>.+?) from {_ADDRESS} port \d+ ssh2(?:: .*)?"
)

_TRIED = re.compile(TRIED)
# The user name is whatever somebody typed, so the address is the last one of the line.
_WHO = re.compile(
    rf".* {_ADDRESS} port (?P<port>\d{{1,5}})(?: ssh2(?:: .*)?|: [^\[]*)?(?: \[preauth\])?"
)

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
# Never news: this computer, its own network and a VPN. Not `is_private`, which also holds
# the ranges for documentation and others that nobody logs in from at home.
_ALWAYS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    )
)


@dataclass(frozen=True)
class Login:
    user: str
    address: str  # as sshd wrote it
    network: str
    method: str
    at: datetime

    @property
    def weak(self) -> bool:
        """root with a password, or anybody who needs none ("none": an empty password)."""
        return self.method == "none" or (self.user == "root" and _is_password(self.method))


def _is_password(method: str) -> bool:
    return method == "password" or method.startswith("keyboard-interactive")


def address_of(text: str) -> Address | None:
    try:
        found = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return None
    if isinstance(found, ipaddress.IPv6Address) and found.ipv4_mapped:
        return found.ipv4_mapped
    return found


def network_of(address: Address) -> str:
    bits = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network((address, bits), strict=False))


def from_server(entry: dict[str, str]) -> bool:
    """Whether the SSH server itself wrote this line. A user can write any text into the log,
    but journald fills in the number of the user and the unit."""
    return (
        entry.get("_UID") == "0"
        and entry.get("SYSLOG_IDENTIFIER") in ("sshd", "sshd-session")
        and _SERVER.fullmatch(entry.get("_SYSTEMD_UNIT", "")) is not None
    )


def parse_login(entry: dict[str, str], now: datetime) -> Login | None:
    if not from_server(entry):
        return None
    found = _ACCEPTED.fullmatch(entry.get("MESSAGE", ""))
    if found is None or (address := address_of(found["address"])) is None:
        return None
    at = logged_at(entry, now)
    return Login(found["user"], found["address"], network_of(address), found["method"], at)


def failed_connections(entries: list[dict[str, str]]) -> tuple[set[str], set[str]]:
    """(connections that tried to log in, those that got in) as "address port"."""
    tried: set[str] = set()
    worked: set[str] = set()
    for entry in entries:
        message = entry.get("MESSAGE", "")
        if not from_server(entry) or _TRIED.match(message) is None:
            continue
        if (found := _WHO.fullmatch(message)) is None:
            continue
        connection = f"{found['address']} {found['port']}"
        (worked if message.startswith("Accepted ") else tried).add(connection)
    return tried, worked


def failed_pattern(address: str) -> str:
    """The lines about a wrong password from exactly this address. The user name in them is
    whatever somebody typed, so the address is the one at the end of the line."""
    return (
        r"^Failed (?:password|keyboard-interactive(?:/\S+)?) for .* from "
        rf"{re.escape(address)} port \d+ ssh2$"
    )


def without_addresses(signals: Iterable[Any]) -> Callable[[str], str] | None:
    """For what a model reads about an incident: each full address of a login in these
    signals is replaced by its network. None when there is none."""
    swaps: list[tuple[re.Pattern[str], str]] = []
    for text in {s.details.get("address") for s in signals if s.source == SOURCE}:
        if not isinstance(text, str) or (address := address_of(text)) is None:
            continue
        part = r"0-9a-fA-F:" if address.version == 6 else r"\d"
        after = rf"(?![{part}])" if address.version == 6 else r"(?!\d|\.\d)"
        before = rf"(?<![{part}])" if address.version == 6 else r"(?<![\d.])"
        swaps.append((re.compile(before + re.escape(text) + after), network_of(address)))
    if not swaps:
        return None

    def scrub(text: str) -> str:
        for pattern, network in swaps:
            text = pattern.sub(network, text)
        return text

    return scrub


def switched_off(store: Store, key: str = META) -> None:
    """Note that the check is off, so that the next start with it on learns that time."""
    try:
        text = store.meta(key)
        if text is None:
            return
        data = json.loads(text)
        if isinstance(data, dict) and not data.get("off"):
            store.set_meta(key, json.dumps(data | {"off": True}))
    except (ValueError, RecursionError):
        return  # damaged: the check starts anew
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise


def _how(method: str) -> str:
    if method == "publickey":
        return "with a key"
    if method == "none":
        return "without a password"
    if _is_password(method):
        return "with a password"
    if method == "hostbased":
        return "with the key of another computer"
    if method.startswith("gssapi"):
        return "with a Kerberos ticket"
    return f"with {method}"


def _advice(login: Login) -> str:
    if login.method == "none" or _is_password(login.method):
        what = f"set a new password for {login.user}"
    elif login.method == "publickey":
        what = f"remove the keys that you do not know from the authorized_keys of {login.user}"
    else:
        what = f"take this way to log in away from {login.user}"
    return f"If this was not you, {what} and end that session."


class LoginsDetector:
    name = "logins"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: LoginsSettings,
        journal: Journal,
        store: Store,
        *,
        redact: Callable[[str], str] = str,
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
    ) -> None:
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self.redact = redact
        self.position = position
        self._health = [] if health is None else health
        self._log = LogRead("logins over SSH", cfg.interval_s)
        if position is not None and journal.available:
            position.follow(self._log, utcnow())
        self.known: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = list(_ALWAYS)
        for word in cfg.known:
            try:  # a wrong one is named by check-config
                self.known.append(ipaddress.ip_network(word, strict=False))
            except ValueError:
                continue
        self.checked = False  # for the coverage page
        self._failures = 0  # of the read that learns
        self._saved = ""
        self._count_failures = 0  # of the hour that is counted now, in a row
        self._memory = self._load()
        self._next = self._memory

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> dict[str, Any]:
        """`learn`: since when the log is still to be taken as known. `first`: it is the first
        time, so a short log means a quiet time, until `until`. `on`: the last check."""
        now = utcnow()
        fresh: dict[str, Any] = {
            "on": now.isoformat(),
            "learn": (now - timedelta(days=LEARN_DAYS[0])).isoformat(),
            "first": True,
            "until": None,
            "users": {},
            "counted": None,  # up to when the failed logins are counted
            "failed": [],  # one for each of the last 24 hours: [its end, number, more]
        }
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which logins are known")
            return fresh
        if text is None:
            return fresh
        try:
            data = json.loads(text)
            memory: dict[str, Any] = {
                "on": datetime.fromisoformat(data["on"]).isoformat(),
                "learn": data["learn"] and datetime.fromisoformat(data["learn"]).isoformat(),
                "first": data["first"] is True,
                "until": data["until"] and datetime.fromisoformat(data["until"]).isoformat(),
                "users": {
                    str(user): {str(net): int(day) for net, day in nets.items()}
                    for user, nets in data["users"].items()
                },
                "counted": data.get("counted")
                and datetime.fromisoformat(data["counted"]).isoformat(),
                "failed": [
                    [int(end), int(number), bool(more)]
                    for end, number, more in data.get("failed", [])
                ][-24:],
            }
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("which logins are known is damaged; learning anew")
            return fresh
        if data.get("off") is True:  # it was switched off: what happened then is not news
            if not memory["learn"]:
                memory["learn"], memory["first"] = memory["on"], False
        else:
            self._saved = text
        return memory

    def _save(self) -> None:
        text = json.dumps(self._memory)  # not sorted: the order says which is oldest
        if text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = text

    def handed_over(self) -> None:
        self._memory = self._next
        self._save()
        self._log.confirm()
        if self.position is not None:
            self.position.save(utcnow())

    def learning_until(self, now: datetime) -> datetime | None:
        """While a short log means that nothing is told, when that ends."""
        until = self._memory["until"]
        if until is None:
            return None
        ends = datetime.fromisoformat(until)
        return ends if ends > now else None

    @staticmethod
    def _remember(users: dict[str, dict[str, int]], login: Login, day: int) -> None:
        """The last use of a network is kept by day, so that a busy one costs one write a
        day. The one that was not used the longest is first and goes first."""
        nets = users.get(login.user, {})
        if nets.get(login.network) == day:
            return
        users.pop(login.user, None)
        users[login.user] = nets
        nets.pop(login.network, None)
        nets[login.network] = day
        while len(nets) > MOST_NETWORKS:
            del nets[next(iter(nets))]
        while len(users) > MOST_USERS:
            del users[next(iter(users))]

    def _always(self, login: Login) -> bool:
        address = address_of(login.address)
        return address is not None and any(address in network for network in self.known)

    @staticmethod
    def _own_network() -> set[str]:
        """The IPv6 network that this computer is in, when that is the one at home. The
        addresses there are public, and many providers change them each day. A computer with
        a public IPv4 address stands in a data centre: its neighbours are strangers."""
        own = [a for text in own_addresses() if (a := address_of(text))]
        if any(a.version == 4 and a.is_global for a in own):
            return set()
        return {network_of(a) for a in own if a.version == 6}

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        if not self.journal.available:
            self.checked = True
            return []
        now = utcnow()
        memory = dict(self._memory)
        memory["users"] = {user: dict(nets) for user, nets in memory["users"].items()}
        if datetime.fromisoformat(memory["on"]).date() != now.date():
            memory["on"] = now.isoformat()
        if memory["learn"]:
            await self._learn(memory, now)
        if self._log not in self._health:
            self._health.append(self._log)
        entries = await self._log.read(now, self._fetch) or []
        until = memory["until"] and datetime.fromisoformat(memory["until"])
        if until:
            # Also a clock that was far ahead must not keep it quiet for longer than 7 days.
            until = min(until, now + QUIET)
            memory["until"] = until.isoformat() if until > now else None
        quiet = bool(memory["learn"] or memory["until"])

        day = now.toordinal()
        own: set[str] | None = None  # read once, and only when it is needed
        new: dict[tuple[str, str], Login] = {}
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            login = parse_login(entry, now)
            if login is None or self._always(login):
                continue
            key = login.user, login.network
            if key in new:  # one message: about the worst of them
                if login.weak and not new[key].weak:
                    new[key] = login
            elif not quiet and login.network not in memory["users"].get(login.user, {}):
                own = self._own_network() if own is None else own
                if login.network in own:
                    continue
                new[key] = login
            self._remember(memory["users"], login, day)
        signals = await self._tell(list(new.values()))
        # Never before a message: a slow log must not hold one up.
        if not signals and not self._log.failures:
            await self._count(memory, now)
        self._next = memory
        self.checked = True
        return signals

    async def _fetch(self, since: datetime, until: datetime) -> list[dict[str, str]]:
        return await self.journal.records(
            since=since, until=until, grep=GREP, matches=MATCHES, fields=FIELDS, lines=LINES
        )

    async def _learn(self, memory: dict[str, Any], now: datetime) -> None:
        """Take what the log holds as known. One read, and when it keeps failing, give up."""
        if self._failures >= len(LEARN_DAYS):
            log.warning("the log of before cannot be read; learning the next 7 days instead")
            memory["learn"] = None
            if memory["first"]:
                memory["until"] = (now + QUIET).isoformat()
            return
        since = datetime.fromisoformat(memory["learn"])
        since = max(min(since, now), now - timedelta(days=LEARN_DAYS[self._failures]))
        try:
            entries = await self._fetch(since, now)
            covered = QUIET.days
            if memory["first"]:
                covered = min(await self._covered(now), LEARN_DAYS[self._failures])
        except JournalError as exc:
            self._failures += 1
            log.debug("could not learn the logins of before: %s", self.redact(str(exc)))
            return
        day = now.toordinal()
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            login = parse_login(entry, now)
            if login is not None and not self._always(login):
                self._remember(memory["users"], login, day)
        memory["learn"] = None
        if covered < QUIET.days:
            memory["until"] = (now + QUIET - timedelta(days=covered)).isoformat()

    async def _covered(self, now: datetime) -> int:
        """How many whole days, at most 7, the log goes back."""
        for days in range(QUIET.days, 0, -1):
            older = now - timedelta(days=days)
            if await self.journal.records(fields=("_PID",), until=older, lines=1):
                return days
        return 0

    async def _count(self, memory: dict[str, Any], now: datetime) -> None:
        """Count the hours that are over. After a start some are caught up, never more
        than the last 24."""
        day_ago = now - timedelta(hours=24)
        counted = memory["counted"] and datetime.fromisoformat(memory["counted"])
        counted = max(counted, day_ago) if counted and counted <= now else day_ago
        failed = [row for row in memory["failed"] if row[0] <= now.timestamp()]
        ends = time.monotonic() + COUNT_S
        while now - counted >= HOUR and time.monotonic() < ends:
            # For the whole hour: the lines of one connection can be in two pieces.
            tried: set[str] = set()
            worked: set[str] = set()
            more = False
            slow = time.monotonic() + COUNT_S  # a log this slow is not read to the end
            for piece in range(PIECES):
                if time.monotonic() > slow:
                    more = True
                    break
                since = counted + piece * HOUR / PIECES
                until = since + HOUR / PIECES
                try:
                    entries = await self.journal.records(
                        since=since,
                        until=until,
                        grep=TRIED,
                        matches=MATCHES,
                        fields=FIELDS,
                        lines=LINES,
                    )
                except JournalError as exc:
                    self._count_failures += 1
                    if self._count_failures < COUNT_TRIES:
                        log.debug("could not count failed logins: %s", self.redact(str(exc)))
                        return
                    more = True
                    break
                more = more or len(entries) >= LINES
                # `--until` takes a second more, which the next piece has.
                end = until.timestamp() * 1e6
                entries = [e for e in entries if int(e["ts"]) < end]
                piece_tried, piece_worked = await asyncio.to_thread(failed_connections, entries)
                tried |= piece_tried
                worked |= piece_worked
            self._count_failures = 0
            counted += HOUR
            failed = [*failed, [int(counted.timestamp()), len(tried - worked), more]][-24:]
            memory["counted"], memory["failed"] = counted.isoformat(), failed

    def failed_line(self, now: datetime) -> str:
        """For the daily summary; "" when there were none, or while they are caught up."""
        counted = self._memory["counted"]
        if not counted or now - datetime.fromisoformat(counted) >= 2 * HOUR:
            return ""
        day_ago = (now - timedelta(hours=24)).timestamp()
        rows = [row for row in self._memory["failed"] if row[0] > day_ago]
        number = sum(row[1] for row in rows)
        if not number:
            return ""
        more = "More than " if any(row[2] for row in rows) else ""
        return (
            f"{more}{number:,} failed login{'s' if number != 1 else ''} over SSH in the last "
            "24 hours. That is normal for a computer that can be reached from the internet."
        )

    async def _failures_before(self, login: Login) -> int | None:
        """Wrong passwords from this address in the 10 minutes before. None: not known."""
        pattern = failed_pattern(login.address)
        try:
            entries = await self.journal.records(
                since=login.at - ATTACK,
                until=login.at,
                grep=pattern,
                matches=MATCHES,
                fields=FIELDS,
                lines=10 * ATTACK_FAILURES,
            )
        except JournalError as exc:
            log.warning("could not look for failed logins: %s", self.redact(str(exc)))
            return None
        wanted = re.compile(pattern)
        at = login.at.timestamp() * 1e6
        return sum(
            from_server(e) and wanted.search(e["MESSAGE"]) is not None and int(e["ts"]) <= at
            for e in entries
        )

    async def _tell(self, logins: list[Login]) -> list[Signal]:
        # The worst first, so that what is only counted below is the least.
        logins.sort(key=lambda login: not login.weak)
        out: list[Signal] = []
        unreadable = False  # one read that hangs is enough for one check
        ends = time.monotonic() + SEARCH_S
        for login in logins[:MOST_SIGNALS]:
            unreadable = unreadable or time.monotonic() > ends
            failed = None if unreadable else await self._failures_before(login)
            unreadable = failed is None
            out.append(self._signal(login, failed))
        if rest := logins[MOST_SIGNALS:]:
            text = (
                f"{len(rest)} more logins from new networks at the same time. See who logged "
                "in with: journalctl -t sshd -t sshd-session -g Accepted"
            )
            out.append(
                Signal(
                    source=SOURCE,
                    subject="more logins",
                    status=SignalStatus.FAILING,
                    title="More new logins over SSH",
                    message=text,
                    severity=Severity.MAJOR if rest[0].weak else Severity.MINOR,
                    details={"more": text},
                )
            )
        return out

    def _signal(self, login: Login, failed: int | None) -> Signal:
        then = login.at.astimezone()
        text = (
            f"{login.user} logged in at {then:%H:%M} on {then.day} {then:%B} "
            f"{_how(login.method)} from {login.address}"
        )
        severity = Severity.MAJOR if login.weak else Severity.MINOR
        if failed is not None and failed >= ATTACK_FAILURES:
            severity = Severity.CRITICAL
            text += (
                f", after {ATTACK_FAILURES} or more wrong passwords from this address in the "
                "10 minutes before"
            )
        text += f". {_advice(login)}"
        if failed is None:
            text += " The log could not be searched for wrong passwords before it."
        text = self.redact(one_line(text, 600))
        subject = one_line(self.redact(f"{login.user} from {login.network}"), 120)
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            title=one_line(f"New login: {subject}", 200),
            message=text,
            severity=severity,
            details={"address": login.address, "method": login.method, "more": text},
        )
