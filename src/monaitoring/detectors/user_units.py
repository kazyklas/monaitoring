"""Services of normal users (`systemctl --user`), from what their systemd writes into the log.

The system's systemd does not know them and the bus of a user is private. But the systemd of
each user writes every failure, start and stop into the system log, which monaitoring reads
already. journald itself fills in who wrote a line, so the number of the user is taken only
from those fields; a user can fake the name of a service only among their own.

The state of a service is its newest entry of this boot, so nothing has to be saved about it:
the first read after a start goes back to the start of the computer. Saved is only the time of
the last failure of each service that the engine has taken (one row of `meta`), so that a
failure is told once, also after Resolve: `reset-failed` writes nothing into the log.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..config import SystemdDetector as SystemdSettings
from ..host import Journal, JournalError
from ..logsources import is_unit_name, made_up, user_subject, user_unit_of
from ..models import USER_UNIT_SOURCE, Signal, SignalStatus, utcnow
from ..store import Store, is_storage_error
from . import IN_IGNORE_UNITS
from .journalwatch import LogRead
from .systemd import KINDS, is_ignored, unit_signal
from .unitwords import Words

log = logging.getLogger(__name__)

SOURCE = USER_UNIT_SOURCE
META = "user_units"
FAILED = "failed"
STARTED = "started"
STOPPED = "stopped"
RESTART = "restart"
NOT_STARTED = "not started"  # follows FAILED: only its text is read
MESSAGE_IDS = {
    "d9b373ed55a64feb8242e02dbe79a49c": FAILED,
    "39f53479d3a045ac8e11786248231fbf": STARTED,
    "9d1aaa27d60140bd96365438aad20286": STOPPED,
    "5eb03494b6584870a536b337290809b3": RESTART,
    "be02cf6855d2428ba40df7e9d022f03d": NOT_STARTED,
}
FIELDS = ("MESSAGE_ID", "MESSAGE", "_COMM", "_UID", "_PID", "_SYSTEMD_UNIT", "USER_UNIT")
MATCHES = (*(f"MESSAGE_ID={i}" for i in MESSAGE_IDS), "_COMM=systemd")
LINES = 5000  # of one read: the newest
YIELD_EVERY = 500
HOLD_S = 60  # a failure or a stop must stay the newest entry this long
NOT_HEARD = timedelta(hours=1)  # after a boot or a new login, for an incident from before it
CATCH_UP_TRIES = 5  # then the log of before is given up
LOGIND_EVERY_S = 600
MOST_OPEN = 20  # of one user
MOST_SERVICES = 200  # of one user, in memory
MOST_TOLD = 200  # in `meta`
MOST_USERS = 500
NAME_CHARS = 100
_START = re.compile(r"(?:Started|Finished|Failed to start) (.+)", re.DOTALL)

LOGIND = "org.freedesktop.login1"
LOGIND_PATH = "/org/freedesktop/login1"
BUS_S = 10.0

# The numbers of the users with a running systemd, and when (monotonic) that was asked.
Managers = Callable[[], "tuple[frozenset[int], float] | None"]
Logind = Callable[[], Awaitable["dict[int, bool] | None"]]


async def read_lingering(bus_address: str | None = None) -> dict[int, bool] | None:
    """Ask logind, on a connection of its own, which users there are and whether their
    services may run without them being logged in. Only the numbers are taken, never a name.
    None: there is no bus or no answer."""
    from dbus_fast import BusType, Message, MessageType
    from dbus_fast.aio import MessageBus
    from dbus_fast.errors import DBusFastError

    bus = None
    try:
        async with asyncio.timeout(BUS_S):
            bus = MessageBus(bus_address=bus_address, bus_type=BusType.SYSTEM)
            await bus.connect()
            # A bus that goes away leaves its error in a future that nobody reads.
            lost = getattr(bus, "_disconnect_future", None)
            if lost is not None:
                lost.add_done_callback(lambda f: f.cancelled() or f.exception())
            reply = await bus.call(
                Message(
                    destination=LOGIND,
                    path=LOGIND_PATH,
                    interface=f"{LOGIND}.Manager",
                    member="ListUsers",
                )
            )
            if reply is None or reply.message_type is MessageType.ERROR:
                return None
            users: dict[int, bool] = {}
            for number, _name, path in reply.body[0][:MOST_USERS]:
                answer = await bus.call(
                    Message(
                        destination=LOGIND,
                        path=path,
                        interface="org.freedesktop.DBus.Properties",
                        member="Get",
                        signature="ss",
                        body=[f"{LOGIND}.User", "Linger"],
                    )
                )
                # An error: the user has logged out since the list was made.
                if answer is not None and answer.message_type is not MessageType.ERROR:
                    users[int(number)] = bool(answer.body[0].value)
            return users
    except (OSError, EOFError, TimeoutError, ValueError, DBusFastError) as exc:
        log.debug("cannot ask logind (%s)", type(exc).__name__)
        return None
    finally:
        if bus is not None:
            bus.disconnect()


def _microseconds(at: datetime) -> int:
    return int(at.timestamp() * 1e6)


def _is_command(message: str, name: str) -> bool:
    """Whether the line about a start is about a command of `systemd-run`. Its unit is
    described by the command: "[systemd-run] /bin/sh ...", before systemd 257 without the
    brackets, but with the full path. Some systems write the name of the unit before it."""
    found = _START.match(message)
    text = found[1].removeprefix(f"{name} - ") if found else ""
    return text.startswith(("[systemd-run] ", "[run0] ", "/"))


@dataclass
class _Service:
    at: int = 0  # of the newest entry, microseconds
    kind: str = ""
    seen: float = 0.0  # monotonic: when the newest entry was first read
    failed_at: int = 0
    restarts: list[int] = field(default_factory=list)  # the newest, oldest first
    baseline: bool = False  # the newest entry was there when monaitoring started
    # Started by `systemd-run`. It may be gone at once (`--collect`), and no entry says so.
    command: bool = False


class UserUnitsDetector:
    name = "user-units"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: SystemdSettings,
        journal: Journal,
        store: Store,
        close: Callable[[int, str, str, str], None],
        *,
        managers: Managers,
        logind: Logind,
        boot: str | None,
        booted: datetime | None,
        health: list[LogRead] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self.close = close
        self.managers = managers
        self.logind = logind
        # As the log writes it. Without it nothing is read: an older boot must not count.
        self.boot = (boot or "").replace("-", "")
        self.booted = booted
        self.clock = clock
        self._health = [] if health is None else health
        self._log = LogRead("services of users", cfg.interval_s)
        self._users: dict[int, bool] | None = None  # number -> lingers; None: no answer yet
        self._ask_at = 0.0
        self._running: frozenset[int] = frozenset()  # users with a systemd at the last check
        self._services: dict[tuple[int, str], _Service] = {}
        self._managers: dict[int, str] = {}  # the process id of each user's systemd
        self._anew: dict[int, datetime] = {}  # when it was seen to be another one
        self._read: set[int] = set()  # users whose log of this boot was read
        self._given_up: set[int] = set()
        self._tries = 0
        self._began = _microseconds(utcnow())
        self._told = self._load()
        self._pending: dict[str, int] = {}
        # For "What is watched".
        self.users: frozenset[int] | None = None  # watched; None: not known yet
        self.logind_silent = False
        self.unwatched = 0  # users who have a systemd now, but whose services are not read
        self.left_out = 0  # broken services above the limit of their user

    def not_watched(self, key: str) -> str | None:
        subject = key.partition(":")[2]
        unit = user_unit_of(subject)
        return IN_IGNORE_UNITS if unit and self._ignored(unit[1], subject) else None

    def _ignored(self, name: str, subject: str) -> bool:
        patterns = self.cfg.ignore_units
        return is_ignored(name, patterns) or is_ignored(subject, patterns)

    def login_at(self, number: int) -> datetime | None:
        """When the user logged in again, if that was seen in this run."""
        return self._anew.get(number)

    def failed_near(self, number: int, unit: str, at: int, within_s: float) -> bool:
        """Whether this service of the user failed within `within_s` of `at` (microseconds)."""
        service = self._services.get((number, unit))
        if service is None or not service.failed_at:
            return False
        return abs(service.failed_at - at) <= within_s * 1_000_000

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> dict[str, int]:
        try:
            data = json.loads(self.store.meta(META) or "{}")
            return {str(key): int(at) for key, at in data.items()}
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which failures of user services were told")
        except (ValueError, TypeError, AttributeError, RecursionError):
            log.warning("which failures of user services were told is damaged")
        return {}

    def handed_over(self) -> None:
        if not self._pending:
            return
        told = self._told | self._pending
        newest = sorted(told.items(), key=lambda item: item[1])[-MOST_TOLD:]
        self._told = dict(newest)
        try:
            self.store.set_meta(META, json.dumps(self._told))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next failure
        self._pending = {}

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        # What the last check said counts only when the engine took it (`handed_over`).
        self._pending = {}
        if not self.journal.available or not self.boot:
            self.users = frozenset()
            return []
        managers = self.managers()
        running = managers[0] if managers else frozenset()
        await self._ask_logind(running)
        watched = self._watched(running)
        self.unwatched = len({n for n in running if n >= 1000} - watched)
        self.users = watched if self._users is not None or watched else None
        now = utcnow()
        await self._follow(watched, now)
        return self._tell(managers, now)

    async def _ask_logind(self, running: frozenset[int]) -> None:
        # Switching lingering on starts the systemd of the user at once.
        new = running - self._running
        self._running = running
        if self.clock() < self._ask_at and not new:
            return
        answer = await self.logind()
        self.logind_silent = answer is None
        if answer is not None:
            self._users = answer
        # Without any answer so far, ask again with the next check.
        self._ask_at = self.clock() + LOGIND_EVERY_S if self._users is not None else 0.0

    def _watched(self, running: frozenset[int]) -> frozenset[int]:
        users = self._users or {}
        if self.cfg.user_units is True:
            found = {n for n, lingers in users.items() if lingers or n >= 1000}
            found |= {n for n in running if n >= 1000}
        else:
            found = {n for n, lingers in users.items() if lingers}
        return frozenset(found - {0})  # root's own services are not read

    async def _follow(self, watched: frozenset[int], now: datetime) -> None:
        """Read the log of this boot for users who are new here, then what was added."""
        for key in [key for key in self._services if key[0] not in watched]:
            del self._services[key]
        self._read &= watched
        self._given_up &= watched
        if not watched:
            if self._log in self._health:
                self._health.remove(self._log)
            return
        if self._log.lost:  # after a long sleep: read the whole boot again
            self._log.lost = False
            self._read.clear()
        new = watched - self._read - self._given_up
        if new:
            await self._catch_up(watched, new)
        if not (self._read | self._given_up):
            return
        if self._log not in self._health:
            self._health.append(self._log)
        users = self._read | self._given_up
        entries = await self._log.read(now, lambda since, until: self._fetch(users, since, until))
        await self._apply(entries or [], watched)

    async def _catch_up(self, watched: frozenset[int], new: frozenset[int]) -> None:
        try:
            entries = await self._fetch(new, None, None)
        except JournalError as exc:
            self._tries += 1
            log.debug("could not read the log of users since the start: %s", exc)
            if self._tries >= CATCH_UP_TRIES:
                log.warning(
                    "the log of user services since the start of the computer cannot be read; "
                    "what broke before now is not seen"
                )
                self._given_up |= new
                self._tries = 0
            return
        self._tries = 0
        await self._apply(entries, watched)
        self._read |= new

    async def _fetch(
        self, users: frozenset[int] | set[int], since: datetime | None, until: datetime | None
    ) -> list[dict[str, str]]:
        return await self.journal.records(
            since=since,
            until=until,
            boot=self.boot,
            matches=(*MATCHES, *(f"_UID={n}" for n in sorted(users))),
            fields=FIELDS,
            lines=LINES,
        )

    async def _apply(self, entries: list[dict[str, str]], watched: frozenset[int]) -> None:
        seen = self.clock()
        now_us = _microseconds(utcnow())
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            kind = MESSAGE_IDS.get(entry.get("MESSAGE_ID", ""))
            number = entry.get("_UID", "")
            name = entry.get("USER_UNIT", "")
            if (
                kind is None
                or entry.get("_COMM") != "systemd"
                or entry.get("_BOOT_ID") != self.boot
                or not (number.isascii() and number.isdigit() and int(number) in watched)
                or entry.get("_SYSTEMD_UNIT") != f"user@{number}.service"
            ):
                continue
            try:
                at = int(entry["ts"])
            except (KeyError, ValueError):
                continue
            self._same_manager(int(number), entry.get("_PID", ""), at)
            if (
                len(name) > NAME_CHARS
                or not (is_unit_name(name) and name.endswith(KINDS))
                or made_up(name)
            ):
                continue
            command = _is_command(entry.get("MESSAGE", ""), name)
            if kind == NOT_STARTED:
                failed = self._services.get((int(number), name))
                if failed is not None and at >= failed.at:
                    failed.command = command
                continue
            service = self._services.setdefault((int(number), name), _Service())
            if kind == RESTART and at not in service.restarts:
                service.restarts = sorted([*service.restarts, at])[-self.cfg.restarts_to_open :]
            # The same entry read again, or an older one. Not when the clock was set back.
            older = at < service.at <= now_us
            if older or (at, kind) == (service.at, service.kind):
                continue
            service.at, service.kind, service.seen = at, kind, seen
            service.baseline = at < self._began
            if kind == FAILED:
                service.failed_at = at
            elif kind == STARTED:
                service.command = command

    def _same_manager(self, number: int, pid: str, at: int) -> None:
        """The systemd of a user is started again when they log out and in. The new one knows
        nothing of what failed before, like a computer after a restart. What stops at a
        logout often "fails", and must not be told after the next login."""
        if self._managers.setdefault(number, pid) == pid:
            return
        self._managers[number] = pid
        self._anew[number] = datetime.fromtimestamp(at / 1e6, UTC)
        for key in [key for key in self._services if key[0] == number]:
            del self._services[key]

    # -- what follows from it -------------------------------------------------------------

    def _tell(self, managers: tuple[frozenset[int], float] | None, now: datetime) -> list[Signal]:
        now_us = _microseconds(now)
        clock = self.clock()
        window = self.cfg.restart_window_s * 1_000_000
        open_ = {
            key: (incident, subject)
            for incident, key, subject in self.store.active_failing_keys(f"{SOURCE}:")
        }
        count: dict[int, int] = {}
        for _incident, subject in open_.values():
            if found := user_unit_of(subject):
                count[found[0]] = count.get(found[0], 0) + 1
        out: list[Signal] = []
        self.left_out = 0
        ordered = sorted(self._services.items(), key=lambda item: item[1].at)
        for (number, name), service in ordered:
            subject = user_subject(name, number)
            if service.command or self._ignored(name, subject):
                continue
            key = f"{SOURCE}:{subject}"
            recent = [t for t in service.restarts if now_us - t <= window]
            looping = len(recent) >= self.cfg.restarts_to_open and service.kind != STOPPED
            # Old enough by its own time, or known that long: the clock can be set.
            held = max((now_us - service.at) / 1e6, clock - service.seen) >= HOLD_S
            running = managers is not None and number in managers[0]
            # The list of running user managers must be newer than what it explains. A loop
            # writes all the time, so no list may ever be newer: one with the user is enough.
            asked = managers is not None and (managers[1] > service.seen or (looping and running))
            if looping or (service.kind == FAILED and held):
                at = max(service.failed_at, recent[-1]) if looping else service.failed_at
                new = at > self._told.get(key, 0)
                # Told once. As long as its incident is open it is said again, like that of a
                # service of the system, so that what fails later joins it.
                if not (new or key in open_) or not asked:
                    continue
                if not running:  # a logout: what failed then is never told
                    if new:
                        self._pending[key] = at
                    continue
                if key not in open_:
                    if count.get(number, 0) >= MOST_OPEN:
                        self.left_out += 1
                        continue
                    count[number] = count.get(number, 0) + 1
                if new:
                    self._pending[key] = at
                out.append(self._failing(number, name, service, len(recent) if looping else 0, now))
            elif key not in open_:
                continue
            elif service.kind == STARTED:
                out.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.OK,
                        message="unit is started",
                        ts=now,
                    )
                )
            elif service.kind == STOPPED and held and asked and running:
                self.close(open_[key][0], key, subject, "stopped by hand")
        self._close_not_heard(open_, now)
        self._forget(open_)
        return out

    def _failing(
        self, number: int, name: str, service: _Service, restarts: int, now: datetime
    ) -> Signal:
        run = f"As that user, run: systemctl --user status {name}"
        if restarts:
            message = "restarting repeatedly"
            todo = f"This belongs to the user with the number {number}. {run}"
        else:
            message = (
                "unit was already failed when monaitoring started"
                if service.baseline
                else "unit entered failed state"
            )
            todo = (
                f"This belongs to the user with the number {number}; if you do not need it any "
                f"more, press Resolve. {run}"
            )
        subject = user_subject(name, number)
        signal = unit_signal(
            subject, message, Words(what_to_do=todo), ts=now, baseline=service.baseline
        )
        details = dict(signal.details)
        if restarts:
            details["restarts_in_window"] = restarts
        return signal.model_copy(update={"source": SOURCE, "details": details})

    def _close_not_heard(self, open_: dict[str, tuple[int, str]], now: datetime) -> None:
        """An incident from before this boot (or before the user logged in again) about
        something that has not been heard of since."""
        if self.booted is None or self._users is None:
            return
        for key, (incident_id, subject) in open_.items():
            found = user_unit_of(subject)
            if found is None or (found[0], found[1]) in self._services:
                continue
            number = found[0]
            began = max(self.booted, self._anew.get(number, self.booted))
            if now - began < NOT_HEARD:
                continue
            if self.users and number in self.users and number not in self._read:
                continue  # its log was not read: nothing is known
            if self.store.get_incident(incident_id, now).opened_at >= began:
                continue  # the log may have been shortened
            since = "the computer started" if began == self.booted else "the user logged in again"
            self.close(incident_id, key, subject, f"nothing was heard of it since {since}")

    def _forget(self, open_: dict[str, tuple[int, str]]) -> None:
        """A user can write any name into the log: keep the newest, and what is broken."""
        by_user: dict[int, list[tuple[bool, int, tuple[int, str]]]] = {}
        for (number, name), service in self._services.items():
            keep = f"{SOURCE}:{user_subject(name, number)}" in open_
            keep = keep or (service.kind == FAILED and not service.command)
            by_user.setdefault(number, []).append((keep, service.at, (number, name)))
        for services in by_user.values():
            for _, _, key in sorted(services)[:-MOST_SERVICES]:
                del self._services[key]
