"""Containers of normal users (rootless Podman), from the events that Podman writes into the log.

The socket of a normal user cannot be opened, but Podman writes every event of a container
into the system log, which monaitoring reads already. Which users count, and when a failure is
told, follows detectors/user_units.py. journald itself fills in who wrote a line (`_UID`), so a
user can fake containers only among their own. Docker without root writes no such entries.

The state of a container is its newest event of this boot. The events of the whole boot are
read once, later only what was added. Health checks write every 30 s, so only those of the
last 10 minutes are read at the start. Saved is only when each problem was told (one row of
`meta`), so that it is told once, also after Resolve.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..config import ContainersDetector as ContainerSettings
from ..containers import as_dict, valid_name
from ..host import Journal, JournalError
from ..logsources import NAME_CHARS as LOG_NAME_CHARS
from ..logsources import is_unit_name
from ..models import USER_CONTAINER_SOURCE, Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from . import IN_IGNORE_CONTAINERS
from .journalwatch import LogRead
from .user_units import CATCH_UP_TRIES, LINES, NOT_HEARD, UserUnitsDetector

log = logging.getLogger(__name__)

SOURCE = USER_CONTAINER_SOURCE
META = "user_containers"
EVENTS = ("died", "start", "restart", "cleanup", "remove", "attach")
HEALTH = "health_status"
FIELDS = (
    "PODMAN_EVENT",
    "PODMAN_TYPE",
    "PODMAN_NAME",
    "PODMAN_ID",
    "PODMAN_IMAGE",
    "PODMAN_EXIT_CODE",
    "PODMAN_LABELS",
    "PODMAN_HEALTH_STATUS",
    "SYSLOG_IDENTIFIER",
    "_UID",
    "_SYSTEMD_USER_UNIT",
)
# The engine or a person ended it: a stop, a kill, or SIGTERM and SIGKILL of a shutdown.
STOPPED_CODES = frozenset({0, 130, 137, 143})
# Containers that people work in, told by the labels that the tools set.
PERSONAL = (
    ("com.github.containers.toolbox", None),  # toolbox
    ("manager", "distrobox"),  # distrobox
    ("devcontainer.local_folder", None),  # dev containers
    ("devcontainer.config_file", None),
)
UNIT_LABEL = "PODMAN_SYSTEMD_UNIT"  # its unit is watched as a service
HOLD_S = 60  # a failure must stay the newest event this long
RAN_S = 60  # shorter runs are one-shot commands
HEALTH_BACK = timedelta(minutes=10)
UNIT_NEAR_S = 300  # a unit that failed this close to the end of its container
YIELD_EVERY = 500
MOST_OPEN = 20  # of one user
MOST_CONTAINERS = 200  # of one user, in memory
MOST_RESTARTS = 1000  # of one container, in memory: the largest restarts_to_open
MOST_TOLD = 400  # in `meta`
IMAGE_CHARS = 200


@dataclass
class _Container:
    id: str = ""
    at: int = 0  # of the newest lifecycle event, microseconds
    kind: str = "start"  # "start", "died" or "remove"
    seen: float = 0.0  # monotonic: when that event was first read
    code: int = 0
    began: int = 0  # start of the run, or of the first of its automatic restarts; 0: unknown
    restarted: bool = False  # the engine is starting it again by itself
    cleaned: bool = False  # `cleanup` after `died`: the engine does not start it again
    attached: bool = False  # somebody, or a job, waits for it
    restarts: list[int] = field(default_factory=list)  # automatic ones, oldest first
    checked: bool = False  # it has a health check
    unhealthy: bool = False
    health_at: int = 0
    healthy_at: int = 0
    unit_label: str = ""
    cgroup_unit: str = ""  # who ran the command that started or ended it
    image: str = ""
    personal: bool = False
    labelled: bool = False  # its labels were read

    @property
    def last(self) -> int:
        return max(self.at, self.health_at)


class UserContainersDetector:
    name = "user-containers"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: ContainerSettings,
        units: UserUnitsDetector,
        journal: Journal,
        store: Store,
        close: Callable[[int, str, str, str], None],
        *,
        engine_ids: Callable[[], frozenset[str] | None],
        redact: Callable[[str], str] = lambda text: text,
        boot: str | None,
        booted: datetime | None,
        health: list[LogRead] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.units = units  # which users are watched, and who is logged in
        self.journal = journal
        self.store = store
        self.close = close
        self.engine_ids = engine_ids  # what the check of the engines lists; None: not yet
        self.redact = redact
        self.boot = (boot or "").replace("-", "")
        self.booted = booted
        self.clock = clock
        self._health = [] if health is None else health
        self._events = LogRead("containers of users", cfg.interval_s)
        self._checks = LogRead("health checks of users", cfg.interval_s)
        self._containers: dict[tuple[int, str], _Container] = {}
        self._read: set[int] = set()  # users whose events of this boot were read
        self._given_up: set[int] = set()
        self._tries = 0
        self._began = int(utcnow().timestamp() * 1e6)
        self._told = self._load()
        self._pending: dict[str, int] = {}
        self.running = 0  # for "What is watched"
        # For topology.py: every container by its subject, with the unit of its label or "".
        self.units_of: dict[str, str] = {}

    def not_watched(self, key: str) -> str | None:
        subject = key.partition(":")[2]
        name = subject.partition(" (container, user ")[0]
        return IN_IGNORE_CONTAINERS if self._ignored(name, subject) else None

    def _ignored(self, name: str, subject: str) -> bool:
        return any(fnmatch.fnmatchcase(n, p) for p in self.cfg.ignore for n in (name, subject))

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> dict[str, int]:
        try:
            data = json.loads(self.store.meta(META) or "{}")
            return {str(key): int(at) for key, at in data.items()}
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which failures of containers of users were told")
        except (ValueError, TypeError, AttributeError, RecursionError):
            log.warning("which failures of containers of users were told is damaged")
        return {}

    def handed_over(self) -> None:
        if not self._pending:
            return
        told = self._told | self._pending
        self._told = dict(sorted(told.items(), key=lambda item: item[1])[-MOST_TOLD:])
        try:
            self.store.set_meta(META, json.dumps(self._told))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next failure
        self._pending = {}

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        self._pending = {}
        if not self.journal.available or not self.boot or self.units.users is None:
            return []
        watched = self.units.users
        now = utcnow()
        await self._follow(watched, now)
        engine = self.engine_ids()
        if engine is None:
            return []  # first the engines: a container that one lists is theirs
        return self._tell(watched, engine, now)

    async def _follow(self, watched: frozenset[int], now: datetime) -> None:
        for key in [key for key in self._containers if key[0] not in watched]:
            del self._containers[key]
        self._read &= watched
        self._given_up &= watched
        if not watched:
            for log_read in (self._events, self._checks):
                if log_read in self._health:
                    self._health.remove(log_read)
                log_read.since = None  # nothing was missed: nobody was watched
            return
        if self._events.lost:  # after a long sleep: read the whole boot again
            self._events.lost = False
            self._read.clear()
        new = watched - self._read - self._given_up
        if new:
            await self._catch_up(new)
        users = self._read | self._given_up
        if not users:
            return
        for log_read in (self._events, self._checks):
            if log_read not in self._health:
                self._health.append(log_read)
        if self._checks.since is None:
            self._checks.since = now - HEALTH_BACK
        events = await self._events.read(now, lambda a, b: self._fetch(users, EVENTS, a, b))
        await self._apply(events or [], watched)
        health = await self._checks.read(now, lambda a, b: self._fetch(users, (HEALTH,), a, b))
        await self._apply(health or [], watched)

    async def _catch_up(self, new: frozenset[int]) -> None:
        try:
            entries = await self._fetch(new, EVENTS, None, None)
        except JournalError as exc:
            self._tries += 1
            log.debug("could not read the events of containers since the start: %s", exc)
            if self._tries >= CATCH_UP_TRIES:
                log.warning(
                    "the events of containers of users since the start of the computer cannot "
                    "be read; what broke before now is not seen"
                )
                self._given_up |= new
                self._tries = 0
            return
        self._tries = 0
        await self._apply(entries, new)
        self._read |= new

    async def _fetch(
        self,
        users: frozenset[int] | set[int],
        events: tuple[str, ...],
        since: datetime | None,
        until: datetime | None,
    ) -> list[dict[str, str]]:
        matches = (
            "PODMAN_TYPE=container",
            *(f"PODMAN_EVENT={e}" for e in events),
        )

        async def read(numbers: list[int]) -> list[dict[str, str]]:
            return await self.journal.records(
                since=since,
                until=until,
                boot=self.boot,
                matches=(*matches, *(f"_UID={n}" for n in numbers)),
                fields=FIELDS,
                long=("PODMAN_LABELS",),
                lines=LINES,
            )

        entries = await read(sorted(users))
        if len(entries) >= LINES and len(users) > 1:
            # One user must not push the events of another out of the read.
            entries = [e for number in sorted(users) for e in await read([number])]
        return entries

    async def _apply(self, entries: list[dict[str, str]], watched: frozenset[int]) -> None:
        seen = self.clock()
        now_us = int(utcnow().timestamp() * 1e6)
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            event = entry.get("PODMAN_EVENT", "")
            number = entry.get("_UID", "")
            name = entry.get("PODMAN_NAME", "")
            if (
                entry.get("SYSLOG_IDENTIFIER") != "podman"
                or entry.get("PODMAN_TYPE") != "container"
                or entry.get("_BOOT_ID") != self.boot
                or event not in (*EVENTS, HEALTH)
                or not (number.isascii() and number.isdigit() and int(number) in watched)
                or len(name) > LOG_NAME_CHARS
                or not valid_name(name)
            ):
                continue
            try:
                at = int(entry["ts"])
            except (KeyError, ValueError):
                continue
            key = (int(number), name)
            ident = entry.get("PODMAN_ID", "")[:64]
            c = self._containers.get(key)
            if event == HEALTH:
                if c is None:
                    c = self._containers[key] = _Container(id=ident, seen=seen)
                    self._describe(c, entry)
                if c.kind != "start" or at <= max(c.at, c.health_at):
                    continue
                status = entry.get("PODMAN_HEALTH_STATUS", "")
                c.checked, c.health_at = True, at
                if status == "unhealthy":
                    c.unhealthy = True
                elif status == "healthy":
                    c.unhealthy, c.healthy_at = False, at
                continue
            if c is not None and at < c.at <= now_us:  # read again, or older
                continue
            if c is None or (ident != c.id and event == "start"):  # another container
                c = self._containers[key] = _Container(id=ident, seen=seen)
            self._describe(c, entry)
            if event == "restart":
                # An automatic one comes right after `died`, without a clean-up between.
                if c.kind == "died" and not c.cleaned:
                    c.restarted = True
                    if at not in c.restarts:
                        c.restarts = sorted([*c.restarts, at])[-MOST_RESTARTS:]
            elif event == "cleanup":
                c.cleaned = c.cleaned or c.kind == "died"
            elif event == "attach":
                c.attached = True
            elif (at, event) != (c.at, c.kind):
                if event == "start":
                    if not c.restarted:
                        c.began = at
                    c.restarted = c.attached = c.unhealthy = False
                elif event == "died":
                    c.cleaned = c.unhealthy = False
                    c.code = _code(entry.get("PODMAN_EXIT_CODE", ""))
                else:
                    c.unhealthy = False
                c.at, c.kind, c.seen = at, event, seen

    def _describe(self, c: _Container, entry: dict[str, str]) -> None:
        if unit := entry.get("_SYSTEMD_USER_UNIT", ""):
            if entry.get("PODMAN_EVENT") in ("start", "died"):
                c.cgroup_unit = unit
        image = entry.get("PODMAN_IMAGE", "")
        if image and not c.image:  # once for each container: redacting takes time
            c.image = one_line(self.redact(image[:1024]), IMAGE_CHARS)
        labels = entry.get("PODMAN_LABELS", "")
        if labels and not c.labelled:
            c.labelled = True
            try:
                found = as_dict(json.loads(labels))
            except (ValueError, RecursionError):
                return
            c.personal = any(k in found and (v is None or found[k] == v) for k, v in PERSONAL)
            label = found.get(UNIT_LABEL)
            named = isinstance(label, str) and len(label) <= LOG_NAME_CHARS and is_unit_name(label)
            c.unit_label = str(label) if named else ""

    # -- what follows from it -------------------------------------------------------------

    def _tell(self, watched: frozenset[int], engine: frozenset[str], now: datetime) -> list[Signal]:
        managers = self.units.managers()
        now_us, clock = int(now.timestamp() * 1e6), self.clock()
        window = self.cfg.restart_window_s * 1_000_000
        open_ = {
            key: (incident, subject)
            for incident, key, subject in self.store.active_failing_keys(f"{SOURCE}:")
        }
        count: dict[int, int] = {}
        for _incident, subject in open_.values():
            number = _number_of(subject)
            count[number] = count.get(number, 0) + 1
        out: list[Signal] = []
        self.running = 0
        self.units_of = {}
        for (number, name), c in sorted(self._containers.items(), key=lambda item: item[1].last):
            subject = f"{name} (container, user {number})"
            key = f"{SOURCE}:{subject}"
            self.units_of[subject] = f"{c.unit_label} (user {number})" if c.unit_label else ""
            if c.personal or self._ignored(name, subject):
                continue
            if c.id in engine:  # listed by an engine: only that check counts
                if key in open_:
                    self.close(open_[key][0], key, subject, "watched through its engine")
                continue
            self.running += c.kind == "start"
            anew = self.units.login_at(number)
            if anew is not None and c.last < anew.timestamp() * 1e6:
                continue
            held = max((now_us - c.at) / 1e6, clock - c.seen) >= HOLD_S
            recent = [t for t in c.restarts if now_us - t <= window]
            stopped_now = c.kind == "died" and c.cleaned and c.code in STOPPED_CODES
            looping = (
                not c.unit_label
                and c.kind != "remove"
                and not stopped_now
                and len(recent) >= self.cfg.restarts_to_open
            )
            running = managers is not None and number in managers[0]
            # The list of running user managers must be newer than what it explains. A loop
            # writes all the time, so no list may ever be newer: one with the user is enough.
            asked = managers is not None and (managers[1] > c.seen or (looping and running))
            bad = c.kind == "died" and c.code not in STOPPED_CODES and not c.unit_label
            crashed = (
                bad
                and held
                and not c.attached
                and (not c.began or c.at - c.began >= RAN_S * 1_000_000)
            )
            if looping:
                message = (
                    f"container restarted {len(recent)} times in "
                    f"{self.cfg.restart_window_s // 60} min"
                )
                at, told = recent[-1], key
            elif crashed or (bad and held and key in open_):
                message, at, told = f"container exited with code {c.code}", c.at, key
            elif c.unhealthy:
                message, at, told = "container is unhealthy", c.health_at, f"?{key}"
                # Again only after it was healthy, or was started, since it was told.
                new_episode = self._told.get(told, 0) < max(c.began, c.healthy_at, 1)
                if not (new_episode or key in open_) or not (running or managers is None):
                    continue
            elif key not in open_:
                continue
            else:
                self._over(open_[key], key, subject, c, held, asked and running, now, out)
                continue
            new = at > self._told.get(told, 0) if told == key else new_episode
            if told == key:
                if not (new or key in open_) or not asked:
                    continue
                if not running:  # a logout: what failed then is never told
                    if new:
                        self._pending[key] = at
                    continue
            if key not in open_:
                if count.get(number, 0) >= MOST_OPEN:
                    continue
                count[number] = count.get(number, 0) + 1
            if new:
                self._pending[told] = now_us if told != key else at
            out.append(
                self._failing(number, name, c, message, at if told == key else c.health_at, now)
            )
        self._close_not_heard(open_, watched, now)
        self._forget(open_)
        return out

    def _over(
        self,
        open_incident: tuple[int, str],
        key: str,
        subject: str,
        c: _Container,
        held: bool,
        running: bool,
        now: datetime,
        out: list[Signal],
    ) -> None:
        """Nothing is wrong with it now, and it has an open incident."""
        if c.kind == "start":
            # One with a health check must say that it is healthy.
            if c.healthy_at > c.at or (held and not c.checked):
                out.append(
                    Signal(
                        source=SOURCE,
                        subject=subject,
                        status=SignalStatus.OK,
                        message="container is running",
                        ts=now,
                    )
                )
        elif held and running and (c.kind == "remove" or c.code in STOPPED_CODES or c.unit_label):
            # Not at once: a replaced container (same name) is not a new problem.
            what = "removed" if c.kind == "remove" else "stopped"
            self.close(open_incident[0], key, subject, f"the container was {what}")

    def _failing(
        self, number: int, name: str, c: _Container, message: str, at: int, now: datetime
    ) -> Signal:
        subject = f"{name} (container, user {number})"
        todo = (
            f"This belongs to the user with the number {number}. As that user, run: "
            f"podman logs {name}"
        )
        marker = f"container:{subject}"
        unit = c.unit_label or c.cgroup_unit
        near = c.kind == "died" and self.units.failed_near(number, unit, c.at, UNIT_NEAR_S)
        if unit and (c.unit_label or near):
            marker = f"unit:{unit} (user {number})"  # the unit and its container: one problem
        details: dict[str, object] = {"what_to_do": todo, "more": todo, "image": c.image}
        if c.kind == "died":
            details["exit_code"] = c.code
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=message,
            severity=Severity.MAJOR,
            ts=now,
            cause_marker=marker,
            details=details,
            baseline=at < self._began,
        )

    def _close_not_heard(
        self, open_: dict[str, tuple[int, str]], watched: frozenset[int], now: datetime
    ) -> None:
        """An incident from before this boot (or before the user logged in again) about a
        container that has not been heard of since."""
        if self.booted is None:
            return
        for key, (incident_id, subject) in open_.items():
            name, _, rest = subject.partition(" (container, user ")
            number = _number_of(subject)
            anew = self.units.login_at(number)
            began = max(self.booted, anew or self.booted)
            c = self._containers.get((number, name))
            if c is not None and c.last >= began.timestamp() * 1e6:
                continue
            if now - began < NOT_HEARD or (number in watched and number not in self._read):
                continue
            if self.store.get_incident(incident_id, now).opened_at >= began:
                continue  # the log may have been shortened
            since = "the computer started" if began == self.booted else "the user logged in again"
            self.close(incident_id, key, subject, f"nothing was heard of it since {since}")

    def _forget(self, open_: dict[str, tuple[int, str]]) -> None:
        """A user can write any name into the log: keep the newest, and what is broken."""
        by_user: dict[int, list[tuple[bool, int, tuple[int, str]]]] = {}
        for (number, name), c in self._containers.items():
            keep = f"{SOURCE}:{name} (container, user {number})" in open_
            by_user.setdefault(number, []).append((keep, c.last, (number, name)))
        for containers in by_user.values():
            for _, _, key in sorted(containers)[:-MOST_CONTAINERS]:
                del self._containers[key]


def _number_of(subject: str) -> int:
    number = subject.rpartition(" (container, user ")[2].rstrip(")")
    return int(number) if number.isdigit() else 0


def _code(text: str) -> int:
    """Podman before 5 leaves the exit code out when it is 0."""
    try:
        return int(text) if len(text) <= 5 else 0
    except ValueError:
        return 0
