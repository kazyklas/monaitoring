"""Containers (Podman and Docker): crashed, unhealthy, or restarting over and over.

A container that is merely stopped is not a problem: only one that was seen running and
then exited with an error (or was OOM-killed) counts as failed. That keeps one-shot jobs
that ended cleanly out of the alerts.

A stop through the engine is not a problem either, whatever the exit code. The engine is
asked who ended a container (`who_ended`), once per end. One that was stopped on purpose is
forgotten at once, and its open incident closes without "Recovered". Where nobody can say,
the restart policy decides (`always` and `unless-stopped` start a crashed one again), and a
killed one (137) is left alone.

Every engine of the list is watched by itself (`_EngineWatch`). An engine is watched too:
once it has answered, `ENGINE_FAILURES` failed checks in a row are one incident. While it is
down nothing is said about its containers. After such an outage, a container that was
running before and is not running now is reported. An engine that does not start again after
a boot is reported too, when containers ran in it before.

A restart of Docker can be over before the next check. It is recognised by two signs together:
Docker has nothing in its events about the end (`NO_TRACE`), and every container that runs now
was started after that end. One that is still off at the check after is reported like one that
did not come back after an outage.

A failing container counts as removed only when the engine it belongs to answers and does
not list it. So an engine that is away never makes its problems look solved.

An update tool removes a container and makes a new one: what that leaves behind is judged by
name (`container_names.py`). A container near its own memory limit is a problem of the same
subject (`container_memory.py`), so that a later kill is the same incident. An engine that
lists nothing after a boot or an outage, where two or more containers ran, is one incident.

What ran is remembered in the database (one `meta` row), so that a crash while monaitoring
was restarted is still seen. After the computer was started again, a remembered container
that is there but does not run `BOOT_WAIT_S` after the boot is reported as not come back.
The boot is told apart by the kernel's boot id and the time since by its uptime, never by
the clock.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import sqlite3
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import httpx

from .. import settle
from ..config import ContainersDetector as ContainerSettings
from ..containers import (
    NO_TRACE,
    PURPOSE,
    SELF,
    UNKNOWN,
    ContainerClient,
    ContainerInfo,
    Engines,
    Listing,
    as_dict,
    ended_without_asking,
    who_ended,
)
from ..models import MEMORY_MARKER, Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from . import container_memory, container_names
from .container_memory import MemoryLimits
from .container_names import Names

log = logging.getLogger(__name__)

SOURCE = "container"
CLEAN_EXIT = {0, 130, 143}  # exited normally, or ended by Ctrl+C or SIGTERM
# After a boot these exit codes say nothing: a shutdown ends containers with them.
SHUTDOWN_EXIT = {0, 130, 137, 143}
# These policies start a crashed container again: one that stays stopped was stopped by
# somebody, or cannot be started.
RESTARTING_POLICIES = ("always", "unless-stopped")
ASK_TRIES = 3  # checks in which the engine did not answer before it counts as unknown
STOPPED_NOTE = "stopped on purpose"
# How the messages about an end begin: an incident that says so has been judged already.
END_MESSAGES = ("container exited", "container was killed", "container could not be started")
STOPPED_STATES = {"exited", "dead"}
RUNNING_STATES = {"running", "paused"}
ENGINE_SOURCE = "container-engine"
ENGINE_FAILURES = 3
# An engine that answers and lists nothing, though containers ran in it.
EMPTY_SOURCE = "container-none"
EMPTY_AT_LEAST = 2
# Containers lost in one engine outage share one incident (and one push), not one each.
LOST_MARKER = "container-engine:lost"
LOST_MESSAGE = "container did not come back after the container engine was away"
RESTART_MESSAGE = "container did not come back after Docker was restarted"
BOOT_MARKER = "container-boot:lost"
BOOT_MESSAGE = "container did not come back after the computer was started again"
BOOT_WAIT_S = 300  # containers start one after the other
META = "containers"  # what ran, per engine
MAX_REMEMBERED = 500  # names of each engine in that row
FORGET_AFTER_MISSES = 2  # checks in a row without it: at a shutdown they are stopped first
WHY_CHARS = 200
# Each engine gets about this long per check for the details of its containers; the rest
# wait for the next check, so a slow engine cannot use up the time of the whole check.
INSPECT_BUDGET_S = 5.0
INSPECTS_AT_ONCE = 4
ALSO_NAMED = 5  # other containers named in the message of the first one
TITLE_CHARS = 200  # as `incident_title` cuts
PROXIES = ("caddy", "traefik")  # monaitoring can ask these which websites they serve


def _proxy(c: ContainerInfo) -> str:
    """Which proxy the container runs, if any. Compose calls it `shop-traefik-1`, so its
    Compose service and its image (`docker.io/library/traefik:v3`) count as well as its name."""
    image = c.image.rpartition("/")[2].partition("@")[0].partition(":")[0]
    names = (c.name, c.compose.partition("/")[2], image)
    return next((p for p in PROXIES if p in names), "")


def _boot_id() -> str:
    try:
        return (settle.PROC_DIR / "sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


def _uptime() -> float | None:
    try:
        return float((settle.PROC_DIR / "uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _listed(names: list[str]) -> str:
    more = len(names) - ALSO_NAMED
    return ", ".join(names[:ALSO_NAMED]) + (f" and {more} more" if more > 0 else "")


def _with_others(s: Signal, others: list[str]) -> Signal:
    """The message of the first lost container names the others: at its end, or before the
    reason when the title would cut it off."""
    also = f"(also {_listed(others)})"
    message = f"{s.message} {also}"
    if len(f"{s.subject}: {message}") > TITLE_CHARS:
        bases = (BOOT_MESSAGE, LOST_MESSAGE, RESTART_MESSAGE, container_names.NOT_STARTED)
        base = next((b for b in bases if s.message.startswith(b)), s.message)
        message = f"{base} {also}{s.message[len(base) :]}"
    return s.model_copy(update={"message": message})


def _moment(value: object) -> datetime | None:
    """A time of the engine; None when it gives none. Docker writes year 1 for "never"."""
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo and moment.year > 1 else None


def _names(value: object) -> list[str]:
    return [n for n in value if isinstance(n, str)] if isinstance(value, list) else []


@dataclass
class _End:
    """What is known about one end of a stopped container."""

    id: str
    finished: str = ""  # `FinishedAt`: tells one end from the next
    answer: str = ""  # who ended it; "" while that is not known
    since: int = 0  # the check that got the answer
    tries: int = 0
    oom: bool = False
    error: str = ""  # why it could not be started
    policy: str = ""
    looks: int = 0  # checks without the start of a running one (a restart of Docker)


class _EngineWatch:
    """What is known about one engine and its containers, by the names that are shown."""

    def __init__(self, parent: ContainerDetector, key: str) -> None:
        self.parent = parent
        self.key = key
        self.kind = ""
        self.running: set[str] = set()  # names seen running at the last check
        self.remembered: set[str] = set()  # ran, and not yet missed twice
        self.misses: dict[str, int] = {}
        # Should run and does not: "away", "boot" or "restart" (of Docker).
        self.lost: dict[str, str] = {}
        self.told: set[str] = set()  # of those, reported
        self.listed: set[str] = set()  # of those, seen in the list since (stopped)
        self.why: dict[str, str] = {}
        self.restarts: dict[str, deque[tuple[datetime, int]]] = {}
        self.failed = 0  # failed checks of the engine in a row
        self.warned = False  # one log line per outage
        self.down = False  # the engine incident was reported since the last good answer
        self.boot = ""  # the id of the boot in which it last answered
        self.this_boot = False  # remembered from this boot: it has to answer
        self.client: ContainerClient | None = None  # the one that answered last
        self.last: list[ContainerInfo] = []  # of the last good answer
        self.count: int | None = None
        self.seen = False  # it has answered, in this run or an earlier one
        self.failing: set[str] = set()  # its containers with an open incident
        self.also: dict[str, list[str]] = {}  # a lost container: the others lost with it
        self.fresh: set[str] = set()  # lost ones that this check reports for the first time
        self.checks = 0
        self.asked: dict[str, int] = {}  # name: the check that last asked for its details
        self.details: dict[str, dict[str, Any] | None] = {}  # None: it has none to give
        self.tried: set[str] = set()  # names whose details were asked for in this check
        self.ends: dict[str, _End] = {}  # of the stopped containers that were asked about
        self.waiting: set[str] = set()  # maybe off since a restart of Docker: not judged yet
        # The question who ended a container: the first of a check goes alone, so that an
        # engine that never answers costs one time limit, not one per container.
        self.first_question = asyncio.Lock()
        self.answering = False  # it answered the question in this check
        self.hung = False  # it did not, in this check
        self.hung_checks = 0  # checks in a row in which it did not
        self.by_name = Names(self)
        self.empty: list[str] = []  # ran before; the engine lists nothing now
        self.away = False  # it did not answer, and has not listed a container since

    @property
    def names(self) -> set[str]:
        return {c.name for c in self.last}

    def saved(self) -> dict[str, Any]:
        names = self.remembered | set(self.lost)
        engines = self.parent.engines
        renamed = engines.renamed(self.key)
        names |= set(self.by_name.records) | set(self.empty)
        renamed |= {n: r for n in names if (r := engines.real_name(self.key, n)) != n}
        return {
            "id": self.boot,
            "kind": self.kind,
            "running": sorted(self.remembered - set(self.lost)),
            # An older version knows nothing of "restarted": for it, these were lost too.
            "away": sorted(n for n, why in self.lost.items() if why != "boot"),
            "restarted": sorted(n for n, why in self.lost.items() if why == "restart"),
            "boot": sorted(n for n, why in self.lost.items() if why == "boot"),
            "told": sorted(self.told),
            "listed": sorted(self.listed),
            "renamed": renamed,
            "failing": sorted(self.failing),
            "also": {name: others for name, others in self.also.items() if name in self.lost},
            "down": self.down,
            "known": self.by_name.saved(),
            "empty": self.empty,
        }

    def load(self, data: dict[str, Any], boot_now: str) -> None:
        self.boot = str(data.get("id") or "")
        same_boot = not (self.boot and boot_now and self.boot != boot_now)
        self.kind = str(data.get("kind") or "")
        running, away, boot = (_names(data.get(k)) for k in ("running", "away", "boot"))
        self.seen = True
        self.failing = set(_names(data.get("failing")))
        self.down = data.get("down") is True
        if same_boot:
            self.this_boot = True
            self.running = set(running)
            self.remembered = set(running)
            self.lost = dict.fromkeys(away, "away") | dict.fromkeys(boot, "boot")
            self.lost |= {n: "restart" for n in _names(data.get("restarted")) if n in self.lost}
            self.told = set(_names(data.get("told"))) & set(self.lost)
            self.listed = set(_names(data.get("listed"))) & set(self.lost)
            also = data.get("also")
            also = also if isinstance(also, dict) else {}
            self.also = {str(n): _names(v) for n, v in also.items() if n in self.lost}
        else:
            self.lost = dict.fromkeys(running + away + boot, "boot")
        self.by_name.load(data.get("known"))
        self.empty = _names(data.get("empty"))
        renamed = data.get("renamed")
        renamed = renamed if isinstance(renamed, dict) else {}
        names = set(running + away + boot) | set(map(str, renamed)) | self.failing
        names |= set(self.by_name.records) | set(self.empty)
        self.parent.engines.restore(self.key, self.kind, {n: str(renamed.get(n, n)) for n in names})

    # -- the engine ------------------------------------------------------------------------

    def is_open(self, labels: tuple[str, ...]) -> bool:
        return any(
            subject in labels
            for _i, _k, subject in self.parent.store.active_failing_keys(f"{ENGINE_SOURCE}:")
        )

    def _down_signal(self, message: str, reason: str, now: datetime) -> Signal:
        self.down = True
        # Two engines without containers may be one that cannot be recognised as one.
        empty = self.count == 0
        return Signal(
            source=ENGINE_SOURCE,
            subject=self.key,
            status=SignalStatus.FAILING,
            message=message,
            severity=Severity.CRITICAL,
            ts=now,
            cause_marker=f"{ENGINE_SOURCE}:empty:{self.kind}" if empty else None,
            details={"error": reason},
        )

    def engine_failed(self, listing: Listing, now: datetime) -> list[Signal]:
        self.failed += 1
        self.by_name.engine_away()
        where, reason = self.key, listing.reason or "answer not understood"
        if not self.warned:
            log.warning("containers: %s does not answer (%s)", where, reason)
            self.warned = True
        is_open = self.is_open(listing.labels)
        if self.failed < ENGINE_FAILURES:
            return []
        if not (listing.answered or is_open or self.remembered or self.lost):
            # Never seen working: a left-over socket file is no reason for an alert.
            self.failed = 0
            return []
        kind = listing.kind or self.kind or "container engine"
        return [self._down_signal(f"{kind} does not answer ({reason})", reason, now)]

    @property
    def not_started(self) -> bool:
        """Containers ran in it before the computer was started again, and it has not
        answered since."""
        return not self.this_boot and "boot" in self.lost.values()

    def engine_not_started(self, now: datetime) -> list[Signal]:
        uptime = _uptime()
        if uptime is not None and uptime < BOOT_WAIT_S:
            return []
        self.failed += 1
        self.by_name.engine_away()
        if self.failed < ENGINE_FAILURES:
            return []
        ran = sorted(n for n, why in self.lost.items() if why == "boot")
        said = "1 container ran" if len(ran) == 1 else f"{len(ran)} containers ran"
        message = (
            f"{self.kind or 'The container engine'} did not start again after the computer "
            f"was started: {said} there ({_listed(ran)}); start it, or press Resolve if you "
            "removed it"
        )
        return [self._down_signal(message, "did not start", now)]

    def engine_ok(self, listing: Listing, now: datetime) -> list[Signal]:
        """`ok` for this engine, also for a subject left open under another of its sockets,
        or under one that the config does not name any more."""
        configured = self.parent.engines.labels()
        subjects = {
            s
            for _i, _k, s in self.parent.store.active_failing_keys(f"{ENGINE_SOURCE}:")
            if s in listing.labels or s not in configured
        }
        return [
            Signal(
                source=ENGINE_SOURCE,
                subject=subject,
                status=SignalStatus.OK,
                message="container engine answers",
                ts=now,
            )
            for subject in sorted(subjects | {self.key})
        ]

    # -- the containers ----------------------------------------------------------------------

    def _lose(self, names: set[str], why: str) -> None:
        for name in names:
            self.lost.setdefault(name, why)

    def _drop(self, name: str) -> None:
        self.lost.pop(name, None)
        self.also.pop(name, None)
        self.told.discard(name)
        self.listed.discard(name)
        self.why.pop(name, None)

    def _listed_none(
        self, found: bool, settling: bool, booted: bool, now: datetime
    ) -> tuple[list[Signal], bool]:
        """What an empty list means, and whether it is still too early to say. A disk with the
        engine's folder that is not mounted leaves it with no container at all."""
        key = f"{EMPTY_SOURCE}:{self.key}"
        open_ones = self.parent.store.active_failing_keys(key)
        if found:
            self.away = False
            # They are waited for as after a boot: what is there and does not run is told.
            self._lose(set(self.empty), "boot")
            self.empty = []
            ok = Signal(
                source=EMPTY_SOURCE,
                subject=self.key,
                status=SignalStatus.OK,
                message="containers are listed again",
                ts=now,
            )
            return [ok] if open_ones else [], False
        self.away = self.away or settling
        if self.empty:
            if not open_ones:  # Resolve: they are wanted to be gone
                for name in self.empty:
                    self.by_name.records.pop(name, None)
                    self.remembered.discard(name)
                self.empty = []
            return [], False
        if self.away and not settling:
            self._lose(self.remembered, "away")
        ran = sorted(n for n in self.lost if n in self.by_name.records)
        if len(ran) < EMPTY_AT_LEAST:
            return [], False
        if settling or not booted:
            return [], True
        self.empty = ran
        for name in ran:
            self._drop(name)
            self.remembered.discard(name)
        kind = self.kind or "The container engine"
        message = f"{kind} lists none of the {len(ran)} containers that ran before ({_listed(ran)})"
        folder = "/var/lib/containers" if self.kind == "Podman" else "/var/lib/docker"
        more = (
            f"Check that the disk with its folder ({folder}) is mounted. Press Resolve if you "
            "removed them on purpose."
        )
        said = Signal(
            source=EMPTY_SOURCE,
            subject=self.key,
            status=SignalStatus.FAILING,
            message=message,
            title=message,
            ts=now,
            details={"more": more},
        )
        return [said], False

    def _update_lost(
        self,
        failing: list[tuple[int, str, str]],
        up: set[str],
        here: set[str],
        settling: bool,
        hollow: bool,
    ) -> None:
        """Keep track of the containers that should run and do not."""
        failing_names = set()
        for incident_id, key, name in failing:
            failing_names.add(name)
            # Reported by an earlier version, which saved nothing and watched only the first
            # engine: it must not read as recovered.
            if (
                (name in here or self.parent.engines.may_be_of(self.key, name))
                and not self.parent.ignored(self.key, name)
                and (said := self.parent.store.last_message(incident_id, key)).startswith(
                    (LOST_MESSAGE, RESTART_MESSAGE)
                )
            ):
                self.lost.setdefault(name, "away" if said.startswith(LOST_MESSAGE) else "restart")
                self.told.add(name)
        for name, why in list(self.lost.items()):
            if (
                name in up
                # Resolved by hand, or stopped and then removed: somebody has dealt with it.
                or (name in self.told and name not in failing_names)
                or (name in self.listed and name not in here)
                # Not there after a boot: temporary, or a unit makes it and is watched.
                or (why == "boot" and name not in here and not settling and not hollow)
            ):
                # Dealt with: it is not told a second time as gone.
                if name in self.told and name not in here:
                    self.by_name.records.pop(name, None)
                self._drop(name)

    async def check(
        self, listing: Listing, published: list[ContainerInfo], now: datetime
    ) -> list[Signal]:
        parent = self.parent
        found = listing.containers
        assert found is not None
        self.kind = listing.kind or self.kind
        self.client = listing.client
        self.boot, self.this_boot = parent.boot, True
        self.last = published
        self.seen = True
        self.fresh = set()
        # The first answer after a failure may come before the engine restarted everything.
        settling, self.failed, self.warned = self.failed > 0, 0, False
        if self.down:
            self.down = False
            self._lose(self.running, "away")
        containers = [c for c in found if not parent.ignored(self.key, c.name)]
        self.count = len(containers)
        window = timedelta(seconds=parent.cfg.restart_window_s)
        signals = self.engine_ok(listing, now)
        seen: set[str] = set()
        running_now: set[str] = set()
        failing = parent.store.active_failing_keys(f"{SOURCE}:")
        failing_keys = {k for _i, k, _s in failing}
        uptime = _uptime()
        booted = uptime is None or uptime >= BOOT_WAIT_S
        said, hollow = self._listed_none(bool(found), settling, booted, now)
        signals += said
        self._update_lost(
            failing,
            {c.name for c in containers if c.state in RUNNING_STATES},
            {c.name for c in containers},
            settling,
            hollow,
        )
        stopped = {c.name for c in containers if c.state in STOPPED_STATES}
        for c in containers:
            if c.name not in stopped:  # it runs again: its next end is another one
                self.ends.pop(c.name, None)
                parent.engines.drop_end(c.id)
        for gone in set(self.ends) - stopped:
            del self.ends[gone]
        # An update between two checks: the new version ran, so how it ended matters.
        self.running |= self.by_name.ended_unseen([c for c in containers if c.name in stopped])
        await self._ask(containers, published, failing_keys, booted and not settling)
        self._judge_restart(containers, published)
        signals += await self.by_name.check(
            containers,
            now,
            set(self.lost) | set(self.empty),
            failing_keys,
            booted and not settling and not hollow,
        )
        unknown: set[str] = set()  # not asked in this check: nothing changes for them
        on_purpose: set[str] = set()
        problem: str | None
        details: dict[str, object]
        for c in containers:
            seen.add(c.name)
            if c.name in self.by_name.held:
                continue
            marker = f"container:{c.name}"
            why = self.lost.get(c.name)
            if why and c.state != "restarting":
                if settling or (why == "boot" and c.name not in self.told and not booted):
                    continue
                if self._gives_reason(why) and not (c.name in self.why or c.name in self.tried):
                    continue  # its details come with a later check, and with them the reason
                severity = Severity.MAJOR
                details = {"exit_code": c.exit_code}
                problem = self._not_back(c, why)
                marker = BOOT_MARKER if why == "boot" else LOST_MARKER
                if c.name not in self.told:
                    self.fresh.add(c.name)
                self.told.add(c.name)
                self.listed.add(c.name)
            else:
                if c.name in self.waiting or not self._known_enough(c, failing_keys):
                    unknown.add(c.name)
                    if c.state == "running" or c.name in self.running:
                        running_now.add(c.name)
                    continue
                outcome = ""
                if c.name in self.ends and self._concerns(c.name, failing_keys):
                    outcome = self._outcome(c, failing_keys)
                if outcome == "purpose":
                    on_purpose.add(c.name)
                    continue
                if outcome == "silent":
                    continue
                if outcome == "wait":
                    unknown.add(c.name)
                    if c.name in self.running:
                        running_now.add(c.name)
                    continue
                problem, severity, details = self._problem(c, now, window, outcome == "bad")
                if not problem and c.state == "running":
                    if problem := self._near_limit(c, failing_keys):
                        severity, marker = Severity.MINOR, f"{MEMORY_MARKER}{c.name}"
                        real = parent.engines.real_name(self.key, c.name)
                        details = {"more": container_memory.advice(self.kind, real)}
            if c.state == "running":
                running_now.add(c.name)
            if problem:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=c.name,
                        status=SignalStatus.FAILING,
                        message=problem,
                        severity=severity,
                        ts=now,
                        cause_marker=marker,
                        details=details | {"image": c.image, "status": c.status},
                    )
                )
            elif c.name not in self.lost and (
                c.state == "running"
                # One that was only made has not recovered from anything.
                or (c.state != "created" and f"{SOURCE}:{c.name}" in failing_keys)
            ):
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=c.name,
                        status=SignalStatus.OK,
                        message=f"container {c.state}",
                        ts=now,
                    )
                )
        self.running = running_now
        self._stopped_on_purpose(on_purpose, failing_keys)
        up = {c.name for c in containers if c.state in RUNNING_STATES}
        self._remember(up, unknown, settling)
        for gone in set(self.restarts) - seen:
            self.restarts.pop(gone, None)
        for gone in set(self.asked) - seen:
            del self.asked[gone]
        # Gone from the list since the outage: it did not come back either.
        for name, why in sorted(self.lost.items()) if not (settling or hollow) else []:
            if why == "boot" or name in seen:
                continue
            if name not in self.told:
                self.fresh.add(name)
            self.told.add(name)
            signals.append(
                Signal(
                    source=SOURCE,
                    subject=name,
                    status=SignalStatus.FAILING,
                    message=LOST_MESSAGE if why == "away" else RESTART_MESSAGE,
                    ts=now,
                    cause_marker=LOST_MARKER,
                )
            )
        return signals

    def _stopped_on_purpose(self, names: set[str], failing: set[str]) -> None:
        """Forgotten at once, so that a `docker stop` before a reboot is no container that did
        not come back. An open incident ends without "Recovered"."""
        for name in names:
            self.remembered.discard(name)
            self.misses.pop(name, None)
            self.restarts.pop(name, None)  # a later crash loop is counted from the start
        if closing := {n for n in names if f"{SOURCE}:{n}" in failing}:
            self.parent.close(closing, STOPPED_NOTE)

    def _concerns(self, name: str, failing: set[str]) -> bool:
        """Whether the end of this stopped container matters: it ran, or has an incident."""
        return name in self.running or name in self.remembered or f"{SOURCE}:{name}" in failing

    def _remember(self, up: set[str], unknown: set[str], settling: bool) -> None:
        for name in up:
            self.misses.pop(name, None)
        if not settling:
            for name in self.remembered - up - unknown:
                self.misses[name] = self.misses.get(name, 0) + 1
                if self.misses[name] >= FORGET_AFTER_MISSES:
                    self.remembered.discard(name)
                    del self.misses[name]
        self.remembered |= up

    def _needs_details(self, c: ContainerInfo, failing: set[str], report: bool) -> bool:
        if why := self.lost.get(c.name):
            if c.state != "restarting":
                ready = report or why != "boot"
                return ready and self._gives_reason(why) and c.name not in self.why
        if c.state in STOPPED_STATES:
            return self._concerns(c.name, failing)
        return c.state in ("running", "restarting") and not c.unhealthy

    async def _ask(
        self,
        found: list[ContainerInfo],
        everything: list[ContainerInfo],
        failing: set[str],
        report: bool,
    ) -> None:
        """The details of the containers that need them, for about `INSPECT_BUDGET_S`:
        first those that fail or have stopped, then the others in turn."""
        self.checks += 1
        self.details, self.tried = {}, set()
        self.answering = self.hung = False
        due = [
            c
            for c in found
            if self._needs_details(c, failing, report) or self.by_name.wants_details(c)
        ]
        due.sort(
            key=lambda c: (
                not (f"{SOURCE}:{c.name}" in failing or c.state != "running"),
                self.asked.get(c.name, 0),
            )
        )
        deadline = time.monotonic() + INSPECT_BUDGET_S

        async def ask_all(wanted: list[ContainerInfo]) -> None:
            queue = iter(wanted)

            async def worker() -> None:
                for c in queue:  # shared: each container is taken by one worker
                    await self._inspect(c.name)
                    if c.name in self.lost:  # its own rules: it should run
                        pass
                    elif c.state in STOPPED_STATES and self._concerns(c.name, failing):
                        await self._who_ended(c)
                    if time.monotonic() >= deadline:
                        break

            await asyncio.gather(*(worker() for _ in range(INSPECTS_AT_ONCE)))

        await ask_all(due)
        # Whether Docker was restarted shows in the start of everything that runs, also of
        # those that are not watched or are not asked about otherwise.
        if any(self._maybe_restart(c) for c in found) and time.monotonic() < deadline:
            running = [c for c in everything if c.state in RUNNING_STATES]
            await ask_all([c for c in running if c.name not in self.tried])

    def _maybe_restart(self, c: ContainerInfo) -> bool:
        """A stopped one that ran, that Docker has nothing about, and that Docker would not
        start again. A memory kill or a failed start is not among them: `SELF`."""
        end = self.ends.get(c.name)
        return (
            end is not None
            and end.answer == NO_TRACE
            and end.policy not in RESTARTING_POLICIES
            and c.state in STOPPED_STATES
            and c.name not in self.lost
            and (c.name in self.running or c.name in self.remembered)
        )

    def _starts(self, everything: list[ContainerInfo]) -> tuple[datetime | None, bool]:
        """The oldest start among the containers that run, and whether all are known."""
        starts = [
            _moment(as_dict((self.details.get(c.name) or {}).get("State")).get("StartedAt"))
            for c in everything
            if c.state in RUNNING_STATES
        ]
        return min((s for s in starts if s), default=None), None not in starts

    def _judge_restart(self, found: list[ContainerInfo], everything: list[ContainerInfo]) -> None:
        """Those that stay off since a restart of Docker become lost, at the earliest at the
        check after the one that saw them off: something else may still start them."""
        self.waiting = set()
        oldest, all_known = self._starts(everything)
        for c in found:
            if not self._maybe_restart(c):
                continue
            end = self.ends[c.name]
            finished = _moment(end.finished)
            # One that ran through this end shows that there was no restart.
            restart = finished is not None and (oldest is None or oldest > finished)
            if restart and not all_known:
                end.looks += 1
                if end.looks < ASK_TRIES:
                    self.waiting.add(c.name)
                    continue
                restart = False
            if not restart:
                end.answer = UNKNOWN  # judged once: a later restart of another changes nothing
            elif end.since >= self.checks:
                self.waiting.add(c.name)
            else:
                self.lost[c.name] = "restart"

    async def _inspect(self, name: str) -> None:
        if self.client is None:
            return
        self.asked[name] = self.checks
        self.tried.add(name)
        try:
            async with asyncio.timeout(INSPECT_BUDGET_S):
                real = self.parent.engines.real_name(self.key, name)
                self.details[name] = await self.client.inspect(real)
        except (TimeoutError, httpx.TransportError):
            pass  # no answer: the same as not asked
        except (httpx.HTTPError, ValueError):
            self.details[name] = None

    async def _who_ended(self, c: ContainerInfo) -> None:
        """Ask who ended a container, once per end. A question that was not answered is
        asked again at the next check, `ASK_TRIES` times."""
        if self.client is None:
            return
        end = self.ends.get(c.name)
        if end is None:
            end = self.ends[c.name] = _End(c.id)
        answered = c.name in self.details
        info = self.details.get(c.name) or {}
        state = as_dict(info.get("State"))
        finished = str(state.get("FinishedAt") or "")
        if end.id != c.id or (end.answer and info and finished != end.finished):
            # It ran in between, unseen. The wait is for the engine's own restart, so it
            # is allowed once: one that waited already does not wait again.
            end = self.ends[c.name] = _End(c.id, since=end.since)
        if end.answer:
            return
        if info:
            end.finished = finished
            end.oom = bool(state.get("OOMKilled"))
            end.error = self._error(state)
            policy = as_dict(as_dict(info.get("HostConfig")).get("RestartPolicy")).get("Name")
            end.policy = str(policy or "")
        answer: str | None = None
        if answered:
            # `UNKNOWN` also for details that the engine will not give.
            answer = ended_without_asking(self.client, info) if info else UNKNOWN
            if answer is None:
                answer = await self._ask_engine(self.client, c, info)
        if answer is None:
            end.tries += 1
            # An engine that stayed silent for this long is not waited for, one by one.
            if end.tries < ASK_TRIES and self.hung_checks < ASK_TRIES:
                return
            answer = UNKNOWN
        end.answer, end.since = answer, end.since or self.checks
        if answer not in (UNKNOWN, NO_TRACE):
            self.parent.engines.keep_end(c.id, end.finished, answer)

    async def _ask_engine(
        self, client: ContainerClient, c: ContainerInfo, info: dict[str, Any]
    ) -> str | None:
        """None: not answered. After one time limit no other container asks in this check."""
        if not self.answering:
            async with self.first_question:
                if not (self.answering or self.hung):
                    return await self._question(client, c, info)
        return None if self.hung else await self._question(client, c, info)

    async def _question(
        self, client: ContainerClient, c: ContainerInfo, info: dict[str, Any]
    ) -> str | None:
        try:
            answer = await who_ended(client, c.id, info)
        except (TimeoutError, httpx.TransportError):
            if not self.hung:
                self.hung = True
                self.hung_checks += 1
            return None
        except httpx.HTTPError:  # an error of the engine, about this one
            answer = None
        self.answering, self.hung_checks = True, 0
        return answer

    def _near_limit(self, c: ContainerInfo, failing: set[str]) -> str:
        key = f"{SOURCE}:{c.name}"
        told = ""
        open_ones = self.parent.store.active_failing_keys(key) if key in failing else []
        for incident_id, found, _s in open_ones:
            if found == key:
                said = self.parent.store.last_message(incident_id, key)
                told = said if said.startswith(container_memory.SAID) else ""
        if told and not self.parent.cfg.memory_limit_percent:
            self.parent.close({c.name}, "the memory limit is not watched any more")
            return ""
        return self.parent.memory.problem(c, told, key in failing)

    def _is_failing(self, name: str) -> bool:
        key = f"{SOURCE}:{name}"
        return any(k == key for _i, k, _s in self.parent.store.active_failing_keys(key))

    def _outcome(self, c: ContainerInfo, failing: set[str]) -> str:
        """What a stopped container that was asked about means: "purpose", "silent" (say
        nothing), "wait" (say nothing yet), "bad" or "fine"."""
        end = self.ends[c.name]
        key = f"{SOURCE}:{c.name}"
        bad = bool(end.oom or end.error) or (
            c.exit_code is not None and c.exit_code not in CLEAN_EXIT
        )
        # An incident that already says how it ended: only a stop that is proven ends it.
        told = (
            bad
            and key in failing
            and any(
                self.parent.store.last_message(i, k).startswith(END_MESSAGES)
                for i, k, _s in self.parent.store.active_failing_keys(key)
                if k == key
            )
        )
        answer = UNKNOWN if end.answer == NO_TRACE else end.answer
        if told and answer == UNKNOWN:
            answer = SELF
        if answer == PURPOSE:
            return "purpose"
        if not told and end.policy in RESTARTING_POLICIES:
            if end.since >= self.checks:
                return "wait"  # the engine may be about to start it again
            if answer == UNKNOWN:
                return "purpose"  # it stayed stopped, so somebody stopped it
        if answer == UNKNOWN and c.exit_code == 137 and not end.oom:
            return "silent"  # killed, by whom nobody can say; no memory is checked apart
        return "bad" if bad else "fine"

    def _known_enough(self, c: ContainerInfo, failing: set[str]) -> bool:
        """Whether this check can say something about the container."""
        if not self._needs_details(c, failing, False):
            return True
        if c.state in STOPPED_STATES:
            end = self.ends.get(c.name)
            return end is not None and bool(end.answer)
        return c.name in self.details

    def _gives_reason(self, lost: str) -> bool:
        """Podman has no daemon whose restart or outage stops containers."""
        return lost == "boot" or self.kind == "Docker"

    def _not_back(self, c: ContainerInfo, lost: str) -> str:
        """The message for a container that did not come back, with the reason when the
        engine knows one. The same text at every check."""
        said = {"boot": BOOT_MESSAGE, "away": LOST_MESSAGE, "restart": RESTART_MESSAGE}[lost]
        if not self._gives_reason(lost):
            return said
        if (why := self.why.get(c.name)) is None:
            info = self.details.get(c.name)
            if info is None:
                return said  # asked again at the next check
            why = self.why[c.name] = self._reason(c, info, lost == "boot")
        return f"{said}: {why}" if why else said

    def _error(self, state: dict[str, Any]) -> str:
        """Why the engine could not start it, as it may be shown."""
        error = str(state.get("Error") or "").strip()
        return one_line(self.parent.redact(error), WHY_CHARS) if error else ""

    def _reason(self, c: ContainerInfo, info: dict[str, Any], boot: bool) -> str:
        state = as_dict(info.get("State"))
        if error := self._error(state):
            return error
        if state.get("OOMKilled"):
            return f"it was killed {container_memory.OUT_OF_MEMORY}"
        policy = as_dict(as_dict(info.get("HostConfig")).get("RestartPolicy")).get("Name")
        if not boot:
            # Docker stopped it, so the exit code says nothing about why it is off.
            if policy in ("", "no"):
                return (
                    "it has no restart policy, so Docker does not start it again "
                    "(set one, such as unless-stopped)"
                )
            if policy == "on-failure" and c.exit_code == 0:
                return (
                    "its restart policy on-failure does not start it again after a clean end "
                    "(set unless-stopped instead)"
                )
            return ""
        if c.exit_code is not None and c.exit_code not in SHUTDOWN_EXIT:
            return f"exited with code {c.exit_code}"
        if self.kind == "Podman":
            # podman-restart.service starts only these, and nothing else does.
            if policy not in ("always", "unless-stopped"):
                said = (
                    "has no restart policy" if policy in ("", "no") else f"has the policy {policy}"
                )
                return (
                    f"it {said} (set `--restart=always` and enable podman-restart.service, "
                    "or use a Quadlet unit)"
                )
            return (
                "Podman starts containers after a boot only when podman-restart.service is "
                "enabled (enable it with systemctl)"
            )
        if policy in ("", "no"):
            return (
                "it has no restart policy, so nothing starts it after a boot "
                "(set one, such as unless-stopped)"
            )
        return ""

    def _problem(
        self, c: ContainerInfo, now: datetime, window: timedelta, ended_badly: bool
    ) -> tuple[str | None, Severity, dict[str, object]]:
        cfg = self.parent.cfg
        if c.state in STOPPED_STATES:
            end = self.ends.get(c.name)
            if end is None or not ended_badly:
                return None, Severity.MAJOR, {}
            if not (c.name in self.running or self._is_failing(c.name)):
                return None, Severity.MAJOR, {}
            if end.oom:
                problem = f"container was killed {container_memory.OUT_OF_MEMORY}"
            elif end.error:
                problem = f"container could not be started: {end.error}"
            else:
                problem = f"container exited with code {c.exit_code}"
            return problem, Severity.MAJOR, {"exit_code": c.exit_code}
        if c.unhealthy:
            return "container is unhealthy", Severity.MAJOR, {}
        if c.state in ("running", "restarting"):
            info = self.details.get(c.name)
            try:
                count = None if info is None else int(info.get("RestartCount") or 0)
            except (TypeError, ValueError):
                count = None
            if count is not None:
                history = self.restarts.setdefault(c.name, deque())
                history.append((now, count))
                while history and now - history[0][0] > window:
                    history.popleft()
                delta = count - history[0][1]
                if delta >= cfg.restarts_to_open:
                    minutes = cfg.restart_window_s // 60
                    return (
                        f"container restarted {delta} times in {minutes} min",
                        Severity.MAJOR,
                        {"restarts_in_window": delta},
                    )
        return None, Severity.MAJOR, {}


class ContainerDetector:
    name = "containers"
    sources = (f"{SOURCE}:", f"{ENGINE_SOURCE}:", f"{EMPTY_SOURCE}:")

    def __init__(
        self,
        cfg: ContainerSettings,
        engines: Engines,
        store: Store,
        listed: Callable[[list[ContainerInfo]], None] | None = None,
        redact: Callable[[str], str] = lambda text: text,
        close: Callable[[set[str], str], None] = lambda names, note: None,
    ) -> None:
        self.close = close  # ends the incidents of these containers without "Recovered"
        self.listed = listed  # gets the whole list after every good answer (topology.py)
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.engines = engines
        self.store = store
        self.redact = redact
        self.watched: int | None = None  # containers of the last good answer, without ignored
        self._checked = False  # one check is done
        self.published = 0  # of those, running ones with a published port
        self.proxies: set[str] = set()  # reverse proxies that run as a container
        self.per_engine: list[tuple[str, int]] = []  # (kind, containers) of those that answer
        self._watches: dict[str, _EngineWatch] = {}
        self.boot = _boot_id()
        self.memory = MemoryLimits(cfg.memory_limit_percent)
        self._saved = ""
        self._save_failed = False
        self._load()

    def ignored(self, key: str, name: str) -> bool:
        names = {name, self.engines.real_name(key, name)}
        return any(fnmatch.fnmatchcase(n, p) for p in self.cfg.ignore for n in names)

    def _watch(self, key: str) -> _EngineWatch:
        if key not in self._watches:
            self._watches[key] = _EngineWatch(self, key)
        return self._watches[key]

    def _adopt(self, listing: Listing) -> None:
        """An entry that turned out to lead to the same engine hands over what it knows."""
        for label in listing.labels[1:]:
            if (old := self._watches.pop(label, None)) is not None:
                watch = self._watch(listing.key)
                watch.running |= old.running
                watch.remembered |= old.remembered
                watch.lost = old.lost | watch.lost
                watch.told |= old.told
                watch.listed |= old.listed
                watch.failing |= old.failing
                watch.seen |= old.seen
                watch.by_name.records = old.by_name.records | watch.by_name.records

    def ids(self) -> frozenset[str] | None:
        """The ids of all containers that the engines list (last good answers). None before
        the first check."""
        if not self._checked:
            return None
        return frozenset(c.id for watch in self._watches.values() for c in watch.last)

    def forget(self, key: str) -> None:
        """An engine that was removed and resolved: it and its containers are not watched."""
        if (watch := self._watches.pop(key, None)) is not None:
            names = watch.failing | watch.names | set(watch.lost) | {key}
            names |= set(watch.by_name.records)
            self.close(names, "its engine was removed")
        self.engines.forget(key)

    def _gone_for_good(self, watch: _EngineWatch) -> bool:
        """Its incident was resolved by hand, and the socket is really not there."""
        return (
            watch.down
            and self.engines.missing(watch.key)
            and not watch.is_open((watch.key,))
            and self.store.last_state_of(f"{ENGINE_SOURCE}:{watch.key}") == "resolved"
        )

    def _load(self) -> None:
        try:
            raw = self.store.meta(META)
            data = json.loads(raw) if raw else {}
            open_engines = {s for _i, _k, s in self.store.active_failing_keys(f"{ENGINE_SOURCE}:")}
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("containers: what ran before could not be read")
            return
        except (ValueError, RecursionError):
            log.warning("containers: what ran before is not readable; starting anew")
            return
        engines = data.get("engines") if isinstance(data, dict) else None
        if not isinstance(engines, dict):
            return
        self.memory.reported = dict.fromkeys(_names(data.get("memory")))
        configured = self.engines.labels()
        for key, saved in engines.items():
            # An entry that left the config is not waited for.
            if isinstance(saved, dict) and key in configured:
                watch = self._watch(str(key))
                watch.load(saved, self.boot)
                if key in open_engines:
                    # Still the same outage: the engine may need a moment once it is back.
                    watch.down, watch.failed = True, 1

    def handed_over(self) -> None:
        """Save what ran, after the engine has taken the signals: what counts as reported
        was then really reported. Written only when it changed."""
        engines: dict[str, Any] = {}
        try:
            failing = {n for _i, _k, n in self.store.active_failing_keys(f"{SOURCE}:")}
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # saved after a later check
        for key, watch in self._watches.items():
            if not watch.seen:
                continue  # a left-over socket file that never answered
            names = watch.names | set(watch.lost) | set(watch.by_name.records)
            watch.failing = (watch.failing | names) & failing
            saved = watch.saved()
            room = MAX_REMEMBERED
            for field in ("boot", "away", "running"):
                saved[field] = saved[field][:room]
                room -= len(saved[field])
            saved["failing"] = saved["failing"][:MAX_REMEMBERED]
            engines[key] = saved
        data = {"engines": engines, "memory": list(self.memory.reported)}
        text = json.dumps(data, sort_keys=True)
        if text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            if not self._save_failed:
                log.warning("containers: what runs could not be saved; trying again")
            self._save_failed = True
            return
        self._saved, self._save_failed = text, False

    async def check(self) -> list[Signal]:
        if not self.engines.available and not self._watches:
            self._checked = True
            return []  # a host without a container engine is normal
        now = utcnow()
        listings = await self.engines.listings(consume=True)
        for listing in listings:
            self._adopt(listing)
        asked = {x.key: x for x in listings}
        for key, watch in list(self._watches.items()):
            before = asked.get(key)
            if (before is None or before.containers is None) and self._gone_for_good(watch):
                log.info("containers: %s is gone and was resolved; no longer watched", key)
                self.forget(key)
                asked.pop(key, None)
        answered = [x for x in asked.values() if x.containers is not None]
        published = await asyncio.gather(
            *(x.client.with_published_ports(x.containers or []) for x in answered)
        )
        if self.listed is not None and answered:
            # The whole list: an engine that is down keeps what it had.
            up_keys = {x.key for x in answered}
            kept = [c for key, w in self._watches.items() if key not in up_keys for c in w.last]
            self.listed([c for part in published for c in part] + kept)
        signals: list[Signal] = []
        for key in dict.fromkeys([*asked, *self._watches]):
            watch = self._watch(key)
            said = asked.get(key)
            if said is not None and (said.containers is not None or said.waiting):
                continue  # it answered, or its time limit is not over yet
            if watch.not_started:
                signals += watch.engine_not_started(now)
            elif said is not None:
                signals += watch.engine_failed(said, now)
        watches = [self._watch(x.key) for x in answered]
        # One look at the control groups for all engines.
        await self.memory.look([c for part in published for c in part if c.state == "running"])
        for found in await asyncio.gather(
            *(
                w.check(x, part, now)
                for w, x, part in zip(watches, answered, published, strict=True)
            )
        ):
            signals += found
        signals = self._name_the_lost(signals, watches)
        if answered:
            self.watched = sum(w.count or 0 for w in watches)
            self.per_engine = [(w.kind, w.count or 0) for w in watches]
            running = [
                c
                for w in watches
                for c in w.last
                if c.state == "running" and not self.ignored(w.key, c.name)
            ]
            self.published = sum(1 for c in running if c.ports)
            self.proxies = {p for c in running if (p := _proxy(c))}
            signals += self._removed(watches, now)
        self._checked = True
        return signals

    def _name_the_lost(self, signals: list[Signal], watches: list[_EngineWatch]) -> list[Signal]:
        """The first of the containers that are reported as lost now names the others: a
        summary or a title shows only one."""
        owners = {name: w for w in watches for name in [*w.lost, *w.fresh]}
        together = {
            marker
            for s in signals
            if (marker := s.cause_marker or "").startswith("container-update:")
        }
        for marker in (BOOT_MARKER, LOST_MARKER, *sorted(together)):
            new = [
                s.subject
                for s in signals
                if s.cause_marker == marker
                and (w := owners.get(s.subject)) is not None
                and s.subject in w.fresh
            ]
            if len(new) > 1:
                owners[new[0]].also[new[0]] = new[1:]
        return [
            _with_others(s, others)
            if (s.cause_marker in (BOOT_MARKER, LOST_MARKER) or s.cause_marker in together)
            and (w := owners.get(s.subject)) is not None
            and (others := w.also.get(s.subject))
            else s
            for s in signals
        ]

    def _removed(self, answered: list[_EngineWatch], now: datetime) -> list[Signal]:
        """A failing container is gone when the engine that it belongs to answers and does
        not list it. When nobody knows which engine that was, all must have answered."""
        listed: set[str] = set()
        for watch in answered:
            listed |= {n for n in watch.names if not self.ignored(watch.key, n)}
        for watch in self._watches.values():
            listed |= set(watch.lost) | watch.by_name.held
        known = [w for w in self._watches.values() if w.seen]
        keys = {w.key for w in answered}
        gone: list[Signal] = []
        for _i, _k, name in self.store.active_failing_keys(f"{SOURCE}:"):
            if name in listed:
                continue
            owners = [w for w in known if name in w.failing or name in w.names]
            if all(w.key in keys for w in owners or known):
                gone.append(
                    Signal(
                        source=SOURCE,
                        subject=name,
                        status=SignalStatus.OK,
                        message="container removed",
                        ts=now,
                    )
                )
        return gone
