"""Containers (Podman or Docker): crashed, unhealthy, or restarting over and over.

A container that is merely stopped is not a problem: only one that was seen running and
then exited with an error (or was OOM-killed) counts as failed. That keeps containers
somebody stopped on purpose, or one-shot jobs that ended cleanly, out of the alerts.

The engine itself is watched too: once it has answered, `ENGINE_FAILURES` failed checks in
a row are one incident. While it is down nothing is said about single containers. After
such an outage, a container that was running before and is not running now is reported.
"""

from __future__ import annotations

import fnmatch
import logging
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta

import httpx

from ..config import ContainersDetector as ContainerSettings
from ..containers import ContainerClient, ContainerInfo
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store

log = logging.getLogger(__name__)

SOURCE = "container"
CLEAN_EXIT = {0, 143}  # exited normally, or stopped with SIGTERM (`docker stop`)
STOPPED_STATES = {"exited", "dead"}
ENGINE_SOURCE = "container-engine"
ENGINE_FAILURES = 3
# Containers lost in one engine outage share one incident (and one push), not one each.
LOST_MARKER = "container-engine:lost"
LOST_MESSAGE = "container did not come back after the container engine was away"
PROXIES = ("caddy", "traefik")  # monaitoring can ask these which websites they serve


def _proxy(c: ContainerInfo) -> str:
    """Which proxy the container runs, if any. Compose calls it `shop-traefik-1`, so its
    Compose service and its image (`docker.io/library/traefik:v3`) count as well as its name."""
    image = c.image.rpartition("/")[2].partition("@")[0].partition(":")[0]
    names = (c.name, c.compose.partition("/")[2], image)
    return next((p for p in PROXIES if p in names), "")


class ContainerDetector:
    name = "containers"

    def __init__(
        self,
        cfg: ContainerSettings,
        client: ContainerClient,
        store: Store,
        listed: Callable[[list[ContainerInfo]], None] | None = None,
    ) -> None:
        self.listed = listed  # gets the whole list after every good answer (topology.py)
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.client = client
        self.store = store
        self.watched: int | None = None  # containers of the last good answer, without ignored
        self.published = 0  # of those, running ones with a published port
        self.proxies: set[str] = set()  # reverse proxies that run as a container
        self._running: set[str] = set()  # names seen running at the last check
        self._restarts: dict[str, deque[tuple[datetime, int]]] = {}
        self._failed = 0  # failed checks of the engine in a row
        self._warned = False  # one log line per outage
        self._down = False  # the engine incident was reported since the last good answer
        self._away: set[str] = set()  # ran before an outage, not seen running since
        self._reported: set[str] = set()  # of those, reported as not back
        self._listed: set[str] = set()  # of those, seen in the list since (stopped)

    def _ignored(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.cfg.ignore)

    def _engine_failed(self, now: datetime) -> list[Signal]:
        self._failed += 1
        # `problem` is unset when the list came but an entry in it made no sense.
        where, reason = self.client.label, self.client.problem or "answer not understood"
        if not self._warned:
            log.warning("containers: %s does not answer (%s)", where, reason)
            self._warned = True
        is_open = any(
            subject == where
            for _i, _k, subject in self.store.active_failing_keys(f"{ENGINE_SOURCE}:")
        )
        if self._failed < ENGINE_FAILURES:
            return []
        if not (self.client.answered or is_open):
            # Never seen working: a left-over socket file is no reason for an alert.
            self.client.try_next()
            self._failed = 0
            return []
        self._down = True
        return [
            Signal(
                source=ENGINE_SOURCE,
                subject=where,
                status=SignalStatus.FAILING,
                message=f"container engine does not answer ({reason})",
                severity=Severity.CRITICAL,
                ts=now,
                details={"error": reason},
            )
        ]

    def _engine_ok(self, now: datetime) -> list[Signal]:
        """`ok` for the engine in use, and for a subject left open under another socket."""
        subjects = {s for _i, _k, s in self.store.active_failing_keys(f"{ENGINE_SOURCE}:")}
        return [
            Signal(
                source=ENGINE_SOURCE,
                subject=subject,
                status=SignalStatus.OK,
                message="container engine answers",
                ts=now,
            )
            for subject in sorted(subjects | {self.client.label})
        ]

    def _update_away(
        self, failing: list[tuple[int, str, str]], up: set[str], listed: set[str]
    ) -> None:
        """Keep track of the containers that an engine outage took down."""
        failing_names = set()
        for incident_id, key, name in failing:
            failing_names.add(name)
            # Reported before a restart of monaitoring: it must not read as recovered.
            if (
                not self._ignored(name)
                and self.store.last_message(incident_id, key) == LOST_MESSAGE
            ):
                self._away.add(name)
                self._reported.add(name)
        self._away -= up
        # Resolved by hand, or stopped and then removed: somebody has dealt with it.
        self._away -= self._reported - failing_names
        self._away -= self._listed - listed
        self._reported &= self._away
        self._listed &= self._away

    async def check(self) -> list[Signal]:
        if not self.client.available:
            return []  # a host without a container engine is normal
        now = utcnow()
        try:
            found = await self.client.ps()
        except (httpx.HTTPError, ValueError):
            return self._engine_failed(now)
        if self.listed is not None:
            self.listed(await self.client.with_published_ports(found))
        # The first answer after a failure may come before the engine restarted everything.
        settling, self._failed, self._warned = self._failed > 0, 0, False
        if self._down:
            self._down = False
            self._away |= self._running
        containers = [c for c in found if not self._ignored(c.name)]
        self.watched = len(containers)
        self.published = sum(1 for c in containers if c.state == "running" and c.ports)
        self.proxies = {p for c in containers if c.state == "running" and (p := _proxy(c))}
        window = timedelta(seconds=self.cfg.restart_window_s)
        signals: list[Signal] = self._engine_ok(now)
        seen: set[str] = set()
        running_now: set[str] = set()
        failing = self.store.active_failing_keys(f"{SOURCE}:")
        failing_keys = {k for _i, k, _s in failing}
        self._update_away(
            failing,
            {c.name for c in containers if c.state in ("running", "paused")},
            {c.name for c in containers},
        )
        problem: str | None
        details: dict[str, object]
        for c in containers:
            seen.add(c.name)
            marker = f"container:{c.name}"
            if c.name in self._away and c.state != "restarting":
                if settling:
                    continue
                problem, severity = LOST_MESSAGE, Severity.MAJOR
                details = {"exit_code": c.exit_code}
                marker = LOST_MARKER
                self._reported.add(c.name)
                self._listed.add(c.name)
            else:
                problem, severity, details = await self._problem(c, now, window, failing_keys)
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
            elif c.name not in self._away and (
                c.state == "running" or f"{SOURCE}:{c.name}" in failing_keys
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
        self._running = running_now
        for gone in set(self._restarts) - seen:
            self._restarts.pop(gone, None)
        # Gone from the list since the outage: it did not come back either.
        for name in sorted(self._away - seen) if not settling else []:
            self._reported.add(name)
            signals.append(
                Signal(
                    source=SOURCE,
                    subject=name,
                    status=SignalStatus.FAILING,
                    message=LOST_MESSAGE,
                    ts=now,
                    cause_marker=LOST_MARKER,
                )
            )
        # A failing container that was removed is no longer a problem.
        for key in failing_keys:
            name = key.split(":", 1)[1]
            if name not in seen and name not in self._away:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=name,
                        status=SignalStatus.OK,
                        message="container removed",
                        ts=now,
                    )
                )
        return signals

    async def _problem(
        self, c: ContainerInfo, now: datetime, window: timedelta, failing: set[str]
    ) -> tuple[str | None, Severity, dict[str, object]]:
        key = f"{SOURCE}:{c.name}"
        if c.state in STOPPED_STATES:
            was_running = c.name in self._running
            oom = False
            if was_running or key in failing:
                try:
                    oom = bool(
                        ((await self.client.inspect(c.name)).get("State") or {}).get("OOMKilled")
                    )
                except Exception:
                    oom = False
            bad = oom or (c.exit_code is not None and c.exit_code not in CLEAN_EXIT)
            if bad and (was_running or key in failing):
                why = "was killed (out of memory)" if oom else f"exited with code {c.exit_code}"
                return f"container {why}", Severity.MAJOR, {"exit_code": c.exit_code}
            return None, Severity.MAJOR, {}
        if c.unhealthy:
            return "container is unhealthy", Severity.MAJOR, {}
        if c.state in ("running", "restarting"):
            try:
                count = int((await self.client.inspect(c.name)).get("RestartCount") or 0)
            except Exception:
                count = None
            if count is not None:
                history = self._restarts.setdefault(c.name, deque())
                history.append((now, count))
                while history and now - history[0][0] > window:
                    history.popleft()
                delta = count - history[0][1]
                if delta >= self.cfg.restarts_to_open:
                    minutes = self.cfg.restart_window_s // 60
                    return (
                        f"container restarted {delta} times in {minutes} min",
                        Severity.MAJOR,
                        {"restarts_in_window": delta},
                    )
        return None, Severity.MAJOR, {}
