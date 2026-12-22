"""Containers (Podman or Docker): crashed, unhealthy, or restarting over and over.

A container that is merely stopped is not a problem: only one that was seen running and
then exited with an error (or was OOM-killed) counts as failed. That keeps containers
somebody stopped on purpose, or one-shot jobs that ended cleanly, out of the alerts.
"""

from __future__ import annotations

import fnmatch
import logging
from collections import deque
from datetime import datetime, timedelta

from ..config import ContainersDetector as ContainerSettings
from ..containers import ContainerClient, ContainerInfo
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store

log = logging.getLogger(__name__)

SOURCE = "container"
CLEAN_EXIT = {0, 143}  # exited normally, or stopped with SIGTERM (`docker stop`)
STOPPED_STATES = {"exited", "dead"}


class ContainerDetector:
    name = "containers"

    def __init__(self, cfg: ContainerSettings, client: ContainerClient, store: Store) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.client = client
        self.store = store
        self._running: set[str] = set()  # names seen running at the last check
        self._restarts: dict[str, deque[tuple[datetime, int]]] = {}

    def _ignored(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.cfg.ignore)

    async def check(self) -> list[Signal]:
        now = utcnow()
        containers = [c for c in await self.client.ps() if not self._ignored(c.name)]
        window = timedelta(seconds=self.cfg.restart_window_s)
        signals: list[Signal] = []
        seen: set[str] = set()
        running_now: set[str] = set()
        failing_keys = {k for _i, k, _s in self.store.active_failing_keys(f"{SOURCE}:")}
        for c in containers:
            seen.add(c.name)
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
                        cause_marker=f"container:{c.name}",
                        details=details | {"image": c.image, "status": c.status},
                    )
                )
            elif c.state == "running" or f"{SOURCE}:{c.name}" in failing_keys:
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
        # A failing container that was removed is no longer a problem.
        for key in failing_keys:
            name = key.split(":", 1)[1]
            if name not in seen:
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
