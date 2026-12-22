"""systemd over D-Bus: failed-unit scan, recovery and crash-loop detection.

The `OnFailure=` hook reports a unit once, when it enters `failed`. It is missed while
monaitoring is down, nothing tells us when the unit is healthy again, and a unit with
`Restart=always` never reaches `failed` at all. Polling unit state over the system bus
(read-only calls) closes all three gaps.
"""

from __future__ import annotations

import fnmatch
import logging
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from ..config import SystemdDetector as SystemdSettings
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store

log = logging.getLogger(__name__)

HEALTHY_STATES = {"active", "inactive"}

# Never reported, whatever `ignore_units` says: monaitoring's own hook. A failed report
# (monaitoring down or restarting) is not the user's problem, and the unit it was about is
# found by the scan anyway.
BUILTIN_IGNORED = ("monaitoring-report@*.service",)


def is_ignored(unit: str, patterns: list[str]) -> bool:
    """True for monaitoring's own report units and for units matching `ignore_units`."""
    return any(fnmatch.fnmatchcase(unit, p) for p in (*BUILTIN_IGNORED, *patterns))


UNIT_PROPERTIES: dict[str, tuple[str, ...]] = {
    "org.freedesktop.systemd1.Unit": (
        "Id",
        "Description",
        "LoadState",
        "ActiveState",
        "SubState",
        "FragmentPath",
        "ActiveEnterTimestamp",
        "InactiveEnterTimestamp",
        "Requires",
        "Wants",
        "After",
        "BindsTo",
        "RequiredBy",
        "WantedBy",
    ),
    "org.freedesktop.systemd1.Service": (
        "Result",
        "ExecMainStatus",
        "ExecMainCode",
        "NRestarts",
        "Restart",
        "MainPID",
        "ExecStart",
    ),
}


def _plain(value: object) -> object:
    """D-Bus values to plain text-friendly Python (ExecStart is a list of structs)."""
    if isinstance(value, list):
        if value and isinstance(value[0], list) and value[0] and isinstance(value[0][0], str):
            return [" ".join(str(a) for a in v[1]) if len(v) > 1 else v[0] for v in value]
        return [_plain(v) for v in value]
    return value


@dataclass(frozen=True)
class UnitInfo:
    name: str
    active_state: str
    sub_state: str
    n_restarts: int | None


class UnitSource(Protocol):
    async def unit_state(self, unit: str) -> str | None:
        """ActiveState of a unit, or None if it cannot be determined."""

    async def list_services(self) -> list[UnitInfo]: ...


class DbusUnits:
    """Read-only systemd access through the system bus (no root, no subprocess)."""

    MANAGER = "org.freedesktop.systemd1.Manager"
    DEST = "org.freedesktop.systemd1"
    PATH = "/org/freedesktop/systemd1"

    def __init__(self) -> None:
        self._bus: Any = None

    @classmethod
    async def connect(cls) -> DbusUnits | None:
        """Return a connected source, or None when there is no usable system bus."""
        try:
            from dbus_fast import BusType
            from dbus_fast.aio import MessageBus

            self = cls()
            self._bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
            await self._call(cls.PATH, cls.MANAGER, "ListUnits")  # fails if systemd is absent
            return self
        except Exception as exc:
            log.warning("systemd D-Bus unavailable (%s: %s)", type(exc).__name__, exc)
            return None

    async def _call(
        self,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[object] | None = None,
    ) -> list[object]:
        from dbus_fast import Message, MessageType

        assert self._bus is not None
        reply = await self._bus.call(
            Message(
                destination=self.DEST,
                path=path,
                interface=interface,
                member=member,
                signature=signature,
                body=body or [],
            )
        )
        if reply is None or reply.message_type is MessageType.ERROR:
            raise RuntimeError(f"{member}: {reply.error_name if reply else 'no reply'}")
        return list(reply.body)

    async def _get(self, path: str, interface: str, prop: str) -> object:
        [variant] = await self._call(
            path, "org.freedesktop.DBus.Properties", "Get", "ss", [interface, prop]
        )
        return variant.value  # type: ignore[attr-defined]

    async def unit_state(self, unit: str) -> str | None:
        try:
            [path] = await self._call(self.PATH, self.MANAGER, "LoadUnit", "s", [unit])
            state = await self._get(str(path), "org.freedesktop.systemd1.Unit", "ActiveState")
        except Exception:
            return None
        return str(state)

    async def unit_properties(self, unit: str) -> dict[str, object] | None:
        """The `systemctl show` properties that explain a failure, or None."""
        try:
            [path] = await self._call(self.PATH, self.MANAGER, "LoadUnit", "s", [unit])
            out: dict[str, object] = {}
            for interface, keys in UNIT_PROPERTIES.items():
                try:
                    [props] = await self._call(
                        str(path), "org.freedesktop.DBus.Properties", "GetAll", "s", [interface]
                    )
                except RuntimeError:
                    continue  # e.g. no Service interface on a .timer
                for key in keys:
                    if key in props:  # type: ignore[operator]
                        out[key] = _plain(props[key].value)  # type: ignore[index]
            return out
        except Exception:
            return None

    async def list_services(self) -> list[UnitInfo]:
        [units] = await self._call(self.PATH, self.MANAGER, "ListUnits")
        out: list[UnitInfo] = []
        for u in units:  # type: ignore[attr-defined]
            name, _desc, _load, active, sub, _following, path = u[:7]
            if not name.endswith(".service"):
                continue
            restarts: int | None = None
            if active != "inactive":
                try:
                    restarts = int(
                        await self._get(path, "org.freedesktop.systemd1.Service", "NRestarts")  # type: ignore[call-overload]
                    )
                except Exception:
                    restarts = None
            out.append(UnitInfo(name, active, sub, restarts))
        return out


class UnitRecoveryDetector:
    """Clears incidents for units that the OnFailure hook reported and that are healthy again."""

    name = "systemd-recovery"

    def __init__(self, source: UnitSource, store: Store, cfg: SystemdSettings) -> None:
        self.source = source
        self.store = store
        self.interval_s = cfg.interval_s

    async def check(self) -> list[Signal]:
        signals: list[Signal] = []
        now = utcnow()
        for _incident_id, _key, unit in self.store.active_failing_keys("systemd:"):
            state = await self.source.unit_state(unit)
            if state in HEALTHY_STATES:
                signals.append(
                    Signal(
                        source="systemd",
                        subject=unit,
                        status=SignalStatus.OK,
                        message=f"unit is {state}",
                        ts=now,
                    )
                )
        return signals


class UnitScanDetector:
    """One `ListUnits` poll per cycle, used for two things the hook cannot do:

    - report units that are `failed` (the hook is missed while monaitoring is down, or when
      a unit fails early in boot before the hook token exists);
    - find units that restart over and over without ever reaching `failed`.

    The hook stays the fast path; the engine dedupes both by `systemd:<unit>`.
    """

    name = "systemd-scan"
    RESTART_SOURCE = "systemd-restart"

    def __init__(self, source: UnitSource, store: Store, cfg: SystemdSettings) -> None:
        self.source = source
        self.store = store
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self._history: dict[str, deque[tuple[datetime, int]]] = {}
        self._auto_restart_polls: dict[str, int] = {}
        # The first successful scan after start is a baseline: units failed before we were
        # watching are summarised in one push (see Engine), not announced one by one.
        self._first_scan = True
        self.looping: set[str] = set()  # units the last scan found crash-looping

    def _ignored(self, unit: str) -> bool:
        return is_ignored(unit, self.cfg.ignore_units)

    async def check(self) -> list[Signal]:
        now = utcnow()
        window = timedelta(seconds=self.cfg.restart_window_s)
        looping: dict[str, str] = {}
        signals: list[Signal] = []
        seen: set[str] = set()
        units = await self.source.list_services()  # a failed call is not the baseline
        baseline, self._first_scan = self._first_scan, False
        for unit in units:
            if self._ignored(unit.name):
                continue
            seen.add(unit.name)
            if unit.active_state == "failed":
                signals.append(
                    Signal(
                        source="systemd",
                        subject=unit.name,
                        status=SignalStatus.FAILING,
                        message="unit was already failed when monaitoring started"
                        if baseline
                        else "unit entered failed state",
                        ts=now,
                        cause_marker=f"unit:{unit.name}",
                        baseline=baseline,
                    )
                )
            if self._is_looping(unit, now, window):
                looping[unit.name] = "restarting repeatedly"
        self.looping = set(looping)
        for gone in (set(self._history) | set(self._auto_restart_polls)) - seen:
            self._history.pop(gone, None)
            self._auto_restart_polls.pop(gone, None)

        signals += [
            Signal(
                source=self.RESTART_SOURCE,
                subject=name,
                status=SignalStatus.FAILING,
                message=message,
                severity=Severity.MAJOR,
                ts=now,
                cause_marker=f"unit:{name}",
                details={"restarts_in_window": self._delta(name)},
            )
            for name, message in looping.items()
        ]
        # Report ok for units we reported earlier (also after a restart of monaitoring).
        for _incident_id, _key, name in self.store.active_failing_keys(f"{self.RESTART_SOURCE}:"):
            if name not in looping:
                signals.append(
                    Signal(
                        source=self.RESTART_SOURCE,
                        subject=name,
                        status=SignalStatus.OK,
                        message="no longer restarting",
                        ts=now,
                    )
                )
        return signals

    def _is_looping(self, unit: UnitInfo, now: datetime, window: timedelta) -> bool:
        """A single restart is normal. It takes several restarts inside the window."""
        if unit.n_restarts is not None:
            history = self._history.setdefault(unit.name, deque())
            history.append((now, unit.n_restarts))
            while history and now - history[0][0] > window:
                history.popleft()
            return unit.n_restarts - history[0][1] >= self.cfg.restarts_to_open
        # No counter: fall back to watching the state, several polls in a row.
        polls = (
            self._auto_restart_polls.get(unit.name, 0) + 1
            if unit.sub_state == "auto-restart"
            else 0
        )
        self._auto_restart_polls[unit.name] = polls
        return polls >= self.cfg.auto_restart_polls

    def _delta(self, name: str) -> int:
        history = self._history.get(name)
        return history[-1][1] - history[0][1] if history else 0
