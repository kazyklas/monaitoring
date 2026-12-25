"""Network: the internet, a default route, the cable, and the configured VPN interfaces.

"No internet" is one incident with the first broken step (connection.py says which). When the
connection to outside is watched, a missing default route is only its reason; else it is an
incident of its own.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime
from functools import partial
from pathlib import Path

from ..cables import Cables, Reading
from ..config import NetworkDetector as NetworkSettings
from ..connection import FAILING_INTERVAL_S, LOOKS_TO_CLOSE, Connection, Memory, Outside
from ..host import default_routes
from ..models import (
    INTERNET_KEY,
    OUTAGE_MARKER,
    Severity,
    Signal,
    SignalStatus,
    utcnow,
)
from ..onethread import OneThread
from ..store import Store, is_storage_error
from . import NOT_IN_CONFIG

log = logging.getLogger(__name__)

IFF_UP = 0x1
META_NAME = "connection"  # in `meta`
CABLE = "cable of "
HELD_INTERVAL_S = 30.0

# (incident id, key, subject, note): stop watching it, without a message
Close = Callable[[int, str, str, str], None]


def has_default_route(proc: Path = Path("/proc")) -> bool | None:
    """True/False, or None when the routing tables cannot be read (no /proc/net)."""
    routes = default_routes(proc)
    return None if routes is None else bool(routes)


def interface_up(name: str, sys_net: Path = Path("/sys/class/net")) -> bool:
    base = sys_net / name
    try:
        flags = int((base / "flags").read_text().strip(), 16)
    except (OSError, ValueError):
        return False
    return bool(flags & IFF_UP)


def internet_signal(connection: Connection) -> Signal:
    """The failure of the connection to outside, as it is now. The website checks and the
    name check send it before their own, so that their failures can join it."""
    finding = connection.finding
    assert finding is not None
    what, todo = finding.texts()
    return Signal(
        source="network",
        subject="internet",
        status=SignalStatus.FAILING,
        message=f"no connection. {what}",
        severity=Severity.CRITICAL,
        cause_marker=OUTAGE_MARKER,
        retitle=True,
        details={
            "step": finding.step,
            "interface": finding.interface,
            "since": (connection.since or utcnow()).isoformat(),
            "more": todo,
        },
    )


def with_internet(connection: Connection, signals: list[Signal]) -> list[Signal]:
    """Put the internet failure in front of the failures that belong to it, so that they
    join its incident and not the other way round. If the connection came back while the
    checks were still running, their failures are dropped: each is checked again."""
    if not any(s.cause_marker == OUTAGE_MARKER for s in signals):
        return signals
    if not connection.down:
        return [s for s in signals if s.cause_marker != OUTAGE_MARKER]
    return [internet_signal(connection), *signals]


def held_interval(configured_s: float, outside: Outside, prefix: str) -> float:
    """While a failure is held back, look again soon: it is never held for long."""
    return min(configured_s, HELD_INTERVAL_S) if outside.holding(prefix) else configured_s


class NetworkDetector:
    name = "network"
    sources = ("network:",)

    def __init__(
        self,
        cfg: NetworkSettings,
        proc: Path = Path("/proc"),
        sys_net: Path = Path("/sys/class/net"),
        *,
        connection: Connection | None = None,
        store: Store | None = None,
        close: Close | None = None,
        memory: Memory | None = None,
        cables: Cables | None = None,
    ) -> None:
        self.cfg = cfg
        self.interval_s: float = cfg.interval_s
        self.proc = proc
        self.sys_net = sys_net
        self.route_readable: bool | None = None  # None: not looked yet
        self.connection = connection
        self.store = store
        self.close = close
        self.memory = connection.memory if connection else memory or Memory()
        self.cables = cables or Cables(self.memory, sys_net)
        self._reader: OneThread[dict[str, Reading]] = OneThread("cables")
        self._saved = self.memory.dump()

    def not_watched(self, key: str) -> str | None:
        name = key.removeprefix("network:vpn:")
        removed = name != key and name not in self.cfg.vpn_interfaces
        return NOT_IN_CONFIG if removed else None

    async def check(self) -> list[Signal]:
        now = utcnow()
        out: list[Signal] = []
        routes = default_routes(self.proc)
        route = None if routes is None else bool(routes)
        self.route_readable = route is not None
        connection = self.connection
        state = None if connection is None else await connection.look()
        watched = connection is not None and connection.memory.worked
        if connection is None:
            self._stop_watching(INTERNET_KEY, "the connection to the internet is not watched now")
        if watched:
            # A missing route is the reason of "no internet" now, not a second incident.
            self._stop_watching("network:default-route", "told with the internet connection now")
        elif route is not None:
            out.append(
                Signal(
                    source="network",
                    subject="default-route",
                    status=SignalStatus.OK if route else SignalStatus.FAILING,
                    message="default route present" if route else "no default route",
                    severity=Severity.CRITICAL,
                    ts=now,
                    cause_marker=None if route else OUTAGE_MARKER,
                )
            )
        self.interval_s = self.cfg.interval_s
        if connection is not None and watched:
            if state == "down" and connection.answered is False:
                out.append(internet_signal(connection))
            elif state == "ok" and connection.goods >= LOOKS_TO_CLOSE:
                used = connection.interface
                out.append(
                    Signal(
                        source="network",
                        subject="internet",
                        status=SignalStatus.OK,
                        message=f"connected through {used}" if used else "connected",
                        ts=now,
                        details={"interface": used},
                    )
                )
            # Not sure yet, either way: look again soon.
            if state != "ok" or connection.goods < LOOKS_TO_CLOSE:
                self.interval_s = FAILING_INTERVAL_S
        out += await self._cables([r.interface for r in routes or []])
        for name in self.cfg.vpn_interfaces:
            up = interface_up(name, self.sys_net)
            out.append(
                Signal(
                    source="network",
                    subject=f"vpn:{name}",
                    status=SignalStatus.OK if up else SignalStatus.FAILING,
                    message=f"{name} is up" if up else f"VPN interface {name} is down or missing",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker=None if up else f"vpn:{name}",
                )
            )
        self._save()
        return out

    async def _cables(self, interfaces: list[str]) -> list[Signal]:
        def resolved(name: str, since: datetime) -> bool:
            key = f"network:{CABLE}{name}"
            return self.store is not None and self.store.resolved_by_hand(key, since)

        names = self.cables.names(interfaces)
        try:
            readings = await self._reader.run(partial(self.cables.read, names), 3.0)
        except (OSError, TimeoutError, RuntimeError) as exc:
            log.debug("cannot read the interfaces: %s", exc)
            return []
        try:
            cables, gone = self.cables.look(readings, resolved)
        except (ValueError, sqlite3.DatabaseError) as exc:
            if isinstance(exc, sqlite3.DatabaseError) and not is_storage_error(exc):
                raise
            log.debug("cannot look at the cables: %s", exc)
            return []
        for name in gone:
            self._stop_watching(f"network:{CABLE}{name}", "the interface is gone")
        out = []
        for cable in cables:
            out.append(
                Signal(
                    source="network",
                    subject=f"{CABLE}{cable.interface}",
                    status=SignalStatus.FAILING if cable.message else SignalStatus.OK,
                    message=cable.message or "the cable works as before",
                    severity=Severity.MINOR,
                    retitle=True,
                    details={"more": cable.more} if cable.more else {},
                )
            )
        return out

    def _stop_watching(self, key: str, note: str) -> None:
        if self.store is None or self.close is None:
            return
        for incident_id, found, subject in self.store.active_failing_keys(key):
            if found == key:
                self.close(incident_id, found, subject, note)

    def _save(self) -> None:
        """Only when it changed: not a write every minute."""
        text = self.memory.dump()
        if self.store is None or text == self._saved:
            return
        try:
            self.store.set_meta(META_NAME, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next check
        self._saved = text
