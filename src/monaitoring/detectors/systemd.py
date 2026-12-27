"""systemd over D-Bus: failed-unit scan, recovery and crash-loop detection.

Failed units are reported for every kind that can fail (`KINDS`): services, mounts, sockets,
timers and so on. Restarts are only counted for services. Timers that do not start their job
have a detector of their own (timers.py).

The `OnFailure=` hook reports a unit when it enters `failed`. It is missed while monaitoring
is down, and nothing tells us when the unit is healthy again. A unit that systemd restarts
goes through `failed` on every crash (and not at all with `RestartMode=direct`), so its
restarts are counted instead (see unit_hook.py). Polling unit state over the system bus
(read-only calls) does all of this.

The connection can break (D-Bus is restarted) or not be there yet (early boot, a socket that
appears later). `DbusUnits` therefore connects when it is first asked and again after a
failure, and `SystemdWatchDetector` tells the user when systemd cannot be asked for long.
"""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import os
import re
import sqlite3
import stat
import time
from collections import deque
from collections.abc import Callable, Container, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from ..config import SystemdDetector as SystemdSettings
from ..host import START_WITH_ROOT, in_image, without_root
from ..models import OTHER_UNITS, Severity, Signal, SignalStatus, utcnow
from ..mounts import MISSING_MARKER, NOT_BELOW, mount_unit
from ..store import Store, is_storage_error
from . import IN_IGNORE_UNITS
from .unitwords import Words, clean_what, describe_all

log = logging.getLogger(__name__)

HEALTHY_STATES = {"active", "inactive"}
UNKNOWN = "unknown"  # unit_state(): systemd could not be asked

CALL_TIMEOUT_S = 10  # connecting and every call: a bus that never answers must not stall us
MAX_BACKOFF_S = 60
BLIND_AFTER_S = 300  # this long without an answer from systemd opens an incident
SYSTEMD_RUNTIME = "/run/systemd/system"  # exists when systemd runs this host (sd_booted)
HOST_USER = "monaitoring-container"  # the name that the documented setup gives the image's user
# The other side took the connection and closed it at once.
TURNED_AWAY = (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError)

# D-Bus error replies that mean the question never got an answer from systemd.
NO_SYSTEMD_ERRORS = {
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
}
UNANSWERED_ERRORS = NO_SYSTEMD_ERRORS | {
    f"org.freedesktop.DBus.Error.{name}"
    for name in (
        "NoReply",
        "Disconnected",
        "NoServer",
        "Timeout",
        "TimedOut",
        "AccessDenied",
        "LimitsExceeded",
    )
}


class SystemdUnavailable(Exception):
    """systemd could not be asked: no bus, a broken connection or no answer."""


class SystemdError(RuntimeError):
    """systemd answered with an error, for example for a unit it does not know."""


def closed_advice() -> str:
    """What to do when D-Bus closes every connection of the container. The D-Bus daemon of
    Debian and Ubuntu does that to a user the host does not know (dbus-broker does not)."""
    if not in_image() or os.getuid() == 0:
        return ""
    if without_root():
        return START_WITH_ROOT
    return (
        "The D-Bus of this computer closes the connection. On Debian and Ubuntu that means that "
        f"the computer does not know the user number of the container, {os.getuid()}. Create this "
        f"user once: sudo systemd-sysusers --inline 'u {HOST_USER} {os.getuid()}'. monaitoring "
        "then connects within a minute, without a restart."
    )


def denied_advice() -> str:
    """What to do when D-Bus answers a question of the container with "access denied"."""
    if not in_image():
        return ""
    return (
        "The computer forbids the container to use D-Bus, usually with AppArmor: take the "
        "current compose.yaml, or add --security-opt apparmor=unconfined to docker run."
    )


# Never reported, whatever `ignore_units` says: monaitoring's own hook. A failed report
# (monaitoring down or restarting) is not the user's problem, and the unit it was about is
# found by the scan anyway.
BUILTIN_IGNORED = ("monaitoring-report@*.service",)


# The kinds of units that can fail. Devices, scopes, slices and targets are left out.
KINDS = (".service", *OTHER_UNITS)
# Podman makes a service and a timer for the health check of every container, named after its
# id. Before Podman 6.0 the service "fails" at every check of an unhealthy container, which
# the container check reports itself.
_HEALTHCHECK = re.compile(r"(?:libpod-healthcheck-)?[0-9a-f]{64}(?:-[0-9a-f]+)?\.(?:service|timer)")
_MANAGER = re.compile(r"user@(\d{1,10})\.service")  # the systemd of one user
HEALTHCHECK_NOT_WATCHED = (
    "not watched any more: it is Podman's health check of a container, which the container "
    "check watches"
)
# What no person set up or can repair: the kernel's own file systems (they fail in every
# unprivileged container, and after a kernel update), and the audit socket in a container.
_SYSTEM_MOUNTS = ("proc-", "sys-", "dev-", "run-")  # below /proc, /sys, /dev and /run
_NOT_REPAIRABLE = ("proc-sys-fs-binfmt_misc.automount", "systemd-journald-audit.socket")
# Mounts of containers and snaps: not counted as drives in "What is watched".
_NOT_DRIVES = tuple(mount_unit(p).removesuffix(".mount") + "-" for p in NOT_BELOW)


def is_ignored(unit: str, patterns: list[str]) -> bool:
    """True for units that are never reported and for units matching `ignore_units`."""
    if unit in _NOT_REPAIRABLE or (unit.endswith(".mount") and unit.startswith(_SYSTEM_MOUNTS)):
        return True
    if _HEALTHCHECK.fullmatch(unit):
        return True
    return any(fnmatch.fnmatchcase(unit, p) for p in (*BUILTIN_IGNORED, *patterns))


def _why_ignored(key: str, patterns: list[str]) -> str | None:
    unit = key.partition(":")[2]
    if _HEALTHCHECK.fullmatch(unit):
        return HEALTHCHECK_NOT_WATCHED
    return IN_IGNORE_UNITS if is_ignored(unit, patterns) else None


def unit_signal(
    unit: str, message: str, words: Words | None, *, ts: datetime, baseline: bool = False
) -> Signal:
    """A unit in `failed`. `words` says it better than `message` for a unit that is not a
    service (unitwords.py)."""
    words = words or Words()
    details = {"what_to_do": words.what_to_do, "more": words.what_to_do}
    return Signal(
        source="systemd",
        subject=unit,
        status=SignalStatus.FAILING,
        message=words.message or message,
        ts=ts,
        # A mount that failed and the missing disk are one problem (engine.py).
        cause_marker=MISSING_MARKER if unit.endswith(".mount") else f"unit:{unit}",
        details=details if words.what_to_do else {},
        retitle=bool(words.message),
        baseline=baseline,
        outside=words.outside,
    )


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
        "BoundBy",
    ),
    "org.freedesktop.systemd1.Service": (
        "Result",
        "ExecMainStatus",
        "ExecMainCode",
        "NRestarts",
        "Restart",
        "MainPID",
        "Type",
        "ExecStart",
    ),
    "org.freedesktop.systemd1.Mount": ("Where", "What", "Type", "Result"),
    "org.freedesktop.systemd1.Automount": ("Where", "Result"),
    "org.freedesktop.systemd1.Swap": ("What", "Result"),
    "org.freedesktop.systemd1.Socket": ("Result",),
    "org.freedesktop.systemd1.Path": ("Result",),
    "org.freedesktop.systemd1.Timer": (
        "Result",
        "Unit",
        "LastTriggerUSec",
        "NextElapseUSecRealtime",
    ),
}


def _plain(value: object) -> object:
    """D-Bus values to plain text-friendly Python (ExecStart is a list of structs)."""
    if isinstance(value, list):
        first = value[0] if value else None
        # A struct is a tuple in newer versions of dbus-fast and a list in older ones.
        if isinstance(first, list | tuple) and first and isinstance(first[0], str):
            return [
                " ".join(str(a) for a in v[1])  # ExecStart: (path, arguments, ...)
                if len(v) > 1 and isinstance(v[1], list)
                else v[0]  # TimersMonotonic, TimersCalendar: (name, ...)
                for v in value
            ]
        return [_plain(v) for v in value]
    return value


@dataclass(frozen=True)
class UnitInfo:
    name: str
    active_state: str
    sub_state: str
    n_restarts: int | None
    path: str = ""  # its D-Bus object
    load_state: str = "loaded"


class UnitSource(Protocol):
    async def unit_state(self, unit: str) -> str | None:
        """ActiveState of a unit, UNKNOWN if systemd could not be asked, or None if systemd
        answered with an error."""

    async def list_units(self) -> list[UnitInfo]:
        """Units of the `KINDS`, and the targets. Raises SystemdUnavailable if systemd could
        not be asked."""


def _runs_systemd() -> bool:
    return os.path.isdir(SYSTEMD_RUNTIME)


def _has_bus_socket() -> bool:
    """False when there is nothing to connect to, as on a host without D-Bus."""
    address = os.environ.get("DBUS_SYSTEM_BUS_ADDRESS") or (
        "unix:path=/var/run/dbus/system_bus_socket"
    )
    if not address.startswith("unix:path="):
        return True
    path = address.removeprefix("unix:path=").split(",")[0].split(";")[0]
    try:
        # Docker creates a directory where a mounted socket is missing on the host.
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except PermissionError:
        return True
    except OSError:
        return False


class DbusUnits:
    """Read-only systemd access through the system bus (no root, no subprocess)."""

    MANAGER = "org.freedesktop.systemd1.Manager"
    DEST = "org.freedesktop.systemd1"
    PATH = "/org/freedesktop/systemd1"

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._bus: Any = None
        self._connecting = asyncio.Lock()  # callers that fail together share one reconnect
        self._clock = clock
        self._delay = 0.0
        self._retry_at = 0.0
        self._error = ""  # why the last attempt failed; empty while it works
        self._turned_away = 0  # connections in a row that D-Bus closed at once
        self.advice = ""  # what to do about it, if we know
        self._had_socket = False
        self._booted = False  # SYSTEMD_RUNTIME was there at an attempt to connect
        self._no_systemd = False  # the bus says nobody is systemd
        self.seen = False  # systemd has answered at least once since the start

    @property
    def error(self) -> str:
        """Why systemd could not be asked the last time; empty while it answers."""
        return self._error

    @property
    def absent(self) -> bool:
        """`not expected`, from what the last attempts saw: no file is looked at."""
        return not (self.seen or self._booted or (self._had_socket and not self._no_systemd))

    @property
    def expected(self) -> bool:
        """Should systemd be there? False on a host without D-Bus or without systemd. A
        container sees no SYSTEMD_RUNTIME, so there the bus socket has to tell."""
        booted = os.path.isdir(SYSTEMD_RUNTIME)
        return self.seen or booted or (self._had_socket and not self._no_systemd)

    def close(self) -> None:
        if self._bus is not None:
            self._bus.disconnect()
            self._bus = None

    async def _new_bus(self) -> Any:
        from dbus_fast import BusType
        from dbus_fast.aio import MessageBus

        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        # A bus that goes away while nothing is being asked leaves its error in a future that
        # nobody reads, and asyncio logs that as an ERROR with a traceback.
        lost = getattr(bus, "_disconnect_future", None)
        if lost is not None:
            lost.add_done_callback(lambda f: f.cancelled() or f.exception())
        return bus

    async def _connection(self) -> Any:
        from dbus_fast.errors import DBusFastError

        async with self._connecting:
            if self._bus is not None:
                if self._bus.connected:
                    return self._bus
                self.close()
            if self._clock() < self._retry_at:
                raise SystemdUnavailable(self._error)
            self._had_socket = self._had_socket or _has_bus_socket()
            self._booted = self._booted or _runs_systemd()
            try:
                async with asyncio.timeout(CALL_TIMEOUT_S):
                    self._bus = await self._new_bus()
            except (OSError, EOFError, DBusFastError) as exc:  # TimeoutError is an OSError
                self._back_off()
                self._turned_away = self._turned_away + 1 if isinstance(exc, TURNED_AWAY) else 0
                # Once can also be a D-Bus that is just being restarted.
                advice = closed_advice() if self._turned_away >= 2 else ""
                raise self._failed(f"{type(exc).__name__}: {exc}", advice) from exc
            self._turned_away = 0
            return self._bus

    def _back_off(self) -> None:
        self._delay = min(MAX_BACKOFF_S, max(1.0, self._delay * 2))
        self._retry_at = self._clock() + self._delay

    def _failed(self, why: str, advice: str = "") -> SystemdUnavailable:
        if not self._error or (advice and not self.advice):
            log.warning("systemd D-Bus unavailable (%s)%s", why, f". {advice}" if advice else "")
        self._error, self.advice = why, advice
        return SystemdUnavailable(why)

    def _answered(self) -> None:
        if self._error:
            log.info("systemd D-Bus is back")
        self._error, self.advice, self._delay, self._retry_at = "", "", 0.0, 0.0
        self.seen, self._no_systemd = True, False

    def _drop(self, bus: Any) -> bool:
        """Forget a broken connection. False if another caller did that already."""
        if bus is not self._bus:
            return False
        self.close()
        return True

    async def _call(
        self,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[object] | None = None,
    ) -> list[object]:
        from dbus_fast import Message, MessageType

        for retry in (False, True):
            bus = await self._connection()
            error: Exception | None = None
            reply = None
            try:
                async with asyncio.timeout(CALL_TIMEOUT_S):
                    reply = await bus.call(
                        Message(
                            destination=self.DEST,
                            path=path,
                            interface=interface,
                            member=member,
                            signature=signature,
                            body=body or [],
                        )
                    )
            except TimeoutError as exc:
                # Not repeated: that would double the wait. The next caller starts afresh.
                if self._drop(bus):
                    self._back_off()
                raise self._failed(f"{member}: no answer in {CALL_TIMEOUT_S} s") from exc
            except (OSError, EOFError) as exc:
                error = exc
            except Exception as exc:
                if bus.connected:
                    raise
                error = exc
            if reply is None:  # the connection broke under the call
                if self._drop(bus) and retry:
                    self._back_off()
                if retry:
                    why = type(error).__name__ if error else "connection closed"
                    raise self._failed(f"{member}: {why}") from error
                continue
            if reply.message_type is not MessageType.ERROR:
                self._answered()
                return list(reply.body)
            name = str(reply.error_name)
            if name in UNANSWERED_ERRORS or name.startswith("org.freedesktop.DBus.Error.Spawn."):
                self._no_systemd = name in NO_SYSTEMD_ERRORS
                advice = denied_advice() if name.endswith(".AccessDenied") else ""
                raise self._failed(f"{member}: {name}", advice)
            self._answered()
            raise SystemdError(f"{member}: {name}")
        raise AssertionError("unreachable")

    async def ping(self) -> None:
        """One cheap question, the same one the scan depends on."""
        await self._call(self.PATH, self.MANAGER, "ListUnits")

    async def _get(self, path: str, interface: str, prop: str) -> object:
        [variant] = await self._call(
            path, "org.freedesktop.DBus.Properties", "Get", "ss", [interface, prop]
        )
        return variant.value  # type: ignore[attr-defined]

    async def unit_state(self, unit: str) -> str | None:
        try:
            [path] = await self._call(self.PATH, self.MANAGER, "LoadUnit", "s", [unit])
            state = await self._get(str(path), "org.freedesktop.systemd1.Unit", "ActiveState")
        except SystemdUnavailable:
            return UNKNOWN
        except SystemdError:
            return None
        return str(state)

    async def unit_properties(self, unit: str) -> dict[str, object] | None:
        """The `systemctl show` properties that explain a failure, or None."""
        try:
            [path] = await self._call(self.PATH, self.MANAGER, "LoadUnit", "s", [unit])
            out: dict[str, object] = {}
            kind = unit.rpartition(".")[2].capitalize()
            for interface, keys in UNIT_PROPERTIES.items():
                if interface.rpartition(".")[2] not in ("Unit", kind):
                    continue
                try:
                    [props] = await self._call(
                        str(path), "org.freedesktop.DBus.Properties", "GetAll", "s", [interface]
                    )
                except SystemdError:
                    continue
                for key in keys:
                    if key in props:  # type: ignore[operator]
                        out[key] = _plain(props[key].value)  # type: ignore[index]
            if isinstance(what := out.get("What"), str):
                out["What"] = clean_what(what)
            return out
        except (SystemdUnavailable, SystemdError):
            return None

    async def properties(
        self, unit: str, wanted: Mapping[str, Sequence[str]], path: str = ""
    ) -> dict[str, object]:
        """The properties `wanted`, by interface ("Unit", "Timer"). Raises SystemdError for a
        unit that is gone and SystemdUnavailable if systemd could not be asked."""
        if not path:
            [path] = await self._call(self.PATH, self.MANAGER, "LoadUnit", "s", [unit])  # type: ignore[assignment]
        out: dict[str, object] = {}
        for interface, keys in wanted.items():
            [props] = await self._call(
                str(path),
                "org.freedesktop.DBus.Properties",
                "GetAll",
                "s",
                [f"org.freedesktop.systemd1.{interface}"],
            )
            for key in keys:
                if key in props:  # type: ignore[operator]
                    out[key] = _plain(props[key].value)  # type: ignore[index]
        return out

    async def list_units(self) -> list[UnitInfo]:
        [units] = await self._call(self.PATH, self.MANAGER, "ListUnits")
        out: list[UnitInfo] = []
        for u in units:  # type: ignore[attr-defined]
            name, _desc, load, active, sub, _following, path = u[:7]
            if not name.endswith((*KINDS, ".target")):
                continue
            restarts: int | None = None
            if name.endswith(".service") and active != "inactive":
                try:
                    restarts = int(
                        await self._get(path, "org.freedesktop.systemd1.Service", "NRestarts")  # type: ignore[call-overload]
                    )
                except (SystemdError, TypeError, ValueError):
                    restarts = None  # SystemdUnavailable ends the scan: no half answers
            out.append(UnitInfo(name, active, sub, restarts, str(path), load))
        return out


class UnitRecoveryDetector:
    """Clears incidents for units that the OnFailure hook reported and that are healthy again."""

    name = "systemd-recovery"
    sources = ("systemd:",)

    def __init__(self, source: UnitSource, store: Store, cfg: SystemdSettings) -> None:
        self.source = source
        self.store = store
        self.cfg = cfg
        self.interval_s = cfg.interval_s

    def not_watched(self, key: str) -> str | None:
        return _why_ignored(key, self.cfg.ignore_units)

    async def check(self) -> list[Signal]:
        signals: list[Signal] = []
        now = utcnow()
        for _incident_id, _key, unit in self.store.active_failing_keys("systemd:"):
            state = await self.source.unit_state(unit)
            if state == UNKNOWN:
                break  # systemd cannot be asked: everything stays as it is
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
    sources = ("systemd:", f"{RESTART_SOURCE}:")

    def __init__(
        self,
        source: UnitSource,
        store: Store,
        cfg: SystemdSettings,
        listed: Callable[[list[str]], None] | None = None,
        redact: Callable[[str], str] = str,
    ) -> None:
        self.listed = listed  # gets all service names after every good poll (topology.py)
        self.redact = redact
        self.timers = 0  # of the last good scan, for "What is watched"
        self.drives = 0
        self._words: dict[str, Words | None] = {}  # of the other units that are failed
        self.source = source
        self.store = store
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.watched: int | None = None  # services of the last good scan, without ignored
        # The users whose systemd ran at the last good scan, and when (monotonic) it began.
        self.user_managers: tuple[frozenset[int], float] | None = None
        self.proxies: set[str] = set()  # reverse proxies that run as a unit
        self._history: dict[str, deque[tuple[datetime, int]]] = {}
        self._auto_restart_polls: dict[str, int] = {}
        # The first successful scan after start is a baseline: units failed before we were
        # watching are summarised in one push (see Engine), not announced one by one.
        self._first_scan = True
        self._first_try: float | None = None
        self._missed = False  # systemd could not be asked since the last good scan
        # Units that restarted while we could not look: no "ok" until a window has passed.
        self._hold_ok: dict[str, datetime] = {}
        self.looping: set[str] = set()  # units the last scan found crash-looping
        # Units the hook reported that are still being looked at (set by UnitReports).
        self.reporting: Container[str] = ()
        # Restart counters from just before a restart the hook saw, for units with no history.
        self._before_hook: dict[str, int] = {}
        self._restarted: dict[str, int] = {}  # restarts of this scan, to be stored

    def note_restart(self, unit: str, n_restarts: int) -> None:
        """systemd has just restarted `unit`. Without this a unit the scan has not seen yet
        would start counting at its current value and miss the restarts so far."""
        self._before_hook.setdefault(unit, max(0, n_restarts - 1))

    def count_job(self, unit: str, n_restarts: int, *, over: bool) -> None:
        """Count the restarts of a job that works or is over. It can be `inactive` at the
        next scan, which then does not read its counter."""
        history = self._history.setdefault(unit, deque())
        now = utcnow()
        if not history:
            history.append((now, max(0, n_restarts - 1)))
        elif n_restarts < history[-1][1]:
            history.clear()  # a new run: its counter began at 0
            history.append((now, 0))
        new = n_restarts - history[-1][1]
        if over:
            history.clear()  # the next run counts from 0 again
        history.append((now, 0 if over else n_restarts))
        if new:
            self._restarted[unit] = new
            self._store_restarts(now)

    def not_watched(self, key: str) -> str | None:
        return _why_ignored(key, self.cfg.ignore_units)

    def _ignored(self, unit: str) -> bool:
        return is_ignored(unit, self.cfg.ignore_units)

    async def check(self) -> list[Signal]:
        now = utcnow()
        window = timedelta(seconds=self.cfg.restart_window_s)
        looping: dict[str, str] = {}
        signals: list[Signal] = []
        seen: set[str] = set()
        if self._first_try is None:
            self._first_try = time.monotonic()
        try:
            began = time.monotonic()
            listed = await self.source.list_units()  # a failed call is not the baseline
            vanished = await self._describe(listed)
        except SystemdUnavailable:
            self._missed = True
            self.user_managers = None
            self.looping = set()  # not known now, so a resolve by hand is allowed
            return []
        units = [u for u in listed if u.name.endswith(".service")]
        self.user_managers = (
            frozenset(
                int(m[1])
                for u in units
                if (m := _MANAGER.fullmatch(u.name)) and u.active_state in ("active", "reloading")
            ),
            began,
        )
        others = [
            u
            for u in listed
            if u.name.endswith(OTHER_UNITS)
            and u.name not in vanished
            and u.load_state != "not-found"
            and not self._ignored(u.name)
        ]
        self.timers = sum(u.name.endswith(".timer") for u in others)
        self.drives = sum(
            u.name.endswith(".mount") and not u.name.startswith(_NOT_DRIVES) for u in others
        )
        if self.listed is not None:
            self.listed([u.name for u in units])
        # After a long blind start "already failed when monaitoring started" may not be true.
        baseline = self._first_scan and time.monotonic() - self._first_try < BLIND_AFTER_S
        self._first_scan = False
        missed, self._missed = self._missed, False
        for unit in listed:
            if not unit.name.endswith(OTHER_UNITS) or unit.name in vanished:
                continue
            if unit.active_state != "failed" or unit.name in self.reporting:
                continue
            words = self._words.get(unit.name, Words())
            if self._ignored(unit.name) or words is None:
                continue
            message = (
                "unit was already failed when monaitoring started"
                if baseline
                else "unit entered failed state"
            )
            signals.append(unit_signal(unit.name, message, words, ts=now, baseline=baseline))
        for unit in units:
            if self._ignored(unit.name):
                continue
            seen.add(unit.name)
            failed = unit.active_state == "failed"
            # Not the short step before an automatic restart; a reported unit says it itself.
            failed &= not unit.sub_state.endswith("-before-auto-restart")
            if failed and unit.name not in self.reporting:
                message = (
                    "unit was already failed when monaitoring started"
                    if baseline
                    else "unit entered failed state"
                )
                signals.append(unit_signal(unit.name, message, None, ts=now, baseline=baseline))
            old = self._history.get(unit.name)
            if missed and old and unit.n_restarts is not None and unit.n_restarts > old[-1][1]:
                self._hold_ok[unit.name] = now + window
            if self._is_looping(unit, now, window):
                looping[unit.name] = "restarting repeatedly"
        self.looping = set(looping)
        self.watched = len(seen)
        self.proxies = {
            u.name.removesuffix(".service")
            for u in units
            if u.active_state == "active" and u.name in ("caddy.service", "traefik.service")
        }
        self._store_restarts(now)
        known = set(self._history) | set(self._auto_restart_polls) | set(self._before_hook)
        for gone in known - seen:
            self._before_hook.pop(gone, None)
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
            if name not in looping and self._hold_ok.get(name, now) <= now:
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

    async def _describe(self, listed: list[UnitInfo]) -> set[str]:
        """Ask what each newly failed unit that is not a service is. Returns the units that
        disappeared while we asked."""
        failed = {
            u.name: u.path
            for u in listed
            if u.name.endswith(OTHER_UNITS)
            and u.active_state == "failed"
            and not self._ignored(u.name)
        }
        self._words = {name: w for name, w in self._words.items() if name in failed}
        new = [(name, path) for name, path in failed.items() if name not in self._words]
        found, slow = await describe_all(self.source, new, self.redact)
        self._words.update(found)  # what took too long is asked again at the next scan
        return {name for name, _ in new} - found.keys() - slow

    def _is_looping(self, unit: UnitInfo, now: datetime, window: timedelta) -> bool:
        """A single restart is normal. It takes several restarts inside the window."""
        if unit.n_restarts is not None:
            history = self._history.setdefault(unit.name, deque())
            before = self._before_hook.pop(unit.name, None)
            if not history and before is not None and before <= unit.n_restarts:
                history.append((now, before))
            if history and unit.n_restarts < history[-1][1]:
                history.clear()  # started by hand: the counter is at 0 again
                history.append((now, 0))
            if history and unit.n_restarts > history[-1][1]:
                self._restarted[unit.name] = unit.n_restarts - history[-1][1]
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

    def _store_restarts(self, now: datetime) -> None:
        """For "restarts in 24 h" on the service page. No write when nothing restarted."""
        restarted, self._restarted = self._restarted, {}
        if not restarted:
            return
        try:
            self.store.add_restarts(restarted, now)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            # The storage alarm tells the user; the signals of this scan must still go out.
            log.debug("restart counts not saved: %s", exc)

    def _delta(self, name: str) -> int:
        history = self._history.get(name)
        return history[-1][1] - history[0][1] if history else 0


class WatchedSource(UnitSource, Protocol):
    seen: bool
    expected: bool
    advice: str

    async def ping(self) -> None: ...


class SystemdWatchDetector:
    """Opens "monaitoring cannot see systemd" when systemd has not answered for 5 minutes.

    It also ends the expiry of unit reports: while systemd has never answered, nothing can
    tell when a reported unit is healthy again, so reports expire (`ttl`). Once it has, open
    incidents wait for the connection to come back.
    """

    name = "systemd-watch"
    sources: tuple[str, ...] = ()  # "monaitoring:systemd" expires by its own rule
    SOURCE = "monaitoring"
    interval_s: float = 30

    def __init__(
        self,
        source: WatchedSource,
        ttl: dict[str, int],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.source = source
        self.ttl = ttl
        self._clock = clock
        self._blind_since: float | None = None

    async def check(self) -> list[Signal]:
        error = ""
        try:
            await self.source.ping()
        except (SystemdUnavailable, SystemdError) as exc:
            error = str(exc)
        if self.source.seen:
            self.ttl.pop("systemd:", None)
        if not error:
            self._blind_since = None
            status, message = SignalStatus.OK, "systemd answers again"
        elif not self.source.expected:
            self._blind_since = None
            return []  # a host without systemd
        else:
            now = self._clock()
            if self._blind_since is None:
                self._blind_since = now
            if now - self._blind_since < BLIND_AFTER_S:
                return []
            status, message = SignalStatus.FAILING, "monaitoring cannot see systemd"
        details = {"error": error, "advice": self.source.advice}
        return [
            Signal(
                source=self.SOURCE,
                subject="systemd",
                status=status,
                message=message,
                severity=Severity.MAJOR,
                details={k: v for k, v in details.items() if v},
            )
        ]
