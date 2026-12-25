"""Timers that do not start their job any more.

A timer that *fails* is found by the scan of the units (systemd.py). Here are the three
cases in which nothing is `failed` and still nothing happens:

1. switched on (an active target wants it) but stopped, for one hour;
2. its job, a oneshot service, does not end, so every further run is skipped;
3. it only counts from the last run of its job, and there never was one.

A timer that somebody disabled or removed is a decision of a person: nothing is said, and an
open incident ends without "Recovered". All that is remembered lives in memory: after a
restart of monaitoring the hour of case 1 starts again, and an open incident stays open.
Times of the monotonic clock are since the boot and stand still while the computer sleeps.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from ..config import SystemdDetector as SystemdSettings
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store
from . import IN_IGNORE_UNITS
from .systemd import SystemdError, SystemdUnavailable, UnitInfo, is_ignored
from .unitwords import command_name

SOURCE = "systemd-timer"
INTERVAL_S = 300
STOPPED_S = 3600  # stopped without a gap this long
HUNG_AT_LEAST_S = 3600  # and longer than twice the distance between two runs
HUNG_UNKNOWN_S = 3 * 86400  # when that distance is not known
CAUGHT_UP_S = 3600  # a missed run is made up for this soon after the start of the timer
NEVER = 2**64 - 1  # systemd's "no time", as 0 is

WANTED: dict[str, tuple[str, ...]] = {
    "Unit": (
        "LoadState",
        "ActiveState",
        "SubState",
        "WantedBy",
        "RequiredBy",
        "ConditionResult",
        "ConditionTimestamp",
        "Transient",
        "ActiveEnterTimestampMonotonic",
    ),
    "Timer": (
        "Unit",
        "LastTriggerUSec",
        "LastTriggerUSecMonotonic",
        "NextElapseUSecRealtime",
        "NextElapseUSecMonotonic",
        "TimersMonotonic",
        "TimersCalendar",
        "OnClockChange",
        "OnTimezoneChange",
        "Persistent",
        "RandomizedDelayUSec",
        "RemainAfterElapse",
    ),
}
JOB_WANTED: dict[str, tuple[str, ...]] = {
    "Unit": ("ActiveState", "InactiveExitTimestampMonotonic"),
    "Service": ("Type",),
}
_FROM_LAST_RUN = {"OnUnitActiveUSec", "OnUnitInactiveUSec"}


class TimerSource(Protocol):
    async def list_units(self) -> list[UnitInfo]: ...

    async def properties(
        self, unit: str, wanted: Mapping[str, Sequence[str]], path: str = ""
    ) -> dict[str, object]: ...


@dataclass(frozen=True)
class _Problem:
    message: str
    what_to_do: str
    job: str


@dataclass(frozen=True)
class _Off:
    """Nothing to watch here: an open incident ends without "Recovered"."""

    note: str


_OK = "ok"  # it works


def _time(value: object) -> int:
    return value if isinstance(value, int) and 0 < value < NEVER else 0


def _duration(seconds: float) -> str:
    for size, name in ((86400, "day"), (3600, "hour")):
        if seconds >= size:
            n = int(seconds // size)
            return f"{n} {name}{'' if n == 1 else 's'}"
    return f"{int(seconds // 60)} minutes"


def _caught_up(props: Mapping[str, object]) -> bool:
    """The last run may be one that was missed while the computer was off (`Persistent=true`).
    The next one can be minutes away, which says nothing about the usual distance."""
    last = _time(props.get("LastTriggerUSecMonotonic"))
    since = last - _time(props.get("ActiveEnterTimestampMonotonic"))
    late = _time(props.get("RandomizedDelayUSec")) + CAUGHT_UP_S * 1_000_000
    return bool(props.get("Persistent") and last and since <= late)


def _distance(props: Mapping[str, object]) -> float | None:
    """Seconds between the last run and the next, if the timer says both."""
    if _caught_up(props):
        return None
    found = []
    for next_key, last_key in (
        ("NextElapseUSecRealtime", "LastTriggerUSec"),
        ("NextElapseUSecMonotonic", "LastTriggerUSecMonotonic"),
    ):
        coming, last = _time(props.get(next_key)), _time(props.get(last_key))
        if coming and last and coming > last:
            found.append((coming - last) / 1e6)
    return min(found) if found else None


def _counts_from_a_run_that_never_was(props: Mapping[str, object]) -> bool:
    monotonic = props.get("TimersMonotonic")
    if not isinstance(monotonic, list) or not monotonic or props.get("TimersCalendar"):
        return False
    if props.get("OnClockChange") or props.get("OnTimezoneChange"):
        return False
    if _time(props.get("LastTriggerUSec")) or _time(props.get("LastTriggerUSecMonotonic")):
        return False
    # An entry is (name, ...): a tuple or list from D-Bus, or only the name (`_plain`).
    names = (e[0] if isinstance(e, list | tuple) else e for e in monotonic)
    return all(name in _FROM_LAST_RUN for name in names)


class TimersDetector:
    name = "systemd-timers"
    sources = (f"{SOURCE}:",)
    interval_s: float = INTERVAL_S

    def __init__(
        self,
        source: TimerSource,
        store: Store,
        cfg: SystemdSettings,
        close: Callable[[int, str, str, str], None],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.source = source
        self.store = store
        self.cfg = cfg
        self.close = close  # ends the incident of a subject without "recovered"
        self._clock = clock
        self._looked: float | None = None
        self._stopped: dict[str, float] = {}  # timer -> since when
        self._elapsed: set[str] = set()  # "never starts" at the last check
        # timer -> (when it was started, the longest time between two runs since then)
        self._distances: dict[str, tuple[int, float]] = {}
        self.broken: set[str] = set()  # reported by the last check

    def not_watched(self, key: str) -> str | None:
        ignored = is_ignored(key.partition(":")[2], self.cfg.ignore_units)
        return IN_IGNORE_UNITS if ignored else None

    async def check(self) -> list[Signal]:
        now = self._clock()
        if self._looked is not None and now - self._looked > 2 * self.interval_s:
            self._stopped.clear()  # not looked for a while: the hour has a gap
        open_ = self.store.active_failing_keys(f"{SOURCE}:")
        try:
            found = await self._look({subject for _, _, subject in open_}, now)
        except SystemdUnavailable:
            self._stopped.clear()
            self._elapsed.clear()
            return []
        self._looked = now
        for memory in (self._stopped, self._distances):
            for gone in memory.keys() - found.keys():
                del memory[gone]
        self._elapsed &= found.keys()
        self.broken = {n for n, verdict in found.items() if isinstance(verdict, _Problem)}
        signals = []
        ts = utcnow()
        for name, verdict in found.items():
            if isinstance(verdict, _Off):
                for incident_id, key, subject in open_:
                    if subject == name:
                        self.close(incident_id, key, subject, verdict.note)
            elif isinstance(verdict, _Problem):
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=name,
                        status=SignalStatus.FAILING,
                        message=verdict.message,
                        severity=Severity.MINOR,
                        ts=ts,
                        cause_marker=f"unit:{name}",
                        details={
                            "what_to_do": verdict.what_to_do,
                            "more": verdict.what_to_do,
                            "job": verdict.job,
                        },
                    )
                )
            elif verdict == _OK:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=name,
                        status=SignalStatus.OK,
                        message="the timer works",
                        ts=ts,
                    )
                )
        return signals

    async def _look(self, open_: set[str], now: float) -> dict[str, Any]:
        """A verdict for every timer: _Problem, _Off, _OK, or None for "cannot say yet"."""
        units = await self.source.list_units()
        targets = {
            u.name for u in units if u.name.endswith(".target") and u.active_state == "active"
        }
        paths = {u.name: u.path for u in units if u.name.endswith(".timer")}
        # systemd drops a unit from its list when nothing needs it: ask for those too.
        for name in open_:
            paths.setdefault(name, "")
        found: dict[str, Any] = {}
        for name, path in paths.items():
            if is_ignored(name, self.cfg.ignore_units):
                found[name] = _Off("this timer is in ignore_units")
                continue
            try:
                props = await self.source.properties(name, WANTED, path)
                found[name] = await self._judge(name, props, targets, now)
            except SystemdError:
                continue  # gone since the list
        return found

    async def _judge(
        self, name: str, props: Mapping[str, object], targets: set[str], now: float
    ) -> Any:
        state, sub = props.get("ActiveState"), props.get("SubState")
        job = str(props.get("Unit") or name.removesuffix(".timer") + ".service")
        if props.get("LoadState") in ("not-found", "masked") or props.get("Transient"):
            return _Off("this timer was removed")
        if state != "inactive":
            self._stopped.pop(name, None)
        if not (state == "active" and sub == "elapsed"):
            self._elapsed.discard(name)
        if state == "inactive":
            return self._stopped_one(name, job, props, targets, now)
        if state != "active":
            return None  # failed: the scan of the units tells it
        if sub == "waiting":
            if (distance := _distance(props)) is not None:
                started = _time(props.get("ActiveEnterTimestampMonotonic"))
                before = self._distances.get(name, (started, 0.0))
                longest = before[1] if before[0] == started else 0.0  # else: it was changed
                self._distances[name] = (started, max(distance, longest))
        elif sub == "running" and job.endswith(".service"):
            return await self._running(name, job, now)
        elif sub == "elapsed" and _counts_from_a_run_that_never_was(props):
            # Right after the boot the job may still be started by something else: twice.
            if name not in self._elapsed:
                self._elapsed.add(name)
                return None
            return _Problem(
                f"never starts: it counts from the last run of {job}, and there never was one",
                "Add OnBootSec=5min to its [Timer] section, then run: sudo systemctl "
                f"daemon-reload && sudo systemctl restart {command_name(name)}.",
                job,
            )
        return _OK

    def _stopped_one(
        self,
        name: str,
        job: str,
        props: Mapping[str, object],
        targets: set[str],
        now: float,
    ) -> Any:
        wanted_by: list[str] = []
        for key in ("WantedBy", "RequiredBy"):
            value = props.get(key)
            wanted_by += [str(v) for v in value] if isinstance(value, list) else []
        wanting = [w for w in wanted_by if w.endswith(".target")]
        if not wanting:
            self._stopped.pop(name, None)
            return _Off("this timer is switched off")
        if props.get("RemainAfterElapse") is False:
            self._stopped.pop(name, None)  # systemd stops it by itself after its last run
            return _Off("this timer ends after its last run")
        if props.get("ConditionTimestamp") and not props.get("ConditionResult"):
            self._stopped.pop(name, None)  # systemd tried, and a condition says no
            return _Off("a condition of this timer says that it is not to run here")
        if not targets.intersection(wanting):
            self._stopped.pop(name, None)
            return None
        if now - self._stopped.setdefault(name, now) < STOPPED_S:
            return None
        return _Problem(
            f"is switched on but stopped, so it does not start {job} any more",
            f"Run: sudo systemctl start {command_name(name)}. If you do not need it any more: "
            f"sudo systemctl disable {command_name(name)}.",
            job,
        )

    async def _running(self, name: str, job: str, now: float) -> Any:
        props = await self.source.properties(job, JOB_WANTED)
        if props.get("Type") != "oneshot" or props.get("ActiveState") != "activating":
            return _OK  # a timer that starts a daemon is no problem
        began = _time(props.get("InactiveExitTimestampMonotonic"))
        known = self._distances.get(name)
        limit = HUNG_UNKNOWN_S if known is None else max(2 * known[1], HUNG_AT_LEAST_S)
        if not began or (age := now - began / 1e6) <= limit:
            return None  # still working: neither a problem nor over
        return _Problem(
            f"its job {job} has been running for {_duration(age)}, and the timer starts no "
            "other run until it ends",
            f"See what it waits for: journalctl --unit={command_name(job)} -b. To end this "
            f"run: sudo systemctl stop {command_name(job)}. To limit later runs, set "
            f"TimeoutStartSec= in {job}.",
            job,
        )
