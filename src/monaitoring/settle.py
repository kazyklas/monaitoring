"""Settle periods: stay quiet while the host comes up after a boot or a NixOS rebuild.

Right after a boot, services take minutes to start; after `nixos-rebuild switch` (or
`test`), the changed units restart. Both turn the dashboard red for a while without anyone
having to act. Watchers notice these host events cheaply (a few file reads per sweep) and
record them in the store; while an event's window is open, the engine opens incidents as
usual but holds every notification and diagnosis, and announces what is still failing in
one summary when the window closes.

A restart of monaitoring itself is not a host event: the boot is identified by the
kernel's boot id and boot time, so an old boot never opens a new quiet period. The start-up
baseline (units already failed when monaitoring started) still applies, as before.

Watchers are pluggable (`HostWatcher`); non-NixOS hosts get boot detection only.

A pause is one more such event, only that a person starts it and says how long it lasts
(`settle.enabled` does not switch it off). It holds critical problems too, but only for the
first 4 hours: a pause that goes on must not keep quiet about them.

A planned pause (`notify_rules.pauses`) is the same pause, only that the clock starts it, once
for each window: `poll` sees that now is inside one.

Quiet hours (`notify_rules.quiet_hours`) are one more such time, one that comes back every day
and is read from the clock. They hold everything below critical; unlike the others they do
not make the AI wait (`settling` leaves them out).
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

from pydantic import AwareDatetime, BaseModel

from . import host
from .config import WEEKDAYS, PlannedPause, SettleConfig
from .hostzone import on_day
from .models import HostEvent, Severity
from .store import Store, is_storage_error

log = logging.getLogger(__name__)

# Read at call time, so tests (and odd hosts) can point them elsewhere.
PROC_DIR = Path("/proc")
CURRENT_SYSTEM = Path("/run/current-system")
NIX_PROFILES = host.NIX_PROFILES

# At boot the activation script creates /run/current-system; a "switch" that close to the
# boot time is the boot itself, not a rebuild.
BOOT_ACTIVATION_S = 300

CRITICAL_AFTER = timedelta(hours=4)  # from the start of a pause, critical problems are sent
# Before the summary of a pause whose end nobody saw (a restart, the computer slept), the
# checks run first: else it names what is over since long.
CHECKS_FIRST = timedelta(minutes=2)
LOOK_GAP = timedelta(seconds=90)  # longer between two looks: it was not watched


@dataclass(frozen=True)
class Found:
    """A host event a watcher saw; the store decides whether it is new (by `ident`)."""

    kind: str
    ts: datetime
    detail: str
    ident: str
    ref: str | None = None


class HostWatcher(Protocol):
    name: str

    def poll(self, now: datetime, store: Store) -> list[Found]: ...


def boot_time(proc: Path | None = None) -> datetime | None:
    """When the kernel booted (`btime` in /proc/stat; the host's, also in a container)."""
    try:
        for line in ((proc or PROC_DIR) / "stat").read_text().splitlines():
            if line.startswith("btime "):
                return datetime.fromtimestamp(int(line.split()[1]), UTC)
    except (OSError, ValueError, IndexError):
        return None
    return None


def boot_id(proc: Path | None = None) -> str | None:
    try:
        text = ((proc or PROC_DIR) / "sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return None
    return text if re.fullmatch(r"[0-9a-f-]{8,64}", text) else None


class BootWatcher:
    """One event per boot. The boot time does not change while we run, so it is read once;
    a restart of monaitoring finds the same boot id and records nothing new."""

    name = "boot"

    def __init__(self, proc: Path | None = None) -> None:
        self.proc = proc
        self._done = False

    def poll(self, now: datetime, store: Store) -> list[Found]:
        if self._done:
            return []
        self._done = True
        when = boot_time(self.proc)
        if when is None:
            log.info("settle: no boot time in /proc/stat; boot detection is off")
            return []
        # Without a boot id, the boot time rounded to 5 min: NTP can shift btime a little.
        ident = boot_id(self.proc) or f"btime:{int(when.timestamp()) // 300}"
        return [Found("boot", min(when, now), "host boot", f"boot:{ident}", ident)]


def nixos_generation_of(target: str, profiles: Path | None = None) -> int | None:
    """The newest system generation whose link points at `target` (a store path)."""
    found = [n for n, _, path in host.nixos_generations(profiles or NIX_PROFILES) if path == target]
    return max(found) if found else None


class NixosWatcher:
    """A change of /run/current-system: `nixos-rebuild switch` (a new generation) or `test`
    (no new generation; only the link moves). `nixos-rebuild boot` only adds a generation
    and restarts nothing, so it is not an event. One readlink and one lstat per poll."""

    name = "nixos"

    def __init__(
        self,
        current: Path | None = None,
        profiles: Path | None = None,
        proc: Path | None = None,
    ) -> None:
        self.current = current
        self.profiles = profiles
        self.proc = proc
        self._last: tuple[str, float] | None = None

    def _read(self) -> tuple[str, float] | None:
        """(system store path, when the link was set). /run/current-system first; else the
        `system` profile link, for a container where /run/current-system cannot be mounted
        as a link (a bind mount resolves it). That fallback cannot tell `switch` from
        `boot`, so there a new generation counts as a rebuild."""
        try:
            link = self.current or CURRENT_SYSTEM
            return os.readlink(link), link.lstat().st_mtime
        except OSError:
            pass
        profiles = self.profiles or NIX_PROFILES
        try:
            generation = profiles / os.readlink(profiles / "system")
            return os.readlink(generation), generation.lstat().st_mtime
        except OSError:
            return None  # not NixOS (or nothing mounted into the container)

    def poll(self, now: datetime, store: Store) -> list[Found]:
        read = self._read()
        if read is None:
            return []
        target, mtime = read
        state = (target, mtime)
        previous, self._last = self._last, state
        if previous == state:
            return []
        when = min(datetime.fromtimestamp(mtime, UTC), now)
        if previous is None:
            # First look since monaitoring started (often restarted by the switch itself).
            booted = boot_time(self.proc)
            if booted is not None and abs((when - booted).total_seconds()) < BOOT_ACTIVATION_S:
                return []  # the boot's own activation
            if store.last_host_event_ref("rebuild") == target:
                return []  # already recorded before this restart
        elif previous[0] == target:
            return []  # the activation ran again with the same system: nothing restarted
        generation = nixos_generation_of(target, self.profiles)
        if generation is not None:
            detail = f"NixOS rebuild to generation {generation}"
        else:
            detail = "NixOS switch without a new generation (nixos-rebuild test)"
        return [Found("rebuild", when, detail, f"rebuild:{target}:{int(mtime)}", target)]


def window(
    times: str, now: datetime, days: Sequence[str] | None = None
) -> tuple[datetime, datetime] | None:
    """(start, end) of the window `times` (HH:MM-HH:MM on the wall clock) that `now` is in,
    else None. With `days` it begins only on those."""
    start, stop = times.split("-")
    first, last = (int(x[:2]) * 60 + int(x[3:]) for x in (start, stop))
    length = timedelta(minutes=(last - first) % 1440)
    today = now.astimezone().date()
    for day in (today, today - timedelta(days=1)):
        if days and WEEKDAYS[day.weekday()] not in days:
            continue
        since = on_day(day, start)
        end = on_day(day + timedelta(days=stop < start), stop)
        if end <= since:  # the clocks go forward over a part of it: it keeps its length
            end = since + length
        if since <= now < end:
            return since, end
    return None


class SettleStatus(BaseModel):
    """What the dashboard banner shows (GET /api/settle)."""

    enabled: bool
    active: bool
    until: AwareDatetime | None = None
    cause: HostEvent | None = None
    notify_critical: bool = False
    # Quiet hours go on after `until`: below critical nothing is sent up to then.
    quiet_until: AwareDatetime | None = None
    demo: bool = False  # only `monaitoring demo`: the frame says that nothing here is real


class Settle:
    """Settle periods from the recorded host events. State lives in the store, so a restart
    of monaitoring in the middle of a quiet period keeps it, and an old boot never starts
    one."""

    def __init__(
        self,
        cfg: SettleConfig,
        store: Store,
        watchers: list[HostWatcher] | None = None,
        *,
        quiet_hours: str | None = None,
        pauses: list[PlannedPause] | None = None,
    ) -> None:
        self.quiet_hours = quiet_hours
        self.pauses = pauses or []
        self.cfg = cfg
        self.store = store
        self.watchers: list[HostWatcher] = (
            watchers if watchers is not None else [BootWatcher(), NixosWatcher()]
        )
        # Seen, but the database did not take them (a full disk). A watcher reports an event
        # once, so they are saved from here at the next poll that can.
        self._unsaved: list[Found] = []
        self._looked: datetime | None = None
        self._ready_at: datetime | None = None

    @property
    def enabled(self) -> bool:
        return self.cfg.enabled

    @property
    def notify_critical(self) -> bool:
        return self.cfg.notify_critical

    def poll(self, now: datetime) -> list[HostEvent]:
        """Ask every watcher; record and return the events that are new. Start or lengthen
        the pause of a planned window."""
        if self._looked is None or not timedelta(0) <= now - self._looked <= LOOK_GAP:
            self._ready_at = now + CHECKS_FIRST
        self._looked = now
        planned = self._start_planned(now)
        if not self.enabled:
            return planned
        waiting, self._unsaved = self._unsaved, []
        found = list(waiting)
        for watcher in self.watchers:
            try:
                found += watcher.poll(now, self.store)
            except Exception:  # a watcher must never take the sweep down
                log.exception("settle: watcher %s failed", watcher.name)
        new = planned
        for f in found:
            try:
                event = self.store.add_host_event(f.kind, f.ts, f.detail, f.ident, f.ref)
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                if f not in waiting:
                    log.warning("settle: could not save the %s yet", f.detail)
                self._unsaved.append(f)
                continue
            if event is not None:
                new.append(event)
                if self.cfg.window(f.kind) and now < f.ts + timedelta(
                    seconds=self.cfg.window(f.kind)
                ):
                    log.info(
                        "settle: %s at %s; notifications wait until %s",
                        f.detail,
                        f.ts.isoformat(timespec="seconds"),
                        (f.ts + timedelta(seconds=self.cfg.window(f.kind))).isoformat(
                            timespec="seconds"
                        ),
                    )
                else:
                    log.info("settle: recorded %s at %s", f.detail, f.ts.isoformat())
        return new

    def _start_planned(self, now: datetime) -> list[HostEvent]:
        out: list[HostEvent] = []
        inside = [(found, p) for p in self.pauses if (found := window(p.time, now, p.days))]
        for (since, end), pause in sorted(inside, key=lambda x: x[0]):
            try:
                event = self.store.planned_pause(now, since, end, pause.reason or "planned")
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                continue  # the store has logged it; the next look tries again
            if event is not None and event.until is not None:
                log.info(
                    "planned pause until %s", event.until.astimezone().isoformat(timespec="minutes")
                )
                out.append(event)
        return out

    def _recent(self, now: datetime, horizon_s: int) -> list[HostEvent]:
        since = now - timedelta(seconds=horizon_s)
        return self.store.host_events(since, limit=20, pauses=False)

    def pause(self, now: datetime, minutes: int, reason: str) -> HostEvent:
        """Start a pause, or replace the running one."""
        return self.store.start_pause(now, now + timedelta(minutes=minutes), reason)

    def resume(self, now: datetime) -> bool:
        """End the running pause. False when none runs."""
        return self.store.end_pause(now)

    def paused(self, now: datetime) -> HostEvent | None:
        return self.store.running_pause(now)

    def paused_by_hand(self, now: datetime) -> HostEvent | None:
        """The running pause, unless the clock started it: then nobody is at the computer,
        and it is no news."""
        pause = self.paused(now)
        return None if pause is None or self.store.is_planned(pause.id) else pause

    def ready(self, now: datetime) -> bool:
        """Have the checks had their time since monaitoring started or woke up?"""
        return self._ready_at is None or now >= self._ready_at

    def night(self, now: datetime) -> tuple[datetime, datetime] | None:
        """(start, end) of the quiet hours that `now` is in, else None."""
        return window(self.quiet_hours, now) if self.quiet_hours else None

    def _waits_for_checks(self, now: datetime) -> bool:
        """A summary is owed and nobody has looked yet what is still broken. Not in quiet
        hours, where no summary is made anyway."""
        if self.ready(now) or self.night(now) is not None:
            return False
        return self.store.owed_pause() is not None or self.store.night_owed() is not None

    def settling(self, now: datetime) -> bool:
        """A quiet time after a boot or rebuild, a pause, or a summary that waits for the
        checks. Quiet hours alone are not."""
        return self._period(now)[0] is not None or self._waits_for_checks(now)

    def holding(self, now: datetime) -> bool:
        """Is the summary of what was held still to wait?"""
        return self.settling(now) or self.night(now) is not None

    def _period(self, now: datetime) -> tuple[datetime | None, HostEvent | None]:
        """(end, cause) of the boot, rebuild or pause that holds now."""
        until: datetime | None = None
        cause: HostEvent | None = None
        if self.enabled:
            horizon = max(self.cfg.boot_s, self.cfg.rebuild_s)
            for event in self._recent(now, horizon):  # newest first
                end = event.ts + timedelta(seconds=self.cfg.window(event.kind))
                if end > now and (until is None or end > until):
                    until = end
                    cause = cause or event
        pause = self.paused(now)
        if pause is not None and pause.until is not None:
            until = max(until or pause.until, pause.until)
            cause = pause
        return until, cause

    def status(self, now: datetime) -> SettleStatus:
        until, cause = self._period(now)
        night, quiet_until = self.night(now), None
        if night is not None:
            since, end = night
            if until is None:
                until = end
                cause = HostEvent(
                    id=0, kind="quiet_hours", ts=since, detail="quiet hours", until=end
                )
            elif end > until:
                quiet_until = end
        return SettleStatus(
            enabled=self.enabled,
            active=until is not None,
            until=until,
            cause=cause,
            notify_critical=self.cfg.notify_critical,
            quiet_until=quiet_until,
        )

    def active(self, now: datetime) -> bool:
        return self.status(now).active

    def settling_for(self, severity: Severity, now: datetime) -> bool:
        """Is an incident of this severity held by a boot, rebuild or pause? Then the AI
        waits too."""
        pause = self.paused(now)
        if pause is not None:  # `notify_critical` is about boots and rebuilds only
            return not (severity is Severity.CRITICAL and now - pause.ts >= CRITICAL_AFTER)
        if self.cfg.notify_critical and severity is Severity.CRITICAL:
            return self._waits_for_checks(now)
        return self.settling(now)

    def quiet_for(self, severity: Severity, now: datetime) -> bool:
        """Hold notifications for an incident of this severity now?"""
        if self.settling_for(severity, now):
            return True
        return severity is not Severity.CRITICAL and self.night(now) is not None

    def cause_of(self, at: datetime) -> HostEvent | None:
        """The pause that was running at `at`, else the newest boot or rebuild that `at`
        falls shortly after."""
        if pause := self.store.pause_at(at):
            return pause  # "somebody was working on it" says the most
        if not self.enabled:
            return None
        horizon = max(self.cfg.attribute_s, self.cfg.boot_s, self.cfg.rebuild_s)
        for event in self._recent(at, horizon):
            span = max(self.cfg.attribute_s, self.cfg.window(event.kind))
            if event.ts <= at <= event.ts + timedelta(seconds=span):
                return event
        return None


def describe(event: HostEvent, *, at: datetime | None = None) -> str:
    """ "host boot at 09:12" / "opened 3 min after the NixOS rebuild ... at 09:12"."""
    when = event.ts.astimezone().strftime("%H:%M")
    if event.kind == "pause":
        what, reason = "monaitoring was paused", f" ({event.detail})" if event.detail else ""
    else:
        what, reason = event.detail, ""
    if at is None:
        return f"{what} at {when}{reason}"
    mins = max(0, round((at - event.ts).total_seconds() / 60))
    article = "" if event.kind == "pause" else "the "
    return f"opened {mins} min after {article}{what} at {when}{reason}"
