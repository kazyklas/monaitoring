"""Incident engine: correlate, dedupe, open, recover, fold flapping.

Pure bookkeeping on the store, synchronous, and run on the event loop, so two signals can
never interleave. It decides *whether* the user should hear something and records what
they were last told (`user_state`); the notifier layer only delivers.

Rules, in one place:
- An open incident is found by the watched thing (`source:subject`), never by message text.
- A symptom with a cause marker joins any incident with that marker that saw a signal in
  the last `cause_window_s`.
- A failure within `reopen_window_s` of recovery reopens the same incident.
- Recovery pushes wait `recovery_holddown_s` (the whole reopen window while flapping), so
  the user's last push never says "recovered" while the thing is down.
- Baseline signals (problems that predate this start of monaitoring) open incidents as
  usual, but the next sweep announces all of them in one summary push.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from .config import NotifyRules
from .models import Incident, IncidentState, Signal, SignalStatus, UserState
from .store import Store


class EventKind(StrEnum):
    OPENED = "opened"
    REOPENED = "reopened"
    FLAPPING = "flapping"
    ESCALATED = "escalated"
    UPDATED = "updated"  # a symptom joined an existing incident
    RECOVERED = "recovered"
    BASELINE = "baseline"  # one summary of what was already broken at start
    IMPROVED = "improved"  # tier 2 found a different cause
    # A push-style failure went silent and was closed without a recovery. The user is not
    # told (nothing is known to have recovered), but an open on-call page is resolved.
    EXPIRED = "expired"


@dataclass(frozen=True)
class Event:
    kind: EventKind
    incident: Incident
    notify: bool  # the engine already recorded that the user will be told
    # BASELINE only: every subject the summary covers; `incident` is the first of them.
    subjects: tuple[str, ...] = ()
    # The diagnosis result (summary, probable_cause, ...) when one is ready.
    diagnosis: dict[str, Any] | None = None
    # Not for the user (muted), but an on-call page raised before the mute must still be
    # resolved, or it stays open in PagerDuty & co. forever.
    page_only: bool = False

    def with_diagnosis(self, diagnosis: dict[str, Any] | None, incident: Incident) -> Event:
        return replace(self, diagnosis=diagnosis, incident=incident)


class Engine:
    def __init__(self, store: Store, rules: NotifyRules, ttl: dict[str, int] | None = None) -> None:
        self.store = store
        self.rules = rules
        # Sources that only ever push failures (apps, hooks) have no "ok" signal; their
        # subjects recover after this many seconds of silence. Maps key prefix -> seconds.
        self.ttl: dict[str, int] = dict(ttl or {})
        # Incidents opened by baseline signals, waiting for the summary push in sweep().
        self._baseline: list[int] = []

    def process(self, signal: Signal) -> list[Event]:
        if signal.status is SignalStatus.FAILING:
            return self._failing(signal)
        return self._ok(signal)

    # -- failing -------------------------------------------------------------------------

    def _failing(self, signal: Signal) -> list[Event]:
        now = signal.ts
        key = signal.key

        incident = self.store.find_active_by_key(key)
        if incident is None and signal.cause_marker:
            since = now - timedelta(seconds=self.rules.cause_window_s)
            incident = self.store.find_active_by_marker(signal.cause_marker, since)
        if incident is not None:
            if signal.baseline and incident.user_state is None and not incident.muted:
                self._hold_for_summary(incident.id)  # e.g. left unannounced by a crash
            return self._join(incident, signal)

        recovered = self.store.find_recovered_by_key(
            key, now - timedelta(seconds=self.rules.reopen_window_s)
        )
        if recovered is not None:
            return self._reopen(recovered, signal)

        title = f"{signal.subject}: {signal.message}" if signal.message else signal.subject
        muted = self.store.muted_keys(now).get(key) is not None
        held = signal.baseline and not muted  # announced by the next sweep, in one summary
        incident = self.store.create_incident(
            fingerprint=signal.fingerprint,
            title=title[:200],
            severity=signal.severity,
            opened_at=now,
            key=key,
            subject=signal.subject,
            message=signal.message,
            cause_marker=signal.cause_marker,
            user_state=None if muted or held else UserState.DOWN,
        )
        self.store.add_signal(signal, incident.id)
        if held:
            self._hold_for_summary(incident.id)
        return [Event(EventKind.OPENED, incident, notify=not muted and not held)]

    def _hold_for_summary(self, incident_id: int) -> None:
        if incident_id not in self._baseline:
            self._baseline.append(incident_id)

    def _join(self, incident: Incident, signal: Signal) -> list[Event]:
        touch = self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        if (
            touch.is_new
            or not touch.was_failing
            or self.store.should_log_signal(incident.id, signal.key, signal)
        ):
            self.store.add_signal(signal, incident.id)
        if signal.severity.rank > incident.severity.rank:
            self.store.raise_severity(incident.id, signal.severity)
            updated = self.store.get_incident(incident.id, signal.ts)
            notify = not updated.muted
            if notify:
                self.store.set_user_state(incident.id, UserState.DOWN)
            return [Event(EventKind.ESCALATED, updated, notify=notify)]
        return [Event(EventKind.UPDATED, self.store.get_incident(incident.id, signal.ts), False)]

    def _reopen(self, incident: Incident, signal: Signal) -> list[Event]:
        now = signal.ts
        self.store.set_state(incident.id, IncidentState.OPEN, now)
        self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        self.store.add_signal(signal, incident.id)
        flaps = self.store.record_reopen(incident.id, now, self.rules.flap_window_s)
        flapping = flaps >= self.rules.flap_threshold
        newly_flapping = flapping and not incident.flapping
        self.store.set_flapping(incident.id, flapping)
        updated = self.store.get_incident(incident.id, now)

        # Tell the user unless their last word is already "down", or the incident is
        # flapping (then exactly one notice, when flapping starts).
        needs_word = incident.user_state is not UserState.DOWN
        if flapping:
            notify = newly_flapping and not updated.muted
            kind = EventKind.FLAPPING
        else:
            notify = needs_word and not updated.muted
            kind = EventKind.REOPENED
        if notify:
            self.store.set_user_state(incident.id, UserState.DOWN)
            updated = self.store.get_incident(incident.id, now)
        return [Event(kind, updated, notify=notify)]

    # -- ok ------------------------------------------------------------------------------

    def _ok(self, signal: Signal) -> list[Event]:
        """Clear `key`. The engine does nothing if nothing was failing, so detectors can
        (and should) send OK on every healthy check; that is what makes restarts safe."""
        incident = self.store.find_active_by_key(signal.key)
        if incident is None or signal.key not in self.store.failing_keys(incident.id):
            return []  # nothing to clear: stay silent and leave the history alone
        self.store.add_signal(signal, incident.id)
        remaining = self.store.clear_subject(incident.id, signal.key, signal.ts)
        if remaining:
            return []
        self.store.set_state(incident.id, IncidentState.RECOVERED, signal.ts)
        # The recovery push is decided later, by sweep(), after the hold-down.
        return [Event(EventKind.RECOVERED, self.store.get_incident(incident.id, signal.ts), False)]

    # -- housekeeping --------------------------------------------------------------------

    def sweep(self, now: datetime) -> list[Event]:
        """Periodic work: expire silent push-style failures, send due recovery pushes,
        resolve incidents that stayed recovered. Returns events that need delivery."""
        events: list[Event] = []
        events += self._expire_quiet(now)
        events += self._announce_baseline(now)
        events += self._announce_unmuted(now)
        events += self._recovery_pushes(now)
        self._resolve_quiet(now)
        return events

    def _expire_quiet(self, now: datetime) -> list[Event]:
        """Close push-style failures that went silent. As far as we know nothing recovered, so
        this is deliberately not a "Recovered" push: the incident is just closed, and the next
        failure opens (and announces) a new one. On-call tools still get a resolve (a
        `page_only` EXPIRED event): the closed incident's page would otherwise stay open
        forever, and the next failure pages again under a new key."""
        out: list[Event] = []
        for prefix, ttl in self.ttl.items():
            for incident_id, key, subject in self.store.stale_failing(
                [prefix], now - timedelta(seconds=ttl)
            ):
                source = key[: len(key) - len(subject) - 1]
                note = f"no reports for {ttl} s, closed without a recovery"
                self.store.add_signal(
                    Signal(
                        source=source,
                        subject=subject,
                        status=SignalStatus.OK,
                        message=note,
                        ts=now,
                    ),
                    incident_id,
                )
                if self.store.clear_subject(incident_id, key, now) == 0:
                    self.store.set_state(incident_id, IncidentState.RESOLVED, now)
                    closed = self.store.get_incident(incident_id, now)
                    if closed.user_state is UserState.DOWN:  # a page can be open
                        out.append(Event(EventKind.EXPIRED, closed, notify=False, page_only=True))
        return out

    def _recovery_pushes(self, now: datetime) -> list[Event]:
        out: list[Event] = []
        for incident in self.store.recovered_incidents():
            if incident.user_state is not UserState.DOWN or incident.recovered_at is None:
                continue
            if (now - incident.recovered_at).total_seconds() < self._holddown(incident, now):
                continue
            muted = self.store.is_muted(incident.id, now)
            self.store.set_user_state(incident.id, UserState.RECOVERED)
            updated = self.store.get_incident(incident.id, now)
            out.append(Event(EventKind.RECOVERED, updated, notify=not muted, page_only=muted))
        return out

    def _announce_baseline(self, now: datetime) -> list[Event]:
        """One push for everything that was already broken when monaitoring started, instead
        of one each. Each stays its own incident and behaves normally from here on. Incidents
        that recovered or were muted in the meantime are left out: the user was never told
        about them, so there is nothing to take back (a muted one is announced when its mute
        ends, like any other)."""
        held, self._baseline = self._baseline, []
        told: list[Incident] = []
        for incident_id in held:
            incident = self.store.get_incident(incident_id, now)
            active = incident.state in (IncidentState.OPEN, IncidentState.DIAGNOSED)
            if active and incident.user_state is None and not incident.muted:
                self.store.set_user_state(incident_id, UserState.DOWN)
                told.append(incident)
        if not told:
            return []
        first = self.store.get_incident(told[0].id, now)
        subjects = tuple(i.affected[0] for i in told if i.affected)
        return [Event(EventKind.BASELINE, first, notify=True, subjects=subjects)]

    def _announce_unmuted(self, now: datetime) -> list[Event]:
        """An incident that opened while muted and is still down when the mute ends has never
        been announced; the user would otherwise never hear about it."""
        out: list[Event] = []
        for incident in self.store.unannounced_incidents():
            if self.store.is_muted(incident.id, now):
                continue
            self.store.set_user_state(incident.id, UserState.DOWN)
            out.append(Event(EventKind.OPENED, self.store.get_incident(incident.id, now), True))
        return out

    def _holddown(self, incident: Incident, now: datetime) -> float:
        """How long a recovery must hold before it is pushed: longer after each bounce."""
        if incident.flapping:
            return self.rules.reopen_window_s
        bounces = self.store.reopen_count(incident.id, now, self.rules.flap_window_s)
        return min(self.rules.reopen_window_s, self.rules.recovery_holddown_s * 2**bounces)

    def _resolve_quiet(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=self.rules.reopen_window_s)
        for incident in self.store.recovered_incidents():
            if incident.recovered_at and incident.recovered_at < cutoff:
                self.store.set_state(incident.id, IncidentState.RESOLVED, now)

    def resolve_by_hand(self, incident_id: int, now: datetime) -> Incident:
        """Manual resolve. If the thing is still failing, its next signal opens a *new*
        incident and push: resolving means "this one is dealt with", not "stay quiet"
        (use mute for that). The API refuses it (409) for a systemd unit that is still
        failed or crash-looping, where that would happen within 30 seconds."""
        self.store.set_state(incident_id, IncidentState.RESOLVED, now)
        return self.store.get_incident(incident_id, now)
