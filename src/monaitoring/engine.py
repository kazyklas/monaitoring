"""Incident engine: correlate, dedupe, open, recover, fold flapping.

Pure bookkeeping on the store, synchronous, and run on the event loop, so two signals can
never interleave. It decides *whether* the user should hear something and records what
they were last told (`user_state`); the notifier layer only delivers.

Rules, in one place:
- An open incident is found by the watched thing (`source:subject`), never by message text.
- A symptom with a cause marker joins any incident with that marker that saw a signal in
  the last `cause_window_s`.
- A symptom of a service (`service_of`, see topology.py) joins the incident of that service
  that saw a signal in the last `cause_window_s`: an incident that is only about it, or one
  in which the service already fails with something at least as telling. Never a muted one,
  never a muted thing, never a failure to resolve a name. A second website of a service
  explains nothing about the first: it joins only if a container or unit of the service
  fails there too (or did within `cause_window_s`), or the outage is that young.
- A failure within `reopen_window_s` of recovery reopens the same incident. A symptom of a
  service whose recovery is less than `cause_window_s` old and not told yet opens that
  incident again, without a message.
- When everything of a service that can say "ok" is healthy, its log errors and kills are
  cleared with it. Log lines written before "Recovered" is sent belong to that outage and
  only go into the history. A kill read before then names the reason in that "Recovered".
  A muted incident swallows neither.
- Recovery pushes wait `recovery_holddown_s` (the whole reopen window while flapping), so
  the user's last push never says "recovered" while the thing is down.
- Baseline signals (problems that predate this start of monaitoring) open incidents as
  usual, but the next sweep announces all of them in one summary push.
- During a settle period (after a host boot or a NixOS rebuild, see settle.py) incidents
  open as usual but nothing is announced and no diagnosis starts; when it ends, whatever is
  still failing goes out in one summary (the baseline summary, with the host event as its
  cause), and what recovered meanwhile stays silent.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from .config import NotifyRules
from .models import (
    HostEvent,
    Incident,
    IncidentState,
    Severity,
    Signal,
    SignalStatus,
    UserState,
    incident_title,
    normalise_message,
)
from .store import Store, Watched, is_storage_error

if TYPE_CHECKING:
    from .settle import Settle

log = logging.getLogger(__name__)

# How much a symptom says about what happened; the most telling one gives the title. Only
# sources that can belong to a service are here.
TELLING = {"oom": 3, "container": 2, "systemd": 2, "systemd-restart": 2, "probe": 1, "journal": 0}
# Sources that report what happened and seldom or never "ok": when the service is healthy
# again they must not keep its incident open, and they never open it again by themselves.
FOLLOWERS = ("journal", "oom")
# What runs behind a website.
BEHIND = ("container", "systemd", "systemd-restart")


def _source(key: str, subject: str) -> str:
    return key[: len(key) - len(subject) - 1]


def _no_service(source: str, subject: str) -> str | None:
    return None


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
    # BASELINE only: the ids behind `subjects`.
    incident_ids: tuple[int, ...] = ()
    # BASELINE only: the boot or rebuild whose settle period this summary closes.
    settle: HostEvent | None = None
    # Opened or reopened during a settle period: no diagnosis yet (it starts when the
    # period ends and the incident is still failing).
    quiet: bool = False

    def with_diagnosis(self, diagnosis: dict[str, Any] | None, incident: Incident) -> Event:
        return replace(self, diagnosis=diagnosis, incident=incident)


class Engine:
    def __init__(
        self,
        store: Store,
        rules: NotifyRules,
        ttl: dict[str, int] | None = None,
        settle: Settle | None = None,
        service_of: Callable[[str, str], str | None] = _no_service,
    ) -> None:
        self.service_of = service_of
        # Old log lines already put into a history: once each, not at every check.
        self._old_lines: deque[tuple[int, str, datetime]] = deque(maxlen=256)
        self.store = store
        self.rules = rules
        self.settle = settle
        # The host event of the settle period seen by the last sweep (None: not settling).
        self._settling: HostEvent | None = None
        # Sources that only ever push failures (apps, hooks) have no "ok" signal; their
        # subjects recover after this many seconds of silence. Maps key prefix -> seconds.
        self.ttl: dict[str, int] = dict(ttl or {})
        # Incidents opened by baseline signals, waiting for the summary push in sweep().
        self._baseline: list[int] = []

    def _quiet(self, severity: Severity, now: datetime) -> bool:
        return self.settle is not None and self.settle.quiet_for(severity, now)

    def _settle_active(self, now: datetime) -> bool:
        return self.settle is not None and self.settle.active(now)

    def process(self, signal: Signal) -> list[Event]:
        if signal.status is SignalStatus.FAILING:
            return self._failing(signal)
        return self._ok(signal)

    # -- failing -------------------------------------------------------------------------

    def _failing(self, signal: Signal) -> list[Event]:
        now = signal.ts
        key = signal.key

        service = self.service_of(signal.source, signal.subject)
        incident = self.store.find_active_by_key(key)
        if signal.source == "journal" and service and signal.since:
            if self._only_old_lines(signal, service, incident):
                return []
        if incident is None and signal.source == "oom" and service:
            if key not in self.store.muted_keys(now):
                late = self._late_kill(signal, service)
                if late is not None:
                    return late

        if incident is None and signal.cause_marker:
            since = now - timedelta(seconds=self.rules.cause_window_s)
            incident = self.store.find_active_by_marker(signal.cause_marker, since)
        quiet = self._quiet(signal.severity, now)
        recovered = None
        if incident is None:
            recovered = self.store.find_recovered_by_key(
                key, now - timedelta(seconds=self.rules.reopen_window_s)
            )
            # "Down" is still the last word about this very thing: it comes first, or
            # "Recovered" would be sent while it is down.
            untold = recovered is not None and recovered.user_state is UserState.DOWN
            joinable = (
                not untold
                and service is not None
                # A name that cannot be resolved says nothing about the service.
                and signal.cause_marker != "dns"
                and key not in self.store.muted_keys(now)
            )
            if joinable:
                assert service is not None
                incident = self._active_of_service(signal, service)
        if incident is not None:
            unannounced = incident.user_state is None and not incident.muted
            if (signal.baseline or quiet) and unannounced:
                self._hold_for_summary(incident.id)  # e.g. left unannounced by a crash
            return self._join(incident, signal)

        if joinable and signal.source not in FOLLOWERS:
            assert service is not None
            resumed = self._recovering_of_service(signal, service)
            if resumed is not None:
                self.store.set_state(resumed.id, IncidentState.OPEN, now, resume=True)
                return self._join(self.store.get_incident(resumed.id, now), signal, resumed=True)
        if recovered is not None:
            return self._reopen(recovered, signal, quiet)

        muted = self.store.muted_keys(now).get(key) is not None
        # Announced in one summary: by the next sweep, or when the settle period ends.
        held = (signal.baseline or quiet) and not muted
        cause = self.settle.cause_of(now) if self.settle is not None else None
        incident = self.store.create_incident(
            fingerprint=signal.fingerprint,
            title=incident_title(signal.subject, signal.message),
            severity=signal.severity,
            opened_at=now,
            key=key,
            subject=signal.subject,
            message=signal.message,
            cause_marker=signal.cause_marker,
            user_state=None if muted or held else UserState.DOWN,
            host_event_id=cause.id if cause else None,
        )
        # The incident is saved as announced by now. If only this history line does not fit
        # (a nearly full disk), the push must still go out: no later signal would send it.
        try:
            self.store.add_signal(signal, incident.id)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("#%d: its first history line could not be saved", incident.id)
        if held:
            self._hold_for_summary(incident.id)
        return [Event(EventKind.OPENED, incident, notify=not muted and not held, quiet=quiet)]

    def _about(self, subjects: list[Watched], service: str) -> list[tuple[str, Watched]]:
        """(source, subject) of what belongs to `service`."""
        return [
            (_source(w.key, w.subject), w)
            for w in subjects
            if self.service_of(_source(w.key, w.subject), w.subject) == service
        ]

    def _explains(
        self, incident: Incident, mine: list[tuple[str, Watched]], signal: Signal
    ) -> bool:
        """Whether a failing website belongs to an incident in which another website of its
        service fails (or failed, once it recovered). One check says nothing about another:
        there must be a container or unit behind both, or both must fail at about the same
        time. Else the second problem would go unnoticed."""
        recovered = incident.state is IncidentState.RECOVERED
        if signal.source != "probe" or not any(
            source == "probe" and w.key != signal.key and (w.failing or recovered)
            for source, w in mine
        ):
            return True
        since = signal.ts - timedelta(seconds=self.rules.cause_window_s)
        return incident.down_since >= since or any(
            source in BEHIND and (w.failing or w.seen >= since) for source, w in mine
        )

    def _active_of_service(self, signal: Signal, service: str) -> Incident | None:
        """The incident a symptom of `service` belongs to: one that is only about the
        service, else one in which the service fails with something at least as telling."""
        since = signal.ts - timedelta(seconds=self.rules.cause_window_s)
        groups = self.store.active_subjects(since)
        telling = TELLING.get(signal.source, 0)
        partly: Incident | None = None
        for incident_id in sorted(groups, reverse=True):
            mine = self._about(groups[incident_id], service)
            only = len(mine) == len(groups[incident_id])
            if not only and not any(w.failing and TELLING.get(s, 0) >= telling for s, w in mine):
                continue
            incident = self.store.get_incident(incident_id, signal.ts)
            if incident.muted or not self._explains(incident, mine, signal):
                continue
            if only:
                return incident
            partly = partly or incident
        return partly

    def _recovering_of_service(self, signal: Signal, service: str) -> Incident | None:
        """An incident only about `service` that recovered a moment ago, before the user
        heard of it: a container that runs again while its site does not answer yet."""
        since = signal.ts - timedelta(seconds=self.rules.cause_window_s)
        groups = self.store.recovered_subjects(since)
        for incident_id in sorted(groups, reverse=True):
            mine = self._about(groups[incident_id], service)
            if len(mine) == len(groups[incident_id]):
                incident = self.store.get_incident(incident_id, signal.ts)
                if not incident.muted and self._explains(incident, mine, signal):
                    return incident
        return None

    def _late_kill(self, signal: Signal, service: str) -> list[Event] | None:
        """A kill is often read after its service runs again. While "Recovered" is not sent
        yet, it goes into that incident and names the reason there."""
        incident = self._recovering_of_service(signal, service)
        # A notifier for major problems only would never hear of a kill in a minor one.
        if incident is None or incident.severity.rank < signal.severity.rank:
            return None
        self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        self.store.clear_subject(incident.id, signal.key, signal.ts)  # it is over already
        self.store.add_signal(signal, incident.id)
        incident = self._set_title(incident, signal)
        return [Event(EventKind.UPDATED, incident, False)]

    def _only_old_lines(self, signal: Signal, service: str, active: Incident | None) -> bool:
        """Whether these log errors rest on lines of an outage that is over: everything of
        the service that can say "ok" is healthy, and they were written before that, or
        before "Recovered" is sent (a service logs errors while it starts)."""
        assert signal.since is not None
        if active is not None and signal.key in self.store.failing_keys(active.id):
            return False
        # "Recovered" waits at most `reopen_window_s`: older outages cannot explain them.
        earliest = signal.since - timedelta(seconds=self.rules.reopen_window_s)
        for incident_id, subjects in sorted(
            self.store.cleared_since(earliest).items(), reverse=True
        ):
            mine = self._about(subjects, service)
            if not any(source not in FOLLOWERS for source, _ in mine):
                continue  # only the log: new lines are news
            if any(w.failing for _, w in mine):
                continue
            incident = self.store.get_incident(incident_id, signal.ts)
            over = max(w.seen for _, w in mine)
            if incident.recovered_at is not None:
                holddown = timedelta(seconds=self._holddown(incident, signal.ts))
                over = incident.recovered_at + holddown
            if incident.muted or over < signal.since:
                continue
            noted = (incident_id, signal.key, over)
            if noted not in self._old_lines:
                self.store.add_signal(signal, incident_id)
                self._old_lines.append(noted)
            return True
        return False

    def _hold_for_summary(self, incident_id: int) -> None:
        if incident_id not in self._baseline:
            self._baseline.append(incident_id)

    def _join(self, incident: Incident, signal: Signal, resumed: bool = False) -> list[Event]:
        # Asked before this subject is added: is it the first of its source here?
        headline = signal.headline and not any(
            key.startswith(f"{signal.source}:") for key, _, _ in self.store.subjects_of(incident.id)
        )
        touch = self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        if (
            touch.is_new
            or not touch.was_failing
            or self.store.should_log_signal(incident.id, signal.key, signal)
        ):
            self.store.add_signal(signal, incident.id)
        incident = self._retitle(incident, signal, headline)
        started = touch.is_new or not touch.was_failing
        if (resumed and len(self.store.subjects_of(incident.id)) > 1) or (
            started and self._tells_most(incident.id, signal)
        ):
            incident = self._set_title(incident, signal)
        if signal.severity.rank > incident.severity.rank:
            self.store.raise_severity(incident.id, signal.severity)
            updated = self.store.get_incident(incident.id, signal.ts)
            # Settling: a worse state is told by the summary at the end (or the next push).
            notify = not updated.muted and not self._quiet(signal.severity, signal.ts)
            if notify:
                self.store.set_user_state(incident.id, UserState.DOWN)
            return [Event(EventKind.ESCALATED, updated, notify=notify)]
        return [Event(EventKind.UPDATED, self.store.get_incident(incident.id, signal.ts), False)]

    def _retitle(self, incident: Incident, signal: Signal, headline: bool = False) -> Incident:
        """Rename the incident for a `headline` signal that has just joined, or when the thing
        that opened it now has another problem (`retitle`). A changed number ("91% full", then
        92%) is the same problem."""
        if not headline and not (
            signal.retitle and self.store.subjects_of(incident.id)[0][0] == signal.key
        ):
            return incident
        return self._set_title(incident, signal)

    def _tells_most(self, incident_id: int, signal: Signal) -> bool:
        """In an incident about one service: does `signal` say more about it than whatever
        else fails there?"""
        service = self.service_of(signal.source, signal.subject)
        if service is None:
            return False
        subjects = self.store.subjects_of(incident_id)
        telling = TELLING.get(signal.source, 0)
        return all(
            self.service_of(_source(key, subject), subject) == service
            and (
                not failing or key == signal.key or TELLING.get(_source(key, subject), 0) < telling
            )
            for key, subject, failing in subjects
        )

    def _set_title(self, incident: Incident, signal: Signal) -> Incident:
        title = incident_title(signal.subject, signal.message)
        if normalise_message(title) == normalise_message(incident.title):
            return incident
        self.store.set_title(incident.id, title)
        return self.store.get_incident(incident.id, signal.ts)

    def _reopen(self, incident: Incident, signal: Signal, quiet: bool = False) -> list[Event]:
        now = signal.ts
        self.store.set_state(incident.id, IncidentState.OPEN, now)
        self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        self.store.add_signal(signal, incident.id)
        if len(self.store.subjects_of(incident.id)) > 1:
            self._set_title(incident, signal)  # what fails now, not what failed first
        else:
            self._retitle(incident, signal)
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
        if notify and quiet:
            # Settling: if it is still down when the period ends, the summary says so.
            notify = False
            self._hold_for_summary(incident.id)
        if notify:
            self.store.set_user_state(incident.id, UserState.DOWN)
            updated = self.store.get_incident(incident.id, now)
        return [Event(kind, updated, notify=notify, quiet=quiet)]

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
            remaining = self._clear_followers(incident.id, signal, remaining)
        if remaining:
            return []
        self.store.set_state(incident.id, IncidentState.RECOVERED, signal.ts)
        # The recovery push is decided later, by sweep(), after the hold-down.
        return [Event(EventKind.RECOVERED, self.store.get_incident(incident.id, signal.ts), False)]

    def _clear_followers(self, incident_id: int, signal: Signal, remaining: int) -> int:
        """`signal` got healthy. If nothing else of its service that can say "ok" fails
        here, its log errors and kills are over too. Returns what still fails."""
        if signal.source in FOLLOWERS:
            return remaining
        service = self.service_of(signal.source, signal.subject)
        if service is None:
            return remaining
        mine = [
            (_source(key, subject), key, subject)
            for key, subject, failing in self.store.subjects_of(incident_id)
            if failing and self.service_of(_source(key, subject), subject) == service
        ]
        if any(source not in FOLLOWERS for source, _, _ in mine):
            return remaining
        for source, key, subject in mine:
            note = "the service is healthy again, so this no longer counts"
            self.store.add_signal(
                Signal(
                    source=source,
                    subject=subject,
                    status=SignalStatus.OK,
                    message=note,
                    ts=signal.ts,
                ),
                incident_id,
            )
            remaining = self.store.clear_subject(incident_id, key, signal.ts)
        return remaining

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
                note = f"no reports for {ttl} s, closed without a recovery"
                out += self.close_without_recovery(incident_id, key, subject, note, now)
        return out

    def close_without_recovery(
        self, incident_id: int, key: str, subject: str, note: str, now: datetime
    ) -> list[Event]:
        """Stop watching `key`: its incident closes when nothing else in it still fails."""
        source = key[: len(key) - len(subject) - 1]
        self.store.add_signal(
            Signal(source=source, subject=subject, status=SignalStatus.OK, message=note, ts=now),
            incident_id,
        )
        if self.store.clear_subject(incident_id, key, now) == 0:
            self.store.set_state(incident_id, IncidentState.RESOLVED, now)
            closed = self.store.get_incident(incident_id, now)
            if closed.user_state is UserState.DOWN:  # a page can be open
                return [Event(EventKind.EXPIRED, closed, notify=False, page_only=True)]
        return []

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
        ends, like any other).

        During a settle period nothing goes out; the incidents wait. When it ends, the same
        summary covers everything still failing that the user has not heard about as down,
        with the boot or rebuild as its cause. That includes incidents held by an earlier run
        of monaitoring (restarted inside the period), which is why the store is asked too."""
        if self.settle is not None:
            status = self.settle.status(now)
            if status.active:
                self._settling = status.cause
                return []
        cause, self._settling = self._settling, None
        held, self._baseline = self._baseline, []
        if cause is not None:
            held += [i.id for i in self.store.unannounced_incidents() if i.id not in held]
        told: list[Incident] = []
        for incident_id in held:
            incident = self.store.get_incident(incident_id, now)
            active = incident.state in (IncidentState.OPEN, IncidentState.DIAGNOSED)
            if active and incident.user_state is not UserState.DOWN and not incident.muted:
                self.store.set_user_state(incident_id, UserState.DOWN)
                told.append(incident)
        if not told:
            return []
        first = self.store.get_incident(told[0].id, now)
        subjects = tuple(i.affected[0] for i in told if i.affected)
        return [
            Event(
                EventKind.BASELINE,
                first,
                notify=True,
                subjects=subjects,
                incident_ids=tuple(i.id for i in told),
                settle=cause,
            )
        ]

    def _announce_unmuted(self, now: datetime) -> list[Event]:
        """An incident that opened while muted and is still down when the mute ends has never
        been announced; the user would otherwise never hear about it. Not while the host is
        settling: the summary at the end of the period covers these too."""
        if self._settle_active(now):
            return []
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
