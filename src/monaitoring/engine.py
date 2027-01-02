"""Incident engine: correlate, dedupe, open, recover, fold flapping.

Pure bookkeeping on the store, synchronous, and run on the event loop, so two signals can
never interleave. It decides *whether* the user should hear something and records what
they were last told (`user_state`); the notifier layer only delivers.

Rules, in one place:
- An open incident is found by the watched thing (`source:subject`), never by message text.
- A signal about one drive (`Signal.drive`) joins the open incident in which something about
  that drive still fails, however long ago that began: all that a dying drive does is one
  problem, told once and once more when it gets worse. Signals about different drives share
  an incident only when both disks disappear in the same moment.
- A symptom with a cause marker joins any incident with that marker that saw a signal in
  the last `cause_window_s`. Two full disks are two problems, and so are two disks that
  became read-only at different times. A marker that names one certificate (`cert:`) is
  exact: no window applies, and the certificate check gives the incident its title.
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
- Severity `info` is not news. A real problem picks its incident as if no `info` incident
  existed, and takes one only when there is no other (an `info` incident it leaves behind
  ends). `info` never reopens a real incident; known log errors beside an open one are only
  a line in its history, so they cannot keep it open.
- During a settle period (after a host boot or a NixOS rebuild, see settle.py) incidents
  open as usual but nothing is announced and no diagnosis starts; when it ends, whatever is
  still failing goes out in one summary (the baseline summary, with the host event as its
  cause), and what recovered meanwhile stays silent.
- In quiet hours everything below critical waits, but the AI is asked at once. At their end
  the same summary names what is still broken and untold. "Recovered" about something below
  critical waits for the end too; on-call tools get their resolve at once.
"""

from __future__ import annotations

import logging
import sqlite3
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from .config import NotifyRules
from .crashrules import RESTART_KEY
from .disks import FULL_MARKER
from .models import (
    CERT_MARKER,
    DEVICE_MARKER,
    HAPPENINGS,
    INTERNET_KEY,
    MEMORY_MARKER,
    OUTAGE_MARKER,
    POWER_MARKER,
    TUNNEL_MARKER,
    HostEvent,
    Incident,
    IncidentState,
    Severity,
    Signal,
    SignalStatus,
    UserState,
    has_earlier_note,
    has_happened,
    incident_title,
    is_outage,
    is_power_failure,
    normalise_message,
    one_line,
    waits_for_summary,
    without_earlier_note,
)
from .mounts import MISSING_MARKER, mount_unit
from .powerhold import meanwhile_line
from .settle import CRITICAL_AFTER, Settle
from .store import SIGNAL_LOG_REFRESH, Store, Watched, is_storage_error

log = logging.getLogger(__name__)

NEW = "New: "  # before what made a problem worse, when it is not what the title is about
# How much a symptom says about what happened; the most telling one gives the title. Only
# sources that can belong to a service are here.
TELLING = {
    "oom": 3,
    "job": 3,  # it knows the exit code and the output of the command
    "crashes": 2,  # a program of the service crashed
    "container": 2,
    "systemd": 2,
    "systemd-restart": 2,
    "systemd-user": 2,
    "user-container": 2,
    "probe": 1,
    "journal": 0,
}
# The same for hardware: what a drive says about itself, then its array and the disk on it.
OF_A_DRIVE = {"drive": 2, "storage": 1, "disk": 1}
# Sources that report what happened and seldom or never "ok": when the service is healthy
# again they must not keep its incident open, and they never open it again by themselves.
# Kills and crashes are often read after the service runs again.
FOLLOWERS = ("journal", "oom", "crashes")
# Markers that name one thing: any open incident with them takes a symptom.
EXACT_MARKERS = (CERT_MARKER, DEVICE_MARKER, TUNNEL_MARKER)
# What runs behind a website.
BEHIND = ("container", "user-container", "systemd", "systemd-restart", "systemd-user")


def outage_line(store: Store, incident: Incident, now: datetime) -> str:
    """ "No internet from 02:10 to 02:34 (24 min). 6 checks were affected." for an internet
    outage that is over, else "". The message must be understandable on its own: it is
    often the only one that arrives."""
    if not is_outage(incident):
        return ""
    began: datetime | None = None
    ended: datetime | None = None
    checked: set[str] = set()  # the checks that failed in this run
    for record in store.signals_for(incident.id):
        if f"{record.source}:{record.subject}" != INTERNET_KEY:
            if record.cause_marker == OUTAGE_MARKER and record.status is SignalStatus.FAILING:
                checked.add(f"{record.source}:{record.subject}")
            continue
        if record.status is SignalStatus.FAILING:
            if began is None or ended is not None:  # a new run, after a reopen
                began, ended = record.ts, None
                checked = set()
                with suppress(KeyError, TypeError, ValueError):
                    since = datetime.fromisoformat(record.details["since"])
                    began = since if since.tzinfo else began
        elif began is not None and ended is None:
            ended = record.ts
    if began is None or ended is None:
        return ""

    def clock(at: datetime) -> str:
        local = at.astimezone()
        day = "" if local.date() == now.astimezone().date() else f"{local.day} {local:%b} "
        return f"{day}{local:%H:%M}"

    minutes = max(1, round((ended - began).total_seconds() / 60))
    hours, rest = divmod(minutes, 60)
    length = f"{minutes} min" if hours < 2 else f"{hours} h {rest} min"
    text = f"No internet from {clock(began)} to {clock(ended)} ({length})."
    if checks := len(checked):
        text += f" {checks} check{'s were' if checks != 1 else ' was'} affected."
    return text


def power_line(store: Store, incident: Incident, now: datetime) -> str:
    """What else failed during a power failure, for its "Recovered" (powerhold.py)."""
    if not is_power_failure(incident) or incident.recovered_at is None:
        return ""
    return meanwhile_line(store.signals_for(incident.id), incident.recovered_at, now)


def _muted_until_sentence(until: datetime, now: datetime) -> str:
    """The sentence that tells a mute which ended: the time, with the day when it is not
    today (as the other times in messages)."""
    local = until.astimezone()
    if local.date() == now.astimezone().date():
        return f"You had muted this until {local:%H:%M}."
    return f"You had muted this until {local.day} {local:%b} {local:%H:%M}."


def _source(key: str, subject: str) -> str:
    return key[: len(key) - len(subject) - 1]


def _title_of(signal: Signal) -> str:
    if signal.title:
        return one_line(signal.title, 200)
    return incident_title(signal.subject, signal.message)


def _no_service(source: str, subject: str) -> str | None:
    return None


def _named_in_summary(incident: Incident) -> list[str]:
    """What the summary of the start counts for an incident: its first subject. Drives of one
    server that is off are one incident, and each of them is named."""
    if incident.cause_marker != MISSING_MARKER:
        return incident.affected[:1]
    units = set(incident.affected)
    return [s for s in incident.affected if not (s.startswith("/") and mount_unit(s) in units)]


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


SAYS_DOWN = (EventKind.OPENED, EventKind.REOPENED, EventKind.ESCALATED, EventKind.FLAPPING)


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
    # BASELINE only: the boot, rebuild or pause whose quiet time this summary closes.
    settle: HostEvent | None = None
    # With `settle`: the titles of those incidents, in the order of `subjects`.
    titles: tuple[str, ...] = ()
    # "Recovered" sent after quiet hours: the on-call tools had their resolve in the night.
    chat_only: bool = False
    # Opened or reopened during a settle period: no diagnosis yet (it starts when the
    # period ends and the incident is still failing).
    quiet: bool = False
    # RECOVERED of an internet outage: the one line that says when and how much.
    outage: str = ""
    # RECOVERED of a power failure: what else was away.
    meanwhile: str = ""
    # A line for the message of a new problem, e.g. why no AI explanation comes with it.
    # BASELINE: the title of the incident about a restart, if the summary covers one.
    note: str = ""
    # What the title cannot hold, from the signal: what to do, and what else is affected. A
    # message about a higher severity also names here what is new ("New: ...").
    more: str = ""
    # What the owner said about the last time (owner.py): the last line of the first
    # message about a problem.
    before: str = ""
    # What the diagnosis of this message starts with, when it is about other problems too.
    headline: str = ""
    # IMPROVED: may it be told to whom no cause was told yet? Not an unsure answer, and not
    # one that a person asked for.
    may_explain: bool = False
    # IMPROVED, set by the outbox for each notifier: the first explanation it hears. Quiet.
    explained: bool = False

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
        # The ends of the mutes that a problem of this signal ended (see `process`).
        self._ended_mutes: list[datetime] = []
        # Old log lines already put into a history: once each, not at every check.
        self._old_lines: deque[tuple[int, str, datetime]] = deque(maxlen=256)
        # (incident, key) -> the known log errors last written into its history, and when.
        self._noted: dict[tuple[int, str], tuple[str, datetime]] = {}
        self.store = store
        self.rules = rules
        self.settle = settle
        # The host event of the settle period seen by the last sweep (None: not settling).
        self._settling: HostEvent | None = None
        # Sources that only ever push failures (apps, hooks) have no "ok" signal; their
        # subjects recover after this many seconds of silence. Maps key prefix -> seconds.
        self.ttl: dict[str, int] = dict(ttl or {})
        # The same for single keys, for a subject of which only some reports are events.
        self.ttl_keys: dict[str, int] = {}
        # Incidents opened by baseline signals, waiting for the summary push in sweep().
        self._baseline: list[int] = []
        # Of those, the ones that got worse during a settle period: the summary names them
        # also when their first problem was told before.
        self._worse: set[int] = set()

    def _quiet(self, signal: Signal, severity: Severity | None = None, *, ai: bool = False) -> bool:
        """Is the message about this signal held? With `ai`: does the AI wait too, which it
        does not in quiet hours. `severity` is the incident's, when that is higher."""
        # `info` is never held for the summary of a settle period: it is not news.
        severity, now = severity or signal.severity, signal.ts
        if severity is Severity.INFO or self.settle is None:
            return False
        # A boot, a rebuild or a backup explains no login, no new user and no power failure,
        # which must be told before the battery is empty. Only a pause that a person started,
        # who is at the computer, and quiet hours hold them.
        power = (signal.cause_marker or "").startswith(POWER_MARKER)
        if (power or signal.source in HAPPENINGS) and not self.settle.paused_by_hand(now):
            night = self.settle.night(now) is not None
            return not ai and night and severity is not Severity.CRITICAL
        if ai:
            return self.settle.settling_for(severity, now)
        return self.settle.quiet_for(severity, now)

    def _night(self, now: datetime) -> bool:
        return self.settle is not None and self.settle.night(now) is not None

    def _settle_active(self, now: datetime) -> bool:
        return self.settle is not None and self.settle.holding(now)

    def _while_paused(self, events: list[Event], now: datetime) -> list[Event]:
        """What may still go out in a pause or quiet hours: a critical problem, in a pause
        with a line that says why. `info` is never held for a summary, so it is simply not
        said."""
        told = [e for e in events if e.notify and e.kind in SAYS_DOWN]
        if not told or self.settle is None:
            return events
        pause = self.settle.paused(now)
        line = ""
        if pause is not None and pause.until is not None:
            until = f"{pause.until.astimezone():%H:%M}"
            line = f"Sent although monaitoring is paused until {until}."
        elif not self._night(now):
            return events
        out = []
        for event in events:
            if event in told and event.incident.severity is Severity.INFO:
                # "recovered" as the last word: no "Recovered" about what nobody heard of.
                self.store.set_user_state(event.incident.id, UserState.RECOVERED)
                event = replace(event, notify=False)
            elif event in told and line:
                event = replace(event, more="\n".join(filter(None, (event.more, line))))
            out.append(event)
        return out

    def _happened_text(self, incident: Incident) -> str:
        """What a login or a new user says besides its title, for a message that is sent
        later: who, when and what to do. Other problems need none."""
        if not has_happened(incident):
            return ""
        said = [r.details.get("more") for r in self.store.signals_for(incident.id)]
        return next((str(text) for text in reversed(said) if text), "")

    def process(self, signal: Signal) -> list[Event]:
        if signal.status is not SignalStatus.FAILING:
            return self._ok(signal)
        self._ended_mutes = []
        if signal.severity is Severity.CRITICAL:
            # The mute of the watched thing that got worse ends here. Its incident's mute ends
            # in `_raise` and `_first_word`, once the signal has found its incident.
            ended = self.store.end_worse_mutes(None, signal.key, signal.ts)
            if ended:
                self._ended_mutes.extend(ended)
                signal = signal.model_copy(update={"worse": True})  # the news, as "Worse:"
        events = self._while_paused(self._with_more(signal), signal.ts)
        if not self._ended_mutes:
            return events
        # The message says until when the mute was set, once, for the mutes that ended.
        line = _muted_until_sentence(max(self._ended_mutes), signal.ts)
        self._ended_mutes = []
        return [
            replace(e, more="\n".join(filter(None, (e.more, line)))) if e.notify else e
            for e in events
        ]

    def _with_more(self, signal: Signal) -> list[Event]:
        events = self._failing(signal)
        more = signal.details.get("more")
        if not isinstance(more, str):
            return events
        return [replace(e, more="\n".join(filter(None, (e.more, more)))) for e in events]

    # -- failing -------------------------------------------------------------------------

    def _failing(self, signal: Signal) -> list[Event]:
        now = signal.ts
        key = signal.key

        service = self.service_of(signal.source, signal.subject)
        info = signal.severity is Severity.INFO
        # A real problem looks for its incident as if there were none of severity `info`;
        # only when it finds nothing does it take one of those (further down).
        incident = self._active_by_key(key, info)
        over: list[Event] = []
        if incident is not None and self._left_over(incident.id, signal):
            # It failed with the internet and still does now that it is back: a problem of
            # its own, which must not hide in the outage.
            over = self.close_member(incident.id, key, signal.subject, signal.source, now)
            incident = None
        if over:
            return over + self._failing(signal)
        if signal.source == "journal" and service and signal.since:
            if self._only_old_lines(signal, service, incident):
                return []
        of = signal.details.get("of") if signal.source == "oom" else None
        if incident is None and of and signal.details.get("of_kind") == "container":
            marker = f"{MEMORY_MARKER}{of}"
            incident = self.store.find_active_by_marker(
                marker, self._marker_since(marker, now), info=False
            )
            if incident is None and not self.store.key_muted(key, now):
                late = self._late_memory_kill(signal, str(of), marker)
                if late is not None:
                    return late
        if incident is None and signal.source in ("oom", "crashes") and service:
            if not self.store.key_muted(key, now):
                late = self._late_kill(signal, service)
                if late is not None:
                    return late

        if incident is None and signal.cause_marker == MISSING_MARKER:
            incident = self._other_half(signal)
        if incident is None and signal.drive:
            incident = self.store.find_active_by_drive(signal.drive, info=None if info else False)
        if incident is None and signal.cause_marker:
            since = self._marker_since(signal.cause_marker, now)
            incident = self.store.find_active_by_marker(
                signal.cause_marker, since, info=None if info else False
            )
            if incident is not None and self._unrelated(incident, signal):
                incident = None
        quiet = self._quiet(signal)
        settling = self._quiet(signal, ai=True)
        recovered = None
        joinable = False
        if incident is None:
            # `info` never brings back a real incident: it would hold "Recovered" back or
            # say "Down again" about errors that are not news.
            recovered = self.store.find_recovered_by_key(
                key, now - timedelta(seconds=self.rules.reopen_window_s), info=info
            )
            # "Down" is still the last word about this very thing: it comes first, or
            # "Recovered" would be sent while it is down.
            if recovered is not None and self._left_over(recovered.id, signal):
                recovered = None
            untold = not info and recovered is not None and recovered.user_state is UserState.DOWN
            joinable = (
                not untold
                and service is not None
                # A name that cannot be resolved says nothing about the service.
                and signal.cause_marker != "dns"
                and not self.store.key_muted(key, now)
            )
            if joinable:
                assert service is not None
                incident = self._active_of_service(signal, service, info=False)
                if incident is None and info:
                    incident = self._active_of_service(signal, service, info=True)
        if incident is not None:
            # An app says `info` once; the log says the same again and again.
            if info and signal.source == "journal" and incident.severity is not Severity.INFO:
                self._note(incident, signal)
                return []
            unannounced = incident.user_state is None and not incident.muted
            if ((signal.baseline and not info) or quiet) and unannounced:
                self._hold_for_summary(incident.id, now)  # e.g. left unannounced by a crash
            return self._join(incident, signal) + self._end_info(incident.id, signal, service)

        if joinable and not info and signal.source not in FOLLOWERS:
            assert service is not None
            resumed = self._recovering_of_service(signal, service)
            if resumed is not None:
                self.store.set_state(resumed.id, IncidentState.OPEN, now, resume=True)
                events = self._join(self.store.get_incident(resumed.id, now), signal, resumed=True)
                return events + self._end_info(resumed.id, signal, service)
        if recovered is not None:
            events = self._reopen(recovered, signal)
            return events + self._end_info(recovered.id, signal, service)
        if not info:
            known = self.store.find_active_by_key(key, info=True)
            if known is None and signal.drive:
                known = self.store.find_active_by_drive(signal.drive, info=True)
            if known is None and joinable:
                assert service is not None
                known = self._active_of_service(signal, service, info=True)
            if known is not None:
                if (signal.baseline or quiet) and known.user_state is None and not known.muted:
                    self._hold_for_summary(known.id, now)
                return self._join(known, signal) + self._end_info(known.id, signal, service)

        muted = self.store.key_muted(key, now)
        # Announced in one summary: by the next sweep, or when the quiet time ends.
        held = (signal.baseline or quiet) and not muted and not info
        cause = self.settle.cause_of(now) if self.settle is not None else None
        incident = self.store.create_incident(
            fingerprint=signal.fingerprint,
            title=_title_of(signal),
            severity=signal.severity,
            opened_at=now,
            key=key,
            subject=signal.subject,
            message=signal.message,
            cause_marker=signal.cause_marker,
            user_state=None if muted or held else UserState.DOWN,
            host_event_id=cause.id if cause else None,
            drive=" ".join(signal.drive),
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
            self._hold_for_summary(incident.id, now)
        return [Event(EventKind.OPENED, incident, notify=not muted and not held, quiet=settling)]

    def _marker_since(self, marker: str, now: datetime) -> datetime:
        """How old the last news of an incident may be for a symptom with `marker` to join."""
        if marker.startswith(EXACT_MARKERS):
            return datetime(1970, 1, 1, tzinfo=UTC)  # any open one: a host was off for days
        return now - timedelta(seconds=self.rules.cause_window_s)

    def _left_over(self, incident_id: int, signal: Signal) -> bool:
        """Whether `signal` is a failure that has nothing to do with the internet outage, the
        silent device or the silent tunnel of this incident, which is over."""
        if signal.details.get("alone"):  # its device is reached again since 5 minutes
            marker = self.store.get_incident(incident_id, signal.ts).cause_marker or ""
            if marker.startswith((DEVICE_MARKER, TUNNEL_MARKER)) and marker != signal.cause_marker:
                return True
        if signal.cause_marker == OUTAGE_MARKER or signal.key == INTERNET_KEY:
            return False
        subjects = self.store.subjects_of(incident_id)
        return any(key == INTERNET_KEY and not failing for key, _, failing in subjects)

    def close_member(
        self, incident_id: int, key: str, subject: str, source: str, now: datetime
    ) -> list[Event]:
        """Take `key` out of an outage that is over. It is no longer one of its subjects
        that fail; when it was the last, the incident recovers."""
        if key not in self.store.failing_keys(incident_id):
            return []
        note = "still failing although the rest answers again; told on its own"
        self.store.add_signal(
            Signal(source=source, subject=subject, status=SignalStatus.OK, message=note, ts=now),
            incident_id,
        )
        if self.store.clear_subject(incident_id, key, now):
            return []
        self.store.set_state(incident_id, IncidentState.RECOVERED, now)
        return [Event(EventKind.RECOVERED, self.store.get_incident(incident_id, now), False)]

    def _is_outage(self, incident_id: int) -> bool:
        return any(key == INTERNET_KEY for key, _, _ in self.store.subjects_of(incident_id))

    def _active_by_key(self, key: str, info: bool) -> Incident | None:
        real = self.store.find_active_by_key(key, info=False)
        if real is None and info:
            return self.store.find_active_by_key(key, info=True)
        return real

    def _note(self, incident: Incident, signal: Signal) -> None:
        """Known log errors beside a real problem are a line in its history, on change and
        hourly. They do not fail there, so they cannot keep it open."""
        mark = (incident.id, signal.key)
        last = self._noted.get(mark)
        said = without_earlier_note(signal.message)
        if last and last[0] == said and signal.ts - last[1] < SIGNAL_LOG_REFRESH:
            return
        self.store.add_signal(signal, incident.id)
        self._noted.pop(mark, None)
        if len(self._noted) >= 256:
            del self._noted[next(iter(self._noted))]
        self._noted[mark] = (said, signal.ts)

    def _end_info(self, kept: int, signal: Signal, service: str | None) -> list[Event]:
        """`signal` went into incident `kept`. An `info` incident about the same thing, or
        the log of its service, ends: what it was about is counted there now."""
        if signal.severity is Severity.INFO:
            return []

        def same(watched: Watched) -> bool:
            if watched.key == signal.key:
                return True
            of_log = watched.key.startswith("journal:") and service is not None
            return of_log and self.service_of("journal", watched.subject) == service

        events = []
        for incident_id, subjects in self.store.active_info_subjects().items():
            failing = [w for w in subjects if w.failing]
            if incident_id == kept or not any(map(same, subjects)) or not all(map(same, failing)):
                continue
            for w in failing:
                note = f"counted in incident #{kept} from now on"
                ok = Signal(
                    source=_source(w.key, w.subject),
                    subject=w.subject,
                    status=SignalStatus.OK,
                    message=note,
                    ts=signal.ts,
                )
                self.store.add_signal(ok, incident_id)
                self.store.clear_subject(incident_id, w.key, signal.ts)
            self.store.set_state(incident_id, IncidentState.RECOVERED, signal.ts)
            ended = self.store.get_incident(incident_id, signal.ts)
            events.append(Event(EventKind.RECOVERED, ended, False))
        return events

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

    def _active_of_service(self, signal: Signal, service: str, info: bool) -> Incident | None:
        """The incident a symptom of `service` belongs to: one that is only about the
        service, else one in which the service fails with something at least as telling."""
        since = signal.ts - timedelta(seconds=self.rules.cause_window_s)
        groups = self.store.active_subjects(since)
        telling = TELLING.get(signal.source, 0)
        partly: Incident | None = None
        for incident_id in sorted(groups, reverse=True):
            if self._is_outage(incident_id):
                continue  # what fails beside an outage is not explained by it
            mine = self._about(groups[incident_id], service)
            only = len(mine) == len(groups[incident_id])
            if not only and not any(w.failing and TELLING.get(s, 0) >= telling for s, w in mine):
                continue
            incident = self.store.get_incident(incident_id, signal.ts)
            if (incident.severity is Severity.INFO) is not info:
                continue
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
            if self._is_outage(incident_id):
                continue
            mine = self._about(groups[incident_id], service)
            if len(mine) == len(groups[incident_id]):
                incident = self.store.get_incident(incident_id, signal.ts)
                real = incident.severity is not Severity.INFO
                if real and not incident.muted and self._explains(incident, mine, signal):
                    return incident
        return None

    def _late_kill(self, signal: Signal, service: str) -> list[Event] | None:
        """A kill is often read after its service runs again. While "Recovered" is not sent
        yet, it goes into that incident and names the reason there."""
        incident = self._recovering_of_service(signal, service)
        # A notifier for major problems only would never hear of a kill in a minor one.
        if incident is None or incident.severity.rank < signal.severity.rank:
            return None
        return self._add_late(incident, signal)

    def _late_memory_kill(self, signal: Signal, of: str, marker: str) -> list[Event] | None:
        """The same for a container that was near its memory limit and recovered, by the
        kill itself, before the kill was read."""
        since = signal.ts - timedelta(seconds=self.rules.cause_window_s)
        incident = self.store.find_recovered_by_key(f"container:{of}", since, info=False)
        if incident is None or incident.cause_marker != marker or incident.muted:
            return None
        if incident.user_state is not UserState.DOWN:
            return None  # "Recovered" was said: a new problem, told as one
        return self._add_late(incident, signal)

    def _add_late(self, incident: Incident, signal: Signal) -> list[Event]:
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

    def _hold_for_summary(self, incident_id: int, now: datetime, worse: bool = False) -> None:
        if incident_id not in self._baseline:
            self._baseline.append(incident_id)
        if worse:
            self._worse.add(incident_id)
        if self.settle is None:
            return
        # A pause and quiet hours survive a restart, so what their summary must name does
        # too.
        if night := self.settle.night(now):
            self.store.set_night_owed(*night)
        if night or self.store.owed_pause() is not None:
            held, got_worse = self.store.pause_held()
            added = {incident_id}
            self.store.set_pause_held(held | added, got_worse | (added if worse else set()))

    def _other_half(self, signal: Signal) -> Incident | None:
        """A disk that is not mounted and the unit that could not mount it are one problem,
        however long ago the first of the two was told."""
        disk = signal.source == "disk"
        others = self.store.active_failing_keys("systemd:" if disk else "disk:")
        for incident_id, _key, other in others:
            path, unit = (signal.subject, other) if disk else (other, signal.subject)
            if mount_unit(path) == unit:
                incident = self.store.get_incident(incident_id, signal.ts)
                if incident.cause_marker == MISSING_MARKER:  # not one about a full disk
                    return incident
        return None

    def _unrelated(self, incident: Incident, signal: Signal) -> bool:
        """Whether a signal with the cause marker of this incident is a problem of its own."""
        if (signal.cause_marker or "").startswith((DEVICE_MARKER, TUNNEL_MARKER)):
            return False  # also two folders of one server
        if signal.drive:
            marks = self.store.drive_marks_of(incident.id)
            if marks and not marks & set(signal.drive):
                # Two drives: one problem only when both are gone at once (one cable).
                gone = signal.cause_marker == MISSING_MARKER
                return not (gone and self._young(incident, signal))
        return self._another_disk(incident, signal) or self._another_drive(incident, signal)

    def _young(self, incident: Incident, signal: Signal) -> bool:
        return signal.ts - incident.opened_at < timedelta(seconds=self.rules.cause_window_s)

    def _another_disk(self, incident: Incident, signal: Signal) -> bool:
        """A full disk explains nothing about a second one, and it can stay full for weeks:
        nobody would hear of the second. Disks that fail in the same moment (one cable, one
        controller) are one problem. The same holds for RAID arrays and pools: a degraded one
        reports again at every check, and would take in every later failure without a word."""
        drives = ("disk", "storage")
        young = self._young(incident, signal)
        if signal.cause_marker == MISSING_MARKER:
            return not young
        if signal.source not in drives:
            return False
        keys = self.store.failing_keys(incident.id)
        if not any(key.partition(":")[0] in drives for key in keys):
            # Only lines of the log so far ("I/O error"), which say less than the array does.
            # It joins them when that is told as worse, else it needs a message of its own.
            return signal.source == "storage" and signal.severity.rank <= incident.severity.rank
        return signal.cause_marker == FULL_MARKER or not young

    def _another_drive(self, incident: Incident, signal: Signal) -> bool:
        """A drive and a disk are one problem only when the disk is on that drive. And each
        drive is a problem of its own."""
        if signal.source not in ("drive", "disk"):
            return False
        failing = self.store.failing_keys(incident.id)
        drives = any(key.startswith("drive:") for key in failing)
        if signal.source == "drive":
            disks = {key.removeprefix("disk:") for key in failing if key.startswith("disk:")}
            return drives or bool(disks) and not disks & set(signal.details.get("folders", ()))
        if not drives:
            return False
        return not any(
            signal.subject in record.details.get("folders", ())
            for record in self.store.signals_for(incident.id)
            if record.source == "drive"
        )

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
        if incident.severity is Severity.INFO and signal.severity is not Severity.INFO:
            return [self._first_word(incident, signal)]
        incident = self._retitle(incident, signal, headline)
        of_certificate = signal.source == "tls" and signal.cause_marker == incident.cause_marker
        if of_certificate and (signal.cause_marker or "").startswith(CERT_MARKER):
            # Whoever opened it (a website check, or the host that was first): the
            # certificate says best what it is about, with the numbers of now.
            incident = self._set_title(incident, signal, numbers=True)
        started = touch.is_new or not touch.was_failing
        if (resumed and len(self.store.subjects_of(incident.id)) > 1) or (
            started and self._tells_most(incident.id, signal)
        ):
            incident = self._set_title(incident, signal)
        higher = signal.severity.rank > incident.severity.rank
        if signal.worse and not higher and self._told_twice(incident, signal):
            signal = signal.model_copy(update={"worse": False})
        if higher or signal.worse:
            # "Worse: ..." says what is worse now, with the numbers of now.
            if signal.worse or self.store.subjects_of(incident.id)[0][0] == signal.key:
                incident = self._set_title(incident, signal, numbers=True)
            if higher:
                self._raise(incident.id, signal.severity, signal.key, signal.ts)
            updated = self.store.get_incident(incident.id, signal.ts)
            quiet = self._quiet(signal, updated.severity)
            notify = not updated.muted and not quiet
            kind = EventKind.ESCALATED
            if notify:
                # What nobody has heard of is not "worse" to them.
                if updated.user_state is None:
                    kind = EventKind.OPENED
                elif updated.user_state is UserState.RECOVERED:
                    kind = EventKind.REOPENED
                self.store.set_user_state(incident.id, UserState.DOWN)
            elif not updated.muted:  # the summary at the end of the quiet time tells it
                self._hold_for_summary(incident.id, signal.ts, worse=True)
            new = _title_of(signal)
            said = normalise_message(new) == normalise_message(updated.title)
            first = self.store.subjects_of(incident.id)[0][0] == signal.key
            more = "" if said or first or not higher else f"{NEW}{new}"
            if kind is not EventKind.ESCALATED:
                more = ""
            return [Event(kind, updated, notify=notify, more=more)]
        return [Event(EventKind.UPDATED, self.store.get_incident(incident.id, signal.ts), False)]

    def _raise(self, incident_id: int, severity: Severity, key: str, now: datetime) -> None:
        self.store.raise_severity(incident_id, severity)
        if severity is Severity.CRITICAL:
            self._ended_mutes.extend(self.store.end_worse_mutes(incident_id, key, now))

    def _told_twice(self, incident: Incident, signal: Signal) -> bool:
        """Whether "worse" without a higher severity must stay quiet: a drive has two
        messages at most. That is so when its incident got worse before, or when the drive
        itself said that it is failing and now its disk is gone too."""
        if signal.source not in ("drive", "disk") or not self.store.drive_marks_of(incident.id):
            return False
        said = [
            r
            for r in self.store.signals_for(incident.id)
            if r.status is SignalStatus.FAILING and r.severity is not Severity.INFO
        ]
        if said and said[0].severity.rank < incident.severity.rank:
            return True
        return signal.source == "disk" and any(
            r.source == "drive" and r.severity is Severity.CRITICAL for r in said
        )

    def _first_word(self, incident: Incident, signal: Signal) -> Event:
        """An `info` incident got worse. Nobody has heard of it, so for everything after the
        engine this is an opening, and the outage starts now."""
        now = signal.ts
        self.store.promote(incident.id, signal.severity, now)
        if signal.severity is Severity.CRITICAL:
            self._ended_mutes.extend(self.store.end_worse_mutes(incident.id, signal.key, now))
        self._set_title(incident, signal)  # what is wrong now, not the known noise
        muted = self.store.is_muted(incident.id, now)
        quiet = self._quiet(signal)
        notify = not muted and not quiet
        # Not told yet: the summary or the end of a mute will.
        self.store.set_user_state(incident.id, UserState.DOWN if notify else None)
        if quiet and not muted:
            self._hold_for_summary(incident.id, now)
        updated = self.store.get_incident(incident.id, now)
        return Event(EventKind.OPENED, updated, notify=notify, quiet=self._quiet(signal, ai=True))

    def _retitle(self, incident: Incident, signal: Signal, headline: bool = False) -> Incident:
        """Rename the incident for a `headline` signal that has just joined, or when the thing
        that opened it now has another problem (`retitle`). A changed number ("91% full", then
        92%) is the same problem. A drive, its array and its disk report at every check: the
        one that says most keeps the title while it fails."""
        subjects = self.store.subjects_of(incident.id)
        if not headline and not (signal.retitle and subjects[0][0] == signal.key):
            return incident
        mine = OF_A_DRIVE.get(signal.source, 0)
        for key, subject, failing in subjects:
            named = incident.title.startswith(f"{incident_title(subject, '')}: ")
            if named and failing and key != signal.key:
                other = OF_A_DRIVE.get(_source(key, subject), 0)
                if other > mine or (other == mine > 0 and not headline):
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

    def _retime(self, incident_id: int, signal: Signal) -> None:
        """A failure that comes back: the title must not give the time of an old line for a
        new one, and says the time of one that was written before the start. Titles that only
        differ in this are otherwise taken to be the same (`normalise_message`)."""
        incident = self.store.get_incident(incident_id, signal.ts)
        title = _title_of(signal)
        if (
            title != incident.title
            and (has_earlier_note(title) or has_earlier_note(incident.title))
            and self.store.subjects_of(incident_id)[0][0] == signal.key
        ):
            self.store.set_title(incident_id, title)

    def _set_title(self, incident: Incident, signal: Signal, numbers: bool = False) -> Incident:
        """`numbers`: also when nothing but the numbers in it changed."""
        title = _title_of(signal)
        same = normalise_message(title) == normalise_message(incident.title)
        if title == incident.title or (same and not (numbers or signal.new_numbers)):
            return incident
        self.store.set_title(incident.id, title)
        return self.store.get_incident(incident.id, signal.ts)

    def _reopen(self, incident: Incident, signal: Signal) -> list[Event]:
        now = signal.ts
        severity = max(incident.severity, signal.severity, key=lambda s: s.rank)
        higher = severity is not incident.severity
        quiet = self._quiet(signal, severity)
        # Its "Recovered" waits and the on-call page is closed already: if it is still down
        # at the end of the quiet hours, the summary names it and the page opens again.
        if self._night(now) and incident.id in self.store.night_recovered():
            self._hold_for_summary(incident.id, now, worse=True)
        self.store.set_state(incident.id, IncidentState.OPEN, now)
        self.store.touch_subject(incident.id, signal.key, signal.subject, signal)
        self.store.add_signal(signal, incident.id)
        marker = signal.cause_marker or ""
        if marker.startswith((DEVICE_MARKER, TUNNEL_MARKER)):
            # The whole device is silent now: what else is behind it joins this problem.
            self.store.set_cause_marker(incident.id, marker)
        if higher or len(self.store.subjects_of(incident.id)) > 1:
            # What fails now, not what failed first.
            self._set_title(incident, signal, numbers=higher)
        else:
            self._retitle(incident, signal)
        self._retime(incident.id, signal)
        if higher:
            self._raise(incident.id, severity, signal.key, now)
        flaps = self.store.record_reopen(incident.id, now, self.rules.flap_window_s)
        flapping = flaps >= self.rules.flap_threshold
        newly_flapping = flapping and not incident.flapping
        self.store.set_flapping(incident.id, flapping)
        updated = self.store.get_incident(incident.id, now)

        # Tell the user unless their last word is already "down", or the incident is
        # flapping (then exactly one notice, when flapping starts). Worse is always news.
        needs_word = incident.user_state is not UserState.DOWN
        kind = EventKind.ESCALATED if higher and not needs_word else EventKind.REOPENED
        notify = needs_word or higher
        if flapping and (newly_flapping or not higher):
            kind, notify = EventKind.FLAPPING, newly_flapping
        notify = notify and not updated.muted
        if notify and quiet:
            # If it is still down when the quiet time ends, the summary says so.
            notify = False
            self._hold_for_summary(incident.id, now, worse=higher)
        if notify:
            self.store.set_user_state(incident.id, UserState.DOWN)
            updated = self.store.get_incident(incident.id, now)
        return [Event(kind, updated, notify=notify, quiet=self._quiet(signal, severity, ai=True))]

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
        marker = self.store.get_incident(incident_id, signal.ts).cause_marker
        of_memory = signal.source == "container" and marker == f"{MEMORY_MARKER}{signal.subject}"
        if service is None and not of_memory:
            return remaining
        mine = []
        for key, subject, failing in self.store.subjects_of(incident_id):
            source = _source(key, subject)
            # A kill in the container that was near its limit is over with it.
            ours = of_memory and source == "oom"
            if not ours and service is not None:
                ours = self.service_of(source, subject) == service
            if failing and ours:
                mine.append((source, key, subject))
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
        events += self._while_paused(self._overdue_critical(now), now)
        events += self._announce_baseline(now)
        events += self._announce_unmuted(now)
        events += self._recovery_pushes(now)
        events += self._morning_recoveries(now)
        self._resolve_quiet(now)
        return events

    def _overdue_critical(self, now: datetime) -> list[Event]:
        """Critical problems that were held and may not be any more: each is sent, once a
        pause is 4 hours old (though it goes on), and in quiet hours once the pause or the
        quiet time after a boot is over."""
        if self.settle is None or not self.settle.ready(now):
            return []
        pause = self.settle.paused(now)
        if pause is not None:
            if now - pause.ts < CRITICAL_AFTER:
                return []
        elif not self._night(now) or self.settle.settling(now):
            return []
        held, worse = self.store.pause_held()
        worse |= self._worse
        out: list[Event] = []
        active = [IncidentState.OPEN, IncidentState.DIAGNOSED]
        for incident in self.store.list_incidents(active, limit=500, info=False):
            if incident.severity is not Severity.CRITICAL or incident.muted:
                continue
            if incident.user_state is UserState.DOWN and incident.id not in worse:
                continue
            kind = {
                UserState.DOWN: EventKind.ESCALATED,
                UserState.RECOVERED: EventKind.REOPENED,
                None: EventKind.OPENED,
            }[incident.user_state]
            self.store.set_user_state(incident.id, UserState.DOWN)
            self._worse.discard(incident.id)
            worse.discard(incident.id)
            updated = self.store.get_incident(incident.id, now)
            out.append(Event(kind, updated, notify=True, more=self._happened_text(updated)))
        if out:
            self.store.set_pause_held(held, worse)
        return out

    def _expire_quiet(self, now: datetime) -> list[Event]:
        """Close push-style failures that went silent. As far as we know nothing recovered, so
        this is deliberately not a "Recovered" push: the incident is just closed, and the next
        failure opens (and announces) a new one. On-call tools still get a resolve (a
        `page_only` EXPIRED event): the closed incident's page would otherwise stay open
        forever, and the next failure pages again under a new key."""
        out: list[Event] = []
        silent = [(prefix, ttl, False) for prefix, ttl in self.ttl.items()]
        silent += [(key, ttl, True) for key, ttl in self.ttl_keys.items()]
        for prefix, ttl, exact in silent:
            for incident_id, key, subject in self.store.stale_failing(
                [prefix], now - timedelta(seconds=ttl)
            ):
                if exact and key != prefix:
                    continue
                incident = self.store.get_incident(incident_id, now)
                if waits_for_summary(incident):
                    continue
                # What a pause holds must not be closed before anybody heard of it.
                if has_happened(incident) and incident.user_state is None and not incident.muted:
                    continue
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
            # Somebody is awake because of a critical one. The others wait for the morning,
            # and only the on-call tools hear now, so that they wake nobody about it.
            waits = not muted and incident.severity is not Severity.CRITICAL and self._night(now)
            with self.store.one_write():
                self.store.set_user_state(incident.id, UserState.RECOVERED)
                if waits:
                    ids = [i for i in self.store.night_recovered() if i != incident.id]
                    self.store.set_night_recovered([*ids, incident.id])
            updated = self.store.get_incident(incident.id, now)
            out.append(
                Event(
                    EventKind.RECOVERED,
                    updated,
                    notify=not muted and not waits,
                    page_only=muted or waits,
                    outage=outage_line(self.store, updated, now),
                    meanwhile=power_line(self.store, updated, now),
                )
            )
        return out

    def _morning_recoveries(self, now: datetime) -> list[Event]:
        """ "Recovered" that waited for the end of the quiet hours. What failed again is
        left to the summary."""
        if self.settle is None or self._night(now) or not self.settle.ready(now):
            return []
        out: list[Event] = []
        later: list[int] = []
        for incident_id in self.store.night_recovered():
            try:
                incident = self.store.get_incident(incident_id, now)
            except KeyError:
                continue  # deleted since
            over = incident.state in (IncidentState.RECOVERED, IncidentState.RESOLVED)
            if not over or incident.user_state is not UserState.RECOVERED or incident.muted:
                continue
            since = incident.recovered_at
            if since is None:
                continue  # failed again, and was then resolved by hand
            if (now - since).total_seconds() < self._holddown(incident, now):
                later.append(incident_id)
                continue
            out.append(
                Event(
                    EventKind.RECOVERED,
                    incident,
                    notify=True,
                    chat_only=True,
                    outage=outage_line(self.store, incident, now),
                    meanwhile=power_line(self.store, incident, now),
                )
            )
        self.store.set_night_recovered(later)
        return out

    def _announce_baseline(self, now: datetime) -> list[Event]:
        """One push for everything that was already broken when monaitoring started, instead
        of one each. Each stays its own incident and behaves normally from here on. Incidents
        that recovered or were muted in the meantime are left out: the user was never told
        about them, so there is nothing to take back (a muted one is announced when its mute
        ends, like any other).

        During a settle period nothing goes out; the incidents wait. When it ends, the same
        summary covers everything still failing that the user has not heard about as down,
        with the boot, rebuild or pause as its cause. That includes incidents held by an earlier run
        of monaitoring (restarted inside the period), which is why the store is asked too."""
        pause: HostEvent | None = None
        night: tuple[datetime, datetime] | None = None
        if self.settle is not None:
            if self.settle.holding(now):
                before, during = self._settling, self.settle.status(now).cause
                self._settling = during or before
                if before is not None and before.kind != "quiet_hours":
                    if during is not None and during.kind == "quiet_hours":
                        return self._ask_about_held(before, now)
                return []
            night = self.store.night_owed()
            pause = self.store.owed_pause()
            if pause is not None and pause.until is not None and pause.until > now:
                self.store.end_pause(now)  # the clock was set back, and that ended it
        cause, self._settling = self._settling, None
        held, self._baseline = self._baseline, []
        worse, self._worse = self._worse, set()
        if pause is not None or night is not None:
            cause = pause or cause
            stored_held, stored_worse = self.store.pause_held()
            held += sorted(stored_held - set(held))
            held += sorted(stored_worse - set(held))
            worse |= stored_worse
        if night is not None:
            since, until = night
            until = min(until, now)  # earlier when they were taken out of the config
            cause = HostEvent(id=0, kind="quiet_hours", ts=since, detail="quiet hours", until=until)
        if cause is not None:
            held += [i.id for i in self.store.unannounced_incidents() if i.id not in held]
        told: list[Incident] = []
        for incident_id in held:
            try:
                incident = self.store.get_incident(incident_id, now)
            except KeyError:
                continue  # deleted since
            active = incident.state in (IncidentState.OPEN, IncidentState.DIAGNOSED)
            if incident.severity is Severity.INFO:
                continue  # neither in the number nor in the severity of the summary
            untold = incident.user_state is not UserState.DOWN or incident_id in worse
            if active and untold and not incident.muted:
                self.store.set_user_state(incident_id, UserState.DOWN)
                told.append(incident)
        if pause is not None or night is not None:
            self.store.pause_told()
        if not told:
            return []
        # A channel gets the summary by the severity of its first incident: the worst.
        told.sort(key=lambda i: -i.severity.rank)
        first = self.store.get_incident(told[0].id, now)
        subjects = tuple(s for i in told for s in _named_in_summary(i))
        # A restart is over, not "still failing": the summary says it in its own words.
        restart = next((i for i in told if RESTART_KEY in self.store.failing_keys(i.id)), None)
        diagnosis = None
        if cause is not None and cause.kind == "quiet_hours" and len(told) == 1:
            latest = self.store.latest_diagnosis(first.id)
            diagnosis = latest.result if latest else None
        return [
            Event(
                EventKind.BASELINE,
                first,
                notify=True,
                subjects=subjects,
                incident_ids=tuple(i.id for i in told),
                settle=cause,
                titles=tuple(i.title for i in told) if cause else (),
                note=restart.title if restart else "",
                diagnosis=diagnosis,
            )
        ]

    def _ask_about_held(self, before: HostEvent, now: datetime) -> list[Event]:
        """A boot, rebuild or pause ended in quiet hours. The messages go on waiting, the
        AI does not: an event that sends nothing and starts the diagnoses."""
        ids = [
            i.id
            for i in self.store.unannounced_incidents()
            if not i.muted and i.severity not in (Severity.INFO, Severity.CRITICAL)
        ]
        if not ids:
            return []
        first = self.store.get_incident(ids[0], now)
        return [
            Event(EventKind.BASELINE, first, notify=False, incident_ids=tuple(ids), settle=before)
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
            updated = self.store.get_incident(incident.id, now)
            more = self._happened_text(updated)
            out.append(Event(EventKind.OPENED, updated, True, more=more))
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
