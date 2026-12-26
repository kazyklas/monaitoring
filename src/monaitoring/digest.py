"""The daily digest: what happened in the last 24 h, what is still open, disks, certificates."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, datetime, time, timedelta
from typing import Any

from .detectors.tls import CertStatus, describe, time_left
from .disks import judge, words
from .host import Vitals
from .models import HostEvent, Incident, IncidentState, Severity
from .notifiers.reminder import span
from .settle import describe as describe_host_event
from .store import Store

LISTED = 10


def _on(day: date, at: str) -> datetime:
    """`at` (HH:MM) on that day, on the wall clock. A time that the day does not have (the
    clocks go forward) is the one an hour later; a time it has twice is the first."""
    hour, minute = (int(x) for x in at.split(":"))
    # From the plain date and time: an offset kept from another day would be an hour off.
    return datetime.combine(day, time(hour, minute)).astimezone()


def next_run(now: datetime, at: str) -> datetime:
    """The next local time `at` (HH:MM) after `now` (aware)."""
    day = now.astimezone().date()
    while (run := _on(day, at)) <= now:
        day += timedelta(days=1)
    return run


def last_run(now: datetime, at: str) -> datetime:
    """The newest local time `at` that is not after `now`."""
    day = now.astimezone().date()
    while (run := _on(day, at)) > now:
        day -= timedelta(days=1)
    return run


def _restarted(restarts: dict[str, int]) -> str:
    """Services that systemd restarted and that alerted nobody, most restarts first."""
    named = [
        f"{unit} ({'once' if n == 1 else f'{n} times'})"
        for unit, n in list(restarts.items())[:LISTED]
    ]
    if len(restarts) > LISTED:
        named.append(f"and {len(restarts) - LISTED} more")
    return "Restarted by themselves: " + ", ".join(named)


def _quiet_lines(store: Store, info: list[Incident]) -> list[str]:
    """One line for all `info` incidents from the log, one for any other `info`."""
    sources: set[str] = set()
    bursts = other = 0
    for incident in info:
        keys = [key for key, _, _ in store.subjects_of(incident.id)]
        logs = [key for key in keys if key.startswith("journal:")]
        sources.update(logs)
        bursts += bool(logs)
        other += not logs
    lines = []
    if bursts:
        lines.append(
            f"Known log errors: {bursts} burst{'s' if bursts != 1 else ''} from "
            f"{len(sources)} source{'s' if len(sources) != 1 else ''}"
        )
    if other:
        lines.append(f"Other entries of severity info: {other}")
    return lines


def build(
    store: Store,
    now: datetime,
    *,
    vitals: Vitals | None,
    certs: dict[str, CertStatus],
    cert_warn_days: int,
    disk_warn_percent: float,
    disk_free_gb: float = 100,
    redact: Callable[[str], str] = str,
    ai_line: str = "",  # what the AI used (aiuse.digest_line)
    jobs_line: str = "",  # jobs.Jobs.digest_line
    restart_line: str = "",  # UpkeepDetector.restart_line
    support_line: str = "",  # UpkeepDetector.support_line
    pause: HostEvent | None = None,  # the pause that runs now
) -> tuple[str, str, dict[str, Any]]:
    """(title, body, data) of the digest for the 24 h before `now`."""
    since = now - timedelta(hours=24)
    found = store.incidents_opened_since(since)
    incidents = [i for i in found if i.severity is not Severity.INFO]
    info = [i for i in found if i.severity is Severity.INFO and not i.muted]
    open_now = store.list_incidents(
        [IncidentState.OPEN, IncidentState.DIAGNOSED], limit=200, info=False
    )
    critical = sum(1 for i in incidents if i.severity is Severity.CRITICAL)
    lines: list[str] = []
    if pause is not None and pause.until is not None:
        lines.append(
            f"monaitoring is paused until {pause.until.astimezone():%H:%M}: new problems are "
            "recorded and wait for the end of the pause, except critical ones after 4 hours."
        )
    long_open = sorted(
        (i for i in open_now if now - i.down_since > timedelta(days=1)),
        key=lambda i: i.down_since,
    )
    if long_open:
        lines.append("Open for more than a day:")
        lines += [f"- {span(now - i.down_since)}: #{i.id} {i.title}" for i in long_open[:LISTED]]
        if len(long_open) > LISTED:
            lines.append(f"- and {len(long_open) - LISTED} more")
    if incidents:
        head = f"{len(incidents)} incident{'s' if len(incidents) != 1 else ''} in 24 h"
        if critical:
            head += f" ({critical} critical)"
        lines.append(head + ":")
        for inc in incidents[-LISTED:]:
            if inc.recovered_at:
                mins = max(1, round((inc.recovered_at - inc.down_since).total_seconds() / 60))
                state = f"recovered after {mins} min"
            else:
                state = inc.state.value
            lines.append(f"- #{inc.id} {inc.title} ({inc.severity}, {state})")
        if len(incidents) > LISTED:
            lines.append(f"- and {len(incidents) - LISTED} more")
    else:
        lines.append("No incidents in the last 24 h.")
    lines += _quiet_lines(store, info)
    host_events = list(reversed(store.host_events(since, limit=LISTED)))
    if host_events:
        lines.append("Host: " + ", ".join(describe_host_event(e) for e in host_events))
    restarts = dict(sorted(store.restarts_since(since).items(), key=lambda r: (-r[1], r[0])))
    if restarts:
        lines.append(_restarted(restarts))
    # Usual for weeks: ordinary lines, not warnings. They count once they are a problem.
    lines += [redact(line) for line in (restart_line, support_line) if line]
    if jobs_line:
        lines.append(jobs_line)
    if ai_line:
        lines.append(ai_line)
    older_open = [i for i in open_now if i.opened_at < since and i not in long_open]
    if older_open:
        lines.append(
            "Still open from before: " + ", ".join(f"#{i.id} {i.title}" for i in older_open[:5])
        )

    warnings: list[str] = []
    disks: list[dict[str, Any]] = []
    if vitals is not None:
        for d in vitals.disks:
            disks.append({"path": d.path, "percent": d.percent})
            # The rule of the incidents, 10 points earlier.
            wrong = judge(d, percent=disk_warn_percent, free_gb=disk_free_gb, margin=10)
            if wrong:
                warnings.append(words(d.path, wrong))
        # A computer can have 60 disks, and the warnings stand below this line.
        fullest = sorted(vitals.disks, key=lambda d: -d.percent)
        shown = {d.path for d in fullest[:LISTED]}
        states = [f"{d.path} {d.percent:.0f}%" for d in vitals.disks if d.path in shown]
        if len(vitals.disks) > LISTED:
            states.append(f"and {len(vitals.disks) - LISTED} more")
        for p in vitals.disk_problems:
            states.append(f"{p.path} {p.reason}")
            if p.kind != "waiting":
                warnings.append(f"disk {p.path} {p.reason}")
        lines.append("Disks: " + ", ".join(states))
    cert_rows: list[dict[str, Any]] = []
    soonest: tuple[float, str] | None = None
    warned: dict[str, list[CertStatus]] = {}  # one line for each certificate
    for target, c in sorted(certs.items()):
        days = c.days_left(now)
        error = redact(c.error) if c.error else c.error
        cert_rows.append({"target": target, "days_left": days, "error": error})
        rejected = bool(error and "rejected" in error)
        if rejected or (days is not None and days < cert_warn_days * 2):
            warned.setdefault(c.marker(now) or target, []).append(c)
        if not rejected and days is not None and (soonest is None or days < soonest[0]):
            soonest = (days, target)
    for group in warned.values():
        c = group[0]
        if len(group) > 1:
            warnings.append(redact(f"{describe(group, now)} (used by {len(group)} sites)"))
        elif c.error and "rejected" in c.error:
            warnings.append(f"certificate of {c.target}: {redact(c.error)}")
        else:
            left = time_left(c.days_left(now) or 0)
            warnings.append(f"certificate of {c.target} expires in {left}")
    if soonest is not None:
        lines.append(
            f"Certificates: {len(cert_rows)} checked, next expiry in {time_left(soonest[0])}"
        )
    given_up = store.given_up()
    if given_up:
        failed = sum(given_up.values())
        warnings.append(
            f"{failed} notification{'s' if failed != 1 else ''} via {', '.join(given_up)} "
            "could not be delivered"
        )
    if warnings:
        lines.append("Warnings:")
        lines += [f"- {w}" for w in warnings]

    if not incidents and not open_now and not warnings:
        title = "Daily digest: all good"
    else:
        parts = [f"{len(incidents)} incident{'s' if len(incidents) != 1 else ''}"]
        if open_now:
            parts.append(f"{len(open_now)} open")
        if warnings:
            parts.append(f"{len(warnings)} warning{'s' if len(warnings) != 1 else ''}")
        title = "Daily digest: " + ", ".join(parts)
    data = {
        "incidents": [i.id for i in incidents],
        "info": [i.id for i in info],
        "open": [i.id for i in open_now],
        "critical": critical,
        "warnings": warnings,
        "disks": disks,
        "certificates": cert_rows,
        "host_events": [e.model_dump(mode="json") for e in host_events],
        "restarts": restarts,
    }
    return title, "\n".join(lines)[:3000], data
