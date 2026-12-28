"""Reminders: when a problem that is still open is said again, and in which words.

A reminder is one message for every problem that is due (see `Outbox.remind`). The times
count from the newest message that said the problem is down (`Reminding.told_at`); what is
already said is `Reminding.reminded_until`, so that a restart sends nothing twice and a time
that was missed is not made up for.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from ..config import NotifyRules
from ..models import Severity, one_line
from ..store import Reminding

MERGE = timedelta(minutes=10)  # what is due this soon goes into the same message
GAP = timedelta(hours=1)  # at least this long between two messages with reminders
ACKNOWLEDGED_AFTER = timedelta(days=7)  # then an acknowledged problem gets one reminder
LISTED = 20


def times_left(c: Reminding, rules: NotifyRules) -> list[datetime]:
    """The times of reminders about this problem that are not done yet."""
    after = {
        Severity.CRITICAL: rules.remind_critical,
        Severity.MAJOR: rules.remind_major,
    }.get(c.incident.severity, [])
    if not after:
        return []
    if c.incident.ack_by:
        times = [c.ack_at + ACKNOWLEDGED_AFTER] if c.ack_at else []
    else:
        since = c.told_at or c.incident.down_since
        times = [since + timedelta(seconds=s) for s in after]
    return [t for t in times if c.reminded_until is None or t > c.reminded_until]


def span(length: timedelta) -> str:
    minutes = max(1, int(length.total_seconds() // 60))
    if minutes < 60:
        return f"{minutes} min"
    if minutes < 48 * 60:
        return f"{minutes // 60} h"
    return f"{minutes // (24 * 60)} days"


def render_reminder(
    due: list[Reminding],
    now: datetime,
    redact: Callable[[str], str],
    cause: str,
) -> tuple[str, str, str, dict[str, Any]]:
    """(title, body, priority, payload). `cause` is what the AI found, only used when there is
    just one problem."""
    due = sorted(due, key=lambda c: (c.incident.down_since, c.incident.id))
    titles = [one_line(redact(c.incident.title), 200) for c in due]
    lengths = [span(now - c.incident.down_since) for c in due]
    if len(due) == 1:
        incident = due[0].incident
        title = f"Still open for {lengths[0]}: {titles[0]}"
        affected = ", ".join(incident.affected) or "?"
        lines = [redact(f"{incident.severity} · affected: {affected}")[:300]]
        if cause:
            lines.append("Cause: " + one_line(redact(cause), 500))
    else:
        title = f"{len(due)} problems are still open"
        lines = [f"{length}: {one_line(t, 80)}" for length, t in zip(lengths, titles, strict=True)][
            :LISTED
        ]
        if len(due) > LISTED:
            lines.append(f"and {len(due) - LISTED} more")
    acknowledged = sum(1 for c in due if c.incident.ack_by)
    if acknowledged < len(due):
        lines.append(
            "Press Acknowledge on the page of the problem to stop its reminders. If it is "
            "still open 7 days later, you get one more."
        )
    if acknowledged:
        lines.append("A problem that was acknowledged 7 days ago gets no reminder after this one.")
    worst = max((c.incident.severity for c in due), key=lambda s: s.rank)
    payload = {
        "severity": worst.value,
        "incidents": [
            {
                "id": c.incident.id,
                "title": t,
                "severity": c.incident.severity.value,
                # With the number it names the thread of the problem in a mail.
                "opened_at": c.incident.opened_at.isoformat(),
            }
            for c, t in zip(due, titles, strict=True)
        ],
    }
    priority = "urgent" if worst is Severity.CRITICAL else "default"
    return title, "\n".join(lines), priority, payload
