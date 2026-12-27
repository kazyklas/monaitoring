"""What the owner says about a problem: "Was this right?" and "What was it?".

The model is not trained. The answers are kept and put where they help the next time: on the
page and in the first message of the same problem ("Last time"), and into the evidence that
the AI reads (`owner_answers`). Every text is redacted before it is stored (app.py), and
again here on its way out.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from pydantic import AwareDatetime, BaseModel

from .models import DiagnosisRecord, Incident, one_line
from .store import Store

NOTE_CHARS = 500  # of the owner's text
MESSAGE_CHARS = 200  # of the line in a message
CAUSE_CHARS = 200  # of an explanation's cause, for the AI
EARLIER = 3  # problems that the AI is told about
OWN_CAUSES = 3  # of this problem's answered explanations
EARLIER_CAUSES = 2  # of each earlier one's


class LastTime(BaseModel):
    """What is known about the last time the same problem came."""

    incident_id: int
    at: AwareDatetime  # when that one began
    text: str


def last_time(store: Store, incident: Incident) -> LastTime | None:
    """The newest older problem with the same fingerprint that has something to say: the
    owner's text, or else the cause of an explanation the owner called right."""
    together = [problem for _, problem in store.belong_together(incident.id)]
    row = store.last_time(incident.fingerprint, incident.id, together)
    if row is None:
        return None
    return LastTime(
        incident_id=row["id"],
        at=datetime.fromisoformat(row["opened_at"]),
        text=row["note"] or row["cause"],
    )


def message_line(
    store: Store,
    redact: Callable[[str], str],
    incident: Incident,
    now: datetime,
    *,
    again: bool,
) -> str:
    """The line at the end of the first message about a problem, or "". `again`: the same
    problem is down again, so what the owner wrote about it counts too. The cause of its own
    explanation does not: the message says that already."""
    note = store.owner_note(incident.id) if again else ""
    if note:
        at, text = incident.opened_at, note
    elif found := last_time(store, incident):
        at, text = found.at, found.text
    else:
        return ""
    day = at.astimezone()
    year = f" {day.year}" if day.year != now.astimezone().year else ""
    # Redacted, then cut.
    return f"Last time ({day.day} {day:%B}{year}): {one_line(redact(text), MESSAGE_CHARS)}"


def _answered(records: list[DiagnosisRecord], redact: Callable[[str], str], most: int) -> list[str]:
    """The newest `most` answered explanations, the same cause once. Those without an
    answer are not among them: they would only lead the model back to the same idea."""
    lines: dict[str, str] = {}
    for record in records:  # newest first
        cause = one_line(
            redact(str((record.result or {}).get("probable_cause") or "")), CAUSE_CHARS
        )
        if cause and len(lines) < most:
            said = f'the owner called this explanation "{record.verdict}": {cause}'
            lines.setdefault(cause, said)
    return list(lines.values())


def evidence_text(store: Store, incident: Incident, redact: Callable[[str], str]) -> str:
    """The `owner_answers` part of the evidence: first this problem, then older ones like
    it. Short by itself, so that it fits into a small model's window."""
    out = []
    own = _answered(store.answered_diagnoses(incident.id), redact, OWN_CAUSES)
    if note := store.owner_note(incident.id):
        own.append(f"what the owner wrote: {one_line(redact(note), NOTE_CHARS)}")
    if own:
        out.append("\n".join(["## this problem", *own]))
    together = [problem for _, problem in store.belong_together(incident.id)]
    earlier = []
    for row in store.answered_like(incident, together, EARLIER):
        day = datetime.fromisoformat(row["opened_at"]).astimezone()
        lines = [f"#{row['id']} of {day:%Y-%m-%d}: {one_line(redact(row['title']), 120)}"]
        if note := store.owner_note(row["id"]):
            lines.append(f"what the owner wrote: {one_line(redact(note), NOTE_CHARS)}")
        lines += _answered(store.answered_diagnoses(row["id"]), redact, EARLIER_CAUSES)
        earlier.append("\n".join(lines))
    if earlier:
        out.append("\n".join(["## earlier problems like it", *earlier]))
    return "\n\n".join(out)
