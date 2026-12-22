"""Shared data shapes: every detector emits a Signal, the engine turns them into Incidents."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AwareDatetime, BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


class SignalStatus(StrEnum):
    FAILING = "failing"
    OK = "ok"


class Severity(StrEnum):
    MINOR = "minor"
    MAJOR = "major"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ("minor", "major", "critical").index(self.value)


class IncidentState(StrEnum):
    OPEN = "open"
    DIAGNOSED = "diagnosed"
    RECOVERED = "recovered"
    RESOLVED = "resolved"


class UserState(StrEnum):
    """What the user last heard about an incident. Drives which pushes make sense."""

    DOWN = "down"
    RECOVERED = "recovered"


class Signal(BaseModel):
    """One observation from a detector. `status=ok` clears a previously failing subject."""

    source: str
    subject: str
    status: SignalStatus
    message: str = ""
    severity: Severity = Severity.MAJOR
    ts: AwareDatetime = Field(default_factory=utcnow)
    details: dict[str, Any] = Field(default_factory=dict)
    # Optional shared cause marker (e.g. "dns", "disk-full") used for correlation.
    cause_marker: str | None = None
    # A problem that already existed when monaitoring started (the systemd scan's first
    # pass). Recorded as usual, but announced in one summary push instead of one push each.
    baseline: bool = False

    @property
    def key(self) -> str:
        """Identity of the thing being watched. Messages never take part in it."""
        return f"{self.source}:{self.subject}"

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.source, self.subject, self.message)


# A mute "forever": stored as a date no clock reaches, so every existing query keeps working.
FOREVER = datetime(9999, 12, 31, tzinfo=UTC)


class HostEvent(BaseModel):
    """Something that happened to the whole host: a boot, a NixOS configuration activation.
    Opens a settle period (see settle.py) and explains incidents that follow it."""

    id: int
    kind: str  # "boot" or "rebuild"
    ts: AwareDatetime
    detail: str  # "host boot", "NixOS rebuild to generation 42", ...


class Incident(BaseModel):
    id: int
    fingerprint: str
    title: str
    severity: Severity
    state: IncidentState
    opened_at: AwareDatetime
    down_since: AwareDatetime
    recovered_at: AwareDatetime | None = None
    resolved_at: AwareDatetime | None = None
    affected: list[str] = Field(default_factory=list)
    cause_marker: str | None = None
    ack_by: str | None = None
    flapping: bool = False
    user_state: UserState | None = None
    muted: bool = False
    muted_until: AwareDatetime | None = None  # incident-level mute; ends with the incident
    # The boot or rebuild this incident opened shortly after, if any (settle.attribute_s).
    host_event: HostEvent | None = None


class MuteRecord(BaseModel):
    key: str
    until: AwareDatetime
    by: str | None = None
    forever: bool = False  # `until` is FOREVER: stays until someone clears it


class SignalRecord(BaseModel):
    id: int
    ts: AwareDatetime
    source: str
    subject: str
    status: SignalStatus
    severity: Severity
    message: str
    cause_marker: str | None
    details: dict[str, Any]


class NotificationRecord(BaseModel):
    id: int
    incident_id: int
    ts: AwareDatetime
    kind: str
    priority: str
    notifier: str
    state: str
    attempts: int
    last_error: str | None


class ServiceLink(BaseModel):
    """A URL where a person opens a service, e.g. the proxy's public https://jellyfin.example/."""

    url: str
    source: Literal["caddy", "traefik", "config"]


def clean_link(url: str) -> str | None:
    """`url` without user:password, or None unless it is an absolute http(s) URL. Links end up
    in an <a href>; anything else (javascript:, data:, relative paths) is dropped."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"  # IPv6 literal
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


class ProbeRow(BaseModel):
    ts: AwareDatetime
    ok: bool
    latency_ms: float | None
    status_code: int | None
    error: str | None


class DiagnosisRecord(BaseModel):
    id: int
    incident_id: int
    tier: int
    provider: str
    model: str
    started_at: AwareDatetime
    duration_ms: int | None
    tokens: int | None
    status: str  # running, done, failed
    error: str | None
    result: dict[str, Any] | None
    tool_calls: list[dict[str, Any]]
    quote_check: dict[str, Any] | None
    fallback: bool = False  # a later provider of the tier's chain, after the one before failed


class MessageRecord(BaseModel):
    id: int
    ts: AwareDatetime
    role: str  # user, assistant
    text: str


_HEX = re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b", re.IGNORECASE)
_TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
# Whole-number tokens only, so "eth0" and "eth1" stay distinct while "conn 4711" folds.
_NUM = re.compile(r"\b\d+\b")
_WS = re.compile(r"\s+")


def normalise_message(message: str) -> str:
    """Strip timestamps, IDs and numbers so repeated failures read the same in history."""
    text = _TS.sub("", message)
    text = _HEX.sub("", text)
    text = _NUM.sub("", text)
    return _WS.sub(" ", text).strip().lower()


def fingerprint(source: str, subject: str, message: str) -> str:
    """Descriptive fingerprint for history and diagnosis. Not used to find open incidents."""
    return f"{source}|{subject}|{normalise_message(message)}"
