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
    # Shown on the dashboard and counted in the digest; no channel gets it by default.
    INFO = "info"
    MINOR = "minor"
    MAJOR = "major"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ("info", "minor", "major", "critical").index(self.value)


class IncidentState(StrEnum):
    OPEN = "open"
    DIAGNOSED = "diagnosed"
    RECOVERED = "recovered"
    RESOLVED = "resolved"


class UserState(StrEnum):
    """What the user last heard about an incident. Drives which pushes make sense."""

    DOWN = "down"
    RECOVERED = "recovered"


# The shared cause marker of "monaitoring cannot check ...": several broken checks are one
# incident, and its push says what to do.
CHECKS_MARKER = "monaitoring:checks"
# Units of systemd that can fail and are no services.
OTHER_UNITS = (".mount", ".automount", ".swap", ".socket", ".timer", ".path")

# The connection to outside. What fails because of it joins its incident by the marker.
INTERNET_KEY = "network:internet"
OUTAGE_MARKER = "network"
# Cause markers of a silent device, and of a silent tunnel (detectors/devices.py).
DEVICE_MARKER = "device:"
TUNNEL_MARKER = "tunnel:"

# The beginning of the cause marker of "the power failed" (detectors/power.py), one for each
# UPS or laptop battery. Such a problem goes out at once: no model is asked, and no quiet
# time after a boot.
POWER_MARKER = "power:"
# The subjects of a laptop battery (detectors/battery.py).
BATTERY = "Battery"
BATTERY_WEAR = "Battery wear"

# The beginning of the cause marker of a container near its memory limit, followed by its
# name: a kill for lack of memory in that container belongs to this incident.
MEMORY_MARKER = "container-memory:"

# The beginning of a cause marker that names one certificate (`cert:<fingerprint>`). Such a
# marker is exact, so symptoms that carry it are one problem however far apart they come.
CERT_MARKER = "cert:"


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
    # The title of the incident, when it is not "subject: message" (one certificate that
    # many websites use).
    title: str = ""
    # A problem that already existed when monaitoring started (the systemd scan's first
    # pass). Recorded as usual, but announced in one summary push instead of one push each.
    baseline: bool = False
    # For a subject with different problems under one key (a disk: full, or no answer): the
    # incident's title follows the problem, so that a later push does not name the old one.
    retitle: bool = False
    # Says more exactly what happened than what else is in an incident (a kill names the
    # program): if the first signal of its source to join says so, it gives the title.
    headline: bool = False
    # With `retitle`: the numbers in the message are news (a rebuild at 40 %, then 50 %), so
    # the title follows them too.
    new_numbers: bool = False
    # Told again, once, although the incident is not more severe than before: a RAID that ran
    # without protection does not work any more. Set only for the signal that brings the news.
    worse: bool = False
    # For a failure read from log lines: since when the lines that it needs were written.
    # Lines from before its service was healthy again only go into the history.
    since: AwareDatetime | None = None
    # Names of the one drive that this is about (`volumes.drive_marks`), empty when it is
    # about none or not about one certain drive. Only compared by the engine, so that all
    # that one drive does is one incident: never shown, never sent anywhere.
    drive: tuple[str, ...] = ()
    # About something on another computer, such as a network mount: it waits while this one
    # runs on battery (powerhold.py).
    outside: bool = False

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
    """Something that happened to the whole host: a boot, a NixOS configuration activation,
    or a pause that a person started. While it lasts nothing is sent (see settle.py), and it
    explains incidents that follow it."""

    id: int
    kind: str  # "boot", "rebuild", "pause", or "quiet_hours" (made up, never stored)
    ts: AwareDatetime
    detail: str  # "host boot", "NixOS rebuild to generation 42", ...; for a pause the reason
    until: AwareDatetime | None = None  # only a pause: when it ends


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
    # The pause it opened in, or the boot or rebuild it opened shortly after, if any.
    host_event: HostEvent | None = None


class LinkPress(BaseModel):
    """What somebody did with a link in a message, for the history of the problem."""

    ts: AwareDatetime
    action: Literal["ack", "mute8h"]
    until: AwareDatetime | None = None  # of the mute
    end: int = Field(exclude=True)  # of the link: one link mutes once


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


class DashboardCheck(BaseModel):
    """A check that was added in the dashboard. `entry` has the fields of the config form."""

    id: int
    kind: str  # "probe" or "dns"
    name: str
    entry: dict[str, Any]
    created: AwareDatetime
    changed: AwareDatetime
    by: str


class DashboardChange(BaseModel):
    """One change to a dashboard check, kept for the page and for undo."""

    id: int
    ts: AwareDatetime
    by: str
    what: str  # added, changed or removed
    kind: str
    name: str
    old: dict[str, Any] | None
    new: dict[str, Any] | None
    undone: bool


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
    verdict: Literal["right", "wrong"] | None = None  # "Was this right?", the owner's answer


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
# C0 and C1 control characters (line breaks, tabs, bell, ...): never part of a title.
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
# Invisible characters that turn the reading direction of what follows. A program that logs one
# could make "report from xml.exe" read as "report from exe.lmx" in a title or in a message.
# Text in Arabic or Hebrew does not need them.
DIRECTION = "\u202a-\u202e\u2066-\u2069"
_DIRECTION = re.compile(f"[{DIRECTION}]")


# What a message says about a log line that was written before this start of monaitoring.
_BEFORE_START = ", before monaitoring started again"
_EARLIER = re.compile(r" at (?:\d{1,2} [A-Z][a-z]{2} )?\d{2}:\d{2}" + _BEFORE_START)


def earlier_note(logged: datetime, now: datetime) -> str:
    """When a line was written, in the local time of the server; with the date in front when
    that was another day."""
    then = logged.astimezone()
    day = "" if then.date() == now.astimezone().date() else f"{then.day} {then:%b} "
    return f" at {day}{then:%H:%M}{_BEFORE_START}"


def has_earlier_note(message: str) -> bool:
    return _EARLIER.search(message) is not None


def is_outage(incident: Incident) -> bool:
    """Whether an incident is about the connection to the internet: it began with it."""
    return incident.fingerprint.startswith("network|internet|")


LOGIN_SOURCE = "logins"
ACCOUNT_SOURCE = "accounts"  # new users and new administrator rights
# "Does my name still point to my home?" (detectors/publicname.py)
PUBLIC_NAME_SOURCE = "address"
# "When does a domain name I own run out?" (detectors/domains.py)
DOMAIN_SOURCE = "domain"
# Services of normal users (detectors/user_units.py). A source of its own: the system's
# systemd must never be asked about them.
USER_UNIT_SOURCE = "systemd-user"
# Containers of normal users (detectors/user_containers.py), from the log, not from an engine.
USER_CONTAINER_SOURCE = "user-container"


# Sources of things that happened, such as a login: nothing is down.
HAPPENINGS = (LOGIN_SOURCE, ACCOUNT_SOURCE)


def has_happened(incident: Incident) -> bool:
    """Whether an incident is about something that happened, not something that is down. No
    model is asked about it by itself, and it gets no reminders."""
    return incident.fingerprint.split("|", 1)[0] in HAPPENINGS


def is_public_name(incident: Incident) -> bool:
    """Whether an incident is about a name that does not point to this home."""
    return incident.fingerprint.startswith(f"{PUBLIC_NAME_SOURCE}|")


def is_domain_name(incident: Incident) -> bool:
    """Whether an incident is about a domain name that runs out (detectors/domains.py)."""
    return incident.fingerprint.startswith(f"{DOMAIN_SOURCE}|")


def is_power_failure(incident: Incident) -> bool:
    """Whether an incident began with a computer that runs on battery or is almost empty."""
    return (incident.cause_marker or "").startswith(POWER_MARKER)


LOGIN_ENDS = "Tailscale login"  # subject: the key of this computer ends (detectors/vpn.py)


def same_cause(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Do two answers of a model name the same cause?"""
    norm = " ".join(str(a.get("probable_cause", "")).lower().split())
    return norm == " ".join(str(b.get("probable_cause", "")).lower().split())


def asks_no_model(incident: Incident) -> bool:
    """No model is asked by itself: the message says all there is and must not wait."""
    return (
        is_outage(incident)
        or is_power_failure(incident)
        or has_happened(incident)
        or is_public_name(incident)  # its addresses are private
        or is_domain_name(incident)  # the message says what to do; a model adds nothing
    )


def waits_for_summary(incident: Incident) -> bool:
    """Logged before this start (a crash) and nobody has heard of it yet: it is not over
    before the summary after the boot has told of it, however late that comes."""
    return (
        incident.user_state is None
        and not incident.muted
        and incident.severity is not Severity.INFO
        and has_earlier_note(incident.title)
    )


def without_earlier_note(message: str) -> str:
    """The message as it reads for a line that is new: the same problem, so no news."""
    return _EARLIER.sub("", message)


def normalise_message(message: str) -> str:
    """Strip timestamps, IDs and numbers so repeated failures read the same in history."""
    text = _TS.sub("", without_earlier_note(message))
    text = _HEX.sub("", text)
    text = _NUM.sub("", text)
    return _WS.sub(" ", text).strip().lower()


def one_line(text: str, limit: int) -> str:
    """`text` as one clean line: control characters and runs of white space become one
    space, characters that turn the reading direction are left out, the ends are stripped,
    and the result is cut with "…" at `limit` characters.
    Incident titles are made from messages that may carry line breaks (an app reports a
    trace), but no channel accepts a title with one: email headers (smtplib) refuse it
    outright, and chat channels cut it mid-markup."""
    text = _WS.sub(" ", _CONTROL.sub(" ", _DIRECTION.sub("", text))).strip()
    if limit < 1:
        return ""
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _headline(message: str) -> str:
    """The part of a failure message that names the problem for a title. For a traceback
    the last non-empty line ("ValueError: boom") says more than the first ("Traceback
    (most recent call last)"). The full message stays in the signal for the incident page."""
    if message.lstrip().startswith("Traceback (most recent call last)"):
        lines = [line for line in message.splitlines() if line.strip()]
        if lines:
            return lines[-1]
    return message


def incident_title(subject: str, message: str) -> str:
    """The title goes to every channel, and most accept one line only: an app error trace
    must not put line breaks into it. It never ends with a colon: a message that folds to
    nothing (only white space, or only the "Traceback (most recent call last):" header)
    must not leave the joiner behind."""
    title = one_line(f"{subject}: {_headline(message)}" if message else subject, 200)
    return title[:-1] if len(title) > 1 and title.endswith(":") else title


def fingerprint(source: str, subject: str, message: str) -> str:
    """Descriptive fingerprint for history and diagnosis. Not used to find open incidents."""
    return f"{source}|{subject}|{normalise_message(message)}"


class SensorInfo(BaseModel):
    """One temperature (sensors.py)."""

    key: str  # "k10temp/Tctl": the name for `limits` and `ignore` in the config
    group: Literal["processor", "memory", "drive", "other"]
    celsius: float | None = None
    limit: float | None = None  # the number that an alert compares with; None: none
    hot: bool = False
    aside: bool = False  # only for the full list: it is not taken as the hottest of its group


class FanInfo(BaseModel):
    key: str
    rpm: int | None = None
    always: bool = False  # named in `fans` or learned: a stop is told


class GpuInfo(BaseModel):
    """A graphics card. Everything that a card cannot say is None."""

    name: str  # what it is shown as; the model, with its address when two are alike
    temperature_c: float | None = None
    memory_used_mb: float | None = None
    memory_total_mb: float | None = None
    utilization_percent: float | None = None
    model: str = ""
    index: int | None = None
    uuid: str | None = None
    bus: str | None = None  # PCI address, "0000:01:00.0"
    maker: Literal["nvidia", "amd", "intel"] = "nvidia"
    memory_temperature_c: float | None = None
    temperature_limit_c: float | None = None  # what the card itself calls too hot
    power_w: float | None = None
    power_limit_w: float | None = None
    fan_percent: float | None = None  # what the driver asks of the fan
    fan_rpm: float | None = None
    slowed_heat: bool | None = None  # it slows itself down because it is too hot
    slowed_power: bool | None = None  # ... because its power supply asks for it
    ecc_errors: int | None = None  # memory errors that could not be corrected, since the start
    integrated: bool = False  # built into the processor
    asleep: bool = False  # switched off to save power, and not asked
    heat_alert: bool = Field(default=True, exclude=True)  # its temperature can be an alert
