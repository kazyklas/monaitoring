"""Notifier plugins and the outbox that delivers to them.

Events are written to the store first (one row per notifier) and delivered by a worker, so
a slow or down ntfy never blocks a detector or an HTTP handler, and an alert is retried
instead of lost. That goes for a refusal (a 404 while a reverse proxy's backend restarts, a
wrong key) as well. A channel that stays broken is reported in the health check and, once a
day, through the other channels.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import re
import secrets
import sqlite3
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, get_args

import httpx

from .. import __version__, message_links
from ..config import NotifierConfig, NotifyRules
from ..engine import NEW, Event, EventKind, outage_line, power_line
from ..logsources import is_user_container
from ..models import (
    BATTERY,
    BATTERY_WEAR,
    CHECKS_MARKER,
    LOGIN_ENDS,
    Incident,
    Severity,
    UserState,
    has_happened,
    is_outage,
    is_power_failure,
    one_line,
    same_cause,
    utcnow,
)
from ..notifier_ids import REMOVED, Known, notifier_names
from ..owner import message_line
from ..settle import describe as describe_host_event
from ..store import (
    OPEN_PROBLEMS,
    PAGES_WAIT_AT_NIGHT,
    REMINDER,
    WAIT_AT_NIGHT,
    HeldRow,
    OutboxRow,
    Reminding,
    Store,
    is_storage_error,
    reminded_ids,
)
from ..trust import refusal
from ..webhook_auth import parse_headers, signature, signing_key, usable_value
from .base import (
    ADDRESS_STATUSES,
    FIX_PREFIX,
    PAGE_KINDS,
    REFUSED_STATUSES,
    RETRYABLE_CLIENT_STATUSES,
    TRIGGER_KINDS,
    Message,
    Notifier,
    NotifierError,
    button_lines,
    click_url,
    cut_body,
    parse_retry_after,
    pull_request_of,
    truncate,
    truncate_bytes,
)
from .channel import MAX_BACKOFF_S, ChannelState, send_within
from .chat import (
    PUSHOVER_API,
    TELEGRAM_API,
    DiscordNotifier,
    MatrixNotifier,
    PushoverNotifier,
    SlackNotifier,
    TeamsNotifier,
    TelegramNotifier,
)
from .oncall import (
    JSM_URL,
    PAGERDUTY_URL,
    IncidentIoNotifier,
    JsmNotifier,
    PagerDutyNotifier,
    SplunkOnCallNotifier,
)
from .reminder import ACKNOWLEDGED_AFTER, GAP, MERGE, render_reminder, times_left
from .smtp import EmailNotifier
from .thread import OneThread

if TYPE_CHECKING:
    from ..metrics import Metrics

# Where the types that need no `url` send to.
DEFAULT_APIS = {
    "pagerduty": PAGERDUTY_URL,
    "jsm": JSM_URL,
    "telegram": TELEGRAM_API,
    "pushover": PUSHOVER_API,
}

__all__ = [
    "DEFAULT_APIS",
    "Message",
    "Notifier",
    "NotifierError",
    "Outbox",
    "build_notifiers",
    "click_url",
    "describe_error",
    "is_refusal",
    "render",
    "send_test",
    "send_within",
]

log = logging.getLogger(__name__)

NTFY_MESSAGE_BYTES = 4095  # from 4096 on ntfy makes a file of it, or answers 500
NTFY_PRIORITY = {"urgent": 5, "default": 3, "low": 2}
GOTIFY_PRIORITY = {"urgent": 8, "default": 5, "low": 2}
BASELINE_LISTED = 20  # units named in the start-up summary; the rest are counted
SHORT_BODY = "The details are in monaitoring."  # some services refuse an empty body
# Refusals that may be about the words: a firewall's 403, and those without an HTTP status
# (a mail server, Telegram's `ok: false`). A 401 or a 404 is about the address or the key.
TEXT_STATUSES = (403, None)
REFUSALS_KEPT = 1000  # messages whose refusals are counted
CHANNEL_WARNING = "channel_failing"  # the message kind: "alerts via X are not arriving"
WARN_AGAIN = timedelta(hours=24)
LIST_AGAIN = timedelta(hours=24)  # after a list of open problems was given up
LIST_TITLE_CHARS = 80  # of one incident in that list
EXPLANATION_CHARS = 1500  # of what a model said, in a message
# "Recovered: certificate for nas expires in 2 days" would read as if it still did.
_CERTIFICATE = re.compile(
    r"(.*?\bcertificate(?: for \S+)?) (expires in|has expired|is rejected|rejected:)"
)
# Messages that say something is down. Only these reach a chat channel or webhook that had
# not heard of an incident.
DOWN_EVENTS = frozenset(
    {
        EventKind.OPENED,
        EventKind.REOPENED,
        EventKind.ESCALATED,
        EventKind.FLAPPING,
        EventKind.BASELINE,
    }
)
# The first message about a problem: a new one, or one that is down again.
FIRST_EVENTS = (EventKind.OPENED, EventKind.REOPENED)
# At the end of a first message that goes out while the model is still at work.
STILL_LOOKING = "The AI is still looking for the cause."
# News about a problem that the reader knows already.
LATER_EVENTS = (EventKind.ESCALATED, EventKind.IMPROVED)
# The kinds of `enqueue_message`, about no incident.
MessageKind = Literal["digest"]
# What a `webhook` channel can get as `event`; the docs have a table of them. Not UPDATED
# (nobody is told) and not EXPIRED (only on-call tools).
WEBHOOK_EVENTS = frozenset(
    {k.value for k in EventKind if k not in (EventKind.UPDATED, EventKind.EXPIRED)}
    | set(get_args(MessageKind))
    | {"test", CHANNEL_WARNING, OPEN_PROBLEMS, REMINDER}
)
# The content of a webhook message. Later versions of monaitoring only add fields.
WEBHOOK_VERSION = 1
SENDER_ID = "webhook_sender_id"  # in the table `meta`


def render(event: Event, redact: Callable[[str], str] = str) -> tuple[str, str, str]:
    """(title, body, priority) of a message."""
    title, body, priority = _render(event, redact)
    told = (EventKind.OPENED, EventKind.REOPENED, EventKind.ESCALATED, EventKind.FLAPPING)
    if event.more and event.kind in told:
        body = f"{body}\n{event.more}"
    if event.note and event.kind in FIRST_EVENTS:
        body = f"{body}\n{event.note}"
    if event.before and event.kind in FIRST_EVENTS:
        # At the end, where a channel that cuts loses it first; the link to a fix stays last.
        head, newline, last = body.rpartition("\n")
        if newline and last.startswith(FIX_PREFIX):
            body = f"{head}\n{event.before}\n{last}"
        else:
            body = f"{body}\n{event.before}"
    return title, body, priority


def _title_lines(titles: list[str], width: int = LIST_TITLE_CHARS) -> list[str]:
    """One line for each of at most `BASELINE_LISTED` titles, then how many more."""
    lines = [one_line(t, width) for t in titles[:BASELINE_LISTED]]
    if len(titles) > BASELINE_LISTED:
        lines.append(f"and {len(titles) - BASELINE_LISTED} more")
    return lines


def _lasted(length: timedelta | None) -> str:
    """How long a problem lasted: "95 min", but not "420 min"."""
    minutes = max(1, round(length.total_seconds() / 60)) if length else 1
    if minutes < 120:
        return f"{minutes} min"
    hours = round(minutes / 60)
    return f"{hours} h" if hours < 48 else f"{round(hours / 24)} days"


def _render(event: Event, redact: Callable[[str], str]) -> tuple[str, str, str]:
    """Return (title, body, priority) for an event."""
    inc = event.incident
    # A title written before the fix can still carry line breaks (old database rows); no
    # channel accepts those, so fold it here again.
    title = one_line(inc.title, 200)
    affected = ", ".join(inc.affected) or "?"
    urgent = "urgent" if inc.severity is Severity.CRITICAL else "default"
    match event.kind:
        case EventKind.BASELINE:
            n = len(event.subjects)
            shown = ", ".join(event.subjects[:BASELINE_LISTED])
            if n > BASELINE_LISTED:
                shown += f" and {n - BASELINE_LISTED} more"
            # Few incidents get their whole titles: what is lost in them is named.
            width = max(LIST_TITLE_CHARS, min(200, 1500 // max(1, len(event.titles))))
            if event.settle is not None and event.settle.kind == "pause":
                summary = f"The pause is over: {n} problem{'s are' if n != 1 else ' is'} still open"
                titles = [one_line(redact(t), 200) for t in event.titles]
                lines = [
                    *(_title_lines(titles, width) or [shown]),
                    "Open monaitoring to see what to do about each.",
                ]
                return summary, "\n".join(lines), urgent
            if event.settle is not None and event.settle.kind == "quiet_hours":
                return _quiet_summary(event, redact, width, affected, urgent)
            if event.settle is not None and event.note:
                others = [one_line(redact(t), 200) for t in event.titles if t != event.note]
                body = "This message waited until the computer had started."
                if others:
                    body = "\n".join([body, "Also open now:", *_title_lines(others, width)])
                return one_line(redact(event.note), 200), body, "default"
            if event.settle is not None:
                summary = (
                    f"{n} problem{'s' if n != 1 else ''} still failing after the "
                    f"{describe_host_event(event.settle)}"
                )
                titles = [one_line(redact(t), 200) for t in event.titles]
                body = "\n".join(
                    [
                        *(_title_lines(titles, width) or [shown]),
                        "Notifications were held while the host settled; problems that "
                        "recovered in that time are not listed. Each is tracked as its own "
                        "incident.",
                    ]
                )
                return summary, body, "default"
            boxes = sum(map(is_user_container, event.subjects))
            what, how, key = "unit", "failed", "detectors.systemd.ignore_units"
            if boxes:  # "broken": it can also be one that runs and is unhealthy
                what, how = "container" if boxes == n else "units and container", "broken"
                key = "detectors.containers.ignore" + (f" or {key}" if boxes < n else "")
            summary = (
                f"{n} {what}{'s were' if n != 1 else ' was'} already {how} when monaitoring started"
            )
            body = (
                f"{shown}. Each is tracked as its own incident. What is known to be broken "
                f"can be listed in {key}."
            )
            return summary, body, "default"
        case EventKind.RECOVERED:
            if event.outage:
                return "Internet is back", event.outage, "low"
            took = _lasted(inc.recovered_at - inc.down_since if inc.recovered_at else None)
            text = f"Recovered after {took}"
            if event.chat_only and inc.recovered_at:  # this message waited for the morning
                text = f"Recovered at {inc.recovered_at.astimezone():%H:%M}, after {took}"
            if inc.affected == [BATTERY]:  # of a laptop
                title = f"{BATTERY}: on the charger again"
            elif inc.affected == [BATTERY_WEAR]:  # "holds only 42 %" reads as if it still did
                title = f"{BATTERY_WEAR}: the battery holds enough"
            elif is_power_failure(inc):
                # The title is about the battery as it was: still low while it charges again.
                title = f"{affected}: on line again"
            elif inc.affected == [LOGIN_ENDS]:  # "ends in 2 days" reads as if it still did
                title = f"{LOGIN_ENDS}: renewed"
            elif inc.fingerprint.startswith("check|") and inc.affected:
                # A own check's title tells the value of its time ("is 10, below 20"): with
                # "Recovered:" in front it reads as if the value still was that.
                title = f"{inc.affected[0]}: back to normal"
            elif cert := _CERTIFICATE.match(title):
                soon = cert[2] == "expires in"  # or `warn_days` was lowered: not always "renewed"
                title = f"{cert[1]} {'no longer expires soon' if soon else 'is valid again'}"
            if event.meanwhile:
                text = f"{text}. {event.meanwhile}"
            return f"Recovered: {title}", text, "low"
        case EventKind.ESCALATED:
            return (
                f"Worse: {title}",
                f"Severity now {inc.severity}. Affected: {affected}",
                urgent,
            )
        case EventKind.REOPENED:
            if event.diagnosis:
                return f"Down again: {title}", _diagnosis_body(event, affected), urgent
            return f"Down again: {title}", _plain_body(inc, affected), urgent
        case EventKind.FLAPPING:
            body = (
                "Failing and recovering repeatedly. Further changes are folded into this "
                "incident and stay silent until it is stable."
            )
            return f"Flapping: {title}", body, "default"
        case EventKind.EXPIRED:  # only on-call tools get this one
            return (
                f"Closed without a recovery: {title}",
                "No more reports arrived, so monaitoring closed the incident.",
                "low",
            )
        case EventKind.IMPROVED:
            if event.explained:  # the phone has rung for this problem already
                return f"Explained: {title}", _diagnosis_body(event, affected), "low"
            return f"New diagnosis: {title}", _diagnosis_body(event, affected), "default"
        case _:
            if event.diagnosis:
                return title, _diagnosis_body(event, affected), urgent
            return title, _plain_body(inc, affected), urgent


def _quiet_summary(
    event: Event, redact: Callable[[str], str], width: int, affected: str, priority: str
) -> tuple[str, str, str]:
    """What the quiet hours held: with the explanation when there is only one problem."""
    assert event.settle is not None
    since, until = event.settle.ts, event.settle.until
    n = len(event.incident_ids)
    title = (
        f"Quiet since {since.astimezone():%H:%M}: "
        f"{n} problem{'s are' if n != 1 else ' is'} still open"
    )
    lines = _title_lines([one_line(redact(t), 200) for t in event.titles], width)
    if n == 1 and event.diagnosis:
        lines.append(_diagnosis_body(event, affected))
    if until is not None:
        lines.append(f"Quiet hours ended at {until.astimezone():%H:%M}.")
    lines.append("Open monaitoring to see what to do about " + ("it." if n == 1 else "each."))
    return title, "\n".join(lines), priority


def _plain_body(incident: Incident, affected: str) -> str:
    """The body of a problem without a diagnosis. A check of monaitoring itself says what to
    do, as there is nothing on the host to look at."""
    if has_happened(incident):  # the title says who, the text follows
        return str(incident.severity)
    body = f"{incident.severity} · affected: {affected}"
    if incident.cause_marker == CHECKS_MARKER:
        body += ". Look at the log of monaitoring. If it stays, report it as a bug."
    return body


def _diagnosis_body(event: Event, affected: str) -> str:
    """What the model said. A model that says too much loses the end of its cause, never the
    fix or how bad it is and what is affected."""
    d = event.diagnosis or {}
    lines = [truncate(event.headline + str(d.get("summary") or event.incident.title), 500)]
    fixes = d.get("suggested_fix") or []
    if fixes:
        lines.append(f"Fix: {truncate(str(fixes[0]), 400)}")
    conf = d.get("confidence")
    tail = f"{event.incident.severity} · affected: {truncate(affected, 300)}"
    if isinstance(conf, int | float):
        tail += f" · confidence {conf:.2f}"
    lines.append(tail)
    if url := pull_request_of(d):
        lines.append(f"{FIX_PREFIX}{url}")
    if d.get("probable_cause"):
        room = EXPLANATION_CHARS - len("\n".join(lines)) - 1
        lines.insert(1, truncate(f"Cause: {d['probable_cause']}", max(100, room)))
    return "\n".join(lines)


def _payload(event: Event) -> dict[str, Any]:
    more = {"more": event.more} if event.more else {}
    return event.incident.model_dump(mode="json") | {"diagnosis": event.diagnosis} | more


def render_open_problems(
    incidents: list[Incident], redact: Callable[[str], str]
) -> tuple[str, str, str, dict[str, Any]]:
    """(title, body, priority, payload) of the list a new chat channel or webhook gets."""
    worst_first = sorted(incidents, key=lambda i: (-i.severity.rank, i.id))
    n = len(worst_first)
    title = f"{n} problem{'s are' if n != 1 else ' is'} open right now"
    titles = [one_line(redact(i.title), 200) for i in worst_first]
    lines = _title_lines(titles)
    lines.append(
        "You get this list because this channel is new, or its settings changed."
        " Details are in the dashboard."
    )
    worst = worst_first[0].severity
    payload = {
        "severity": worst.value,
        "incidents": [
            {"id": i.id, "title": t, "severity": i.severity.value}
            for i, t in zip(worst_first, titles, strict=True)
        ],
    }
    priority = "urgent" if worst is Severity.CRITICAL else "default"
    return title, "\n".join(lines), priority, payload


def _endpoint(cfg: NotifierConfig) -> str:
    url = cfg.secret_url()
    if url is None:
        raise NotifierError("url_file could not be read", channel=True)
    return url


class NtfyNotifier:
    """Publishes as JSON so titles and messages are UTF-8 safe."""

    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.base_url = cfg.base_url
        self.cfg = cfg
        self.client = client

    async def send(self, message: Message) -> None:
        server, _, topic = _endpoint(self.cfg).rstrip("/").rpartition("/")
        body: dict[str, Any] = {
            "topic": topic,
            "title": message.title,
            "message": cut_body(
                message.body,
                NTFY_MESSAGE_BYTES,
                truncate_bytes,
                size=lambda text: len(text.encode()),
            ),
            "priority": NTFY_PRIORITY.get(message.priority, 3),
            "tags": [_TAGS.get(message.kind, "rotating_light")],
        }
        click = click_url(self.base_url, message)
        if click:
            body["click"] = click
        if message.buttons:
            # One touch: the app sends the POST itself. ntfy takes at most three actions.
            actions: list[dict[str, Any]] = [
                {"action": "http", "label": label, "url": url, "method": "POST", "clear": True}
                for label, url in message.buttons
            ]
            if click:
                actions.append({"action": "view", "label": "Open", "url": click})
            body["actions"] = actions
        token = self.cfg.secret_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        resp = await self.client.post(
            server + "/", json=body, headers=headers, timeout=self.cfg.timeout_s
        )
        resp.raise_for_status()


_TAGS = {
    "recovered": "white_check_mark",
    "digest": "newspaper",
    "test": "bell",
    CHANNEL_WARNING: "warning",
    OPEN_PROBLEMS: "clipboard",
    REMINDER: "alarm_clock",
}


class GotifyNotifier:
    """Gotify: POST /message with the application token in a header (not the URL)."""

    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.client = client

    async def send(self, message: Message) -> None:
        url = _endpoint(self.cfg).rstrip("/") + "/message"
        body: dict[str, Any] = {
            "title": message.title,
            # Plain text: the Android app makes an address in it touchable, but not in
            # markdown, which would also need the whole text escaped.
            "message": message.body + button_lines(message),
            "priority": GOTIFY_PRIORITY.get(message.priority, 5),
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["extras"] = {"client::notification": {"click": {"url": click}}}
        resp = await self.client.post(
            url,
            json=body,
            headers={"X-Gotify-Key": self.cfg.secret_token() or ""},
            timeout=self.cfg.timeout_s,
        )
        resp.raise_for_status()


class AppriseError(Exception):
    """Apprise reported that no service took the message (it gives no detail)."""

    def __init__(self, message: str, *, refused: bool = False) -> None:
        super().__init__(message)
        self.refused = refused


def _shows_html(service: Any) -> bool:
    """Whether a service of Apprise takes our text for HTML, such as a mail or Telegram:
    there `<dir>` and the ends of the lines vanish, or the message is refused."""
    resolve = getattr(service, "resolve_format", None)  # since some services know several
    chosen = resolve() if resolve is not None else service.notify_format
    return str(getattr(chosen, "value", chosen)) == "html"


class AppriseNotifier:
    """Apprise (Telegram, Discord, Slack, Matrix, email, ...): `pip install
    monaitoring[apprise]`. Its URLs hold credentials, so they are never logged."""

    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self._thread = OneThread(name)

    async def send(self, message: Message) -> None:
        try:
            apprise: Any = importlib.import_module("apprise")
        except ImportError:
            raise AppriseError(
                "the package apprise is not installed; install monaitoring[apprise]",
                refused=True,
            ) from None
        body = message.body
        click = click_url(self.cfg.base_url, message)
        if click:
            body += f"\n{click}"
        body += button_lines(message)

        def notify() -> None:
            # Not `async_notify`, no `async_mode` and (Apprise 2) no `service_timeout`:
            # each of them sends from a thread pool, which a stop of the program waits
            # for. The limit is the one around `send()`.
            options: dict[str, Any] = {"async_mode": False}
            if hasattr(apprise.AppriseAsset, "_service_timeout"):
                options["service_timeout"] = 0
            obj = apprise.Apprise(asset=apprise.AppriseAsset(**options))
            for url in self.cfg.urls:
                if obj.add(url) is False:
                    raise AppriseError("Apprise cannot read this address", refused=True)
            # Said only where it is needed: Rocket.Chat and others that show Markdown would
            # get a `\\` in front of each sign, also in links.
            plain = {"body_format": "text"} if any(map(_shows_html, obj)) else {}
            if not obj.notify(body=body, title=message.title, **plain):
                service = "".join(f"{s.service_name}: " for s in obj)
                raise AppriseError(f"{service}delivery failed")

        key = (message.outbox_id, message.title, message.body) if message.outbox_id else object()
        await self._thread.run(key, notify)


class WebhookNotifier:
    coalesce = False
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.client = client

    async def send(self, message: Message) -> None:
        payload = {
            "version": WEBHOOK_VERSION,
            "event": message.kind,
            "title": message.title,
            "body": message.body,
            "priority": message.priority,
            "incident": message.payload,
            "url": click_url(self.cfg.base_url, message),
            "pull_request_url": pull_request_of(message.payload.get("diagnosis")),
        }
        # Made once: the signature is about exactly these bytes.
        body = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode()
        headers = self._headers(message, body)
        resp = await self.client.post(
            _endpoint(self.cfg),
            content=body,
            headers=headers,
            # A user name in the address would else replace the `Authorization` set here.
            auth=httpx.Auth() if "authorization" in headers else httpx.USE_CLIENT_DEFAULT,
            timeout=self.cfg.timeout_s,
        )
        resp.raise_for_status()

    def _headers(self, message: Message, body: bytes) -> httpx.Headers:
        """Raises a refusal when something that the config asks for cannot be sent: a
        message without its token or signature must not go out."""
        cfg = self.cfg
        # By name in small letters, so that the file can replace `User-Agent`.
        headers = {
            "content-type": ("Content-Type", "application/json"),
            "user-agent": ("User-Agent", f"monaitoring/{__version__}"),
        }
        has_token = cfg.token is not None or cfg.token_file is not None
        if cfg.headers_file is not None:
            text = cfg.headers_text()
            found, bad = parse_headers(text or "", with_token=has_token)
            if not (text or "").strip() or bad:  # empty: it is being written
                raise _not_sent("headers_file cannot be read, is empty or has a bad line")
            headers |= {name.lower(): (name, value) for name, value in found}
        if has_token:
            token = cfg.secret_token()
            if not usable_value(token):
                raise _not_sent("the token cannot be read or cannot be used")
            headers["authorization"] = ("Authorization", f"Bearer {token}")
        if cfg.secret_file is not None:
            key = signing_key(cfg.signing_text() or "")
            if key is None:
                raise _not_sent("secret_file cannot be read or holds no signing key")
            stamp = int(time.time())  # of this try
            message_id = _message_id(message)
            headers |= {
                name: (name, value)
                for name, value in (
                    ("webhook-id", message_id),
                    ("webhook-timestamp", str(stamp)),
                    ("webhook-signature", signature(key, message_id, stamp, body)),
                )
            }
        # Made in one go: adding thousands one by one would hold up the event loop.
        return httpx.Headers(list(headers.values()))


def _not_sent(why: str) -> NotifierError:
    return NotifierError(f"not sent: {why}; `monaitoring check-config` says more", refused=True)


def _message_id(message: Message) -> str:
    """The same at every try of one message, so that the receiver can drop a second copy."""
    if message.outbox_id and message.sender_id:
        return f"msg_{message.sender_id}_{message.outbox_id}"
    # A test, and "cannot write the database", which has no row and repeats on purpose.
    return f"msg_{secrets.token_hex(16)}"


def silence_http_request_logs() -> None:
    """httpx logs every request URL at INFO, and webhook and ntfy URLs are secrets (so is
    the Telegram API path, which carries the bot token)."""
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


_HTTP_NOTIFIERS: dict[str, Any] = {
    "ntfy": NtfyNotifier,
    "gotify": GotifyNotifier,
    "webhook": WebhookNotifier,
    "pagerduty": PagerDutyNotifier,
    "incidentio": IncidentIoNotifier,
    "jsm": JsmNotifier,
    "splunk_oncall": SplunkOnCallNotifier,
    "slack": SlackNotifier,
    "discord": DiscordNotifier,
    "teams": TeamsNotifier,
    "telegram": TelegramNotifier,
    "pushover": PushoverNotifier,
    "matrix": MatrixNotifier,
}


def build_notifiers(cfgs: list[NotifierConfig], client: httpx.AsyncClient) -> list[Notifier]:
    silence_http_request_logs()
    out: list[Notifier] = []
    for cfg, name in zip(cfgs, notifier_names(cfgs), strict=True):
        notifier: Notifier
        if cfg.type == "apprise":
            notifier = AppriseNotifier(name, cfg)
        elif cfg.type == "email":
            notifier = EmailNotifier(name, cfg)
        else:
            notifier = _HTTP_NOTIFIERS[cfg.type](name, cfg, client)
        out.append(notifier)
    return out


def describe_error(exc: BaseException) -> str:
    """A short error that is safe to store, log and serve: never the URL, which can hold a
    secret (a webhook token, a private ntfy topic). httpx puts the full URL in its messages;
    NotifierError messages are built from constants and scrubbed service replies."""
    if isinstance(exc, NotifierError | AppriseError):  # AppriseError: our own sentences
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return refusal(exc) or type(exc).__name__


def retry_after(exc: BaseException) -> float | None:
    """How long the service asked us to wait (HTTP 429 / 503 Retry-After), if it said."""
    if isinstance(exc, NotifierError):
        return exc.retry_after
    if isinstance(exc, httpx.HTTPStatusError):
        return parse_retry_after(exc.response.headers.get("Retry-After"))
    return None


def status_of(exc: BaseException) -> int | None:
    if isinstance(exc, NotifierError):
        return exc.status
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code
    return None


def is_refusal(exc: BaseException) -> bool:
    """The service, or our setup of it, said no: a 4xx other than "later", or an error of
    the same sort. Sending again at once would not help; sending later often does."""
    if isinstance(exc, NotifierError | AppriseError):
        return exc.refused
    status = status_of(exc)
    return (
        status is not None
        and status in REFUSED_STATUSES
        and status not in RETRYABLE_CLIENT_STATUSES
    )


def is_channel_error(exc: BaseException) -> bool:
    """Is it the channel that does not work (no answer, no connection, 5xx, 429), and not
    something about this one message? An error we do not know counts for the message only,
    so that a bug of ours cannot silence a channel."""
    if is_refusal(exc):
        return False
    if isinstance(exc, NotifierError):
        return exc.channel or exc.retry_after is not None
    return isinstance(exc, AppriseError | httpx.HTTPStatusError | httpx.TransportError)


async def send_test(
    notifiers: list[Notifier],
    sent_from: str,
    redact: Callable[[str], str],
    public_url: str | None,
) -> list[tuple[Notifier, str | None]]:
    """One test message through each channel, for the button in the dashboard and for
    `check-config --send-test`: with each what went wrong, or None. All at once, so that a
    dead one does not hold up the others; the order is the one given."""
    message = Message(
        kind="test",
        title="monaitoring test notification",
        body=f"Sent {sent_from}.",
        priority="low",
        incident_id=0,
        payload={},
        public_url=public_url,
    )

    async def attempt(notifier: Notifier) -> tuple[Notifier, str | None]:
        try:
            await send_within(notifier, message)
        except Exception as exc:
            return notifier, redact(describe_error(exc))
        return notifier, None

    return list(await asyncio.gather(*map(attempt, notifiers)))


class Outbox:
    def __init__(
        self,
        store: Store,
        notifiers: list[Notifier],
        rules: NotifyRules,
        known: list[Known] | None = None,
    ) -> None:
        self.store = store
        # The entries of the config, until the stored rows carry their names (`sync`).
        self._known = known
        self.notifiers = {n.name: n for n in notifiers}
        self.rules = rules
        self.metrics: Metrics | None = None
        # Set by the monitor. Asked at each send: the address can become known later.
        self.public_url: Callable[[], str | None] = lambda: None
        # Set by the monitor: signs the links in messages.
        self.sign_link: Callable[[str], str | None] = lambda _: None
        # Set by the monitor. Error texts are stored and shown, so they are cleaned too.
        self.redact: Callable[[str], str] = str
        # Results of send attempts that the database did not take, by row id: None for sent,
        # else when to try again. Without this a full disk repeats a push every few seconds.
        self._unsaved: dict[int, datetime | None] = {}
        self._channels: dict[str, ChannelState] = {}
        # Kept in memory until the database has it: a full disk must not stop an alert.
        self._sender_id = secrets.token_hex(12)
        self._sender_id_saved = False
        self._refused: dict[int, int] = {}  # how often each waiting row was refused
        # By notifier: the list of open problems as it was last tried (after it got through:
        # in the form that was accepted), and the incidents it listed.
        self._listed: dict[str, tuple[OutboxRow, list[int]]] = {}
        self._sending: dict[str, OutboxRow] = {}  # by notifier: what is on its way now
        self._closing = False  # monaitoring is stopping: begin no message
        # Set by the monitor. Whether the news that something is down is still worth
        # sending: "send", "wait" (not sure yet) or "drop" (it is over).
        self.gate: Callable[[int], Awaitable[str]] | None = None
        # Set by the monitor: nothing outside answers just now, and that is told already.
        self.offline: Callable[[], bool] = lambda: False
        # Set by the monitor: quiet hours. No warning about a channel goes out, and what is
        # queued already waits too, unless it is about something critical.
        self.hush: Callable[[datetime], bool] = lambda _: False
        # Set by the monitor: is a model at work on the explanation of this incident?
        self.looking: Callable[[int], bool] = lambda _: False

    def sync(self) -> None:
        """Give stored rows the names of this config. Every method that writes by name calls
        this first: a database that does not take it (a full disk) raises here, so nothing
        is sent, queued or cancelled under a name that may mean another notifier."""
        if self._known is not None:
            self.store.sync_notifiers(self._known)
            self._known = None

    def enqueue(
        self, event: Event, now: datetime | None = None, *, not_before: datetime | None = None
    ) -> int:
        """Queue one notification per notifier whose severity filter accepts the incident.

        On-call tools only get the kinds that trigger or resolve a page: never the start-up
        summary (one message for many incidents), and never the digest (`enqueue_message`).

        With `not_before` the rows wait until then, in the database, so a crash cannot lose
        them. `rewrite_held()` can send them earlier. News about a known problem does not
        wait, only the whole message in its place (`_said_to`).

        An answer of a model (IMPROVED) goes to each notifier as what is news to it
        (`_news_for`). A first explanation starts no reminder clock and replaces nothing.

        A chat channel or webhook that has not heard of an incident (`unheard`) gets only
        news that it is down; an on-call tool gets everything, so that no page stays open.
        """
        if not (event.notify or event.page_only):
            return 0
        self.sync()
        now = now or utcnow()
        event = self._with_last_time(event, now)
        inc = event.incident
        down = event.kind in DOWN_EVENTS
        told = event.incident_ids if event.kind is EventKind.BASELINE else (inc.id,)
        if event.notify and down:
            self.store.set_told(told, not_before or now)
        queued = 0
        for notifier in self.notifiers.values():
            if inc.severity.rank < notifier.min_severity.rank:
                continue
            if notifier.pages and (event.chat_only or event.kind.value not in PAGE_KINDS):
                continue
            if not notifier.pages and not event.notify:
                continue
            if not notifier.pages and not down and self.store.is_unheard(notifier.name, inc.id):
                continue
            said, due = event, not_before
            if event.kind is EventKind.IMPROVED:
                news = self._news_for(notifier, event)
                if news is None:
                    continue
                said = news
                if not news.explained:
                    self.store.set_told(told, now)
            if event.kind in LATER_EVENTS:
                said, due = self._said_to(notifier, said, now, not_before)
            title, body, priority = render(said, self.redact)
            payload = _payload(said)
            if event.kind is EventKind.BASELINE:
                payload["covers"] = list(told)  # for a sync while the summary still waits
            pages_it = notifier.pages and said.kind.value in TRIGGER_KINDS
            # An explanation must not take the place of news that still waits.
            added = said.explained and said.kind is EventKind.IMPROVED
            if notifier.coalesce and not added:
                self.store.supersede_pending(inc.id, notifier.name)
            self.store.enqueue_notification(
                incident_id=inc.id,
                ts=now,
                kind=said.kind.value,
                priority=priority,
                notifier=notifier.name,
                title=title,
                body=body,
                payload=payload,
                not_before=due,
                heard=told if said.kind in DOWN_EVENTS or pages_it else (),
            )
            queued += 1
        return queued

    def _news_for(self, notifier: Notifier, event: Event) -> Event | None:
        """An answer of a model as news for this notifier; None when it is none. "New
        diagnosis" for another cause than it was told. To one that was told no cause, the
        first explanation: not to an on-call tool, whose page has rung, and only about a
        problem it had a message of its own about, not after a summary (one answer about
        several problems is one message, and goes as any news)."""
        told = self.store.told_explanation(event.incident.id, notifier.name)
        if told is not None:
            return None if same_cause(told, event.diagnosis or {}) else event
        if notifier.pages or not event.may_explain:
            return None
        if not event.headline and not self.store.had_own_message(event.incident.id, notifier.name):
            return None
        return replace(event, explained=True)

    def _said_to(
        self, notifier: Notifier, event: Event, now: datetime, not_before: datetime | None
    ) -> tuple[Event, datetime | None]:
        """News about a problem as this notifier gets it, and what it waits for.

        "Worse: ..." and "New diagnosis: ..." are for a reader who knows of the problem. A
        notifier may not: its first message still waits for the AI, it did not work, or the
        severity was below its `min_severity`. It then gets the whole message instead, as
        for a new problem, with what is known by now."""
        inc = event.incident
        on_its_way = self._sending.get(notifier.name)
        if (
            on_its_way is not None
            and on_its_way.incident_id == inc.id
            and on_its_way.kind in TRIGGER_KINDS
        ):
            return event, None
        waiting = self.store.first_waiting(inc.id, notifier.name)
        if waiting is not None:
            if not notifier.coalesce:
                return event, None  # a webhook gets every event, this one after the first
            kind = EventKind(waiting.kind)
        else:
            down = self.store.last_word(inc.id, notifier.name)
            if down:
                return event, None
            kind = EventKind.OPENED if down is None else EventKind.REOPENED
        diagnosis, more = event.diagnosis, event.more
        if diagnosis is None:
            latest = self.store.latest_diagnosis(inc.id)
            diagnosis = latest.result if latest else None
        if waiting is not None and (not more or more.startswith(NEW)):
            more = "\n".join(filter(None, (waiting.more, more)))
        whole = replace(event, kind=kind, diagnosis=diagnosis, more=more)
        if event.kind is EventKind.IMPROVED or (waiting is None and diagnosis is not None):
            due = None  # nothing better comes
        else:
            due = waiting.due if waiting is not None else not_before
        return self._with_last_time(whole, now), due

    def _with_last_time(self, event: Event, now: datetime) -> Event:
        """With what the owner said about the last time, for the first message."""
        if event.kind not in FIRST_EVENTS:
            return event
        again = event.kind is EventKind.REOPENED
        line = message_line(self.store, self.redact, event.incident, now, again=again)
        return replace(event, before=line)

    def tell_unheard(self, now: datetime) -> None:
        """Tell the notifiers about the open problems they have not heard of: a chat channel
        or webhook gets one list, an on-call tool one page for each. Called by the sweep."""
        self.sync()
        for name, notifier in self.notifiers.items():
            incidents = self._listable(notifier, now)
            if not incidents:
                continue
            if notifier.pages:
                for incident in incidents:
                    self._page_unheard(name, incident, now)
            elif not self.store.has_open_list(name, now - LIST_AGAIN):
                title, body, priority, payload = render_open_problems(incidents, self.redact)
                self.store.enqueue_notification(
                    incident_id=None,
                    ts=now,
                    kind=OPEN_PROBLEMS,
                    priority=priority,
                    notifier=name,
                    title=title,
                    body=body,
                    payload=payload,
                )

    def _listable(self, notifier: Notifier, now: datetime) -> list[Incident]:
        return [
            i
            for i in self.store.unheard_down(notifier.name, now)
            if not i.muted and i.severity.rank >= notifier.min_severity.rank
        ]

    def remind(self, now: datetime, *, critical_only: bool = False) -> None:
        """Say the open problems again whose time has come (reminder.py), all in one
        message for each chat channel and webhook. On-call tools repeat by themselves.
        Called by the sweep. `critical_only` in quiet hours: the others stay due."""

        def at_night(c: Reminding) -> bool:
            return c.incident.severity is Severity.CRITICAL and not c.incident.ack_by

        self.sync()
        last = self.store.last_reminder_at()
        # `abs`: after the clock was set back, the old time must not hold them for long.
        if last is not None and abs(now - last) < GAP:
            return
        held = {row.incident_id for row in self.store.held_notifications(now)}
        due: list[Reminding] = []
        done: dict[int, datetime] = {}
        started = False
        for_later = set()
        for c in self.store.reminding(now):
            if critical_only and not at_night(c):
                for_later.add(c.incident.id)
                continue
            soon = [t for t in times_left(c, self.rules) if t <= now + MERGE]
            if not soon or c.incident.id in held or not self._may_remind(c, now):
                continue
            started |= min(soon) <= now
            due.append(c)
            done[c.incident.id] = max(now, *soon)
        if not started:
            return
        messages, replaced = [], []
        for name, notifier in self.notifiers.items():
            if notifier.pages:
                continue
            # A reminder that still waits is taken into this one, but not one for the morning.
            waiting = [w for w in self.store.pending_reminders(name) if for_later.isdisjoint(w[2])]
            older = [
                c
                for _, created_at, listed in waiting
                for c in self._unchanged([i for i in listed if i not in done], created_at, now)
            ]
            told = self.store.listed_since(name, now - GAP)
            names = [c for c in self._hears(notifier, due + older) if c.incident.id not in told]
            replaced += [row_id for row_id, _, _ in waiting]
            if names:
                title, body, priority, payload = self._reminder_text(names, now)
                messages.append(
                    {
                        "incident_id": None,
                        "ts": now,
                        "kind": REMINDER,
                        "priority": priority,
                        "notifier": name,
                        "title": title,
                        "body": body,
                        "payload": payload,
                    }
                )
        self.store.add_reminders(done, messages, replaced)

    def _may_remind(self, c: Reminding, now: datetime) -> bool:
        """Not while muted or going up and down, and not about a lost internet connection:
        nothing outside can be told while it lasts, and after it there is nothing to say."""
        incident = c.incident
        if incident.muted or is_outage(incident) or has_happened(incident):
            return False
        window = self.rules.flap_window_s
        return not (incident.flapping and self.store.reopen_count(incident.id, now, window))

    def _hears(self, notifier: Notifier, due: list[Reminding]) -> list[Reminding]:
        """Those a reminder may tell this notifier: never the first thing it hears."""
        waiting = self.store.waiting_news(notifier.name)
        return [
            c
            for c in due
            if c.incident.severity.rank >= notifier.min_severity.rank
            and c.incident.id not in waiting
            and not self.store.is_unheard(notifier.name, c.incident.id)
        ]

    def _reminder_text(
        self, due: list[Reminding], now: datetime
    ) -> tuple[str, str, str, dict[str, Any]]:
        cause = ""
        if len(due) == 1:
            latest = self.store.latest_diagnosis(due[0].incident.id)
            if latest and latest.result:
                cause = str(latest.result.get("probable_cause") or "")
        return render_reminder(due, now, self.redact, cause)

    def _unchanged(self, ids: list[int], queued: datetime, now: datetime) -> list[Reminding]:
        """Those of a reminder queued at `queued` that it is still true for."""
        found = []
        for c in self.store.reminding(now, ids):
            if not self._may_remind(c, now):
                continue
            if c.told_at is not None and c.told_at > queued:
                continue  # a newer message told about it
            # Acknowledged since it was queued: only the one reminder after 7 days stays.
            after = c.ack_at + ACKNOWLEDGED_AFTER if c.ack_at else None
            if c.incident.ack_by and (after is None or after > queued + MERGE):
                continue
            found.append(c)
        return found

    def _write_reminder_again(
        self, notifier: Notifier, row: OutboxRow, now: datetime
    ) -> OutboxRow | None:
        """The reminder as it is true now, just before a try. A problem that is over, or
        that a newer message told about, is left out. None when nothing is left: dropped."""
        due = self._unchanged(reminded_ids(row.payload), row.created_at, now)
        due = self._hears(notifier, due)
        if not due:
            self.store.drop_notification(row.id)
            return None
        title, body, priority, payload = self._reminder_text(due, now)
        self.store.rewrite_notification(
            row.id, kind=REMINDER, priority=priority, title=title, body=body, payload=payload
        )
        return replace(row, title=title, body=body, priority=priority, payload=payload)

    def _page_unheard(self, name: str, incident: Incident, now: datetime) -> None:
        latest = self.store.latest_diagnosis(incident.id)
        event = Event(
            EventKind.OPENED,
            incident,
            notify=False,
            page_only=True,
            diagnosis=latest.result if latest else None,
        )
        event = self._with_last_time(event, now)
        title, body, priority = render(event, self.redact)
        self.store.supersede_pending(incident.id, name)
        self.store.enqueue_notification(
            incident_id=incident.id,
            ts=now,
            kind=event.kind.value,
            priority=priority,
            notifier=name,
            title=title,
            body=body,
            payload=_payload(event),
            heard=(incident.id,),
        )

    def _write_list_again(
        self, notifier: Notifier, row: OutboxRow, now: datetime
    ) -> OutboxRow | None:
        """The list as it is true now, just before a try. None when nothing is left of it:
        the row is then dropped."""
        incidents = self._listable(notifier, now)
        if not incidents:
            self.store.drop_notification(row.id)
            self._listed.pop(notifier.name, None)
            return None
        title, body, priority, payload = render_open_problems(incidents, self.redact)
        row = replace(row, title=title, body=body, priority=priority, payload=payload)
        self._listed[notifier.name] = (row, [i.id for i in incidents])
        return row

    def held(self, now: datetime, incident_id: int | None = None) -> list[HeldRow]:
        """The alerts that nobody got yet: they wait for the AI, or for the end of quiet
        hours."""
        return self.store.held_notifications(now, incident_id, night=self.hush(now))

    def rewrite_held(
        self,
        incident_id: int,
        diagnosis: dict[str, Any] | None = None,
        *,
        send: bool,
        note: str = "",
        headline: str = "",
        brief: str = "",
    ) -> None:
        """Write the waiting alert of an incident again from the incident as it is now, with
        the diagnosis if there is one. `send` makes it due now; else it keeps waiting. Too
        late once a row is due, except in quiet hours.

        With `brief`, chat channels and webhooks get that line in place of the diagnosis;
        on-call tools get the diagnosis as always."""
        now = utcnow()
        held = self.held(now, incident_id)
        if not held:
            return
        incident = self.store.get_incident(incident_id)
        if diagnosis is None and self.hush(now):  # it can wait long after the AI answered
            latest = self.store.latest_diagnosis(incident_id)
            diagnosis = latest.result if latest else None
        for row in held:
            notifier = self.notifiers.get(row.notifier)
            short = bool(brief) and not (notifier is not None and notifier.pages)
            event = Event(
                EventKind(row.kind),
                incident,
                notify=True,
                diagnosis=None if short else diagnosis,
                note=brief if short else note,
                more=row.more,
                headline=headline,
            )
            event = self._with_last_time(event, now)
            title, body, priority = render(event, self.redact)
            self.store.rewrite_notification(
                row.id,
                kind=row.kind,
                priority=priority,
                title=title,
                body=body,
                payload=_payload(event),
                due=now if send else None,
            )
        if send:  # it says "down" now, not when it was queued
            self.store.set_told([incident_id], now)

    def drop_held(self, incident_id: int) -> None:
        """Forget the waiting alert of an incident: nobody was told yet."""
        for row in self.held(utcnow(), incident_id):
            self.store.drop_notification(row.id)

    def mute_held(self) -> None:
        """After a mute: drop the waiting alerts of muted incidents, and note that nobody was
        told, so that the alert still goes out when the mute ends and the problem is there."""
        self.sync()
        now = utcnow()
        held = self.held(now)
        for incident_id in {row.incident_id for row in held}:
            if not self.store.is_muted(incident_id, now):
                continue
            incident = self.store.get_incident(incident_id, now)
            # Saved first: a crash in between then sends the alert instead of losing it.
            self.store.set_user_state(incident_id, None)
            for row in (r for r in held if r.incident_id == incident_id):
                notifier = self.notifiers.get(row.notifier)
                if notifier is not None and notifier.pages and row.kind == "reopened":
                    # This row may have replaced an unsent resolve of the earlier page.
                    self.store.rewrite_notification(
                        row.id,
                        kind="resolved",
                        priority="low",
                        title=f"Muted: {one_line(incident.title, 200)}",
                        body="Muted in monaitoring, so no new page is raised.",
                        payload=incident.model_dump(mode="json"),
                        due=now,
                    )
                else:
                    self.store.drop_notification(row.id)

    def enqueue_message(
        self,
        *,
        kind: MessageKind,
        title: str,
        body: str,
        priority: str,
        payload: dict[str, Any],
        now: datetime | None = None,
    ) -> int:
        """A notification about no single incident (the daily digest), to every notifier
        except the on-call tools: a digest is reading material, not a page."""
        self.sync()
        now = now or utcnow()
        queued = 0
        for notifier in self.notifiers.values():
            if notifier.pages:
                continue
            self.store.enqueue_notification(
                incident_id=None,
                ts=now,
                kind=kind,
                priority=priority,
                notifier=notifier.name,
                title=title,
                body=body,
                payload=payload,
            )
            queued += 1
        return queued

    def enqueue_resolved(self, incident: Incident, actor: str, now: datetime | None = None) -> int:
        """Resolved by hand in the dashboard: close the page in the on-call tools too. Chat
        channels hear nothing (the user did it). Only when a page can be open, i.e. the
        user was last told "down"."""
        if incident.user_state is not UserState.DOWN:
            return 0
        self.sync()
        now = now or utcnow()
        queued = 0
        for notifier in self.notifiers.values():
            if not notifier.pages or incident.severity.rank < notifier.min_severity.rank:
                continue
            self.store.supersede_pending(incident.id, notifier.name)
            self.store.enqueue_notification(
                incident_id=incident.id,
                ts=now,
                kind="resolved",
                priority="low",
                notifier=notifier.name,
                title=f"Resolved: {one_line(incident.title, 200)}",
                body=f"Resolved by hand in monaitoring by {actor}.",
                payload=incident.model_dump(mode="json"),
            )
            queued += 1
        return queued

    def _state(self, name: str) -> ChannelState:
        return self._channels.setdefault(name, ChannelState(name))

    def failing(self, now: datetime) -> list[tuple[str, str, datetime, int]]:
        """The notifiers that are not working: (name, error, since, waiting messages)."""
        out = []
        for name, state in list(self._channels.items()):
            if state.since is None or not state.failing(now):
                continue
            try:
                waiting = self.store.waiting_notifications(name, now)
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
                waiting = 0  # a damaged database must not hide which channel is broken
            out.append((name, state.error, state.since, waiting))
        return out

    def note_success(self, name: str) -> None:
        """A test message got through: the channel works, whatever it did before, and what
        was given up is no problem any more."""
        release = self._state(name).succeeded()
        try:
            self.sync()
            self.store.forgive_failures(name)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # health says that saving fails; another test can end the failures
        if release:
            self._release(name, utcnow())

    def _warn(self, state: ChannelState, now: datetime, *, final: bool) -> None:
        """Tell the other channels that this one is not working, once a day. Called right
        after a failed try, never from a timer: when the network comes back, one channel
        works some minutes before the other one is tried again."""
        if state.since is None or not state.failing(now):
            return
        if self.offline() or self.hush(now):
            return  # the internet is gone, or it is night: the next failed try decides again
        others = [
            name
            for name, notifier in self.notifiers.items()
            if name != state.name and not notifier.pages and self._state(name).since is None
        ]
        if not others:
            return  # the next failed try decides again
        try:
            if self.store.has_channel_warning(state.name, now - WARN_AGAIN):
                return
            waiting = self.store.waiting_notifications(state.name, now)
            title = f"Alerts to {state.name} are not arriving"
            body = self._warning_text(state.name, state.since, state.error, waiting, final)
            for name in others:
                self.store.enqueue_notification(
                    incident_id=None,
                    ts=now,
                    kind=CHANNEL_WARNING,
                    priority="default",
                    notifier=name,
                    title=title,
                    body=body,
                    payload={"notifier": state.name, "since": state.since.isoformat()},
                )
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise  # else the next failed try queues it

    def _warning_text(
        self, name: str, since: datetime, error: str, waiting: int, final: bool
    ) -> str:
        """True also when it is read later: it says what was so when it was written."""
        local = since.astimezone()
        text = f"Nothing got through since {local:%H:%M} on {local.day} {local:%b} ({error})."
        ttl = _span(self.rules.delivery_ttl_s)
        if final:  # a webhook that cannot use an event, for example: that one is not kept
            return f"{text} The last message could not be sent and was given up."
        if waiting:
            what = "message was" if waiting == 1 else "messages were"
            text += f" {waiting} {what} waiting when this was written."
        return (
            f"{text} A message is kept for {ttl} and sent when {name} works again; after "
            "that it is given up."
        )

    async def deliver_pending(self, now: datetime | None = None) -> int:
        """Deliver everything that is due, to all channels at the same time. Returns how
        many notifications were sent."""
        clock = utcnow if now is None else lambda: now
        self.sync()
        self._drop_orphans()
        results = await asyncio.gather(
            *(self._deliver_channel(name, clock) for name in self.notifiers),
            return_exceptions=True,
        )
        sent = 0
        for result in results:
            if isinstance(result, BaseException):
                raise result
            sent += result
        return sent

    def _drop_orphans(self) -> None:
        """Cancel waiting rows of a name that no entry has. `sync` leaves none; this is for
        rows it did not know about, which would otherwise wait for ever."""
        for name in self.store.pending_notifiers():
            if name not in self.notifiers:
                self.store.cancel_pending(name, REMOVED)

    async def _deliver_channel(self, name: str, clock: Callable[[], datetime]) -> int:
        notifier = self.notifiers[name]
        state = self._state(name)
        sent = 0
        async with state.lock:
            # Each round handles the head of every incident's queue once; a row that
            # succeeds exposes the next one, a row that fails moves into the future or is
            # closed.
            for _ in range(200):
                if self._closing:
                    break
                now = clock()
                since = None
                if state.resting(now):
                    since = state.new_alerts_since(now)
                    if since is None:
                        break
                # After a failure one message is tried first, and only then the rest.
                limit = 1 if state.failures else 50
                waits = PAGES_WAIT_AT_NIGHT if notifier.pages else WAIT_AT_NIGHT
                rows = self.store.due_notifications(
                    now,
                    limit,
                    notifier=name,
                    new_since=since,
                    only_critical=waits if self.hush(now) else (),
                )
                if not rows:
                    break
                blocked = False
                for row in rows:
                    if self._closing:
                        break
                    # A long queue for a slow service is work, not a loop that stopped.
                    if self.metrics is not None:
                        self.metrics.loop_alive("outbox", name)
                    if row.id in self._unsaved:
                        retry_at = self._unsaved[row.id]
                        if retry_at is None:  # sent: only the note that it was is missing
                            blocked |= not self._record_sent(row, clock())
                            continue
                        if clock() < retry_at:
                            blocked = True
                            continue
                    if row.kind == OPEN_PROBLEMS:
                        current = self._write_list_again(notifier, row, clock())
                        if current is None:
                            continue
                        row = current
                    elif row.kind == REMINDER:
                        current = self._write_reminder_again(notifier, row, clock())
                        if current is None:
                            continue
                        row = current
                    about = row.incident_id if row.kind in TRIGGER_KINDS else None
                    if about is not None and self.gate is not None:
                        verdict = await self.gate(about)
                        if verdict == "drop":
                            self.store.drop_notification(row.id)
                            continue
                        if verdict == "wait":
                            blocked = True
                            continue
                    row = self._still_looking(notifier, row)
                    started = clock()
                    # A message that was itself refused twice goes short the third time: a
                    # firewall in front of the service may refuse words in it. Then full
                    # again. A message that was never refused always goes in full.
                    short = notifier.coalesce and self._refused.get(row.id, 0) % 3 == 2
                    self._sending[name] = row
                    try:
                        accepted = await self._send(notifier, row, short)
                    except Exception as exc:  # delivery failures must never take the loop down
                        ended = clock()
                        pause_until = None
                        error = self.redact(describe_error(exc))
                        if is_refusal(exc):
                            if status_of(exc) in TEXT_STATUSES:
                                self._count_refusal(row.id)
                            pause_until = state.failed(
                                started, ended, error, retry_after(exc), refused=True
                            )
                            blocked = True
                        elif is_channel_error(exc):
                            pause_until = state.failed(started, ended, error, retry_after(exc))
                            blocked = True
                        else:
                            state.note(started, error)
                        try:
                            self._failed(row, exc, ended, pause_until)
                            self._unsaved.pop(row.id, None)
                        except sqlite3.DatabaseError as failure:
                            if not is_storage_error(failure):
                                raise
                            later = ended + timedelta(seconds=MAX_BACKOFF_S)
                            self._unsaved[row.id] = pause_until or later
                            blocked = True
                        final = isinstance(exc, NotifierError) and exc.final
                        self._warn(state, ended, final=final)
                        if pause_until is not None:
                            break
                    else:
                        self._count(row.notifier, "sent")
                        self._refused.pop(row.id, None)
                        sent += 1
                        if row.kind == OPEN_PROBLEMS:
                            self._note_accepted(row, accepted)
                        blocked |= not self._record_sent(row, clock())
                        if state.succeeded():
                            self._release(name, clock())
                    finally:
                        self._sending.pop(name, None)
                if blocked:
                    break  # the same rows would come up again, or the channel rests
            if state.resting(clock()):
                self._expire(state, clock())
        return sent

    def _still_looking(self, notifier: Notifier, row: OutboxRow) -> OutboxRow:
        """The first message with the line that an explanation is on its way. Added at each
        try and not stored, so that it goes away with the answer or the failure. Not for
        an on-call tool: it gets nothing later."""
        if (
            notifier.pages
            or row.kind not in FIRST_EVENTS
            or row.incident_id is None
            or row.payload.get("diagnosis") is not None
            or not self.looking(row.incident_id)
        ):
            return row
        return replace(row, body=f"{row.body}\n{STILL_LOOKING}")

    async def close(self, wait_s: float) -> None:
        """For the stop of the program: no message is begun from now on, and those on their
        way get up to `wait_s` to finish and to be written down. What takes longer stays
        waiting and is sent after the next start (better twice than never)."""
        self._closing = True
        # A pass holds its channel's lock, and the only thing it waits for in there is a
        # send. So a held lock is a message on its way, and a free one has written it down.
        busy = {name: s.lock for name, s in self._channels.items() if s.lock.locked()}
        try:
            async with asyncio.timeout(wait_s):
                for lock in busy.values():
                    async with lock:
                        pass
        except TimeoutError:
            log.warning(
                "a message was still on its way via %s after %g s; it stays waiting and is "
                "sent after the next start, so it may arrive twice; there is nothing to do",
                ", ".join(sorted(name for name, lock in busy.items() if lock.locked())),
                wait_s,
            )

    def _count_refusal(self, row_id: int) -> None:
        # Rows that were replaced or expired leave their count behind, so the oldest goes.
        count = self._refused.pop(row_id, 0) + 1
        if len(self._refused) >= REFUSALS_KEPT:
            del self._refused[next(iter(self._refused))]
        self._refused[row_id] = count

    def _release(self, name: str, now: datetime) -> None:
        """The channel works: what waits for a retry does not have to wait any longer, and
        a warning about it that did not go out yet is not needed any more."""
        try:
            self.store.release_retries(name, now)
            self.store.drop_channel_warnings(name)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise  # else they go at their own time

    def _expire(self, state: ChannelState, now: datetime) -> None:
        """A resting channel tries few rows, but none may wait for ever."""
        ttl = self.rules.delivery_ttl_s
        try:
            dropped = self.store.expire_notifications(
                state.name,
                now - timedelta(seconds=ttl),
                f"not sent within {ttl} s: {state.error}",
                now,
            )
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return
        if not dropped:
            return
        log.error(
            "giving up on %s waiting notification(s) via %s: %s", dropped, state.name, state.error
        )
        for _ in range(dropped):
            self._count(state.name, "dropped")

    async def _send(self, notifier: Notifier, row: OutboxRow, short: bool) -> Message:
        """One try for one row. `short` sends the short form from the start. Returns the
        message in the form that got through."""
        message = replace(
            _message(row), public_url=self.public_url(), sender_id=self._installation()
        )
        if short:
            message = _short(message)
        else:
            message = replace(message, buttons=self._buttons(notifier, message))
        try:
            await send_within(notifier, message)
        except (ValueError, TypeError) as exc:
            # The notifier could not build a message from this row (a character its channel
            # refuses, a shape it did not expect). Waiting never fixes that, so a short plain
            # form of the alert goes out once instead of repeating.
            # The logs name the row and the error, never the title or the body.
            error = describe_error(exc)
        except Exception as exc:
            status = status_of(exc)
            if status is None or status in ADDRESS_STATUSES or not is_refusal(exc):
                raise
            if not notifier.coalesce:
                # A program gets every event in order: one that it cannot use must not hold
                # up the later ones of the incident for a day.
                raise NotifierError(describe_error(exc), status=status, final=True) from exc
            if short:
                raise
            # 400, 413, 422...: it may be a button (Telegram takes no address without a dot
            # in its name), or the text. Try without the buttons, then the short form, at once.
            forms = [("without its buttons", replace(message, buttons=()))]
            forms = forms if message.buttons else []
            for how, form in [*forms, ("in a short form", _short(message))]:
                try:
                    await send_within(notifier, form)
                except Exception as second:
                    if not is_refusal(second):
                        raise
                    continue
                log.warning(
                    "notification %s via %s was refused (%s); sent it %s",
                    row.id,
                    row.notifier,
                    self.redact(describe_error(exc)),
                    how,
                )
                return form
            raise exc from None  # the message was not the reason (a wrong chat or key)
        else:
            if short:
                log.warning(
                    "notification %s via %s was sent in a short form after refusals",
                    row.id,
                    row.notifier,
                )
            return message
        plain = replace(
            message,
            title=one_line(message.title, 200),
            body=one_line(message.body, 500),
            buttons=(),
        )
        try:
            await send_within(notifier, plain)
        except (ValueError, TypeError) as exc:
            raise NotifierError(error, final=True) from exc
        log.warning(
            "notification %s via %s failed (%s); sent a short plain form",
            row.id,
            row.notifier,
            error,
        )
        return plain

    def _buttons(self, notifier: Notifier, message: Message) -> tuple[tuple[str, str], ...]:
        """The buttons of this try. A message goes out without them rather than not at all."""
        cfg: NotifierConfig | None = getattr(notifier, "cfg", None)
        if cfg is None:
            return ()
        try:
            return message_links.buttons(
                kind=message.kind,
                incident_id=message.incident_id,
                payload=message.payload,
                cfg=cfg,
                rules=self.rules,
                base=cfg.base_url or message.public_url,
                incident=self.store.get_incident,
                sign=self.sign_link,
                now=utcnow(),
            )
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return ()

    def _installation(self) -> str:
        """The random text of this database, made at the first message."""
        if not self._sender_id_saved:
            try:
                if stored := self.store.meta(SENDER_ID):
                    self._sender_id = stored
                else:
                    self.store.set_meta(SENDER_ID, self._sender_id)
                self._sender_id_saved = True
            except sqlite3.DatabaseError as exc:
                if not is_storage_error(exc):
                    raise
        return self._sender_id

    def _note_accepted(self, row: OutboxRow, message: Message) -> None:
        """Keep the list as the service took it, which may be a shorter form, so that the
        stored row says what was sent."""
        _, listed = self._listed[row.notifier]
        accepted = replace(
            row,
            title=message.title,
            body=message.body,
            priority=message.priority,
            payload=message.payload,
        )
        self._listed[row.notifier] = (accepted, listed)

    def _record_sent(self, row: OutboxRow, now: datetime) -> bool:
        row_id = row.id
        try:
            accepted, listed = self._listed.get(row.notifier, (None, []))
            if accepted is not None and accepted.id == row_id:
                late = self._recovered_meanwhile(row.notifier, listed, now)
                self.store.mark_list_sent(accepted, now, listed, late)
                del self._listed[row.notifier]
            else:
                self.store.mark_sent(row_id, now)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            if row_id not in self._unsaved:
                log.warning("notification %s was sent, but that could not be saved", row_id)
            self._unsaved[row_id] = None
            return False
        self._unsaved.pop(row_id, None)
        return True

    def _recovered_meanwhile(
        self, name: str, listed: list[int], now: datetime
    ) -> list[dict[str, Any]]:
        """The "Recovered" messages this notifier missed: of incidents it was just told are
        open, while the others heard of their end as the list was on its way."""
        out = []
        for incident_id in listed:
            # No longer unheard: it came back since, and that was sent as usual.
            if not self.store.is_unheard(name, incident_id):
                continue
            incident = self.store.get_incident(incident_id, now)
            if incident.user_state is not UserState.RECOVERED or incident.muted:
                continue
            event = Event(
                EventKind.RECOVERED,
                incident,
                notify=True,
                outage=outage_line(self.store, incident, now),
                meanwhile=power_line(self.store, incident, now),
            )
            title, body, priority = render(event, self.redact)
            out.append(
                {
                    "incident_id": incident_id,
                    "ts": now,
                    "kind": event.kind.value,
                    "priority": priority,
                    "notifier": name,
                    "title": title,
                    "body": body,
                    "payload": _payload(event),
                }
            )
        return out

    def _failed(
        self, row: OutboxRow, exc: Exception, now: datetime, pause_until: datetime | None
    ) -> None:
        """`pause_until` is set when the whole channel rests: the row waits as long as the
        channel does, and the channel's own log line speaks for it."""
        error = self.redact(describe_error(exc))
        expired = (now - row.created_at).total_seconds() >= self.rules.delivery_ttl_s
        if (isinstance(exc, NotifierError) and exc.final) or expired:
            self._refused.pop(row.id, None)
            log.error("giving up on notification %s via %s: %s", row.id, row.notifier, error)
            self.store.mark_failed_attempt(row.id, error, None, now)
            self._count(row.notifier, "dropped")
            return
        self._count(row.notifier, "retry")
        if pause_until is None:
            delay = min(10 * 2 ** min(row.attempts + 1, 10), MAX_BACKOFF_S)
            log.warning(
                "notification %s via %s failed (%s); retry in %ss",
                row.id,
                row.notifier,
                error,
                delay,
            )
            pause_until = now + timedelta(seconds=delay)
        self.store.mark_failed_attempt(row.id, error, pause_until)

    def _count(self, notifier: str, outcome: str) -> None:
        if self.metrics is not None:
            self.metrics.deliveries.labels(notifier, outcome).inc()

    async def run_forever(self, interval_s: float = 5) -> None:
        """One loop for each channel, so that a slow one delays nobody else."""
        loops = [
            asyncio.ensure_future(self._repeat(name, interval_s))
            for name in (None, *self.notifiers)
        ]
        try:
            await asyncio.gather(*loops)
        finally:
            # None may be left over when one ends: started again, it would send twice.
            for loop in loops:
                loop.cancel()
            await asyncio.gather(*loops, return_exceptions=True)

    async def _repeat(self, name: str | None, interval_s: float) -> None:
        """The loop of one channel; without a name, of the rows that have no channel."""
        while True:
            try:
                self.sync()
                if name is None:
                    self._drop_orphans()
                else:
                    await self._deliver_channel(name, utcnow)
                if self.metrics is not None:
                    self.metrics.loop_done("outbox", name or "")
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # Once for one problem, not every few seconds.
                if self.metrics is None or self.metrics.loop_failed("outbox", exc, name or ""):
                    log.exception("outbox pass failed (%s)", name or "unconfigured notifiers")
            await asyncio.sleep(interval_s)


def _short(message: Message) -> Message:
    """The form for a service that refuses the full one: the title and a fixed sentence. The
    payload loses what tools would put into their own fields (diagnosis, affected)."""
    keep = ("severity", "opened_at")
    return replace(
        message,
        title=one_line(message.title, 200),
        body=SHORT_BODY,
        buttons=(),  # they may be why it was refused
        payload={k: v for k, v in message.payload.items() if k in keep},
    )


def _span(seconds: int) -> str:
    for size, unit in ((3600, "hour"), (60, "minute")):
        if seconds % size == 0 and seconds:
            n = seconds // size
            return f"{n} {unit}{'' if n == 1 else 's'}"
    return f"{seconds} seconds"


def _message(row: OutboxRow) -> Message:
    return Message(
        kind=row.kind,
        # Rows written before titles were cleaned can carry line breaks; whatever the row
        # holds, every channel must see one clean line.
        title=one_line(row.title, 250),
        body=row.body,
        priority=row.priority,
        incident_id=row.incident_id or 0,
        payload=row.payload,
        outbox_id=row.id,
    )
