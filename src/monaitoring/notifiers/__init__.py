"""Notifier plugins and the outbox that delivers to them.

Events are written to the store first (one row per notifier) and delivered by a worker, so
a slow or down ntfy never blocks a detector or an HTTP handler, and an alert is retried
instead of lost.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx

from ..config import NotifierConfig, NotifyRules
from ..engine import Event, EventKind
from ..models import Incident, Severity, UserState, one_line, utcnow
from ..settle import describe as describe_host_event
from ..store import OutboxRow, Store, is_storage_error
from .base import (
    PAGE_KINDS,
    PERMANENT_STATUSES,
    RETRYABLE_CLIENT_STATUSES,
    Message,
    Notifier,
    NotifierError,
    click_url,
    parse_retry_after,
)
from .chat import (
    DiscordNotifier,
    MatrixNotifier,
    PushoverNotifier,
    SlackNotifier,
    TeamsNotifier,
    TelegramNotifier,
)
from .oncall import (
    IncidentIoNotifier,
    JsmNotifier,
    PagerDutyNotifier,
    SplunkOnCallNotifier,
)
from .smtp import EmailNotifier

if TYPE_CHECKING:
    from ..metrics import Metrics

__all__ = [
    "Message",
    "Notifier",
    "NotifierError",
    "Outbox",
    "build_notifiers",
    "click_url",
    "describe_error",
    "is_permanent",
    "render",
]

log = logging.getLogger(__name__)

NTFY_PRIORITY = {"urgent": 5, "default": 3, "low": 2}
GOTIFY_PRIORITY = {"urgent": 8, "default": 5, "low": 2}
BASELINE_LISTED = 20  # units named in the start-up summary; the rest are counted


def render(event: Event) -> tuple[str, str, str]:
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
            if event.settle is not None:
                summary = (
                    f"{n} problem{'s' if n != 1 else ''} still failing after the "
                    f"{describe_host_event(event.settle)}"
                )
                body = (
                    f"{shown}. Notifications were held while the host settled; problems that "
                    "recovered in that time are not listed. Each is tracked as its own incident."
                )
                return summary, body, "default"
            summary = (
                f"{n} unit{'s were' if n != 1 else ' was'} already failed when monaitoring started"
            )
            body = (
                f"{shown}. Each is tracked as its own incident. Units that are known to be "
                "broken can be listed in detectors.systemd.ignore_units."
            )
            return summary, body, "default"
        case EventKind.RECOVERED:
            since = inc.recovered_at - inc.down_since if inc.recovered_at else None
            mins = max(1, round(since.total_seconds() / 60)) if since else 1
            return f"Recovered: {title}", f"Recovered after {mins} min", "low"
        case EventKind.ESCALATED:
            return (
                f"Worse: {title}",
                f"Severity now {inc.severity}. Affected: {affected}",
                urgent,
            )
        case EventKind.REOPENED:
            if event.diagnosis:
                return f"Down again: {title}", _diagnosis_body(event, affected), urgent
            return f"Down again: {title}", f"{inc.severity} · affected: {affected}", urgent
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
            return f"New diagnosis: {title}", _diagnosis_body(event, affected), "default"
        case _:
            if event.diagnosis:
                return title, _diagnosis_body(event, affected), urgent
            return title, f"{inc.severity} · affected: {affected}", urgent


def _diagnosis_body(event: Event, affected: str) -> str:
    d = event.diagnosis or {}
    lines = [str(d.get("summary") or event.incident.title)]
    if d.get("probable_cause"):
        lines.append(f"Cause: {d['probable_cause']}")
    fixes = d.get("suggested_fix") or []
    if fixes:
        lines.append(f"Fix: {fixes[0]}")
    conf = d.get("confidence")
    tail = f"{event.incident.severity} · affected: {affected}"
    if isinstance(conf, int | float):
        tail += f" · confidence {conf:.2f}"
    lines.append(tail)
    return "\n".join(lines)[:1500]


def _endpoint(cfg: NotifierConfig) -> str:
    url = cfg.secret_url()
    if url is None:
        raise NotifierError("url_file could not be read")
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
            "message": message.body,
            "priority": NTFY_PRIORITY.get(message.priority, 3),
            "tags": [_TAGS.get(message.kind, "rotating_light")],
        }
        click = click_url(self.base_url, message)
        if click:
            body["click"] = click
        token = self.cfg.secret_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        resp = await self.client.post(server + "/", json=body, headers=headers)
        resp.raise_for_status()


_TAGS = {"recovered": "white_check_mark", "digest": "newspaper", "test": "bell"}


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
            "message": message.body,
            "priority": GOTIFY_PRIORITY.get(message.priority, 5),
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["extras"] = {"client::notification": {"click": {"url": click}}}
        resp = await self.client.post(
            url, json=body, headers={"X-Gotify-Key": self.cfg.secret_token() or ""}
        )
        resp.raise_for_status()


class AppriseError(Exception):
    """Apprise reported that no service took the message (it gives no detail)."""

    def __init__(self, message: str, *, permanent: bool = False) -> None:
        super().__init__(message)
        self.permanent = permanent


class AppriseNotifier:
    """Apprise (Telegram, Discord, Slack, Matrix, email, ...): `pip install
    monaitoring[apprise]`. Its URLs hold credentials, so they are never logged."""

    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg

    async def send(self, message: Message) -> None:
        try:
            apprise: Any = importlib.import_module("apprise")
        except ImportError:
            raise AppriseError(
                "apprise is not installed: monaitoring[apprise]", permanent=True
            ) from None
        obj = apprise.Apprise()
        for url in self.cfg.urls:
            obj.add(url)
        body = message.body
        click = click_url(self.cfg.base_url, message)
        if click:
            body += f"\n{click}"
        ok = await obj.async_notify(body=body, title=message.title)
        if not ok:
            raise AppriseError("delivery failed")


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
            "event": message.kind,
            "title": message.title,
            "body": message.body,
            "priority": message.priority,
            "incident": message.payload,
        }
        resp = await self.client.post(_endpoint(self.cfg), json=payload)
        resp.raise_for_status()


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
    for i, cfg in enumerate(cfgs):
        name = f"{cfg.type}:{i}"
        notifier: Notifier
        if cfg.type == "apprise":
            notifier = AppriseNotifier(name, cfg)
        elif cfg.type == "email":
            notifier = EmailNotifier(name, cfg)
        else:
            notifier = _HTTP_NOTIFIERS[cfg.type](name, cfg, client)
        out.append(notifier)
    return out


MAX_BACKOFF_S = 900


def describe_error(exc: BaseException) -> str:
    """A short error that is safe to store, log and serve: never the URL, which can hold a
    secret (a webhook token, a private ntfy topic). httpx puts the full URL in its messages;
    NotifierError messages are built from constants and scrubbed service replies."""
    if isinstance(exc, NotifierError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__


def retry_after(exc: BaseException) -> float | None:
    """How long the service asked us to wait (HTTP 429 / 503 Retry-After), if it said."""
    if isinstance(exc, NotifierError):
        return exc.retry_after
    if isinstance(exc, httpx.HTTPStatusError):
        return parse_retry_after(exc.response.headers.get("Retry-After"))
    return None


def is_permanent(exc: BaseException) -> bool:
    """A client error (bad URL, bad credentials) will not fix itself by retrying."""
    if getattr(exc, "permanent", False):
        return True
    return (
        isinstance(exc, httpx.HTTPStatusError)
        and exc.response.status_code in PERMANENT_STATUSES
        and exc.response.status_code not in RETRYABLE_CLIENT_STATUSES
    )


class Outbox:
    def __init__(self, store: Store, notifiers: list[Notifier], rules: NotifyRules) -> None:
        self.store = store
        self.notifiers = {n.name: n for n in notifiers}
        self.rules = rules
        self.metrics: Metrics | None = None
        # Set by the monitor. Error texts are stored and shown, so they are cleaned too.
        self.redact: Callable[[str], str] = str
        # Results of send attempts that the database did not take, by row id: None for sent,
        # else when to try again. Without this a full disk repeats a push every few seconds.
        self._unsaved: dict[int, datetime | None] = {}

    def enqueue(self, event: Event, now: datetime | None = None) -> int:
        """Queue one notification per notifier whose severity filter accepts the incident.

        On-call tools only get the kinds that trigger or resolve a page: never the start-up
        summary (one message for many incidents), and never the digest (`enqueue_message`).
        """
        if not (event.notify or event.page_only):
            return 0
        now = now or utcnow()
        title, body, priority = render(event)
        inc = event.incident
        queued = 0
        for notifier in self.notifiers.values():
            if inc.severity.rank < notifier.min_severity.rank:
                continue
            if notifier.pages and event.kind.value not in PAGE_KINDS:
                continue
            if not notifier.pages and not event.notify:
                continue
            if notifier.coalesce:
                self.store.supersede_pending(inc.id, notifier.name)
            self.store.enqueue_notification(
                incident_id=inc.id,
                ts=now,
                kind=event.kind.value,
                priority=priority,
                notifier=notifier.name,
                title=title,
                body=body,
                payload=inc.model_dump(mode="json") | {"diagnosis": event.diagnosis},
            )
            queued += 1
        return queued

    def enqueue_message(
        self,
        *,
        kind: str,
        title: str,
        body: str,
        priority: str,
        payload: dict[str, Any],
        now: datetime | None = None,
    ) -> int:
        """A notification about no single incident (the daily digest), to every notifier
        except the on-call tools: a digest is reading material, not a page."""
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

    async def deliver_pending(self, now: datetime | None = None) -> int:
        """Deliver everything that is due. Returns how many notifications were sent."""
        now = now or utcnow()
        sent = 0
        # Each round handles the head of every (notifier, incident) queue once; a row that
        # succeeds exposes the next one, a row that fails moves into the future or is closed.
        for _ in range(200):
            rows = self.store.due_notifications(now)
            if not rows:
                break
            blocked = False
            for row in rows:
                notifier = self.notifiers.get(row.notifier)
                if notifier is None:
                    self.store.mark_failed_attempt(row.id, "notifier no longer configured", None)
                    continue
                if row.id in self._unsaved:
                    retry_at = self._unsaved[row.id]
                    if retry_at is None:  # sent: only the note that it was is missing
                        blocked |= not self._record_sent(row.id, now)
                        continue
                    if now < retry_at:
                        blocked = True
                        continue
                try:
                    await self._send(notifier, row)
                except Exception as exc:  # delivery failures must never take the loop down
                    try:
                        self._failed(row, exc, now)
                        self._unsaved.pop(row.id, None)
                    except sqlite3.DatabaseError as failure:
                        if not is_storage_error(failure):
                            raise
                        self._unsaved[row.id] = now + timedelta(seconds=MAX_BACKOFF_S)
                        blocked = True
                else:
                    self._count(row.notifier, "sent")
                    sent += 1
                    blocked |= not self._record_sent(row.id, now)
            if blocked:
                break  # the same rows would come up again
        return sent

    async def _send(self, notifier: Notifier, row: OutboxRow) -> None:
        message = _message(row)
        try:
            await notifier.send(message)
            return
        except (ValueError, TypeError) as exc:
            # The notifier could not build a message from this row (a character its channel
            # refuses, a shape it did not expect). Waiting never fixes that, so a short plain
            # form of the alert goes out once instead of repeating.
            # The logs name the row and the error, never the title or the body.
            error = describe_error(exc)
        plain = replace(
            message, title=one_line(message.title, 200), body=one_line(message.body, 500)
        )
        try:
            await notifier.send(plain)
        except (ValueError, TypeError) as exc:
            raise NotifierError(error, permanent=True) from exc
        log.warning(
            "notification %s via %s failed (%s); sent a short plain form",
            row.id,
            row.notifier,
            error,
        )

    def _record_sent(self, row_id: int, now: datetime) -> bool:
        try:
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

    def _failed(self, row: OutboxRow, exc: Exception, now: datetime) -> None:
        error = self.redact(describe_error(exc))
        expired = (now - row.created_at).total_seconds() >= self.rules.delivery_ttl_s
        if is_permanent(exc) or expired:
            log.error("giving up on notification %s via %s: %s", row.id, row.notifier, error)
            self.store.mark_failed_attempt(row.id, error, None)
            self._count(row.notifier, "dropped")
            return
        self._count(row.notifier, "retry")
        delay = min(10 * 2 ** (row.attempts + 1), MAX_BACKOFF_S)
        asked = retry_after(exc)
        if asked is not None:
            # Honour a longer Retry-After (rate limits), still within the backoff cap.
            delay = min(max(delay, int(asked) + 1), MAX_BACKOFF_S)
        log.warning(
            "notification %s via %s failed (%s); retry in %ss", row.id, row.notifier, error, delay
        )
        self.store.mark_failed_attempt(row.id, error, now + timedelta(seconds=delay))

    def _count(self, notifier: str, outcome: str) -> None:
        if self.metrics is not None:
            self.metrics.deliveries.labels(notifier, outcome).inc()

    async def run_forever(self, interval_s: float = 5) -> None:
        while True:
            try:
                await self.deliver_pending()
                if self.metrics is not None:
                    self.metrics.loop_done("outbox")
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("outbox pass failed")
            await asyncio.sleep(interval_s)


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
