"""Notifier plugins and the outbox that delivers to them.

Events are written to the store first (one row per notifier) and delivered by a worker, so
a slow or down ntfy never blocks a detector or an HTTP handler, and an alert is retried
instead of lost.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol

import httpx

from ..config import NotifierConfig, NotifyRules
from ..engine import Event, EventKind
from ..models import Severity, utcnow
from ..store import OutboxRow, Store

if TYPE_CHECKING:
    from ..metrics import Metrics

log = logging.getLogger(__name__)

NTFY_PRIORITY = {"urgent": 5, "default": 3, "low": 2}
GOTIFY_PRIORITY = {"urgent": 8, "default": 5, "low": 2}
BASELINE_LISTED = 20  # units named in the start-up summary; the rest are counted


@dataclass(frozen=True)
class Message:
    kind: str
    title: str
    body: str
    priority: str
    incident_id: int
    payload: dict[str, Any]


class Notifier(Protocol):
    name: str
    min_severity: Severity
    # True for human-facing channels: only the latest state of an incident is worth sending.
    # False for machine consumers, which get every event, in order.
    coalesce: bool

    async def send(self, message: Message) -> None: ...


def render(event: Event) -> tuple[str, str, str]:
    """Return (title, body, priority) for an event."""
    inc = event.incident
    affected = ", ".join(inc.affected) or "?"
    urgent = "urgent" if inc.severity is Severity.CRITICAL else "default"
    match event.kind:
        case EventKind.BASELINE:
            n = len(event.subjects)
            shown = ", ".join(event.subjects[:BASELINE_LISTED])
            if n > BASELINE_LISTED:
                shown += f" and {n - BASELINE_LISTED} more"
            title = (
                f"{n} unit{'s were' if n != 1 else ' was'} already failed when monaitoring started"
            )
            body = (
                f"{shown}. Each is tracked as its own incident. Units that are known to be "
                "broken can be listed in detectors.systemd.ignore_units."
            )
            return title, body, "default"
        case EventKind.RECOVERED:
            since = inc.recovered_at - inc.down_since if inc.recovered_at else None
            mins = max(1, round(since.total_seconds() / 60)) if since else 1
            return f"Recovered: {inc.title}", f"Recovered after {mins} min", "low"
        case EventKind.ESCALATED:
            return (
                f"Worse: {inc.title}",
                f"Severity now {inc.severity}. Affected: {affected}",
                urgent,
            )
        case EventKind.REOPENED:
            if event.diagnosis:
                return f"Down again: {inc.title}", _diagnosis_body(event, affected), urgent
            return f"Down again: {inc.title}", f"{inc.severity} · affected: {affected}", urgent
        case EventKind.FLAPPING:
            body = (
                "Failing and recovering repeatedly. Further changes are folded into this "
                "incident and stay silent until it is stable."
            )
            return f"Flapping: {inc.title}", body, "default"
        case EventKind.IMPROVED:
            return f"New diagnosis: {inc.title}", _diagnosis_body(event, affected), "default"
        case _:
            if event.diagnosis:
                return inc.title, _diagnosis_body(event, affected), urgent
            return inc.title, f"{inc.severity} · affected: {affected}", urgent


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


def click_url(base_url: str | None, message: Message) -> str | None:
    """Where tapping the notification goes: the incident, or the digest page."""
    if not base_url:
        return None
    base = base_url.rstrip("/")
    if message.kind == "digest":
        return f"{base}/digest"
    if message.incident_id:
        return f"{base}/incidents/{message.incident_id}"
    return base


class NtfyNotifier:
    """Publishes as JSON so titles and messages are UTF-8 safe."""

    coalesce = True

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.base_url = cfg.base_url
        self.cfg = cfg
        self.client = client
        url = str(cfg.url).rstrip("/")
        self.server, _, self.topic = url.rpartition("/")

    async def send(self, message: Message) -> None:
        body: dict[str, Any] = {
            "topic": self.topic,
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
        resp = await self.client.post(self.server + "/", json=body, headers=headers)
        resp.raise_for_status()


_TAGS = {"recovered": "white_check_mark", "digest": "newspaper", "test": "bell"}


class GotifyNotifier:
    """Gotify: POST /message with the application token in a header (not the URL)."""

    coalesce = True

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.client = client
        self.url = str(cfg.url).rstrip("/") + "/message"

    async def send(self, message: Message) -> None:
        body: dict[str, Any] = {
            "title": message.title,
            "message": message.body,
            "priority": GOTIFY_PRIORITY.get(message.priority, 5),
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["extras"] = {"client::notification": {"click": {"url": click}}}
        resp = await self.client.post(
            self.url, json=body, headers={"X-Gotify-Key": self.cfg.secret_token() or ""}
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

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.url = str(cfg.url)
        self.client = client

    async def send(self, message: Message) -> None:
        payload = {
            "event": message.kind,
            "title": message.title,
            "body": message.body,
            "priority": message.priority,
            "incident": message.payload,
        }
        resp = await self.client.post(self.url, json=payload)
        resp.raise_for_status()


def silence_http_request_logs() -> None:
    """httpx logs every request URL at INFO, and webhook and ntfy URLs are secrets."""
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)


def build_notifiers(cfgs: list[NotifierConfig], client: httpx.AsyncClient) -> list[Notifier]:
    silence_http_request_logs()
    out: list[Notifier] = []
    for i, cfg in enumerate(cfgs):
        name = f"{cfg.type}:{i}"
        notifier: Notifier
        if cfg.type == "ntfy":
            notifier = NtfyNotifier(name, cfg, client)
        elif cfg.type == "gotify":
            notifier = GotifyNotifier(name, cfg, client)
        elif cfg.type == "apprise":
            notifier = AppriseNotifier(name, cfg)
        else:
            notifier = WebhookNotifier(name, cfg, client)
        out.append(notifier)
    return out


PERMANENT_STATUSES = range(400, 500)
RETRYABLE_CLIENT_STATUSES = {408, 425, 429}
MAX_BACKOFF_S = 900


def describe_error(exc: BaseException) -> str:
    """A short error that is safe to store, log and serve: never the URL, which can hold a
    secret (a webhook token, a private ntfy topic). httpx puts the full URL in its messages."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code}"
    return type(exc).__name__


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

    def enqueue(self, event: Event, now: datetime | None = None) -> int:
        """Queue one notification per notifier whose severity filter accepts the incident."""
        if not event.notify:
            return 0
        now = now or utcnow()
        title, body, priority = render(event)
        inc = event.incident
        queued = 0
        for notifier in self.notifiers.values():
            if inc.severity.rank < notifier.min_severity.rank:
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
        """A notification about no single incident (the daily digest), to every notifier."""
        now = now or utcnow()
        for notifier in self.notifiers.values():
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
        return len(self.notifiers)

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
            for row in rows:
                notifier = self.notifiers.get(row.notifier)
                if notifier is None:
                    self.store.mark_failed_attempt(row.id, "notifier no longer configured", None)
                    continue
                try:
                    await notifier.send(_message(row))
                except Exception as exc:  # delivery failures must never take the loop down
                    self._failed(row, exc, now)
                else:
                    self.store.mark_sent(row.id, now)
                    self._count(row.notifier, "sent")
                    sent += 1
        return sent

    def _failed(self, row: OutboxRow, exc: Exception, now: datetime) -> None:
        error = describe_error(exc)
        expired = (now - row.created_at).total_seconds() >= self.rules.delivery_ttl_s
        if is_permanent(exc) or expired:
            log.error("giving up on notification %s via %s: %s", row.id, row.notifier, error)
            self.store.mark_failed_attempt(row.id, error, None)
            self._count(row.notifier, "dropped")
            return
        self._count(row.notifier, "retry")
        delay = min(10 * 2 ** (row.attempts + 1), MAX_BACKOFF_S)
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
        title=row.title,
        body=row.body,
        priority=row.priority,
        incident_id=row.incident_id or 0,
        payload=row.payload,
    )
