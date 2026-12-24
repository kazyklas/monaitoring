"""On-call and incident-management tools: PagerDuty, incident.io, Jira Service Management
(Opsgenie's successor) and Splunk On-Call.

Each monaitoring incident becomes one alert, keyed by `incident_key()`: opened, reopened,
escalated, flapping and a new diagnosis (re)trigger it; the recovery (or a resolve by hand,
or a recovery while muted) resolves it. Sending the same trigger twice is harmless in all
four tools, so outbox retries are safe. The digest and the start-up summary never page.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..config import NotifierConfig
from ..models import Severity
from .base import (
    Message,
    NotifierError,
    affected,
    check_response,
    click_url,
    host_name,
    incident_key,
    json_or_empty,
    page_action,
    safe_detail,
    severity_of,
    truncate,
)

PAGERDUTY_URL = "https://events.pagerduty.com/v2/enqueue"
JSM_URL = "https://api.atlassian.com/jsm/ops/integration"

PAGERDUTY_SEVERITY = {
    Severity.CRITICAL: "critical",
    Severity.MAJOR: "error",
    Severity.MINOR: "warning",
    Severity.INFO: "info",
}
# `info` only reaches an on-call tool whose `min_severity` asks for it.
JSM_PRIORITY = {
    Severity.CRITICAL: "P1",
    Severity.MAJOR: "P2",
    Severity.MINOR: "P3",
    Severity.INFO: "P5",
}
SPLUNK_TYPE = {
    Severity.CRITICAL: "CRITICAL",
    Severity.MAJOR: "CRITICAL",
    Severity.MINOR: "WARNING",
    Severity.INFO: "WARNING",  # Splunk's own INFO opens no incident
}


class _OnCall:
    """Common state: config, client, source name, and the trigger/resolve dispatch."""

    coalesce = True  # only the latest state matters: a pending trigger can be superseded
    pages = True

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.client = client
        self.source = cfg.source or host_name()

    async def send(self, message: Message) -> None:
        action = page_action(message.kind)
        if action is None:
            return  # not for paging tools; the outbox does not queue these anyway
        if action == "test":
            # A test opens a low-priority alert and resolves it at once, so the whole path
            # (key, routing, resolve) is exercised without leaving a page open.
            key = incident_key(message, self.source)
            await self.trigger(message, key)
            await self.resolve(message, key)
            return
        key = incident_key(message, self.source)
        if action == "trigger":
            await self.trigger(message, key)
        else:
            await self.resolve(message, key)

    async def trigger(self, message: Message, key: str) -> None:
        raise NotImplementedError

    async def resolve(self, message: Message, key: str) -> None:
        raise NotImplementedError

    def details(self, message: Message) -> dict[str, Any]:
        sev = severity_of(message)
        out: dict[str, Any] = {
            "host": self.source,
            "event": message.kind,
            "severity": sev.value if sev else "info",
            "affected": affected(message),
        }
        if message.incident_id:
            out["incident_id"] = message.incident_id
        diagnosis = message.payload.get("diagnosis")
        if isinstance(diagnosis, dict):
            for field in ("summary", "probable_cause"):
                if diagnosis.get(field):
                    out[field] = str(diagnosis[field])[:1000]
        return out

    def endpoint(self, default: str | None = None) -> str:
        url = self.cfg.secret_url() or default
        if url is None:
            raise NotifierError("url_file could not be read", channel=True)
        return url

    def token(self) -> str:
        token = self.cfg.secret_token()
        if not token:
            raise NotifierError("token_file could not be read", channel=True)
        return token


class PagerDutyNotifier(_OnCall):
    """PagerDuty Events API v2: one alert per incident, `dedup_key` ties trigger to resolve.

    The routing key travels in the body, never in the URL.
    """

    async def _post(self, body: dict[str, Any]) -> None:
        resp = await self.client.post(
            self.endpoint(PAGERDUTY_URL), json=body, timeout=self.cfg.timeout_s
        )
        data = json_or_empty(resp)
        errors = data.get("errors")
        detail = safe_detail(
            "; ".join(map(str, errors)) if isinstance(errors, list) else data.get("message"),
            self.cfg.secrets(),
        )
        check_response(resp, detail=detail)

    async def trigger(self, message: Message, key: str) -> None:
        sev = severity_of(message)
        body: dict[str, Any] = {
            "routing_key": self.token(),
            "event_action": "trigger",
            "dedup_key": key,
            "payload": {
                "summary": truncate(message.title, 1024),
                "source": self.source,
                "severity": PAGERDUTY_SEVERITY[sev] if sev else "info",
                "group": "monaitoring",
                "class": message.kind,
                "custom_details": self.details(message) | {"body": message.body},
            },
            "client": "monaitoring",
        }
        component = ", ".join(affected(message))[:255]
        if component:
            body["payload"]["component"] = component
        click = click_url(self.cfg.base_url, message)
        if click:
            body["client_url"] = click
            body["links"] = [{"href": click, "text": "Incident in monaitoring"}]
        await self._post(body)

    async def resolve(self, message: Message, key: str) -> None:
        await self._post({"routing_key": self.token(), "event_action": "resolve", "dedup_key": key})


class IncidentIoNotifier(_OnCall):
    """incident.io HTTP alert source: POST firing / resolved with a `deduplication_key`.

    `url` is the alert source URL (https://api.incident.io/v2/alert_events/http/<id>); the
    secret token goes in the Authorization header.
    """

    async def _post(self, body: dict[str, Any]) -> None:
        resp = await self.client.post(
            self.endpoint(),
            json=body,
            headers={"Authorization": f"Bearer {self.token()}"},
            timeout=self.cfg.timeout_s,
        )
        data = json_or_empty(resp)
        check_response(resp, detail=safe_detail(data.get("message"), self.cfg.secrets()))

    def _body(self, message: Message, key: str, status: str) -> dict[str, Any]:
        body: dict[str, Any] = {
            "title": truncate(message.title, 500),
            "description": message.body,
            "status": status,
            "deduplication_key": key,
            "metadata": self.details(message),
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["source_url"] = click
        return body

    async def trigger(self, message: Message, key: str) -> None:
        await self._post(self._body(message, key, "firing"))

    async def resolve(self, message: Message, key: str) -> None:
        await self._post(self._body(message, key, "resolved"))


class JsmNotifier(_OnCall):
    """Jira Service Management Operations alerts (the successor of Opsgenie): create with an
    `alias`, close by that alias. JSM de-duplicates open alerts with the same alias.

    `url` defaults to Atlassian's API; until Opsgenie's end of support (5 April 2027) it can
    point at https://api.opsgenie.com (or api.eu.opsgenie.com), whose alert API is the same.
    """

    def _base(self) -> str:
        return self.endpoint(JSM_URL).rstrip("/")

    async def _post(self, url: str, body: dict[str, Any], params: dict[str, str]) -> None:
        resp = await self.client.post(
            url,
            json=body,
            params=params,
            headers={"Authorization": f"GenieKey {self.token()}"},
            timeout=self.cfg.timeout_s,
        )
        data = json_or_empty(resp)
        check_response(resp, detail=safe_detail(data.get("message"), self.cfg.secrets()))

    async def trigger(self, message: Message, key: str) -> None:
        sev = severity_of(message)
        # JSM alert details are a flat string map.
        details = {
            k: (", ".join(v) if isinstance(v, list) else str(v))[:500]
            for k, v in self.details(message).items()
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            details["url"] = click
        body = {
            "message": truncate(message.title, 130),
            "alias": key[:512],
            "description": truncate(message.body, 15000),
            "priority": JSM_PRIORITY[sev] if sev else "P5",
            "source": self.source[:100],
            "entity": ", ".join(affected(message))[:512] or self.source,
            "tags": ["monaitoring"],
            "details": details,
        }
        await self._post(f"{self._base()}/v2/alerts", body, {})

    async def resolve(self, message: Message, key: str) -> None:
        url = f"{self._base()}/v2/alerts/{quote(key[:512], safe='')}/close"
        body = {"source": self.source[:100], "note": "Recovered (monaitoring)"}
        await self._post(url, body, {"identifierType": "alias"})


class SplunkOnCallNotifier(_OnCall):
    """Splunk On-Call (formerly VictorOps) REST endpoint integration: CRITICAL / WARNING
    open an incident, RECOVERY with the same `entity_id` resolves it. The endpoint URL holds
    the API key and the routing key, so it is a secret (`url_file`)."""

    async def _post(self, body: dict[str, Any]) -> None:
        resp = await self.client.post(self.endpoint(), json=body, timeout=self.cfg.timeout_s)
        data = json_or_empty(resp)
        detail = safe_detail(data.get("message"), self.cfg.secrets())
        check_response(resp, detail=detail)
        if data.get("result") == "failure":
            raise NotifierError(f"rejected: {detail}" if detail else "rejected", refused=True)

    async def trigger(self, message: Message, key: str) -> None:
        sev = severity_of(message)
        body = {
            # A test only adds a timeline entry (INFO), so it never pages anyone.
            "message_type": SPLUNK_TYPE[sev] if sev else "INFO",
            "entity_id": key[:512],
            "entity_display_name": truncate(message.title, 1024),
            "state_message": truncate(message.body, 20000),
            "monitoring_tool": "monaitoring",
            "host_name": self.source,
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["alert_url"] = click
        await self._post(body)

    async def resolve(self, message: Message, key: str) -> None:
        body = {
            "message_type": "RECOVERY",
            "entity_id": key[:512],
            "entity_display_name": truncate(message.title, 1024),
            "state_message": truncate(message.body, 20000),
            "monitoring_tool": "monaitoring",
            "host_name": self.source,
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            body["alert_url"] = click
        await self._post(body)
