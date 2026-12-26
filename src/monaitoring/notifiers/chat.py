"""Chat and push channels with native formatting: Slack, Discord, Microsoft Teams, Telegram,
Pushover and Matrix. They get the rendered messages (title, body, link to the dashboard),
the digest included. Apprise still covers the long tail of other services.
"""

from __future__ import annotations

import hashlib
import html
import secrets
from typing import Any
from urllib.parse import quote

import httpx

from ..config import NotifierConfig
from ..models import Severity
from .base import (
    Message,
    NotifierError,
    button_lines,
    check_response,
    click_url,
    cut_body,
    escape_markup,
    host_name,
    json_or_empty,
    pull_request_of,
    safe_detail,
    severity_of,
    truncate,
    truncate_escaped,
)

TELEGRAM_API = "https://api.telegram.org"
PUSHOVER_API = "https://api.pushover.net/1/messages.json"
PUSHOVER_PRIORITY = {"urgent": 1, "default": 0, "low": -1}

# Discord embed colours (decimal RGB); Slack and Teams take names or their own styles.
_RED, _ORANGE, _YELLOW, _GREEN, _BLUE = 0xD93025, 0xE8710A, 0xF9AB00, 0x1E8E3E, 0x1A73E8


def _colour(message: Message) -> int:
    if message.kind in ("recovered", "resolved"):
        return _GREEN
    if message.kind in ("digest", "test", "baseline"):
        return _BLUE
    sev = severity_of(message)
    if sev is Severity.CRITICAL:
        return _RED
    if sev is Severity.INFO:
        return _BLUE
    return _ORANGE if sev is Severity.MAJOR else _YELLOW


def _context(message: Message, host: str) -> str:
    sev = severity_of(message)
    return f"{host} · {sev.value}" if sev else host


class _Chat:
    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.client = client
        self.host = cfg.source or host_name()

    def url(self) -> str:
        url = self.cfg.secret_url()
        if url is None:
            raise NotifierError("url_file could not be read", channel=True)
        return url

    def token(self) -> str:
        token = self.cfg.secret_token()
        if not token:
            raise NotifierError("token_file could not be read", channel=True)
        return token


class SlackNotifier(_Chat):
    """Slack incoming webhook with Block Kit. The webhook URL is the credential."""

    def _footer(self, message: Message) -> str:
        """The context line, with the links. Links, not buttons: a button makes Slack ask a
        server, and there is none."""
        links = [f"<{escape_markup(url)}|{label}>" for label, url in message.buttons]
        return " · ".join([escape_markup(_context(message, self.host)), *links])

    async def send(self, message: Message) -> None:
        blocks: list[dict[str, Any]] = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": truncate(message.title, 150)},
            },
            {
                "type": "section",
                # Cut the plain text before it is escaped: a cut inside `&lt;` would show
                # up as a broken entity in the message.
                "text": {
                    "type": "mrkdwn",
                    "text": cut_body(message.body, 3000, truncate_escaped, escape_markup),
                },
            },
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": self._footer(message)}],
            },
        ]
        click = click_url(self.cfg.base_url, message)
        if click:
            blocks.append(
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": {"type": "plain_text", "text": "Open in monaitoring"},
                            "url": click,
                        }
                    ],
                }
            )
        body = {
            "text": truncate(f"{message.title}: {message.body}", 3000),
            "blocks": blocks,
            # Else Slack opens every address in the text at once, also one from a log line.
            "unfurl_links": False,
            "unfurl_media": False,
        }
        resp = await self.client.post(self.url(), json=body, timeout=self.cfg.timeout_s)
        # Slack answers errors in plain text: invalid_payload, channel_not_found, no_service.
        check_response(resp, detail=safe_detail(resp.text, self.cfg.secrets(), 60))


def _described(message: Message) -> str:
    """The body of a Discord embed. The text is cut to leave room for the links."""
    links = " · ".join(f"[{label}]({url.replace(')', '%29')})" for label, url in message.buttons)
    tail = f"\n\n{links}" if links else ""
    return truncate(message.body, 4096 - len(tail)) + tail


class DiscordNotifier(_Chat):
    """Discord webhook with one embed. Mentions are switched off, so text from a failing
    service ("@everyone") can never ping a whole server."""

    async def send(self, message: Message) -> None:
        embed: dict[str, Any] = {
            "title": truncate(message.title, 256),
            "description": _described(message),
            "color": _colour(message),
            "footer": {"text": truncate(_context(message, self.host), 2048)},
        }
        click = click_url(self.cfg.base_url, message)
        if click:
            embed["url"] = click
        body = {"username": "monaitoring", "embeds": [embed], "allowed_mentions": {"parse": []}}
        resp = await self.client.post(self.url(), json=body, timeout=self.cfg.timeout_s)
        data = json_or_empty(resp)
        retry = data.get("retry_after")
        check_response(
            resp,
            detail=safe_detail(data.get("message"), self.cfg.secrets()),
            retry_after=float(retry) if isinstance(retry, int | float) else None,
        )


class TeamsNotifier(_Chat):
    """Microsoft Teams through a Workflows webhook ("When a Teams webhook request is
    received"), posting an Adaptive Card. The Office 365 connector webhooks this replaces
    were retired in 2026."""

    async def send(self, message: Message) -> None:
        sev = severity_of(message)
        colour = (
            "Good"
            if message.kind in ("recovered", "resolved")
            else "Attention"
            if sev is Severity.CRITICAL
            else "Warning"
            if sev and sev is not Severity.INFO
            else "Default"
        )
        facts = [{"title": "Host", "value": self.host}]
        if sev:
            facts.append({"title": "Severity", "value": sev.value})
        card: dict[str, Any] = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.4",
            "msteams": {"width": "Full"},
            "body": [
                {
                    "type": "TextBlock",
                    "text": truncate(message.title, 300),
                    "weight": "Bolder",
                    "size": "Medium",
                    "color": colour,
                    "wrap": True,
                },
                {"type": "TextBlock", "text": truncate(message.body, 4000), "wrap": True},
                {"type": "FactSet", "facts": facts},
            ],
        }
        click = click_url(self.cfg.base_url, message)
        actions = []
        if click:
            actions.append({"type": "Action.OpenUrl", "title": "Open in monaitoring", "url": click})
        # A card does not turn an address in its text into a link.
        if fix := pull_request_of(message.payload.get("diagnosis")):
            actions.append({"type": "Action.OpenUrl", "title": "Proposed fix", "url": fix})
        # Teams shows up to six actions of a card; these make four at most.
        actions += [
            {"type": "Action.OpenUrl", "title": label, "url": url} for label, url in message.buttons
        ]
        if actions:
            card["actions"] = actions
        body = {
            "type": "message",
            "attachments": [
                {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
            ],
        }
        resp = await self.client.post(self.url(), json=body, timeout=self.cfg.timeout_s)
        data = json_or_empty(resp)
        error = data.get("error")
        detail = error.get("code") if isinstance(error, dict) else None
        check_response(resp, detail=safe_detail(detail, self.cfg.secrets()))


class TelegramNotifier(_Chat):
    """Telegram Bot API sendMessage, HTML formatted. The bot token is part of the API path,
    so request URLs are never logged (see `silence_http_request_logs`)."""

    async def send(self, message: Message) -> None:
        click = click_url(self.cfg.base_url, message)
        title = truncate(message.title, 200)
        link = "Open in monaitoring" if click else ""
        # Telegram counts the 4096 characters after the markup is parsed (an entity like
        # `&lt;` counts as one), so the plain text is cut to the room that is left — the
        # plain title, the plain link text and the two line breaks — and escaped after
        # it: a cut inside `&lt;` or inside a tag makes Telegram answer 400, a refusal.
        # The escaped form on the wire may be longer; the link address is markup and is
        # not counted.
        room = 4096 - len(title) - len(link) - 2
        text = f"<b>{escape_markup(title)}</b>\n{escape_markup(truncate(message.body, room))}"
        if click:
            text += f'\n<a href="{html.escape(click, quote=True)}">{link}</a>'
        body: dict[str, Any] = {
            "chat_id": self.cfg.chat_id,
            "text": text,
            "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},
            "disable_notification": message.priority == "low",
        }
        if message.buttons:
            row = [{"text": label, "url": url} for label, url in message.buttons]
            body["reply_markup"] = {"inline_keyboard": [row]}
        if self.cfg.thread_id:
            body["message_thread_id"] = self.cfg.thread_id
        base = (self.cfg.secret_url() or TELEGRAM_API).rstrip("/")
        resp = await self.client.post(
            f"{base}/bot{self.token()}/sendMessage", json=body, timeout=self.cfg.timeout_s
        )
        data = json_or_empty(resp)
        params = data.get("parameters")
        retry = params.get("retry_after") if isinstance(params, dict) else None
        check_response(
            resp,
            detail=safe_detail(data.get("description"), self.cfg.secrets()),
            retry_after=float(retry) if isinstance(retry, int | float) else None,
        )
        if data.get("ok") is False:
            raise NotifierError(
                safe_detail(data.get("description"), self.cfg.secrets()) or "rejected",
                refused=True,
            )


class PushoverNotifier(_Chat):
    """Pushover messages API. Urgent incidents use high priority (bypasses quiet hours);
    recoveries and digests are low priority (no sound)."""

    async def send(self, message: Message) -> None:
        user = self.cfg.secret_user_key()
        if not user:
            raise NotifierError("user_key_file could not be read", channel=True)
        # Pushover has room for one extra address, which stays the page of the problem.
        # Its 1024 characters hold the links too: the text is cut, never a link. An address
        # so long that next to nothing of the text would be left gets none.
        tail = button_lines(message)
        if len(tail) > 900:
            tail = ""
        form: dict[str, Any] = {
            "token": self.token(),
            "user": user,
            "title": truncate(message.title, 250),
            "message": cut_body(message.body, 1024 - len(tail)) + tail,
            "priority": str(PUSHOVER_PRIORITY.get(message.priority, 0)),
        }
        if self.cfg.device:
            form["device"] = self.cfg.device
        click = click_url(self.cfg.base_url, message)
        if click:
            form["url"] = click
            form["url_title"] = "Open in monaitoring"
        resp = await self.client.post(PUSHOVER_API, data=form, timeout=self.cfg.timeout_s)
        data = json_or_empty(resp)
        errors = data.get("errors")
        detail = "; ".join(map(str, errors)) if isinstance(errors, list) else ""
        check_response(resp, detail=safe_detail(detail, self.cfg.secrets()))


class MatrixNotifier(_Chat):
    """Matrix client-server API: an `m.notice` in one room. The transaction id is derived
    from the outbox row, so a retry after a lost reply does not post the message twice."""

    def __init__(self, name: str, cfg: NotifierConfig, client: httpx.AsyncClient) -> None:
        super().__init__(name, cfg, client)
        # Per process: row ids restart if the database is reset, transaction ids must not.
        self._boot = secrets.token_hex(6)

    async def send(self, message: Message) -> None:
        click = click_url(self.cfg.base_url, message)
        # Cut the plain text before it is escaped for the rich form: a cut inside an
        # entity would show up as a broken `<` sequence in the message.
        text = truncate(message.body, 4000)
        plain = f"{message.title}\n{text}" + (f"\n{click}" if click else "")
        rich = f"<strong>{escape_markup(message.title)}</strong><br>" + escape_markup(text).replace(
            "\n", "<br>"
        )
        if click:
            rich += f'<br><a href="{html.escape(click, quote=True)}">Open in monaitoring</a>'
        if message.buttons:
            rich += "<br>" + " · ".join(
                f'<a href="{html.escape(url, quote=True)}">{label}</a>'
                for label, url in message.buttons
            )
        txn = (
            f"monaitoring-{self._boot}-{message.outbox_id}"
            if message.outbox_id
            else f"monaitoring-test-{secrets.token_hex(8)}"
        )
        if message.kind in ("open_problems", "reminder"):
            # This one is written again before each try. Under the old id the server would
            # keep the old text, and the new one would be lost. `plain` has no links yet: they
            # are new at every try, and would make every retry a second message.
            txn += "-" + hashlib.sha256(plain.encode()).hexdigest()[:16]
        room = quote(self.cfg.room_id or "", safe="")
        url = f"{self.url().rstrip('/')}/_matrix/client/v3/rooms/{room}/send/m.room.message/{txn}"
        body = {
            "msgtype": "m.notice",
            "body": plain + button_lines(message),
            "format": "org.matrix.custom.html",
            "formatted_body": rich,
        }
        resp = await self.client.put(
            url,
            json=body,
            headers={"Authorization": f"Bearer {self.token()}"},
            timeout=self.cfg.timeout_s,
        )
        data = json_or_empty(resp)
        retry_ms = data.get("retry_after_ms")
        check_response(
            resp,
            detail=safe_detail(data.get("errcode"), self.cfg.secrets()),
            retry_after=retry_ms / 1000 if isinstance(retry_ms, int | float) else None,
        )
