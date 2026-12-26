"""Shared pieces of the notifiers: the message, the protocol, error classification and the
helpers every integration uses (deep links, per-incident keys, severity mapping).

Split out of `__init__.py` so the integration modules can import them without a cycle.
"""

from __future__ import annotations

import math
import re
import socket
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Literal, Protocol

import httpx

from ..models import Severity, utcnow

# Kinds an on-call tool acts on. Everything else (the digest, the start-up summary, test
# messages are handled apart) stays out of paging tools: a page wakes someone up.
TRIGGER_KINDS = frozenset({"opened", "reopened", "escalated", "flapping", "improved"})
RESOLVE_KINDS = frozenset({"recovered", "resolved", "expired"})
PAGE_KINDS = TRIGGER_KINDS | RESOLVE_KINDS


@dataclass(frozen=True)
class Message:
    kind: str
    title: str
    body: str
    priority: str
    incident_id: int
    payload: dict[str, Any]
    # The outbox row this message comes from (0 for test messages). Retries of one row
    # carry the same id, so a notifier can make its send idempotent (Matrix txn ids).
    outbox_id: int = 0
    # Where the dashboard is, if known when this is sent. A channel's `base_url` wins.
    public_url: str | None = None
    # A random text of this database. With `outbox_id` it names a message for all its
    # tries, and no message of another installation (webhook-id).
    sender_id: str = ""
    # (label, address) of each button (message_links.py). Made for this try, stored nowhere.
    buttons: tuple[tuple[str, str], ...] = ()


def button_lines(message: Message) -> str:
    """The buttons as plain lines for the end of a text, or "" when there are none."""
    lines = "\n".join(f"{label}: {url}" for label, url in message.buttons)
    return f"\n\n{lines}" if lines else ""


class Notifier(Protocol):
    name: str
    min_severity: Severity
    # True for human-facing channels: only the latest state of an incident is worth sending.
    # False for machine consumers, which get every event, in order (but, like chat channels,
    # no end of a problem they were never told about).
    coalesce: bool
    # True for on-call tools (PagerDuty, incident.io, ...): they get only PAGE_KINDS, and a
    # resolve even when the user muted the incident or resolved it by hand.
    pages: bool

    async def send(self, message: Message) -> None: ...


class NotifierError(Exception):
    """A delivery failure with a message that is safe to store, log and serve.

    Build the message from constants and `safe_detail()` only: never from a URL, a token or
    a raw response that could echo one.

    `channel` says the trouble is with the service or the way to it, not with this message:
    the whole channel then rests. `refused` says the service (or our setup of it) said no,
    and not "later": the message is kept and the channel rests too, in a slower rhythm.
    `final` says that no later try can change anything, so the message is given up.
    """

    def __init__(
        self,
        message: str,
        *,
        refused: bool = False,
        final: bool = False,
        status: int | None = None,
        retry_after: float | None = None,
        channel: bool = False,
    ) -> None:
        super().__init__(message)
        self.refused = refused
        self.final = final
        self.status = status
        self.retry_after = retry_after
        self.channel = channel


REFUSED_STATUSES = range(400, 500)
RETRYABLE_CLIENT_STATUSES = {408, 425, 429}
# Refusals that are about the address or the key, not about what the message says.
ADDRESS_STATUSES = {401, 403, 404, 405, 407, 410}

_URL = re.compile(r"\S+://\S+")
_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")
_UNSAFE = re.compile(r"[^\w .,:;'()\-/#@!?*<>]")


def safe_detail(text: object, secrets: tuple[str | None, ...] = (), limit: int = 120) -> str:
    """A short error detail from a service's reply, with anything secret-shaped removed:
    the configured secrets, URLs (webhook URLs are credentials) and long token-like runs."""
    out = str(text or "")
    for secret in secrets:
        # A secret of a few characters cannot be hidden by replacing it (it would mangle
        # every word that contains it); real keys are long and caught here or below.
        if secret and len(secret) >= 6:
            out = out.replace(secret, "***")
    out = _URL.sub("<url>", out)
    out = _TOKENISH.sub("***", out)
    out = _UNSAFE.sub(" ", out)
    out = " ".join(out.split())
    return out[:limit]


def parse_retry_after(value: str | None) -> float | None:
    """Retry-After is either seconds or an HTTP date."""
    if not value:
        return None
    value = value.strip()
    try:
        seconds = float(value)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:  # "-0000": no time zone given, so UTC
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - utcnow()).total_seconds())


def check_response(
    resp: httpx.Response,
    *,
    detail: str = "",
    retry_after: float | None = None,
) -> None:
    """Raise a NotifierError for a non-2xx reply: 4xx is a refusal (bad key, bad chat id,
    a proxy whose backend restarts) except 408/425/429, which mean "later", like 5xx."""
    if resp.is_success:
        return
    code = resp.status_code
    refused = code in REFUSED_STATUSES and code not in RETRYABLE_CLIENT_STATUSES
    wait = (
        retry_after
        if retry_after is not None
        else parse_retry_after(resp.headers.get("Retry-After"))
    )
    text = f"HTTP {code}" + (f": {detail}" if detail else "")
    raise NotifierError(text, refused=refused, status=code, retry_after=wait, channel=not refused)


def json_or_empty(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def click_url(base_url: str | None, message: Message) -> str | None:
    """Where tapping the notification goes: the incident, or the page about the message."""
    address = base_url or message.public_url
    if not address:
        return None
    base = address.rstrip("/")
    if message.kind == "digest":
        return f"{base}/digest"
    if message.kind == "channel_failing":
        return f"{base}/settings"
    if message.kind == "reminder":
        listed = message.payload.get("incidents") or []
        if len(listed) == 1:
            return f"{base}/incidents/{listed[0]['id']}"
        return f"{base}/incidents"
    if message.kind in ("baseline", "open_problems"):  # about several incidents
        return f"{base}/incidents"
    if message.incident_id:
        return f"{base}/incidents/{message.incident_id}"
    return base


FIX_PREFIX = "Proposed fix: "
_WEB_LINK = re.compile(r"https://[^\s<>\"]{1,500}")


def pull_request_of(diagnosis: object) -> str | None:
    """The pull request the AI opened, if the diagnosis holds a plain https link."""
    url = diagnosis.get("pull_request") if isinstance(diagnosis, dict) else None
    return url if isinstance(url, str) and _WEB_LINK.fullmatch(url) else None


def host_name() -> str:
    return socket.gethostname() or "localhost"


def incident_key(message: Message, source: str) -> str:
    """A stable key per incident, shared by its trigger and its resolve.

    The host keeps two monitors on one PagerDuty service apart; the open time keeps a new
    incident with a reused id (after the database was reset) from merging into an old page.
    """
    if message.kind == "test":
        return f"monaitoring:{source}:test:{uuid.uuid4().hex[:12]}"
    stamp = ""
    opened = message.payload.get("opened_at")
    if isinstance(opened, str):
        try:
            stamp = f":{int(datetime.fromisoformat(opened).timestamp())}"
        except ValueError:
            stamp = ""
    return f"monaitoring:{source}:{message.incident_id}{stamp}"[:255]


def severity_of(message: Message) -> Severity | None:
    """The incident's severity, or None for a test or digest message."""
    value = message.payload.get("severity")
    try:
        return Severity(value) if isinstance(value, str) else None
    except ValueError:
        return None


PageAction = Literal["trigger", "resolve", "test"]


def page_action(kind: str) -> PageAction | None:
    if kind == "test":
        return "test"
    if kind in TRIGGER_KINDS:
        return "trigger"
    if kind in RESOLVE_KINDS:
        return "resolve"
    return None


def affected(message: Message) -> list[str]:
    value = message.payload.get("affected")
    return [str(v) for v in value] if isinstance(value, list) else []


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def truncate_bytes(text: str, limit: int) -> str:
    """`truncate` to at most `limit` bytes of UTF-8, never inside a character."""
    data = text.encode()
    if len(data) <= limit:
        return text
    return data[: limit - len("…".encode())].decode(errors="ignore") + "…"


def escape_markup(text: str) -> str:
    """Escape the characters that are markup in HTML (Telegram, Matrix) and mrkdwn (Slack).
    `&` first, so the inserted entities are not escaped again."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def truncate_escaped(text: str, limit: int) -> str:
    """`truncate`, but on the plain text and before the escaping: the cut never falls
    inside an entity like `&lt;` or inside a tag (Telegram answers such a message with a
    400, a refusal), and the escaped result stays within `limit` characters."""
    if limit < 1:
        return ""
    escaped = escape_markup(text)
    if len(escaped) <= limit:
        return escaped
    # Escaping only grows the text, so the longest plain prefix that still fits (with
    # room for the "…") is found by binary search over the prefix length.
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(escape_markup(text[:mid])) + 1 <= limit:
            lo = mid
        else:
            hi = mid - 1
    return escape_markup(text[:lo]) + "…"


def cut_body(
    body: str,
    limit: int,
    cut: Callable[[str, int], str] = truncate,
    write: Callable[[str], str] = str,
    size: Callable[[str], int] = len,
) -> str:
    """Cut a body for a service with a length limit, but keep its "Proposed fix" line."""
    head, newline, last = body.rpartition("\n")
    if not (newline and last.startswith(FIX_PREFIX)):
        return cut(body, limit)
    last = write(last)
    return f"{cut(head, limit - size(last) - 1)}\n{last}"
