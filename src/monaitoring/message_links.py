"""Links in messages that say "seen" or "quiet for 8 hours", without a login.

The address is `<dashboard>/a/<incident>.<action>.<end>.<signature>`. It is made when a
message is sent and is stored nowhere. The key of the signature is derived from the admin
token (auth.py), so a new token ends every link. Somebody who has a link can do that one
action on that one problem, once, within 24 hours, and can read the problem's title.

A `GET` changes nothing, because mail programs, chat apps and scanners open links by
themselves; it shows a small page with one button. Only the `POST` acts. No `Origin` is
checked: the signature is the right, and ntfy sends none.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from .config import NotifierConfig, NotifyRules
from .models import FOREVER, Incident, IncidentState, Severity, has_happened

ACTOR = "a link in a message"  # what `ack_by` says; the channel is not in the address
SEEN, MUTE = "ack", "mute8h"
LIFE = timedelta(hours=24)
AHEAD = timedelta(minutes=10)  # more than LIFE + this ahead: the clock was wrong
MUTE_FOR = timedelta(hours=8)
# The channels that show a link or a button. A webhook is read by a program, which has the
# API, and the on-call tools have buttons of their own.
TYPES = frozenset(
    ("ntfy telegram slack discord email teams gotify pushover matrix apprise").split()
)
# Messages about one problem that say it is down. A reminder counts when it names one.
KINDS = frozenset({"opened", "reopened", "escalated", "improved"})
ACTIVE = (IncidentState.OPEN, IncidentState.DIAGNOSED)
LABELS = {SEEN: "Seen", MUTE: "Mute 8 h"}

_TOKEN = re.compile(r"([1-9][0-9]{0,17})\.(ack|mute8h)\.([0-9]{1,11})\.([A-Za-z0-9_-]{22})")

# Signs a text, or None while the admin token cannot be used.
Sign = Callable[[str], str | None]


def signature(key: bytes, text: str) -> str:
    """128 bits of HMAC-SHA256, as 22 characters of an address."""
    digest = hmac.digest(key, text.encode(), hashlib.sha256)[:16]
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _signed(text: str, incident: Incident) -> str:
    """What the signature is about: also when the problem began. In a restored or a new
    database its number can be another problem, and ntfy acts without showing the title."""
    return f"{text}.{int(incident.opened_at.timestamp())}"


def make(sign: Sign, incident: Incident, action: str, now: datetime) -> str | None:
    text = f"{incident.id}.{action}.{int((now + LIFE).timestamp())}"
    signature = sign(_signed(text, incident))
    return f"{text}.{signature}" if signature else None


@dataclass(frozen=True)
class Link:
    incident_id: int
    action: str
    end: int
    usable: bool  # False: too old, or from a clock that was far ahead


def read(token: str, sign: Sign, find: Callable[[int], Incident], now: datetime) -> Link | None:
    """The link, or None when it is not one that we signed about this problem. `find` raises
    KeyError when there is none with that number."""
    match = _TOKEN.fullmatch(token)
    if match is None:
        return None
    try:
        incident = find(int(match[1]))
    except KeyError:
        return None
    text, _, given = token.rpartition(".")
    expected = sign(_signed(text, incident))
    if expected is None or not hmac.compare_digest(expected.encode(), given.encode()):
        return None
    end = int(match[3])
    left = end - now.timestamp()
    usable = 0 < left <= (LIFE + AHEAD).total_seconds()
    return Link(int(match[1]), match[2], end, usable)


def why_none(cfg: NotifierConfig, rules: NotifyRules) -> str | None:
    """Why this channel gets no buttons, apart from the address. None when it does."""
    if cfg.type not in TYPES:
        return "this kind of channel gets no buttons"
    if not rules.action_links:
        return "notify_rules.action_links is false"
    if cfg.action_links is False:
        return "action_links is false for this channel"
    if cfg.action_links is None and cfg.type == "apprise":
        return (
            "an Apprise address can lead to a public service; write `action_links: true` in "
            "this entry to have buttons"
        )
    if cfg.action_links is None and cfg.type == "ntfy" and not (cfg.token or cfg.token_file):
        url = cfg.secret_url()
        host = (urlsplit(url).hostname or "").rstrip(".") if url else "ntfy.sh"
        if host == "ntfy.sh":
            return (
                "everybody who guesses the name of a topic on ntfy.sh can read it; write "
                "`action_links: true` in this entry to have buttons anyway"
            )
    return None


def buttons(
    *,
    kind: str,
    incident_id: int,
    payload: dict[str, Any],
    cfg: NotifierConfig,
    rules: NotifyRules,
    base: str | None,
    incident: Callable[[int], Incident],
    sign: Sign,
    now: datetime,
) -> tuple[tuple[str, str], ...]:
    """(label, address) for each button of one message, as things are now."""
    if kind == "reminder":
        listed = payload.get("incidents") or []
        incident_id = listed[0]["id"] if len(listed) == 1 else 0
    elif kind not in KINDS:
        return ()
    if not incident_id or not base or why_none(cfg, rules) is not None:
        return ()
    try:
        found = incident(incident_id)
    except KeyError:
        return ()
    if found.state not in ACTIVE or has_happened(found):  # nothing to have seen or to mute
        return ()
    wanted = []
    if not found.ack_by:
        wanted.append(SEEN)
    if not found.muted and found.severity is not Severity.CRITICAL:
        wanted.append(MUTE)
    return tuple(
        (LABELS[action], f"{base.rstrip('/')}/a/{token}")
        for action in wanted
        if (token := make(sign, found, action, now))
    )


def until_text(until: datetime, now: datetime) -> str:
    if until >= FOREVER:
        return "until you unmute it"
    local = until.astimezone()
    if until - now < timedelta(hours=24):
        return f"until {local:%H:%M}"
    return f"until {local.day} {local:%b} {local:%H:%M}"


# -- the small page --------------------------------------------------------------------------

# The colours of the dashboard (frontend/src/index.css), but none of its files.
STYLE = """
:root{color-scheme:dark light;--bg:#070b16;--card:#111a2e;--text:#e6ecf7;--text-2:#8592ad;
--accent:#38d1f0;--on-accent:#070b16}
@media (prefers-color-scheme:light){:root{--bg:#eef2f9;--card:#fff;--text:#0f172a;
--text-2:#5b6782;--accent:#0b6b83;--on-accent:#fff}}
body{margin:0;padding:16px;background:var(--bg);color:var(--text);
font:16px/1.5 system-ui,sans-serif}
main{max-width:28rem;margin:0 auto;padding:20px;background:var(--card);border-radius:14px;
overflow-wrap:anywhere}
h1{font-size:1.15rem;margin:0 0 12px}
p{margin:12px 0}
.quiet{color:var(--text-2);font-size:.85rem}
a{color:var(--accent)}
button{width:100%;padding:14px;border:0;border-radius:10px;background:var(--accent);
color:var(--on-accent);font:600 1rem system-ui,sans-serif;cursor:pointer}
"""
_STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
}


@dataclass(frozen=True)
class Page:
    status: int
    text: str
    title: str = ""  # of the problem, redacted
    button: str = ""
    dashboard: str = ""  # the address of the problem's page, relative to this one

    def html(self) -> str:
        parts = [
            "<!doctype html>",
            '<html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            '<meta name="robots" content="noindex">',
            "<title>monaitoring</title>",
            f"<style>{STYLE}</style></head><body><main>",
            '<p class="quiet">monaitoring</p>',
        ]
        if self.title:
            parts.append(f"<h1>{html.escape(self.title)}</h1>")
        parts.append(f"<p>{html.escape(self.text)}</p>")
        if self.button:
            # No `action`: the form posts to this address, also behind a proxy on a sub-path.
            parts.append(f'<form method="post"><button type="submit">{self.button}</button></form>')
        if self.dashboard:
            parts.append(f'<p><a href="{self.dashboard}">Open the dashboard</a></p>')
        parts.append("</main></body></html>\n")
        return "".join(parts)


NOT_OURS = Page(404, "This link does not work. Open the dashboard.")
TOO_OLD = Page(410, "This link is too old. Open the dashboard.")
SLOW_DOWN = Page(429, "Too many wrong links from your address. Try again in a minute.")
CANNOT_SAVE = Page(503, "monaitoring cannot save this now. Try again in a few minutes.")
