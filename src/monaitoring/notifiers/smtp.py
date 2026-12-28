"""Email over SMTP, with the standard library's smtplib run in a worker thread (one short
session per message; alerts are rare, so a connection pool or aiosmtplib buys nothing).

Messages about one incident share a thread: the first carries a Message-ID derived from the
incident, later ones reply to it, also a reminder that names only that incident.
"""

from __future__ import annotations

import smtplib
import socket
import ssl
from contextlib import suppress
from dataclasses import replace
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..config import NotifierConfig
from ..trust import refusal, trust_context
from .base import Message, NotifierError, button_lines, click_url, host_name, incident_key
from .thread import OneThread

DEFAULT_PORTS = {"starttls": 587, "tls": 465, "none": 25}


class EmailNotifier:
    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.host = cfg.source or host_name()
        self._thread = OneThread(name)

    def build(self, message: Message) -> EmailMessage:
        mail = EmailMessage()
        mail["Subject"] = f"[monaitoring] {message.title}"[:250]
        mail["From"] = self.cfg.from_address or ""
        mail["To"] = ", ".join(self.cfg.to)
        mail["Date"] = formatdate(localtime=True)
        domain = (self.cfg.from_address or "monaitoring@localhost").rpartition("@")[2]
        problem = _the_problem(message)
        if problem:
            key = incident_key(problem, self.host).replace(":", ".")
            root = f"<{key}@{domain}>"
            if message.kind == "opened":
                mail["Message-ID"] = root
            else:
                mail["Message-ID"] = make_msgid("monaitoring", domain)
                mail["In-Reply-To"] = root
                mail["References"] = root
        else:
            mail["Message-ID"] = make_msgid("monaitoring", domain)
        mail["X-Monaitoring-Event"] = message.kind
        text = message.body + button_lines(message)
        click = click_url(self.cfg.base_url, message)
        if click:
            text += f"\n\n{click}"
        text += f"\n\n-- \nmonaitoring on {self.host}\n"
        mail.set_content(text)
        return mail

    async def send(self, message: Message) -> None:
        mail = self.build(message)
        # Test messages have no row, so nothing may take one for a retry of another.
        key = (message.outbox_id, message.title, message.body) if message.outbox_id else object()
        sessions: list[smtplib.SMTP] = []
        await self._thread.run(
            key, lambda: self._deliver(mail, sessions), lambda: _hang_up(sessions)
        )

    def _deliver(self, mail: EmailMessage, sessions: list[smtplib.SMTP]) -> None:
        cfg = self.cfg
        host = cfg.smtp_host or ""
        port = cfg.smtp_port or DEFAULT_PORTS[cfg.smtp_security]
        context = trust_context()
        password = cfg.secret_password()
        if (cfg.password_file or cfg.password) and not password:
            raise NotifierError("password_file could not be read", channel=True)
        try:
            # Made in two steps: `_hang_up` needs the object while it is still connecting.
            tls = cfg.smtp_security == "tls"
            kind = smtplib.SMTP_SSL if tls else smtplib.SMTP
            smtp: smtplib.SMTP = kind.__new__(kind)
            sessions.append(smtp)
            if tls:
                smtp.__init__(host, port, timeout=cfg.timeout_s, context=context)  # type: ignore[misc]
            else:
                smtp.__init__(host, port, timeout=cfg.timeout_s)  # type: ignore[misc]
            with smtp:
                if cfg.smtp_security == "starttls":
                    smtp.starttls(context=context)
                if cfg.username and password:
                    smtp.login(cfg.username, password)
                smtp.send_message(mail)
        except NotifierError:
            raise
        except smtplib.SMTPNotSupportedError:
            raise NotifierError("SMTP server does not offer STARTTLS", refused=True) from None
        except smtplib.SMTPRecipientsRefused as exc:
            # A 4xx for every address is "try again later" (greylisting), not a no.
            later = all(400 <= code < 500 for code, _ in exc.recipients.values())
            raise NotifierError(
                "SMTP recipients refused", refused=not later, channel=later
            ) from None
        except smtplib.SMTPResponseException as exc:
            # 5xx is a no (bad login, relay denied); 4xx is "try again later".
            code = exc.smtp_code
            refused = 500 <= code < 600
            raise NotifierError(f"SMTP {code}", refused=refused, channel=not refused) from None
        except ssl.SSLCertVerificationError as exc:
            raise NotifierError(f"SMTP: {refusal(exc)}", refused=True) from None
        except (smtplib.SMTPException, OSError) as exc:
            # Connection refused, timeouts, a dropped session: worth retrying. The text of
            # these can name the host, so only the type is reported.
            raise NotifierError(f"SMTP {type(exc).__name__}", channel=True) from None


def _the_problem(message: Message) -> Message | None:
    """The message as one about its problem; None when it is not about exactly one."""
    if message.incident_id:
        return message
    if message.kind == "reminder":
        listed = message.payload.get("incidents") or []
        # Without the start of the problem the thread cannot be named (a short form, or a
        # reminder that an older version queued).
        if len(listed) == 1 and "opened_at" in listed[0]:
            return replace(message, incident_id=listed[0]["id"], payload=listed[0])
    return None


def _hang_up(sessions: list[smtplib.SMTP]) -> None:
    """End a session from outside, so that the thread that reads from it can finish."""
    for smtp in sessions:
        sock = getattr(smtp, "sock", None)
        if isinstance(sock, socket.socket):
            # The plain socket call: the TLS object belongs to the other thread.
            with suppress(OSError):
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
