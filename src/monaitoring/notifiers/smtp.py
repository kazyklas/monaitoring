"""Email over SMTP, with the standard library's smtplib run in a worker thread (one short
session per message; alerts are rare, so a connection pool or aiosmtplib buys nothing).

Messages about one incident share a thread: the first carries a Message-ID derived from the
incident, later ones reply to it.
"""

from __future__ import annotations

import asyncio
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..config import NotifierConfig
from .base import Message, NotifierError, click_url, host_name, incident_key

DEFAULT_PORTS = {"starttls": 587, "tls": 465, "none": 25}


class EmailNotifier:
    coalesce = True
    pages = False

    def __init__(self, name: str, cfg: NotifierConfig) -> None:
        self.name = name
        self.min_severity = cfg.min_severity
        self.cfg = cfg
        self.host = cfg.source or host_name()

    def build(self, message: Message) -> EmailMessage:
        mail = EmailMessage()
        mail["Subject"] = f"[monaitoring] {message.title}"[:250]
        mail["From"] = self.cfg.from_address or ""
        mail["To"] = ", ".join(self.cfg.to)
        mail["Date"] = formatdate(localtime=True)
        domain = (self.cfg.from_address or "monaitoring@localhost").rpartition("@")[2]
        if message.incident_id:
            key = incident_key(message, self.host).replace(":", ".")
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
        text = message.body
        click = click_url(self.cfg.base_url, message)
        if click:
            text += f"\n\n{click}"
        text += f"\n\n-- \nmonaitoring on {self.host}\n"
        mail.set_content(text)
        return mail

    async def send(self, message: Message) -> None:
        mail = self.build(message)
        await asyncio.to_thread(self._deliver, mail)

    def _deliver(self, mail: EmailMessage) -> None:
        cfg = self.cfg
        host = cfg.smtp_host or ""
        port = cfg.smtp_port or DEFAULT_PORTS[cfg.smtp_security]
        context = ssl.create_default_context()
        password = cfg.secret_password()
        if (cfg.password_file or cfg.password) and not password:
            raise NotifierError("password_file could not be read")
        try:
            smtp: smtplib.SMTP
            if cfg.smtp_security == "tls":
                smtp = smtplib.SMTP_SSL(host, port, timeout=cfg.timeout_s, context=context)
            else:
                smtp = smtplib.SMTP(host, port, timeout=cfg.timeout_s)
            with smtp:
                if cfg.smtp_security == "starttls":
                    smtp.starttls(context=context)
                if cfg.username and password:
                    smtp.login(cfg.username, password)
                smtp.send_message(mail)
        except NotifierError:
            raise
        except smtplib.SMTPNotSupportedError:
            raise NotifierError("SMTP server does not offer STARTTLS", permanent=True) from None
        except smtplib.SMTPRecipientsRefused:
            raise NotifierError("SMTP recipients refused", permanent=True) from None
        except smtplib.SMTPResponseException as exc:
            # 5xx is final (bad login, relay denied); 4xx is "try again later".
            code = exc.smtp_code
            raise NotifierError(f"SMTP {code}", permanent=500 <= code < 600) from None
        except ssl.SSLCertVerificationError:
            raise NotifierError("SMTP TLS certificate not trusted", permanent=True) from None
        except (smtplib.SMTPException, OSError) as exc:
            # Connection refused, timeouts, a dropped session: worth retrying. The text of
            # these can name the host, so only the type is reported.
            raise NotifierError(f"SMTP {type(exc).__name__}") from None
