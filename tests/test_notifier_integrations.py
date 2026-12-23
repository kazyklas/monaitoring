"""Native notifier integrations (issue #19): on-call tools, chat, push and email.

Every integration talks to a fake service (httpx.MockTransport, a local SMTP stub); the
tests pin the payload shapes, the trigger/resolve keys, error classification and that no
secret ends up in an error or a log line.
"""

import json
import smtplib
import socket
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import PAGING_TYPES, NotifierConfig, NotifyRules
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus, UserState
from monaitoring.notifiers import Message, NotifierError, Outbox, build_notifiers, is_permanent
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.store import Store

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
PD_KEY = "R0UT1NGKEYabcdefghijklmnopqrstuv"  # 32 characters, like a real integration key
BOT = "123456:ABCdefGhIJKlmNoPQRsTUVwxyZ0123456789"


class Recorder:
    """A fake HTTP service: records requests, answers from a list (the last one repeats)."""

    def __init__(self, *responses: httpx.Response) -> None:
        self.requests: list[httpx.Request] = []
        self.responses = list(responses) or [httpx.Response(202)]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        resp = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        return httpx.Response(resp.status_code, headers=resp.headers, content=resp.content)

    def json(self, i: int) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.requests[i].content)
        return data


def ncfg(kind: str, **kw: object) -> NotifierConfig:
    return NotifierConfig(type=kind, **kw)  # type: ignore[arg-type]


def outbox(store: Store, configs: list[NotifierConfig], handler: Any) -> Outbox:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Outbox(store, build_notifiers(configs, client), NotifyRules())


def opened(store: Store, subject: str = "finance", severity: Severity = Severity.MAJOR) -> Event:
    signal = Signal(
        source="probe",
        subject=subject,
        status=SignalStatus.FAILING,
        message="HTTP 503",
        severity=severity,
        ts=T0,
    )
    [event] = Engine(store, NotifyRules()).process(signal)
    return event


def recovered(event: Event) -> Event:
    return Event(EventKind.RECOVERED, event.incident, True)


def form(request: httpx.Request) -> dict[str, str]:
    return dict(httpx.QueryParams(request.content.decode()))


# -- on-call tools -----------------------------------------------------------------------


async def test_pagerduty_triggers_and_resolves_one_alert_per_incident() -> None:
    fake = Recorder()
    store = Store(":memory:")
    box = outbox(
        store,
        [ncfg("pagerduty", token=PD_KEY, base_url="https://mon.example", source="myhost")],
        fake,
    )
    event = opened(store, "finance", Severity.MAJOR)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(recovered(event), T0)
    await box.deliver_pending(T0 + timedelta(seconds=1))

    assert [str(r.url) for r in fake.requests] == ["https://events.pagerduty.com/v2/enqueue"] * 2
    trigger, resolve = fake.json(0), fake.json(1)
    assert trigger["event_action"] == "trigger" and resolve["event_action"] == "resolve"
    assert trigger["routing_key"] == PD_KEY  # in the body, never in the URL
    assert trigger["dedup_key"] == resolve["dedup_key"]
    assert trigger["dedup_key"].startswith("monaitoring:myhost:1:")
    payload = trigger["payload"]
    assert payload["severity"] == "error"  # major
    assert payload["source"] == "myhost" and payload["component"] == "finance"
    assert trigger["links"] == [
        {"href": "https://mon.example/incidents/1", "text": "Incident in monaitoring"}
    ]


async def test_pagerduty_severity_mapping_and_eu_endpoint() -> None:
    fake = Recorder()
    store = Store(":memory:")
    box = outbox(
        store,
        [
            ncfg(
                "pagerduty",
                token=PD_KEY,
                url="https://events.eu.pagerduty.com/v2/enqueue",
                min_severity="minor",  # explicit wins over the on-call default (major)
            )
        ],
        fake,
    )
    box.enqueue(opened(store, "a", Severity.CRITICAL), T0)
    box.enqueue(opened(store, "b", Severity.MINOR), T0)
    await box.deliver_pending(T0)
    assert {r.url.host for r in fake.requests} == {"events.eu.pagerduty.com"}
    severities = sorted(fake.json(i)["payload"]["severity"] for i in range(2))
    assert severities == ["critical", "warning"]


async def test_paging_tools_never_get_the_digest_or_the_startup_summary() -> None:
    fake = Recorder()
    store = Store(":memory:")
    box = outbox(
        store,
        [ncfg("pagerduty", token=PD_KEY), ncfg("webhook", url="https://hook.example/x")],
        fake,
    )
    queued = box.enqueue_message(kind="digest", title="Daily", body="-", priority="low", payload={})
    assert queued == 1
    event = opened(store)
    baseline = Event(EventKind.BASELINE, event.incident, True, subjects=("finance",))
    assert box.enqueue(baseline, T0) == 1  # the webhook only
    await box.deliver_pending(T0)
    assert {r.url.host for r in fake.requests} == {"hook.example"}


async def test_a_recovery_while_muted_resolves_the_page_but_tells_no_one() -> None:
    fake = Recorder(httpx.Response(200))
    store = Store(":memory:")
    box = outbox(
        store, [ncfg("pagerduty", token=PD_KEY), ncfg("ntfy", url="https://ntfy.example/t")], fake
    )
    event = opened(store)
    muted = Event(EventKind.RECOVERED, event.incident, notify=False, page_only=True)
    assert box.enqueue(muted, T0) == 1
    await box.deliver_pending(T0)
    [req] = fake.requests
    assert req.url.host == "events.pagerduty.com"
    assert json.loads(req.content)["event_action"] == "resolve"


async def test_an_incident_closed_without_a_recovery_resolves_the_page_only() -> None:
    """A push-style source that went silent: chat hears nothing, the page is resolved."""
    fake = Recorder()
    store = Store(":memory:")
    engine = Engine(store, NotifyRules(), {"app:finance:": 60})
    box = outbox(
        store, [ncfg("pagerduty", token=PD_KEY), ncfg("ntfy", url="https://ntfy.example/t")], fake
    )
    signal = Signal(
        source="app:finance",
        subject="sync",
        status=SignalStatus.FAILING,
        message="boom",
        severity=Severity.MAJOR,
        ts=T0,
    )
    [event] = engine.process(signal)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    for later in engine.sweep(T0 + timedelta(seconds=120)):
        box.enqueue(later, T0 + timedelta(seconds=120))
    await box.deliver_pending(T0 + timedelta(seconds=121))
    pd = [json.loads(r.content) for r in fake.requests if r.url.host == "events.pagerduty.com"]
    assert [b["event_action"] for b in pd] == ["trigger", "resolve"]
    assert pd[0]["dedup_key"] == pd[1]["dedup_key"]
    assert sum(r.url.host == "ntfy.example" for r in fake.requests) == 1  # only the alert


def test_engine_marks_a_muted_recovery_as_page_only() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules(recovery_holddown_s=0))
    signal = Signal(source="probe", subject="x", status=SignalStatus.FAILING, message="d", ts=T0)
    [event] = engine.process(signal)
    assert event.notify
    store.mute_incident(event.incident.id, T0 + timedelta(days=1), "me")
    engine.process(signal.model_copy(update={"status": SignalStatus.OK}))
    events = engine.sweep(T0 + timedelta(seconds=5))
    [rec] = [e for e in events if e.kind is EventKind.RECOVERED]
    assert rec.notify is False and rec.page_only is True


async def test_manual_resolve_closes_the_page_only_in_paging_tools() -> None:
    fake = Recorder()
    store = Store(":memory:")
    box = outbox(
        store, [ncfg("pagerduty", token=PD_KEY), ncfg("ntfy", url="https://ntfy.example/t")], fake
    )
    event = opened(store)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    store.set_user_state(event.incident.id, UserState.DOWN)
    incident = store.get_incident(event.incident.id, T0)
    assert box.enqueue_resolved(incident, "admin", T0) == 1
    await box.deliver_pending(T0 + timedelta(seconds=1))
    pd = [json.loads(r.content) for r in fake.requests if r.url.host == "events.pagerduty.com"]
    assert [b["event_action"] for b in pd] == ["trigger", "resolve"]
    assert pd[0]["dedup_key"] == pd[1]["dedup_key"]
    assert sum(r.url.host == "ntfy.example" for r in fake.requests) == 1  # only the alert


async def test_pagerduty_rejection_is_permanent_and_never_echoes_the_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    reply = httpx.Response(400, json={"status": "invalid", "errors": [f"bad routing {PD_KEY}"]})
    store = Store(":memory:")
    box = outbox(store, [ncfg("pagerduty", token=PD_KEY)], Recorder(reply))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.state == "failed"
    assert row.last_error == "HTTP 400: bad routing ***"
    assert PD_KEY not in caplog.text


async def test_rate_limits_honour_retry_after() -> None:
    fake = Recorder(httpx.Response(429, headers={"Retry-After": "300"}), httpx.Response(202))
    store = Store(":memory:")
    box = outbox(store, [ncfg("pagerduty", token=PD_KEY)], fake)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert store.notifications_for(1)[0].state == "pending"
    await box.deliver_pending(T0 + timedelta(seconds=60))  # the own backoff (20 s) is over
    assert len(fake.requests) == 1
    assert await box.deliver_pending(T0 + timedelta(seconds=302)) == 1


async def test_server_errors_on_paging_tools_are_retried() -> None:
    store = Store(":memory:")
    box = outbox(store, [ncfg("pagerduty", token=PD_KEY)], Recorder(httpx.Response(503)))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert store.notifications_for(1)[0].state == "pending"


async def test_paging_test_message_opens_and_resolves_a_low_priority_alert() -> None:
    fake = Recorder()
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake))
    [notifier] = build_notifiers([ncfg("pagerduty", token=PD_KEY)], client)
    await notifier.send(Message("test", "monaitoring test", "hi", "low", 0, {}))
    trigger, resolve = fake.json(0), fake.json(1)
    assert trigger["payload"]["severity"] == "info"
    assert ":test:" in trigger["dedup_key"] and resolve["dedup_key"] == trigger["dedup_key"]
    assert resolve["event_action"] == "resolve"


async def test_incidentio_alert_source_fires_and_resolves_with_a_dedup_key() -> None:
    fake = Recorder()
    store = Store(":memory:")
    url = "https://api.incident.io/v2/alert_events/http/01GW2G3V0S59R238FAHPDS1R66"
    box = outbox(
        store,
        [ncfg("incidentio", url=url, token="alertsourcesecret", base_url="https://mon.example")],
        fake,
    )
    event = opened(store)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(recovered(event), T0)
    await box.deliver_pending(T0 + timedelta(seconds=1))
    assert str(fake.requests[0].url) == url
    assert fake.requests[0].headers["Authorization"] == "Bearer alertsourcesecret"
    firing, resolved = fake.json(0), fake.json(1)
    assert (firing["status"], resolved["status"]) == ("firing", "resolved")
    assert firing["deduplication_key"] == resolved["deduplication_key"]
    assert firing["source_url"] == "https://mon.example/incidents/1"
    assert firing["metadata"]["severity"] == "major"


async def test_jsm_creates_with_an_alias_and_closes_by_alias() -> None:
    fake = Recorder()
    store = Store(":memory:")
    box = outbox(store, [ncfg("jsm", token="genie-api-key")], fake)
    event = opened(store, severity=Severity.CRITICAL)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(recovered(event), T0)
    await box.deliver_pending(T0 + timedelta(seconds=1))
    create, close = fake.requests
    assert str(create.url) == "https://api.atlassian.com/jsm/ops/integration/v2/alerts"
    assert create.headers["Authorization"] == "GenieKey genie-api-key"
    body = json.loads(create.content)
    assert body["priority"] == "P1" and body["alias"].startswith("monaitoring:")
    assert close.url.path == f"/jsm/ops/integration/v2/alerts/{body['alias']}/close"
    assert close.url.params["identifierType"] == "alias"


async def test_splunk_oncall_uses_entity_id_and_recovery() -> None:
    fake = Recorder(httpx.Response(200, json={"result": "success"}))
    url = "https://alert.victorops.com/integrations/generic/20131114/alert/apikey/routing"
    store = Store(":memory:")
    box = outbox(store, [ncfg("splunk_oncall", url=url, min_severity="minor")], fake)
    event = opened(store, "a", Severity.MINOR)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(recovered(event), T0)
    await box.deliver_pending(T0 + timedelta(seconds=1))
    trigger, recovery = fake.json(0), fake.json(1)
    assert trigger["message_type"] == "WARNING"  # minor
    assert recovery["message_type"] == "RECOVERY"
    assert trigger["entity_id"] == recovery["entity_id"]


async def test_splunk_oncall_failure_result_is_permanent_and_the_url_is_not_leaked() -> None:
    url = "https://alert.victorops.com/integrations/generic/20131114/alert/apikey/routing"
    reply = httpx.Response(200, json={"result": "failure", "message": f"bad key at {url}"})
    store = Store(":memory:")
    box = outbox(store, [ncfg("splunk_oncall", url=url)], Recorder(reply))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.state == "failed" and row.last_error == "rejected: bad key at ***"


def test_error_details_drop_urls_and_token_like_strings() -> None:
    from monaitoring.notifiers.base import safe_detail

    text = "see https://hooks.example/abc and key " + "x7Q" * 10
    assert safe_detail(text) == "see <url> and key ***"


# -- chat and push -----------------------------------------------------------------------


async def test_slack_sends_block_kit_with_a_button() -> None:
    fake = Recorder(httpx.Response(200, text="ok"))
    store = Store(":memory:")
    url = "https://hooks.slack.com/services/T0/B0/xyz"
    box = outbox(store, [ncfg("slack", url=url, base_url="https://m.x")], fake)
    box.enqueue(opened(store, "<finance>", Severity.CRITICAL), T0)
    await box.deliver_pending(T0)
    body = fake.json(0)
    assert [b["type"] for b in body["blocks"]] == ["header", "section", "context", "actions"]
    assert "&lt;finance&gt;" in body["blocks"][1]["text"]["text"]  # mrkdwn escaped
    assert body["blocks"][3]["elements"][0]["url"] == "https://m.x/incidents/1"
    assert body["text"]  # the fallback that phone notifications show


async def test_slack_url_file_is_read_at_send_time_and_errors_are_scrubbed(
    tmp_path: Path,
) -> None:
    secret = tmp_path / "slack-url"
    hook = "https://hooks.slack.com/services/T0/B0/verysecretwebhookpart123"
    secret.write_text(hook + "\n")
    fake = Recorder(httpx.Response(404, text="channel_not_found"))
    store = Store(":memory:")
    box = outbox(store, [ncfg("slack", url_file=secret)], fake)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert str(fake.requests[0].url) == hook
    [row] = store.notifications_for(1)
    assert row.state == "failed" and row.last_error == "HTTP 404: channel_not_found"


async def test_discord_embed_never_pings_and_honours_retry_after() -> None:
    fake = Recorder(httpx.Response(429, json={"retry_after": 120.5}), httpx.Response(204))
    store = Store(":memory:")
    box = outbox(store, [ncfg("discord", url="https://discord.com/api/webhooks/1/abc")], fake)
    box.enqueue(opened(store, "@everyone", Severity.CRITICAL), T0)
    await box.deliver_pending(T0)
    body = fake.json(0)
    assert body["allowed_mentions"] == {"parse": []}
    assert body["embeds"][0]["color"] == 0xD93025
    await box.deliver_pending(T0 + timedelta(seconds=60))
    assert len(fake.requests) == 1  # still inside Discord's retry_after
    assert await box.deliver_pending(T0 + timedelta(seconds=125)) == 1


async def test_teams_posts_an_adaptive_card_to_a_workflows_webhook() -> None:
    fake = Recorder(httpx.Response(202))
    store = Store(":memory:")
    url = "https://prod-00.westeurope.logic.azure.com/workflows/abc/triggers/manual/run"
    box = outbox(store, [ncfg("teams", url=url, base_url="https://m.x")], fake)
    box.enqueue(opened(store), T0)
    assert await box.deliver_pending(T0) == 1
    body = fake.json(0)
    assert body["type"] == "message"
    [attachment] = body["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    card = attachment["content"]
    assert card["type"] == "AdaptiveCard" and card["actions"][0]["type"] == "Action.OpenUrl"


async def test_telegram_sends_escaped_html_and_keeps_the_token_out_of_errors(
    caplog: pytest.LogCaptureFixture,
) -> None:
    reply = httpx.Response(400, json={"ok": False, "description": "Bad Request: chat not found"})
    fake = Recorder(reply)
    store = Store(":memory:")
    box = outbox(store, [ncfg("telegram", token=BOT, chat_id="-1001234567890", thread_id=7)], fake)
    box.enqueue(opened(store, "<b>x</b>"), T0)
    await box.deliver_pending(T0)
    req = fake.requests[0]
    assert req.url.path == f"/bot{BOT}/sendMessage"
    body = json.loads(req.content)
    assert body["chat_id"] == "-1001234567890" and body["message_thread_id"] == 7
    assert "&lt;b&gt;x&lt;/b&gt;" in body["text"] and body["parse_mode"] == "HTML"
    [row] = store.notifications_for(1)
    assert row.state == "failed" and row.last_error == "HTTP 400: Bad Request: chat not found"
    assert BOT not in caplog.text


async def test_telegram_flood_control_is_retried_after_the_given_time() -> None:
    reply = httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 200}})
    fake = Recorder(reply, httpx.Response(200, json={"ok": True}))
    store = Store(":memory:")
    box = outbox(store, [ncfg("telegram", token=BOT, chat_id="@mychannel")], fake)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    await box.deliver_pending(T0 + timedelta(seconds=100))
    assert len(fake.requests) == 1
    assert await box.deliver_pending(T0 + timedelta(seconds=205)) == 1


async def test_pushover_form_and_priorities() -> None:
    fake = Recorder(httpx.Response(200, json={"status": 1}))
    store = Store(":memory:")
    box = outbox(store, [ncfg("pushover", token="apptoken", user_key="userkey")], fake)
    event = opened(store, severity=Severity.CRITICAL)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(recovered(event), T0)
    await box.deliver_pending(T0 + timedelta(seconds=1))
    first, second = form(fake.requests[0]), form(fake.requests[1])
    assert first["token"] == "apptoken" and first["user"] == "userkey"
    assert first["priority"] == "1" and second["priority"] == "-1"


async def test_pushover_bad_user_key_is_permanent() -> None:
    reply = httpx.Response(400, json={"status": 0, "errors": ["user identifier is invalid"]})
    store = Store(":memory:")
    box = outbox(store, [ncfg("pushover", token="t", user_key="u")], Recorder(reply))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.state == "failed" and row.last_error == "HTTP 400: user identifier is invalid"


async def test_matrix_retries_reuse_the_transaction_id() -> None:
    fake = Recorder(httpx.Response(502), httpx.Response(200, json={"event_id": "$e"}))
    store = Store(":memory:")
    box = outbox(
        store,
        [ncfg("matrix", url="https://matrix.example", token="syt_tok", room_id="!abc:example")],
        fake,
    )
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    await box.deliver_pending(T0 + timedelta(minutes=5))
    first, second = fake.requests
    assert first.method == "PUT" and first.url == second.url  # same txn id: no double post
    assert first.url.path.startswith("/_matrix/client/v3/rooms/!abc:example/send/m.room.message/")
    assert first.headers["Authorization"] == "Bearer syt_tok"
    assert json.loads(first.content)["msgtype"] == "m.notice"


# -- email -------------------------------------------------------------------------------


class SmtpStub:
    """A minimal SMTP server on localhost (no TLS, no auth) that keeps what it receives."""

    def __init__(self) -> None:
        self.messages: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        f = conn.makefile("rwb")

        def say(line: str) -> None:
            f.write(line.encode() + b"\r\n")
            f.flush()

        say("220 stub")
        while line := f.readline():
            cmd = line.decode().strip().upper()
            if cmd.startswith("EHLO"):
                say("250-stub")
                say("250 8BITMIME")
            elif cmd.startswith(("MAIL", "RCPT", "RSET", "NOOP")):
                say("250 ok")
            elif cmd == "DATA":
                say("354 go")
                data = b""
                while (chunk := f.readline()) not in (b".\r\n", b""):
                    data += chunk
                self.messages.append(data)
                say("250 queued")
            elif cmd == "QUIT":
                say("221 bye")
                break
            else:
                say("502 no")
        conn.close()
        self.sock.close()


async def test_email_is_delivered_over_smtp() -> None:
    stub = SmtpStub()
    store = Store(":memory:")
    email = ncfg(
        "email",
        smtp_host="127.0.0.1",
        smtp_port=stub.port,
        smtp_security="none",
        from_address="mon@example.org",
        to=["ops@example.org"],
        base_url="https://m.x",
    )
    box = outbox(store, [email], lambda r: httpx.Response(500))
    box.enqueue(opened(store, "finance", Severity.CRITICAL), T0)
    assert await box.deliver_pending(T0) == 1
    [raw] = stub.messages
    text = raw.decode()
    assert "Subject: [monaitoring] " in text and "To: ops@example.org" in text
    assert "Message-ID: <monaitoring." in text and "https://m.x/incidents/1" in text


def test_email_follow_ups_thread_under_the_opening_message() -> None:
    notifier = EmailNotifier(
        "email:0", ncfg("email", smtp_host="h", from_address="a@b.c", to=["d@e.f"])
    )
    payload = {"opened_at": "2026-12-22T11:42:00+00:00", "severity": "major"}
    first = notifier.build(Message("opened", "t", "b", "urgent", 4, payload))
    later = notifier.build(Message("recovered", "t", "b", "low", 4, payload))
    assert later["In-Reply-To"] == first["Message-ID"] == later["References"]


async def test_email_smtp_errors_are_classified_and_never_carry_the_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeSMTP:
        code = 535

        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def __enter__(self) -> "FakeSMTP":
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def starttls(self, **kw: object) -> None:
            pass

        def login(self, user: str, password: str) -> None:
            raise smtplib.SMTPAuthenticationError(self.code, b"auth failed for hunter2")

        def send_message(self, mail: object) -> None:
            pass

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    email = ncfg(
        "email",
        smtp_host="mail.example",
        from_address="a@b.c",
        to=["d@e.f"],
        username="u",
        password="hunter2",
    )
    notifier = EmailNotifier("email:0", email)
    msg = Message("test", "t", "b", "low", 0, {})
    with pytest.raises(NotifierError) as err:
        await notifier.send(msg)
    assert str(err.value) == "SMTP 535" and is_permanent(err.value)
    FakeSMTP.code = 454  # "try again later"
    with pytest.raises(NotifierError) as err:
        await notifier.send(msg)
    assert not is_permanent(err.value)


async def test_email_connection_refused_is_retried() -> None:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()  # nothing listens here now
    email = ncfg(
        "email",
        smtp_host="127.0.0.1",
        smtp_port=port,
        smtp_security="none",
        from_address="a@b.c",
        to=["d@e.f"],
    )
    with pytest.raises(NotifierError) as err:
        await EmailNotifier("email:0", email).send(Message("test", "t", "b", "low", 0, {}))
    assert str(err.value) == "SMTP ConnectionRefusedError" and not is_permanent(err.value)


# -- building ----------------------------------------------------------------------------


def test_every_type_can_be_built_and_on_call_tools_are_marked_as_paging() -> None:
    configs = [
        ncfg("pagerduty", token=PD_KEY),
        ncfg("incidentio", url="https://api.incident.io/v2/alert_events/http/x", token="t"),
        ncfg("jsm", token="k"),
        ncfg("splunk_oncall", url="https://alert.victorops.com/x"),
        ncfg("slack", url="https://hooks.slack.com/x"),
        ncfg("discord", url="https://discord.com/api/webhooks/x"),
        ncfg("teams", url="https://example.logic.azure.com/x"),
        ncfg("telegram", token=BOT, chat_id="42"),
        ncfg("pushover", token="t", user_key="u"),
        ncfg("matrix", url="https://m.example", token="t", room_id="!r:m.example"),
        ncfg("email", smtp_host="h", from_address="a@b.c", to=["d@e.f"]),
    ]
    built = build_notifiers(configs, httpx.AsyncClient())
    assert [n.pages for n in built] == [True] * 4 + [False] * 7
    # The config default (major for on-call tools) follows the same list as `pages`.
    assert {c.type for c, n in zip(configs, built, strict=True) if n.pages} == PAGING_TYPES


async def test_unreadable_url_file_is_reported_without_a_path(tmp_path: Path) -> None:
    store = Store(":memory:")
    box = outbox(store, [ncfg("slack", url_file=tmp_path / "missing")], Recorder())
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.state == "pending" and row.last_error == "url_file could not be read"
