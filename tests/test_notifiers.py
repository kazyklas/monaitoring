import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring.app import Monitor
from monaitoring.config import Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.notifiers import Outbox, build_notifiers, render
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.store import Store

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)


def cfg(
    kind: str = "ntfy", url: str = "https://ntfy.example/alerts", **kw: object
) -> NotifierConfig:
    return NotifierConfig(type=kind, url=url, **kw)  # type: ignore[arg-type]


def opened(store: Store, subject: str = "finance", severity: Severity = Severity.MAJOR) -> Event:
    engine = Engine(store, NotifyRules())
    signal = Signal(
        source="probe",
        subject=subject,
        status=SignalStatus.FAILING,
        message="HTTP 503",
        severity=severity,
        ts=T0,
    )
    [event] = engine.process(signal)
    return event


def outbox(store: Store, configs: list[NotifierConfig], handler, **rules) -> Outbox:  # type: ignore[no-untyped-def]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Outbox(store, build_notifiers(configs, client), NotifyRules(**rules))


async def test_ntfy_publishes_utf8_json_with_priority_and_click() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg(base_url="https://mon.example")], handler)
    box.enqueue(opened(store, "účty\nbank", Severity.CRITICAL), T0)
    assert await box.deliver_pending(T0) == 1
    [req] = seen
    assert str(req.url) == "https://ntfy.example/"
    body = json.loads(req.content)
    assert body["topic"] == "alerts"
    assert body["priority"] == 5
    # UTF-8 survives; the line break in the subject is folded (issue #42: a title is one line)
    assert body["title"] == "účty bank: HTTP 503"
    assert body["click"] == "https://mon.example/incidents/1"


async def test_webhook_payload_carries_the_incident() -> None:
    seen: list[httpx.Request] = []
    store = Store(":memory:")
    box = outbox(
        store,
        [cfg("webhook", "https://hook.example/x")],
        lambda r: seen.append(r) or httpx.Response(204),
    )  # type: ignore[func-returns-value]
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    payload = json.loads(seen[0].content)
    assert payload["event"] == "opened"
    assert payload["incident"]["affected"] == ["finance"]


async def test_severity_filter_is_per_notifier() -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.url.host)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(
        store,
        [
            cfg("webhook", "https://all.example/x"),
            cfg("webhook", "https://critical.example/x", min_severity="critical"),
        ],
        handler,
    )
    assert box.enqueue(opened(store, "a", Severity.MAJOR), T0) == 1
    assert box.enqueue(opened(store, "b", Severity.CRITICAL), T0) == 2
    await box.deliver_pending(T0)
    assert sorted(sent) == ["all.example", "all.example", "critical.example"]


async def test_failed_delivery_is_retried_with_backoff_not_lost() -> None:
    """Review #10: a failed send at open time lost the alert for good."""
    state = {"up": False, "calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["calls"] += 1
        return httpx.Response(200 if state["up"] else 503)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    box.enqueue(opened(store), T0)

    assert await box.deliver_pending(T0) == 0
    [row] = store.notifications_for(1)
    assert row.state == "pending" and row.attempts == 1 and "503" in (row.last_error or "")

    assert await box.deliver_pending(T0 + timedelta(seconds=1)) == 0  # backing off
    assert state["calls"] == 1

    state["up"] = True
    assert await box.deliver_pending(T0 + timedelta(minutes=5)) == 1
    assert store.notifications_for(1)[0].state == "sent"


async def test_gives_up_after_the_delivery_ttl_and_stays_given_up() -> None:
    store = Store(":memory:")
    box = outbox(store, [cfg()], lambda r: httpx.Response(500), delivery_ttl_s=3600)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert store.notifications_for(1)[0].state == "pending"
    await box.deliver_pending(T0 + timedelta(hours=2))
    assert store.notifications_for(1)[0].state == "failed"
    assert await box.deliver_pending(T0 + timedelta(hours=3)) == 0


async def test_client_errors_fail_at_once_instead_of_blocking_for_a_day() -> None:
    store = Store(":memory:")
    box = outbox(
        store, [cfg("webhook", "https://hook.example/gone")], lambda r: httpx.Response(404)
    )
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert store.notifications_for(1)[0].state == "failed"


async def test_rate_limit_and_timeout_statuses_are_still_retried() -> None:
    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", "https://hook.example/x")], lambda r: httpx.Response(429))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert store.notifications_for(1)[0].state == "pending"


async def test_one_broken_notifier_does_not_block_the_others() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500 if request.url.host == "bad.example" else 200)

    store = Store(":memory:")
    box = outbox(
        store,
        [cfg("webhook", "https://bad.example/x"), cfg("webhook", "https://ok.example/x")],
        handler,
    )
    box.enqueue(opened(store), T0)
    assert await box.deliver_pending(T0) == 1


async def test_webhook_delivery_keeps_order_across_passes() -> None:
    """A recovery must never overtake the failure that is still being retried."""
    calls: list[str] = []
    state = {"up": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if state["up"]:
            calls.append(json.loads(request.content)["event"])
        return httpx.Response(200 if state["up"] else 500)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", "https://hook.example/x")], handler)
    event = opened(store)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(Event(EventKind.RECOVERED, event.incident, True), T0)
    state["up"] = True
    await box.deliver_pending(T0 + timedelta(seconds=1))  # the retry is not due yet
    assert calls == []
    await box.deliver_pending(T0 + timedelta(minutes=5))
    assert calls == ["opened", "recovered"]


async def test_ntfy_only_delivers_the_latest_state_of_an_incident() -> None:
    sent: list[str] = []
    state = {"up": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if state["up"]:
            sent.append(json.loads(request.content)["title"])
        return httpx.Response(200 if state["up"] else 500)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    event = opened(store)
    box.enqueue(event, T0)
    await box.deliver_pending(T0)
    box.enqueue(Event(EventKind.RECOVERED, event.incident, True), T0)
    state["up"] = True
    await box.deliver_pending(T0 + timedelta(minutes=5))
    assert len(sent) == 1 and sent[0].startswith("Recovered")
    assert [r.state for r in store.notifications_for(1)] == ["superseded", "sent"]


async def test_events_that_should_not_notify_are_not_queued() -> None:
    store = Store(":memory:")
    box = outbox(store, [cfg()], lambda r: httpx.Response(200))
    event = opened(store)
    assert box.enqueue(Event(EventKind.UPDATED, event.incident, False), T0) == 0


def test_render_distinguishes_open_reopen_flapping_and_recovery() -> None:
    store = Store(":memory:")
    event = opened(store)
    titles = {
        kind: render(Event(kind, event.incident, True))[0]
        for kind in (EventKind.OPENED, EventKind.REOPENED, EventKind.FLAPPING, EventKind.RECOVERED)
    }
    assert len(set(titles.values())) == 4
    assert titles[EventKind.REOPENED].startswith("Down again")


async def test_ntfy_access_token_is_sent_as_a_bearer_header() -> None:
    """Self-hosted ntfy with deny-all access is normally used with access tokens."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg(token="tk_abcdefghijklmnopqrstuvwxyz012")], handler)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert seen[0].headers["Authorization"] == "Bearer tk_abcdefghijklmnopqrstuvwxyz012"


async def test_ntfy_without_a_token_sends_no_authorization_header() -> None:
    seen: list[httpx.Request] = []
    store = Store(":memory:")
    box = outbox(store, [cfg()], lambda r: seen.append(r) or httpx.Response(200))  # type: ignore[func-returns-value]
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert "authorization" not in seen[0].headers


async def test_ntfy_email_and_webhook_bodies_are_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    password = "correct-horse-battery"
    sent: list[str] = []
    monkeypatch.setattr(
        EmailNotifier, "_deliver", lambda self, mail, sessions: sent.append(mail.as_string())
    )

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        return httpx.Response(200)

    config = Config(
        server=ServerConfig(state_dir=tmp_path),
        notify=[
            cfg(),
            cfg("webhook", "https://hook.example/x"),
            NotifierConfig(
                type="email", smtp_host="h", from_address="a@example.org", to=["b@example.org"]
            ),
        ],
    )
    store = Store(":memory:")
    monitor = Monitor(config, store, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    await monitor.emit(
        Signal(
            source="app:backup",
            subject="nightly",
            status=SignalStatus.FAILING,
            message=f"login failed, password={password}",
        )
    )
    assert await monitor.outbox.deliver_pending() == 3
    assert len(sent) == 3
    for body in sent:
        assert password not in body
        assert "nightly" in body
