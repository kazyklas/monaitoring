"""A refusal (a 404 from a restarting proxy, a wrong key) keeps the alert, and a channel that
stays broken is reported (issue #36)."""

import json
import logging
import smtplib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring import notifiers
from monaitoring.app import create_app
from monaitoring.config import Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.notifiers import Message, NotifierError, Outbox, build_notifiers
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.storage_alarm import REFUSED_RETRY, StorageAlarm
from monaitoring.store import Store

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
TOPIC = "private-topic-name"
NTFY = f"https://ntfy.test/{TOPIC}"
CHAT = "-1001234567890"
BOT = "1" * 8 + ":" + "t" * 30


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def cfg(kind: str = "ntfy", url: str | None = NTFY, **kw: object) -> NotifierConfig:
    if url is not None:
        kw["url"] = url
    return NotifierConfig(type=kind, **kw)  # type: ignore[arg-type]


def opened(store: Store, subject: str = "finance", message: str = "HTTP 503") -> Event:
    signal = Signal(
        source="probe",
        subject=subject,
        status=SignalStatus.FAILING,
        message=message,
        severity=Severity.MAJOR,
        ts=T0,
    )
    [event] = Engine(store, NotifyRules()).process(signal)
    return event


Handler = Callable[[httpx.Request], httpx.Response]


def outbox(store: Store, configs: list[NotifierConfig], handler: Handler) -> Outbox:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Outbox(store, build_notifiers(configs, client), NotifyRules())


def rows(store: Store, notifier: str = "ntfy:0") -> list[tuple[str, str]]:
    got = store._all(
        "SELECT kind, state FROM notifications WHERE notifier=? ORDER BY id", (notifier,)
    )
    return [(r["kind"], r["state"]) for r in got]


async def run(box: Outbox, start: float, end: float, step: float = 5) -> None:
    t = start
    while t <= end:
        await box.deliver_pending(at(t))
        t += step


class Server:
    """Answers per host; `code` can change in the middle of a test."""

    def __init__(self, **codes: int) -> None:
        self.code = {f"{host}.test": code for host, code in codes.items()}
        self.seen: list[tuple[str, dict]] = []  # type: ignore[type-arg]
        self.accepted: list[tuple[str, dict]] = []  # type: ignore[type-arg]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        self.seen.append((request.url.host, body))
        code = self.code.get(request.url.host, 200)
        if code == 200:
            self.accepted.append((request.url.host, body))
        return httpx.Response(code)

    def to(self, host: str) -> list[dict]:  # type: ignore[type-arg]
        return [b for h, b in self.accepted if h == f"{host}.test"]


def three() -> list[NotifierConfig]:
    """A channel, a second one and an on-call tool."""
    return [
        cfg(),
        cfg("gotify", "https://gotify.test", token="t" * 20),
        cfg("pagerduty", "https://pager.test/v2", token="t" * 20),
    ]


async def test_one_not_found_answer_does_not_cost_the_alert() -> None:
    server = Server()
    codes = [404]
    store = Store(":memory:")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "ntfy.test" and codes:
            return httpx.Response(codes.pop())
        return server(request)

    box = outbox(store, three()[:2], handler)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert rows(store) == [("opened", "pending")]
    await box.deliver_pending(at(29))
    assert server.to("ntfy") == []
    await box.deliver_pending(at(30))
    [got] = server.to("ntfy")
    assert got["message"] != "The details are in monaitoring."
    assert box.failing(at(3600)) == []
    assert rows(store, "gotify:1") == [("opened", "sent")]  # no warning


async def test_refusals_are_tried_again_after_30_s_2_min_5_min_then_every_15_min() -> None:
    tries: list[float] = []
    clock = 0.0

    def handler(request: httpx.Request) -> httpx.Response:
        tries.append(clock)
        return httpx.Response(403)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    box.enqueue(opened(store), T0)
    for t in range(0, 2300, 5):
        clock = float(t)
        await box.deliver_pending(at(t))
    assert tries == [0, 30, 150, 450, 1350, 2250]


async def test_the_first_refusal_after_time_outs_waits_30_s() -> None:
    answers: list[int] = [0] * 5 + [404]
    tries: list[float] = []
    clock = 0.0

    def handler(request: httpx.Request) -> httpx.Response:
        tries.append(clock)
        code = answers.pop(0) if answers else 200
        if not code:
            raise httpx.ConnectTimeout("no", request=request)
        return httpx.Response(code)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    box.enqueue(opened(store), T0)
    for t in range(0, 900, 5):
        clock = float(t)
        await box.deliver_pending(at(t))
    assert rows(store) == [("opened", "sent")]
    assert tries[6] - tries[5] == 30


async def test_a_wrong_key_is_reported_warned_once_and_everything_arrives_later() -> None:
    server = Server(ntfy=403)
    store = Store(":memory:")
    box = outbox(store, three(), server)
    box.enqueue(opened(store, "a"), T0)
    box.enqueue(opened(store, "b"), T0)
    await run(box, 0, 150)
    assert box.failing(at(299)) == []
    [(name, error, since, waiting)] = box.failing(at(300))
    assert (name, error, since, waiting) == ("ntfy:0", "HTTP 403", T0, 2)
    await run(box, 5, 3600)
    [warning] = [b for b in server.to("gotify") if b["title"].startswith("Alerts to")]
    assert warning["title"] == "Alerts to ntfy:0 are not arriving"
    assert "(HTTP 403)" in warning["message"] and "24 hours" in warning["message"]
    assert "2 messages were waiting" in warning["message"]
    assert TOPIC not in json.dumps(warning)
    assert not [b for b in server.to("pager") if "not arriving" in json.dumps(b)]

    # A restart in between: everything is due at once, and there is no second warning.
    box = outbox(store, three(), server)
    store.release_waiting(at(3700))
    await run(box, 3700, 4200)
    assert len([b for b in server.to("gotify") if b["title"].startswith("Alerts to")]) == 1

    server.code.clear()
    box = outbox(store, three(), server)
    store.release_waiting(at(4300))
    await box.deliver_pending(at(4300))
    assert [state for _, state in rows(store)] == ["sent", "sent"]
    assert box.failing(at(9999)) == []
    assert all(b["message"] != "The details are in monaitoring." for b in server.to("ntfy"))


async def test_the_next_warning_is_a_day_later() -> None:
    server = Server(ntfy=403)
    store = Store(":memory:")
    box = outbox(store, three()[:2], server)
    box.enqueue(opened(store, "a"), T0)
    await run(box, 0, 3600)
    box.enqueue(opened(store, "b"), at(86400 + 600))
    await run(box, 86400 + 600, 86400 + 3600)
    assert len([b for b in server.to("gotify") if "not arriving" in b["title"]]) == 2


async def test_no_warning_when_both_channels_are_dead_and_come_back() -> None:
    server = Server(ntfy=503, gotify=503)
    store = Store(":memory:")
    box = outbox(store, three()[:2], server)
    box.enqueue(opened(store), T0)
    await run(box, 0, 3600)
    assert len(box.failing(at(3600))) == 2
    server.code.clear()
    await run(box, 3600, 4200)
    assert [k for k, _ in rows(store) + rows(store, "gotify:1")] == ["opened", "opened"]
    assert box.failing(at(4200)) == []


async def test_a_waiting_warning_is_dropped_when_the_channel_works_again() -> None:
    server = Server(ntfy=404)
    store = Store(":memory:")
    box = outbox(store, three()[:2], server)
    box.enqueue(opened(store), T0)
    await run(box, 0, 30)
    server.code["gotify.test"] = 503  # the warning cannot go out yet
    await run(box, 400, 450)
    assert rows(store, "gotify:1")[-1] == ("channel_failing", "pending")
    server.code.clear()
    await box.deliver_pending(at(1000))
    assert rows(store, "gotify:1")[-1] == ("channel_failing", "superseded")


def telegram_rejects(request: httpx.Request) -> httpx.Response:
    return httpx.Response(400, json={"ok": False, "description": "Bad Request: chat not found"})


async def test_a_wrong_telegram_chat_loses_nothing_for_a_day(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = Store(":memory:")
    telegram = cfg("telegram", None, token=BOT, chat_id=CHAT)
    box = outbox(store, [telegram], telegram_rejects)
    box.enqueue(opened(store), T0)
    await run(box, 0, 86400 - 1000, 900)
    assert rows(store, "telegram:0") == [("opened", "pending")]
    [(_, error, _, _)] = box.failing(at(900))
    assert CHAT not in error + caplog.text and BOT not in error + caplog.text
    await run(box, 86400, 86400 + 1800, 900)
    assert rows(store, "telegram:0") == [("opened", "failed")]


@pytest.mark.parametrize("code, word", [(400, "�"), (403, "drop table")])
async def test_a_refused_text_arrives_short_and_the_others_in_full(
    code: int, word: str, caplog: pytest.LogCaptureFixture
) -> None:
    got: list[dict] = []  # type: ignore[type-arg]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if word in body["message"]:
            return httpx.Response(code)
        got.append(body)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    store.enqueue_notification(
        incident_id=None,
        ts=T0,
        kind="opened",
        priority="default",
        notifier="ntfy:0",
        title="bad one",
        body=f"text with {word}",
        payload={},
    )
    for i in range(3):
        box.enqueue(opened(store, f"good-{i}"), T0)
    with caplog.at_level(logging.WARNING):
        await run(box, 0, 1800)
    assert [state for _, state in rows(store)] == ["sent"] * 4
    short = [b for b in got if b["message"] == "The details are in monaitoring."]
    assert [b["title"] for b in short] == ["bad one"]
    assert len(got) == 4
    assert caplog.text.count("are not getting through") <= 1
    assert caplog.text.count("work again") <= 1


async def test_a_webhook_gives_up_an_event_it_cannot_use_and_takes_the_next() -> None:
    got: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        event = json.loads(request.content)["event"]
        if event == "opened":
            return httpx.Response(400)
        got.append(event)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", "https://hook.test/x")], handler)
    event = opened(store)
    box.enqueue(event, T0)
    box.enqueue(Event(EventKind.RECOVERED, event.incident, notify=True), T0)
    await box.deliver_pending(T0)
    assert rows(store, "webhook:0") == [("opened", "failed"), ("recovered", "sent")]
    assert got == ["recovered"]


async def test_greylisting_keeps_the_mail(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeSMTP:
        code = 450

        def __init__(self, *a: object, **kw: object) -> None:
            pass

        def __enter__(self) -> "FakeSMTP":
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def starttls(self, **kw: object) -> None:
            pass

        def send_message(self, mail: object) -> None:
            raise smtplib.SMTPRecipientsRefused({"b@mail.test": (self.code, b"later")})

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    email = cfg("email", None, smtp_host="m.test", from_address="a@mail.test", to=["b@mail.test"])
    for code, refused in ((450, False), (550, True)):
        FakeSMTP.code = code
        with pytest.raises(NotifierError) as err:
            await EmailNotifier("email:0", email).send(Message("test", "t", "b", "low", 0, {}))
        assert err.value.refused is refused


async def test_an_unreadable_url_file_counts_for_the_channel(tmp_path: Path) -> None:
    store = Store(":memory:")
    box = outbox(store, [cfg("ntfy", None, url_file=tmp_path / "gone")], Server())
    box.enqueue(opened(store), T0)
    await run(box, 0, 60)
    [(_, error, _, _)] = box.failing(at(300))
    assert error == "url_file could not be read"


class _State:
    write_error: str | None = "disk full"
    write_error_since = T0
    write_error_busy = False
    recovered_at = None


async def test_the_storage_alert_is_tried_again_after_a_refusal(tmp_path: Path) -> None:
    server = Server(ntfy=404)
    client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    alarm = StorageAlarm(_State(), {n.name: n for n in build_notifiers([cfg()], client)}, tmp_path)
    await alarm.update(T0)
    server.code.clear()
    await alarm.update(T0 + timedelta(seconds=15))
    assert len(server.seen) == 1  # not every 15 s: each may be a failed login
    await alarm.update(T0 + REFUSED_RETRY)
    assert len(server.to("ntfy")) == 1
    await alarm.update(T0 + REFUSED_RETRY + timedelta(seconds=15))
    assert len(server.seen) == 2  # told


async def test_health_overview_settings_metrics_and_a_test_that_gets_through(
    tmp_path: Path,
) -> None:
    config = Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        notify=[cfg()],
        metrics={"enabled": True},  # type: ignore[arg-type]
        heartbeat={"url": "https://beat.test/x"},  # type: ignore[arg-type]
    )
    server = Server(ntfy=403)
    client = httpx.AsyncClient(transport=httpx.MockTransport(server))
    app = create_app(config, start_background=False, store=Store(":memory:"), http_client=client)
    async with app.router.lifespan_context(app):
        monitor = app.state.monitor
        await monitor.emit(
            Signal(source="probe", subject="web", status=SignalStatus.FAILING, message="x")
        )
        earlier = datetime.now(UTC) - timedelta(minutes=10)
        monitor.store.release_waiting(earlier)
        for seconds in (0, 30, 150):  # three failed tries
            await monitor.outbox.deliver_pending(earlier + timedelta(seconds=seconds))
        admin = {"Authorization": f"Bearer {(tmp_path / 'admin-token').read_text().strip()}"}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            health = await c.get("/api/health")
            assert health.status_code == 503
            assert health.json()["reason"] == "notifications via ntfy:0 are not arriving: HTTP 403"
            [failing] = health.json()["failing"]
            assert failing["notifier"] == "ntfy:0" and failing["waiting"] == 1
            for path in ("/api/overview", "/api/settings"):
                answer = await c.get(path)
                assert answer.json()["failing"] == [failing]
                assert TOPIC not in answer.text
            metrics = (await c.get("/metrics")).text
            assert 'monaitoring_notifier_failing{notifier="ntfy:0"} 1.0' in metrics
            assert TOPIC not in health.text + metrics
            assert not await monitor.heartbeat_once()

            # A test that fails changes nothing; one that gets through clears it all.
            await c.post("/api/notify/test", headers=admin)
            assert (await c.get("/api/health")).status_code == 503
            server.code.clear()
            await c.post("/api/notify/test", headers=admin)
            assert (await c.get("/api/health")).json()["status"] == "ok"
            await monitor.outbox.deliver_pending()
            assert rows(monitor.store) == [("opened", "sent")]
            metrics = (await c.get("/metrics")).text
            assert 'monaitoring_notifier_failing{notifier="ntfy:0"} 0.0' in metrics


async def test_after_a_restart_a_tried_message_is_due_at_once() -> None:
    server = Server(ntfy=401)
    store = Store(":memory:")
    box = outbox(store, [cfg()], server)
    box.enqueue(opened(store), T0)
    await run(box, 0, 600)  # now resting for 15 min
    server.code.clear()
    box = outbox(store, [cfg()], server)
    assert await box.deliver_pending(at(601)) == 0
    store.release_waiting(at(601))
    assert await box.deliver_pending(at(601)) == 1


SHORT = "The details are in monaitoring."


async def test_a_new_alert_during_the_rest_after_refusals_arrives_in_full() -> None:
    server = Server(ntfy=403)
    store = Store(":memory:")
    box = outbox(store, [cfg()], server)
    box.enqueue(opened(store, "old"), T0)
    await run(box, 0, 30)  # refused twice, resting for 2 minutes
    server.code.clear()
    box.enqueue(opened(store, "new"), at(65))
    await box.deliver_pending(at(65))
    first = server.to("ntfy")[0]
    assert first["title"].startswith("new") and first["message"] != SHORT


@pytest.mark.parametrize("code", [401, 404, 405, 407, 410])
async def test_a_refusal_of_the_address_or_key_never_shortens(code: int) -> None:
    server = Server(ntfy=code)
    store = Store(":memory:")
    box = outbox(store, [cfg()], server)
    box.enqueue(opened(store), T0)
    await run(box, 0, 149)
    server.code.clear()
    await box.deliver_pending(at(150))  # the third try
    [got] = server.to("ntfy")
    assert got["message"] != SHORT
    assert all(body["message"] != SHORT for _, body in server.seen)


async def test_three_not_found_answers_then_the_alert_arrives_in_full() -> None:
    codes = [404] * 3
    got: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if codes:
            return httpx.Response(codes.pop())
        got.append(json.loads(request.content)["message"])
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg()], handler)
    box.enqueue(opened(store), T0)
    await run(box, 0, 600)
    assert len(got) == 1 and got[0] != SHORT


async def test_one_failed_try_and_a_long_sleep_is_not_an_outage() -> None:
    server = Server(ntfy=503)
    store = Store(":memory:")
    box = outbox(store, three()[:2], server)
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    woke = 8 * 3600
    assert box.failing(at(woke)) == []
    await box.deliver_pending(at(woke))  # the network is not there yet
    assert box.failing(at(woke)) == []
    assert not [b for b in server.to("gotify") if "not arriving" in b["title"]]


async def test_one_given_up_webhook_event_is_not_a_broken_channel() -> None:
    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", "https://hook.test/x")], Server(hook=400))
    box.enqueue(opened(store), T0)
    await box.deliver_pending(T0)
    assert rows(store, "webhook:0") == [("opened", "failed")]
    assert box.failing(at(3600)) == []


async def test_the_count_of_refusals_stays_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notifiers, "REFUSALS_KEPT", 3)
    box = outbox(Store(":memory:"), [cfg()], Server())
    for row_id in (1, 2, 3, 1, 4, 5):
        box._count_refusal(row_id)
    assert box._refused == {1: 2, 4: 1, 5: 1}
