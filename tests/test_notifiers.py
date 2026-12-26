import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring.app import Monitor, create_app
from monaitoring.config import Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.notifier_ids import known_notifiers
from monaitoring.notifiers import Outbox, build_notifiers, render
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.store import MIGRATIONS, Store

from .helpers import baseline_signal, signal_at, unit_signal, until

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


async def test_a_replaced_notifier_does_not_keep_health_red(tmp_path: Path) -> None:
    """Issue #35: Slack answers 404, the entry is changed to ntfy, the alerts arrive."""

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404 if request.url.host == "slack.test" else 200)

    client = httpx.AsyncClient(transport=httpx.MockTransport(answer))

    def config(notify: dict[str, str]) -> Config:
        return Config.model_validate(
            {
                "server": {"state_dir": str(tmp_path)},
                "notify": [notify],
                "heartbeat": {"url": "https://beat.test/ping"},
            }
        )

    async def alert(monitor: Monitor, subject: str) -> None:
        await monitor.emit(
            Signal(
                source="probe",
                subject=subject,
                status=SignalStatus.FAILING,
                message="HTTP 503",
                severity=Severity.MAJOR,
                ts=utcnow(),
            )
        )

    old = config({"type": "slack", "url": "https://slack.test/hook"})
    app = create_app(old, start_background=False, http_client=client)
    async with app.router.lifespan_context(app):
        monitor: Monitor = app.state.monitor
        await alert(monitor, "one")
        await monitor.outbox.deliver_pending(utcnow())
        # Given up, as after a day of retries.
        await monitor.outbox.deliver_pending(utcnow() + timedelta(days=2))
        assert monitor.store.notification_counts()[1] == 1

    new = config({"type": "ntfy", "url": "https://ntfy.test/topic"})
    app = create_app(new, start_background=False, http_client=client)
    async with app.router.lifespan_context(app):
        monitor = app.state.monitor
        await alert(monitor, "two")
        await monitor.outbox.deliver_pending(utcnow())
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as http:
            health = await http.get("/api/health")
        assert health.status_code == 200, health.text
        assert await monitor.heartbeat_once()


# -- names, and messages that follow their notifier across config changes (issue #35) -----


def topic(path: str, **kw: object) -> dict[str, object]:
    return {"type": "ntfy", "url": f"https://ntfy.test/{path}", **kw}


class Sent:
    """What arrived where: (ntfy topic or host, title)."""

    def __init__(self) -> None:
        self.got: list[tuple[str, str]] = []
        self.broken: set[str] = set()
        self.client = httpx.AsyncClient(transport=httpx.MockTransport(self))

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else {}
        where = body.get("topic", request.url.host)
        if where in self.broken:
            return httpx.Response(404)
        self.got.append((where, body.get("title", "")))
        return httpx.Response(200)


@asynccontextmanager
async def started(
    state: Path, sent: Sent, *notify: dict[str, object], **kw: object
) -> AsyncIterator[Monitor]:
    """One run of monaitoring on the database in `state`."""
    config = Config.model_validate({"server": {"state_dir": str(state)}, "notify": notify})
    app = create_app(config, start_background=False, http_client=sent.client, **kw)  # type: ignore[arg-type]
    async with app.router.lifespan_context(app):
        yield app.state.monitor


def queue(store: Store, notifier: str, title: str) -> int:
    return store.enqueue_notification(
        incident_id=None,
        ts=utcnow(),
        kind="digest",
        priority="low",
        notifier=notifier,
        title=title,
        body="b",
        payload={},
    )


def states(store: Store) -> list[tuple[str, str, str]]:
    query = "SELECT title, notifier, state FROM notifications ORDER BY id"
    return [tuple(r) for r in store._all(query)]


A, B = topic("a"), topic("b")


@pytest.mark.parametrize(
    ("after", "arrives"),
    [
        pytest.param([A, B], {("a", "for-a"), ("b", "for-b")}, id="unchanged"),
        pytest.param([B, A], {("a", "for-a"), ("b", "for-b")}, id="places changed"),
        pytest.param([B], {("b", "for-b")}, id="first removed"),
        pytest.param([topic("a2"), B], {("a2", "for-a"), ("b", "for-b")}, id="one corrected"),
        pytest.param([B, topic("a2")], {("a2", "for-a"), ("b", "for-b")}, id="corrected, moved"),
        pytest.param(
            [topic("a2"), topic("b2")], {("a2", "for-a"), ("b2", "for-b")}, id="server moved"
        ),
        pytest.param([topic("b2")], set(), id="one removed, other corrected"),
        pytest.param(
            [B, topic("a", name="phone")], {("a", "for-a"), ("b", "for-b")}, id="named and moved"
        ),
        pytest.param([], set(), id="none left"),
    ],
)
async def test_waiting_messages_follow_their_notifier(
    tmp_path: Path, after: list[dict[str, object]], arrives: set[tuple[str, str]]
) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, B) as monitor:
        queue(monitor.store, "ntfy", "for-a")
        queue(monitor.store, "ntfy-2", "for-b")
    async with started(tmp_path, sent, *after) as monitor:
        await monitor.outbox.deliver_pending()
        assert set(sent.got) == arrives and len(sent.got) == len(arrives)
        cancelled = {t for t, _, state in states(monitor.store) if state == "cancelled"}
        assert cancelled == {"for-a", "for-b"} - {title for _, title in arrives}
        assert monitor.store.notification_counts() == (0, 0)


async def test_a_removed_notifier_stays_cancelled_and_its_name_is_free(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A) as monitor:
        monitor.store.mark_failed_attempt(queue(monitor.store, "ntfy", "lost"), "HTTP 404", None)
        queue(monitor.store, "ntfy", "waiting")
        assert monitor.store.notification_counts() == (1, 1)
    async with started(tmp_path, sent) as monitor:
        assert monitor.store.notification_counts() == (0, 0)
    async with started(tmp_path, sent, A) as monitor:  # the old list again
        await monitor.outbox.deliver_pending()
        assert sent.got == [] and monitor.store.notification_counts() == (0, 0)
        assert states(monitor.store) == [
            ("lost", "ntfy (removed)", "failed"),
            ("waiting", "ntfy (removed)", "cancelled"),
        ]


async def test_a_name_given_later_takes_the_history_along(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A) as monitor:
        monitor.store.mark_failed_attempt(queue(monitor.store, "ntfy", "lost"), "HTTP 404", None)
    async with started(tmp_path, sent, topic("a", name="phone")) as monitor:
        assert states(monitor.store) == [("lost", "phone", "failed")]
        assert monitor.store.notification_counts() == (0, 1)
    # The name stays with a new address, also next to a new entry of the same type.
    async with started(tmp_path, sent, B, topic("a2", name="phone")) as monitor:
        assert states(monitor.store) == [("lost", "phone", "failed")]


async def test_the_same_topic_twice(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, A) as monitor:
        queue(monitor.store, "ntfy", "first")
        queue(monitor.store, "ntfy-2", "second")
    async with started(tmp_path, sent, A, A) as monitor:
        assert [n for _, n, _ in states(monitor.store)] == ["ntfy", "ntfy-2"]
        await monitor.outbox.deliver_pending()
        assert sorted(sent.got) == [("a", "first"), ("a", "second")]


@pytest.mark.parametrize("key", ["gone", "unusable"])
async def test_without_the_key_file_it_still_starts_and_matches_in_order(
    tmp_path: Path, key: str, caplog: pytest.LogCaptureFixture
) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, B) as monitor:
        queue(monitor.store, "ntfy", "for-a")
        queue(monitor.store, "ntfy-2", "for-b")
    path = tmp_path / "notifier-key"
    assert path.stat().st_mode & 0o777 == 0o600
    path.unlink()
    if key == "unusable":
        path.mkdir()
    async with started(tmp_path, sent, A, B) as monitor:
        await monitor.outbox.deliver_pending()
        assert sorted(sent.got) == [("a", "for-a"), ("b", "for-b")]
    assert ("notifier-key" in caplog.text and "cannot use" in caplog.text) == (key == "unusable")


async def test_a_second_start_writes_nothing_and_no_address_is_stored(tmp_path: Path) -> None:
    notify = [topic("private-topic"), {"type": "slack", "url_file": str(tmp_path / "missing")}]
    config = Config.model_validate({"notify": notify})
    store = Store(tmp_path / "m.db")
    store.sync_notifiers(known_notifiers(config.notify, tmp_path))
    before = store._conn.total_changes
    store.sync_notifiers(known_notifiers(config.notify, tmp_path))
    assert store._conn.total_changes == before
    dump = "\n".join(store._conn.iterdump())
    assert "private-topic" not in dump and "ntfy.test" not in dump and "missing" not in dump


def database_of_the_version_before(path: Path) -> None:
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:10]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=10")
    now = utcnow().isoformat()
    warning = json.dumps({"notifier": "slack:1"})
    for title, notifier, state, kind, payload in [
        ("ntfy sent", "ntfy:0", "sent", "digest", "{}"),
        ("ntfy failed", "ntfy:0", "failed", "digest", "{}"),
        ("ntfy waiting", "ntfy:0", "pending", "digest", "{}"),
        ("slack sent", "slack:1", "sent", "digest", "{}"),
        ("slack failed", "slack:1", "failed", "digest", "{}"),
        ("slack waiting", "slack:1", "pending", "digest", "{}"),
        ("Alerts to slack:1 are not arriving", "ntfy:0", "pending", "channel_failing", warning),
    ]:
        conn.execute(
            "INSERT INTO notifications(ts,kind,priority,notifier,title,body,payload,state,"
            "next_attempt_at) VALUES (?,?,'low',?,?,'b',?,?,?)",
            (now, kind, notifier, title, payload, state, now),
        )
    conn.commit()
    conn.close()


SLACK = {"type": "slack", "url": "https://slack.test/hook"}


async def test_rows_of_an_older_version_get_the_new_names_once(tmp_path: Path) -> None:
    database_of_the_version_before(tmp_path / "monaitoring.db")
    sent = Sent()
    async with started(tmp_path, sent, A, SLACK) as monitor:
        assert {(n, s) for t, n, s in states(monitor.store) if t.startswith("slack")} == {
            ("slack", "sent"),
            ("slack", "failed"),
            ("slack", "pending"),
        }
        assert {n for t, n, _ in states(monitor.store) if not t.startswith("slack")} == {"ntfy"}
        [warning] = [r for r in monitor.store._all("SELECT * FROM notifications WHERE id=7")]
        assert warning["title"] == "Alerts to slack are not arriving"
        assert json.loads(warning["payload"]) == {"notifier": "slack"}
        assert monitor.store.has_channel_warning("slack", utcnow() - timedelta(days=1))
        assert monitor.store.notification_counts()[1] == 2  # newer than the last sent ones
    # Once only: a later start does not read the old positions again.
    async with started(tmp_path, sent, SLACK, A) as monitor:
        assert monitor.store.notification_counts()[1] == 2


async def test_old_rows_of_a_replaced_entry_are_cancelled(tmp_path: Path) -> None:
    database_of_the_version_before(tmp_path / "monaitoring.db")
    sent = Sent()
    async with started(tmp_path, sent, A, topic("b")) as monitor:  # slack is now ntfy
        got = {t: (n, s) for t, n, s in states(monitor.store)}
        assert got["slack waiting"] == ("slack:1 (removed)", "cancelled")
        assert got["slack failed"] == ("slack:1 (removed)", "failed")
        assert got["Alerts to slack:1 are not arriving"] == ("ntfy", "cancelled")
        assert monitor.store.notification_counts()[1] == 1  # only the ntfy one


async def test_a_full_disk_at_the_start_holds_delivery_back(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, B) as monitor:
        queue(monitor.store, "ntfy", "for-a")
    store = Store(tmp_path / "monaitoring.db")
    store._conn.execute("PRAGMA query_only=1")
    async with started(tmp_path, sent, B, A, store=store) as monitor:
        with pytest.raises(sqlite3.OperationalError):
            await monitor.outbox.deliver_pending()
        with pytest.raises(sqlite3.OperationalError):
            monitor.outbox.enqueue_message(
                kind="digest", title="t", body="b", priority="low", payload={}
            )
        assert sent.got == [] and states(store) == [("for-a", "ntfy", "pending")]
        store._conn.execute("PRAGMA query_only=0")
        await monitor.outbox.deliver_pending()
        assert sent.got == [("a", "for-a")]


KILLED_IN_THE_MIDDLE = """
import os, sys
from pathlib import Path
from monaitoring.config import Config
from monaitoring.notifier_ids import known_notifiers
from monaitoring.store import Store

state = Path(sys.argv[1])
notify = [{"type": "ntfy", "url": "https://ntfy.test/" + t} for t in ("b", "a")]
store = Store(state / "monaitoring.db")
store._conn.set_trace_callback(
    lambda sql: os._exit(9) if sql.startswith("DELETE FROM notifiers") else None
)
store.sync_notifiers(known_notifiers(Config.model_validate({"notify": notify}).notify, state))
"""


async def test_a_kill_during_the_start_changes_nothing(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, B) as monitor:
        queue(monitor.store, "ntfy", "for-a")
        queue(monitor.store, "ntfy-2", "for-b")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    command = [sys.executable, "-c", KILLED_IN_THE_MIDDLE, str(tmp_path)]
    done = await asyncio.to_thread(subprocess.run, command, env=env, timeout=60, check=False)
    assert done.returncode == 9
    async with started(tmp_path, sent, B, A) as monitor:
        await monitor.outbox.deliver_pending()
        assert sorted(sent.got) == [("a", "for-a"), ("b", "for-b")]


async def test_send_test_ends_what_was_given_up(tmp_path: Path) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A) as monitor:
        later = queue(monitor.store, "ntfy", "still waiting")
        monitor.store.mark_failed_attempt(queue(monitor.store, "ntfy", "lost"), "HTTP 404", None)
        assert monitor.store.notification_counts()[1] == 1
        rows = len(states(monitor.store))
        monitor.outbox.note_success("ntfy")
        assert monitor.store.notification_counts()[1] == 0
        assert len(states(monitor.store)) == rows  # no made-up row
    async with started(tmp_path, sent, A) as monitor:  # also after a restart
        assert monitor.store.notification_counts()[1] == 0
        # A failure after the test counts, also of a message that was queued before it.
        monitor.store.mark_failed_attempt(later, "HTTP 404", None)
        assert monitor.store.notification_counts()[1] == 1


@pytest.mark.parametrize("kept", [True, False])
async def test_a_warning_follows_the_notifier_it_is_about(tmp_path: Path, kept: bool) -> None:
    sent = Sent()
    async with started(tmp_path, sent, A, B) as monitor:
        store = monitor.store
        store.enqueue_notification(
            incident_id=None,
            ts=utcnow(),
            kind="channel_failing",
            priority="default",
            notifier="ntfy",
            title="Alerts to ntfy-2 are not arriving",
            body="It is sent when ntfy-2 works again.",
            payload={"notifier": "ntfy-2"},
        )
    async with started(tmp_path, sent, A, *([topic("b", name="phone")] if kept else [])) as monitor:
        [row] = monitor.store._all("SELECT * FROM notifications")
        yesterday = utcnow() - timedelta(days=1)
        if kept:  # no second warning on the same day
            assert row["title"] == "Alerts to phone are not arriving"
            assert row["body"] == "It is sent when phone works again."
            assert monitor.store.has_channel_warning("phone", yesterday)
        else:
            assert row["state"] == "cancelled"
            assert not monitor.store.has_channel_warning("ntfy-2", yesterday)


async def test_a_fixed_address_and_a_test_message_recover_health(tmp_path: Path) -> None:
    sent = Sent()
    sent.broken.add("typo")
    async with started(tmp_path, sent, topic("typo")) as monitor:
        queue(monitor.store, "ntfy", "lost")
        await monitor.outbox.deliver_pending(utcnow())
        await monitor.outbox.deliver_pending(utcnow() + timedelta(days=2))
        assert monitor.store.notification_counts() == (0, 1)
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}, "notify": [A]})
    app = create_app(config, start_background=False, http_client=sent.client)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as http:
            assert (await http.get("/api/health")).status_code == 503
            token = (tmp_path / "admin-token").read_text().strip()
            auth = {"Authorization": f"Bearer {token}"}
            test = await http.post("/api/notify/test", headers=auth)
            assert test.json() == [{"notifier": "ntfy", "ok": True, "error": None}]
            assert (await http.get("/api/health")).status_code == 200


ALICE = topic("a", name="alice")


@pytest.mark.parametrize(
    ("before", "after", "arrives"),
    [
        pytest.param(ALICE, topic("x", name="bob"), [], id="another name"),
        pytest.param(ALICE, topic("x"), [], id="name dropped"),
        pytest.param(A, topic("x", name="phone"), [("x", "waiting")], id="name added"),
    ],
)
async def test_a_chosen_name_says_which_channel_it_is(
    tmp_path: Path,
    before: dict[str, object],
    after: dict[str, object],
    arrives: list[tuple[str, str]],
) -> None:
    sent = Sent()
    async with started(tmp_path, sent, before) as monitor:
        queue(monitor.store, str(before.get("name", "ntfy")), "waiting")
    async with started(tmp_path, sent, after) as monitor:
        await monitor.outbox.deliver_pending()
        assert sent.got == arrives
        [(_, _, state)] = states(monitor.store)
        assert state == ("sent" if arrives else "cancelled")


async def test_what_was_given_up_is_named(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    config = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "notify": [A, topic("b", name="phone")],
            "heartbeat": {"url": "https://beat.test/ping"},
        }
    )
    app = create_app(config, start_background=False, http_client=Sent().client)
    async with app.router.lifespan_context(app):
        monitor: Monitor = app.state.monitor
        for name in ("phone", "ntfy", "phone"):
            monitor.store.mark_failed_attempt(queue(monitor.store, name, "lost"), "no", None)
        assert monitor.store.given_up() == {"ntfy": 1, "phone": 2}
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as http:
            health = (await http.get("/api/health")).json()
        assert health["notifications_failed"] == 3
        assert health["reason"] == "3 notifications via ntfy, phone were given up on"
        assert not await monitor.heartbeat_once()
        assert "3 notification(s) via ntfy, phone could not be delivered" in caplog.text
        monitor.send_digest(utcnow())
        [digest] = monitor.store.list_digests()
        assert "3 notifications via ntfy, phone could not be delivered" in digest["body"]


# -- a stop while a message is on its way (issue #171) ----------------------------------


def quiet_config(tmp_path: Path, url: str) -> Config:
    """No detectors: only the loops of monaitoring itself run, and a webhook."""
    off = {
        name: {"enabled": False}
        for name in ("probes", "tls", "dns", "systemd", "resources", "pressure", "journal")
    }
    return Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "detectors": off | {"containers": {"enabled": False}, "network": {"enabled": False}},
            "settle": {"enabled": False},
            "notify": [{"type": "webhook", "url": url}],
        }
    )


def put_in_queue(tmp_path: Path, config: Config, subject: str) -> None:
    store = Store(tmp_path / "monaitoring.db")
    box = Outbox(store, build_notifiers(config.notify, httpx.AsyncClient()), config.notify_rules)
    box.enqueue(opened(store, subject))
    store.close()


def queued_states(tmp_path: Path) -> list[str]:
    store = Store(tmp_path / "monaitoring.db")
    got = [r["state"] for r in store._all("SELECT state FROM notifications ORDER BY id")]
    store.close()
    return got


@asynccontextmanager
async def monaitoring(tmp_path: Path, config: Config) -> AsyncIterator[None]:
    """The program from its start to its stop, as far as the outbox is concerned."""
    app = create_app(config, store=Store(tmp_path / "monaitoring.db"))
    async with app.router.lifespan_context(app):
        yield


async def test_a_stop_waits_for_the_message_that_is_on_its_way(
    tmp_path: Path, web_server, caplog: pytest.LogCaptureFixture
) -> None:
    arrived: list[str] = []
    first = asyncio.Event()

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        arrived.append(path)
        first.set()
        await asyncio.sleep(1)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()

    async with web_server(handle) as url:
        config = quiet_config(tmp_path, url)
        put_in_queue(tmp_path, config, "finance")
        async with monaitoring(tmp_path, config):
            await asyncio.wait_for(first.wait(), 10)
        assert queued_states(tmp_path) == ["sent"]
        # The next message shows that the outbox has had its turn after the start.
        put_in_queue(tmp_path, config, "wiki")
        async with monaitoring(tmp_path, config):
            await until(lambda: len(arrived) >= 2)
        assert len(arrived) == 2
    assert queued_states(tmp_path) == ["sent", "sent"]
    assert "loop outbox stopped" not in caplog.text


async def test_a_stop_does_not_wait_long_and_the_message_is_sent_again(
    tmp_path: Path, web_server, caplog: pytest.LogCaptureFixture
) -> None:
    arrived: list[str] = []

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        arrived.append(path)
        await asyncio.Event().wait()  # never answers

    async with web_server(handle) as url:
        config = quiet_config(tmp_path, url)
        put_in_queue(tmp_path, config, "finance")
        async with monaitoring(tmp_path, config):
            await until(lambda: len(arrived) == 1)
            began = time.monotonic()
        assert 2.5 < time.monotonic() - began < 8  # 3 s; the rest is room for a busy machine
        assert queued_states(tmp_path) == ["pending"]
        assert "still on its way via webhook" in caplog.text
        async with monaitoring(tmp_path, config):
            await until(lambda: len(arrived) == 2)


async def test_a_stop_with_nothing_on_its_way_does_not_wait(tmp_path: Path) -> None:
    config = quiet_config(tmp_path, "http://ntfy.test/hook")
    async with monaitoring(tmp_path, config):
        began = time.monotonic()
    assert time.monotonic() - began < 2.5


# -- retries, newer states and giving up -------------------------------------------------


def _outbox(handler, kind="ntfy", url="https://ntfy.example/alerts", **rules):  # type: ignore[no-untyped-def]
    from monaitoring.notifiers import Outbox, build_notifiers

    store = Store(":memory:")
    cfg = NotifierConfig(type=kind, url=url)  # type: ignore[arg-type]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return store, Outbox(store, build_notifiers([cfg], client), NotifyRules(**rules))


def _event(store, kind, t=0.0):  # type: ignore[no-untyped-def]
    from monaitoring.engine import Event

    engine = Engine(store, NotifyRules())
    if not store.list_incidents():
        engine.process(signal_at(t=t))
    return Event(kind, store.get_incident(1), True)


async def test_a_newer_state_supersedes_an_older_pending_push() -> None:
    """'Down again' was retrying while 'Recovered' was sent, then 'Down again' arrived last."""
    from monaitoring.engine import EventKind

    delivered: list[str] = []
    up = {"v": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if up["v"]:
            delivered.append(request.read().decode())
        return httpx.Response(200 if up["v"] else 500)

    store, box = _outbox(handler)
    box.enqueue(_event(store, EventKind.REOPENED), T0)
    await box.deliver_pending(T0)  # fails, backing off
    up["v"] = True
    box.enqueue(_event(store, EventKind.RECOVERED), T0 + timedelta(seconds=5))
    await box.deliver_pending(T0 + timedelta(seconds=5))
    await box.deliver_pending(T0 + timedelta(seconds=60))  # the old retry comes due
    assert len(delivered) == 1 and "Recovered" in delivered[0]


async def test_recovered_retrying_then_down_again_ends_on_down() -> None:
    from monaitoring.engine import EventKind

    delivered: list[str] = []
    up = {"v": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if up["v"]:
            delivered.append(request.read().decode())
        return httpx.Response(200 if up["v"] else 500)

    store, box = _outbox(handler)
    box.enqueue(_event(store, EventKind.RECOVERED), T0)
    await box.deliver_pending(T0)
    up["v"] = True
    box.enqueue(_event(store, EventKind.REOPENED), T0 + timedelta(seconds=5))
    for t in (5, 60, 600):
        await box.deliver_pending(T0 + timedelta(seconds=t))
    assert len(delivered) == 1 and "Down again" in delivered[0]


async def test_webhooks_keep_every_event_in_order_across_passes() -> None:
    from monaitoring.engine import EventKind

    delivered: list[str] = []
    up = {"v": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if up["v"]:
            delivered.append(__import__("json").loads(request.read())["event"])
        return httpx.Response(200 if up["v"] else 500)

    store, box = _outbox(handler, "webhook", "https://hook.example/x")
    box.enqueue(_event(store, EventKind.REOPENED), T0)
    await box.deliver_pending(T0)
    up["v"] = True
    box.enqueue(_event(store, EventKind.RECOVERED), T0 + timedelta(seconds=5))
    for t in (5, 60, 600):
        await box.deliver_pending(T0 + timedelta(seconds=t))
    assert delivered == ["reopened", "recovered"]


async def test_alerts_survive_a_multi_hour_notifier_outage() -> None:
    """8 attempts with capped backoff gave up after about 36 minutes."""
    from monaitoring.engine import EventKind

    sent: list[str] = []
    up = {"v": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if up["v"]:
            sent.append("x")
        return httpx.Response(200 if up["v"] else 503)

    store, box = _outbox(handler)
    box.enqueue(_event(store, EventKind.OPENED), T0)
    for minute in range(0, 3 * 60, 1):
        await box.deliver_pending(T0 + timedelta(minutes=minute))
    up["v"] = True
    await box.deliver_pending(T0 + timedelta(hours=3, minutes=20))
    assert sent == ["x"]


async def test_giving_up_is_visible_in_health(tmp_path: Path) -> None:
    from monaitoring.app import create_app
    from monaitoring.engine import EventKind

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        notify=[NotifierConfig(type="webhook", url="http://hook.example/x")],  # type: ignore[arg-type]
        notify_rules=NotifyRules(delivery_ttl_s=3600),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    app = create_app(cfg, start_background=False, store=Store(":memory:"), http_client=client)
    async with app.router.lifespan_context(app):
        m = app.state.monitor
        await m.emit(signal_at())
        for minute in range(0, 130, 5):
            await m.outbox.deliver_pending(datetime.now(UTC) + timedelta(minutes=minute))
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            health = (await c.get("/api/health")).json()
    assert health["status"] == "degraded"
    assert health["notifications_failed"] == 1
    assert EventKind.OPENED  # silence unused import


async def test_secret_urls_never_reach_last_error_or_the_public_api() -> None:
    from monaitoring.engine import EventKind

    secret = "https://discord.example/api/webhooks/123/SUPERSECRETTOKEN"
    store, box = _outbox(lambda r: httpx.Response(404), "webhook", secret)
    box.enqueue(_event(store, EventKind.OPENED), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.last_error == "HTTP 404"
    assert "SUPERSECRET" not in (row.last_error or "")


async def test_failure_logs_do_not_contain_the_secret_url(caplog) -> None:  # type: ignore[no-untyped-def]
    import logging

    from monaitoring.engine import EventKind

    secret = "https://discord.example/api/webhooks/123/SUPERSECRETTOKEN"
    store, box = _outbox(lambda r: httpx.Response(500), "webhook", secret)
    box.enqueue(_event(store, EventKind.OPENED), T0)
    with caplog.at_level(logging.DEBUG):
        await box.deliver_pending(T0)
    assert "failed" in caplog.text and "SUPERSECRET" not in caplog.text


# -- the summary of units that were already failed ---------------------------------------


async def test_a_newer_push_for_the_first_unit_does_not_swallow_the_summary() -> None:
    """ntfy keeps only the latest message per incident, and the summary is filed under the
    first baseline incident. It covers the others too, so it must not be superseded."""
    from monaitoring.notifiers import Outbox, build_notifiers

    titles: list[str] = []
    up = {"v": False}

    def ntfy(request: httpx.Request) -> httpx.Response:
        if up["v"]:
            titles.append(json.loads(request.read())["title"])
        return httpx.Response(200 if up["v"] else 503)

    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    cfg = NotifierConfig(type="ntfy", url="https://ntfy.example/t")  # type: ignore[arg-type]
    box = Outbox(
        store,
        build_notifiers([cfg], httpx.AsyncClient(transport=httpx.MockTransport(ntfy))),
        NotifyRules(),
    )
    for unit in ("a.service", "b.service"):
        engine.process(baseline_signal(unit))
    now = T0 + timedelta(seconds=15)
    for event in engine.sweep(now):
        box.enqueue(event, now)
    await box.deliver_pending(now)  # ntfy is down
    engine.process(unit_signal("a.service", 30, SignalStatus.OK))
    later = T0 + timedelta(seconds=30 + 180)
    for event in engine.sweep(later):
        box.enqueue(event, later)  # "Recovered: a.service" for the same incident
    up["v"] = True
    for k in range(0, 3600, 60):
        await box.deliver_pending(later + timedelta(seconds=k))
    assert titles[0] == "2 units were already failed when monaitoring started"
    assert titles[1:] == ["Recovered: a.service: unit was already failed when monaitoring started"]


def test_summary_render_lists_units() -> None:
    from monaitoring.notifiers import render

    engine = Engine(Store(":memory:"), NotifyRules())
    engine.process(baseline_signal("a.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    title, body, priority = render(summary)
    assert title == "1 unit was already failed when monaitoring started"
    assert "a.service" in body and "ignore_units" in body
    assert priority == "default"
