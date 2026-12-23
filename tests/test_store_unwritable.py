"""A full (or broken) state disk must not silence monaitoring: one direct message per
notifier, a degraded health check, no heartbeat, and the normal incident afterwards."""

import json
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring.app import Monitor, create_app
from monaitoring.config import parse_config
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store


class Services:
    """The outside world: two ntfy topics and the heartbeat service."""

    def __init__(self) -> None:
        self.messages: list[dict] = []
        self.pings = 0
        self.down: set[str] = set()  # topics that answer 500

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "ping.test":
            self.pings += 1
            return httpx.Response(200)
        body = json.loads(request.content)
        if body["topic"] in self.down:
            return httpx.Response(500)
        self.messages.append(body)
        return httpx.Response(200)

    def titles(self, topic: str) -> list[str]:
        return [m["title"] for m in self.messages if m["topic"] == topic]


@asynccontextmanager
async def running(state: Path) -> AsyncIterator[tuple[Monitor, Services, httpx.AsyncClient]]:
    services = Services()
    client = httpx.AsyncClient(transport=httpx.MockTransport(services))
    config = parse_config(
        {
            "server": {"state_dir": str(state)},
            "notify": [
                {"type": "ntfy", "url": "https://ntfy.test/one"},
                {"type": "ntfy", "url": "https://ntfy.test/two"},
            ],
            "heartbeat": {"url": "https://ping.test/id"},
        }
    )
    store = Store(state / "monaitoring.db")
    app = create_app(config, start_background=False, store=store, http_client=client)
    async with app.router.lifespan_context(app):
        api = httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://127.0.0.1")
        async with api:
            yield app.state.monitor, services, api


def fill(store: Store) -> None:
    """The same error as a full disk, without root."""
    pages = store._conn.execute("PRAGMA page_count").fetchone()[0]
    store._conn.execute(f"PRAGMA max_page_count={pages}")


def free(store: Store) -> None:
    store._conn.execute("PRAGMA max_page_count=1000000")


def later(**delta: float) -> datetime:
    return utcnow() + timedelta(**delta)


def disk_signal(padding: int = 6000) -> Signal:
    return Signal(
        source="disk",
        subject="/",
        status=SignalStatus.FAILING,
        severity=Severity.CRITICAL,
        message="100% full" + " " * padding,
    )


CANNOT = "monaitoring cannot save anything"
AGAIN = "monaitoring can save again"


async def test_full_disk_alerts_degrades_health_and_recovers(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, api):
        fill(monitor.store)
        for _ in range(3):
            with pytest.raises(sqlite3.OperationalError):
                await monitor.emit(disk_signal())
            await monitor.check_storage()
        for topic in ("one", "two"):
            assert services.titles(topic) == [CANNOT]
        body = services.messages[0]["message"]
        assert "database or disk is full" in body
        assert str(tmp_path) in body and "% full" in body

        health = await api.get("/api/health")
        assert health.status_code == 503
        assert health.json()["status"] == "degraded"
        assert "database or disk is full" in health.json()["reason"]
        assert await monitor.heartbeat_once() is False
        assert services.pings == 0

        free(monitor.store)
        await monitor.check_storage()
        health = await api.get("/api/health")  # back to normal at once
        assert health.status_code == 200 and health.json()["reason"] is None
        assert await monitor.heartbeat_once() is True
        assert services.titles("one") == [CANNOT]  # the all-clear waits 5 minutes
        await monitor.storage.update(later(minutes=6))
        await monitor.storage.update(later(minutes=7))
        for topic in ("one", "two"):
            assert services.titles(topic) == [CANNOT, AGAIN]

        await monitor.emit(disk_signal())  # the next detector check
        assert await monitor.outbox.deliver_pending() == 2
        assert [i.affected for i in monitor.store.list_incidents()] == [["/"]]


async def test_a_small_write_does_not_count_as_recovered(tmp_path: Path) -> None:
    """On a full disk small writes can still fit into pages the database already has."""
    async with running(tmp_path) as (monitor, _services, _api):
        fill(monitor.store)
        with pytest.raises(sqlite3.OperationalError):
            await monitor.emit(disk_signal())
        monitor.store.add_probe_result("web", utcnow(), True, 1.0, 200, None)
        await monitor.check_storage()
        assert monitor.store.write_error is not None


async def test_one_ongoing_problem_is_repeated_every_six_hours(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):
        fill(monitor.store)
        with pytest.raises(sqlite3.OperationalError):
            await monitor.emit(disk_signal())
        await monitor.storage.update(later(hours=5))
        assert services.titles("one") == [CANNOT]
        await monitor.storage.update(later(hours=7))
        assert services.titles("one") == [CANNOT, CANNOT]


async def test_a_new_failure_after_the_all_clear_alerts_at_once(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):

        async def fail(size: int) -> None:
            fill(monitor.store)
            with pytest.raises(sqlite3.OperationalError):
                await monitor.emit(disk_signal(size))  # bigger than the last test write freed

        async def fix() -> None:
            free(monitor.store)
            await monitor.check_storage()

        await fail(6000)
        await fix()
        await fail(200_000)  # within 5 minutes: the user still thinks it is broken
        assert services.titles("one") == [CANNOT]
        await fix()
        await monitor.storage.update(later(minutes=6))
        assert services.titles("one") == [CANNOT, AGAIN]
        await fail(500_000)
        assert services.titles("one") == [CANNOT, AGAIN, CANNOT]


async def test_a_short_lock_alerts_nobody_and_a_lasting_one_does(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):
        monitor.store._conn.execute("PRAGMA busy_timeout=0")
        other = sqlite3.connect(tmp_path / "monaitoring.db", isolation_level=None)
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            await monitor.emit(disk_signal())
        await monitor.check_storage()
        assert services.messages == []
        monitor.store.check_writable()  # 15 s later, still locked
        await monitor.storage.update(later(seconds=16))
        assert services.titles("one") == [CANNOT]
        other.execute("ROLLBACK")
        other.close()


async def test_a_bug_in_a_statement_is_not_taken_for_a_full_disk(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):

        def bug(*args: object, **kwargs: object) -> int:
            raise sqlite3.IntegrityError("FOREIGN KEY constraint failed")

        monitor.store.add_signal = bug  # type: ignore[method-assign]
        with pytest.raises(sqlite3.IntegrityError):
            await monitor.emit(disk_signal())
        del monitor.store.add_signal
        monitor.store.enqueue_notification = bug  # type: ignore[method-assign]
        other = disk_signal()
        other.subject = "/srv"
        with pytest.raises(sqlite3.IntegrityError):
            await monitor.emit(other)
        assert monitor._unqueued == [] and services.messages == []
        with pytest.raises(sqlite3.OperationalError):
            with monitor.store._tx() as c:
                c.execute("SELECT * FROM no_such_table")
        assert monitor.store.write_error is None


async def test_the_test_write_is_once_a_minute_while_all_is_well(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, _services, _api):
        statements: list[str] = []
        monitor.store._conn.set_trace_callback(statements.append)
        for _ in range(4):
            await monitor.check_storage()
        assert statements.count("COMMIT") == 1


async def test_a_notifier_that_is_down_is_tried_again(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):
        services.down.add("two")
        fill(monitor.store)
        with pytest.raises(sqlite3.OperationalError):
            await monitor.emit(disk_signal())
        services.down.clear()
        await monitor.check_storage()
        assert services.titles("one") == [CANNOT]
        assert services.titles("two") == [CANNOT]


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (lambda m, p: m.store._conn.execute("PRAGMA query_only=1"), "readonly database"),
        (lambda m, p: (p / "monaitoring.db").rename(p / "gone.db"), "moved or deleted"),
    ],
)
async def test_read_only_or_moved_database_is_reported(tmp_path: Path, break_it, reason) -> None:
    async with running(tmp_path) as (monitor, services, _api):
        break_it(monitor, tmp_path)
        await monitor.check_storage()  # noticed without any signal
        assert services.titles("one") == [CANNOT]
        assert reason in services.messages[0]["message"]
        assert await monitor.heartbeat_once() is False


async def test_a_push_that_could_not_be_queued_is_sent_later(tmp_path: Path) -> None:
    """The incident was stored but the outbox row was not: nothing else would ever push it."""
    async with running(tmp_path) as (monitor, services, _api):
        monitor.store._conn.execute(
            "CREATE TRIGGER full BEFORE INSERT ON notifications BEGIN SELECT RAISE(ABORT, 'x'); END"
        )
        original = monitor.store.enqueue_notification

        def full(**kwargs: object) -> int:
            monitor.store.write_error = "database or disk is full"
            raise sqlite3.OperationalError("database or disk is full")

        monitor.store.enqueue_notification = full  # type: ignore[method-assign]
        await monitor.emit(disk_signal())
        monitor.store.enqueue_notification = original  # type: ignore[method-assign]
        monitor.store._conn.execute("DROP TRIGGER full")
        await monitor.check_storage()
        await monitor.outbox.deliver_pending()
        assert any("100% full" in t for t in services.titles("one"))


async def test_a_sent_push_is_not_sent_again_while_it_cannot_be_recorded(tmp_path: Path) -> None:
    async with running(tmp_path) as (monitor, services, _api):
        await monitor.emit(disk_signal())
        monitor.store._conn.execute("PRAGMA query_only=1")
        for _ in range(3):
            await monitor.outbox.deliver_pending()
        assert len(services.titles("one")) == 1
        assert len(services.titles("two")) == 1
        monitor.store._conn.execute("PRAGMA query_only=0")
        await monitor.outbox.deliver_pending()
        assert len(services.titles("one")) == 1
        assert monitor.store.notification_counts() == (0, 0)
