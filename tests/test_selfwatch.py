"""Issue #41: monaitoring notices when one of its own checks or loops stops working."""

import asyncio
import importlib
import inspect
import logging
import pkgutil
import sqlite3
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest

from monaitoring import detectors
from monaitoring.app import Monitor, create_app
from monaitoring.config import Config, HeartbeatConfig, NotifierConfig, ServerConfig
from monaitoring.dashboard import services
from monaitoring.detectors.network import NetworkDetector
from monaitoring.engine import Event
from monaitoring.models import Incident, IncidentState, Signal, SignalStatus, utcnow
from monaitoring.selfwatch import CANNOT, Selfwatch, check_limit, supervise
from monaitoring.store import OutboxRow, Store

from .conftest import live_server
from .helpers import Clock


def only_network(tmp_path: Path, **extra: object) -> Config:
    """A config with one detector, so that a test knows every check that runs."""
    off = {
        name: {"enabled": False}
        for name in ("probes", "tls", "dns", "systemd", "resources", "pressure", "journal")
    }
    off["containers"] = {"enabled": False}
    return Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "detectors": off | {"network": {"interval_s": 1}},
            "settle": {"enabled": False},
        }
        | extra
    )


def jump(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """`ahead[0] = 600` moves the monotonic clock on by ten minutes."""
    ahead = [0.0]
    real = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real() + ahead[0])
    return ahead


async def test_a_check_that_always_raises_turns_health_red(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran = asyncio.Event()

    async def check(self: NetworkDetector) -> list[Signal]:
        ran.set()
        raise RuntimeError("boom")

    monkeypatch.setattr(NetworkDetector, "check", check)
    ahead = jump(monkeypatch)
    app = create_app(only_network(tmp_path), store=Store(":memory:"))
    async with app.router.lifespan_context(app):
        await asyncio.wait_for(ran.wait(), 10)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as c:
            assert (await c.get("/api/health")).status_code == 200  # one failure says nothing
            ahead[0] = 600
            answer = await c.get("/api/health")
    assert answer.status_code == 503
    assert "monaitoring cannot check the network: RuntimeError" in answer.json()["reason"]


async def test_an_address_that_is_none_does_not_end_the_heartbeat(tmp_path: Path) -> None:
    address = tmp_path / "heartbeat-url"
    config = only_network(tmp_path, heartbeat={"url_file": str(address)})
    app = create_app(config, start_background=False, store=Store(":memory:"))
    address.write_text("http://a.test/one\nhttp://a.test/two")
    async with app.router.lifespan_context(app):
        assert await app.state.monitor.heartbeat_once() is False


# -- the rules of "broken" ---------------------------------------------------------------


def watch_with_clock() -> tuple[Selfwatch, Clock]:
    clock = Clock()
    return Selfwatch(clock=clock), clock


def broken(watch: Selfwatch) -> list[str]:
    return [b.check for b in watch.broken()]


@pytest.mark.parametrize(
    "interval_s, slow_s, window_s",
    [(1, 0, 300), (60, 0, 300), (200, 0, 600), (6 * 3600, 0, 18 * 3600), (60, 600, 690)],
)
def test_broken_after_five_minutes_or_three_intervals(
    interval_s: float, slow_s: float, window_s: float
) -> None:
    watch, clock = watch_with_clock()
    watch.watch("tls", interval_s=interval_s, slow_s=slow_s)
    watch.failed("tls", ValueError("boom"))  # one failed run is nothing to talk about
    clock.now += window_s - 1
    assert broken(watch) == []
    clock.now += 1
    assert broken(watch) == ["tls"]
    watch.ok("tls")
    assert broken(watch) == [] and watch.healthy("tls")


def test_the_time_limit_of_a_check() -> None:
    assert check_limit(30) == 120
    assert check_limit(60) == 180
    assert check_limit(60, slow_s=10) == 180
    assert check_limit(60, slow_s=600) == 630
    assert check_limit(float("inf")) == 24 * 3600


def test_a_check_that_never_answers_is_broken_without_any_failure() -> None:
    watch, clock = watch_with_clock()
    watch.watch("containers", interval_s=60)
    clock.now += 600
    [check] = watch.broken()
    assert check.title == "monaitoring cannot check the containers"
    assert check.error == "no result for 10 minutes"


def test_an_error_text_holds_no_address_and_is_redacted_before_it_is_cut() -> None:
    watch = Selfwatch(redact=lambda text: text.replace("k" * 40, "[redacted]"))
    text = watch.describe(RuntimeError("x" * 170 + " " + "k" * 40))
    assert "kkk" not in text and len(text) <= 200
    said = watch.describe(RuntimeError("cannot open https://user:pw@ntfy.test/topic now"))
    assert said == "RuntimeError: cannot open [address] now"
    assert watch.describe(httpx.ConnectError("https://ntfy.test/topic")) == "ConnectError"


def test_every_detector_has_a_name_people_understand() -> None:
    found = set()
    for module in pkgutil.iter_modules(detectors.__path__):
        loaded = importlib.import_module(f"monaitoring.detectors.{module.name}")
        for _, cls in inspect.getmembers(loaded, inspect.isclass):
            if "check" in vars(cls) and isinstance(vars(cls).get("name"), str):
                found.add(cls.name)
    assert len(found) >= 12
    assert found <= set(CANNOT), found - set(CANNOT)


# -- the loops -----------------------------------------------------------------------------


async def test_a_loop_that_ends_is_started_again_and_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    watch, clock = watch_with_clock()
    watch.watch("heartbeat", passes=False)
    runs = 0
    third = asyncio.Event()

    async def run() -> None:
        nonlocal runs
        runs += 1
        if runs < 3:
            raise httpx.InvalidURL("https://hc.test/" + "u" * 20)
        third.set()
        await asyncio.Event().wait()

    task = asyncio.create_task(supervise(watch, "heartbeat", run, restart_s=0))
    await asyncio.wait_for(third.wait(), 10)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and "uuuu" not in errors[0].getMessage()
    assert broken(watch) == []
    clock.now += 301  # it runs since then: the two endings are forgotten
    assert broken(watch) == [] and watch.healthy("heartbeat")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


def test_a_loop_that_keeps_ending_is_broken_but_one_end_is_not() -> None:
    watch, clock = watch_with_clock()
    watch.watch("digest", passes=False)
    watch.started("digest")
    watch.ended("digest", RuntimeError("boom"))
    clock.now += 320  # ended once, started again 30 s later, runs since
    watch.started("digest")
    assert broken(watch) == []
    for _ in range(12):
        watch.ended("digest", RuntimeError("boom"))
        clock.now += 30
        watch.started("digest")
    assert broken(watch) == ["digest"]
    clock.now += 300
    assert broken(watch) == []


async def test_a_cancel_from_inside_does_not_end_a_loop_for_ever() -> None:
    watch = Selfwatch()
    again = asyncio.Event()
    runs = 0

    async def run() -> None:
        nonlocal runs
        runs += 1
        if runs == 1:
            raise asyncio.CancelledError  # something inside, nobody stops the monitor
        again.set()
        await asyncio.Event().wait()

    task = asyncio.create_task(supervise(watch, "images", run, restart_s=0))
    await asyncio.wait_for(again.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_outbox_leaves_no_channel_loop_behind(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, _clock):
        started: list[asyncio.Task[None]] = []

        async def repeat(name: str | None, interval_s: float) -> None:
            task = asyncio.current_task()
            assert task is not None
            started.append(task)
            if name is None:
                await asyncio.sleep(0.01)
                raise RuntimeError("boom")
            await asyncio.Event().wait()

        monitor.outbox._repeat = repeat  # type: ignore[method-assign]
        with pytest.raises(RuntimeError):
            await monitor.outbox.run_forever()
        assert len(started) == 2 and all(t.done() for t in started)


# -- the incident --------------------------------------------------------------------------


@asynccontextmanager
async def monitor_for(
    tmp_path: Path, store: Store | None = None, **extra: object
) -> AsyncIterator[tuple[Monitor, Clock]]:
    notify = [{"type": "ntfy", "url": "https://ntfy.test/topic"}]
    config = only_network(tmp_path, notify=notify, **extra)
    async with httpx.AsyncClient() as client:
        monitor = Monitor(config, store or Store(":memory:"), client)
        clock = Clock()
        monitor.selfwatch.clock = clock
        yield monitor, clock


def watched(monitor: Monitor, *names: str) -> None:
    for name in names:
        monitor.selfwatch.watch(name, interval_s=60)


def incidents(monitor: Monitor) -> list[Incident]:
    return monitor.store.list_incidents()


def pushes(monitor: Monitor) -> list[OutboxRow]:
    return monitor.store.due_notifications(utcnow(), 100, notifier="ntfy")


async def test_one_broken_check_is_one_incident_and_one_message(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, clock):
        watched(monitor, "containers")
        monitor.selfwatch.failed("containers", TimeoutError("no answer within 180 s"))
        await monitor.report_checks()
        assert incidents(monitor) == []  # one failed run is nothing
        clock.now += 301
        for _ in range(3):
            await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.title == "monaitoring cannot check the containers"
        assert incident.affected == ["check containers"]
        [push] = pushes(monitor)
        assert push.title == "monaitoring cannot check the containers"
        assert "Look at the log of monaitoring" in push.body
        [signal] = monitor.store.signals_for(incident.id)
        assert signal.message == (
            "monaitoring cannot check the containers: TimeoutError: no answer within 180 s"
        )

        monitor.selfwatch.ok("containers")
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.state is IncidentState.RECOVERED


async def test_all_checks_at_once_are_one_message(tmp_path: Path) -> None:
    names = ("containers", "network", "dns", "resources", "sweep")
    async with monitor_for(tmp_path) as (monitor, clock):
        watched(monitor, *names)
        clock.now += 301
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.title == "monaitoring cannot run several of its checks"
        [push] = pushes(monitor)
        assert push.title == incident.title
        for name in names:
            assert f"check {name}" in push.body

        for name in names[1:]:
            monitor.selfwatch.ok(name)
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.title == "monaitoring cannot check the containers"
        assert incident.state is IncidentState.OPEN

        monitor.selfwatch.ok("containers")
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.state is IncidentState.RECOVERED
        # What the "Recovered" push will name: all of them, not only the last one.
        assert incident.title == "monaitoring cannot run several of its checks"


async def test_a_restart_closes_the_incident_only_with_a_success(tmp_path: Path) -> None:
    store = Store(":memory:")
    async with monitor_for(tmp_path, store) as (monitor, clock):
        watched(monitor, "containers")
        clock.now += 301
        await monitor.report_checks()
    async with monitor_for(tmp_path, store) as (monitor, clock):
        watched(monitor, "containers")
        await monitor.report_checks()  # just started: nothing to say either way
        clock.now += 301
        await monitor.report_checks()  # broken as before: no second message
        [incident] = incidents(monitor)
        assert incident.state is IncidentState.OPEN
        assert len(pushes(monitor)) == 1
        monitor.selfwatch.ok("containers")
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.state is IncidentState.RECOVERED


async def test_a_check_that_was_switched_off_closes_without_recovered(tmp_path: Path) -> None:
    store = Store(":memory:")
    async with monitor_for(tmp_path, store) as (monitor, clock):
        watched(monitor, "containers")
        clock.now += 301
        await monitor.report_checks()
    async with monitor_for(tmp_path, store) as (monitor, clock):
        await monitor.report_checks()
        [incident] = incidents(monitor)
        assert incident.state is IncidentState.RESOLVED
        for event in monitor.engine.sweep(utcnow()):
            monitor.dispatch(event)
        assert [p.kind for p in pushes(monitor)] == ["opened"]


async def test_the_heartbeat_stops_and_says_so_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    async with monitor_for(tmp_path, heartbeat={"url": "http://hc.test/x"}) as (monitor, clock):
        watched(monitor, "sweep")
        clock.now += 301
        assert not await monitor.heartbeat_once()
        assert not await monitor.heartbeat_once()
    assert len([r for r in caplog.records if "heartbeat skipped" in r.getMessage()]) == 1


async def test_a_full_disk_is_not_a_broken_check(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, clock):
        watched(monitor, "containers", "sweep")
        monitor.store.write_error = "database or disk is full"
        full = sqlite3.OperationalError("database or disk is full")
        for _ in range(10):
            clock.now += 60
            monitor.selfwatch.failed("containers", full)
            monitor.selfwatch.failed("sweep", full)
        assert monitor.selfwatch.broken() == []
        monitor.store.write_error = None  # without that alarm it is a failure like any other
        for _ in range(10):
            clock.now += 60
            monitor.selfwatch.failed("containers", full)
        assert "containers" in broken(monitor.selfwatch)


async def test_the_metric_says_which_check_is_broken(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, clock):
        watched(monitor, "containers")
        clock.now += 200
        watched(monitor, "network")
        clock.now += 101
        text = monitor.metrics.render(None)[0].decode()
    assert 'monaitoring_check_failing{check="containers"} 1.0' in text
    assert 'monaitoring_check_failing{check="network"} 0.0' in text


# -- the running program -------------------------------------------------------------------


async def test_a_sweep_that_always_fails_turns_health_red(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("monaitoring.app.SWEEP_INTERVAL_S", 0.01)
    ran = asyncio.Event()

    def sweep(*args: object) -> None:
        ran.set()
        raise RuntimeError("boom")

    monkeypatch.setattr("monaitoring.engine.Engine.sweep", sweep)
    ahead = jump(monkeypatch)
    app = create_app(only_network(tmp_path), store=Store(":memory:"))
    async with app.router.lifespan_context(app):
        await asyncio.wait_for(ran.wait(), 10)
        ahead[0] = 600
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as c:
            answer = (await c.get("/api/health")).json()
    assert "sweep" in [check["check"] for check in answer["checks"]]
    assert "monaitoring cannot follow up on open incidents: RuntimeError" in answer["reason"]


async def test_a_stop_does_not_wait_for_a_hanging_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ran = asyncio.Event()

    async def check(self: NetworkDetector) -> list[Signal]:
        ran.set()
        await asyncio.Event().wait()
        return []

    monkeypatch.setattr(NetworkDetector, "check", check)
    app = create_app(only_network(tmp_path), store=Store(":memory:"))
    async with asyncio.timeout(10):
        async with app.router.lifespan_context(app):
            await ran.wait()


async def test_a_push_is_not_lost_when_the_next_signal_cannot_be_saved(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, clock):
        watched(monitor, "containers", "network")
        clock.now += 301
        process = monitor.engine.process

        def once(signal: Signal) -> list[Event]:
            if signal.subject == "check network":
                raise sqlite3.OperationalError("database or disk is full")
            return process(signal)

        monitor.engine.process = once  # type: ignore[method-assign]
        with pytest.raises(sqlite3.OperationalError):
            await monitor.report_checks()
        assert len(pushes(monitor)) == 1


async def test_its_own_troubles_are_not_services(tmp_path: Path) -> None:
    async with monitor_for(tmp_path) as (monitor, clock):

        def listed() -> list[str]:
            return [s.key for s in services(monitor.store, utcnow(), [], ["ntfy.test"])]

        watched(monitor, "containers")
        before = listed()
        clock.now += 301
        await monitor.report_checks()
        blind = Signal(source="monaitoring", subject="systemd", status=SignalStatus.FAILING)
        await monitor.emit(blind)
        during = listed()
        monitor.selfwatch.ok("containers")
        await monitor.report_checks()
        assert before == during == listed() == ["dns:ntfy.test"]


@pytest.mark.parametrize("loop", ["sweep", "vitals", "selfcheck"])
async def test_a_loop_that_always_fails_writes_one_traceback(
    loop: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr("monaitoring.app.SWEEP_INTERVAL_S", 0.001)
    monkeypatch.setattr("monaitoring.app.SELFCHECK_INTERVAL_S", 0.001)
    async with monitor_for(tmp_path) as (monitor, _clock):
        watched(monitor, loop)
        runs = 0
        enough = asyncio.Event()

        def fail(*args: object, **kwargs: object) -> None:
            nonlocal runs
            runs += 1
            if runs >= 5:
                enough.set()
            raise RuntimeError("boom")

        async def fail_later(*args: object, **kwargs: object) -> None:
            fail()

        if loop == "sweep":
            monkeypatch.setattr(monitor.engine, "sweep", fail)
            run = monitor.sweep_forever()
        elif loop == "vitals":
            monkeypatch.setattr(monitor.vitals_reader, "read", fail_later)
            run = monitor.vitals_forever(0.001)
        else:
            monkeypatch.setattr(monitor, "report_checks", fail_later)
            run = monitor.selfcheck_forever()
        task = asyncio.create_task(run)
        await asyncio.wait_for(enough.wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert len([r for r in caplog.records if r.exc_info]) == 1


def test_what_is_news_and_what_progress_is_worth() -> None:
    watch, clock = watch_with_clock()
    watch.excused = lambda exc: isinstance(exc, OSError)
    watch.watch("outbox")
    assert watch.failed("outbox", RuntimeError("boom")) is True
    assert watch.failed("outbox", RuntimeError("boom")) is False
    for _ in range(10):  # progress in passes that fail in the end is no success
        clock.now += 60
        watch.alive("outbox")
        assert watch.failed("outbox", RuntimeError("boom")) is False
    assert broken(watch) == ["outbox"]
    assert watch.failed("outbox", OSError("disk full")) is False
    assert broken(watch) == []
    for _ in range(10):  # a long pass
        clock.now += 60
        watch.alive("outbox")
    assert broken(watch) == []


# -- the heartbeat -----------------------------------------------------------------------


async def test_heartbeat_pings_only_while_healthy(tmp_path: Path) -> None:
    hits: list[str] = []

    def handler(r: httpx.Request) -> httpx.Response:
        hits.append(str(r.url))
        return httpx.Response(200)

    url_file = tmp_path / "hb"
    url_file.write_text("https://hc-ping.example/uuid\n")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        heartbeat=HeartbeatConfig(url_file=url_file),
        notify=[NotifierConfig(type="ntfy", url="https://ntfy.test/t")],
    )
    async with live_server(
        cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as live:
        m = live.monitor
        assert await m.heartbeat_once()
        assert hits == ["https://hc-ping.example/uuid"]
        inc = m.store._conn.execute(
            "INSERT INTO incidents(fingerprint,title,severity,state,opened_at,down_since,last_signal_at)"  # noqa: E501
            " VALUES ('f','t','major','open','2026-01-01','2026-01-01','2026-01-01')"
        ).lastrowid
        nid = m.store.enqueue_notification(
            incident_id=inc,
            ts=utcnow(),
            kind="opened",
            priority="default",
            notifier="ntfy",
            title="t",
            body="b",
            payload={},
        )
        m.store.mark_failed_attempt(nid, "HTTP 404", None)
        assert not await m.heartbeat_once()
        assert len(hits) == 1
