"""Regression tests for review-m0-round2.md. Names carry the item number."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from monaitoring.config import AuthConfig, Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine
from monaitoring.models import Signal, SignalStatus
from monaitoring.store import Store

from .conftest import live_server, raw_client

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
F, OK = SignalStatus.FAILING, SignalStatus.OK


def sig(subject="x", status=F, t=0.0, message="HTTP 503", source="probe", marker=None):  # type: ignore[no-untyped-def]
    return Signal(
        source=source,
        subject=subject,
        status=status,
        message=message,
        ts=T0 + timedelta(seconds=t),
        cause_marker=marker,
    )


# -- R2-1 ---------------------------------------------------------------------------------


def proxy_config(tmp_path: Path) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path),
        auth=AuthConfig(trusted_proxies=["127.0.0.1"], identity_header="X-User"),
    )


async def test_r2_1_identity_auth_works_behind_a_real_proxy_and_not_without_one(
    tmp_path: Path,
) -> None:
    """Under real uvicorn, X-Forwarded-For used to replace the client address, so a Caddy-style
    request got 401 while a local process with no X-Forwarded-For was authorised."""
    async with live_server(proxy_config(tmp_path)) as live:
        await live.monitor.emit(sig())
        secret = live.token("proxy-secret")
        ack = f"{live.url}/api/incidents/1/ack"
        async with raw_client() as c:
            behind_proxy = {
                "X-User": "tomas",
                "X-Monaitoring-Proxy-Secret": secret,
                "X-Forwarded-For": "203.0.113.9",
            }
            r = await c.post(ack, headers=behind_proxy)
            assert (r.status_code, r.json().get("ack_by")) == (200, "tomas")

            # A local process (no proxy, no secret) cannot just claim an identity.
            assert (await c.post(ack, headers={"X-User": "root"})).status_code == 401
            wrong = {"X-User": "root", "X-Monaitoring-Proxy-Secret": "nope"}
            assert (await c.post(ack, headers=wrong)).status_code == 401


# -- R2-2 ---------------------------------------------------------------------------------


class FakeUnits:
    def __init__(self, services=None, states=None):  # type: ignore[no-untyped-def]
        self.services = services or []
        self.states = states or {}

    async def unit_state(self, unit: str) -> str | None:
        return self.states.get(unit)

    async def list_services(self):  # type: ignore[no-untyped-def]
        return self.services


async def test_r2_2_units_already_failed_at_startup_are_reported() -> None:
    """The hook is missed when monaitoring is down or the token is not there yet (early boot)."""
    from monaitoring.config import SystemdDetector as Settings
    from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector

    units = FakeUnits([UnitInfo("backup.service", "failed", "failed", 0)])
    signals = await UnitScanDetector(units, Store(":memory:"), Settings()).check()
    failed = [s for s in signals if s.status is F]
    assert [(s.source, s.subject) for s in failed] == [("systemd", "backup.service")]
    assert failed[0].cause_marker == "unit:backup.service"


async def test_r2_2_ignored_units_are_not_reported() -> None:
    from monaitoring.config import SystemdDetector as Settings
    from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector

    units = FakeUnits([UnitInfo("known-broken.service", "failed", "failed", 0)])
    det = UnitScanDetector(units, Store(":memory:"), Settings(ignore_units=["known-*"]))
    assert [s for s in await det.check() if s.status is F] == []


# -- R2-3 ---------------------------------------------------------------------------------


async def test_r2_3_one_restart_is_not_a_crash_loop() -> None:
    from monaitoring.config import SystemdDetector as Settings
    from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector

    units = FakeUnits([UnitInfo("jellyfin.service", "activating", "auto-restart", 1)])
    det = UnitScanDetector(units, Store(":memory:"), Settings())
    assert [s for s in await det.check() if s.status is F] == []


async def test_r2_3_without_restart_counters_it_takes_three_polls_in_auto_restart() -> None:
    from monaitoring.config import SystemdDetector as Settings
    from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector

    units = FakeUnits([UnitInfo("old.service", "activating", "auto-restart", None)])
    det = UnitScanDetector(units, Store(":memory:"), Settings())
    seen = [bool([s for s in await det.check() if s.status is F]) for _ in range(3)]
    assert seen == [False, False, True]


# -- R2-4 / R2-5 / R2-9 -------------------------------------------------------------------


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
        engine.process(sig(t=t))
    return Event(kind, store.get_incident(1), True)


async def test_r2_4_a_newer_state_supersedes_an_older_pending_push() -> None:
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


async def test_r2_4_recovered_retrying_then_down_again_ends_on_down() -> None:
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


async def test_r2_4_webhooks_keep_every_event_in_order_across_passes() -> None:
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


async def test_r2_5_alerts_survive_a_multi_hour_notifier_outage() -> None:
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


async def test_r2_5_giving_up_is_visible_in_health(tmp_path: Path) -> None:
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
        await m.emit(sig())
        for minute in range(0, 130, 5):
            await m.outbox.deliver_pending(datetime.now(UTC) + timedelta(minutes=minute))
        tr = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            health = (await c.get("/api/health")).json()
    assert health["status"] == "degraded"
    assert health["notifications_failed"] == 1
    assert EventKind.OPENED  # silence unused import


async def test_r2_9_secret_urls_never_reach_last_error_or_the_public_api() -> None:
    from monaitoring.engine import EventKind

    secret = "https://discord.example/api/webhooks/123/SUPERSECRETTOKEN"
    store, box = _outbox(lambda r: httpx.Response(404), "webhook", secret)
    box.enqueue(_event(store, EventKind.OPENED), T0)
    await box.deliver_pending(T0)
    [row] = store.notifications_for(1)
    assert row.last_error == "HTTP 404"
    assert "SUPERSECRET" not in (row.last_error or "")


# -- R2-6 / R2-7 --------------------------------------------------------------------------


def test_r2_6_a_bouncing_service_gets_at_most_four_pushes() -> None:
    """Down 2 minutes, up 3 minutes, six times: used to be 7 pushes in 15 minutes."""
    engine = Engine(Store(":memory:"), NotifyRules())
    pushes: list[tuple[float, str]] = []
    t = 0.0
    for _cycle in range(6):
        for e in engine.process(sig("jellyfin", F, t)):
            if e.notify:
                pushes.append((t, e.kind.value))
        for e in engine.process(sig("jellyfin", OK, t + 120)):
            if e.notify:
                pushes.append((t + 120, e.kind.value))
        for k in range(1, 12):
            now = T0 + timedelta(seconds=t + 120 + 15 * k)
            pushes += [(t + 120 + 15 * k, e.kind.value) for e in engine.sweep(now) if e.notify]
        t += 300
    kinds = [k for _, k in pushes]
    assert len(pushes) <= 4, kinds
    assert kinds[0] == "opened" and "flapping" in kinds
    assert kinds[-1] != "recovered"


def test_r2_7_a_quiet_push_source_closes_without_a_recovered_push() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules(), {"app:backup:": 3600})
    [opened] = engine.process(sig("nightly", F, 0, "backup failed: disk full", "app:backup"))
    assert opened.notify
    pushes = []
    for k in range(0, 4 * 3600, 15):
        pushes += [e for e in engine.sweep(T0 + timedelta(seconds=k)) if e.notify]
    assert pushes == []  # nothing recovered; nobody was told it had
    assert store.list_incidents()[0].state.value == "resolved"
    [again] = engine.process(sig("nightly", F, 5 * 3600, "backup failed: disk full", "app:backup"))
    assert again.kind.value == "opened" and again.notify


# -- R2-8 ---------------------------------------------------------------------------------


async def test_r2_8_public_allowed_hosts_do_not_lock_out_the_local_hook(tmp_path: Path) -> None:
    config = Config(server=ServerConfig(state_dir=tmp_path, allowed_hosts=["mon.example.org"]))
    async with live_server(config) as live:
        hook = {"Authorization": f"Bearer {live.token('hook-token')}"}
        async with raw_client() as c:
            r = await c.post(f"{live.url}/internal/unit-failed/nginx.service", headers=hook)
            assert r.status_code == 202
            public = await c.get(f"{live.url}/api/health", headers={"Host": "mon.example.org"})
            assert public.status_code == 200
            evil = await c.get(f"{live.url}/api/health", headers={"Host": "rebind.example"})
            assert evil.status_code == 400


async def test_r2_8_ipv6_loopback_host_header_is_accepted(tmp_path: Path) -> None:
    from monaitoring.app import create_app

    app = create_app(
        Config(server=ServerConfig(state_dir=tmp_path, listen="::1")),
        start_background=False,
        store=Store(":memory:"),
    )
    async with app.router.lifespan_context(app):
        tr = httpx.ASGITransport(app=app, client=("::1", 1))
        async with httpx.AsyncClient(transport=tr, base_url="http://[::1]:9130") as c:
            assert (await c.get("/api/health")).status_code == 200


# -- R2-11 --------------------------------------------------------------------------------


def test_r2_11_muting_an_incident_does_not_silence_later_unrelated_failures() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(sig("example.com", F, 0, "fails", "dns", "dns"))
    engine.process(sig("finance", F, 30, "Name or service not known", "probe", "dns"))
    store.mute_incident(1, T0 + timedelta(days=30))
    engine.process(sig("example.com", OK, 60, source="dns"))
    engine.process(sig("finance", OK, 60))
    engine.sweep(T0 + timedelta(hours=2))  # incident resolves
    [e] = engine.process(sig("finance", F, 7 * 86400, "HTTP 500"))
    assert e.notify


async def test_r2_11_mutes_can_be_listed_and_cleared(tmp_path: Path) -> None:
    from monaitoring.app import create_app

    config = Config(server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]))
    app = create_app(config, start_background=False, store=Store(":memory:"))
    async with app.router.lifespan_context(app):
        token = (tmp_path / "admin-token").read_text().strip()
        tr = httpx.ASGITransport(app=app)
        auth = {"Authorization": f"Bearer {token}"}
        async with httpx.AsyncClient(transport=tr, base_url="http://test") as c:
            body = {"key": "probe:finance", "hours": 2}
            assert (await c.post("/api/mutes", json=body)).status_code == 401
            assert (await c.post("/api/mutes", json=body, headers=auth)).status_code == 200
            assert [m["key"] for m in (await c.get("/api/mutes")).json()] == ["probe:finance"]
            assert (await c.delete("/api/mutes/probe:finance")).status_code == 401
            assert (await c.delete("/api/mutes/probe:finance", headers=auth)).status_code == 204
            assert (await c.get("/api/mutes")).json() == []


# -- R2-13 --------------------------------------------------------------------------------


async def test_r2_13_oversized_bodies_are_refused_before_authentication(tmp_path: Path) -> None:
    config = Config(server=ServerConfig(state_dir=tmp_path))
    async with live_server(config) as live, raw_client() as c:
        big = b'{"subject": "x", "message": "' + b"a" * 2_000_000 + b'"}'
        r = await c.post(f"{live.url}/api/events", content=big)
        assert r.status_code == 413  # declared Content-Length: refused up front

        # No Content-Length: the server must stop reading once the limit is crossed. It
        # answers 413 and closes, so the client may see a reset before it reads the answer.
        sent = 0

        async def chunks():  # type: ignore[no-untyped-def]
            nonlocal sent
            for _ in range(100_000):  # 100 MB if the server were to keep reading
                sent += 1
                yield b"a" * 1024

        try:
            status = (await c.post(f"{live.url}/api/events", content=chunks())).status_code
        except httpx.TransportError:
            status = 413  # connection cut off by the server after it refused
        assert status == 413
        assert sent < 20_000, f"server kept reading: {sent} KB uploaded"

        # Still healthy, nothing recorded, and normal requests reach the auth check.
        assert (await c.get(f"{live.url}/api/health")).status_code == 200
        assert (await c.get(f"{live.url}/api/incidents")).json() == []
        small = await c.post(f"{live.url}/api/events", json={"subject": "x"})
        assert small.status_code == 401


# -- R2-12 --------------------------------------------------------------------------------


def test_r2_12_world_readable_config_with_secrets_warns(
    tmp_path: Path,
    caplog: "pytest.LogCaptureFixture",  # noqa: F821
) -> None:
    import logging

    from monaitoring.config import load_config

    path = tmp_path / "c.yaml"
    path.write_text("notify:\n  - {type: ntfy, url: 'https://ntfy.sh/secret-topic-123'}\n")
    path.chmod(0o644)
    with caplog.at_level(logging.WARNING):
        load_config(path)
    assert "readable by other users" in caplog.text
    caplog.clear()
    path.chmod(0o640)
    with caplog.at_level(logging.WARNING):
        load_config(path)
    assert "readable by other users" not in caplog.text


async def test_r2_9_failure_logs_do_not_contain_the_secret_url(caplog) -> None:  # type: ignore[no-untyped-def]
    import logging

    from monaitoring.engine import EventKind

    secret = "https://discord.example/api/webhooks/123/SUPERSECRETTOKEN"
    store, box = _outbox(lambda r: httpx.Response(500), "webhook", secret)
    box.enqueue(_event(store, EventKind.OPENED), T0)
    with caplog.at_level(logging.DEBUG):
        await box.deliver_pending(T0)
    assert "failed" in caplog.text and "SUPERSECRET" not in caplog.text


def test_r2_9_logging_setup_silences_httpx_request_lines() -> None:
    """httpx logs every request URL at INFO, which would put secrets in the journal."""
    import logging

    from monaitoring.cli import configure_logging

    configure_logging()
    for name in ("httpx", "httpcore"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING
