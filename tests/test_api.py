import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from monaitoring.app import Monitor, create_app
from monaitoring.config import AppConfig, AuthConfig, Config, NotifierConfig, ServerConfig
from monaitoring.store import Store

APP_TOKEN = "app-token-0123456789"


class Hits:
    """Stands in for the notification endpoints; no real network is ever used."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(200)


def make_config(tmp_path: Path, **overrides: object) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        apps=[AppConfig(name="finance", token=APP_TOKEN, max_severity="major")],  # type: ignore[arg-type]
        notify=[NotifierConfig(type="webhook", url="http://hook.invalid/x")],  # type: ignore[arg-type]
        **overrides,  # type: ignore[arg-type]
    )


@pytest.fixture
def hits() -> Hits:
    return Hits()


@pytest.fixture
async def app(tmp_path: Path, hits: Hits) -> AsyncIterator[FastAPI]:
    application = create_app(
        make_config(tmp_path),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with application.router.lifespan_context(application):
        yield application


def client(app: FastAPI, host: str = "127.0.0.1", headers: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    transport = httpx.ASGITransport(app=app, client=(host, 12345))
    return httpx.AsyncClient(transport=transport, base_url="http://test", headers=headers)


def monitor(app: FastAPI) -> Monitor:
    m: Monitor = app.state.monitor
    return m


def admin(app: FastAPI) -> dict[str, str]:
    token = (monitor(app).config.server.state_dir / "admin-token").read_text().strip()
    return {"Authorization": f"Bearer {token}"}


def hook(app: FastAPI) -> dict[str, str]:
    token = (monitor(app).config.server.state_dir / "hook-token").read_text().strip()
    return {"Authorization": f"Bearer {token}"}


# -- app events ---------------------------------------------------------------------------


async def test_app_event_requires_valid_token(app: FastAPI) -> None:
    async with client(app) as c:
        body = {"subject": "bank-sync", "message": "sync failed"}
        assert (await c.post("/api/events", json=body)).status_code == 401
        bad = await c.post("/api/events", json=body, headers={"Authorization": "Bearer nope"})
        assert bad.status_code == 401
        ok = await c.post(
            "/api/events", json=body, headers={"Authorization": f"Bearer {APP_TOKEN}"}
        )
        assert ok.status_code == 202
        incidents = (await c.get("/api/incidents")).json()
        assert len(incidents) == 1
        assert incidents[0]["fingerprint"].startswith("app:finance|bank-sync|")


async def test_app_event_severity_is_capped_by_the_apps_grant(app: FastAPI) -> None:
    async with client(app, headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        await c.post("/api/events", json={"subject": "x", "severity": "critical"})
        assert (await c.get("/api/incidents")).json()[0]["severity"] == "major"


async def test_app_event_rejects_newlines_and_huge_details(app: FastAPI) -> None:
    async with client(app, headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        assert (await c.post("/api/events", json={"subject": "a\nb"})).status_code == 422
        huge = {"subject": "x", "details": {"blob": "z" * 20_000}}
        assert (await c.post("/api/events", json=huge)).status_code == 422


async def test_app_event_rate_limit(app: FastAPI) -> None:
    cfg = monitor(app).app_for_token(APP_TOKEN)
    assert cfg is not None
    cfg.rate_limit_per_min = 3
    async with client(app, headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        codes = [(await c.post("/api/events", json={"subject": "x"})).status_code for _ in range(5)]
    assert codes == [202, 202, 202, 429, 429]


# -- internal hook ------------------------------------------------------------------------


async def test_unit_failed_needs_the_hook_token_not_a_loopback_address(app: FastAPI) -> None:
    for host in ("127.0.0.1", "::ffff:127.0.0.1", "10.0.0.5"):
        async with client(app, host) as c:
            assert (await c.post("/internal/unit-failed/nginx.service")).status_code == 401
    async with client(app, "::ffff:127.0.0.1", hook(app)) as c:
        assert (await c.post("/internal/unit-failed/nginx.service")).status_code == 202
        assert (await c.post("/internal/unit-failed/x;rm -rf")).status_code == 422


async def test_internal_endpoint_is_not_in_the_public_schema(app: FastAPI) -> None:
    async with client(app) as c:
        schema = (await c.get("/openapi.json")).json()
    assert not any(p.startswith("/internal") for p in schema["paths"])


async def test_admin_token_does_not_open_the_hook(app: FastAPI) -> None:
    async with client(app, headers=admin(app)) as c:
        assert (await c.post("/internal/unit-failed/nginx.service")).status_code == 401


# -- actions need auth --------------------------------------------------------------------


async def test_actions_require_admin_token(app: FastAPI) -> None:
    async with client(app, headers=hook(app)) as c:
        await c.post("/internal/unit-failed/nginx.service")
    async with client(app) as anon:
        for path in ("ack", "resolve", "mute"):
            r = await anon.post(f"/api/incidents/1/{path}", json={})
            assert r.status_code == 401, path
    async with client(app, headers=admin(app)) as c:
        assert (await c.post("/api/incidents/1/ack")).json()["ack_by"] == "admin-token"
        assert (await c.post("/api/incidents/1/mute", json={"hours": 2})).json()["muted"] is True
        assert (await c.post("/api/incidents/1/resolve")).json()["state"] == "resolved"
        assert (await c.post("/api/incidents/99/ack")).status_code == 404


async def test_manual_resolve_resolves_the_pagerduty_alert(tmp_path: Path, hits: Hits) -> None:
    """Resolving by hand in the dashboard must not leave the page open in PagerDuty."""
    pd = NotifierConfig(type="pagerduty", token="R0UT1NGKEYabcdefghijklmnopqrstuv")  # type: ignore[arg-type]
    application = create_app(
        make_config(tmp_path).model_copy(update={"notify": [pd]}),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with application.router.lifespan_context(application):
        m = monitor(application)
        async with client(application, headers=hook(application)) as c:
            await c.post("/internal/unit-failed/nginx.service")
        await m.outbox.deliver_pending()
        async with client(application, headers=admin(application)) as c:
            assert (await c.post("/api/incidents/1/resolve")).json()["state"] == "resolved"
            tested = (await c.post("/api/notify/test")).json()
        await m.outbox.deliver_pending()
    bodies = [json.loads(r.content) for r in hits.requests]
    page = [b for b in bodies if ":test:" not in b["dedup_key"]]
    test = [b for b in bodies if ":test:" in b["dedup_key"]]
    assert [b["event_action"] for b in page] == ["trigger", "resolve"]
    assert page[0]["dedup_key"] == page[1]["dedup_key"]
    assert [b["event_action"] for b in test] == ["trigger", "resolve"]  # resolved at once
    assert test[0]["payload"]["severity"] == "info"
    assert tested == [{"notifier": "pagerduty:0", "ok": True, "error": None}]


async def test_cross_origin_post_is_refused_even_with_credentials(app: FastAPI) -> None:
    headers = {**admin(app), "Origin": "http://evil.example"}
    async with client(app, headers=headers) as c:
        assert (await c.post("/api/incidents/1/ack")).status_code == 403


async def test_unknown_host_header_is_refused(app: FastAPI) -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://rebind.example") as c:
        assert (await c.get("/api/health")).status_code == 400


async def test_trusted_proxy_identity_header(tmp_path: Path) -> None:
    config = make_config(
        tmp_path,
        auth=AuthConfig(trusted_proxies=["10.0.0.0/8"], identity_header="Tailscale-User-Login"),
    )
    application = create_app(config, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        await application.state.monitor.emit(_signal())
        secret = (tmp_path / "proxy-secret").read_text().strip()
        who = {"Tailscale-User-Login": "tomas@example.com", "X-Monaitoring-Proxy-Secret": secret}
        async with client(application, "203.0.113.9", who) as c:  # not a trusted proxy
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(application, "10.1.2.3", {"Tailscale-User-Login": "x"}) as c:  # no secret
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(
            application, "10.1.2.3", {**who, "X-Monaitoring-Proxy-Secret": "no"}
        ) as c:
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(application, "10.1.2.3", {"X-Monaitoring-Proxy-Secret": secret}) as c:
            assert (await c.post("/api/incidents/1/ack")).status_code == 401  # no identity
        async with client(application, "10.1.2.3", who) as c:
            assert (await c.post("/api/incidents/1/ack")).json()["ack_by"] == "tomas@example.com"


def _signal():  # type: ignore[no-untyped-def]
    from monaitoring.models import Signal, SignalStatus

    return Signal(source="probe", subject="x", status=SignalStatus.FAILING, message="down")


# -- typed responses ----------------------------------------------------------------------


async def test_incident_detail_is_fully_typed(app: FastAPI, hits: Hits) -> None:
    await monitor(app).emit(_signal())
    await monitor(app).outbox.deliver_pending()
    async with client(app) as c:
        detail = (await c.get("/api/incidents/1")).json()
        schema = (await c.get("/openapi.json")).json()
    assert isinstance(detail["signals"][0]["details"], dict)  # not a JSON string
    assert detail["notifications"][0]["state"] == "sent"
    assert "IncidentDetail" in schema["components"]["schemas"]


async def test_incident_filters(app: FastAPI) -> None:
    for name in ("a", "b"):
        await monitor(app).emit(_signal().model_copy(update={"subject": name}))
    async with client(app) as c:
        assert len((await c.get("/api/incidents")).json()) == 2
        only_a = (await c.get("/api/incidents", params={"service": "a"})).json()
        assert [i["affected"] for i in only_a] == [["a"]]
        future = (await c.get("/api/incidents", params={"since": "2999-01-01T00:00:00Z"})).json()
        assert future == []


async def test_incident_mute_can_be_undone_and_since_without_timezone_is_utc(app: FastAPI) -> None:
    await monitor(app).emit(_signal())
    async with client(app, headers=admin(app)) as c:
        muted = (await c.post("/api/incidents/1/mute", json={"hours": 2})).json()
        assert muted["muted"] is True and muted["muted_until"]
        unmuted = (await c.delete("/api/incidents/1/mute")).json()
        assert unmuted["muted"] is False and unmuted["muted_until"] is None
        # An incident opened "now" is found by a UTC lower bound a minute ago, not hours off.
        stamp = (datetime.now(UTC) - timedelta(minutes=1)).replace(tzinfo=None).isoformat()
        assert len((await c.get("/api/incidents", params={"since": stamp})).json()) == 1
        later = (datetime.now(UTC) + timedelta(minutes=1)).replace(tzinfo=None).isoformat()
        assert (await c.get("/api/incidents", params={"since": later})).json() == []
