import asyncio
import json
import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
from fastapi import FastAPI

from monaitoring import unit_hook
from monaitoring.app import Monitor, create_app
from monaitoring.cli import _end_requests_first, server_config
from monaitoring.config import (
    AppConfig,
    AuthConfig,
    Config,
    ModelsConfig,
    NotifierConfig,
    NotifyRules,
    ProbeConfig,
    RedactConfig,
    ServerConfig,
)
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import TlsDetector as TlsSettings
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.journalwatch import LogRead
from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector
from monaitoring.detectors.tls import CertStatus, TlsDetector
from monaitoring.listener import open_sockets
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.notifiers import NotifierError, channel
from monaitoring.store import Store

from .conftest import live_server, raw_client
from .helpers import FailedUnits, signal_at, systemd_detectors, unit_signal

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


def client(  # type: ignore[no-untyped-def]
    app: FastAPI,
    host: str = "127.0.0.1",
    headers: dict[str, str] | list[tuple[str, str]] | None = None,
):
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
    assert tested == [{"notifier": "pagerduty", "ok": True, "error": None}]


async def test_what_was_resolved_by_hand_is_not_told_when_the_channel_works_again(
    tmp_path: Path,
) -> None:
    status, told = 503, 0

    def answer(request: httpx.Request) -> httpx.Response:
        nonlocal told
        told += status == 200
        return httpx.Response(status)

    hook_url = NotifierConfig(type="webhook", url="https://hook.test/x")  # type: ignore[arg-type]
    application = create_app(
        make_config(tmp_path).model_copy(update={"notify": [hook_url]}),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(answer)),
    )
    async with application.router.lifespan_context(application):
        m = monitor(application)
        async with client(application, headers=hook(application)) as c:
            await c.post("/internal/unit-failed/nginx.service")
        await m.outbox.deliver_pending()  # tried: `drop_held` leaves it alone
        async with client(application, headers=admin(application)) as c:
            assert (await c.post("/api/incidents/1/resolve")).status_code == 200
        status = 200
        await m.outbox.deliver_pending(datetime.now(UTC) + timedelta(hours=1))
    assert told == 0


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
        auth=AuthConfig(trusted_proxies=["10.0.0.0/8"], identity_header="Remote-User"),
    )
    application = create_app(config, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        await application.state.monitor.emit(_signal())
        secret = (tmp_path / "proxy-secret").read_text().strip()
        who = {"Remote-User": "alice@example.com", "X-Monaitoring-Proxy-Secret": secret}
        async with client(application, "203.0.113.9", who) as c:  # not a trusted proxy
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(application, "10.1.2.3", {"Remote-User": "x"}) as c:  # no secret
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(
            application, "10.1.2.3", {**who, "X-Monaitoring-Proxy-Secret": "no"}
        ) as c:
            assert (await c.post("/api/incidents/1/ack")).status_code == 401
        async with client(application, "10.1.2.3", {"X-Monaitoring-Proxy-Secret": secret}) as c:
            assert (await c.post("/api/incidents/1/ack")).status_code == 401  # no identity
        async with client(application, "10.1.2.3", who) as c:
            assert (await c.post("/api/incidents/1/ack")).json()["ack_by"] == "alice@example.com"


REFUSED = "admin token required"


async def test_the_users_own_proxy_is_told_why_the_login_is_refused(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = make_config(
        tmp_path,
        auth=AuthConfig(trusted_proxies=["10.0.0.0/8"], identity_header="Remote-User"),
    )
    application = create_app(config, start_background=False, store=Store(":memory:"))
    ack = "/api/incidents/1/ack"

    async def refusal(ip: str, headers: dict[str, str]) -> str:
        async with client(application, ip, headers) as c:
            response = await c.post(ack)
            assert response.status_code == 401
            return str(response.json()["detail"])

    async with application.router.lifespan_context(application):
        await application.state.monitor.emit(_signal())
        secret = (tmp_path / "proxy-secret").read_text().strip()
        right = {"X-Monaitoring-Proxy-Secret": secret}
        # Missing, empty (Caddy with nobody logged in) and only spaces are all no login.
        for name in ({}, {"Remote-User": ""}, {"Remote-User": "   "}, {"Remote_User": "root"}):
            why = await refusal("10.1.2.3", {**right, **name})
            assert "the proxy sent no user name in Remote-User" in why
        why = await refusal("203.0.113.9", {**right, "Remote-User": "bob"})
        assert "203.0.113.9" in why and "auth.trusted_proxies" in why
        # Without the right secret the answer says nothing, so it cannot be used to guess.
        guesses = ({}, {"X-Monaitoring-Proxy-Secret": ""}, {"X-Monaitoring-Proxy-Secret": "g" * 20})
        for guess in guesses:
            for ip in ("10.1.2.3", "203.0.113.9"):
                for name in ({}, {"Remote-User": "bob"}):
                    assert await refusal(ip, {**guess, **name}) == REFUSED
    lines = [r.getMessage() for r in caplog.records if r.name == "monaitoring.auth"]
    refused = [line for line in lines if "refused" in line]
    assert len(refused) == 3, refused  # one per reason, not one per request
    assert not any("g" * 20 in line or secret in line for line in lines)


@pytest.mark.parametrize(
    "sent",
    ["{http.auth.user.id}", "{user}", "%{REMOTE_USER}s", "%{REMOTE_USER}e", "(null)"],
)
async def test_a_text_that_is_no_user_name_is_no_login(tmp_path: Path, sent: str) -> None:
    """Caddy without a login step sends the placeholder itself, Apache `(null)`."""
    config = make_config(
        tmp_path,
        auth=AuthConfig(trusted_proxies=["10.0.0.0/8"], identity_header="Remote-User"),
    )
    application = create_app(config, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        await application.state.monitor.emit(_signal())
        secret = (tmp_path / "proxy-secret").read_text().strip()
        headers = {"X-Monaitoring-Proxy-Secret": secret, "Remote-User": sent}
        async with client(application, "10.1.2.3", headers) as c:
            response = await c.post("/api/incidents/1/ack")
            assert response.status_code == 401
            assert f"the proxy sent {sent} instead of a user name" in response.json()["detail"]
        for name in ("bob", "a{b}", "bob (admin)", "{half"):
            headers["Remote-User"] = name
            async with client(application, "10.1.2.3", headers) as c:
                assert (await c.post("/api/incidents/1/ack")).json()["ack_by"] == name


async def test_two_user_names_in_one_request_are_no_login(tmp_path: Path) -> None:
    """A proxy that adds its header to the one of the client: either name could be forged."""
    config = make_config(
        tmp_path,
        auth=AuthConfig(trusted_proxies=["10.0.0.0/8"], identity_header="Remote-User"),
    )
    application = create_app(config, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        await application.state.monitor.emit(_signal())
        secret = (tmp_path / "proxy-secret").read_text().strip()

        async def ack(*names: str) -> httpx.Response:
            headers = [("X-Monaitoring-Proxy-Secret", secret)]
            headers += [("Remote-User", name) for name in names]
            async with client(application, "10.1.2.3", headers) as c:
                return await c.post("/api/incidents/1/ack")

        for names in (("root", "bob"), ("bob", "root"), ("", "bob")):
            response = await ack(*names)
            assert response.status_code == 401, names
            assert "more than one user name in Remote-User" in response.json()["detail"]
        assert (await ack("bob", "bob")).json()["ack_by"] == "bob"  # sent twice, no doubt


async def test_the_proxy_reasons_need_an_identity_header_in_the_config(tmp_path: Path) -> None:
    application = create_app(make_config(tmp_path), start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        async with client(application, "10.1.2.3", {"X-Monaitoring-Proxy-Secret": "x"}) as c:
            assert (await c.post("/api/incidents/1/ack")).json()["detail"] == REFUSED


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


# -- secrets never reach the store, the dashboard or a push -------------------------------

PASSWORD = "correct-horse-battery"


async def _everything_about(app: FastAPI, hits: Hits, incident_id: int = 1) -> str:
    """What the unauthenticated API serves about an incident, and every push body."""
    await monitor(app).outbox.deliver_pending()
    async with client(app) as c:
        page = (await c.get(f"/api/incidents/{incident_id}")).text
        page += (await c.get("/api/overview")).text
    assert hits.requests
    return page + "".join(r.content.decode() for r in hits.requests)


async def test_app_event_secrets_are_redacted(app: FastAPI, hits: Hits) -> None:
    async with client(app, headers={"Authorization": f"Bearer {APP_TOKEN}"}) as c:
        body = {
            "subject": "nightly",
            "message": f"login failed, password={PASSWORD}",
            "details": {
                "nested": {"list": [f"DB_PASSWORD={PASSWORD}2"]},
                "password": f"{PASSWORD}3",
                "api_token": [f"{PASSWORD}4"],
                "url": f"postgres://bob:{PASSWORD}5@192.0.2.1/db",
                "tries": 3,
            },
        }
        assert (await c.post("/api/events", json=body)).status_code == 202
    seen = await _everything_about(app, hits)
    assert PASSWORD not in seen
    assert "«redacted:secret»" in seen
    [signal] = monitor(app).store.signals_for(1)
    assert signal.subject == "nightly"
    assert signal.details["tries"] == 3


async def test_numbers_under_a_secret_name_are_redacted(app: FastAPI) -> None:
    details = {
        "password": 12345678,
        "db_password": [87654321],
        "api_key": 1.5,
        "tokens": 512,
        "token_count": 7,
        "secret": {"length": 12},
        "use_token": True,
    }
    await monitor(app).emit(_signal().model_copy(update={"details": details}))
    assert monitor(app).store.signals_for(1)[0].details == {
        "password": "«redacted:secret»",
        "db_password": ["«redacted:secret»"],
        "api_key": "«redacted:secret»",
        "tokens": 512,
        "token_count": 7,
        "secret": {"length": 12},
        "use_token": True,
    }


async def test_subject_is_not_redacted(app: FastAPI) -> None:
    subject = "systemd-ask-password-wall.service"
    await monitor(app).emit(
        Signal(source="systemd", subject=subject, status=SignalStatus.FAILING, message="failed")
    )
    inc = monitor(app).store.get_incident(1)
    assert inc.title == f"{subject}: failed"
    assert inc.affected == [subject]


async def test_deeply_nested_details_do_not_break_the_event(app: FastAPI) -> None:
    deep: object = f"password={PASSWORD}"
    for _ in range(60):
        deep = [deep]
    await monitor(app).emit(_signal().model_copy(update={"details": {"d": deep}}))
    assert PASSWORD not in json.dumps(monitor(app).store.signals_for(1)[0].details)


async def test_journal_pattern_line_is_redacted_before_it_is_cut(app: FastAPI, hits: Hits) -> None:
    # The "@" that marks a URL password lies past the 300 characters that are kept.
    line = "segfault " + "x " * 130 + f"postgres://bob:{PASSWORD * 3}@192.0.2.1/db"

    class FakeJournal:
        available = True

        async def entries(self, **kw: object) -> list[dict[str, str]]:
            if "grep" not in kw:
                return []
            return [
                {
                    "unit": "db.service",
                    "identifier": "db",
                    "transport": "stdout",
                    "message": line,
                    "ts": "1",
                }
            ]

    m = monitor(app)
    detector = JournalDetector(
        JournalSettings(patterns=["segfault"]), FakeJournal(), m.store, redact=m.redact
    )  # type: ignore[arg-type]
    for signal in await detector.check():
        await m.emit(signal)
    assert "correct-horse" not in await _everything_about(app, hits)


async def test_secret_from_redact_files_is_removed_from_signals(tmp_path: Path, hits: Hits) -> None:
    secret = tmp_path / "env"
    secret.write_text(f"BANK={PASSWORD}\n")
    application = create_app(
        make_config(tmp_path, redact=RedactConfig(files=[secret])),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with application.router.lifespan_context(application):
        await monitor(application).emit(
            _signal().model_copy(update={"message": f"rejected {PASSWORD}"})
        )
        seen = await _everything_about(application, hits)
    assert PASSWORD not in seen
    assert "«redacted:BANK»" in seen


async def test_probe_errors_and_digest_are_redacted(app: FastAPI, hits: Hits) -> None:
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach, token={PASSWORD}", request=request)

    m = monitor(app)
    detector = HttpProbeDetector(
        [ProbeConfig(name="web", url="http://192.0.2.1/")],  # type: ignore[arg-type]
        httpx.AsyncClient(transport=httpx.MockTransport(fail)),
        m.store,
        failures_to_open=1,
        redact=m.redact,
    )
    for signal in await detector.check():
        await m.emit(signal)
    assert PASSWORD not in (m.store.probe_history("web")[0].error or "")
    m.tls = TlsDetector(TlsSettings(), lambda: [])
    m.tls.status = {"a:443": CertStatus("a:443", None, f"certificate rejected: pwd={PASSWORD}")}
    m.send_digest(datetime.now(UTC))
    assert PASSWORD not in json.dumps(m.store.list_digests(), default=str)
    assert PASSWORD not in await _everything_about(app, hits)


async def test_notifier_error_texts_are_redacted(app: FastAPI) -> None:
    class Broken:
        name = "webhook"
        min_severity = Severity.MINOR
        coalesce = False
        pages = False

        async def send(self, message: object) -> None:
            raise NotifierError(f"refused: password={PASSWORD}")

    m = monitor(app)
    m.outbox.notifiers = {"webhook": Broken()}
    await m.emit(_signal())
    await m.outbox.deliver_pending()
    assert PASSWORD not in (m.store.notifications_for(1)[0].last_error or "")
    async with client(app, headers=admin(app)) as c:
        assert PASSWORD not in (await c.post("/api/notify/test")).text


async def test_the_test_send_tries_all_channels_at_once_and_keeps_their_order(
    app: FastAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(channel, "SEND_LIMIT_S", 0.2)
    second_started = asyncio.Event()

    class Fake:
        min_severity = Severity.MINOR
        coalesce = False
        pages = False

        def __init__(self, name: str, hangs: bool) -> None:
            self.name, self.hangs = name, hangs

        async def send(self, message: object) -> None:
            if self.hangs:
                await second_started.wait()  # only passes if both run at once
                await asyncio.Event().wait()
            second_started.set()

    monitor(app).outbox.notifiers = {"a": Fake("a", True), "b": Fake("b", False)}
    async with client(app, headers=admin(app)) as c:
        got = (await c.post("/api/notify/test")).json()
    assert [(r["notifier"], r["ok"]) for r in got] == [("a", False), ("b", True)]
    assert got[0]["error"] == "no complete answer within 0.2 s"


# -- the hook and services that restart themselves (#43) -----------------------------------


class HookUnits:
    """A systemd that restarts things: `states` is what one unit answers, in order; the
    last answer stays. None: systemd cannot be asked."""

    def __init__(self) -> None:
        self.states: list[tuple[str, str] | None] = [("failed", "failed")]
        self.n_restarts = 0
        self.props: dict[str, object] = {}
        self.services: list[UnitInfo] = []
        self.asked = 0

    async def unit_properties(self, unit: str) -> dict[str, object] | None:
        self.asked += 1
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        if state is None:
            return None
        active, sub = state
        return {
            "ActiveState": active,
            "SubState": sub,
            "NRestarts": self.n_restarts,
            **self.props,
        }

    async def unit_state(self, unit: str) -> str | None:
        state = self.states[0]
        return "unknown" if state is None else state[0]

    async def list_units(self) -> list[UnitInfo]:
        return self.services


@pytest.fixture
def units() -> HookUnits:
    return HookUnits()


@pytest.fixture
async def unit_app(
    tmp_path: Path, hits: Hits, units: HookUnits, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[FastAPI]:
    monkeypatch.setattr(unit_hook, "SETTLE_S", 0.01)
    monkeypatch.setattr(unit_hook, "POLL_S", 0.01)
    application = create_app(
        make_config(tmp_path),
        start_background=False,
        store=Store(":memory:"),
        units=units,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with application.router.lifespan_context(application):
        yield application


async def report(app: FastAPI, unit: str = "app.service", query: str = "") -> None:
    async with client(app, headers=hook(app)) as c:
        answer = await c.post(f"/internal/unit-failed/{unit}{query}")
        assert answer.status_code == 202


async def decided(app: FastAPI) -> list[str]:
    """Wait until every report was looked at; the titles of all incidents."""
    async with asyncio.timeout(30):
        await asyncio.gather(*monitor(app)._tasks)
    return [i.title for i in monitor(app).store.list_incidents()]


async def scan(app: FastAPI) -> None:
    detector = monitor(app).unit_scan
    assert detector is not None
    for signal in await detector.check():
        await monitor(app).emit(signal)


async def test_43_a_failed_unit_opens_an_incident_with_the_reason(
    unit_app: FastAPI, units: HookUnits
) -> None:
    await report(unit_app, query="?result=exit-code&exit_code=exited&exit_status=1")
    assert await decided(unit_app) == ["app.service: exited with code 1"]


@pytest.mark.parametrize(
    "state",
    [
        ("activating", "auto-restart"),
        ("activating", "auto-restart-queued"),
        ("activating", "start"),
        ("active", "running"),
        ("reloading", "reload"),
        ("failed", "failed-before-auto-restart"),  # systemd is between crash and restart
    ],
)
async def test_43_a_unit_that_systemd_restarts_opens_nothing(
    unit_app: FastAPI, units: HookUnits, state: tuple[str, str]
) -> None:
    units.states = [state, ("active", "running")]
    await report(unit_app)
    assert await decided(unit_app) == []


@pytest.mark.parametrize("state", [None, ("inactive", "dead")])
async def test_43_an_unknown_or_vanished_unit_is_reported(
    unit_app: FastAPI, units: HookUnits, state: tuple[str, str] | None
) -> None:
    units.states = [state]  # no D-Bus, or a `systemd-run --collect` unit that is gone
    await report(unit_app)
    assert await decided(unit_app) == ["app.service: unit entered failed state"]


async def test_43_a_bug_while_asking_still_alerts(
    unit_app: FastAPI, units: HookUnits, caplog: pytest.LogCaptureFixture
) -> None:
    units.states = [("too", "many", "values")]  # type: ignore[list-item]
    await report(unit_app)
    assert await decided(unit_app) == ["app.service: unit entered failed state"]
    assert "could not check app.service" in caplog.text


async def test_43_a_unit_stuck_in_auto_restart_is_down(
    unit_app: FastAPI, units: HookUnits, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(unit_hook, "RESTART_WAIT_S", 0.05)
    units.states = [("activating", "auto-restart")]
    await report(unit_app, query="?result=signal&exit_code=killed&exit_status=KILL")
    assert await decided(unit_app) == [
        "app.service: was killed (signal KILL), not back after 0.05 s"
    ]


async def test_43_many_reports_of_one_unit_are_one_wait_and_one_incident(
    unit_app: FastAPI, units: HookUnits
) -> None:
    units.states = [("activating", "auto-restart")] * 5 + [("failed", "failed")]
    for _ in range(4):
        await report(unit_app)
    assert len(monitor(unit_app)._tasks) == 1
    # The scan sees it failed while the report is still looked at: the report says it.
    units.services = [UnitInfo("app.service", "failed", "failed", 0)]
    await scan(unit_app)
    assert await decided(unit_app) == ["app.service: unit entered failed state"]


async def test_43_third_restart_in_the_window_alerts_once(
    unit_app: FastAPI, units: HookUnits
) -> None:
    # The scan has never seen this unit: the report has to say where the count began.
    for n in (1, 2, 3):
        units.n_restarts = n
        units.states = [("activating", "auto-restart"), ("active", "running")]
        await report(unit_app)
        assert await decided(unit_app) == []
        units.services = [UnitInfo("app.service", "active", "running", n)]
        await scan(unit_app)
        assert len(await decided(unit_app)) == (1 if n == 3 else 0)
    await scan(unit_app)
    assert await decided(unit_app) == ["app.service: restarting repeatedly"]


async def test_43_a_unit_that_fails_for_good_after_restarts_is_one_incident(
    unit_app: FastAPI, units: HookUnits, hits: Hits
) -> None:
    units.services = [UnitInfo("app.service", "active", "running", 0)]
    await scan(unit_app)
    for n in (1, 2, 3, 4):
        units.n_restarts = n
        units.states = [("activating", "auto-restart"), ("active", "running")]
        await report(unit_app)
        await decided(unit_app)
        units.services = [UnitInfo("app.service", "active", "running", n)]
        await scan(unit_app)
    units.states = [("failed", "failed")]
    units.props = {"Result": "start-limit-hit"}
    await report(unit_app, query="?result=exit-code&exit_code=exited&exit_status=1")
    await decided(unit_app)
    units.services = [UnitInfo("app.service", "failed", "failed", 4)]
    await scan(unit_app)
    [incident] = monitor(unit_app).store.list_incidents()
    signals = [s.message for s in monitor(unit_app).store.signals_for(incident.id)]
    assert "crashes again and again, systemd gave up" in signals
    async with client(unit_app) as c:
        assert (await c.get("/api/services/app.service")).json()["service"]["restarts_24h"] == 4


async def test_43_a_unit_that_only_restarted_quietly_has_a_page(
    unit_app: FastAPI, units: HookUnits
) -> None:
    for n in (0, 1):
        units.services = [UnitInfo("app.service", "active", "running", n)]
        await scan(unit_app)
    async with client(unit_app) as c:
        service = (await c.get("/api/services/systemd:app.service")).json()["service"]
        assert (await c.get("/api/services")).json() == []  # only restarted: no tile
    assert service["restarts_24h"] == 1
    assert service["status"] == "ok"


async def test_43_a_stop_does_not_wait_for_a_report(
    tmp_path: Path, units: HookUnits, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(unit_hook, "SETTLE_S", 3600)
    application = create_app(
        make_config(tmp_path), start_background=False, store=Store(":memory:"), units=units
    )
    async with asyncio.timeout(30):
        async with application.router.lifespan_context(application):
            await report(application)
    assert not monitor(application)._tasks


async def test_43_a_restart_that_does_not_finish_is_down(
    unit_app: FastAPI, units: HookUnits, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A start that hangs can last longer than the 10 min window: nothing would count up.
    monkeypatch.setattr(unit_hook, "RESTART_WAIT_S", 0.05)
    units.states = [("activating", "start-pre")]
    await report(unit_app)
    assert await decided(unit_app) == ["app.service: crashed, not back after 0.05 s"]


# What systemd 262 reports, measured: LoadState, ActiveState, SubState, Type, Result,
# ExecMainCode, NRestarts.
MEASURED = {
    "job works again": ("loaded", "activating", "start", "oneshot", "success", 0, 1),
    "second try finished": ("loaded", "inactive", "dead", "oneshot", "success", 1, 1),
    "stopped by hand": ("loaded", "inactive", "dead", "simple", "exit-code", 1, 0),
    "failed and collectable": ("loaded", "inactive", "dead", "oneshot", "success", 0, 0),
    "collected": ("not-found", "inactive", "dead", "", "success", 0, 0),
}


@pytest.mark.parametrize(
    "case, alerts",
    [
        ("job works again", False),
        ("second try finished", False),
        ("stopped by hand", False),
        ("failed and collectable", True),
        ("collected", True),
    ],
)
async def test_43_measured_answers_of_systemd(
    unit_app: FastAPI,
    units: HookUnits,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
    alerts: bool,
) -> None:
    monkeypatch.setattr(unit_hook, "RESTART_WAIT_S", 0.05)
    load, active, sub, kind, result, code, restarts = MEASURED[case]
    units.states = [(active, sub)]
    units.n_restarts = restarts
    units.props = {"LoadState": load, "Type": kind, "Result": result, "ExecMainCode": code}
    await report(unit_app)
    assert bool(await decided(unit_app)) is alerts


async def test_43_stopping_a_unit_that_waits_for_its_restart_opens_nothing(
    unit_app: FastAPI, units: HookUnits
) -> None:
    units.states = [("activating", "auto-restart")] * 3 + [("inactive", "dead")]
    units.props = {"Type": "simple", "ExecMainCode": 1}
    await report(unit_app)
    assert await decided(unit_app) == []


@pytest.mark.parametrize("scanned_while_running", [False, True])
async def test_43_a_job_that_finished_on_a_later_try_is_counted_once(
    unit_app: FastAPI, units: HookUnits, scanned_while_running: bool
) -> None:
    units.props = {"Type": "oneshot", "ExecMainCode": 1}
    for _ in range(2):  # two runs of a timer job; each starts its counter at 0
        units.services = [UnitInfo("app.service", "activating", "start", 0)]
        await scan(unit_app)
        if scanned_while_running:
            units.services = [UnitInfo("app.service", "activating", "start", 1)]
            await scan(unit_app)
        units.n_restarts = 1
        units.states = [("inactive", "dead")]
        await report(unit_app)
        assert await decided(unit_app) == []
        units.services = [UnitInfo("app.service", "inactive", "dead", None)]
        await scan(unit_app)
    store = monitor(unit_app).store
    assert store.restarts_since(datetime.now(UTC) - timedelta(hours=24)) == {"app.service": 2}


async def test_43_a_job_still_working_is_counted_even_if_no_scan_reads_it(
    unit_app: FastAPI, units: HookUnits
) -> None:
    units.props = {"Type": "oneshot", "ExecMainCode": 0}
    units.n_restarts = 1
    units.states = [("activating", "start")]
    await report(unit_app)
    assert await decided(unit_app) == []
    units.services = [UnitInfo("app.service", "inactive", "dead", None)]  # done by now
    await scan(unit_app)
    store = monitor(unit_app).store
    assert store.restarts_since(datetime.now(UTC) - timedelta(hours=24)) == {"app.service": 1}


async def test_41_health_overview_and_settings_name_a_broken_check(tmp_path: Path) -> None:
    async with live_server(Config(server=ServerConfig(state_dir=tmp_path))) as live:
        watch = live.monitor.selfwatch
        now = [0.0]
        watch.clock = lambda: now[0]
        watch.watch("containers", interval_s=60)
        watch.failed("containers", RuntimeError("no socket at https://ntfy.test/" + "t" * 20))
        async with httpx.AsyncClient(base_url=live.url) as c:
            assert (await c.get("/api/health")).json()["status"] == "ok"
            assert (await c.get("/api/settings")).json()["checks"] == []
            now[0] = 301
            token = {"Authorization": f"Bearer {live.token('admin-token')}"}
            answer = await c.get("/api/health")
            overview = (await c.get("/api/overview")).json()
            settings = (await c.get("/api/settings", headers=token)).json()
    assert answer.status_code == 503
    body = answer.json()
    assert body["reason"] == "monaitoring cannot check the containers: RuntimeError"
    [check] = body["checks"]
    assert check["check"] == "containers" and check["since"]
    assert check["error"] == "RuntimeError: no socket at [address]"
    assert overview["checks"] == settings["checks"] == body["checks"]


async def test_the_overview_says_what_is_left_to_set_up(tmp_path: Path) -> None:
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    async with live_server(config, missing_config=Path("/config/config.yaml")) as live:
        async with httpx.AsyncClient(base_url=live.url) as client:
            (hint,) = (await client.get("/api/overview")).json()["hints"]
            assert "/config/config.yaml" in hint and "restart" in hint
            read = LogRead("errors", 30)
            read.advice = "Do the thing."
            live.app.state.monitor.log_reads.append(read)
            live.app.state.monitor.units = SimpleNamespace(advice="Do another thing.")
            hints = (await client.get("/api/overview")).json()["hints"]
            assert "cannot read the system log. Do the thing." in hints[1]
            assert "sees no failed services, mounts or timers. Do another thing." in hints[2]
    async with live_server(config) as live:
        async with httpx.AsyncClient(base_url=live.url) as client:
            assert (await client.get("/api/overview")).json()["hints"] == []


async def test_settings_show_retention_as_written() -> None:
    config = Config.model_validate({"retention": {"incident_days": "forever"}})
    async with live_server(config) as live, httpx.AsyncClient(base_url=live.url) as c:
        retention = (await c.get("/api/settings")).json()["retention"]
    assert retention == {"probe_days": 7, "probe_hourly_days": 90, "incident_days": "forever"}


async def test_host_history_limits_unknown_keys_and_gaps(tmp_path: Path) -> None:
    config = make_config(tmp_path, history={"days": 2})
    async with live_server(config) as live, httpx.AsyncClient(base_url=live.url) as c:
        now = int(datetime.now(UTC).timestamp()) // 60 * 60
        live.monitor.store.add_samples(
            [("memory", 60, now - n * 60, 415, 500) for n in (1, 2, 200, 201)]
        )
        answer = (await c.get("/api/host/history", params={"key": "memory", "hours": 4})).json()
        points = answer["series"][0]["points"]
        assert answer["step_s"] == 60 and answer["days"] == 2
        assert [p[0] for p in points] == [now - n * 60 for n in (201, 200, 2, 1)]  # a gap
        assert points[0][1:] == [41.5, 50.0]
        few = await c.get("/api/host/history", params={"hours": 4, "points": 2})
        assert len(few.json()["series"][0]["points"]) <= 2
        unknown = await c.get("/api/host/history?key=nothing&key=memory&hours=4")
        assert [s["key"] for s in unknown.json()["series"]] == ["nothing", "memory"]
        assert unknown.json()["series"][0]["points"] == []
        early = await c.get("/api/host/history", params={"until": "2000-01-01T00:00:00"})
        assert early.status_code == 200 and early.json()["series"] == []
        for query in (
            "hours=0",
            "hours=49",
            "hours=nan",
            "points=1",
            "points=301",
            "until=soon",
            "&".join(["key=a"] * 101),
        ):
            assert (await c.get(f"/api/host/history?{query}")).status_code == 422, query


# -- the list of incidents ----------------------------------------------------------------


async def test_incident_list_is_filtered_and_paged_by_the_server(app: FastAPI) -> None:
    m = monitor(app)
    for i, severity in enumerate(("major", "info", "major", "minor", "major")):
        await m.emit(
            Signal(
                source="app:finance",
                subject=f"job{i}",
                status=SignalStatus.FAILING,
                message="failed",
                severity=Severity(severity),
            )
        )
    async with client(app) as c:

        async def ids(query: str = "") -> list[int]:
            return [r["id"] for r in (await c.get(f"/api/incidents{query}")).json()]

        # Without the new parameters the answer is as it always was: all of them.
        assert await ids() == [5, 4, 3, 2, 1]
        assert await ids("?severity=major&limit=2") == [5, 3]
        assert await ids("?severity=major&limit=2&before=3") == [1]
        assert await ids("?severity=info") == [2]
        # With no severity the limit is for info and for the others, each of its own.
        assert await ids("?limit=1") == [5, 2]
        for wrong in ("severity=high", "limit=0", "limit=201", "before=0", "before=" + "9" * 30):
            assert (await c.get(f"/api/incidents?{wrong}")).status_code == 422, wrong
        # The number in the browser tab: all open ones, not only those that the overview lists.
        for i in range(100):
            await m.emit(
                Signal(source="app:finance", subject=f"more{i}", status=SignalStatus.FAILING)
            )
        overview = (await c.get("/api/overview")).json()
        assert (overview["open_count"], len(overview["incidents"])) == (104, 100)
        assert (await c.get("/api/open")).json() == {"host": overview["host"], "open_count": 104}


async def test_the_overview_says_where_the_memory_alarm_is(app: FastAPI) -> None:
    m = monitor(app)
    m.vitals = await m.vitals_reader.read(disk_wait_s=0.5, gpu_wait_s=0.5)
    async with client(app) as c:
        assert (await c.get("/api/overview")).json()["vitals"]["memory_limit_percent"] == 95
        m.config.detectors.resources.enabled = False  # no alarm, so no limit
        assert (await c.get("/api/overview")).json()["vitals"]["memory_limit_percent"] is None


# -- a login by the proxy, mutes and large bodies ----------------------------------------


def proxy_config(tmp_path: Path) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path),
        auth=AuthConfig(trusted_proxies=["127.0.0.1"], identity_header="X-User"),
    )


async def test_identity_auth_works_behind_a_real_proxy_and_not_without_one(
    tmp_path: Path,
) -> None:
    """Under real uvicorn, X-Forwarded-For used to replace the client address, so a Caddy-style
    request got 401 while a local process with no X-Forwarded-For was authorised."""
    async with live_server(proxy_config(tmp_path)) as live:
        await live.monitor.emit(signal_at())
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


async def test_mutes_can_be_listed_and_cleared(tmp_path: Path) -> None:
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


async def test_oversized_bodies_are_refused_before_authentication(tmp_path: Path) -> None:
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


# -- reports for ignored units, resolving a unit, health ---------------------------------


def _app(tmp_path: Path, units: FailedUnits | None = None, **systemd: object) -> FastAPI:
    config = Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        detectors={"systemd": systemd},  # type: ignore[arg-type]
    )
    return create_app(config, start_background=False, store=Store(":memory:"), units=units)


def _client(app: FastAPI, token: str | None = None) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 1))
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.AsyncClient(transport=transport, base_url="http://test", headers=headers)


async def test_hook_drops_reports_for_ignored_units(tmp_path: Path) -> None:
    app = _app(tmp_path, ignore_units=["systemd-networkd-wait-online.service"])
    async with app.router.lifespan_context(app):
        hook = (tmp_path / "hook-token").read_text().strip()
        async with _client(app, hook) as c:
            for unit in (
                "systemd-networkd-wait-online.service",
                "monaitoring-report@nginx.service.service",  # built in, like the scan
            ):
                r = await c.post(f"/internal/unit-failed/{unit}")
                assert r.status_code == 202, unit
            assert (await c.get("/api/incidents")).json() == []
            assert (await c.post("/internal/unit-failed/nginx.service")).status_code == 202
            [incident] = (await c.get("/api/incidents")).json()
            assert incident["affected"] == ["nginx.service"]
            assert incident["user_state"] == "down"


async def test_resolving_a_unit_that_is_still_failed_is_refused(tmp_path: Path) -> None:
    units = FailedUnits("nginx.service")
    app = _app(tmp_path, units)
    async with app.router.lifespan_context(app):
        m: Monitor = app.state.monitor
        hook = (tmp_path / "hook-token").read_text().strip()
        admin = (tmp_path / "admin-token").read_text().strip()
        async with _client(app, hook) as c:
            assert (await c.post("/internal/unit-failed/nginx.service")).status_code == 202
        async with _client(app, admin) as c:
            r = await c.post("/api/incidents/1/resolve")
            assert r.status_code == 409
            detail = r.json()["detail"]
            for hint in ("nginx.service", "systemctl reset-failed", "mute", "ignore_units"):
                assert hint in detail, hint
            assert (await c.get("/api/incidents/1")).json()["incident"]["state"] == "open"

            # The next scans therefore do not open a new incident or push.
            pushes = []
            for detector in systemd_detectors(m):
                for signal in await detector.check():
                    pushes += [e for e in m.engine.process(signal) if e.notify]
            assert pushes == []
            assert len(m.store.list_incidents()) == 1

            # Once the unit has left `failed`, resolve works as before.
            units.failed.clear()
            r = await c.post("/api/incidents/1/resolve")
            assert (r.status_code, r.json()["state"]) == (200, "resolved")


async def test_resolving_a_unit_that_still_crash_loops_is_refused(tmp_path: Path) -> None:
    units = FailedUnits()
    app = _app(tmp_path, units)
    async with app.router.lifespan_context(app):
        m: Monitor = app.state.monitor
        scan = next(d for d in m.detectors if isinstance(d, UnitScanDetector))
        for restarts in (0, 5):
            units.looping["app.service"] = restarts
            for signal in await scan.check():
                await m.emit(signal)
        [incident] = m.store.list_incidents()
        admin = (tmp_path / "admin-token").read_text().strip()
        async with _client(app, admin) as c:
            r = await c.post(f"/api/incidents/{incident.id}/resolve")
            assert r.status_code == 409
            assert "app.service" in r.json()["detail"]


async def test_without_dbus_resolve_is_not_blocked(tmp_path: Path) -> None:
    """No scan, so nothing reopens it: resolve keeps its old meaning."""
    app = _app(tmp_path)
    async with app.router.lifespan_context(app):
        hook = (tmp_path / "hook-token").read_text().strip()
        admin = (tmp_path / "admin-token").read_text().strip()
        async with _client(app, hook) as c:
            await c.post("/internal/unit-failed/nginx.service")
        async with _client(app, admin) as c:
            assert (await c.post("/api/incidents/1/resolve")).status_code == 200


async def test_health_is_503_when_degraded(tmp_path: Path) -> None:
    """External dead-man checks usually look only at the status code."""
    config = Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        notify=[NotifierConfig(type="webhook", url="http://hook.example/x")],  # type: ignore[arg-type]
        notify_rules=NotifyRules(delivery_ttl_s=3600),
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
    app = create_app(config, start_background=False, store=Store(":memory:"), http_client=client)
    async with app.router.lifespan_context(app):
        m: Monitor = app.state.monitor
        async with _client(app) as c:
            r = await c.get("/api/health")
            assert (r.status_code, r.json()["status"]) == (200, "ok")
            await m.emit(unit_signal("x.service", 0).model_copy(update={"ts": datetime.now(UTC)}))
            for minute in range(0, 130, 5):
                await m.outbox.deliver_pending(datetime.now(UTC) + timedelta(minutes=minute))
            r = await c.get("/api/health")
            assert (r.status_code, r.json()["status"]) == (503, "degraded")


# -- the test of the AI -------------------------------------------------------------------


def _pretend_claude(tmp_path: Path, name: str, then: str) -> str:
    script = tmp_path / name
    script.write_text(f'#!/bin/sh\necho $$ > "{script}.pid"\n{then}\n')
    script.chmod(0o755)
    return str(script)


def _ended(command: str) -> bool:
    try:
        stat = Path(f"/proc/{Path(command + '.pid').read_text().strip()}/stat").read_text()
    except FileNotFoundError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] == "Z"


def _models_app(tmp_path: Path, command: str) -> FastAPI:
    """Tier 1: a model that answers, with a fallback that refuses the key. Tier 2: Claude
    Code, run by the pretend `command`."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "broken.test":
            return httpx.Response(401, json={"error": {"message": "wrong key"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    good = {"provider": "openai", "url": "http://good.test/v1", "model": "small"}
    broken = {**good, "url": "http://broken.test/v1", "model": "gone"}
    models = ModelsConfig.model_validate(
        {
            "default": {**good, "fallbacks": [broken]},
            "escalation": {"provider": "claude-code", "command": command},
        }
    )
    return create_app(
        make_config(tmp_path, models=models),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(answer)),
    )


async def test_the_models_are_tested_from_the_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    command = _pretend_claude(tmp_path, "claude", "exec sleep 60")
    application = _models_app(tmp_path, command)
    async with application.router.lifespan_context(application):
        m = monitor(application)
        m.diagnoser.failed = {1, 2}
        m.claude_problem = "log in"
        async with client(application) as anon:
            assert (await anon.post("/api/models/test")).status_code == 401
        async with client(application, headers=admin(application)) as c:
            monkeypatch.setattr("monaitoring.app.MODEL_TEST_S", 1.0)
            one, two = await asyncio.gather(c.post("/api/models/test"), c.post("/api/models/test"))
            done, refused = sorted((one, two), key=lambda r: r.status_code)
            assert (refused.status_code, refused.json()["detail"]) == (
                409,
                "A test is running already.",
            )
            good, broken, slow = done.json()
            assert (good["tier"], good["fallback"], good["model"]) == (1, 0, "small")
            assert good["ok"] and good["error"] is None
            assert (broken["fallback"], broken["ok"]) == (1, False)
            assert "HTTP 401" in broken["error"] and "wrong key" in broken["error"]
            assert (slow["tier"], slow["provider"], slow["ok"]) == (2, "claude-code", False)
            assert slow["error"].startswith("no answer within 1 s.")
            assert _ended(command)
            # Only what answered is fine again, and nothing was stored or counted.
            assert m.diagnoser.failed == {2} and m.claude_problem == "log in"
            for table in ("diagnoses", "ai_use"):
                assert m.store._conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0

            # Now Claude Code answers too: both warnings about the AI go away.
            _pretend_claude(tmp_path, "claude", """echo '{"result": "ok"}'""")
            monkeypatch.setattr("monaitoring.app.MODEL_TEST_S", 30.0)
            assert (await c.post("/api/models/test")).json()[2]["ok"]
            assert m.diagnoser.failed == set() and m.claude_problem == ""
            areas = m.coverage().areas
            assert next(a for a in areas if a.id == "ai").state == "watching"


async def test_a_stop_ends_the_test_of_the_models(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    command = _pretend_claude(tmp_path, "claude", "exec sleep 60")
    application = _models_app(tmp_path, command)
    config = make_config(tmp_path)
    server = uvicorn.Server(server_config(application, config, port=0))
    _end_requests_first(server, application)  # as `monaitoring run` does
    sockets = open_sockets(config.server, port=0)
    running = asyncio.create_task(server.serve(sockets=sockets))
    async with asyncio.timeout(30):
        while not server.started:  # noqa: ASYNC110 (uvicorn has no event for it)
            await asyncio.sleep(0.01)
        url = f"http://127.0.0.1:{sockets[0].getsockname()[1]}/api/models/test"
        async with raw_client() as c:
            asked = asyncio.create_task(c.post(url, headers=admin(application)))
            pid = Path(command + ".pid")
            while not (pid.exists() and pid.read_text().strip()):  # noqa: ASYNC110, ASYNC240
                await asyncio.sleep(0.01)
            server.should_exit = True
            answer = await asked
        await running
    assert (answer.status_code, answer.json()["detail"]) == (503, "monaitoring is stopping")
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert _ended(command)
