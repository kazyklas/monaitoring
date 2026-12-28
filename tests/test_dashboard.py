"""The dashboard API (overview, services, incident detail, actions, SSE, static UI) and
names from outside in the addresses of its pages."""

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from fastapi import FastAPI

from monaitoring import app as app_module
from monaitoring import dashboard
from monaitoring.app import Monitor, create_app
from monaitoring.config import (
    AppConfig,
    Config,
    DetectorsConfig,
    DnsDetector,
    ModelConfig,
    ModelsConfig,
    NotifierConfig,
    ProbeConfig,
    ServerConfig,
)
from monaitoring.dashboard import Checked, services
from monaitoring.detectors import dns as dns_module
from monaitoring.events import EventBus
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.providers import Completion
from monaitoring.store import Store

from .conftest import live_server, raw_client

GOOD = {
    "summary": "jellyfin is down",
    "probable_cause": "the container exited",
    "confidence": 0.9,
    "evidence": [{"source": "signals", "quote": "connection refused"}],
}


class Fake:
    name = "openai"
    model = "fake"

    def __init__(self) -> None:
        self.calls = 0
        # Set it to hold every answer until the test opens it: an instant fake lets an
        # investigation finish between two requests on a slow runner.
        self.gate: asyncio.Event | None = None

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion:
        self.calls += 1
        if self.gate is not None:
            await self.gate.wait()
        return Completion(json.dumps(GOOD) if json_output else "It exited with code 137.", 10)


def make_config(tmp_path: Path, themes: Path | None = None) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"], themes_dir=themes),
        probes=[ProbeConfig(name="jellyfin", url="http://127.0.0.1:8096/health")],  # type: ignore[arg-type]
        detectors=DetectorsConfig(dns=DnsDetector(names=["example.com"])),
        notify=[NotifierConfig(type="webhook", url="http://hook.invalid/secret-path")],  # type: ignore[arg-type]
        models=ModelsConfig(default=ModelConfig()),
    )


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    themes = tmp_path / "themes"
    themes.mkdir()
    (themes / "theme.css").write_text(":root{--accent:#f0f}")
    application = create_app(
        make_config(tmp_path, themes),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))),
    )
    async with application.router.lifespan_context(application):
        m: Monitor = application.state.monitor
        m.diagnoser.tiers[1] = Fake()
        yield application


def client(app: FastAPI, token: str | None = None) -> httpx.AsyncClient:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)),
        base_url="http://test",
        headers=headers,
    )


def mon(app: FastAPI) -> Monitor:
    m: Monitor = app.state.monitor
    return m


def admin(app: FastAPI) -> str:
    return (mon(app).config.server.state_dir / "admin-token").read_text().strip()


async def settle(m: Monitor) -> None:
    for _ in range(300):
        if not m._running:
            break
        await asyncio.sleep(0.01)


async def open_incident(m: Monitor) -> int:
    now = datetime.now(UTC)
    for i in range(5):
        m.store.add_probe_result("jellyfin", now - timedelta(minutes=10 - i), True, 20.0, 200, None)
    m.store.add_probe_result("jellyfin", now, False, None, None, "connection refused")
    await m.emit(
        Signal(
            source="probe",
            subject="jellyfin",
            status=SignalStatus.FAILING,
            message="connection refused",
        )
    )
    await settle(m)
    return m.store.list_incidents()[0].id


async def test_the_banner_names_the_most_serious_problem(app: FastAPI) -> None:
    """It named the newest one: "wallpaper: not changed" while the database was down."""
    m = mon(app)

    async def open_one(subject: str, severity: Severity) -> int:
        failing = SignalStatus.FAILING
        await m.emit(
            Signal(source="app:x", subject=subject, status=failing, message="", severity=severity)
        )
        await settle(m)
        return m.store.list_incidents()[0].id

    async def named() -> int:
        async with client(app) as c:
            data = (await c.get("/api/overview")).json()
        [row] = [i for i in data["incidents"] if i["id"] == data["headline_id"]]
        assert data["headline"] == (row["summary"] or row["title"])
        return data["headline_id"]

    old = await open_one("old", Severity.CRITICAL)
    new = await open_one("new", Severity.CRITICAL)
    await open_one("wallpaper", Severity.MINOR)
    assert await named() == new
    m.store.mute_incident(new, datetime.now(UTC) + timedelta(hours=8))
    assert await named() == old


async def test_overview_has_banner_services_and_diagnosis(app: FastAPI) -> None:
    async with client(app) as c:
        data = (await c.get("/api/overview")).json()
        assert data["status"] == "ok" and data["open_count"] == 0
        assert {s["key"] for s in data["services"]} == {"probe:jellyfin", "dns:example.com"}

        inc_id = await open_incident(mon(app))
        data = (await c.get("/api/overview")).json()
    assert data["status"] == "incidents"
    assert data["headline"] == "jellyfin is down"
    [row] = data["incidents"]
    assert row["id"] == inc_id and row["confidence"] == 0.9 and row["diagnosis_tier"] == 1
    jelly = next(s for s in data["services"] if s["key"] == "probe:jellyfin")
    assert jelly["status"] == "down" and jelly["open_incident"] == inc_id
    assert len(jelly["buckets"]) == 24
    assert jelly["uptime_24h"] == pytest.approx(100 * 5 / 6, abs=0.01)
    assert data["diagnosis_enabled"] is True


async def test_service_detail_by_key_or_name(app: FastAPI) -> None:
    await open_incident(mon(app))
    async with client(app) as c:
        by_key = (await c.get("/api/services/probe:jellyfin")).json()
        by_name = (await c.get("/api/services/jellyfin")).json()
        missing = await c.get("/api/services/nope")
    assert by_key["service"]["key"] == by_name["service"]["key"] == "probe:jellyfin"
    assert len(by_key["daily"]) == 30
    assert by_key["probes"][0]["error"] == "connection refused"
    assert len(by_key["incidents"]) == 1
    assert missing.status_code == 404


async def test_incident_detail_carries_diagnosis_evidence_and_chat(app: FastAPI) -> None:
    m = mon(app)
    inc_id = await open_incident(m)
    async with client(app, admin(app)) as c:
        r = await c.post(f"/api/incidents/{inc_id}/messages", json={"text": "why?"})
        assert r.status_code == 202
        for _ in range(100):
            if len(m.store.messages_for(inc_id)) == 2:
                break
            await asyncio.sleep(0.01)
        detail = (await c.get(f"/api/incidents/{inc_id}")).json()
    assert detail["incident"]["state"] == "diagnosed"
    assert detail["diagnoses"][0]["result"]["summary"] == "jellyfin is down"
    assert detail["diagnoses"][0]["quote_check"]["missing"] == []
    assert "signals" in detail["evidence"]
    assert [x["role"] for x in detail["messages"]] == ["user", "assistant"]
    assert detail["messages"][1]["text"] == "It exited with code 137."


async def test_actions_need_the_admin_token(app: FastAPI) -> None:
    inc_id = await open_incident(mon(app))
    async with client(app) as c:
        for path, body in [
            (f"/api/incidents/{inc_id}/investigate", None),
            (f"/api/incidents/{inc_id}/messages", {"text": "x"}),
            ("/api/notify/test", None),
        ]:
            assert (await c.post(path, json=body)).status_code == 401, path


async def test_investigate_reruns_and_refuses_while_running(app: FastAPI) -> None:
    m = mon(app)
    inc_id = await open_incident(m)
    fake = m.diagnoser.tiers[1]
    fake.gate = asyncio.Event()  # type: ignore[attr-defined]
    async with client(app, admin(app)) as c:
        r1 = await c.post(f"/api/incidents/{inc_id}/investigate")
        r2 = await c.post(f"/api/incidents/{inc_id}/investigate")  # r1's run is still held
        fake.gate.set()  # type: ignore[attr-defined]
        await settle(m)
        tier2 = await c.post(f"/api/incidents/{inc_id}/investigate", json={"tier": 2})
    assert r1.status_code == 202
    assert r2.status_code == 409  # one at a time
    assert tier2.status_code == 409  # not configured
    assert fake.calls == 2  # type: ignore[attr-defined]


async def test_settings_never_expose_secrets(app: FastAPI) -> None:
    async with client(app) as c:
        anonymous = (await c.get("/api/settings")).text
    async with client(app, admin(app)) as c:
        text = (await c.get("/api/settings")).text
    assert "secret-path" not in anonymous and "hook.invalid" not in anonymous
    data = json.loads(text)
    assert "secret-path" not in text and "hook.invalid" not in text
    [channel] = data["notifiers"]
    assert channel.pop("buttons") is False and channel.pop("no_buttons")
    assert channel == {"name": "webhook", "type": "webhook", "min_severity": "minor"}
    assert data["models"]["default"] == {
        "provider": "openai",
        "model": "qwen4",
        "credentials": "no key",
        "fallbacks": [],
    }


async def test_notify_test_reports_per_notifier(app: FastAPI) -> None:
    async with client(app, admin(app)) as c:
        out = (await c.post("/api/notify/test")).json()
    assert out == [{"notifier": "webhook", "ok": True, "error": None}]


async def test_event_bus_streams_and_resyncs_slow_clients() -> None:
    bus = EventBus()
    stream = bus.stream(heartbeat_s=0.05)
    assert await anext(stream) == "retry: 3000\n\n"
    bus.publish("incident", {"id": 1})
    assert await anext(stream) == 'event: incident\ndata: {"id": 1}\n\n'
    assert await anext(stream) == ": keepalive\n\n"
    for i in range(500):
        bus.publish("signal", {"i": i})
    assert (await anext(stream)).startswith("event: resync")
    await stream.aclose()
    assert bus.subscribers == 0


async def test_api_404_and_themes(app: FastAPI) -> None:
    async with client(app) as c:
        assert (await c.get("/api/does-not-exist")).status_code == 404
        theme = await c.get("/themes/theme.css")
        assert theme.text == ":root{--accent:#f0f}" and "text/css" in theme.headers["content-type"]
        token = admin(app)
        for path in ("/themes/..%2Fadmin-token", "/themes/../admin-token", "/admin-token"):
            assert token not in (await c.get(path)).text, path
        assert (await c.get("/themes/other.css")).text == ""


async def test_ui_serves_index_for_deep_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<html>ui</html>")
    (web / "assets" / "app.js").write_text("js")
    (tmp_path / "secret.txt").write_text("nope")
    monkeypatch.setattr(app_module, "UI_DIR", web)
    application = create_app(make_config(tmp_path), start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application), client(application) as c:
        assert (await c.get("/incidents/7")).text == "<html>ui</html>"
        asset = await c.get("/assets/app.js")
        assert asset.text == "js" and "immutable" in asset.headers["cache-control"]
        assert (await c.get("/../secret.txt")).text != "nope"
        assert (await c.get("/%2e%2e/secret.txt")).text != "nope"
        assert (await c.get("/api/nope")).status_code == 404


async def test_ui_not_built_says_how(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module, "UI_DIR", tmp_path / "missing")
    application = create_app(make_config(tmp_path), start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application), client(application) as c:
        r = await c.get("/")
    assert r.status_code == 503 and "npm run build" in r.text


def test_stop_does_not_wait_for_open_dashboards() -> None:
    """An open dashboard holds /api/stream forever; a stop must not wait for it."""
    from monaitoring.cli import server_config

    cfg = server_config(object(), Config())
    assert cfg.timeout_graceful_shutdown is not None and cfg.timeout_graceful_shutdown <= 5


def tiles(data: dict[str, object]) -> dict[str, str]:
    return {s["key"]: s["status"] for s in data["services"]}  # type: ignore[attr-defined]


async def test_a_thing_without_a_check_has_a_tile_only_while_it_has_a_problem(
    app: FastAPI,
) -> None:
    m = mon(app)

    async def emit(status: SignalStatus) -> None:
        await m.emit(Signal(source="container", subject="old", status=status, message="exited"))

    always = {"probe:jellyfin", "dns:example.com"}
    async with client(app) as c:
        await emit(SignalStatus.FAILING)
        assert tiles((await c.get("/api/overview")).json())["container:old"] == "down"
        m.store.set_mute("container:old", m.now() + timedelta(hours=1))
        assert tiles((await c.get("/api/overview")).json())["container:old"] == "muted"
        await emit(SignalStatus.OK)
        # Muted or not: what works again, or was removed, has no tile, but keeps its page.
        assert set(tiles((await c.get("/api/overview")).json())) == always
        assert {s["key"] for s in (await c.get("/api/services")).json()} == always
        assert (await c.get("/api/services/container:old")).status_code == 200
    await settle(m)


def test_a_website_that_was_not_checked_for_a_while_is_unknown() -> None:
    store, now = Store(":memory:"), datetime.now(UTC)
    probes = [("old", "http://192.0.2.1/"), ("fresh", "http://192.0.2.2/")]
    store.add_probe_result("old", now - timedelta(days=3), True, 5.0, 200, None)
    store.add_probe_result("fresh", now - timedelta(minutes=4), True, 5.0, 200, None)
    out = {s.name: s for s in dashboard.services(store, now, probes, [])}
    assert (out["old"].status, out["fresh"].status) == ("unknown", "ok")
    assert out["old"].last_checked == now - timedelta(days=3)


async def test_a_dns_name_is_what_the_last_look_found(tmp_path: Path) -> None:
    answers: list[str | None] = [None, "timeout"]

    async def look(name: str) -> str | None:
        return answers.pop(0)

    cfg = DnsDetector(names=["example.org"], failures_to_open=3)
    detector = dns_module.DnsDetector(cfg, system=look)

    def status(dns_every_s: float | None = 60) -> list[str]:
        checked = dashboard.Checked(dns_every_s=dns_every_s, dns_looks=detector.looks)
        found = dashboard.services(
            Store(":memory:"), datetime.now(UTC), [], cfg.names, checked=checked
        )
        return [s.status for s in found]

    assert status() == ["unknown"]
    await detector.check()
    assert status() == ["ok"]
    await detector.check()
    assert status() == ["degraded"]  # failed, but not often enough for a problem
    assert status(dns_every_s=None) == []  # the check is switched off


def test_tiles_are_ordered_bad_first_and_else_as_in_the_config() -> None:
    store, now = Store(":memory:"), datetime.now(UTC)
    names = ["fine", "stale", "failing-once", "broken", "quiet", "also-fine"]
    for name in ("fine", "broken", "quiet", "also-fine"):
        store.add_probe_result(name, now, True, 5.0, 200, None)
    store.add_probe_result("failing-once", now, False, None, 500, "HTTP 500")
    store.set_mute("probe:quiet", now + timedelta(hours=1))
    store.create_incident(
        fingerprint="f",
        title="t",
        severity=Severity.MAJOR,
        opened_at=now,
        key="probe:broken",
        subject="broken",
        message="m",
        cause_marker=None,
        user_state=None,
    )
    out = dashboard.services(store, now, [(n, "http://192.0.2.1/") for n in names], [])
    assert [s.name for s in out] == [
        "broken",
        "stale",
        "failing-once",
        "quiet",
        "fine",
        "also-fine",
    ]


async def test_a_question_that_lost_its_answer_gets_a_note_at_the_start(tmp_path: Path) -> None:
    store = Store(":memory:")
    now = datetime.now(UTC)
    ids = []
    for name in ("lost", "answered"):
        signal = Signal(source="probe", subject=name, status=SignalStatus.FAILING, message="x")
        first = Monitor(make_config(tmp_path), store, httpx.AsyncClient(), None)
        await first.emit(signal)
        ids.append(max(i.id for i in store.list_incidents()))
        store.add_message(ids[-1], "user", "why?", now)
    store.add_message(ids[1], "assistant", "because", now)
    application = create_app(make_config(tmp_path), start_background=False, store=store)
    async with application.router.lifespan_context(application):
        lost = [m.text for m in store.messages_for(ids[0])]
        answered = [m.text for m in store.messages_for(ids[1])]
    assert lost == ["why?", app_module.LOST_ANSWER]
    assert answered == ["why?", "because"]


async def test_one_question_at_a_time_and_answering_says_since_when(app: FastAPI) -> None:
    m = mon(app)
    inc_id = await open_incident(m)
    fake = m.diagnoser.tiers[1]
    fake.gate = asyncio.Event()  # type: ignore[attr-defined]
    told: list[str] = []
    publish = m.bus.publish
    m.bus.publish = lambda kind, data: (told.append(kind), publish(kind, data))  # type: ignore[assignment, func-returns-value, method-assign]
    url = f"/api/incidents/{inc_id}"
    async with client(app, admin(app)) as c:
        both = await asyncio.gather(
            c.post(f"{url}/messages", json={"text": "why?"}),
            c.post(f"{url}/messages", json={"text": "and?"}),
        )
        assert sorted(r.status_code for r in both) == [202, 409]
        refused = next(r for r in both if r.status_code == 409)
        assert "still answering" in refused.json()["detail"]
        during = (await c.get(url)).json()
        assert during["answering"] and during["now"] >= during["answering"]
        fake.gate.set()  # type: ignore[attr-defined]
        await asyncio.gather(*m._tasks)
        after = (await c.get(url)).json()
        assert after["answering"] is None and len(after["messages"]) == 2

        async def broken(*args: object, **kwargs: object) -> Completion:
            raise RuntimeError("boom")

        fake.complete = broken  # type: ignore[attr-defined, method-assign]
        assert (await c.post(f"{url}/messages", json={"text": "again"})).status_code == 202
        await asyncio.gather(*m._tasks)
        assert (await c.get(url)).json()["answering"] is None
    # each question: asked, and answering is over (with the answer)
    assert told.count("message") == 4


async def test_the_incident_says_what_the_ai_can_do(app: FastAPI) -> None:
    m = mon(app)
    inc_id = await open_incident(m)
    first = m.diagnoser.tiers[1]
    m.config.models.escalation = ModelConfig(provider="anthropic", daily_budget=1)

    async def ai() -> dict[str, object]:
        async with client(app) as c:
            got: dict[str, object] = (await c.get(f"/api/incidents/{inc_id}")).json()["ai"]
        return got

    none = {"enabled": False, "deeper": False, "deeper_left": None, "deeper_limit": None}
    del m.diagnoser.tiers[1]
    assert await ai() == none
    m.diagnoser.tiers[1] = first
    assert await ai() == none | {"enabled": True}
    m.diagnoser.tiers[2] = Fake()
    two = {"enabled": True, "deeper": True, "deeper_left": 1, "deeper_limit": 1}
    assert await ai() == two
    m.store.start_diagnosis(inc_id, 2, "anthropic", "m", datetime.now(UTC))
    assert await ai() == two | {"deeper_left": 0}


# -- names from outside work in every address --------------------------------------------


APP_TOKEN = "t" * 20


NAMES = [
    "disk 90% full",
    "a%2Fb",
    "100%",
    "/var/lib",
    "//",
    "a/b",
    "what?",
    "#1 queue",
    "a+b",
    "two  spaces",
    "Zürich Übersicht",
    "rocket \U0001f680",
    "a/../b",
    ".",
    "..",
    "\U0001f680" * 200,  # the longest subject allowed
]


def encode(name: str) -> str:
    return quote(name, safe="!'()*")  # what encodeURIComponent does


def built_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<html>ui</html>")
    (web / "assets" / "app.js").write_text("js")
    monkeypatch.setattr(app_module, "UI_DIR", web)


def config(tmp_path: Path) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path),
        apps=[AppConfig(name="finance", token=APP_TOKEN, rate_limit_per_min=100)],  # type: ignore[arg-type]
    )


async def test_every_name_has_a_service_page(tmp_path: Path) -> None:
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        for name in NAMES:
            r = await c.post(
                f"{live.url}/api/events",
                json={"subject": name, "message": "test"},
                headers={"Authorization": f"Bearer {APP_TOKEN}"},
            )
            assert r.status_code == 202, name
        for name in NAMES:
            key = f"app:finance:{name}"
            r = await c.get(f"{live.url}/api/services/{encode(key)}")
            assert r.status_code == 200, name
            assert r.json()["service"]["key"] == key
            if name not in (".", ".."):  # no client can put these in a path on their own
                r = await c.get(f"{live.url}/api/services/{encode(name)}")
                assert r.status_code == 200, name
                assert r.json()["service"]["name"] == name


async def test_reload_of_a_service_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    built_ui(tmp_path, monkeypatch)
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        for name in NAMES:
            if name in (".", ".."):
                continue
            r = await c.get(f"{live.url}/services/{encode(name)}")
            assert r.status_code == 200 and r.text == "<html>ui</html>", name


async def test_a_script_file_of_an_older_version_is_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built_ui(tmp_path, monkeypatch)
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        assert (await c.get(f"{live.url}/assets/app.js")).text == "js"
        r = await c.get(f"{live.url}/assets/index-old.js")
        assert r.status_code == 404
        assert "immutable" not in r.headers.get("cache-control", "")


def test_groups_stand_below_the_others_in_the_order_of_the_config() -> None:
    store = Store(":memory:")
    now = datetime.now(UTC)
    names = ["switch", "web", "nas", "tv", "printer"]
    store.add_probe_result("nas", now, True, 1.0, None, None)
    store.add_probe_result("printer", now, False, None, None, "no answer within 10 s")
    groups = {"switch": "Network", "nas": "Devices", "tv": "Network", "printer": "Devices"}
    tiles = services(
        store,
        now,
        [(n, f"ping://{n}.test") for n in names],
        [],
        checked=Checked(groups=groups),
    )
    assert [(t.group, t.name) for t in tiles] == [
        (None, "web"),
        ("Network", "switch"),
        ("Network", "tv"),
        ("Devices", "printer"),  # a problem comes first inside its group
        ("Devices", "nas"),
    ]
