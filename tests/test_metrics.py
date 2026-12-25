"""GET /metrics: opt-in, valid Prometheus and OpenMetrics exposition, bounded labels."""

import json
import re
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from prometheus_client.openmetrics.parser import (
    text_string_to_metric_families as parse_openmetrics,
)
from prometheus_client.parser import text_string_to_metric_families as parse_prometheus

from monaitoring.app import create_app
from monaitoring.config import (
    AppConfig,
    Config,
    MetricsConfig,
    NotifierConfig,
    ProbeConfig,
    ServerConfig,
)
from monaitoring.detectors import run_periodic
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.models import GpuInfo, Signal, SignalStatus
from monaitoring.store import Store

from .conftest import live_server
from .test_api import client, monitor
from .test_diagnosis import GOOD, FakeProvider

APP_TOKEN = "app-token-0123456789"
OPENMETRICS = "application/openmetrics-text; version=1.0.0"


def make_config(tmp_path: Path, **metrics: object) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        apps=[AppConfig(name="finance", token=APP_TOKEN)],  # type: ignore[arg-type]
        notify=[NotifierConfig(type="webhook", url="http://hook.invalid/x")],  # type: ignore[arg-type]
        probes=[ProbeConfig(name="web", url="http://web.invalid/")],  # type: ignore[arg-type]
        metrics=MetricsConfig(**metrics),  # type: ignore[arg-type]
    )


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200)


async def _app(config: Config) -> AsyncIterator[FastAPI]:
    application = create_app(
        config,
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(_ok)),
    )
    async with application.router.lifespan_context(application):
        yield application


@pytest.fixture
async def app(tmp_path: Path) -> AsyncIterator[FastAPI]:
    async for a in _app(make_config(tmp_path, enabled=True)):
        yield a


def samples(text: str) -> dict[tuple[str, frozenset[tuple[str, str]]], float]:
    out = {}
    for family in parse_prometheus(text):
        for s in family.samples:
            out[(s.name, frozenset(s.labels.items()))] = s.value
    return out


def value(text: str, name: str, **labels: str) -> float | None:
    return samples(text).get((name, frozenset(labels.items())))


async def scrape(app: FastAPI, **headers: str) -> str:
    async with client(app) as c:
        resp = await c.get("/metrics", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.text


# -- opt-in and auth --------------------------------------------------------------------------


async def test_off_by_default(tmp_path: Path) -> None:
    async for application in _app(make_config(tmp_path)):
        async with client(application) as c:
            resp = await c.get("/metrics")
        assert resp.status_code == 404
        assert "metrics.enabled" in resp.text  # not the dashboard's index.html


async def test_token_file_protects_the_endpoint(tmp_path: Path) -> None:
    token_file = tmp_path / "metrics-token"
    token_file.write_text("scrape-secret-0123456789\n")
    async for application in _app(make_config(tmp_path, enabled=True, token_file=token_file)):
        async with client(application) as c:
            assert (await c.get("/metrics")).status_code == 401
            bad = await c.get("/metrics", headers={"Authorization": "Bearer nope"})
            assert bad.status_code == 401
            good = await c.get(
                "/metrics", headers={"Authorization": "Bearer scrape-secret-0123456789"}
            )
            assert good.status_code == 200
            # An empty or missing file locks the endpoint instead of opening it.
            token_file.write_text("")
            assert (await c.get("/metrics")).status_code == 401
            assert (
                await c.get("/metrics", headers={"Authorization": "Bearer "})
            ).status_code == 401
            token_file.unlink()
            assert (await c.get("/metrics")).status_code == 401


# -- format ----------------------------------------------------------------------------------


async def test_prometheus_text_format(app: FastAPI) -> None:
    async with client(app) as c:
        resp = await c.get("/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
    families = {f.name: f for f in parse_prometheus(resp.text)}
    assert families["monaitoring_build_info"].type == "gauge"
    assert families["monaitoring_incidents"].type == "gauge"
    assert families["monaitoring_incident_events"].type == "counter"
    assert "process_cpu_seconds" in families  # standard process collector
    for family in families.values():
        assert family.documentation, family.name  # every metric has HELP


async def test_openmetrics_negotiation(app: FastAPI) -> None:
    async with client(app) as c:
        resp = await c.get("/metrics", headers={"Accept": OPENMETRICS})
    assert resp.headers["content-type"].startswith("application/openmetrics-text")
    assert resp.text.endswith("# EOF\n")
    families = {f.name: f for f in parse_openmetrics(resp.text)}  # strict parser
    assert families["monaitoring_build_info"].type == "gauge"
    assert families["monaitoring_incident_events"].type == "counter"
    assert families["monaitoring_probe_duration_seconds"].type == "histogram"


async def test_names_follow_prometheus_conventions(app: FastAPI) -> None:
    """Prefix, `_total` on counters, base units only, no unit or type mixups."""
    text = await scrape(app)
    for family in parse_prometheus(text):
        if family.name.startswith(("process_", "python_")):
            continue
        assert family.name.startswith("monaitoring_"), family.name
        assert re.fullmatch(r"[a-z_]+", family.name), family.name
        assert not re.search(r"_(ms|milliseconds|minutes|hours|days|percent|kb|mb)\b", family.name)
        if family.type == "counter":
            assert all(s.name.endswith(("_total", "_created")) for s in family.samples)
        if family.type == "histogram":
            assert family.name.endswith(("_seconds", "_ratio")), family.name
        if family.type == "gauge":
            assert not family.name.endswith("_total"), family.name


# -- content ---------------------------------------------------------------------------------


async def test_build_info_and_zeroed_state(app: FastAPI) -> None:
    text = await scrape(app)
    info = [k for k in samples(text) if k[0] == "monaitoring_build_info"]
    assert len(info) == 1 and samples(text)[info[0]] == 1
    # Known label combinations exist at 0, so increase() and absent() behave from the start.
    for state in ("open", "diagnosed", "recovered"):
        for sev in ("minor", "major", "critical"):
            assert value(text, "monaitoring_incidents", state=state, severity=sev) == 0
    assert value(text, "monaitoring_notifications_pending") == 0
    assert value(text, "monaitoring_notifications_failed") == 0
    assert (
        value(text, "monaitoring_notification_deliveries_total", notifier="webhook", outcome="sent")
        == 0
    )
    assert value(text, "monaitoring_app_events_total", app="finance", outcome="accepted") == 0
    assert value(text, "monaitoring_incident_events_total", kind="opened", severity="major") == 0


async def test_incidents_signals_and_events(app: FastAPI) -> None:
    m = monitor(app)
    await m.emit(Signal(source="probe", subject="web", status=SignalStatus.FAILING, message="x"))
    await m.emit(Signal(source="probe", subject="web", status=SignalStatus.OK))
    await m.emit(Signal(source="systemd", subject="a.service", status=SignalStatus.FAILING))
    text = await scrape(app)
    assert value(text, "monaitoring_signals_total", source="probe", status="failing") == 1
    assert value(text, "monaitoring_signals_total", source="probe", status="ok") == 1
    assert value(text, "monaitoring_incident_events_total", kind="opened", severity="major") == 2
    assert value(text, "monaitoring_incident_events_total", kind="recovered", severity="major") == 1
    assert value(text, "monaitoring_incidents", state="open", severity="major") == 1
    assert value(text, "monaitoring_incidents", state="recovered", severity="major") == 1


async def test_no_incident_ids_or_free_text_in_labels(app: FastAPI) -> None:
    """Many incidents must not grow the series count: no IDs, subjects or messages."""
    m = monitor(app)
    before = len(samples(await scrape(app)))
    for i in range(30):
        await m.emit(
            Signal(
                source="systemd",
                subject=f"unit-{i}.service",
                status=SignalStatus.FAILING,
                message=f"secret message {i}",
            )
        )
    text = await scrape(app)
    assert "unit-" not in text and "secret message" not in text
    # Only the new systemd signal series appears; incidents are counted, not listed.
    assert len(samples(text)) - before <= 2


async def test_app_events_counted(app: FastAPI) -> None:
    async with client(app) as c:
        body = {"subject": "bank-sync", "message": "sync failed"}
        resp = await c.post(
            "/api/events", json=body, headers={"Authorization": f"Bearer {APP_TOKEN}"}
        )
        assert resp.status_code == 202
    text = await scrape(app)
    assert value(text, "monaitoring_app_events_total", app="finance", outcome="accepted") == 1
    assert value(text, "monaitoring_signals_total", source="app:finance", status="failing") == 1


async def test_probe_metrics(app: FastAPI) -> None:
    m = monitor(app)
    assert m.probe_detector is not None
    text = await scrape(app)
    assert value(text, "monaitoring_probe_success", probe="web") is None  # not run yet
    for signal in await m.probe_detector.check():
        await m.emit(signal)
    text = await scrape(app)
    assert value(text, "monaitoring_probe_success", probe="web") == 1
    assert value(text, "monaitoring_probe_checks_total", probe="web", result="success") == 1
    assert value(text, "monaitoring_probe_duration_seconds_count", probe="web") == 1


async def test_removed_probe_series_go_away(tmp_path: Path) -> None:
    store = Store(":memory:")
    detector = HttpProbeDetector(
        [ProbeConfig(name="gone", url="http://gone.invalid/")],  # type: ignore[arg-type]
        httpx.AsyncClient(transport=httpx.MockTransport(_ok)),
        store,
    )
    from monaitoring.metrics import Metrics

    metrics = Metrics(Config(server=ServerConfig(state_dir=tmp_path)))
    detector.observe = metrics.probe_result
    await detector.check()
    text, _ = metrics.render(None)
    assert 'probe="gone"' in text.decode()
    metrics.forget_probes(["gone"])
    assert 'probe="gone"' not in metrics.render(None)[0].decode()


async def test_detector_runs_and_freshness(app: FastAPI) -> None:
    m = monitor(app)

    class Boom:
        name = "boom"
        interval_s = 3600.0
        calls = 0

        async def check(self) -> list[Signal]:
            raise RuntimeError("nope")

    import asyncio

    async def run_once(detector: object) -> None:
        task = asyncio.create_task(run_periodic(detector, m.emit, m.metrics.detector_run))  # type: ignore[arg-type]
        await asyncio.sleep(0.05)
        task.cancel()

    assert m.probe_detector is not None
    await run_once(m.probe_detector)
    await run_once(Boom())
    text = await scrape(app)
    assert value(text, "monaitoring_detector_runs_total", detector="http-probe", outcome="ok") == 1
    assert value(text, "monaitoring_detector_runs_total", detector="boom", outcome="error") == 1
    fresh = value(
        text, "monaitoring_detector_last_success_timestamp_seconds", detector="http-probe"
    )
    assert fresh is not None and fresh > 1.7e9
    assert (
        value(text, "monaitoring_detector_last_success_timestamp_seconds", detector="boom") is None
    )


async def test_diagnosis_metrics(app: FastAPI) -> None:
    m = monitor(app)
    m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(GOOD)])  # type: ignore[assignment]
    await m.emit(Signal(source="probe", subject="web", status=SignalStatus.FAILING, message="x"))
    for task in list(m._tasks):
        if not task.done() and "investigation" in repr(task.get_coro()):
            await task
    text = await scrape(app)
    labels = {"tier": "1", "provider": "openai", "model": "openai-model"}
    assert value(text, "monaitoring_diagnosis_runs_total", **labels, outcome="success") == 1
    assert value(text, "monaitoring_diagnosis_tokens_total", **labels) == 100
    assert value(text, "monaitoring_diagnosis_duration_seconds_count", tier="1") == 1
    assert value(text, "monaitoring_diagnosis_confidence_ratio_count", tier="1") == 1
    assert value(text, "monaitoring_diagnoses_in_progress") == 0


async def test_notification_deliveries(app: FastAPI) -> None:
    m = monitor(app)
    await m.emit(Signal(source="probe", subject="web", status=SignalStatus.FAILING, message="x"))
    await m.outbox.deliver_pending()
    text = await scrape(app)
    sent = value(
        text, "monaitoring_notification_deliveries_total", notifier="webhook", outcome="sent"
    )
    assert sent == 1


async def test_live_server_scrape(tmp_path: Path) -> None:
    """Through real uvicorn with the default Host checks, as Prometheus would scrape it."""
    config = Config(server=ServerConfig(state_dir=tmp_path), metrics=MetricsConfig(enabled=True))
    async with live_server(config) as live, httpx.AsyncClient() as c:
        resp = await c.get(f"{live.url}/metrics")
    assert resp.status_code == 200
    assert any(f.name == "monaitoring_build_info" for f in parse_prometheus(resp.text))


def test_tokens_by_kind(tmp_path: Path) -> None:
    from monaitoring.metrics import Metrics

    metrics = Metrics(Config(server=ServerConfig(state_dir=tmp_path)))
    metrics.diagnosis(
        tier=1,
        provider="anthropic",
        model="m",
        ok=True,
        seconds=1,
        tokens=10,
        token_kinds={"input": 1, "cache_write": 2, "cache_read": 3, "output": 4},
    )
    counted = {
        s.labels["kind"]: s.value
        for s in metrics.diagnosis_tokens_by_kind.collect()[0].samples
        if s.name.endswith("_total")
    }
    assert counted == {"input": 1, "cache_write": 2, "cache_read": 3, "output": 4}


async def test_graphics_cards(app: FastAPI) -> None:
    monitor_ = monitor(app)
    assert "monaitoring_gpu_" not in await scrape(app)  # nothing read yet
    monitor_.vitals = await monitor_.vitals_reader.read()
    cards = [
        GpuInfo(
            name="Card (01:00.0)",
            temperature_c=52,
            utilization_percent=18,
            memory_used_mb=1024,
            memory_total_mb=2048,
            power_w=210,
        ),
        GpuInfo(name="Card (02:00.0)", asleep=True),
    ]
    monitor_.vitals = monitor_.vitals.model_copy(update={"gpus": cards})
    text = await scrape(app)
    label = {"gpu": "Card (01:00.0)"}
    assert value(text, "monaitoring_gpu_temperature_celsius", **label) == 52
    assert value(text, "monaitoring_gpu_utilization_ratio", **label) == 0.18
    assert value(text, "monaitoring_gpu_memory_used_bytes", **label) == 2**30
    assert value(text, "monaitoring_gpu_memory_total_bytes", **label) == 2**31
    assert value(text, "monaitoring_gpu_power_watts", **label) == 210
    assert "02:00.0" not in text  # unknown values are left out
