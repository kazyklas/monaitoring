"""Regression tests for review-m0-round3.md. Names carry the item number."""

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from monaitoring.app import Monitor, create_app
from monaitoring.config import (
    Config,
    NotifierConfig,
    NotifyRules,
    ServerConfig,
    SystemdDetector,
)
from monaitoring.detectors.systemd import UnitInfo, UnitRecoveryDetector, UnitScanDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import IncidentState, Signal, SignalStatus, UserState
from monaitoring.store import Store

from .conftest import live_server

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
F, OK = SignalStatus.FAILING, SignalStatus.OK
ROOT = Path(__file__).parent.parent
SYSTEMD = ROOT / "src" / "monaitoring" / "data" / "systemd"
ENTRY_POINT = Path(sys.executable).parent / "monaitoring"  # the installed console script


class FakeUnits:
    """Mutable stand-in for D-Bus: `failed` is the set of units currently in `failed`."""

    def __init__(self, *failed: str) -> None:
        self.failed: set[str] = set(failed)
        self.looping: dict[str, int] = {}  # unit -> NRestarts

    async def unit_state(self, unit: str) -> str | None:
        return "failed" if unit in self.failed else "active"

    async def list_units(self) -> list[UnitInfo]:
        units = [UnitInfo(n, "failed", "failed", 0) for n in sorted(self.failed)]
        units += [UnitInfo(n, "active", "running", r) for n, r in self.looping.items()]
        return units


def unit_file(path: Path) -> dict[str, dict[str, str]]:
    """Section -> {key: last value}. Enough for the assertions below."""
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
        else:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    return sections


# -- R3-1 ---------------------------------------------------------------------------------


class _Capture(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None]] = []

    def do_POST(self) -> None:  # noqa: N802
        _Capture.seen.append((self.path, self.headers.get("Authorization")))
        self.send_response(202)
        self.end_headers()

    def log_message(self, *args: object) -> None:
        pass


@contextmanager
def capture_on(port: int) -> Iterator[str]:
    _Capture.seen.clear()
    server = http.server.HTTPServer(("127.0.0.1", port), _Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def unreadable_config(tmp_path: Path) -> Path:
    if os.geteuid() == 0:
        pytest.skip("root can read any file")
    path = tmp_path / "config.yaml"
    path.write_text("server:\n  port: 9130\n")
    path.chmod(0)
    return path


def test_r3_1_report_unit_runs_as_the_group_that_can_read_the_config() -> None:
    """The docs install the config root:monaitoring 0640; a DynamicUser= cannot read it."""
    unit = unit_file(SYSTEMD / "monaitoring-report@.service")
    service = unit["Service"]
    assert service.get("DynamicUser", "no") == "no"
    assert (service.get("User"), service.get("Group")) == ("monaitoring", "monaitoring")
    sysusers = (SYSTEMD / "monaitoring.sysusers.conf").read_text()
    assert "g monaitoring" in sysusers
    docs = (ROOT / "website" / "docs" / "systemd" / "index.html").read_text()
    assert "0640 root:monaitoring" in docs  # the group install-service gives the config to
    # The hardening DynamicUser= implied stays.
    for key in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "RemoveIPC", "RestrictSUIDSGID"):
        assert key in service, key


def test_r3_1_report_with_an_unreadable_config_warns_and_uses_the_default_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from monaitoring import cli

    config = unreadable_config(tmp_path)
    token = tmp_path / "tok"
    token.write_text("hook-token\n")
    monkeypatch.delenv("MONAITORING_URL", raising=False)
    with capture_on(0) as url:
        monkeypatch.setattr(cli, "DEFAULT_URL", url)
        with pytest.raises(SystemExit) as exc:
            cli.main(
                ["report", "nginx.service", "--config", str(config), "--token-file", str(token)]
            )
    assert exc.value.code == 0
    assert _Capture.seen == [("/internal/unit-failed/nginx.service", "Bearer hook-token")]
    err = capsys.readouterr().err
    assert "cannot read" in err and "PermissionError" in err and url in err


def test_r3_1_real_entry_point_with_an_unreadable_config_still_reports(tmp_path: Path) -> None:
    """The exact shell reproduction from the review, on the installed `monaitoring` script."""
    config = unreadable_config(tmp_path)
    token = tmp_path / "tok"
    token.write_text("hook-token\n")
    env = {k: v for k, v in os.environ.items() if k != "MONAITORING_URL"}
    with ExitStack() as stack:
        try:
            stack.enter_context(capture_on(9130))  # stands in for the default address
        except OSError:
            pytest.skip("port 9130 is in use")
        r = subprocess.run(
            [str(ENTRY_POINT), "report", "nginx.service", "--config", str(config)]
            + ["--token-file", str(token)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
    assert r.returncode == 0, r.stderr
    assert "cannot read" in r.stderr
    assert _Capture.seen == [("/internal/unit-failed/nginx.service", "Bearer hook-token")]


async def test_r3_1_real_entry_point_ignores_an_invalid_apps_section(tmp_path: Path) -> None:
    """`report` needs server.listen and server.port only: a bad app token elsewhere in the
    config must not break the hook."""
    state = tmp_path / "state"
    state.mkdir()
    async with live_server(Config(server=ServerConfig(state_dir=state))) as live:
        port = live.url.rsplit(":", 1)[1]
        config = tmp_path / "config.yaml"
        config.write_text(
            f"server:\n  listen: 0.0.0.0\n  port: {port}\n"
            "apps:\n  - name: finance\n    token: short\n"
        )
        config.chmod(0o640)
        token = state / "hook-token"
        env = {k: v for k, v in os.environ.items() if k != "MONAITORING_URL"}
        proc = await asyncio.create_subprocess_exec(
            str(ENTRY_POINT),
            "report",
            "nginx.service",
            "--config",
            str(config),
            "--token-file",
            str(token),
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        _, err = await asyncio.wait_for(proc.communicate(), 30)
        assert proc.returncode == 0, err.decode()
        [incident] = live.monitor.store.list_incidents()
        assert incident.affected == ["nginx.service"]


# -- R3-2 ---------------------------------------------------------------------------------


async def test_r3_2_scan_never_reports_monaitorings_own_report_units() -> None:
    units = FakeUnits("monaitoring-report@nginx.service.service", "nginx.service")
    det = UnitScanDetector(units, Store(":memory:"), SystemdDetector())  # ignore_units empty
    assert [s.subject for s in await det.check() if s.status is F] == ["nginx.service"]


def test_r3_2_failed_report_units_are_garbage_collected() -> None:
    unit = unit_file(SYSTEMD / "monaitoring-report@.service")
    assert unit["Unit"].get("CollectMode") == "inactive-or-failed"


# -- R3-3 ---------------------------------------------------------------------------------


def _app(tmp_path: Path, units: FakeUnits | None = None, **systemd: object) -> FastAPI:
    config = Config(
        server=ServerConfig(state_dir=tmp_path, allowed_hosts=["test"]),
        detectors={"systemd": systemd},  # type: ignore[arg-type]
    )
    return create_app(config, start_background=False, store=Store(":memory:"), units=units)


def _client(app: FastAPI, token: str | None = None) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 1))
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.AsyncClient(transport=transport, base_url="http://test", headers=headers)


async def test_r3_3_hook_drops_reports_for_ignored_units(tmp_path: Path) -> None:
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


# -- R3-4 ---------------------------------------------------------------------------------


OLD = ("old-backup.service", "foo-migrate.service", "systemd-networkd-wait-online.service")


async def test_r3_4_only_the_first_scan_is_a_baseline() -> None:
    units = FakeUnits(*OLD)
    det = UnitScanDetector(units, Store(":memory:"), SystemdDetector())
    first = [s for s in await det.check() if s.status is F]
    assert len(first) == 3 and all(s.baseline for s in first)
    assert all("already failed" in s.message for s in first)
    units.failed.add("nginx.service")
    later = [s for s in await det.check() if s.status is F]
    assert len(later) == 4 and not any(s.baseline for s in later)


async def test_r3_4_units_already_failed_at_start_send_one_summary_push(tmp_path: Path) -> None:
    """Used to be 3 pushes within 30 s of the first start, one per long-dead unit."""
    sent: list[dict[str, object]] = []

    def ntfy(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.read()))
        return httpx.Response(200)

    config = Config(
        server=ServerConfig(state_dir=tmp_path),
        notify=[NotifierConfig(type="ntfy", url="https://ntfy.example/t")],  # type: ignore[arg-type]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(ntfy))
    units = FakeUnits(*OLD)
    app = create_app(
        config, start_background=False, store=Store(":memory:"), http_client=client, units=units
    )
    async with app.router.lifespan_context(app):
        m: Monitor = app.state.monitor
        for detector in systemd_detectors(m):
            for signal in await detector.check():
                await m.emit(signal)
        await m.outbox.deliver_pending()
        assert sent == []  # nothing per unit
        for event in m.engine.sweep(datetime.now(UTC)):
            m.outbox.enqueue(event)
        await m.outbox.deliver_pending()
        # The next scans and sweeps stay quiet.
        for _ in range(3):
            for detector in systemd_detectors(m):
                for signal in await detector.check():
                    await m.emit(signal)
            for event in m.engine.sweep(datetime.now(UTC)):
                m.outbox.enqueue(event)
        await m.outbox.deliver_pending()
        incidents = m.store.list_incidents()
    assert len(sent) == 1
    assert sent[0]["title"] == "3 units were already failed when monaitoring started"
    assert all(unit in str(sent[0]["message"]) for unit in OLD)
    # Each unit is still its own incident, and counts as told.
    assert sorted(i.affected[0] for i in incidents) == sorted(OLD)
    assert {i.user_state for i in incidents} == {UserState.DOWN}


def _baseline_sig(unit: str, t: float = 0.0, status: SignalStatus = F) -> Signal:
    return Signal(
        source="systemd",
        subject=unit,
        status=status,
        message="unit was already failed when monaitoring started",
        ts=T0 + timedelta(seconds=t),
        baseline=status is F,
    )


def _unit_sig(unit: str, t: float, status: SignalStatus = F) -> Signal:
    return Signal(source="systemd", subject=unit, status=status, ts=T0 + timedelta(seconds=t))


def _pushes(events: list[Event]) -> list[EventKind]:
    return [e.kind for e in events if e.notify]


def test_r3_4_a_unit_that_fails_after_the_first_scan_pushes_normally() -> None:
    engine = Engine(Store(":memory:"), NotifyRules())
    assert _pushes(engine.process(_baseline_sig("old.service"))) == []
    assert _pushes(engine.sweep(T0 + timedelta(seconds=15))) == [EventKind.BASELINE]
    assert _pushes(engine.process(_unit_sig("nginx.service", 30))) == [EventKind.OPENED]
    assert _pushes(engine.sweep(T0 + timedelta(seconds=45))) == []


def test_r3_4_a_baseline_unit_that_recovers_and_fails_again_pushes_normally() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(_baseline_sig("old.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    assert summary.subjects == ("old.service",)

    engine.process(_unit_sig("old.service", 60, OK))
    assert _pushes(engine.sweep(T0 + timedelta(seconds=60 + 180))) == [EventKind.RECOVERED]
    # Fails again within the reopen window: "Down again", like any other incident.
    assert _pushes(engine.process(_unit_sig("old.service", 600))) == [EventKind.REOPENED]

    # And long after it was resolved: a new incident, announced on its own.
    engine.process(_unit_sig("old.service", 700, OK))
    engine.sweep(T0 + timedelta(seconds=700 + 180))
    engine.sweep(T0 + timedelta(hours=2))
    assert store.get_incident(1).state is IncidentState.RESOLVED
    assert _pushes(engine.process(_unit_sig("old.service", 3 * 3600))) == [EventKind.OPENED]


def test_r3_4_a_muted_baseline_unit_is_left_out_of_the_summary() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    store.set_mute("systemd:muted.service", T0 + timedelta(days=1))
    engine.process(_baseline_sig("muted.service"))
    engine.process(_baseline_sig("old.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    assert summary.subjects == ("old.service",)


async def test_r3_4_a_newer_push_for_the_first_unit_does_not_swallow_the_summary() -> None:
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
        engine.process(_baseline_sig(unit))
    now = T0 + timedelta(seconds=15)
    for event in engine.sweep(now):
        box.enqueue(event, now)
    await box.deliver_pending(now)  # ntfy is down
    engine.process(_unit_sig("a.service", 30, OK))
    later = T0 + timedelta(seconds=30 + 180)
    for event in engine.sweep(later):
        box.enqueue(event, later)  # "Recovered: a.service" for the same incident
    up["v"] = True
    for k in range(0, 3600, 60):
        await box.deliver_pending(later + timedelta(seconds=k))
    assert titles[0] == "2 units were already failed when monaitoring started"
    assert titles[1:] == ["Recovered: a.service: unit was already failed when monaitoring started"]


def test_r3_4_summary_render_lists_units() -> None:
    from monaitoring.notifiers import render

    engine = Engine(Store(":memory:"), NotifyRules())
    engine.process(_baseline_sig("a.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    title, body, priority = render(summary)
    assert title == "1 unit was already failed when monaitoring started"
    assert "a.service" in body and "ignore_units" in body
    assert priority == "default"


# -- R3-5 ---------------------------------------------------------------------------------


async def test_r3_5_resolving_a_unit_that_is_still_failed_is_refused(tmp_path: Path) -> None:
    units = FakeUnits("nginx.service")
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


async def test_r3_5_resolving_a_unit_that_still_crash_loops_is_refused(tmp_path: Path) -> None:
    units = FakeUnits()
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


async def test_r3_5_without_dbus_resolve_is_not_blocked(tmp_path: Path) -> None:
    """No scan, so nothing reopens it: resolve keeps its old meaning."""
    app = _app(tmp_path)
    async with app.router.lifespan_context(app):
        hook = (tmp_path / "hook-token").read_text().strip()
        admin = (tmp_path / "admin-token").read_text().strip()
        async with _client(app, hook) as c:
            await c.post("/internal/unit-failed/nginx.service")
        async with _client(app, admin) as c:
            assert (await c.post("/api/incidents/1/resolve")).status_code == 200


async def test_r3_5_recovery_detector_is_unaffected() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    units = FakeUnits()
    engine.process(_unit_sig("nginx.service", 0))
    for signal in await UnitRecoveryDetector(units, store, SystemdDetector()).check():
        engine.process(signal)
    assert store.get_incident(1).state is IncidentState.RECOVERED


# -- nits ---------------------------------------------------------------------------------


async def test_r3_nit_missing_resolv_conf_does_not_break_the_dns_cycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resolver(configure=True) raised NoResolverConfiguration outside any try, so the whole
    check failed, including the OK signals for healthy names."""
    import functools

    import dns.resolver

    from monaitoring.config import DnsDetector as DnsSettings
    from monaitoring.detectors.dns import DnsDetector, make_resolver

    empty = tmp_path / "resolv.conf"
    empty.write_text("# no nameservers\n")
    real = dns.resolver.Resolver
    monkeypatch.setattr(dns.resolver, "Resolver", functools.partial(real, filename=str(empty)))

    async def system(name: str) -> str | None:
        return None if name == "good.test" else "gaierror"

    async def public(name: str) -> str | None:
        return None

    det = DnsDetector(
        DnsSettings(names=["good.test", "bad.test"], failures_to_open=1),
        system=system,
        local=make_resolver(None),
        public=public,
    )
    signals = {s.subject: s for s in await det.check()}
    assert signals["good.test"].status is OK
    assert signals["bad.test"].status is F
    assert "NoResolverConfiguration" in str(signals["bad.test"].details["local_error"])


async def test_r3_nit_health_is_503_when_degraded(tmp_path: Path) -> None:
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
            await m.emit(_unit_sig("x.service", 0).model_copy(update={"ts": datetime.now(UTC)}))
            for minute in range(0, 130, 5):
                await m.outbox.deliver_pending(datetime.now(UTC) + timedelta(minutes=minute))
            r = await c.get("/api/health")
            assert (r.status_code, r.json()["status"]) == (503, "degraded")


def test_r3_nit_python_dash_m_monaitoring_works() -> None:
    for module in ("monaitoring", "monaitoring.cli"):
        r = subprocess.run(
            [sys.executable, "-m", module, "gen-token"], capture_output=True, text=True, timeout=30
        )
        assert r.returncode == 0, (module, r.stderr)
        assert len(r.stdout.strip()) >= 32, module


def systemd_detectors(m: Monitor) -> list[Any]:
    """Only the systemd ones: the others (journal, disks, network) read this real host."""
    return [d for d in m.detectors if d.name.startswith("systemd")]


def test_the_report_unit_reads_the_token_file_itself() -> None:
    """`LoadCredential=` gives an empty folder to a system container with an older systemd,
    so the hook never worked there. The unit runs as the file's owner and needs no copy."""
    service = unit_file(SYSTEMD / "monaitoring-report@.service")["Service"]
    assert "LoadCredential" not in service
    assert service["ExecStart"].endswith(" --token-file /var/lib/monaitoring/hook-token")
