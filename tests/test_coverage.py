"""What is watched, what is not and why (coverage.py, `GET /api/coverage`)."""

from __future__ import annotations

import os
import socket
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import host
from monaitoring.app import Monitor
from monaitoring.config import Config, DetectorsConfig
from monaitoring.containers import ContainerInfo
from monaitoring.coverage import AREAS, DETECTOR_AREAS, collect, hidden_ids, set_hidden
from monaitoring.detectors import systemd
from monaitoring.detectors.containers import _proxy
from monaitoring.detectors.systemd import DbusUnits, UnitInfo
from monaitoring.detectors.tls import CertStatus
from monaitoring.host import JournalError
from monaitoring.store import Store

from .conftest import live_server, raw_client


class Units:
    def __init__(self, *names: str) -> None:
        self.names = names

    async def unit_state(self, unit: str) -> str | None:
        return "active"

    async def list_units(self) -> list[UnitInfo]:
        return [UnitInfo(n, "active", "running", 0) for n in self.names]


def make_config(tmp_path: Path, **more: Any) -> Config:
    detectors = {"containers": {"sockets": [str(tmp_path / "none.sock")]}}
    detectors |= more.pop("detectors", {})
    return Config.model_validate(
        {"server": {"state_dir": str(tmp_path)}, "detectors": detectors} | more
    )


@asynccontextmanager
async def watching(config: Config, units: Any = None, store: Store | None = None) -> Any:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200))
    ) as client:
        monitor = Monitor(config, store or Store(":memory:"), client, units)
        try:
            yield monitor
        finally:
            if monitor.containers is not None:
                await monitor.containers.aclose()
            if monitor._images_client is not None:
                await monitor._images_client.aclose()


def states(monitor: Monitor) -> dict[str, str]:
    return {a.id: a.state for a in collect(monitor).areas}


def by_id(monitor: Monitor) -> dict[str, Any]:
    return {a.id: a for a in collect(monitor).areas}


async def check_all(monitor: Monitor) -> None:
    for detector in monitor.detectors:
        await detector.check()


@pytest.fixture
def bare(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A computer without journalctl, D-Bus, systemd and nvidia-smi."""
    monkeypatch.setattr(host.shutil, "which", lambda name: None)
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={tmp_path}/no-bus")
    monkeypatch.setattr(systemd, "SYSTEMD_RUNTIME", str(tmp_path / "no-systemd"))
    monkeypatch.delenv("MONAITORING_IMAGE_CONFIG", raising=False)


def test_every_detector_has_an_area() -> None:
    assert set(DETECTOR_AREAS) == set(DetectorsConfig.model_fields)
    assert {a for areas in DETECTOR_AREAS.values() for a in areas} <= set(AREAS)


async def test_a_bare_host(tmp_path: Path, bare: None) -> None:
    async with watching(make_config(tmp_path), DbusUnits()) as monitor:
        before = states(monitor)
        assert before["services"] == "starting"  # nobody has asked yet
        assert before["network"] == "starting"
        await check_all(monitor)
        after = by_id(monitor)
    got = {i: a.state for i, a in after.items()}
    assert got["services"] == got["log"] == got["containers"] == got["gpu"] == "missing"
    assert got["images"] == "off"
    for unset in ("websites", "certificates", "dns", "vpn", "ai", "messages", "heartbeat"):
        assert got[unset] == "unset", unset
    assert got["disks"] == "watching"
    for a in after.values():
        if a.state != "watching":
            assert a.reason, a.id
        assert a.docs.startswith("#"), a.id


@pytest.mark.skipif(os.geteuid() == 0, reason="root may use every socket")
async def test_a_container_socket_that_may_not_be_used(tmp_path: Path) -> None:
    path = tmp_path / "engine.sock"
    with socket.socket(socket.AF_UNIX) as engine:
        engine.bind(str(path))
        path.chmod(0)
        config = make_config(
            tmp_path,
            detectors={"containers": {"sockets": [str(path)]}},
            images={"enabled": True},
        )
        async with watching(config) as monitor:
            got = by_id(monitor)
    for ident in ("containers", "images"):
        assert got[ident].state == "no_access", ident
        assert got[ident].fix


async def full(monitor: Monitor, tmp_path: Path) -> None:
    """Every source is there, and each check has run once."""

    async def entries(**query: object) -> list[dict[str, str]]:
        return []

    async def resolves(name: str) -> str | None:
        return None

    async def cert(host: str, port: int) -> CertStatus:
        return CertStatus(f"{host}:{port}", datetime.now(UTC) + timedelta(days=90), None)

    async def ps() -> list[ContainerInfo]:
        return [ContainerInfo("1", "web", "web:1", "running", "Up", None, ports=(("", 80),))]

    monitor.journal.exe = "journalctl"
    monitor.journal.entries = entries  # type: ignore[method-assign]
    monitor.journal.records = entries  # type: ignore[method-assign]
    assert monitor.containers is not None and monitor.tls is not None
    monitor.containers.clients[0].ps = ps  # type: ignore[method-assign]
    monitor.tls.fetch = cert
    proc = tmp_path / "proc"
    (proc / "pressure").mkdir(parents=True)
    (proc / "net").mkdir()
    for name in ("memory", "io", "cpu"):
        values = "avg10=0.00 avg60=0.00 avg300=0.00 total=0"
        (proc / "pressure" / name).write_text(f"some {values}\nfull {values}\n")
    (proc / "meminfo").write_text("SwapTotal: 1024 kB\nSwapFree: 1024 kB\n")
    (proc / "net" / "route").write_text("Iface Destination\neth0 00000000\n")
    for detector in monitor.detectors:
        if detector.name == "dns":
            detector.system = resolves  # type: ignore[attr-defined]
        if detector.name in ("pressure", "network"):
            detector.proc = proc  # type: ignore[attr-defined]
    await check_all(monitor)


def full_config(tmp_path: Path) -> Config:
    return make_config(
        tmp_path,
        detectors={
            "containers": {"sockets": ["http://127.0.0.1:9"]},
            "dns": {"names": ["example.org"]},
            "network": {"vpn_interfaces": ["wg0"]},
            "resources": {"disks": [str(tmp_path)]},
        },
        probes=[{"name": "web", "url": "https://web.example.org/"}],
        notify=[{"name": "phone", "type": "ntfy", "url": "https://ntfy.test/topic-of-mine"}],
        models={"default": {"provider": "openai", "url": "http://127.0.0.1:9/v1", "model": "m"}},
    )


async def test_a_full_host(tmp_path: Path) -> None:
    units = Units(*(f"s{i}.service" for i in range(14)))
    async with watching(full_config(tmp_path), units) as monitor:
        assert "watching" not in {
            s for i, s in states(monitor).items() if i not in ("ai", "messages")
        }
        await full(monitor, tmp_path)
        got = by_id(monitor)
    for ident in ("services", "log", "containers", "websites", "certificates", "dns"):
        assert got[ident].state == "watching", (ident, got[ident])
    for ident in ("network", "vpn", "disks", "memory", "pressure", "ai", "messages"):
        assert got[ident].state == "watching", (ident, got[ident])
    assert got["services"].detail == "14 services"
    assert got["websites"].detail == "1 website"
    assert got["certificates"].detail == "1 certificate"
    assert got["containers"].detail == "1 container"
    assert got["heartbeat"].state == "unset"


async def test_a_detail_stays_short(tmp_path: Path) -> None:
    names = [f"a-very-long-interface-name-number-{i}-of-many-more" for i in range(60)]
    config = make_config(tmp_path, detectors={"network": {"vpn_interfaces": names}})
    async with watching(config) as monitor:
        await check_all(monitor)
        detail = by_id(monitor)["vpn"].detail
    assert detail.endswith("and 57 more") and len(detail) < 160


async def test_switched_off(tmp_path: Path) -> None:
    off = {"enabled": False}
    config = make_config(tmp_path, detectors={name: off for name in DETECTOR_AREAS})
    async with watching(config, Units()) as monitor:
        got = states(monitor)
    for areas in DETECTOR_AREAS.values():
        for ident in areas:
            assert got[ident] == "off", ident


async def test_failing_and_back(tmp_path: Path) -> None:
    async with watching(full_config(tmp_path), Units("a.service")) as monitor:
        await full(monitor, tmp_path)
        monitor.selfwatch.watch("dns", interval_s=60)
        monitor.selfwatch.failed("dns", RuntimeError("boom"))
        assert states(monitor)["dns"] == "failing"
        monitor.selfwatch.ok("dns")
        assert states(monitor)["dns"] == "watching"


async def test_the_log_that_may_not_be_read(tmp_path: Path) -> None:
    async def denied(**query: object) -> list[dict[str, str]]:
        raise JournalError("No journal files were opened", "Add the user to the group.")

    async with watching(full_config(tmp_path), Units("a.service")) as monitor:
        await full(monitor, tmp_path)
        monitor.journal.entries = denied  # type: ignore[method-assign]
        await check_all(monitor)
        got = by_id(monitor)
    assert got["log"].state == "no_access"
    assert got["log"].fix == "Add the user to the group."


async def test_a_log_without_patterns_is_watched_too(tmp_path: Path) -> None:
    config = full_config(tmp_path)
    config.detectors.journal.patterns = []
    async with watching(config, Units("a.service")) as monitor:
        await full(monitor, tmp_path)
        assert states(monitor)["log"] == "watching"


async def test_systemd_that_stops_answering(tmp_path: Path) -> None:
    class Broken(Units):
        error = "ListUnits: org.freedesktop.DBus.Error.NoReply"
        advice = ""
        absent = False

    units = Broken()
    async with watching(make_config(tmp_path), units) as monitor:
        assert states(monitor)["services"] == "failing"
        units.error = "ListUnits: org.freedesktop.DBus.Error.AccessDenied"
        assert states(monitor)["services"] == "no_access"


async def test_the_heartbeat(tmp_path: Path) -> None:
    config = make_config(tmp_path, heartbeat={"url": "https://ping.test/x"})
    async with watching(config) as monitor:
        assert states(monitor)["heartbeat"] == "starting"
        assert await monitor.heartbeat_once()
        assert states(monitor)["heartbeat"] == "watching"
        await monitor.send_client.aclose()
        monitor.send_client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda request: httpx.Response(500))
        )
        assert not await monitor.heartbeat_once()
        got = by_id(monitor)["heartbeat"]
        await monitor.send_client.aclose()
    assert got.state == "failing" and got.fix


async def test_the_ai_that_failed(tmp_path: Path) -> None:
    async with watching(full_config(tmp_path)) as monitor:
        assert states(monitor)["ai"] == "watching"
        monitor.diagnoser.failed.add(1)
        assert states(monitor)["ai"] == "failing"


async def test_suggestions_and_that_a_hidden_one_stays_hidden(tmp_path: Path) -> None:
    config = make_config(tmp_path, detectors={"containers": {"sockets": ["http://127.0.0.1:9"]}})
    database = tmp_path / "db"
    units = Units("caddy.service")

    async def suggested(monitor: Monitor) -> list[str]:
        async def ps() -> list[ContainerInfo]:
            return [ContainerInfo("1", "traefik", "t", "running", "Up", None, ports=(("", 80),))]

        assert monitor.containers is not None
        monitor.containers.clients[0].ps = ps  # type: ignore[method-assign]
        await check_all(monitor)
        return [s.id for s in collect(monitor).suggestions]

    store = Store(database)
    async with watching(config, units, store) as monitor:
        assert await suggested(monitor) == ["websites", "discovery-caddy", "discovery-traefik"]
        set_hidden(monitor, "websites", True)
        set_hidden(monitor, "websites", True)
    store.close()
    store = Store(database)
    async with watching(config, units, store) as monitor:
        assert await suggested(monitor) == ["discovery-caddy", "discovery-traefik"]
        assert [s.id for s in collect(monitor).hidden] == ["websites"]
        set_hidden(monitor, "websites", False)
        assert hidden_ids(monitor) == []
        store.set_meta("coverage_hidden", "not json")
        assert hidden_ids(monitor) == []
    store.close()


@pytest.mark.parametrize(
    ("name", "compose", "image", "proxy"),
    [
        ("traefik", "", "my-build", "traefik"),
        ("shop-traefik-1", "shop/traefik", "my-build", "traefik"),
        ("shop-proxy-1", "shop/proxy", "docker.io/library/caddy:2.10-alpine", "caddy"),
        ("shop-proxy-1", "shop/proxy", f"registry.test:5000/traefik@sha256:{'0' * 64}", "traefik"),
        ("caddy-docs", "docs/web", "nginx:1", ""),
        ("web", "", "example/not-caddy:1", ""),
    ],
)
def test_which_containers_are_proxies(name: str, compose: str, image: str, proxy: str) -> None:
    assert _proxy(ContainerInfo("1", name, image, "running", "Up", None, compose=compose)) == proxy


async def test_certificates_are_suggested(tmp_path: Path) -> None:
    config = make_config(
        tmp_path,
        detectors={"tls": {"enabled": False}},
        probes=[{"name": "web", "url": "https://web.example.org/"}],
    )
    async with watching(config) as monitor:
        assert [s.id for s in collect(monitor).suggestions] == ["certificates"]


async def test_the_api(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        got = (await c.get("/api/coverage")).json()
        # No UPS here, so its area is not there.
        assert [a["id"] for a in got["areas"]] == [i for i in AREAS if i != "power"]
        url = "/api/coverage/suggestions/websites/hide"
        assert (await c.post(url)).status_code == 401
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        assert (await c.post(url, headers=admin)).status_code == 204
        assert [s["id"] for s in (await c.get("/api/coverage")).json()["hidden"]] == ["websites"]
        assert (await c.delete(url, headers=admin)).status_code == 204
        assert (await c.get("/api/coverage")).json()["hidden"] == []
        other = "/api/coverage/suggestions/anything/hide"
        assert (await c.post(other, headers=admin)).status_code == 404
        # "What is watched" says these; the card "Config check" does not say them again.
        problems = (await c.get("/api/settings")).json()["problems"]
        assert not [p for p in problems if p["key"] in ("models.default", "heartbeat")]
        assert not [p for p in problems if "no `notify`" in p["text"]]


async def test_a_domain_name_that_cannot_be_watched_says_why(tmp_path: Path) -> None:
    config = make_config(tmp_path, detectors={"domains": {"names": ["example.de"]}})
    async with watching(config, Units()) as monitor:
        found = next(d for d in monitor.detectors if d.name == "domains")
        found.checked = True  # no question is asked in a test: the reason is set by hand
        found.why = {"example.de": "the registry of .de tells nobody when a name runs out"}
        found.undated = {"example.de"}  # no date from the registry: unset, not broken
        assert states(monitor)["domains"] == "unset"
        assert "tells nobody" in AREAS["domains"][3](monitor)["reason"]
        found.undated = set()  # a name nobody answers for is a failure
        assert states(monitor)["domains"] == "failing"


async def test_programs_that_are_switched_off_say_how_to_switch_them_on(tmp_path: Path) -> None:
    program = {"name": "printer ink", "command": ["/usr/bin/true"]}
    config = make_config(tmp_path, checks={"commands": [program]})
    async with watching(config, Units()) as monitor:
        await next(d for d in monitor.detectors if d.name == "checks").check()  # the first look
        assert states(monitor)["checks"] == "unset"
        reason = AREAS["checks"][3](monitor)["reason"]
        assert reason == "1 program listed in checks.commands, but they do not run."
