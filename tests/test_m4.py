"""M4: new detectors, route discovery, digest, heartbeat, Gotify/Apprise, schema v4."""

import json
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import (
    CaddyDiscovery,
    Config,
    ConfigError,
    ContainersDetector,
    DigestConfig,
    HeartbeatConfig,
    JournalDetector,
    NetworkDetector,
    NotifierConfig,
    ProbeConfig,
    ResourcesDetector,
    ServerConfig,
    TlsDetector,
    TraefikDiscovery,
    parse_config,
)
from monaitoring.containers import ContainerClient, ContainerInfo, demux, usable_socket
from monaitoring.detectors.containers import ContainerDetector
from monaitoring.detectors.journal import JournalDetector as JournalDet
from monaitoring.detectors.journal import container_line_is_error
from monaitoring.detectors.network import NetworkDetector as NetworkDet
from monaitoring.detectors.resources import ResourcesDetector as ResourcesDet
from monaitoring.detectors.tls import CertStatus
from monaitoring.detectors.tls import TlsDetector as TlsDet
from monaitoring.digest import next_run
from monaitoring.discovery import caddy_routes, to_probes, traefik_routes
from monaitoring.host import DiskUsage, GpuInfo, Journal, Vitals, package_changes
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import (
    AppriseNotifier,
    GotifyNotifier,
    Message,
    is_refusal,
)
from monaitoring.store import MIGRATIONS, Store

from .conftest import live_server


def _msg(kind: str = "opened", incident_id: int = 7) -> Message:
    return Message(kind, "Title", "Body", "urgent", incident_id, {})


# -- detectors --------------------------------------------------------------------------


class FakeReader:
    def __init__(self, percent: float, mem: float = 50, gpu: float | None = None) -> None:
        self.percent, self.mem, self.gpu = percent, mem, gpu

    async def read(self) -> Vitals:
        return Vitals(
            ts=utcnow(),
            cpu_percent=1,
            load=None,
            cpu_count=1,
            memory_total_bytes=100,
            memory_used_bytes=int(self.mem),
            memory_percent=self.mem,
            disks=[
                DiskUsage(
                    path="/", total_bytes=100, used_bytes=int(self.percent), percent=self.percent
                )
            ],
            gpus=[
                GpuInfo(
                    name="RTX",
                    temperature_c=self.gpu,
                    memory_used_mb=1,
                    memory_total_mb=2,
                    utilization_percent=0,
                )
            ]
            if self.gpu is not None
            else [],
            uptime_s=1,
            last_switch=None,
        )


async def test_resources_flags_full_disk_hot_gpu_and_high_memory() -> None:
    cfg = ResourcesDetector(oom=False)
    det = ResourcesDet(cfg, ["/"], reader=FakeReader(95, mem=97, gpu=90))  # type: ignore[arg-type]
    by_key = {s.key: s for s in await det.check()}
    assert (
        by_key["disk:/"].status is SignalStatus.FAILING
        and by_key["disk:/"].cause_marker == "disk-full"
    )
    assert by_key["memory:ram"].status is SignalStatus.FAILING
    assert by_key["gpu:RTX"].status is SignalStatus.FAILING
    det = ResourcesDet(cfg, ["/"], reader=FakeReader(50, gpu=60))  # type: ignore[arg-type]
    assert all(s.status is SignalStatus.OK for s in await det.check())


async def test_resources_reports_oom_kills_from_the_kernel_journal() -> None:
    class J:
        available = True

        async def entries(self, **kw: Any) -> list[dict[str, str]]:
            if not kw.get("matches"):
                return []
            return [
                {
                    "unit": "",
                    "identifier": "kernel",
                    "transport": "kernel",
                    "container": "",
                    "message": f"Out of memory: Killed process {pid} (llama-server) total-vm:1kB",
                    "ts": str(pid),
                }
                for pid in (4711, 4712)
            ]

    det = ResourcesDet(ResourcesDetector(), ["/"], reader=FakeReader(10), journal=J())  # type: ignore[arg-type]
    oom = [s for s in await det.check() if s.source == "oom"]
    assert [s.subject for s in oom] == ["llama-server"]
    assert oom[0].cause_marker == "oom"


async def test_network_default_route_and_vpn(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "net" / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\nenp1\t00000000\t8A00000A\t0003\n"
    )
    sys_net = tmp_path / "sys"
    (sys_net / "tailscale0").mkdir(parents=True)
    (sys_net / "tailscale0" / "flags").write_text("0x1091\n")
    det = NetworkDet(NetworkDetector(vpn_interfaces=["tailscale0", "wg0"]), proc, sys_net)
    by_key = {s.key: s for s in await det.check()}
    assert by_key["network:default-route"].status is SignalStatus.OK
    assert by_key["network:vpn:tailscale0"].status is SignalStatus.OK
    assert by_key["network:vpn:wg0"].status is SignalStatus.FAILING
    (proc / "net" / "route").write_text("Iface\tDestination\tGateway\n")
    by_key = {s.key: s for s in await det.check()}
    assert by_key["network:default-route"].status is SignalStatus.FAILING


async def test_tls_warns_before_expiry_and_ignores_unreachable() -> None:
    now = utcnow()

    async def fetch(host: str, port: int) -> CertStatus:
        return {
            "soon.example": CertStatus("soon.example:443", now + timedelta(days=5), None),
            "fine.example": CertStatus("fine.example:443", now + timedelta(days=80), None),
            "bad.example": CertStatus("bad.example:443", None, "certificate rejected: expired"),
            "down.example": CertStatus("down.example:443", None, "ConnectionRefusedError"),
        }[host]

    urls = [
        f"https://{h}/" for h in ("soon.example", "fine.example", "bad.example", "down.example")
    ]
    det = TlsDet(TlsDetector(), lambda: urls + ["http://plain.example/"], fetch)
    by_key = {s.key: s for s in await det.check()}
    assert by_key["tls:soon.example:443"].status is SignalStatus.FAILING
    assert by_key["tls:fine.example:443"].status is SignalStatus.OK
    assert by_key["tls:bad.example:443"].status is SignalStatus.FAILING
    assert "tls:down.example:443" not in by_key
    assert len(det.status) == 4


class FakeEntries:
    available = True

    def __init__(self) -> None:
        self.errors: list[dict[str, str]] = []
        self.matches: list[dict[str, str]] = []

    async def entries(self, **kw: Any) -> list[dict[str, str]]:
        return self.matches if kw.get("grep") else self.errors


def _entry(unit: str, msg: str, ts: int) -> dict[str, str]:
    return {
        "unit": unit,
        "identifier": unit.split(".")[0],
        "transport": "journal",
        "message": msg,
        "ts": str(ts),
    }


async def test_journal_detects_bursts_and_patterns_once() -> None:
    store = Store(":memory:")
    j = FakeEntries()
    det = JournalDet(JournalDetector(errors_to_open=3), j, store)  # type: ignore[arg-type]
    j.errors = [_entry("backup.service", "boom", i) for i in range(1, 4)]
    j.matches = [_entry("finance.service", "Name or service not known", 10)]
    signals = await det.check()
    by_key = {s.key: s for s in signals}
    assert by_key["journal:backup.service"].message == "3 errors in 5 min"
    assert by_key["journal:finance.service"].cause_marker == "dns"
    # The same entries again (poll overlap) are not counted twice.
    signals = await det.check()
    assert "journal:finance.service" not in {s.key for s in signals}
    assert {s.key: s for s in signals}["journal:backup.service"].message == "3 errors in 5 min"


async def test_journal_ignores_monaitoring_itself() -> None:
    j = FakeEntries()
    det = JournalDet(JournalDetector(errors_to_open=1), j, Store(":memory:"))  # type: ignore[arg-type]
    j.errors = [_entry("monaitoring.service", "x", 1)]
    assert await det.check() == []


def _ctr(unit: str, name: str, msg: str, ts: int) -> dict[str, str]:
    return _entry(unit, msg, ts) | {"identifier": name, "container": name}


# Lines as Podman's journald driver wrote them on a real host (all at priority err).
CONTAINER_NOISE = [
    'INFO:     10.88.0.1:52814 - "GET /api/healthz HTTP/1.1" 200 OK',
    '2026-12-22 17:38:07,110 INFO uvicorn.access: 10.0.2.100 - "GET /api/error HTTP/1.1" 200',
    "\x1b[32m[INFO]\x1b[0m setup plugin alembic.autogenerate.schemas",
    "2026-12-22 17:38:07 WARNING app.garmin: POST token: ConnectError (no error yet)",
    'time="2026-12-22T17:38:07Z" level=info msg="connected" error_count=0',
    '{"level":"debug","msg":"error budget fine"}',
    "2026-12-22 17:38:07.111 CET [1] LOG:  listening on IPv4 address 0.0.0.0, port 5432",
    '  File "/app/app/worker.py", line 186, in run_job',
    "Connection to localhost (::1) 8080 port [tcp/http-alt] succeeded!",
    "",
]
CONTAINER_ERRORS = [
    "2026-12-22 17:38:07,110 ERROR coach.worker: job 412 strava_sync failed",
    "\x1b[31m[ERROR]\x1b[0m [ComfyUI-Manager] PyTorch is not installed",
    "2026-12-22 17:38:07.110 CET [77] FATAL:  terminating connection",
    "s6-linux-init-shutdown: fatal: unable to talk to shutdownd",
    'time="2026-12-22T17:38:07Z" level=error msg="cannot open db"',
    '{"level":"error","msg":"upstream gone"}',
    "Traceback (most recent call last):",
    "panic: runtime error: index out of range",
    "Error: listen EADDRINUSE: address already in use :::3000",
]


@pytest.mark.parametrize("line", CONTAINER_NOISE)
def test_container_lines_below_error_level_are_not_errors(line: str) -> None:
    assert not container_line_is_error(line)


@pytest.mark.parametrize("line", CONTAINER_ERRORS)
def test_container_lines_at_error_level_are_errors(line: str) -> None:
    assert container_line_is_error(line)


async def test_journal_reads_the_level_of_container_lines() -> None:
    """Podman's journald driver logs a container's stderr at priority err, so health-check
    access logs opened "N errors in 5 min" incidents for healthy containers."""
    j = FakeEntries()
    det = JournalDet(JournalDetector(errors_to_open=3), j, Store(":memory:"))  # type: ignore[arg-type]
    health = 'INFO:     10.88.0.1:52814 - "GET /api/healthz HTTP/1.1" 200 OK'
    j.errors = [_ctr("podman-api.service", "api", health, i) for i in range(1, 50)]
    j.errors += [_entry("backup.service", "plain unit lines still count", i) for i in range(50, 53)]
    keys = {s.key for s in await det.check()}
    assert keys == {"journal:backup.service"}
    j.errors = [
        _ctr("podman-api.service", "api", f"ERROR app: job {i} failed", 100 + i) for i in range(3)
    ]
    by_key = {s.key: s for s in await det.check()}
    assert by_key["journal:podman-api.service"].message == "3 errors in 5 min"


@pytest.mark.parametrize(("mode", "opens"), [("count", True), ("ignore", False)])
async def test_container_stderr_count_and_ignore(mode: str, opens: bool) -> None:
    j = FakeEntries()
    cfg = JournalDetector(errors_to_open=3, container_stderr=mode)  # type: ignore[arg-type]
    det = JournalDet(cfg, j, Store(":memory:"))  # type: ignore[arg-type]
    lines = ["INFO ok", "ERROR bad", "ERROR worse"]
    j.errors = [_ctr("podman-api.service", "api", m, i) for i, m in enumerate(lines, 1)]
    j.matches = [_ctr("podman-db.service", "db", "Out of memory", 9)]
    keys = {s.key for s in await det.check()}
    assert ("journal:podman-api.service" in keys) is opens
    assert "journal:podman-db.service" in keys  # patterns apply in every mode


async def test_journal_entries_carry_the_container_name(tmp_path: Path) -> None:
    """The journald log drivers add CONTAINER_NAME; the detector needs it to tell a
    container's stderr from a unit's real errors."""
    rows = [
        {
            "_SYSTEMD_UNIT": "podman-api.service",
            "CONTAINER_NAME": "api",
            "MESSAGE": "INFO ok",
            "__REALTIME_TIMESTAMP": "5",
        },
        {
            "_SYSTEMD_UNIT": "backup.service",
            "MESSAGE": [98, 111, 111, 109],
            "__REALTIME_TIMESTAMP": "6",
        },
    ]
    exe = tmp_path / "journalctl"
    out = tmp_path / "out.json"
    out.write_text("\n".join(json.dumps(r) for r in rows[::-1]) + "\n")  # --reverse
    args = tmp_path / "args"
    exe.write_text(f'#!/bin/sh\necho "$@" > {args}\ncat {out}\n')
    exe.chmod(0o755)
    got = await Journal(str(exe)).entries(since=utcnow(), priority=3)
    assert got is not None
    assert [(e["unit"], e["container"], e["message"]) for e in got] == [
        ("podman-api.service", "api", "INFO ok"),
        ("backup.service", "", "boom"),
    ]
    assert "CONTAINER_NAME" in args.read_text()


def test_container_stderr_rejects_unknown_modes() -> None:
    with pytest.raises(ValueError):
        JournalDetector(container_stderr="sometimes")  # type: ignore[arg-type]


class FakeContainers:
    available = answered = True
    label = "/run/docker.sock"

    def __init__(self) -> None:
        self.items: list[ContainerInfo] = []
        self.restarts: dict[str, int] = {}
        self.oom: set[str] = set()

    async def ps(self) -> list[ContainerInfo]:
        return self.items

    async def inspect(self, name: str) -> dict[str, Any]:
        return {
            "RestartCount": self.restarts.get(name, 0),
            "State": {"OOMKilled": name in self.oom},
        }


def _c(name: str, state: str, status: str = "", code: int | None = None) -> ContainerInfo:
    return ContainerInfo(name, name, "img", state, status, code)


async def test_containers_crash_unhealthy_and_restart_loops() -> None:
    store = Store(":memory:")
    client = FakeContainers()
    det = ContainerDetector(ContainersDetector(restarts_to_open=3), client, store)  # type: ignore[arg-type]
    client.items = [
        _c("jellyfin", "running", "Up 1 hour"),
        _c("old", "exited", "Exited (1) 3 months ago", 1),  # never seen running: not ours to report
        _c("sonarr", "running", "Up 2 hours (unhealthy)"),
        _c("radarr", "running", "Up 1 min"),
    ]
    by_key = {s.key: s for s in await det.check()}
    assert by_key["container:jellyfin"].status is SignalStatus.OK
    assert "container:old" not in by_key
    assert by_key["container:sonarr"].message == "container is unhealthy"
    client.items[0] = _c("jellyfin", "exited", "Exited (137) 1 second ago", 137)
    client.oom.add("jellyfin")
    client.restarts["radarr"] = 3
    by_key = {s.key: s for s in await det.check()}
    assert by_key["container:jellyfin"].message == "container was killed (out of memory)"
    assert by_key["container:radarr"].message.startswith("container restarted 3 times")


async def test_container_stopped_cleanly_is_not_a_problem() -> None:
    client = FakeContainers()
    det = ContainerDetector(ContainersDetector(), client, Store(":memory:"))  # type: ignore[arg-type]
    client.items = [_c("job", "running")]
    await det.check()
    client.items = [_c("job", "exited", "Exited (0) now", 0)]
    assert [s.status for s in await det.check() if s.source == "container"] == []


def test_docker_log_frames_are_demultiplexed() -> None:
    frame = b"\x01\x00\x00\x00\x00\x00\x00\x06hello\n" + b"\x02\x00\x00\x00\x00\x00\x00\x04err\n"
    assert demux(frame) == "hello\nerr\n"
    assert demux(b"plain tty output\n") == "plain tty output\n"


# -- discovery --------------------------------------------------------------------------

CADDY = {
    "apps": {
        "http": {
            "servers": {
                "srv0": {
                    "routes": [
                        {
                            "match": [{"host": ["*.home.example"]}],
                            "handle": [
                                {
                                    "handler": "subroute",
                                    "routes": [
                                        {
                                            "match": [{"host": ["jellyfin.home.example"]}],
                                            "handle": [
                                                {
                                                    "handler": "reverse_proxy",
                                                    "upstreams": [{"dial": "127.0.0.1:8096"}],
                                                }
                                            ],
                                        },
                                        {
                                            "match": [{"host": ["llama.home.example"]}],
                                            "handle": [
                                                {"handler": "headers"},
                                                {
                                                    "handler": "reverse_proxy",
                                                    "upstreams": [{"dial": "127.0.0.1:8081"}],
                                                },
                                            ],
                                        },
                                    ],
                                }
                            ],
                        },
                        {
                            "match": [{"host": ["static.home.example"]}],
                            "handle": [{"handler": "file_server"}],
                        },
                    ]
                }
            }
        }
    }
}


def test_caddy_routes_become_upstream_probes() -> None:
    pairs = caddy_routes(CADDY)
    assert [(r.host, r.upstream) for r in pairs] == [
        ("jellyfin.home.example", "127.0.0.1:8096"),
        ("llama.home.example", "127.0.0.1:8081"),
    ]
    probes = to_probes(
        pairs, CaddyDiscovery(enabled=True, paths={"llama": "/health"}), {"jellyfin"}
    )
    assert [(p.name, str(p.url)) for p in probes] == [
        ("jellyfin.home.example", "http://127.0.0.1:8096/"),
        ("llama", "http://127.0.0.1:8081/health"),
    ]
    assert probes[0].max_ok_status == 499


def test_traefik_routes() -> None:
    routers = [
        {
            "name": "app@docker",
            "rule": "Host(`app.example.org`)",
            "service": "app",
            "provider": "docker",
        },
        {"name": "api@internal", "rule": "PathPrefix(`/api`)", "service": "api@internal"},
    ]
    services = [
        {"name": "app@docker", "loadBalancer": {"servers": [{"url": "http://172.17.0.2:80"}]}}
    ]
    assert [(r.host, r.upstream) for r in traefik_routes(routers, services)] == [
        ("app.example.org", "http://172.17.0.2:80")
    ]
    probes = to_probes(traefik_routes(routers, services), TraefikDiscovery(enabled=True), set())
    assert str(probes[0].url) == "http://172.17.0.2/"


async def test_discovered_probes_join_the_probe_detector(tmp_path: Path) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        assert r.url.path == "/config/"
        return httpx.Response(200, json=CADDY)

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        probes=[ProbeConfig(name="jellyfin", url="http://127.0.0.1:8096/health")],  # type: ignore[arg-type]
        discovery={"caddy": {"enabled": True}},  # type: ignore[arg-type]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with live_server(cfg, http_client=client) as live:
        m = live.monitor
        await m.refresh_discovery()
        names = [p.name for p in m.all_probes()]
        assert names == ["jellyfin", "llama"]  # the configured URL for jellyfin wins
        assert m.probe_detector is not None and [p.name for p in m.probe_detector.probes] == names
        assert "llama.home.example" in m.discovery.hosts


# -- digest, heartbeat ------------------------------------------------------------------


def test_next_digest_run_is_later_today_or_tomorrow() -> None:
    now = datetime(2026, 12, 22, 7, 0, tzinfo=UTC).astimezone()
    run = next_run(now, f"{(now.hour + 1) % 24:02d}:00")
    assert timedelta(0) < run - now <= timedelta(hours=1)
    run = next_run(now, f"{now.hour:02d}:{now.minute:02d}")
    assert run - now == timedelta(days=1) - timedelta(
        seconds=now.second, microseconds=now.microsecond
    )


async def test_digest_is_stored_and_sent_to_every_notifier(tmp_path: Path) -> None:
    sent: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        sent.append(json.loads(r.content))
        return httpx.Response(200)

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        notify=[
            NotifierConfig(
                type="ntfy", url="https://ntfy.example/topic", base_url="https://mon.example"
            ),  # type: ignore[arg-type]
            NotifierConfig(
                type="webhook", url="https://hook.example/x", min_severity=Severity.CRITICAL
            ),  # type: ignore[arg-type]
        ],
        digest=DigestConfig(enabled=True),
    )
    async with live_server(
        cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as live:
        m = live.monitor
        await m.emit(
            Signal(source="probe", subject="jf", status=SignalStatus.FAILING, message="down")
        )
        await m.outbox.deliver_pending()
        sent.clear()
        m.send_digest(utcnow())
        assert await m.outbox.deliver_pending() == 2  # severity filters do not apply to it
        ntfy = next(s for s in sent if "topic" in s)
        assert ntfy["title"].startswith("Daily digest: 1 incident")
        assert ntfy["click"] == "https://mon.example/digest"
        assert "probe:jf" in ntfy["message"] or "jf" in ntfy["message"]
        hook = next(s for s in sent if s.get("event") == "digest")
        assert hook["incident"]["incidents"] == [1]
        async with httpx.AsyncClient() as c:
            digests = (await c.get(f"{live.url}/api/digests")).json()
        assert digests[0]["title"] == ntfy["title"]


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


# -- notifiers --------------------------------------------------------------------------


async def test_gotify_sends_token_in_a_header(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return httpx.Response(200)

    token = tmp_path / "gotify"
    token.write_text("AbCdEf123\n")
    cfg = NotifierConfig(
        type="gotify", url="https://gotify.example", token_file=token, base_url="https://m.example"
    )  # type: ignore[arg-type]
    n = GotifyNotifier("gotify", cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    await n.send(_msg())
    r = seen[0]
    assert str(r.url) == "https://gotify.example/message"
    assert r.headers["X-Gotify-Key"] == "AbCdEf123"
    body = json.loads(r.content)
    assert body["priority"] == 8
    assert body["extras"]["client::notification"]["click"]["url"] == "https://m.example/incidents/7"


async def test_apprise_missing_is_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib

    real = importlib.import_module

    def fake(name: str, *a: Any) -> Any:
        if name == "apprise":
            raise ImportError
        return real(name, *a)

    monkeypatch.setattr(importlib, "import_module", fake)
    n = AppriseNotifier("apprise", NotifierConfig(type="apprise", urls=["tgram://x/y"]))
    with pytest.raises(Exception) as err:
        await n.send(_msg())
    assert is_refusal(err.value)


def test_notifier_config_validation() -> None:
    for bad in (
        {"type": "apprise"},
        {"type": "gotify", "url": "https://g.example"},
        {"type": "ntfy"},
    ):
        with pytest.raises(ConfigError):
            parse_config({"notify": [bad]})
    parse_config({"notify": [{"type": "apprise", "urls": ["mailto://u:p@mail.test"]}]})


def test_new_sections_are_no_longer_unknown(caplog: pytest.LogCaptureFixture) -> None:
    parse_config(
        {"discovery": {"caddy": {"enabled": True}}, "digest": {"at": "07:30"}, "heartbeat": {}}
    )
    assert "unknown key" not in caplog.text
    with pytest.raises(ConfigError):
        parse_config({"digest": {"at": "25:00"}})


# -- store, host ------------------------------------------------------------------------


def test_v3_database_migrates_and_keeps_notifications(tmp_path: Path) -> None:
    path = tmp_path / "db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:3]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=3")
    conn.execute(
        "INSERT INTO incidents(id,fingerprint,title,severity,state,opened_at,down_since,last_signal_at)"  # noqa: E501
        " VALUES (1,'f','t','major','open','x','x','x')"
    )
    conn.execute(
        "INSERT INTO notifications(incident_id,ts,kind,priority,notifier,title,body,payload,next_attempt_at)"  # noqa: E501
        " VALUES (1,'2026-01-01T00:00:00.000000+00:00','opened','default','ntfy','t','b','{}',"
        "'2026-01-01T00:00:00.000000+00:00')"
    )
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS)
    assert len(store.notifications_for(1)) == 1
    store.enqueue_notification(
        incident_id=None,
        ts=utcnow(),
        kind="digest",
        priority="low",
        notifier="ntfy",
        title="d",
        body="b",
        payload={},
    )
    due = store.due_notifications(utcnow())
    assert {r.incident_id for r in due} == {1, None}


def test_package_changes_from_apt_dnf_pacman(tmp_path: Path) -> None:
    apt = tmp_path / "history.log"
    apt.write_text(
        "\nStart-Date: 2026-12-22  10:00:00\nCommandline: apt upgrade\nUpgrade: libc6:amd64 (2.36, 2.37)\n"  # noqa: E501
        "End-Date: 2026-12-22  10:01:00\n\n"
        "Start-Date: 2025-01-01  10:00:00\nInstall: old (1)\nEnd-Date: 2025-01-01  10:00:01\n"
    )
    pacman = tmp_path / "pacman.log"
    pacman.write_text(
        "[2026-12-22T09:00:00+0100] [PACMAN] Running 'pacman -Syu'\n"
        "[2026-12-22T09:00:05+0100] [ALPM] upgraded glibc (2.40-1 -> 2.41-1)\n"
    )
    dnf = tmp_path / "dnf.rpm.log"
    dnf.write_text(
        "2026-12-22T08:00:00+0100 SUBDEBUG Upgrade: openssl-3.2-1.x86_64\n2026-12-22T08:00:00+0100 INFO --- logging initialized ---\n"  # noqa: E501
    )
    since = datetime(2026, 12, 21, tzinfo=UTC)
    lines = package_changes(since, {"apt": apt, "pacman": pacman, "dnf": dnf})
    assert any("apt" in ln and "libc6" in ln for ln in lines)
    assert not any("old (1)" in ln for ln in lines)
    assert any("upgraded glibc" in ln for ln in lines) and not any("Running" in ln for ln in lines)
    assert [ln for ln in lines if ln.startswith("dnf")] == [
        "dnf 2026-12-22T08:00:00+01:00 SUBDEBUG Upgrade: openssl-3.2-1.x86_64"
    ]


def test_container_client_skips_sockets_it_cannot_reach(tmp_path: Path) -> None:
    """A rootful /run/podman that a non-root user cannot traverse made stat raise and
    crashed startup; it must count as "no socket" instead."""
    import socket as socketlib

    locked = tmp_path / "locked"
    locked.mkdir()
    path = locked / "podman.sock"
    server = socketlib.socket(socketlib.AF_UNIX)
    server.bind(str(path))
    try:
        assert usable_socket(str(path))
        locked.chmod(0)
        if os.access(locked, os.X_OK):  # running as root: permissions do not apply
            pytest.skip("root ignores directory permissions")
        assert not usable_socket(str(path))
        assert not ContainerClient([str(path)]).available
    finally:
        locked.chmod(0o700)
        server.close()
