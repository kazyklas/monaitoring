import asyncio
import gc
import json
import logging
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import tracemalloc
import zlib
from collections import Counter
from collections.abc import Iterator
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from dbus_fast import Message, Variant
from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, method

from monaitoring import containers, digest, drives
from monaitoring import host as host_module
from monaitoring.app import Monitor, create_app
from monaitoring.config import (
    Config,
    ImagesConfig,
    NotifyRules,
    ProbeConfig,
    ResourcesDetector,
    ServerConfig,
)
from monaitoring.config import DnsDetector as DnsSettings
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import MachinesDetector as MachinesSettings
from monaitoring.config import PressureDetector as PressureSettings
from monaitoring.config import ResourcesDetector as ResourcesSettings
from monaitoring.config import SystemdDetector as SystemdSettings
from monaitoring.detectors import CHECK_OFF, machines, resources, run_periodic
from monaitoring.detectors import systemd as systemd_module
from monaitoring.detectors.containers import ContainerDetector
from monaitoring.detectors.dns import DnsDetector, SystemResolver
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.pressure import PressureDetector as PressureDet
from monaitoring.detectors.resources import ResourcesDetector as ResourcesDet
from monaitoring.detectors.systemd import (
    CALL_TIMEOUT_S,
    UNKNOWN,
    DbusUnits,
    SystemdUnavailable,
    SystemdWatchDetector,
    UnitRecoveryDetector,
    UnitScanDetector,
)
from monaitoring.disks import DiskProblem, DiskUsage
from monaitoring.engine import Engine, EventKind
from monaitoring.evidence import Collector, format_vitals
from monaitoring.host import Journal, Vitals, VitalsReader
from monaitoring.memstat import SwapRate
from monaitoring.memusers import describe_memory_users
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.mounts import Mount
from monaitoring.oomkills import GREP
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.tools import KnownUnits, ToolError

from .conftest import live_server, raw_client
from .helpers import Clock

FAIL, OK = SignalStatus.FAILING, SignalStatus.OK


def probe_detector(
    handler: httpx.MockTransport, failures: int = 2, store: Store | None = None
) -> HttpProbeDetector:
    probe = ProbeConfig(name="jellyfin", url="http://jellyfin.test/")  # type: ignore[arg-type]
    return HttpProbeDetector(
        [probe],
        httpx.AsyncClient(transport=handler),
        store or Store(":memory:"),
        failures_to_open=failures,
    )


# -- HTTP probes --------------------------------------------------------------------------


async def test_probe_needs_two_failures_in_a_row() -> None:
    state = {"up": False}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200 if state["up"] else 503)

    det = probe_detector(httpx.MockTransport(handler))
    assert await det.check() == []  # first failure: not yet
    [failing] = await det.check()
    assert failing.status is FAIL
    assert failing.message == "HTTP 503"
    assert (await det.check())[0].status is FAIL  # keeps reporting; the engine dedupes
    state["up"] = True
    [ok] = await det.check()
    assert ok.status is OK


async def test_single_blip_never_opens() -> None:
    results = iter([503, 200, 503, 200])
    det = probe_detector(httpx.MockTransport(lambda r: httpx.Response(next(results))))
    for _ in range(4):
        assert all(s.status is OK for s in await det.check())


async def test_dns_resolution_error_gets_cause_marker() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        cause = socket.gaierror(-2, "Name or service not known")
        raise httpx.ConnectError(str(cause)) from cause

    det = probe_detector(httpx.MockTransport(handler), failures=1)
    [signal] = await det.check()
    assert signal.cause_marker == "dns"


async def test_error_without_text_keeps_the_type_name() -> None:
    """Review nit: str.strip(': ') ate characters from both ends of the message."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("")

    det = probe_detector(httpx.MockTransport(handler), failures=1)
    [signal] = await det.check()
    assert signal.message == "ReadTimeout"


async def test_2_probe_sends_ok_after_restart() -> None:
    """Review #2: an incident left open while monaitoring was down never cleared."""
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(Signal(source="probe", subject="jellyfin", status=FAIL, message="HTTP 503"))
    det = probe_detector(httpx.MockTransport(lambda r: httpx.Response(200)), store=store)  # fresh
    for signal in await det.check():
        engine.process(signal)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_probes_run_concurrently() -> None:
    started: list[float] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        started.append(asyncio.get_running_loop().time())
        await asyncio.sleep(0.2)
        return httpx.Response(200)

    probes = [
        ProbeConfig(name=f"p{i}", url=f"http://p{i}.test/")  # type: ignore[arg-type]
        for i in range(5)
    ]
    det = HttpProbeDetector(
        probes, httpx.AsyncClient(transport=httpx.MockTransport(handler)), Store(":memory:")
    )
    begin = asyncio.get_running_loop().time()
    await det.check()
    assert asyncio.get_running_loop().time() - begin < 0.6  # 5 x 0.2 s sequentially would be 1 s


# -- DNS ----------------------------------------------------------------------------------


def dns_detector(system, local=None, public=None, failures=1) -> DnsDetector:  # type: ignore[no-untyped-def]
    async def none(name: str) -> str | None:
        return None

    return DnsDetector(
        DnsSettings(names=["example.com"], failures_to_open=failures),
        system=system,
        local=local or none,
        public=public or none,
    )


async def bad(name: str) -> str | None:
    return "gaierror"


async def good(name: str) -> str | None:
    return None


async def test_dns_distinguishes_local_from_global_failure() -> None:
    [sig] = await dns_detector(bad, public=good).check()
    assert sig.message == "system resolver fails, public resolvers work"
    assert sig.cause_marker == "dns"
    [sig] = await dns_detector(bad, public=bad).check()
    assert sig.message == "name does not resolve anywhere"


async def test_dns_flags_malformed_replies() -> None:
    """The design's router EDNS0 case: the resolver answers, but the reply is malformed."""

    async def malformed(name: str) -> str | None:
        return "FormError: DNS message is malformed"

    [sig] = await dns_detector(bad, local=malformed, public=good).check()
    assert "malformed" in sig.message


async def test_11_dns_single_blip_does_not_fire() -> None:
    """Review #11: one failed lookup fired an incident."""
    results = iter(["fail", None, "fail", None])

    async def system(name: str) -> str | None:
        return next(results)

    det = dns_detector(system, failures=2)
    for _ in range(4):
        assert all(s.status is OK for s in await det.check())


async def test_dns_emits_ok_on_every_healthy_check() -> None:
    working = {"ok": False}

    async def system(name: str) -> str | None:
        return None if working["ok"] else "fail"

    det = dns_detector(system, public=good)
    assert (await det.check())[0].status is FAIL
    working["ok"] = True
    assert (await det.check())[0].status is OK
    assert (await det.check())[0].status is OK  # fine: the engine ignores it


async def test_no_names_configured_means_no_signals() -> None:
    """Review #11: the default example.com check fired forever on offline hosts."""
    assert await DnsDetector(DnsSettings()).check() == []


async def test_hung_system_resolver_does_not_pile_up_threads() -> None:
    calls = 0
    gate = asyncio.Event()

    resolver = SystemResolver(timeout_s=0.05)
    orig = asyncio.get_running_loop().getaddrinfo

    async def hang(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        await gate.wait()
        return []

    loop = asyncio.get_running_loop()
    loop.getaddrinfo = hang  # type: ignore[method-assign]
    try:
        for _ in range(5):
            assert "pending" in (await resolver("hung.test") or "")
        assert calls == 1  # one lookup in flight, not five
        gate.set()
        await asyncio.sleep(0.01)
        assert await resolver("hung.test") is None
    finally:
        loop.getaddrinfo = orig  # type: ignore[method-assign]


# -- scheduling ---------------------------------------------------------------------------


async def test_run_periodic_survives_a_crashing_check_and_keeps_going() -> None:
    class Flaky:
        name = "flaky"
        interval_s = 0.0
        calls = 0

        async def check(self) -> list[Signal]:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("boom")
            return [Signal(source="x", subject="y", status=OK)]

    seen: list[Signal] = []

    async def emit(signal: Signal) -> None:
        seen.append(signal)

    det = Flaky()
    task = asyncio.create_task(run_periodic(det, emit))
    for _ in range(300):
        await asyncio.sleep(0.01)
        if seen:
            break
    task.cancel()
    assert seen and det.calls >= 2


# -- signals ------------------------------------------------------------------------------


def test_datetime_is_timezone_aware() -> None:
    assert Signal(source="a", subject="b", status=OK).ts.tzinfo is not None
    assert datetime.now(UTC).tzinfo is not None


# -- malformed replies, against a real (mangling) UDP server ------------------------------


class MangledEdnsServer(asyncio.DatagramProtocol):
    """Behaves like the design's router: normal answers, but when the query carried EDNS0 the
    reply's OPT record is corrupt (its RDLEN points past the end of the packet)."""

    def __init__(self) -> None:
        self.queries_with_edns = 0
        self.queries_without_edns = 0

    def connection_made(self, transport):  # type: ignore[no-untyped-def]
        self.transport = transport

    def datagram_received(self, data: bytes, addr):  # type: ignore[no-untyped-def]
        import dns.message
        import dns.rrset

        query = dns.message.from_wire(data)
        response = dns.message.make_response(query)
        response.answer.append(
            dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "192.0.2.1")
        )
        if query.edns >= 0:
            self.queries_with_edns += 1
            response.use_edns(0)
            wire = bytearray(response.to_wire())
            wire[-2:] = b"\x00\xff"  # OPT RDLEN claims 255 bytes that are not there
            self.transport.sendto(bytes(wire), addr)
        else:
            self.queries_without_edns += 1
            self.transport.sendto(response.to_wire(), addr)


async def test_dns_malformed_edns_reply_is_detected_for_real() -> None:
    """Nit from review round 2: detection was never exercised against a real mangled reply,
    and dnspython does not send EDNS0 unless asked, so the router bug could not even trigger."""
    from monaitoring.detectors.dns import make_resolver

    loop = asyncio.get_running_loop()
    transport, server = await loop.create_datagram_endpoint(
        MangledEdnsServer, local_addr=("127.0.0.1", 0)
    )
    port = transport.get_extra_info("sockname")[1]
    try:
        resolve = make_resolver(["127.0.0.1"], port=port)
        error = await resolve("example.test")
        assert error is not None and "FormError" in error
        assert server.queries_with_edns >= 1  # we asked the way glibc does

        det = DnsDetector(
            DnsSettings(names=["example.test"], failures_to_open=1),
            system=bad,
            local=resolve,
            public=good,
        )
        [signal] = await det.check()
        assert "malformed" in signal.message
    finally:
        transport.close()


# -- HTTP probes: pages that never finish (issue #32) -------------------------------------


async def probe_once(
    base: str, paths: list[str], timeout_s: float
) -> tuple[dict[str, Signal], Store]:
    probes = [ProbeConfig(name=p.strip("/"), url=base + p) for p in paths]  # type: ignore[arg-type]
    store = Store(":memory:")
    async with httpx.AsyncClient(timeout=timeout_s) as client:
        det = HttpProbeDetector(probes, client, store, failures_to_open=1, timeout_s=timeout_s)
        # Generous: without the fix the round never ends.
        signals = await asyncio.wait_for(det.check(), 30)
    return {s.subject: s for s in signals}, store


async def test_endless_page_does_not_stop_the_other_probes(web_server, drip) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        if path == "/ok":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        elif path == "/moved":
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: /ok\r\n\r\n")
            await drip(writer)
        elif path == "/broken":
            writer.write(b"HTTP/1.1 500 Oops\r\n\r\n")
            await drip(writer)
        elif path == "/quiet":  # an event stream with no events yet
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            await writer.drain()
            await asyncio.sleep(3600)
        else:
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await drip(writer, b"x" * 1024)

    async with web_server(handle) as base:
        got, _ = await probe_once(base, ["/ok", "/camera", "/moved", "/broken", "/quiet"], 10)
    assert {name: s.status for name, s in got.items()} == {
        "ok": OK,
        "camera": OK,
        "moved": OK,
        "broken": FAIL,
        "quiet": OK,
    }


async def test_headers_that_never_finish_hit_the_time_limit(web_server, drip) -> None:  # type: ignore[no-untyped-def]
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        if path == "/ok":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            return
        writer.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        await drip(writer)

    async with web_server(handle) as base:
        got, store = await probe_once(base, ["/ok", "/slow"], 1)
    assert got["ok"].status is OK
    assert got["slow"].status is FAIL
    assert got["slow"].message == "no complete answer within 1 s"
    assert store.probe_history("slow")[0].error == "no complete answer within 1 s"


async def test_large_compressed_page_is_not_loaded_into_memory(web_server) -> None:  # type: ignore[no-untyped-def]
    squeeze = zlib.compressobj(wbits=31)
    zeros = bytes(1 << 20)
    body = b"".join(squeeze.compress(zeros) for _ in range(100)) + squeeze.flush()

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        head = f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {len(body)}\r\n\r\n"
        writer.write(head.encode() + body)
        await writer.drain()

    async with web_server(handle) as base:
        tracemalloc.start()
        try:
            got, _ = await probe_once(base, ["/big"], 10)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    assert got["big"].status is OK
    assert peak < 20 * 1024 * 1024  # the page unpacks to 100 MB


async def test_probe_that_crashes_is_a_failed_probe(caplog: pytest.LogCaptureFixture) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "odd.test":
            raise ValueError("something odd")
        return httpx.Response(200)

    probes = [
        ProbeConfig(name=n, url=f"http://{n}.test/")  # type: ignore[arg-type]
        for n in ("odd", "good")
    ]
    det = HttpProbeDetector(
        probes,
        httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        Store(":memory:"),
        failures_to_open=1,
    )
    got = {s.subject: s for s in await det.check()}
    assert got["good"].status is OK
    assert got["odd"].status is FAIL
    assert got["odd"].message == "the check itself failed: ValueError"
    await det.check()
    assert len([r for r in caplog.records if r.exc_info]) == 1  # logged once, not every round


# -- the container engine ------------------------------------------------------------------


class FakeEngine:
    """A Docker-like API on a real unix socket, which can be stopped and started again."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.containers: dict[str, str] = {"web": "running"}  # name -> state
        self.mute = False  # accept, then never answer
        self.server: asyncio.Server | None = None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = (await reader.readuntil(b"\r\n\r\n")).split()[1].decode()
            if self.mute:
                await reader.read()  # until the client gives up
                return
            data: Any = {}
            if request.startswith("/containers/json"):
                data = [
                    {"Id": n, "Names": [f"/{n}"], "Image": "img", "State": state, "Status": ""}
                    | ({"ExitCode": 0} if state == "exited" else {})
                    for n, state in self.containers.items()
                ]
            elif request.startswith("/images/json"):
                data = [{"Id": "sha256:" + "a" * 64, "RepoTags": ["img:1"]}]
            body = json.dumps(data).encode()
            writer.write(
                b"HTTP/1.1 200 OK\r\nServer: Docker/29.0 (linux)\r\nConnection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        finally:
            writer.close()

    async def start(self) -> None:
        self.path.unlink(missing_ok=True)
        self.server = await asyncio.start_unix_server(self._serve, str(self.path))

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()
        self.path.unlink(missing_ok=True)


@pytest.fixture
def sockdir(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setattr(containers, "LOOK_AGAIN_S", 0)
    # Not tmp_path: the path of a unix socket is limited to about 100 bytes.
    with tempfile.TemporaryDirectory() as folder:
        yield Path(folder)


def engine_config(state: Path, *sockets: Path) -> Config:
    cfg = Config(server=ServerConfig(state_dir=state), images=ImagesConfig(enabled=True))
    cfg.detectors.containers.sockets = [str(p) for p in sockets]
    return cfg


class Watch:
    """A monitor's container detector, feeding an engine of its own."""

    def __init__(self, cfg: Config, store: Store | None = None) -> None:
        self.store = store or Store(":memory:")
        self.client = httpx.AsyncClient()
        self.monitor = Monitor(cfg, self.store, self.client)
        [self.detector] = [d for d in self.monitor.detectors if isinstance(d, ContainerDetector)]
        self.engine = Engine(self.store, NotifyRules())
        self.events: list[tuple[str, str]] = []

    async def check(self, times: int = 1) -> list[Signal]:
        signals: list[Signal] = []
        for _ in range(times):
            signals = await self.detector.check()
            for signal in signals:
                for e in self.engine.process(signal):
                    if e.kind.value != "updated":
                        self.events.append((e.kind.value, e.incident.title))
        return signals

    def open(self) -> list[list[str]]:
        rows = self.store.active_failing_keys("")
        ids = sorted({i for i, _k, _s in rows})
        return [sorted(k for i, k, _s in rows if i == n) for n in ids]


async def test_an_engine_that_starts_after_monaitoring_is_used(
    tmp_path: Path, sockdir: Path
) -> None:
    fake = FakeEngine(sockdir / "docker.sock")
    watch = Watch(engine_config(tmp_path, fake.path))
    assert await watch.check() == []
    assert watch.monitor.images is not None
    assert "no usable container socket" in str(watch.monitor.images.report().error)
    assert "container_info" not in [t.name for t in watch.monitor.toolbox.specs()]
    await fake.start()
    try:
        signals = await watch.check()
        assert {(s.key, s.status) for s in signals} == {
            ("container:web", OK),
            (f"container-engine:{fake.path}", OK),
        }
        await watch.monitor.images.refresh()
        report = watch.monitor.images.report()
        assert report.error is None and report.images[0].containers == ["web"]
        assert "container_info" in [t.name for t in watch.monitor.toolbox.specs()]
        assert watch.monitor.containers is not None
        assert watch.monitor.containers.describe() == f"Docker at {fake.path}"
    finally:
        await fake.stop()


async def test_a_stopped_engine_is_one_incident_and_one_recovery(
    tmp_path: Path, sockdir: Path
) -> None:
    fake = FakeEngine(sockdir / "docker.sock")
    fake.containers = {"web": "running", "db": "running", "job": "running"}
    await fake.start()
    watch = Watch(engine_config(tmp_path, fake.path))
    await watch.check()
    await fake.stop()
    assert await watch.check(2) == [] and watch.events == []  # two failures: not yet
    [down] = await watch.check()
    assert down.key == f"container-engine:{fake.path}" and down.severity.value == "critical"
    assert down.message == "Docker does not answer (cannot connect)"
    await watch.check(3)
    assert [kind for kind, _ in watch.events] == ["opened"]
    assert watch.open() == [[f"container-engine:{fake.path}"]]  # no single container
    # Back: "db" stayed stopped (cleanly, as an engine stops them), "job" is gone.
    fake.containers = {"web": "running", "db": "exited"}
    await fake.start()
    try:
        await watch.check()  # containers may still be starting
        assert [kind for kind, _ in watch.events] == ["opened", "recovered"]
        assert watch.open() == []
        await watch.check(2)
        assert watch.open() == [["container:db", "container:job"]]  # one for both
        assert len(watch.events) == 3
        # monaitoring restarts: the lost containers must not read as recovered.
        again = Watch(engine_config(tmp_path, fake.path), watch.store)
        await again.check(2)
        assert again.events == [] and again.open() == watch.open()
        fake.containers = {"web": "running", "db": "running", "job": "running"}
        await again.check()
        assert [kind for kind, _ in again.events] == ["recovered"] and again.open() == []
        # The next outage alerts again at once.
        await fake.stop()
        await again.check(3)
        assert again.open() == [[f"container-engine:{fake.path}"]]
        await fake.start()
    finally:
        await fake.stop()


async def test_lost_containers_that_are_dealt_with_stay_quiet(
    tmp_path: Path, sockdir: Path
) -> None:
    fake = FakeEngine(sockdir / "docker.sock")
    fake.containers = {"old": "running", "gone": "running", "back": "running"}
    await fake.start()
    watch = Watch(engine_config(tmp_path, fake.path))
    await watch.check()
    await fake.stop()
    await watch.check(3)
    fake.containers = {"old": "exited", "back": "exited"}
    await fake.start()
    try:
        fake.containers["back"] = "running"  # started while the engine settles
        await watch.check()
        assert watch.open() == []
        await watch.check()
        assert watch.open() == [["container:gone", "container:old"]]
        del fake.containers["old"]  # removed by hand: not a problem any more
        await watch.check()
        assert watch.open() == [["container:gone"]]
        [(incident_id, _key, _subject)] = watch.store.active_failing_keys("container:")
        watch.engine.resolve_by_hand(incident_id, datetime.now(UTC))
        await watch.check(3)
        assert watch.open() == []
    finally:
        await fake.stop()


async def test_a_host_without_an_engine_is_silent(
    tmp_path: Path, sockdir: Path, caplog: pytest.LogCaptureFixture
) -> None:
    missing = sockdir / "docker.sock"
    watch = Watch(engine_config(tmp_path, missing))
    with caplog.at_level(logging.WARNING):
        assert await watch.check(5) == []
    assert [r for r in caplog.records if "container" in r.getMessage().lower()] == []
    assert watch.monitor.containers is not None
    assert watch.monitor.containers.describe() == f"no socket found, looked at {missing}"


async def test_a_left_over_socket_raises_no_alert_and_hides_nothing(
    tmp_path: Path, sockdir: Path
) -> None:
    stale, fake = sockdir / "podman.sock", FakeEngine(sockdir / "docker.sock")
    with socket.socket(socket.AF_UNIX) as left_over:
        left_over.bind(str(stale))  # a socket file with nothing listening
    watch = Watch(engine_config(tmp_path, stale, fake.path))
    assert await watch.check(10) == [] and watch.events == []
    assert watch.monitor.containers is not None
    assert watch.monitor.containers.describe() == f"{stale} does not answer (cannot connect)"
    await fake.start()
    try:
        await watch.check(4)
        assert watch.monitor.containers.describe() == (
            f"{stale} does not answer (cannot connect); Docker at {fake.path} (1 container)"
        )
    finally:
        await fake.stop()


async def test_an_engine_that_hangs_is_an_incident(tmp_path: Path, sockdir: Path) -> None:
    fake = FakeEngine(sockdir / "docker.sock")
    await fake.start()
    watch = Watch(engine_config(tmp_path, fake.path))
    await watch.check()
    assert watch.monitor.containers is not None
    client = watch.monitor.containers
    fake.mute = True
    [engine] = client.clients
    engine.timeout_s = 0.2
    engine._client.timeout = httpx.Timeout(0.2)
    try:
        [down] = await watch.check(3)
        assert down.message == "Docker does not answer (no answer in 0.2 s)"
    finally:
        await fake.stop()


async def test_settings_say_when_the_socket_may_not_be_used(tmp_path: Path, sockdir: Path) -> None:
    path = sockdir / "docker.sock"
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        path.chmod(0)
        if os.access(path, os.R_OK | os.W_OK):  # running as root
            pytest.skip("root ignores file permissions")
        async with live_server(engine_config(tmp_path, path)) as live, raw_client() as c:
            token = {"Authorization": f"Bearer {live.token('admin-token')}"}
            answer = await c.get(f"{live.url}/api/settings", headers=token)
            shown = answer.json()["containers"]
    assert shown == (
        f"no usable socket: no permission for {path} (looked at {path}): add the user "
        "monaitoring to the group docker, or better use a read-only socket proxy"
    )


# -- swap and pressure --------------------------------------------------------------------

GIB = 1024**3


class FakeHost:
    """A /proc folder and a cgroup tree that a test can change between two checks."""

    def __init__(self, root: Path) -> None:
        self.proc = root / "proc"
        self.cgroups = root / "cgroup"
        (self.proc / "pressure").mkdir(parents=True)
        self.cgroups.mkdir()
        self.now = 0.0
        self.swap(total_kb=8_000_000, used_kb=0)
        self.counters(0, 0)
        self.pressure()

    def swap(self, total_kb: int, used_kb: int, device: str = "/dev/zram0") -> None:
        (self.proc / "meminfo").write_text(
            f"MemTotal: 16000000 kB\nMemAvailable: 8000000 kB\n"
            f"SwapTotal: {total_kb} kB\nSwapFree: {total_kb - used_kb} kB\n"
        )
        rows = f"{device} partition {total_kb} {used_kb} 5\n" if total_kb else ""
        (self.proc / "swaps").write_text("Filename Type Size Used Priority\n" + rows)

    def counters(self, pswpin: int, pswpout: int, oom_kill: int = 0) -> None:
        (self.proc / "vmstat").write_text(
            f"pswpin {pswpin}\npswpout {pswpout}\noom_kill {oom_kill}\n"
        )

    def pressure(self, memory: float = 0, io: float = 0, cpu: float = 0) -> None:
        def text(some: float, full: float) -> str:
            return "".join(
                f"{kind} avg10={v:.2f} avg60={v:.2f} avg300={v:.2f} total=1\n"
                for kind, v in (("some", some), ("full", full))
            )

        (self.proc / "pressure" / "memory").write_text(text(memory, memory))
        (self.proc / "pressure" / "io").write_text(text(io, io))
        (self.proc / "pressure" / "cpu").write_text(text(cpu, 0))

    def unit(self, path: str, current: int, cache: int = 0) -> None:
        (self.cgroups / "cgroup.controllers").write_text("memory\n")
        d = self.cgroups / path
        d.mkdir(parents=True, exist_ok=True)
        (d / "memory.current").write_text(f"{current}\n")
        (d / "memory.stat").write_text(f"anon 1\nfile {cache}\nshmem 0\n")

    def detector(self, store: Store | None = None) -> PressureDet:
        return PressureDet(
            PressureSettings(),
            store or Store(":memory:"),
            proc=self.proc,
            cgroups=self.cgroups,
            clock=lambda: self.now,
        )


async def run_for(host: FakeHost, det: PressureDet, seconds: int) -> dict[str, Signal]:
    """Check every 30 s for `seconds`; the last signal of each subject."""
    last: dict[str, Signal] = {}
    end = host.now + seconds
    while host.now <= end:
        last.update({s.subject: s for s in await det.check()})
        host.now += 30
    host.now -= 30
    return last


async def test_used_but_quiet_swap_is_silent(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.swap(total_kb=8_000_000, used_kb=7_900_000)
    host.counters(5_000_000, 9_000_000)  # moved a lot since boot, but nothing now
    out = await run_for(host, host.detector(), 600)
    assert out["swap"].status is OK


async def test_full_swap_with_traffic_alerts_on_the_second_check(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.swap(total_kb=8_000_000, used_kb=7_500_000)
    det = host.detector()
    seen: list[list[str]] = []
    for i in range(3):
        host.counters(i * 30_000, i * 30_000)
        seen.append([s.subject for s in await det.check() if s.status is FAIL])
        host.now += 30
    assert seen == [[], [], ["swap"]]  # first check has no rate yet, second is one breach
    host.counters(90_000, 90_000)
    [sig] = [s for s in await det.check() if s.subject == "swap"]
    assert sig.severity is Severity.MAJOR
    assert "94 % full" in sig.message and "zram" in sig.message


async def test_memory_pressure_needs_three_minutes(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.pressure(memory=34)
    det = host.detector()
    assert "memory" not in await run_for(host, det, 120)
    host.now += 30
    sig = (await run_for(host, det, 90))["memory"]  # 4 minutes and more
    assert sig.status is FAIL and sig.severity is Severity.MAJOR
    assert sig.message == "memory pressure 34 %"
    host.pressure(memory=55)
    host.now += 30
    [sig] = [s for s in await det.check() if s.subject == "memory"]
    assert sig.severity is Severity.CRITICAL and "55 %" in sig.message


async def test_pressure_clears_only_after_five_quiet_minutes(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.pressure(memory=34)
    det = host.detector()
    await run_for(host, det, 240)
    host.pressure(memory=7)  # under the limit, over half of it: stays open, and says nothing
    host.now += 30
    assert "memory" not in await run_for(host, det, 900)
    host.pressure(memory=3)
    host.now += 30
    assert "memory" not in await run_for(host, det, 270)
    host.now += 30
    assert (await run_for(host, det, 0))["memory"].status is OK
    host.pressure(memory=34)
    host.now += 30
    assert (await run_for(host, det, 180))["memory"].status is FAIL  # alerts again


async def test_io_and_cpu_pressure_have_their_own_times(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.pressure(io=50, cpu=70)
    det = host.detector()
    assert not {"io", "cpu"} & set(await run_for(host, det, 570))
    host.now += 30
    out = await run_for(host, det, 0)
    assert out["io"].severity is Severity.MINOR and "cpu" not in out
    host.now += 30
    assert (await run_for(host, det, 270))["cpu"].severity is Severity.MINOR


async def test_without_psi_only_the_swap_rule_runs(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    for name in ("memory", "io", "cpu"):
        (host.proc / "pressure" / name).unlink()
    host.swap(total_kb=8_000_000, used_kb=7_900_000)
    det = host.detector()
    for i in range(3):
        host.counters(i * 30_000, 0)
        signals = await det.check()
        host.now += 30
    assert [(s.subject, s.status) for s in signals] == [("swap", FAIL)]


async def test_no_swap_is_healthy_and_never_alerts(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.swap(total_kb=0, used_kb=0)
    out = await run_for(host, host.detector(), 600)
    assert out["swap"].status is OK


async def test_a_switched_off_swap_rule_ends_its_incident(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    det = PressureDet(PressureSettings(swap=False), Store(":memory:"), proc=host.proc)
    assert [s.status for s in await det.check() if s.subject == "swap"] == [OK]


async def test_counter_that_starts_again_after_a_reboot(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.swap(total_kb=8_000_000, used_kb=7_900_000)
    det = host.detector()
    host.counters(1_000_000, 1_000_000)
    await det.check()
    host.now += 30
    host.counters(10, 10)
    assert [s for s in await det.check() if s.subject == "swap"] == []  # unknown, not 0


async def test_filling_the_memory_opens_one_incident_that_names_the_user(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.unit("system.slice/jellyfin.service", 7 * GIB, cache=GIB // 10 * 9)
    host.unit("system.slice/postgres.service", 3 * GIB)
    host.unit("system.slice/backup.service", 9 * GIB, cache=8 * GIB)  # file cache
    host.pressure(memory=45)
    host.swap(total_kb=8_000_000, used_kb=7_900_000)
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())

    async def users() -> str:
        return await describe_memory_users(host.cgroups, None)

    class Reader:
        async def read(self) -> Vitals:
            return Vitals(
                ts=utcnow(), cpu_percent=None, load=None, cpu_count=1,
                memory_total_bytes=100, memory_used_bytes=97, memory_percent=97,
                disks=[], gpus=[], uptime_s=None, last_switch=None,
            )  # fmt: skip

    resources = ResourcesDet(
        ResourcesSettings(oom=False, memory_for_s=0), ["/"], reader=Reader(), memory_users=users
    )  # type: ignore[arg-type]
    det = host.detector(store)
    notifications = 0
    for i in range(10):
        host.counters(i * 30_000, i * 30_000)
        for signal in await resources.check() + await det.check():
            notifications += sum(e.notify for e in engine.process(signal))
        host.now += 30
    [incident] = store.list_incidents()
    assert set(incident.affected) == {"ram", "swap", "memory"}
    assert "Most memory: jellyfin 6.1 GiB, postgres 3.0 GiB" in incident.title
    assert incident.severity is Severity.CRITICAL
    assert notifications == 2  # opened, and once more when it became critical


# -- kills by systemd-oomd and earlyoom ---------------------------------------------------


class KillJournal:
    """journalctl with fixed entries: (unit, identifier, message)."""

    available = True

    def __init__(self, *entries: tuple[str, str, str], kernel: list[str] | None = None) -> None:
        self.rows = [(u, i, m) for u, i, m in entries]
        self.kernel = kernel or []
        self.ts = 0

    async def entries(self, **kw: object) -> list[dict[str, str]]:
        self.ts += 1  # every read finds them newly written
        rows = [("", "kernel", m) for m in self.kernel] if kw.get("matches") else self.rows
        transport = "kernel" if kw.get("matches") else ""
        return [
            {
                "unit": u,
                "identifier": i,
                "message": m,
                "container": "",
                "transport": transport,
                "ts": str(self.ts),
            }
            for u, i, m in rows
        ]


def killer_detector(journal: KillJournal, proc: Path) -> ResourcesDet:
    class Reader:
        async def read(self) -> Vitals:
            return Vitals(
                ts=utcnow(), cpu_percent=None, load=None, cpu_count=1,
                memory_total_bytes=None, memory_used_bytes=None, memory_percent=None,
                disks=[], gpus=[], uptime_s=None, last_switch=None,
            )  # fmt: skip

    return ResourcesDet(ResourcesSettings(), ["/"], reader=Reader(), journal=journal, proc=proc)  # type: ignore[arg-type]


# The formats of systemd (src/oom/oomd-manager.c, src/core/cgroup.c) and earlyoom (kill.c).
OOMD = ("systemd-oomd.service", "systemd-oomd")
PID1 = ("init.scope", "systemd")
EARLY = ("earlyoom.service", "earlyoom")


@pytest.mark.parametrize(
    ("entry", "subject"),
    [
        (
            (*OOMD, "Killed /system.slice/jellyfin.service due to memory pressure for "
             "/system.slice being 61.23% > 50.00% for > 20s with reclaim activity"),
            "jellyfin.service",
        ),
        (
            (*OOMD, "Marked /user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope "
             "for killing due to memory used (15000) / total (16000) and swap used (7900) / "
             "total (8000) being more than 90.00%"),
            "app-x.scope",
        ),
        ((*PID1, "postgres.service: systemd-oomd killed 3 process(es) in this unit."),
         "postgres.service"),
        (
            (*EARLY, 'sending SIGTERM to process 4711 uid 1000 "llama-server": oom_score 800, '
             'oom_score_adj 0, VmRSS 6000 MiB, cmdline "llama-server -m x"'),
            "llama-server",
        ),
        (
            (*EARLY, 'sending SIGKILL to process 4711 uid 0 "java": oom_score 800, '
             'VmRSS 60 MiB, cmdline "java"'),  # earlyoom 1.6: no oom_score_adj
            "java",
        ),
    ],
)  # fmt: skip
async def test_userspace_oom_kills_become_incidents(
    entry: tuple[str, str, str], subject: str, tmp_path: Path
) -> None:
    assert re.search(GREP, entry[2], re.IGNORECASE)  # what journalctl is asked for
    [sig] = await killer_detector(KillJournal(entry, entry), tmp_path).check()
    assert (sig.source, sig.subject, sig.status) == ("oom", subject, FAIL)
    assert sig.cause_marker == "oom"


async def test_a_kill_line_is_redacted_before_it_is_cut(tmp_path: Path) -> None:
    """earlyoom logs the command line of what it kills, and that can hold a password."""
    rest = " " + "x" * 288 + '"'  # the last 300 characters start inside the password
    line = 'sending SIGKILL to process 4711 uid 0 "app": oom_score 800, VmRSS 60 MiB, '
    line += f'cmdline "app --password=correct-horse-battery{rest}'
    assert line[-300:].startswith("se-battery")
    detector = killer_detector(KillJournal((*EARLY, line)), tmp_path)
    detector.redact = Redactor()
    [sig] = await detector.check()
    assert sig.details["line"].endswith('x"') and "battery" not in sig.details["line"]


async def test_a_kill_line_from_another_program_is_ignored(tmp_path: Path) -> None:
    journal = KillJournal(
        ("evil.service", "systemd-oomd", "Killed /system.slice/x.service due to memory pressure"),
        ("evil.service", "systemd", "x.service: systemd-oomd killed 1 process(es) in this unit."),
        # a user's own program: journald gives it the user manager's unit
        (
            "user@1000.service",
            "systemd",
            "x.service: systemd-oomd killed 1 process(es) in this unit.",
        ),
    )
    assert await killer_detector(journal, tmp_path).check() == []


async def test_kernel_kill_counter_reports_kills_the_journal_does_not_show(tmp_path: Path) -> None:
    def count(n: int) -> None:
        (tmp_path / "vmstat").write_text(f"oom_kill {n}\n")

    journal = KillJournal()
    det = killer_detector(journal, tmp_path)
    count(4)
    assert await det.check() == []  # kills from before the start
    count(6)
    assert await det.check() == []  # the journal line may still come
    [sig] = await det.check()
    assert sig.subject == "unknown process" and "2 " in sig.message
    assert await det.check() == []
    count(7)
    assert await det.check() == []
    journal.kernel = ["x kernel: Out of memory: Killed process 1 (java) total-vm:1kB"]
    assert [s.subject for s in await det.check()] == ["java"]  # named: no second report
    journal.kernel = []
    assert await det.check() == []


async def test_vitals_never_show_unknown_swap_traffic_as_zero(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    host.swap(total_kb=8_000_000, used_kb=2_000_000)
    reader = VitalsReader([str(tmp_path)], proc=host.proc)
    first = await reader.read()
    assert (first.swap_in_per_s, first.swap_out_per_s) == (None, None)
    assert first.swap_devices == ["zram"]
    text = format_vitals(first)
    assert "swap traffic: not measured yet" in text and "pressure memory" in text


def test_swap_rate_keeps_its_result_for_a_second_caller(tmp_path: Path) -> None:
    host = FakeHost(tmp_path)
    rate = SwapRate(min_s=5, max_age_s=120, clock=lambda: host.now)
    assert rate.read(host.proc) is None
    host.now, moved = 15, 1500
    host.counters(moved, 0)
    first = rate.read(host.proc)
    assert first is not None and first[0] > 0 and first[1] == 0
    host.now = 15.1
    assert rate.read(host.proc) == first  # not "no traffic" over a tenth of a second
    host.now = 600
    assert rate.read(host.proc) is None  # an average over 10 min is not the current traffic


async def test_memory_users_name_containers_and_find_nothing_in_a_container(
    tmp_path: Path,
) -> None:
    host = FakeHost(tmp_path)
    assert await describe_memory_users(host.cgroups) == ""
    host.unit(f"machine.slice/libpod-{'a' * 64}.scope", 2 * GIB)
    host.unit("user.slice/user@1000.service/app.slice/editor.service", GIB)
    assert await describe_memory_users(host.cgroups) == (
        "container aaaaaaaaaaaa 2.0 GiB, editor 1.0 GiB"
    )


async def test_evidence_reads_the_unit_that_systemd_oomd_killed(tmp_path: Path) -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    [event] = engine.process(
        Signal(source="oom", subject="jellyfin.service", status=FAIL, message="out of memory")
    )
    asked: list[str] = []

    class Units:
        async def unit_properties(self, unit: str) -> dict[str, object]:
            asked.append(unit)
            return {"ActiveState": "failed"}

    collector = Collector(Config(), store, units=Units(), vitals=VitalsReader([str(tmp_path)]))
    await collector.collect(event.incident, utcnow())
    assert "jellyfin.service" in asked


# -- systemd: the D-Bus connection (issue #34) --------------------------------------------


UNIT_ROWS = "a(ssssssouso)"  # dbus-fast reads the signature from the annotation


class Manager(ServiceInterface):
    """Just enough of org.freedesktop.systemd1.Manager for ListUnits."""

    def __init__(self) -> None:
        super().__init__("org.freedesktop.systemd1.Manager")

    @method()
    def ListUnits(self) -> UNIT_ROWS:  # type: ignore[valid-type]  # noqa: N802
        path = "/org/freedesktop/systemd1/unit/a"
        return [["a.timer", "A", "loaded", "active", "waiting", "", path, 0, "", "/"]]


@pytest.mark.skipif(shutil.which("dbus-daemon") is None, reason="dbus-daemon is not installed")
async def test_real_bus_restart_is_survived(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A private bus stands in for the system bus: it is killed and started again."""
    with tempfile.TemporaryDirectory() as tmp:  # short path: unix sockets are limited
        address = f"unix:path={tmp}/bus"
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", address)

        config = Path(tmp) / "bus.conf"  # our own: no dependence on the host's bus config
        config.write_text(
            f"<busconfig><listen>{address}</listen><auth>EXTERNAL</auth>"
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/>'
            "</policy></busconfig>"
        )

        async def start() -> tuple[asyncio.subprocess.Process, MessageBus]:
            daemon = await asyncio.create_subprocess_exec(
                "dbus-daemon",
                f"--config-file={config}",
                "--nofork",
                "--print-address",
                stdout=asyncio.subprocess.PIPE,
            )
            assert daemon.stdout is not None
            await daemon.stdout.readline()  # listening
            service = await MessageBus(bus_address=address).connect()
            service.export("/org/freedesktop/systemd1", Manager())
            await service.request_name("org.freedesktop.systemd1")
            return daemon, service

        async def stop(daemon: asyncio.subprocess.Process, service: MessageBus) -> None:
            service.disconnect()
            daemon.kill()
            await daemon.wait()

        running = await start()
        units = DbusUnits()
        try:
            assert [u.name for u in await units.list_units()] == ["a.timer"]
            await stop(*running)
            await asyncio.sleep(0.1)  # the loss is noticed while nothing is being asked
            with suppress(FileNotFoundError):
                os.remove(f"{tmp}/bus")
            running = await start()
            assert [u.name for u in await units.list_units()] == ["a.timer"]  # not one failed call
            gc.collect()
            assert "never retrieved" not in caplog.text
        finally:
            units.close()
            await stop(*running)


class FakeSystemd:
    """A fake system bus with systemd on it. `mode` says how the next calls go."""

    def __init__(self) -> None:
        self.mode = "ok"  # ok, hangs, refused, closed, denied, broken (once), no-systemd
        self.units: list[tuple[str, str, int]] = []  # name, active state, restarts
        self.buses: list[FakeBus] = []
        self.attempts = 0

    async def connect(self) -> "FakeBus":
        self.attempts += 1
        await asyncio.sleep(0)
        if self.mode == "refused":
            raise ConnectionRefusedError("refused")
        if self.mode == "closed":
            raise ConnectionResetError(104, "Connection reset by peer")
        self.buses.append(FakeBus(self))
        return self.buses[-1]


class FakeBus:
    def __init__(self, systemd: FakeSystemd) -> None:
        self.systemd = systemd
        self.connected = True

    def disconnect(self) -> None:
        self.connected = False

    async def call(self, msg: Message) -> Message:
        await asyncio.sleep(0)
        mode = self.systemd.mode
        if mode == "broken" or not self.connected:
            self.systemd.mode = "ok"
            self.connected = False
            raise OSError(9, "Bad file descriptor")
        if mode == "hangs":
            await asyncio.Event().wait()
        msg.serial = 1
        if mode == "no-systemd":
            return Message.new_error(msg, "org.freedesktop.DBus.Error.ServiceUnknown", "none")
        if mode == "denied":
            return Message.new_error(msg, "org.freedesktop.DBus.Error.AccessDenied", "no")
        if msg.member == "LoadUnit":
            return Message.new_method_return(msg, "o", ["/u/" + str(msg.body[0]).replace(".", "_")])
        if msg.member == "Get":
            unit = str(msg.path).removeprefix("/u/").replace("_", ".")
            [(state, restarts)] = [(a, r) for n, a, r in self.systemd.units if n == unit]
            value = Variant("u", restarts) if msg.body[1] == "NRestarts" else Variant("s", state)
            return Message.new_method_return(msg, "v", [value])
        rows = [
            [name, "", "loaded", state, "running", "", "/u/" + name.replace(".", "_"), 0, "", "/"]
            for name, state, _ in self.systemd.units
        ]
        return Message.new_method_return(msg, "a(ssssssouso)", [rows])


def fake_units(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, socket_there: bool = True
) -> tuple[FakeSystemd, DbusUnits, Clock]:
    path = tmp_path / "bus"
    if socket_there:
        with socket.socket(socket.AF_UNIX) as sock:
            monkeypatch.chdir(tmp_path)  # unix socket paths are limited to about 100 bytes
            sock.bind("bus")
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={path}")
    monkeypatch.setattr(systemd_module, "SYSTEMD_RUNTIME", str(tmp_path / "not-booted"))
    systemd, clock = FakeSystemd(), Clock()
    units = DbusUnits(clock)
    monkeypatch.setattr(units, "_new_bus", systemd.connect)
    return systemd, units, clock


async def test_a_broken_connection_is_renewed_and_the_call_repeated(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, _ = fake_units(monkeypatch, tmp_path)
    await units.ping()
    systemd.mode = "broken"
    assert await units.list_units() == []
    assert len(systemd.buses) == 2
    systemd.buses[-1].connected = False  # noticed by the bus itself, between two calls
    assert await units.list_units() == []
    assert len(systemd.buses) == 3


async def test_calls_failing_together_share_one_reconnect(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, _ = fake_units(monkeypatch, tmp_path)
    await units.ping()
    systemd.buses[0].connected = False
    await asyncio.gather(*(units.ping() for _ in range(20)))
    assert systemd.attempts == 2


async def test_failed_connects_wait_longer_each_time(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    systemd.mode = "refused"
    waits = []
    for _ in range(9):
        before = systemd.attempts
        start = clock.now
        while systemd.attempts == before:
            with pytest.raises(SystemdUnavailable):
                await units.ping()
            if systemd.attempts == before:
                clock.now += 1
        waits.append(clock.now - start)
    assert waits[1:] == [1, 2, 4, 8, 16, 32, 60, 60]


async def test_a_bus_that_never_answers_is_given_up(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(systemd_module, "CALL_TIMEOUT_S", 0.05)
    systemd, units, _ = fake_units(monkeypatch, tmp_path)
    systemd.mode = "hangs"
    with pytest.raises(SystemdUnavailable, match="no answer"):
        await units.list_units()
    assert await units.unit_state("a.service") == UNKNOWN  # at once: no second wait
    assert await units.unit_properties("a.service") is None
    assert systemd.attempts == 1


async def test_a_socket_that_accepts_and_stays_silent_is_given_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The real library against a real socket: the time limit covers connecting."""
    monkeypatch.setattr(systemd_module, "CALL_TIMEOUT_S", 0.2)
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
        server.bind(f"{tmp}/bus")
        server.listen()
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={tmp}/bus")
        units = DbusUnits()
        with pytest.raises(SystemdUnavailable, match="TimeoutError"):
            await units.ping()
        assert units.expected


async def test_blind_for_5_minutes_opens_an_incident_and_keeps_the_others(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.ttl["systemd:"] = 3600
    watch = SystemdWatchDetector(units, engine.ttl, clock)
    scan = UnitScanDetector(units, store, SystemdSettings())
    recovery = UnitRecoveryDetector(units, store, SystemdSettings())

    async def poll() -> list[str]:
        opened = []
        for det in (watch, recovery, scan):
            for signal in await det.check():
                opened += [
                    e.incident.title
                    for e in engine.process(signal)
                    if e.kind is EventKind.OPENED and e.notify
                ]
        return opened

    systemd.units = [("a.service", "failed", 0)]
    assert len(await poll()) == 0  # the first scan: announced in the start-up summary
    assert engine.ttl == {}
    systemd.mode = "refused"
    systemd.buses[-1].connected = False
    assert await poll() == []
    clock.now += 299
    assert await poll() == []
    clock.now += 61
    assert await poll() == ["systemd: monaitoring cannot see systemd"]
    assert await poll() == []
    assert engine.sweep(utcnow() + timedelta(hours=5))  # the start-up summary, no expiry
    assert {i.state for i in store.list_incidents()} == {IncidentState.OPEN}

    systemd.units = [("a.service", "active", 0), ("b.service", "failed", 0)]
    systemd.mode = "ok"
    clock.now += 60
    assert await poll() == ["b.service: unit entered failed state"]
    states = {i.title.split(":")[0]: i.state for i in store.list_incidents()}
    assert states == {
        "a.service": IncidentState.RECOVERED,
        "systemd": IncidentState.RECOVERED,
        "b.service": IncidentState.OPEN,
    }


@pytest.mark.parametrize(
    ("mode", "uid_map", "in_image", "says"),
    [
        ("closed", "0 0 4294967295", True, "sudo systemd-sysusers --inline 'u monaitoring-contai"),
        ("closed", "0 1000 1\n1 100000 65536", True, "start it with sudo"),
        ("closed", "0 0 4294967295", False, ""),
        ("denied", "0 0 4294967295", True, "apparmor=unconfined"),
        ("denied", "0 0 4294967295", False, ""),
        ("refused", "0 0 4294967295", True, ""),
    ],
)
async def test_a_container_that_d_bus_turns_away_says_what_to_do(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    mode: str,
    uid_map: str,
    in_image: bool,
    says: str,
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    (tmp_path / "uid_map").write_text(uid_map)
    monkeypatch.setattr(host_module, "UID_MAP", tmp_path / "uid_map")
    monkeypatch.setattr(systemd_module.os, "getuid", lambda: 9130)
    if in_image:
        monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    else:
        monkeypatch.delenv("MONAITORING_IMAGE_CONFIG", raising=False)
    watch = SystemdWatchDetector(units, {}, clock)
    systemd.mode = mode
    signals = []
    for _ in range(12):
        signals = await watch.check()
        clock.now += 61
    assert (says in units.advice) if says else units.advice == ""
    assert signals[0].details.get("advice", "") == units.advice
    assert caplog.text.count(says or "nothing to say") == (1 if says else 0)  # logged once
    systemd.mode = "ok"
    [signal] = await watch.check()
    assert signal.status is SignalStatus.OK and units.advice == ""


async def test_one_closed_connection_is_no_reason_for_advice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """D-Bus that is being restarted closes the connection too."""
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    monkeypatch.setattr(systemd_module.os, "getuid", lambda: 9130)
    for mode in ("closed", "refused", "closed", "ok", "closed"):
        systemd.mode = mode
        if mode == "ok":
            await units.ping()
            systemd.buses[-1].connected = False
        else:
            with pytest.raises(SystemdUnavailable):
                await units.ping()
        assert units.advice == ""
        clock.now += 61


@pytest.mark.parametrize(("mode", "socket_there"), [("refused", False), ("no-systemd", True)])
async def test_a_host_without_systemd_stays_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str, socket_there: bool
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path, socket_there=socket_there)
    systemd.mode = mode
    ttl = {"systemd:": 3600}
    watch = SystemdWatchDetector(units, ttl, clock)
    scan = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    for _ in range(3):
        assert await watch.check() == [] == await scan.check()
        clock.now += 600
    assert ttl == {"systemd:": 3600}  # hook reports still expire


async def test_a_bus_that_appears_after_the_start_is_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    systemd.mode, systemd.units = "refused", [("a.service", "failed", 0)]
    scan = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    assert await scan.check() == []
    systemd.mode = "ok"
    clock.now += 60
    [signal] = await scan.check()
    assert signal.subject == "a.service" and signal.baseline


async def test_after_a_long_blind_start_failed_units_are_announced_one_by_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    systemd.mode, systemd.units = "refused", [("a.service", "failed", 0)]
    scan = UnitScanDetector(units, Store(":memory:"), SystemdSettings())
    assert await scan.check() == []
    assert scan._first_try is not None
    scan._first_try -= 301
    systemd.mode = "ok"
    clock.now += 60
    [signal] = await scan.check()
    assert not signal.baseline and signal.message == "unit entered failed state"


async def test_a_crash_loop_is_not_cleared_just_because_we_looked_away(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path)
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    scan = UnitScanDetector(units, store, SystemdSettings())
    for restarts in (0, 5):
        systemd.units = [("a.service", "active", restarts)]
        for signal in await scan.check():
            engine.process(signal)
    systemd.mode = "refused"
    systemd.buses[-1].connected = False
    assert await scan.check() == [] and not scan.looping
    scan._history["a.service"].clear()  # the outage was longer than the window ...
    scan._history["a.service"].append((utcnow() - timedelta(hours=1), 5))
    systemd.units, systemd.mode = [("a.service", "active", 7)], "ok"  # ... and it restarted
    clock.now += 60
    assert await scan.check() == []  # neither failing again nor "no longer restarting"
    scan._hold_ok["a.service"] = utcnow()  # a quiet window later
    [signal] = await scan.check()
    assert signal.status is OK


async def test_monitor_starts_with_a_silent_bus(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Start-up must not wait for D-Bus at all."""
    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as server:
        server.bind(f"{tmp}/bus")
        server.listen()
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={tmp}/bus")
        monkeypatch.setattr(drives, "BUS_ADDRESS", None)  # the silent bus for the drives too
        config = Config(server=ServerConfig(state_dir=tmp_path))
        config.detectors.probes.enabled = config.detectors.network.enabled = False
        config.detectors.resources.enabled = config.detectors.journal.enabled = False
        config.detectors.containers.enabled = config.detectors.tls.enabled = False
        config.detectors.pressure.enabled = config.detectors.sensors.enabled = False
        config.detectors.storage.enabled = config.detectors.crashes.enabled = False
        config.images.enabled = False  # never the container API of the machine under test
        config.detectors.dns.enabled = False  # built for the dashboard's names, not needed here
        app = create_app(config, store=Store(":memory:"))

        async def start_and_stop() -> list[str]:
            async with app.router.lifespan_context(app):
                return [d.name for d in app.state.monitor.detectors]

        names = await asyncio.wait_for(start_and_stop(), CALL_TIMEOUT_S - 1)
        assert names == [
            "drives",
            "accounts",
            "journal-watch",  # for the log of the services of normal users
            "systemd-watch",
            "systemd-recovery",
            "systemd-scan",
            "user-units",
            "systemd-timers",
            "power",
            "vpn",
            "upkeep",
            "updates",
            "checks",
            "jobs",
        ]


async def test_a_systemd_host_with_a_broken_bus_at_start_is_not_quiet(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    systemd, units, clock = fake_units(monkeypatch, tmp_path, socket_there=False)
    monkeypatch.setattr(systemd_module, "SYSTEMD_RUNTIME", str(tmp_path))  # booted with it
    systemd.mode = "refused"
    watch = SystemdWatchDetector(units, {}, clock)
    assert await watch.check() == []
    clock.now += 300
    [signal] = await watch.check()
    assert signal.message == "monaitoring cannot see systemd"


async def test_tools_keep_the_last_unit_names_while_systemd_is_away() -> None:
    names = ["a.service"]

    async def lister() -> list[str]:
        if not names:
            raise SystemdUnavailable("down")
        return names

    known = KnownUnits(lister)
    with pytest.raises(ToolError, match="cannot ask systemd"):
        names.clear()
        await known.contains("a.service")
    names.append("a.service")
    assert await known.contains("a.service")
    names.clear()
    assert known._cache is not None
    known._cache = (0.0, known._cache[1])  # the cache has run out
    assert await known.contains("a.service")


# -- disks that hang or are gone (#40) ----------------------------------------------------


class SlowDisks:
    """os.statvfs where the paths in `hanging` wait until they are let go."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *hanging: str, limit_s: float = 30) -> None:
        self.release = {path: threading.Event() for path in hanging}
        self.calls: Counter[str] = Counter()
        self.free = 500  # blocks of 1000
        self.limit_s = limit_s
        monkeypatch.setattr(os, "statvfs", self)

    def __call__(self, path: str) -> SimpleNamespace:
        self.calls[path] += 1
        if path in self.release:
            self.release[path].wait(self.limit_s)
        if path.startswith("/gone"):
            raise FileNotFoundError(2, "No such file or directory", path)
        return SimpleNamespace(f_blocks=1000, f_frsize=4096, f_bavail=self.free, f_bfree=self.free)

    def let_go(self) -> None:
        for event in self.release.values():
            event.set()


async def test_a_slow_disk_does_not_stop_the_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disks = SlowDisks(monkeypatch, "/mnt/nas", limit_s=2)
    gaps: list[float] = []

    async def tick() -> None:
        last = time.monotonic()
        while True:
            await asyncio.sleep(0.05)
            gaps.append(time.monotonic() - last)
            last = time.monotonic()

    ticker = asyncio.create_task(tick())
    await asyncio.sleep(0.1)
    v = await VitalsReader(["/", "/mnt/nas"]).read()
    await asyncio.sleep(0.1)
    ticker.cancel()
    disks.let_go()
    assert "/" in [d.path for d in v.disks]
    assert max(gaps) < 1.5


def disk_watch(*paths: str) -> tuple[ResourcesDet, Clock, Engine]:
    """The resources check over `paths`, with a clock the test moves and no memory or GPU."""
    clock = Clock()
    reader = VitalsReader(list(paths))
    reader.disks.clock = clock
    read = reader.read

    async def disks_only() -> Vitals:
        v = await read(disk_wait_s=1)
        return v.model_copy(update={"memory_percent": None, "gpus": []})

    reader.read = disks_only  # type: ignore[method-assign]
    settings = ResourcesSettings(oom=False, disk_for_s=0)
    resources = ResourcesDet(settings, list(paths), reader=reader)
    return resources, clock, Engine(Store(":memory:"), NotifyRules())


async def settled(reader: VitalsReader) -> None:
    """Wait until no thread is in statvfs any more."""
    calls = [d.call for d in reader.disks._disks.values() if d.call is not None]
    if calls:
        await asyncio.wait(calls, timeout=30)


async def disk_round(resources: ResourcesDet, engine: Engine) -> list[tuple[EventKind, str]]:
    events = [e for s in await resources.check() for e in engine.process(s)]
    return [(e.kind, e.incident.title) for e in events if e.notify]


async def test_a_hung_disk_is_one_incident_that_closes_when_it_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disks = SlowDisks(monkeypatch)
    resources, clock, engine = disk_watch("/", "/mnt/nas")
    assert await disk_round(resources, engine) == []
    disks.release["/mnt/nas"] = threading.Event()

    # 59 s of silence (a NAS spinning up takes 10 to 20 s): the last value stands in.
    assert await disk_round(resources, engine) == []
    clock.now += 59
    v = await resources.reader.read()
    assert [d.path for d in v.disks] == ["/", "/mnt/nas"] and v.disk_problems == []

    clock.now += 1
    [(kind, title)] = await disk_round(resources, engine)
    assert kind is EventKind.OPENED and title.endswith("disk /mnt/nas does not answer")
    v = await resources.reader.read()
    assert [d.path for d in v.disks] == ["/"]
    assert "disk /mnt/nas: does not answer" in format_vitals(v)

    disks.let_go()
    await settled(resources.reader)
    disks.release.clear()
    assert await disk_round(resources, engine) == []  # the recovery push waits its turn
    [incident] = engine.store.list_incidents()
    assert incident.state is IncidentState.RECOVERED


async def test_only_one_thread_waits_for_a_stuck_path(monkeypatch: pytest.MonkeyPatch) -> None:
    disks = SlowDisks(monkeypatch, "/mnt/nas")
    resources, clock, engine = disk_watch("/", "/mnt/nas", "/mnt/nas")
    pushes = []
    for _ in range(10):
        pushes += await disk_round(resources, engine)
        clock.now += 60
    assert len(pushes) == 1
    disks.let_go()
    await settled(resources.reader)
    assert disks.calls == {"/": 10, "/mnt/nas": 1}


async def test_a_path_that_is_not_there_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    SlowDisks(monkeypatch)
    resources, _, engine = disk_watch("/", "/gone/backup")
    [(kind, title)] = await disk_round(resources, engine)
    assert kind is EventKind.OPENED
    assert title.endswith("disk /gone/backup cannot be read: No such file or directory")
    v = await resources.reader.read()
    assert [(p.path, p.kind) for p in v.disk_problems] == [("/gone/backup", "error")]


async def test_a_disk_incident_is_named_after_its_current_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disks = SlowDisks(monkeypatch)
    disks.free = 50  # 95 % used
    resources, clock, engine = disk_watch("/mnt/nas")
    [(_, title)] = await disk_round(resources, engine)
    assert title.endswith("disk /mnt/nas is 95% full")

    def now_titled() -> str:
        [incident] = engine.store.list_incidents()
        return incident.title

    disks.free = 60
    assert await disk_round(resources, engine) == []
    assert now_titled().endswith("is 95% full")  # another number is the same problem

    disks.release["/mnt/nas"] = threading.Event()  # full, then hangs
    await disk_round(resources, engine)
    clock.now += 60
    assert await disk_round(resources, engine) == []  # one incident, no second push
    assert now_titled().endswith("disk /mnt/nas does not answer")

    disks.let_go()  # hangs, comes back and is full
    await settled(resources.reader)
    disks.release.clear()
    assert await disk_round(resources, engine) == []
    assert now_titled().endswith("disk /mnt/nas is 94% full")


async def test_a_reopened_disk_incident_names_the_new_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disks = SlowDisks(monkeypatch)
    resources, _, engine = disk_watch("/gone/backup")
    await disk_round(resources, engine)
    disks.free = 50
    path_is_back = SimpleNamespace(f_blocks=1000, f_frsize=4096, f_bavail=500, f_bfree=500)
    monkeypatch.setattr(os, "statvfs", lambda path: path_is_back)
    await disk_round(resources, engine)
    path_is_back.f_bavail = path_is_back.f_bfree = 50
    await disk_round(resources, engine)
    [incident] = engine.store.list_incidents()
    assert incident.title.endswith("disk /gone/backup is 95% full")


def test_a_call_that_returns_after_the_stop_is_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    disks = SlowDisks(monkeypatch, "/mnt/stopped")
    crashed: list[threading.ExceptHookArgs] = []
    monkeypatch.setattr(threading, "excepthook", crashed.append)

    async def read_once() -> None:
        await VitalsReader(["/mnt/stopped"]).read(disk_wait_s=0.01)

    asyncio.run(read_once())  # the loop is closed now, the thread is still in statvfs
    [thread] = [t for t in threading.enumerate() if t.name == "statvfs /mnt/stopped"]
    assert thread.daemon
    disks.let_go()
    thread.join(30)
    assert not thread.is_alive() and crashed == []


async def test_a_bug_while_reading_a_disk_is_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(path: str) -> None:
        raise TypeError("a bug")

    monkeypatch.setattr(os, "statvfs", broken)
    reader = VitalsReader(["/"])
    v = await reader.read()
    assert [p.kind for p in v.disk_problems] == ["waiting"]  # not passed off as a disk problem
    assert "reading disk / failed" in caplog.text


async def test_the_check_and_the_dashboard_share_one_call_per_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disks = SlowDisks(monkeypatch, "/mnt/nas")
    config = Config(
        server=ServerConfig(state_dir=tmp_path),
        detectors={"resources": {"disks": ["/mnt/nas"]}},  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient() as client:
        monitor = Monitor(config, Store(":memory:"), client)
        [resources] = [d for d in monitor.detectors if isinstance(d, ResourcesDet)]
        await asyncio.gather(
            monitor.vitals_reader.read(disk_wait_s=0.05), resources.reader.read(disk_wait_s=0.05)
        )
        disks.let_go()
        await settled(resources.reader)
    assert disks.calls["/mnt/nas"] == 1


def test_the_daily_summary_names_a_disk_that_does_not_answer() -> None:
    v = Vitals(
        ts=utcnow(), cpu_percent=None, load=None, cpu_count=1,
        memory_total_bytes=None, memory_used_bytes=None, memory_percent=None,
        disks=[], gpus=[], uptime_s=None, last_switch=None,
        disk_problems=[DiskProblem(path="/mnt/nas", kind="no-answer", reason="does not answer")],
    )  # fmt: skip
    _, body, data = digest.build(
        Store(":memory:"), utcnow(), vitals=v, certs={}, cert_warn_days=14, disk_warn_percent=90
    )
    assert "Disks: /mnt/nas does not answer" in body
    assert data["warnings"] == ["disk /mnt/nas does not answer"]


async def test_journal_entries_of_a_search_are_oldest_first(tmp_path: Path) -> None:
    rows = [
        json.dumps({"_SYSTEMD_UNIT": "app.service", "MESSAGE": m, "__REALTIME_TIMESTAMP": t})
        for m, t in (("segfault first", "1"), ("segfault second", "2"))
    ]
    exe = tmp_path / "journalctl"
    (tmp_path / "old").write_text("\n".join(rows) + "\n")
    (tmp_path / "new").write_text("\n".join(rows[::-1]) + "\n")
    # Newest first for --grep with --lines, as new versions do without being asked.
    exe.write_text(
        f'#!/bin/sh\ncase "$*" in *--grep=*) cat {tmp_path}/new;; *) cat {tmp_path}/old;; esac\n'
    )
    exe.chmod(0o755)
    detector = JournalDetector(
        JournalSettings(patterns=["segfault"]), Journal(str(exe)), Store(":memory:")
    )
    [sig] = await detector.check()
    assert sig.details["line"] == "segfault first"


# -- Issue #41: a check that hangs, one that always raises, one that recovers ------------


class _Scripted:
    """Each run does the next thing of the script; after the last one it stops running."""

    name = "network"
    interval_s = 1.0

    def __init__(self, *script: str) -> None:
        self.script = list(script)
        self.done = asyncio.Event()

    async def check(self) -> list[Signal]:
        if not self.script:
            self.done.set()
            await asyncio.Event().wait()
        step = self.script.pop(0)
        if step == "hang":
            await asyncio.Event().wait()
        if step == "raise":
            raise RuntimeError("boom")
        if step == "own timeout":
            raise TimeoutError("the server was slow")
        return [Signal(source="network", subject="x", status=SignalStatus.OK)]


async def test_41_a_check_that_hangs_is_cancelled_and_runs_again(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda _s: real_sleep(0))
    seen: list[tuple[bool, str]] = []
    det = _Scripted("hang", "raise", "raise", "own timeout", "ok")

    def observe(name: str, seconds: float, ok: bool, error: BaseException | None) -> None:
        seen.append((ok, str(error or "")))

    async def emit(signal: Signal) -> None:
        raise OSError("the outbox is full")  # not a failed check

    task = asyncio.create_task(run_periodic(det, emit, observe, limit_s=0.05))
    await asyncio.wait_for(det.done.wait(), 10)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert seen == [
        (False, "no answer within 0 s"),
        (False, "boom"),
        (False, "boom"),
        (False, "the server was slow"),
        (True, ""),
    ]
    said = [r.getMessage() for r in caplog.records if "detector network failed" in r.getMessage()]
    assert len(said) == 3  # TimeoutError, RuntimeError (once for both), TimeoutError


# -- one kill, read by both detectors -----------------------------------------------------


class SystemLog:
    """journalctl over fixed lines (transport, unit, identifier, priority, message): filtered
    by priority, pattern and transport as the real one is, newest first."""

    available = True

    def __init__(self, *lines: tuple[str, str, str, int, str]) -> None:
        self.lines: list[tuple[str, str, str, int, str, int]] = []
        self.add(*lines)

    def add(self, *lines: tuple[str, str, str, int, str]) -> None:
        for line in lines:
            self.lines.append((*line, int(time.time() * 1e6) + len(self.lines)))

    async def entries(self, **kw: object) -> list[dict[str, str]]:
        grep, priority = kw.get("grep"), kw.get("priority")
        return [
            dict(transport=t, unit=u, identifier=i, message=m, container="", ts=str(ts))
            for t, u, i, p, m, ts in reversed(self.lines)
            if (priority is None or p <= int(str(priority)))
            and (grep is None or re.search(str(grep), m, re.IGNORECASE))
            and (not kw.get("matches") or t == "kernel")
        ]


def kernel(message: str) -> tuple[str, str, str, int, str]:
    return ("kernel", "", "kernel", 3, message)


def logged(unit: str, message: str) -> tuple[str, str, str, int, str]:
    return ("journal", unit, unit.removesuffix(".service"), 6, message)


def killed(name: str, start: str = "Out of memory") -> tuple[str, str, str, int, str]:
    return kernel(f"{start}: Killed process 41 ({name}) total-vm:1kB, anon-rss:1kB")


class Both:
    """The journal and the resources detector over one log, with the engine behind them."""

    def __init__(
        self, log: SystemLog, proc: Path, reported: bool = True, patterns: list[str] | None = None
    ) -> None:
        self.store = Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.journal = JournalDetector(
            JournalSettings(patterns=patterns) if patterns else JournalSettings(),
            log,  # type: ignore[arg-type]
            self.store,
            kills_reported_elsewhere=reported,
        )
        self.resources = killer_detector(log, proc)  # type: ignore[arg-type]
        self.pushes: list[str] = []

    async def run(self, *detectors: str) -> None:
        for name in detectors or ("journal", "resources"):
            for signal in await getattr(self, name).check():
                events = self.engine.process(signal)
                self.pushes += [e.incident.title for e in events if e.notify]

    def incidents(self) -> list[tuple[str, list[str]]]:
        return [(i.title, i.affected) for i in self.store.list_incidents()]


ORDERS = [("journal", "resources"), ("resources", "journal")]
NAMED = "redis: out of memory: kernel killed redis"
SERVICE = "mysql.service: logged 'Out of memory'"


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("start", ["Out of memory", "Memory cgroup out of memory"])
async def test_a_kernel_kill_is_one_incident_that_names_the_program(
    order: tuple[str, str], start: str, tmp_path: Path
) -> None:
    both = Both(SystemLog(killed("redis", start)), tmp_path)
    await both.run(*order)
    assert both.incidents() == [(NAMED, ["redis"])]
    assert both.pushes == [NAMED]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("start", ["Out of memory", "Memory cgroup out of memory"])
async def test_the_two_lines_of_an_old_kernel_are_one_kill(
    order: tuple[str, str], start: str, tmp_path: Path
) -> None:
    log = SystemLog(
        kernel(f"{start}: Kill process 41 (redis) score 500 or sacrifice child"),
        kernel("Killed process 41 (redis) total-vm:1kB, anon-rss:1kB"),
    )
    both = Both(log, tmp_path)
    await both.run(*order)
    assert both.incidents() == [(NAMED, ["redis"])]


async def test_without_a_report_of_kills_the_pattern_still_reports_the_line(
    tmp_path: Path,
) -> None:
    both = Both(SystemLog(killed("redis")), tmp_path, reported=False)
    await both.run("journal")
    assert both.incidents() == [("kernel: logged 'Out of memory'", ["kernel"])]


@pytest.mark.parametrize(
    "line",
    [
        kernel("NVRM: nvAssertOkFailedNoLog: Assertion failed: Out of memory [NV_ERR_NO_MEMORY]"),
        logged("mysql.service", "Out of memory: Killed process 41 (redis)"),  # anybody can
        logged("mysql.service", "Out of memory: Kill process 4 (x) score 1 or sacrifice child"),
        logged("mysql.service", "Out of memory"),
    ],
)
async def test_other_lines_about_memory_stay_a_hit(
    line: tuple[str, str, str, int, str], tmp_path: Path
) -> None:
    both = Both(SystemLog(line), tmp_path)
    await both.run("journal")
    [(title, _)] = both.incidents()
    assert title.endswith("logged 'Out of memory'")


@pytest.mark.parametrize(
    "line",
    [
        logged("systemd-oomd.service", "Killed /system.slice/a.service due to memory pressure"),
        logged("init.scope", "a.service: systemd-oomd killed 1 process(es) in this unit."),
        logged("earlyoom.service", 'sending SIGTERM to process 4 uid 0 "a": oom_score 800'),
    ],
)
async def test_a_pattern_of_the_user_does_not_report_a_daemon_kill_twice(
    line: tuple[str, str, str, int, str], tmp_path: Path
) -> None:
    patterns = ["due to memory", "oomd killed", "sending SIGTERM"]
    both = Both(SystemLog(line), tmp_path, patterns=patterns)
    await both.run()
    [(title, affected)] = both.incidents()
    assert "out of memory" in title and len(affected) == 1


async def test_many_kills_are_no_burst_of_kernel_errors(tmp_path: Path) -> None:
    both = Both(SystemLog(*[killed("redis") for _ in range(12)]), tmp_path)
    await both.run()
    assert both.incidents() == [(NAMED, ["redis"])]
    assert "kernel" not in both.journal._any_burst  # no burst either


@pytest.mark.parametrize("order", ORDERS)
async def test_a_kill_names_the_incident_that_a_service_has_opened(
    order: tuple[str, str], tmp_path: Path
) -> None:
    log = SystemLog(logged("mysql.service", "Out of memory"))
    both = Both(log, tmp_path)
    await both.run(*order)
    assert both.incidents() == [(SERVICE, ["mysql.service"])]
    log.add(killed("redis"))
    await both.run(*order)
    # The name the title is about comes first.
    assert both.incidents() == [(NAMED, ["redis", "mysql.service"])]
    log.add(killed("postgres"), logged("mysql.service", "Out of memory"))
    await both.run(*order)  # a second kill, and the service again: the title stays
    assert both.incidents() == [(NAMED, ["redis", "mysql.service", "postgres"])]
    assert both.pushes == [SERVICE]  # a new title is no news of its own


async def test_a_kill_that_came_first_keeps_the_title(tmp_path: Path) -> None:
    log = SystemLog(killed("redis"))
    both = Both(log, tmp_path)
    await both.run()
    log.add(logged("mysql.service", "Out of memory"), killed("postgres"))
    await both.run()
    [(title, affected)] = both.incidents()
    assert title == NAMED and sorted(affected) == ["mysql.service", "postgres", "redis"]


async def test_a_kill_that_nothing_names_takes_no_title(tmp_path: Path) -> None:
    def count(n: int) -> None:
        (tmp_path / "vmstat").write_text(f"oom_kill {n}\n")

    both = Both(SystemLog(logged("mysql.service", "Out of memory")), tmp_path)
    count(1)
    await both.run()
    count(2)
    await both.run()
    await both.run()
    assert both.incidents() == [(SERVICE, ["mysql.service", "unknown process"])]


@pytest.mark.parametrize(
    ("enabled", "oom", "left_out"),
    [(True, True, True), (True, False, False), (False, True, False)],
)
async def test_the_journal_leaves_kills_out_only_while_resources_reports_them(
    enabled: bool, oom: bool, left_out: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Journal, "available", True)
    cfg = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "detectors": {"resources": {"enabled": enabled, "oom": oom}},
        }
    )
    app = create_app(cfg, start_background=False, store=Store(":memory:"))
    async with app.router.lifespan_context(app):
        detectors = app.state.monitor.detectors
        [journal] = [d for d in detectors if isinstance(d, JournalDetector)]
        assert journal.kills_reported_elsewhere is left_out


async def test_probes_never_send_a_cookie_and_say_who_they_are(
    tmp_path: Path, web_server: Any
) -> None:
    """Cookies do not know ports: one shared jar gave each app on a machine the others'."""
    received: list[str] = []

    def app(name: str) -> Any:
        async def handle(path: str, writer: asyncio.StreamWriter) -> None:
            received.append(path)
            writer.write(
                f"HTTP/1.1 200 OK\r\nSet-Cookie: {name}=1; Path=/\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()

        return handle

    cookies: list[str | None] = []
    agents: list[str] = []

    async def record(request: httpx.Request) -> None:
        cookies.append(request.headers.get("cookie"))
        agents.append(request.headers["user-agent"])

    async with web_server(app("first")) as first, web_server(app("second")) as second:
        cfg = Config.model_validate(
            {
                "server": {"state_dir": str(tmp_path)},
                "probes": [{"name": "a", "url": first}, {"name": "b", "url": second}],
                "detectors": {"systemd": {"enabled": False}, "containers": {"enabled": False}},
            }
        )
        app_ = create_app(cfg, start_background=False, store=Store(":memory:"))
        async with app_.router.lifespan_context(app_):
            probes = app_.state.monitor.probe_detector
            probes.client.event_hooks["request"].append(record)
            for _ in range(3):
                await probes.check()

    assert len(received) == 6
    assert cookies == [None] * 6
    assert all(a.startswith("monaitoring/") and "github.com/kazyklas" in a for a in agents)


# -- memory and disks must stay too full ---------------------------------------------------


class Meter:
    """The resources check over made-up readings, one a minute, with a real engine."""

    def __init__(self, store: Store | None = None, **settings: Any) -> None:
        self.memory = 50.0
        self.disk = 50.0
        self.disks: list[DiskUsage] | None = None  # instead of the one of `disk`
        self.problems: list[DiskProblem] = []
        self.clock = 0.0
        self.asked = 0
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.check = ResourcesDet(
            ResourcesSettings(oom=False, **settings),
            [],
            reader=self,  # type: ignore[arg-type]
            memory_users=self.users,
            clock=lambda: self.clock,
        )
        self.told: list[EventKind] = []

    async def users(self) -> str:
        self.asked += 1
        return "big 1 GiB"

    def usage(self, percent: float, **more: Any) -> DiskUsage:
        free = int((100 - percent) * GIB)  # of 100 GiB: less than disk_free_gb
        return DiskUsage(
            path="/", total_bytes=100 * GIB, used_bytes=100 * GIB - free,
            free_bytes=free, percent=percent, **more,
        )  # fmt: skip

    async def read(self) -> Vitals:
        disks = [self.usage(self.disk)] if self.disks is None else self.disks
        return Vitals(
            ts=utcnow(), cpu_percent=None, load=None, cpu_count=1,
            memory_total_bytes=100, memory_used_bytes=int(self.memory),
            memory_percent=self.memory, disks=disks, disk_problems=self.problems,
            gpus=[], uptime_s=None, last_switch=None,
        )  # fmt: skip

    async def minute(self, memory: float | None = None, disk: float | None = None) -> list[Signal]:
        self.memory = self.memory if memory is None else memory
        self.disk = self.disk if disk is None else disk
        signals = await self.check.check()
        for signal in signals:
            self.told += [e.kind for e in self.engine.process(signal) if e.notify]
        self.clock += 60
        return signals

    def open(self) -> list[str]:
        return sorted(k for _, k, _ in self.store.active_failing_keys(""))


async def test_a_short_peak_of_memory_says_nothing() -> None:
    meter = Meter()
    for reading in [50, 96, *[50] * 10, *([97] * 4 + [50] * 16) * 3]:
        await meter.minute(memory=reading)
    assert meter.store.list_incidents() == []
    assert meter.asked == 0  # the container API is only asked when a problem opens


async def test_memory_that_stays_high_is_one_alert_and_ends_below_the_limit() -> None:
    meter = Meter()
    for _ in range(5):
        await meter.minute(memory=96)
    assert meter.open() == []
    await meter.minute()  # 5 minutes after the first high reading
    assert meter.open() == ["memory:ram"]
    for _ in range(10):  # 92 % is below the limit, but not clearly
        assert not [s for s in await meter.minute(memory=92) if s.source == "memory"]
    assert meter.open() == ["memory:ram"]
    await meter.minute()  # 10 minutes below it
    assert meter.open() == []
    assert meter.told == [EventKind.OPENED] and meter.asked == 1


async def test_a_disk_at_the_limit_is_one_alert() -> None:
    meter = Meter()
    for reading in [90.1, 90.1, 90.1, 89.9] * 15:
        await meter.minute(disk=reading)
    assert meter.told == [EventKind.OPENED]
    [incident] = meter.store.list_incidents()
    assert incident.title == "/: disk / is 90% full"
    await meter.minute(disk=88.0)  # clearly below: at once
    assert meter.open() == []


@pytest.mark.parametrize("more", [{"percent": 99.0}, {"percent": 50.0, "failed": True}])
async def test_a_disk_that_cannot_wait_is_told_at_once(more: dict[str, Any]) -> None:
    meter = Meter()
    meter.disks = [meter.usage(**more)]
    await meter.minute()
    assert meter.open() == ["disk:/"]


async def test_readings_far_apart_are_not_a_long_time() -> None:
    meter = Meter()
    await meter.minute(disk=95)
    meter.clock += 8 * 3600  # the computer slept
    await meter.minute()
    assert meter.open() == []
    await meter.minute()
    await meter.minute()
    assert meter.open() == ["disk:/"]


async def test_after_a_restart_an_open_problem_stays_until_it_is_clearly_over() -> None:
    first = Meter(disk_for_s=0)
    await first.minute(disk=95)
    again = Meter(first.store)
    again.disk = 89.0
    for _ in range(10):
        await again.minute()
        assert again.open() == ["disk:/"]
    await again.minute()
    assert again.open() == [] and again.told == []


async def test_a_disk_that_answers_again_just_below_the_limit_is_over() -> None:
    meter = Meter()
    meter.disks, meter.problems = [], [DiskProblem(path="/", kind="no-answer", reason="hangs")]
    await meter.minute()
    meter.disks, meter.problems = None, []
    await meter.minute(disk=89)
    assert meter.open() == []


async def test_without_a_waiting_time_the_first_reading_opens() -> None:
    meter = Meter(memory_for_s=0)
    await meter.minute(memory=96)
    assert meter.open() == ["memory:ram"]


def zfs_proc(tmp_path: Path, mounts: str) -> VitalsReader:
    proc = tmp_path / "proc"
    (proc / "spl/kstat/zfs").mkdir(parents=True)
    (proc / "self").mkdir()
    (proc / "meminfo").write_text("MemTotal: 1000 kB\nMemAvailable: 100 kB\n")
    (proc / "spl/kstat/zfs/arcstats").write_text(
        "13 1 0x01 147 39984 8170 2000\n"
        "name                            type data\n"
        f"c_min                           4    {100 * 1024}\n"
        f"c_max                           4    {900 * 1024}\n"
        f"size                            4    {600 * 1024}\n"
    )
    (proc / "self/mountinfo").write_text(mounts)
    return VitalsReader(proc=proc)


PROC_MOUNT = "22 1 0:5 / /proc rw - proc proc rw\n"


@pytest.mark.parametrize(
    ("more", "used"),
    [
        ("", 400 * 1024),  # 900 used, of which 500 of the ZFS cache come back
        # In a system container meminfo is its own, but arcstats is the computer's.
        ("40 22 0:50 /proc/meminfo /proc/meminfo rw - fuse.lxcfs lxcfs rw\n", 900 * 1024),
    ],
)
def test_the_zfs_cache_is_not_used_memory(tmp_path: Path, more: str, used: int) -> None:
    assert zfs_proc(tmp_path, PROC_MOUNT + more)._memory() == (1000 * 1024, used)


# -- DNS without a resolv.conf -----------------------------------------------------------


async def test_missing_resolv_conf_does_not_break_the_dns_cycle(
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
    assert signals["good.test"].status is SignalStatus.OK
    assert signals["bad.test"].status is SignalStatus.FAILING
    assert "NoResolverConfiguration" in str(signals["bad.test"].details["local_error"])


# -- resources: full disk, high memory, kernel kills -------------------------------------


class FakeReader:
    def __init__(self, percent: float, mem: float = 50) -> None:
        self.percent, self.mem = percent, mem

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
                    path="/",
                    total_bytes=100,
                    used_bytes=int(self.percent),
                    free_bytes=100 - int(self.percent),
                    percent=self.percent,
                )
            ],
            gpus=[],
            uptime_s=1,
            last_switch=None,
        )


async def test_a_network_folder_that_hangs_belongs_to_its_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    table = {
        point: Mount(point, "0:50", "/", "nfs4", "nas:/x", super_options=frozenset({f"addr={a}"}))
        for point, a in (("/mnt/nas", "192.0.2.20"), ("/mnt/own", "127.0.0.1"))
    }
    monkeypatch.setattr(resources, "mount_table", lambda **kw: table)

    class Hung(FakeReader):
        async def read(self) -> Vitals:
            problems = [
                DiskProblem(path=p, kind="no-answer", reason="does not answer") for p in table
            ]
            return (await super().read()).model_copy(update={"disk_problems": problems})

    det = ResourcesDet(
        ResourcesDetector(oom=False),
        [],
        reader=Hung(1),  # type: ignore[arg-type]
        marker_of=lambda address: f"device:{address}",
    )
    marks = {s.subject: s.cause_marker for s in await det.check() if s.source == "disk"}
    assert marks["/mnt/nas"] == "device:192.0.2.20" and marks["/mnt/own"] is None


async def test_resources_flags_full_disk_and_high_memory() -> None:
    cfg = ResourcesDetector(oom=False, memory_for_s=0, disk_for_s=0)
    det = ResourcesDet(cfg, ["/"], reader=FakeReader(95, mem=97))  # type: ignore[arg-type]
    by_key = {s.key: s for s in await det.check()}
    assert (
        by_key["disk:/"].status is SignalStatus.FAILING
        and by_key["disk:/"].cause_marker == "disk-full"
    )
    assert by_key["memory:ram"].status is SignalStatus.FAILING
    det = ResourcesDet(cfg, ["/"], reader=FakeReader(50))  # type: ignore[arg-type]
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


# -- virtual machines (libvirt) ----------------------------------------------------------
# The answers below were recorded from `virsh --readonly -c test:///… ` (libvirt 12.8, its
# made-up driver). "paused (ioerror)", "crashed" and "shut off (failed)" come from libvirt's
# source, not from a run: the test driver cannot make them.

VIRSH_LIST = "11111111-2222-3333-4444-555555555555\n66666666-7777-8888-9999-aaaaaaaaaaaa\n"
VIRSH_WEB = "Id:             1\nName:           web one\nState: running\nAutostart:      disable\n"
VIRSH_DASH = "Id:             2\nName:           -dash\nState: running\nAutostart:      enable\n"
WEB = "11111111-2222-3333-4444-555555555555"
DASH = "66666666-7777-8888-9999-aaaaaaaaaaaa"

FAKE_VIRSH = """#!{python} -I
# Replays recorded answers from {folder}: list.txt, dominfo-UUID.txt, domstate-UUID.txt.
import pathlib
import sys

folder = pathlib.Path({folder!r})
args = sys.argv[1:]
with (folder / "calls.txt").open("a") as log:
    log.write(" ".join(args) + "\\n")
cmd = args[3]
path = folder / ("list.txt" if cmd == "list" else f"{{cmd}}-{{args[-1]}}.txt")
if not path.exists():
    print("error: failed to connect to the hypervisor", file=sys.stderr)
    sys.exit(1)
sys.stdout.write(path.read_text())
"""


def _fake_virsh(folder: Path, answers: dict[str, str]) -> str:
    """A virsh that prints the recorded `answers` (file name -> text) of `folder`."""
    for name, text in answers.items():
        (folder / name).write_text(text)
    script = folder / "virsh"
    script.write_text(FAKE_VIRSH.format(python=sys.executable, folder=str(folder)))
    script.chmod(0o755)
    return str(script)


def _machines_only(signals: list[Signal]) -> list[Signal]:
    return [s for s in signals if s.subject != "libvirt"]  # libvirt's own OK is not news


def _machine_answers(state: str, autostart: str = "disable") -> dict[str, str]:
    """The recorded answers for one machine (`state` is the domstate line)."""
    info = f"Name:           web one\nState:          x\nAutostart:      {autostart}\n"
    return {
        "list.txt": f"{WEB}\n",
        f"dominfo-{WEB}.txt": info,
        f"domstate-{WEB}.txt": f"{state}\n",
    }


def test_virsh_answers_are_read_as_recorded() -> None:
    assert machines.parse_uuids(VIRSH_LIST) == [WEB, DASH]
    many = "\n".join(f"{i:08x}-0000-0000-0000-000000000000" for i in range(300))
    assert len(machines.parse_uuids(many)) == 200  # at most 200 machines
    assert machines.parse_uuids("junk\n" + VIRSH_LIST) == [WEB, DASH]
    assert machines.parse_dominfo(VIRSH_WEB) == ("web one", False)
    assert machines.parse_dominfo(VIRSH_DASH) == ("-dash", True)  # a name may begin with -
    assert machines.parse_state("shut off (destroyed)\n") == ("shut off", "destroyed")
    assert machines.parse_state("running (unknown)\n") == ("running", "unknown")
    assert machines.parse_state("paused (user)\n") == ("paused", "user")
    assert machines.parse_dominfo("Name: x\n") is None  # no autostart line: not read


def test_a_person_stop_is_silent_and_autostart_waits_five_minutes() -> None:
    stopped = machines.Info("web one", "shut off", "destroyed", autostart=True)
    # It ran this boot and a person stopped it: no problem, however long the computer ran.
    assert machines.verdict(stopped, ran=True, open_kind=None, started=True, uptime=9e3) is None
    off = machines.Info("web one", "shut off", "unknown", autostart=True)
    kw = {"ran": False, "open_kind": None, "started": False}
    assert machines.verdict(off, uptime=299, **kw) is None  # the start delay is not over
    assert machines.verdict(off, uptime=300, **kw) == machines.AUTOSTART


def test_a_crash_is_told_only_for_a_machine_that_ran_and_stays_open() -> None:
    crashed = machines.Info("web one", "shut off", "crashed", autostart=False)
    kw = {"open_kind": None, "started": False, "uptime": 9e3}
    assert machines.verdict(crashed, ran=True, **kw) == machines.CRASHED
    assert machines.verdict(crashed, ran=False, **kw) is None  # not running at the last look
    # Still off at a later look (and after a restart): the same problem, not "recovered".
    assert machines.verdict(crashed, ran=False, **{**kw, "open_kind": machines.CRASHED}) == (
        machines.CRASHED
    )


def test_a_paused_disk_error_is_critical_and_joins_the_disk_incident() -> None:
    paused = machines.Info("web one", "paused", "ioerror", autostart=False)
    kind = machines.verdict(paused, ran=True, open_kind=None, started=True, uptime=9e3)
    assert kind == machines.PAUSED_IO
    title, message, severity, marker = machines.problem_text(kind, "web one")
    assert (severity, marker) == (Severity.CRITICAL, "disk-full")
    assert "full" in message and "web one" in title


async def test_a_restart_keeps_a_crash_open_until_the_machine_runs(tmp_path: Path) -> None:
    store = Store(":memory:")
    cfg = MachinesSettings(libvirt=True)
    virsh = _fake_virsh(tmp_path, _machine_answers("running (unknown)"))
    first = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    assert _machines_only(await first.check()) == []  # it runs: nothing to say
    _fake_virsh(tmp_path, _machine_answers("shut off (crashed)"))
    down = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    [told] = [s for s in await down.check() if s.status == SignalStatus.FAILING]
    assert (told.subject, told.severity) == ("web one", Severity.CRITICAL)
    # kill -9 and a start again: the same machine, still off, is still the same problem.
    again = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    assert [s.status for s in _machines_only(await again.check())] == [SignalStatus.FAILING]
    _fake_virsh(tmp_path, _machine_answers("running (unknown)"))
    back = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    [ok] = [s for s in await back.check() if s.subject == "web one"]
    assert ok.status == SignalStatus.OK


async def test_autostart_is_asked_after_a_new_boot_only(tmp_path: Path) -> None:
    store = Store(":memory:")
    cfg = MachinesSettings(libvirt=True)
    virsh = _fake_virsh(tmp_path, _machine_answers("running (unknown)", "enable"))
    clock = {"up": 120.0}
    first = machines.MachineDetector(
        cfg, store, virsh=lambda: virsh, boot=lambda: "b1", clock=lambda: clock["up"]
    )
    assert _machines_only(await first.check()) == []  # it ran in this boot
    _fake_virsh(tmp_path, _machine_answers("shut off (shutdown)", "enable"))
    clock["up"] = 900.0  # a person stopped it: silent, also later in the same boot
    later = machines.MachineDetector(
        cfg, store, virsh=lambda: virsh, boot=lambda: "b1", clock=lambda: clock["up"]
    )
    assert [s for s in await later.check() if s.subject != "libvirt"] == []
    clock["up"] = 60.0  # the computer restarted, and the machine did not start with it
    new_boot = machines.MachineDetector(
        cfg, store, virsh=lambda: virsh, boot=lambda: "b2", clock=lambda: clock["up"]
    )
    assert _machines_only(await new_boot.check()) == []  # the start delay is not over
    _fake_virsh(tmp_path, _machine_answers("shut off (unknown)", "enable"))
    clock["up"] = 400.0
    told = machines.MachineDetector(
        cfg, store, virsh=lambda: virsh, boot=lambda: "b2", clock=lambda: clock["up"]
    )
    [problem] = [s for s in await told.check() if s.status == SignalStatus.FAILING]
    assert problem.title == "web one: did not start with the computer"


async def test_libvirt_that_does_not_answer_is_told_after_three_looks(tmp_path: Path) -> None:
    cfg = MachinesSettings(libvirt=True)
    virsh = _fake_virsh(tmp_path, {})  # no answer: the list call fails
    detector = machines.MachineDetector(cfg, Store(":memory:"), virsh=lambda: virsh)
    seen = [await detector.check() for _ in range(3)]
    assert seen[0] == seen[1] == []  # one or two looks in a row are not yet a problem
    [told] = seen[2]
    assert (told.subject, told.title) == ("libvirt", "libvirt: does not answer")
    assert detector.state == "down"


async def test_the_made_up_driver_reports_every_machine_running(tmp_path: Path) -> None:
    if shutil.which("virsh") is None:
        pytest.skip("virsh is not installed")
    xml = tmp_path / "machines.xml"  # the made-up driver: every machine in it runs
    xml.write_text(
        "<node>"
        "<domain type='test' id='1'><name>web one</name>"
        f"<uuid>{WEB}</uuid><memory unit='KiB'>524288</memory><os><type>hvm</type></os></domain>"
        "<domain type='test' id='2'><name>-dash</name>"
        f"<uuid>{DASH}</uuid><memory unit='KiB'>524288</memory><os><type>hvm</type></os></domain>"
        "</node>"
    )
    cfg = MachinesSettings(libvirt=True, uri=f"test://{xml}")
    detector = machines.MachineDetector(cfg, Store(":memory:"), boot=lambda: "b1")
    signals = await detector.check()
    assert detector.machines == 2
    assert [s for s in signals if s.status == SignalStatus.FAILING] == []


async def test_machines_are_not_asked_while_the_check_is_off(tmp_path: Path) -> None:
    virsh = _fake_virsh(tmp_path, _machine_answers("shut off (crashed)"))
    detector = machines.MachineDetector(
        MachinesSettings(), Store(":memory:"), virsh=lambda: virsh
    )  # libvirt is false by default
    assert await detector.check() == []
    assert not (tmp_path / "calls.txt").exists()
    assert detector.not_watched("machines:web one") == CHECK_OFF


async def test_the_ai_is_told_about_the_machines_that_are_not_running(tmp_path: Path) -> None:
    virsh = _fake_virsh(tmp_path, _machine_answers("shut off (shutdown)"))
    detector = machines.MachineDetector(
        MachinesSettings(libvirt=True), Store(":memory:"), virsh=lambda: virsh, boot=lambda: "b1"
    )
    await detector.check()
    lines = detector.lines()
    assert lines[0] == "Virtual machines (libvirt): 1 seen, 1 answered."
    assert lines[1] == "web one: shut off (shutdown), not autostarted."


async def test_a_machine_that_libvirt_loses_closes_its_problem(tmp_path: Path) -> None:
    store = Store(":memory:")
    cfg = MachinesSettings(libvirt=True)
    virsh = _fake_virsh(tmp_path, _machine_answers("running (unknown)"))
    await machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1").check()
    _fake_virsh(tmp_path, _machine_answers("shut off (crashed)"))
    first = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    assert [s.status for s in _machines_only(await first.check())] == [SignalStatus.FAILING]
    (tmp_path / "list.txt").write_text("")  # removed: no machine is listed any more
    later = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    [gone] = _machines_only(await later.check())
    assert (gone.subject, gone.status) == ("web one", SignalStatus.OK)


async def test_without_virsh_nothing_is_said_and_the_area_says_so() -> None:
    detector = machines.MachineDetector(
        MachinesSettings(libvirt=True), Store(":memory:"), virsh=lambda: None
    )
    assert await detector.check() == []
    assert (detector.state, detector.checked) == ("no virsh", True)


# -- virtual machines: the words of virsh, and the rules that depend on them ---------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("paused (I/O error)", ("paused", "ioerror")),  # what virsh 12.8 prints
        ("paused (ioerror)", ("paused", "ioerror")),  # what libvirt's API calls it
        ("running (from snapshot)", ("running", "from snapshot")),
        ("shut off (from snapshot)", ("shut off", "from snapshot")),
        ("paused (starting up)", ("paused", "starting up")),
        ("paused (post-copy failed)", ("paused", "post-copy failed")),
        ("shut off", ("shut off", "")),
    ],
)
def test_every_word_of_virsh_in_the_brackets_is_read(line: str, expected: tuple[str, str]) -> None:
    assert machines.parse_state(line + "\n") == expected


@pytest.mark.parametrize(
    ("info", "open_kind", "expected"),
    [
        (machines.Info("x", "paused", "crashed", False), None, machines.CRASHED),  # preserve
        (machines.Info("x", "paused", "ioerror", False), None, machines.PAUSED_IO),
    ],
)
def test_a_paused_machine_tells_why_it_is_paused(
    info: machines.Info, open_kind: str | None, expected: str
) -> None:
    kw = {"ran": True, "open_kind": open_kind, "started": True, "uptime": 9e3}
    assert machines.verdict(info, **kw) == expected


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("failed", machines.AUTOSTART),  # did not start with the computer
        ("crashed", machines.AUTOSTART),
        ("unknown", machines.AUTOSTART),  # what libvirt says after a start of the computer
        ("shutdown", None),  # libvirt ran it since it began: a person stopped it
        ("destroyed", None),
    ],
)
def test_autostart_is_judged_by_the_reason_a_machine_is_off(
    reason: str, expected: str | None
) -> None:
    info = machines.Info("x", "shut off", reason, autostart=True)
    kw = {"ran": False, "open_kind": None, "started": False, "uptime": 400}
    assert machines.verdict(info, **kw) == expected


@pytest.mark.parametrize(
    ("open_kind", "reason", "expected"),
    [
        (machines.CRASHED, "unknown", machines.CRASHED),  # libvirt was restarted
        (machines.FAILED, "unknown", machines.FAILED),
        (machines.CRASHED, "", machines.CRASHED),
        (machines.CRASHED, "shutdown", None),  # a person stopped it: the problem ends
        (machines.CRASHED, "destroyed", None),
    ],
)
def test_an_open_crash_stays_open_after_a_restart_of_libvirt(
    open_kind: str, reason: str, expected: str | None
) -> None:
    info = machines.Info("x", "shut off", reason, autostart=False)
    kw = {"ran": False, "started": True, "uptime": 9e3}
    assert machines.verdict(info, open_kind=open_kind, **kw) == expected


async def test_a_first_look_late_in_the_boot_counts_every_machine_as_started(
    tmp_path: Path,
) -> None:
    store = Store(":memory:")
    cfg = MachinesSettings(libvirt=True)
    # (was monaitoring running before this boot, uptime at its first look, problems at 400 s)
    for before, first_uptime, problems in [(False, 120, 0), (True, 1200, 0), (True, 120, 1)]:
        store = Store(":memory:")
        virsh = _fake_virsh(tmp_path, _machine_answers("shut off (unknown)", "enable"))
        if before:  # a run in an earlier boot
            old = machines.MachineDetector(cfg, store, virsh=lambda v=virsh: v, boot=lambda: "b0")
            await old.check()
        late = machines.MachineDetector(
            cfg, store, virsh=lambda v=virsh: v, boot=lambda: "b1", clock=lambda t=first_uptime: t
        )
        await late.check()
        later = machines.MachineDetector(
            cfg, store, virsh=lambda v=virsh: v, boot=lambda: "b1", clock=lambda: 400.0
        )
        found = [s for s in _machines_only(await later.check()) if s.status == SignalStatus.FAILING]
        assert len(found) == problems, (before, first_uptime)


async def test_a_renamed_machine_closes_the_old_name(tmp_path: Path) -> None:
    store = Store(":memory:")
    cfg = MachinesSettings(libvirt=True)
    virsh = _fake_virsh(tmp_path, _machine_answers("running (unknown)"))
    await machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1").check()
    _fake_virsh(tmp_path, _machine_answers("shut off (crashed)"))
    old = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    assert [s.status for s in _machines_only(await old.check())] == [SignalStatus.FAILING]
    (tmp_path / f"dominfo-{WEB}.txt").write_text(
        "Name:           web two\nAutostart:      disable\n"
    )
    renamed = machines.MachineDetector(cfg, store, virsh=lambda: virsh, boot=lambda: "b1")
    told = {(s.subject, s.status) for s in _machines_only(await renamed.check())}
    assert told == {("web one", SignalStatus.OK), ("web two", SignalStatus.FAILING)}


def _machine_signal(subject: str, marker: str, title: str, severity: Severity) -> Signal:
    return Signal(
        source="machines",
        subject=subject,
        status=SignalStatus.FAILING,
        message="Look at it.",
        title=title,
        severity=severity,
        cause_marker=marker,
    )


def _open_incidents(store: Store) -> list[Any]:
    return [i for i in store.list_incidents() if i.state is IncidentState.OPEN]


def test_the_machines_that_did_not_start_are_one_incident() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    for name in ("web one", "web two", "web three"):
        engine.process(
            _machine_signal(
                name,
                machines.MARKERS[machines.AUTOSTART],
                f"{name}: did not start with the computer",
                Severity.MAJOR,
            )
        )
    assert len(_open_incidents(store)) == 1


def test_a_paused_machine_joins_the_open_disk_incident() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    disk = Signal(
        source="storage",
        subject="disk:/",
        status=SignalStatus.FAILING,
        message="The disk is full.",
        severity=Severity.CRITICAL,
        cause_marker="disk-full",
    )
    engine.process(disk)
    engine.process(
        _machine_signal(
            "web one", "disk-full", "web one: paused by a disk error", Severity.CRITICAL
        )
    )
    assert len(_open_incidents(store)) == 1
