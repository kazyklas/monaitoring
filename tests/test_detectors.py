import asyncio
import tracemalloc
import zlib
from datetime import UTC, datetime

import httpx
import pytest

from monaitoring.config import DnsDetector as DnsSettings
from monaitoring.config import NotifyRules, ProbeConfig
from monaitoring.config import SystemdDetector as SystemdSettings
from monaitoring.detectors import run_periodic
from monaitoring.detectors.dns import DnsDetector, SystemResolver
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.detectors.systemd import UnitInfo, UnitRecoveryDetector, UnitScanDetector
from monaitoring.engine import Engine
from monaitoring.models import IncidentState, Signal, SignalStatus
from monaitoring.store import Store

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
        raise httpx.ConnectError("[Errno -2] Name or service not known")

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


# -- systemd ------------------------------------------------------------------------------


class FakeUnits:
    def __init__(self) -> None:
        self.states: dict[str, str] = {}
        self.services: list[UnitInfo] = []

    async def unit_state(self, unit: str) -> str | None:
        return self.states.get(unit)

    async def list_services(self) -> list[UnitInfo]:
        return self.services


def units_setup() -> tuple[Store, Engine, FakeUnits]:
    store = Store(":memory:")
    return store, Engine(store, NotifyRules()), FakeUnits()


async def test_1_failed_unit_recovers_when_it_is_active_again() -> None:
    """Review #1: OnFailure only ever reported failure, so the incident never cleared."""
    store, engine, units = units_setup()
    engine.process(Signal(source="systemd", subject="nginx.service", status=FAIL))
    det = UnitRecoveryDetector(units, store, SystemdSettings())

    units.states["nginx.service"] = "failed"
    assert await det.check() == []
    units.states["nginx.service"] = "activating"
    assert await det.check() == []
    units.states["nginx.service"] = "active"
    for signal in await det.check():
        engine.process(signal)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_unknown_unit_state_does_not_clear_the_incident() -> None:
    store, engine, units = units_setup()
    engine.process(Signal(source="systemd", subject="nginx.service", status=FAIL))
    det = UnitRecoveryDetector(units, store, SystemdSettings())
    assert await det.check() == []  # state unknown (None)


async def test_16_crash_loop_is_detected_by_restart_count() -> None:
    """Review #16: Restart=always units never reach `failed`, so OnFailure never fired."""
    store, engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings(restarts_to_open=3))
    units.services = [UnitInfo("app.service", "active", "running", 0)]
    assert [s.status for s in await det.check()] == []
    units.services = [UnitInfo("app.service", "active", "running", 4)]
    [signal] = await det.check()
    assert signal.status is FAIL
    assert signal.message == "restarting repeatedly"
    assert signal.cause_marker == "unit:app.service"
    engine.process(signal)

    units.services = [UnitInfo("app.service", "active", "running", 4)]  # stable now
    # Same count again: the window still contains the burst, so it keeps failing.
    assert (await det.check())[0].status is FAIL


async def test_crash_loop_opens_on_repeated_restarts_and_recovers() -> None:
    store, engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings())
    units.services = [UnitInfo("app.service", "activating", "auto-restart", 1)]
    assert [s for s in await det.check() if s.status is FAIL] == []  # one restart is normal
    units.services = [UnitInfo("app.service", "activating", "auto-restart", 4)]
    [signal] = [s for s in await det.check() if s.status is FAIL]
    engine.process(signal)

    units.services = [UnitInfo("app.service", "active", "running", 4)]
    for _ in range(2):  # the burst leaves the window only after restart_window_s
        for s in await det.check():
            engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.OPEN  # still inside the window
    det._history["app.service"].clear()  # time passes
    for s in await det.check():
        engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_crash_loop_ok_survives_a_restart_of_the_detector() -> None:
    store, engine, units = units_setup()
    engine.process(
        Signal(source="systemd-restart", subject="app.service", status=FAIL, message="looping")
    )
    units.services = [UnitInfo("app.service", "active", "running", 5)]
    fresh = UnitScanDetector(units, store, SystemdSettings())  # no history, like after a restart
    for s in await fresh.check():
        engine.process(s)
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


async def test_restart_counter_reset_is_not_a_crash_loop() -> None:
    store, _engine, units = units_setup()
    det = UnitScanDetector(units, store, SystemdSettings())
    units.services = [UnitInfo("app.service", "active", "running", 50)]
    await det.check()
    units.services = [UnitInfo("app.service", "active", "running", 0)]  # unit was restarted by hand
    assert await det.check() == []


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
