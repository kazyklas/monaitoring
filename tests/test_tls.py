"""Certificates: one certificate is one problem, however many websites use it (issue #46),
and what a certificate says about itself (for the evidence, issue #68)."""

import asyncio
import ssl
import subprocess
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring import digest, trust
from monaitoring.app import Monitor
from monaitoring.config import Config, NotifyRules, ProbeConfig
from monaitoring.config import TlsDetector as TlsSettings
from monaitoring.detectors import run_periodic, tls
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.detectors.tls import CertStatus, TlsDetector
from monaitoring.engine import Engine, EventKind
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import render
from monaitoring.store import Store
from monaitoring.websites import certificate_lines, renewal_unit

from .helpers import OPENSSL, openssl

needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="needs the openssl program")


def authority(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    openssl(
        folder,
        *("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "99", "-subj", "/CN=Home CA"),
        *("-keyout", "ca.key", "-out", "ca.pem"),
    )
    monkeypatch.setattr(trust, "SYSTEM_BUNDLES", (str(folder / "ca.pem"),))


def certificate(folder: Path, name: str, san: str, expired: bool = False) -> ssl.SSLContext:
    """A server context with a certificate of `authority`, valid for 13 days."""
    openssl(
        folder,
        *("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=leaf"),
        *("-keyout", f"{name}.key", "-out", f"{name}.csr"),
    )
    (folder / f"{name}.ext").write_text(f"subjectAltName={san}\n")
    until = (
        ("-not_before", "20200101000000Z", "-not_after", "20200201000000Z")
        if expired
        else ("-days", "13")
    )
    try:
        openssl(
            folder,
            *("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key"),
            *("-CAcreateserial", "-out", f"{name}.pem", "-extfile", f"{name}.ext"),
            *until,
        )
    except subprocess.CalledProcessError:
        if not expired:
            raise
        pytest.skip("this openssl cannot set the dates of a certificate (needs 3.4)")
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(folder / f"{name}.pem", folder / f"{name}.key")
    return ctx


@asynccontextmanager
async def website(ctx: ssl.SSLContext, answer: str = "200 OK") -> AsyncIterator[int]:
    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if await reader.read(1024):
            writer.write(f"HTTP/1.1 {answer}\r\ncontent-length: 0\r\n\r\n".encode())
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)
    tls._context.cache_clear()
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()
        tls._context.cache_clear()


def monitor(store: Store, client: httpx.AsyncClient) -> Monitor:
    data = {"notify": [{"type": "ntfy", "url": "https://ntfy.test/topic"}]}
    return Monitor(Config.model_validate(data), store, client)


def messages(store: Store) -> list[tuple[str, str]]:
    rows = store._all("SELECT title, body FROM notifications ORDER BY id")
    return [(r["title"], r["body"]) for r in rows]


class Sites:
    """Hosts and the certificate that each one shows."""

    def __init__(self, certs: dict[str, CertStatus]) -> None:
        self.certs = certs
        self.detector = TlsDetector(
            TlsSettings(), lambda: [f"https://{h}/" for h in self.certs], self.fetch
        )

    async def fetch(self, host: str, port: int) -> CertStatus:
        return replace(self.certs[host], target=f"{host}:{port}")


def cert(print_: str, days: float, name: str = "*.example.org") -> CertStatus:
    return CertStatus(
        "",
        utcnow() + timedelta(days=days),
        None,
        fingerprint=print_ * 64,
        all_names=frozenset({name}),
        title_name=name,
    )


@needs_openssl
async def test_twelve_sites_of_one_certificate_are_one_problem_and_one_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority(tmp_path, monkeypatch)
    ctx = certificate(tmp_path, "wild", "DNS:localhost,DNS:*.example.org")
    async with website(ctx) as port:
        real = await tls.fetch_cert("localhost", port, 30)
    assert len(real.fingerprint) == 64
    sites = Sites({f"s{i:02}.example.org": real for i in range(12)})
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        m = monitor(store, client)
        handed_over = asyncio.Event()

        async def together(signals: list[Signal]) -> None:
            await m.emit_together(signals)
            handed_over.set()

        # As the program runs it: all signals of a check in one go.
        running = asyncio.create_task(run_periodic(sites.detector, m.emit, emit_together=together))
        async with asyncio.timeout(30):
            await handed_over.wait()
        running.cancel()
        [incident] = store.list_incidents()
        [(title, body)] = messages(store)
        assert title == "certificate for *.example.org expires in 13 days (used by 12 sites)"
        assert len(incident.affected) == 12
        assert all(f"s{i:02}.example.org:443" in body for i in range(12))

        sites.certs = dict.fromkeys(sites.certs, cert("b", 90))
        await m.emit_together(await sites.detector.check())
        [incident] = store.list_incidents()
        assert incident.state is IncidentState.RECOVERED


async def test_two_certificates_are_two_problems_also_when_they_change_places() -> None:
    a, b = cert("a", 13), cert("b", 13, "*.example.net")
    sites = Sites({"a1.test": a, "a2.test": a, "b1.test": b, "b2.test": b})
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        m = monitor(store, client)
        await m.emit_together(await sites.detector.check())
        assert len(store.list_incidents()) == len(messages(store)) == 2
        for first, second in ((b, a), (a, b), (b, a)):  # behind a load balancer
            sites.certs = {"a1.test": first, "a2.test": a, "b1.test": second, "b2.test": b}
            await m.emit_together(await sites.detector.check())
        assert len(store.list_incidents()) == len(messages(store)) == 2


async def test_a_host_that_was_off_joins_a_day_later(monkeypatch: pytest.MonkeyPatch) -> None:
    sites = Sites({"b.test": cert("a", 13)})
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        m = monitor(store, client)
        await m.emit_together(await sites.detector.check())
        sites.certs["a.test"] = sites.certs["b.test"]  # checked first, before the news of b
        monkeypatch.setattr(tls, "utcnow", lambda: utcnow() + timedelta(days=1))
        await m.emit_together(await sites.detector.check())
    [incident] = store.list_incidents()
    assert len(incident.affected) == 2 and len(messages(store)) == 1
    assert incident.title.endswith("(used by 2 sites)")


async def test_each_step_of_severity_is_one_message_also_over_restarts(tmp_path: Path) -> None:
    steps = [(13, Severity.MINOR), (2, Severity.MAJOR), (-0.1, Severity.CRITICAL)]
    for sent, (days, severity) in enumerate(steps, start=1):
        sites = Sites({"a.test": cert("a", days), "b.test": cert("a", days)})
        for _restart in range(2):
            store = Store(tmp_path / "db.sqlite")
            async with httpx.AsyncClient() as client:
                await monitor(store, client).emit_together(await sites.detector.check())
            [incident] = store.list_incidents()
            assert incident.severity is severity and len(messages(store)) == sent
            store.close()


async def test_the_next_look_is_when_a_certificate_gets_worse_or_soon_after_a_problem() -> None:
    for days, wait in (
        (90, 6 * 3600),
        (14 + 1 / 24, 3601),  # becomes a warning in an hour
        (3 + 1 / 24, 300),  # has a problem: a renewal is seen soon
        (100 / 86400, 101),  # expired in 100 s
        (1 / 86400, 60),  # not more often than once a minute
    ):
        sites = Sites({"a.test": cert("a", days), "b.test": cert("b", 90)})
        await sites.detector.check()
        assert sites.detector.interval_s == pytest.approx(wait, abs=5), days
    # A server that is restarted during the renewal is not yet a certificate that is fine.
    sites.certs["a.test"] = CertStatus("", None, "ConnectionRefusedError")
    await sites.detector.check()
    assert sites.detector.interval_s == 300
    sites.certs["a.test"] = cert("c", 90)
    await sites.detector.check()
    assert sites.detector.interval_s == 6 * 3600


async def test_a_look_in_between_shortens_the_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tls, "MIN_WAIT_S", 0)
    monkeypatch.setattr(tls, "PROBLEM_WAIT_S", 0.01)
    sites = Sites({"a.test": cert("a", 13)})
    pause = asyncio.create_task(sites.detector.pause(6 * 3600))
    await asyncio.sleep(0)
    await sites.detector.check()  # a website failed on its certificate
    async with asyncio.timeout(30):
        await pause


async def test_one_host_that_still_shows_the_old_certificate_is_named() -> None:
    sites = Sites({"nas.test": cert("a", 2.4), "web.test": cert("b", 80)})
    [old] = [s for s in await sites.detector.check() if s.subject == "nas.test:443"]
    assert old.title == old.message
    assert old.title == (
        "certificate for *.example.org expires in 2 days: renewed, but nas.test:443 still "
        "uses the old one: reload that server"
    )
    # A certificate for other names is no newer one of this.
    sites.certs["web.test"] = cert("b", 80, "other.test")
    [old] = [s for s in await sites.detector.check() if s.subject == "nas.test:443"]
    assert old.message == "certificate expires in 2 days" and not old.title


@needs_openssl
@pytest.mark.parametrize("first", ["certificate", "website"])
async def test_the_first_message_names_all_sites_whoever_looks_first(
    first: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority(tmp_path, monkeypatch)
    ctx = certificate(tmp_path, "old", "DNS:localhost", expired=True)
    store = Store(":memory:")
    async with (
        website(ctx) as one,
        website(ctx) as two,
        httpx.AsyncClient(verify=trust.trust_context()) as client,
    ):
        urls = [f"https://localhost:{port}/" for port in (one, two)]
        m = monitor(store, client)
        m.tls = TlsDetector(TlsSettings(), lambda: urls)
        probes = HttpProbeDetector(
            [ProbeConfig(name=f"site{i}", url=url) for i, url in enumerate(urls)],  # type: ignore[arg-type]
            client,
            store,
            failures_to_open=1,
            certificate=m._certificate,
        )
        checks = [m.tls, probes] if first == "certificate" else [probes, m.tls]
        for detector in checks:
            await m.emit_together(await detector.check())
    [incident] = store.list_incidents()
    [(title, body)] = messages(store)
    assert title == "certificate for localhost has expired (used by 2 sites)"
    assert f"localhost:{one}" in body and f"localhost:{two}" in body
    assert incident.severity is Severity.CRITICAL
    assert {"site0", "site1"} <= set(incident.affected)


async def test_a_certificate_that_expires_while_running_is_told_once_by_the_certificate() -> None:
    sites = Sites({"a.test": cert("a", 13), "b.test": cert("a", 13)})
    looks = []

    async def fetch(host: str, port: int) -> CertStatus:
        looks.append(host)
        return await sites.fetch(host, port)

    sites.detector.fetch = fetch
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        m = monitor(store, client)
        m.tls = sites.detector
        await m.emit_together(await m.tls.check())
        [told] = store._all("SELECT id FROM notifications")
        store.mark_sent(told["id"], datetime.now(UTC))
        sites.certs = dict.fromkeys(sites.certs, cert("a", -0.01))
        looks.clear()
        # Both websites fail in the same second, before the next certificate check.
        await asyncio.gather(m._certificate("a.test", 443), m._certificate("b.test", 443))
    assert len(looks) == 4  # each asks about its own host, then one look at both
    assert [title for title, _ in messages(store)][1:] == [
        "Worse: certificate for *.example.org has expired (used by 2 sites)"
    ]


@needs_openssl
async def test_what_the_owner_set_below_major_is_not_made_critical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sites = Sites({"a.test": cert("a", -1), "b.test": cert("a", -1)})
    sites.detector.severities = lambda: [
        ("https://a.test/", Severity.INFO),
        ("https://a.test/admin", Severity.MINOR),  # the highest of one host counts
        ("https://b.test/", Severity.MAJOR),
    ]
    found = {s.subject: s.severity for s in await sites.detector.check()}
    assert found == {"a.test:443": Severity.MINOR, "b.test:443": Severity.CRITICAL}

    authority(tmp_path, monkeypatch)
    ctx = certificate(tmp_path, "old", "DNS:localhost", expired=True)

    async def known(host: str, port: int) -> tuple[str, bool]:
        return "cert:x", True

    async with website(ctx) as port, httpx.AsyncClient(verify=trust.trust_context()) as client:
        probe = ProbeConfig(name="toy", url=f"https://localhost:{port}/", severity="minor")  # type: ignore[arg-type]
        [signal] = await HttpProbeDetector(
            [probe], client, Store(":memory:"), failures_to_open=1, certificate=known
        ).check()
        # A route of a proxy that has no check of its own: the severity of the proxy.
        m = monitor(Store(":memory:"), client)
        m.discovery.hosts = ["app.example.org"]
        m.discovery.host_severity = {"app.example.org": Severity.MINOR}
        assert m._website_severities() == [("https://app.example.org/", Severity.MINOR)]
    assert signal.severity is Severity.MINOR


async def test_the_last_two_days_are_told_in_hours() -> None:
    sites = Sites({"a.test": cert("a", 20 / 24), "b.test": cert("b", 1 / 48, "other.test")})
    assert [s.message for s in await sites.detector.check()] == [
        "certificate expires in 20 hours",
        "certificate expires in 1 hour",
    ]


async def test_recovered_does_not_read_as_if_the_certificate_still_had_a_problem() -> None:
    refused = replace(cert("a", 40), error="certificate rejected: self-signed certificate")
    for sites, told in (
        ({"a.test": cert("a", 2.4)}, "a.test:443: certificate no longer expires soon"),
        ({"a.test": cert("a", -1)}, "a.test:443: certificate is valid again"),
        ({"a.test": refused}, "a.test:443: certificate is valid again"),
        (
            {"a.test": cert("a", 2.4), "b.test": cert("a", 2.4)},
            "certificate for *.example.org no longer expires soon",
        ),
    ):
        store, watched = Store(":memory:"), Sites(sites)
        engine = Engine(store, NotifyRules(recovery_holddown_s=0))
        for signal in await watched.detector.check():
            engine.process(signal)
        watched.certs = dict.fromkeys(sites, cert("b", 80))
        events = [e for s in await watched.detector.check() for e in engine.process(s)]
        events += engine.sweep(utcnow())
        [title] = [render(e)[0] for e in events if e.kind is EventKind.RECOVERED and e.notify]
        assert title == f"Recovered: {told}"
        store.close()


def test_the_daily_summary_has_one_line_for_each_certificate() -> None:
    now = utcnow()
    certs = {f"s{i}.test:443": replace(cert("a", 20), target=f"s{i}.test:443") for i in range(3)}
    certs["nas.test:443"] = replace(cert("b", 1.5), target="nas.test:443")
    _title, body, data = digest.build(
        Store(":memory:"), now, vitals=None, certs=certs, cert_warn_days=14, disk_warn_percent=90
    )
    assert "certificate for *.example.org expires in 20 days (used by 3 sites)" in body
    assert "certificate of nas.test:443 expires in 36 hours" in body
    assert body.count("20 days") == 1 and len(data["certificates"]) == 4


@needs_openssl
async def test_a_website_that_is_down_for_another_reason_has_its_own_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority(tmp_path, monkeypatch)
    ctx = certificate(tmp_path, "soon", "DNS:localhost")
    store = Store(":memory:")
    async with (
        website(ctx, "500 Oops") as port,
        httpx.AsyncClient(verify=trust.trust_context()) as client,
    ):
        url = f"https://localhost:{port}/"
        m = monitor(store, client)
        m.tls = TlsDetector(TlsSettings(), lambda: [url])
        probe = HttpProbeDetector(
            [ProbeConfig(name="wiki", url=url)],  # type: ignore[arg-type]
            client,
            store,
            failures_to_open=1,
            certificate=m._certificate,
        )
        await m.emit_together(await m.tls.check())
        await m.emit_together(await probe.check())
    assert len(store.list_incidents()) == 2


def self_signed(folder: Path, name: str) -> ssl.SSLContext:
    openssl(
        folder,
        *("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "9", "-subj", f"/CN={name}"),
        *("-keyout", f"{name}.key", "-out", f"{name}.pem"),
    )
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(folder / f"{name}.pem", folder / f"{name}.key")
    return ctx


@needs_openssl
async def test_rejected_for_another_reason_stays_major(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    authority(tmp_path, monkeypatch)
    ctx = certificate(tmp_path, "other", "DNS:other.test")
    async with website(ctx) as port:
        wrong = await tls.fetch_cert("localhost", port, 30)
    sites = Sites({"a.test": wrong, "b.test": wrong})
    signals = await sites.detector.check()
    assert {s.severity for s in signals} == {Severity.MAJOR}
    assert {s.title for s in signals} == {
        "certificate for other.test is rejected: it is for another name (used by 2 sites)"
    }
    assert signals[0].cause_marker == f"cert:{wrong.fingerprint[:16]}:rejected"


@needs_openssl
async def test_one_certificate_that_no_authority_signed_is_one_problem(tmp_path: Path) -> None:
    async with website(self_signed(tmp_path, "proxy")) as port:
        proxy = await tls.fetch_cert("localhost", port, 30)
    async with website(self_signed(tmp_path, "nas")) as port:
        nas = await tls.fetch_cert("localhost", port, 30)
    sites = Sites({"a.test": proxy, "b.test": proxy, "nas.test": nas})
    a, b, own = await sites.detector.check()
    assert (
        a.title
        == b.title
        == ("certificate for a.test is rejected: self-signed certificate (used by 2 sites)")
    )
    assert a.cause_marker == b.cause_marker != own.cause_marker
    assert own.cause_marker and own.message == "certificate rejected: self-signed certificate"


# -- what a certificate says about itself ------------------------------------------------


@pytest.mark.skipif(OPENSSL is None, reason="needs the openssl program")
@pytest.mark.parametrize("wrong", ["name", "date"])
async def test_a_rejected_certificate_still_says_who_it_is(
    wrong: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    new = ("-newkey", "rsa:2048", "-nodes", "-sha256")
    openssl(
        tmp_path,
        "req",
        "-x509",
        *new,
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "9",
        "-subj",
        "/O=Test Authority/CN=R1",
    )
    san = "DNS:other.test" if wrong == "name" else "DNS:localhost"
    openssl(tmp_path, "req", *new, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=leaf")
    (tmp_path / "ext").write_text(f"subjectAltName={san}\n")
    until = (
        ("-days", "9")
        if wrong == "name"
        else ("-not_before", "20200101000000Z", "-not_after", "20200201000000Z")
    )
    try:
        openssl(
            tmp_path,
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.pem",
            "-extfile",
            "ext",
            *until,
        )
    except subprocess.CalledProcessError:
        pytest.skip("this openssl cannot set the dates of a certificate (needs 3.4)")
    monkeypatch.setattr(trust, "SYSTEM_BUNDLES", (str(tmp_path / "ca.pem"),))
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_ctx)
    tls._context.cache_clear()
    try:
        port = server.sockets[0].getsockname()[1]
        status = await tls.fetch_cert("localhost", port, 30)
    finally:
        server.close()
        tls._context.cache_clear()
    assert status.error and "rejected" in status.error
    assert status.issuer == "Test Authority, R1"
    assert status.names == (san.removeprefix("DNS:"),)


def test_at_most_five_names() -> None:
    cert = {"subjectAltName": tuple(("DNS", f"n{i}.test") for i in range(9))}
    assert len(tls._who(cert)[1]) == 5


@pytest.mark.parametrize(
    ("units", "found"),
    [
        (["certbot.service", "acme-wiki.example.org.service"], "acme-wiki.example.org.service"),
        (["acme-order-renew-example.org.service"], "acme-order-renew-example.org.service"),
        # NixOS 25.11: the log of the renewal is that of the first one.
        (
            ["acme-wiki.example.org.service", "acme-order-renew-wiki.example.org.service"],
            "acme-order-renew-wiki.example.org.service",
        ),
        (["acme-mywiki.example.org.service", "acme-b.test.service"], ""),  # not the same name
        (["acme-mywiki.example.org.service", "certbot.service"], "certbot.service"),
        (["certbot@other.example.org.service", "certbot@wiki.example.org.service"],) * 2,
        (["snap.certbot.renew.service"], "snap.certbot.renew.service"),
        (["certbot-renew.service", "caddy.service"], "certbot-renew.service"),
        (["acme-selfsigned-wiki.example.org.service", "caddy.service"], "caddy.service"),
        (["acme-setup.service", "acme-account-1f.service"], ""),
        (["acme-a.test.service", "acme-b.test.service"], ""),
        (["acme-a.test.service", "acme-order-renew-a.test.service"],) * 2,
        (["nginx.service"], ""),
    ],
)
def test_the_unit_that_renews(units: list[str], found: str | list[str]) -> None:
    expected = found if isinstance(found, str) else found[-1]
    for order in (units, units[::-1]):
        names = ["wiki.example.org", "*.example.org", "example.org"]
        assert renewal_unit(order, names) == expected


def test_what_a_proxy_says_about_the_certificate() -> None:
    lines = [
        '{"logger":"http.log.access","request":{"host":"wiki.example.org","tls":{}}}',
        '{"logger":"tls.renew","msg":"could not get certificate","identifier":"wiki.example.org"}',
        '{"logger":"tls.renew","msg":"could not get certificate","identifier":"b.example.net"}',
        '{"logger":"tls.obtain","msg":"will retry","identifier":"*.example.org"}',
    ]
    names = ["wiki.example.org", "*.example.org"]
    assert certificate_lines(lines, names) == [lines[1], lines[3]]
    assert len(certificate_lines(lines[1:2] * 90, names)) == 30


# -- warnings before a certificate expires -----------------------------------------------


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
    det = TlsDetector(TlsSettings(), lambda: urls + ["http://plain.example/"], fetch)
    by_key = {s.key: s for s in await det.check()}
    assert by_key["tls:soon.example:443"].status is SignalStatus.FAILING
    assert by_key["tls:fine.example:443"].status is SignalStatus.OK
    assert by_key["tls:bad.example:443"].status is SignalStatus.FAILING
    assert "tls:down.example:443" not in by_key
    assert len(det.status) == 4
