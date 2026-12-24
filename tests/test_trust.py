"""Authorities of one's own: what this computer trusts works everywhere (issue #93)."""

from __future__ import annotations

import asyncio
import shutil
import ssl
import subprocess
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest

from monaitoring import clients, trust
from monaitoring.config import NotifierConfig, ProbeConfig, ProviderConfig
from monaitoring.detectors import tls
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.notifiers import build_notifiers, send_test
from monaitoring.providers import build_provider
from monaitoring.store import Store

OPENSSL = shutil.which("openssl")
UNKNOWN = "the certificate is not signed by an authority that this computer trusts"


def openssl(folder: Path, *args: str) -> None:
    assert OPENSSL is not None
    subprocess.run([OPENSSL, *args], cwd=folder, check=True, capture_output=True, timeout=60)


@pytest.fixture(scope="module")
def home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A home with an authority, a server certificate from it, one for another name, and a
    device that signed its certificate itself."""
    if OPENSSL is None:
        pytest.skip("needs the openssl program")
    folder = tmp_path_factory.mktemp("home")
    # As many guides say it: without the fields that Python 3.13 and newer ask for.
    (folder / "plain.cnf").write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n"
        "[ca]\nbasicConstraints=critical,CA:TRUE\n"
        "[device]\nsubjectAltName=DNS:localhost\n"
    )
    new = ("-newkey", "rsa:2048", "-nodes", "-sha256", "-config", "plain.cnf")
    self_signed = ("req", "-x509", *new, "-days", "9")
    openssl(folder, *self_signed, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Home CA")
    openssl(
        folder,
        *self_signed,
        *("-keyout", "device.key", "-out", "device.pem"),
        *("-subj", "/CN=router", "-extensions", "device"),
    )
    for name, host in (("server", "localhost"), ("other", "other.test")):
        openssl(folder, "req", *new, "-keyout", f"{name}.key", "-out", "csr", "-subj", "/CN=s")
        (folder / "ext").write_text(f"subjectAltName=DNS:{host}\n")
        openssl(
            folder,
            *("x509", "-req", "-in", "csr", "-CA", "ca.pem", "-CAkey", "ca.key"),
            *("-CAcreateserial", "-out", f"{name}.pem", "-extfile", "ext", "-days", "9"),
        )
    return folder


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[Path], None]]:
    """Makes this computer trust what is in a file. Nothing is kept from other tests."""
    kept = (clients.http_trust, tls._context, trust._warn_once)
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        monkeypatch.delenv(name, raising=False)

    def put(bundle: Path) -> None:
        monkeypatch.setattr(trust, "SYSTEM_BUNDLES", ("/no/such/file", str(bundle)))
        for cached in kept:
            cached.cache_clear()

    put(Path("/no/such/file"))
    yield put
    for cached in kept:
        cached.cache_clear()


@asynccontextmanager
async def web(home: Path, name: str, answer: bytes = b"{}") -> AsyncIterator[int]:
    """An https server with one of the certificates; gives its port."""
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(home / f"{name}.pem", home / f"{name}.key")

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(answer)}\r\nConnection: close\r\n"
            writer.write(head.encode() + b"Content-Type: application/json\r\n\r\n" + answer)
            await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass  # the certificate was refused
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


async def probe(port: int) -> str:
    """What the website check says about the server."""
    everyone = clients.app_clients()
    probes = [ProbeConfig(name="wiki", url=f"https://localhost:{port}/")]  # type: ignore[arg-type]
    check = HttpProbeDetector(probes, everyone.checks, Store(":memory:"), failures_to_open=1)
    try:
        return (await check.check())[0].message
    finally:
        await everyone.aclose()


async def test_an_installed_authority_works_for_both_checks(
    home: Path, install: Callable[[Path], None]
) -> None:
    async with web(home, "server") as port:
        assert (await probe(port)).startswith(UNKNOWN)
        status = await tls.fetch_cert("localhost", port)
        assert status.error is not None and "rejected" in status.error

        install(home / "ca.pem")
        assert await probe(port) == "probe ok"
        status = await tls.fetch_cert("localhost", port)
        assert status.error is None and status.expires is not None


async def test_a_device_that_signed_its_own_certificate(
    home: Path, install: Callable[[Path], None]
) -> None:
    async with web(home, "device") as port:
        assert await probe(port) == f"{UNKNOWN} (self-signed certificate)"
        install(home / "device.pem")  # installed like an authority, as the docs say
        assert await probe(port) == "probe ok"


async def test_the_words_for_another_name(home: Path, install: Callable[[Path], None]) -> None:
    install(home / "ca.pem")
    async with web(home, "other") as port:
        assert await probe(port) == "the certificate is for another name"


@pytest.mark.parametrize(
    ("code", "says"),
    [
        (10, "the certificate has expired"),
        (9, "the certificate is not valid yet (or the clock of this computer is wrong)"),
        (62, "the certificate is for another name"),
        (64, "the certificate is for another name"),
        (18, f"{UNKNOWN} (what OpenSSL says)"),
        (21, f"{UNKNOWN} (what OpenSSL says)"),
        (23, "the certificate is refused (what OpenSSL says)"),
    ],
)
def test_the_words(code: int, says: str) -> None:
    inner = ssl.SSLCertVerificationError(1, "certificate verify failed")
    inner.verify_code, inner.verify_message = code, "what OpenSSL says"
    outer = httpx.ConnectError("no")
    outer.__cause__ = inner
    assert trust.refusal(outer) == says
    assert trust.refusal(httpx.ConnectError("no")) is None


async def test_messages(home: Path, install: Callable[[Path], None]) -> None:
    async def send(port: int) -> str | None:
        cfg = NotifierConfig.model_validate(
            {"type": "webhook", "url": f"https://localhost:{port}/x"}
        )
        async with clients.new_client() as client:
            sent = await send_test(build_notifiers([cfg], client), "a test", str, None)
        return sent[0][1]

    async with web(home, "server") as port:
        # The reason, and never the address: it can hold a key.
        assert str(await send(port)).startswith(UNKNOWN)
        install(home / "ca.pem")
        assert await send(port) is None


async def test_mail(home: Path, install: Callable[[Path], None]) -> None:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(home / "server.pem", home / "server.key")
    ctx.set_alpn_protocols(["smtp"])
    offered: list[str | None] = []
    mails: list[bytes] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        offered.append(writer.get_extra_info("ssl_object").selected_alpn_protocol())
        try:
            writer.write(b"220 mail\r\n")
            while line := await reader.readline():
                verb = line[:4].upper()
                if verb == b"DATA":
                    writer.write(b"354 go\r\n")
                    mails.append(await reader.readuntil(b"\r\n.\r\n"))
                writer.write(b"221 bye\r\n" if verb == b"QUIT" else b"250 ok\r\n")
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def send(port: int) -> str | None:
        cfg = NotifierConfig.model_validate(
            {
                "type": "email",
                "smtp_host": "localhost",
                "smtp_port": port,
                "smtp_security": "tls",
                "from_address": "a@home.test",
                "to": ["b@home.test"],
            }
        )
        async with clients.new_client() as client:
            sent = await send_test(build_notifiers([cfg], client), "a test", str, None)
        return sent[0][1]

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=ctx)
    try:
        port = server.sockets[0].getsockname()[1]
        assert str(await send(port)).startswith(f"SMTP: {UNKNOWN}")
        install(home / "ca.pem")
        async with web(home, "server") as other:
            # A web request before: what httpx writes into its context must not be offered
            # to a mail server, which may hang up on it.
            assert await probe(other) == "probe ok"
            assert await send(port) is None
        assert len(mails) == 1
        assert offered[-1] is None
    finally:
        server.close()


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
async def test_a_model_server_at_home(
    kind: str, home: Path, install: Callable[[Path], None], tmp_path: Path
) -> None:
    if kind == "anthropic":
        pytest.importorskip("anthropic")
    key = tmp_path / "key"
    key.write_text("k" * 20)

    async def ask(port: int) -> str:
        cfg = ProviderConfig.model_validate(
            {
                "provider": kind,
                "url": f"https://localhost:{port}/v1",
                "model": "m",
                "api_key_file": str(key),
                "timeout_s": 20,
            }
        )
        async with clients.new_client() as client:
            try:
                await build_provider(cfg, client).complete("s", [], json_output=False)
            except (
                Exception
            ) as exc:  # `{}` is no answer of a model; which error says how far it got
                return str(exc)
        return ""

    async with web(home, "server") as port:
        assert "is not accepted" in await ask(port)
        install(home / "ca.pem")
        assert "is not accepted" not in await ask(port)


async def test_the_environment_names_the_only_list(
    home: Path,
    install: Callable[[Path], None],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    install(home / "device.pem")
    async with web(home, "server") as port, web(home, "device") as device:
        monkeypatch.setenv("SSL_CERT_FILE", str(home / "ca.pem"))
        clients.http_trust.cache_clear()
        assert await probe(port) == "probe ok"
        assert (await probe(device)).startswith(UNKNOWN)
        # A mistake there is no reason not to start, or to trust nobody.
        for name, value in (
            ("SSL_CERT_FILE", home / "missing.pem"),
            ("SSL_CERT_FILE", home / "plain.cnf"),
            ("SSL_CERT_DIR", home / "missing"),
        ):
            for other in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
                monkeypatch.delenv(other, raising=False)
            monkeypatch.setenv(name, str(value))
            install(home / "device.pem")
            caplog.clear()
            assert await probe(device) == "probe ok"
            assert "is set but cannot be used" in caplog.text


def test_only_one_place_decides_who_is_trusted() -> None:
    package = Path(trust.__file__).parent
    for file in package.rglob("*.py"):
        text = file.read_text()
        for word in ("create_default_context(", "SSLContext(", "import certifi"):
            assert file.name == "trust.py" or word not in text, f"{word} in {file.name}"
