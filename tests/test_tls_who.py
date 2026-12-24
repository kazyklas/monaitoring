"""What a certificate says about itself (for the evidence, issue #68)."""

import shutil
import ssl
import subprocess
from pathlib import Path

import pytest

from monaitoring.detectors import tls
from monaitoring.websites import certificate_lines, renewal_unit

OPENSSL = shutil.which("openssl")


def run(folder: Path, *args: str) -> None:
    assert OPENSSL is not None
    subprocess.run([OPENSSL, *args], cwd=folder, check=True, capture_output=True, timeout=60)


@pytest.mark.skipif(OPENSSL is None, reason="needs the openssl program")
@pytest.mark.parametrize("wrong", ["name", "date"])
async def test_a_rejected_certificate_still_says_who_it_is(
    wrong: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import asyncio

    new = ("-newkey", "rsa:2048", "-nodes", "-sha256")
    run(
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
    run(tmp_path, "req", *new, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=leaf")
    (tmp_path / "ext").write_text(f"subjectAltName={san}\n")
    until = (
        ("-days", "9")
        if wrong == "name"
        else ("-not_before", "20200101000000Z", "-not_after", "20200201000000Z")
    )
    try:
        run(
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
    monkeypatch.setattr(
        tls, "_load_trust", lambda ctx: ctx.load_verify_locations(cafile=tmp_path / "ca.pem")
    )
    server_ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_ctx.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_ctx)
    tls.trust_context.cache_clear()
    try:
        port = server.sockets[0].getsockname()[1]
        status = await tls.fetch_cert("localhost", port, 30)
    finally:
        server.close()
        tls.trust_context.cache_clear()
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
