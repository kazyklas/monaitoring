"""The reverse proxy examples in the docs, run with the real proxies.

The configs and commands are taken out of `website/docs/` (the `<pre id="proxy-...">`
blocks), only the documented placeholders are replaced, and the real Caddy, nginx or Traefik
is started in front of a real monaitoring. So the docs and the programs cannot drift apart.

Without the programs on the PATH the tests are skipped. With them:

    nix shell --inputs-from . nixpkgs#caddy nixpkgs#nginx nixpkgs#traefik nixpkgs#openssl \\
        -c uv run pytest tests/test_proxy_examples.py

CI sets MONAITORING_PROXY_TESTS=require, which turns a skip into a failure.
"""

from __future__ import annotations

import asyncio
import base64
import html
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
import yaml

from monaitoring import app as app_module
from monaitoring import message_links
from monaitoring.config import Config, parse_config
from monaitoring.models import Signal, SignalStatus, utcnow

from .conftest import Live, live_server
from .docs_pages import docs_text

SITE = "monaitoring.example.org"
PASSWORD = "p" * 12
CADDY_SECRET = "/run/credentials/caddy.service/monaitoring-proxy-secret"


def block(name: str) -> str:
    found = re.search(rf'<pre id="{name}"[^>]*>(.*?)</pre>', docs_text(), re.DOTALL)
    assert found, f'the docs have no <pre id="{name}"> block'
    return html.unescape(found[1])


def replace(text: str, old: str, new: object) -> str:
    assert old in text, f"the example no longer contains {old!r}"
    return text.replace(old, str(new))


def need(program: str) -> str:
    path = shutil.which(program)
    if path is None:
        why = f"{program} is not on the PATH (see the docstring of this file)"
        if os.environ.get("MONAITORING_PROXY_TESTS") == "require":
            pytest.fail(why)
        pytest.skip(why)
    return path


async def output(command: list[str]) -> str:
    done = await asyncio.to_thread(
        subprocess.run, command, capture_output=True, text=True, check=True, timeout=60
    )
    return done.stdout


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class LoginServer(BaseHTTPRequestHandler):
    """Stands for Authelia: the cookie says who is logged in."""

    def do_GET(self) -> None:
        cookie = self.headers.get("Cookie", "")
        known = self.path == "/api/authz/forward-auth" and cookie.startswith("session=")
        self.send_response(200 if known else 401)
        if known and cookie == "session=alice":  # "nameless": logged in, but no name
            self.send_header("Remote-User", "alice")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@contextmanager
def login_server() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), LoginServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@dataclass
class Proxy:
    live: Live
    scheme: str
    port: int
    login: dict[str, str] = field(default_factory=dict)  # headers of a logged-in browser

    def client(self, headers: dict[str, str] | list[tuple[str, str]]) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=f"{self.scheme}://127.0.0.1:{self.port}",
            verify=False,  # a self-signed certificate of the test
            timeout=20,
            headers=headers,
        )

    def browser(self, *extra: tuple[str, str], logged_in: bool = True) -> list[tuple[str, str]]:
        host = f"{SITE}:{self.port}"
        login = self.login if logged_in else {}
        return [("Host", host), ("Origin", f"{self.scheme}://{host}"), *login.items(), *extra]

    async def ack(self, *extra: tuple[str, str], logged_in: bool = True) -> httpx.Response:
        self.live.monitor.store.set_ack(1, None)
        async with self.client(self.browser(*extra, logged_in=logged_in)) as c:
            return await c.post("/api/incidents/1/ack")

    def acked_by(self) -> str | None:
        return self.live.monitor.store.get_incident(1).ack_by


@asynccontextmanager
async def monaitoring(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Live]:
    """monaitoring with the config of the docs, one open incident and a small dashboard."""
    ui = tmp_path / "ui"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text("<title>dashboard</title>")
    (ui / "assets" / "app.js").write_text("// app\n")
    monkeypatch.setattr(app_module, "UI_DIR", ui)
    raw = yaml.safe_load(block("proxy-config"))
    # The example name counts as not set, so that nobody gets a dead link. A reader writes
    # their own name there, and it is then answered; here the name of the examples is.
    assert raw["server"]["public_url"] == f"https://{SITE}"
    raw["server"]["allowed_hosts"] = [SITE]
    raw["server"]["state_dir"] = str(tmp_path / "state")
    config: Config = parse_config(raw)
    async with live_server(config) as live:
        await live.monitor.emit(
            Signal(source="probe", subject="x", status=SignalStatus.FAILING, message="down")
        )
        yield live


def upstream(text: str, live: Live) -> str:
    return replace(text, "127.0.0.1:9130", live.url.removeprefix("http://"))


@asynccontextmanager
async def running(
    command: list[str], port: int, cwd: Path, env: dict[str, str] | None = None
) -> AsyncIterator[None]:
    log = cwd / "proxy.log"
    with log.open("wb") as out:
        process = subprocess.Popen(  # noqa: ASYNC220 - returns at once
            command, cwd=cwd, env={**os.environ, **(env or {})}, stdout=out, stderr=out
        )
    try:
        for _ in range(600):
            assert process.poll() is None, f"{command[0]} stopped:\n{log.read_text()}"
            try:
                _, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                await asyncio.sleep(0.05)
                continue
            writer.close()
            break
        else:
            raise AssertionError(f"{command[0]} did not start:\n{log.read_text()}")
        yield
    finally:
        process.terminate()
        try:
            await asyncio.to_thread(process.wait, 10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


# -- one set-up per example ----------------------------------------------------------------


@asynccontextmanager
async def caddy(tmp_path: Path, live: Live, site: str) -> AsyncIterator[Proxy]:
    program = need("caddy")
    port = free_port()
    site = upstream(site, live)
    site = replace(site, CADDY_SECRET, live.monitor.config.server.state_dir / "proxy-secret")
    site = replace(site, f"{SITE} {{", f"http://{SITE}:{port} {{")
    # For the test only: no admin port (the machine's own Caddy has it), loopback only.
    (tmp_path / "Caddyfile").write_text(
        "{\n    admin off\n    persist_config off\n    default_bind 127.0.0.1\n}\n" + site
    )
    env = {name: str(tmp_path) for name in ("HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME")}
    command = [program, "run", "--config", "Caddyfile", "--adapter", "caddyfile"]
    async with running(command, port, tmp_path, env):
        yield Proxy(live, "http", port)


def basic_login() -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"alice:{PASSWORD}".encode()).decode()}


async def password_hash() -> str:
    """In a format that both nginx and Traefik read."""
    return (await output([need("openssl"), "passwd", "-apr1", PASSWORD])).strip()


@asynccontextmanager
async def caddy_basic(tmp_path: Path, live: Live) -> AsyncIterator[Proxy]:
    hashed = (await output([need("caddy"), "hash-password", "--plaintext", PASSWORD])).strip()
    site = replace(block("proxy-caddy-basic"), "PASSWORD_HASH", hashed)
    async with caddy(tmp_path, live, site) as proxy:
        proxy.login = basic_login()
        yield proxy


@asynccontextmanager
async def caddy_authelia(tmp_path: Path, live: Live) -> AsyncIterator[Proxy]:
    need("caddy")
    with login_server() as address:
        site = replace(block("proxy-caddy-authelia"), "127.0.0.1:9091", address)
        async with caddy(tmp_path, live, site) as proxy:
            proxy.login = {"Cookie": "session=alice"}
            yield proxy


def run_docs_command(name: str, live: Live, target: str, path: Path) -> None:
    """The docs' command that writes the secret for the proxy, without `sudo`."""
    command = replace(block(name).strip(), "sudo sh -c", "sh -c")
    state = live.monitor.config.server.state_dir
    command = replace(command, "/var/lib/monaitoring/proxy-secret", state / "proxy-secret")
    command = replace(command, target, path)
    subprocess.run(command, shell=True, check=True)
    assert path.stat().st_mode & 0o777 == 0o600


@asynccontextmanager
async def nginx(tmp_path: Path, live: Live) -> AsyncIterator[Proxy]:
    program, openssl = need("nginx"), need("openssl")
    port = free_port()
    certificate, key = tmp_path / "site.pem", tmp_path / "site.key"
    await output(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"]
        + ["-subj", f"/CN={SITE}", "-keyout", str(key), "-out", str(certificate)]
    )
    include = tmp_path / "secret.conf"
    run_docs_command(
        "proxy-nginx-secret", live, "/etc/nginx/monaitoring-proxy-secret.conf", include
    )
    (tmp_path / "htpasswd").write_text(f"alice:{await password_hash()}\n")
    site = upstream(block("proxy-nginx-site"), live)
    for old, new in (
        ("listen 443 ssl;", f"listen 127.0.0.1:{port} ssl;"),
        (f"/etc/ssl/certs/{SITE}.pem", certificate),
        (f"/etc/ssl/private/{SITE}.key", key),
        ("/etc/nginx/monaitoring.htpasswd", tmp_path / "htpasswd"),
        ("/etc/nginx/monaitoring-proxy-secret.conf", include),
    ):
        site = replace(site, old, new)
    temporary = "".join(
        f"    {kind}_temp_path {tmp_path}/{kind};\n"
        for kind in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    (tmp_path / "nginx.conf").write_text(
        f"daemon off;\npid {tmp_path}/nginx.pid;\nevents {{}}\n"
        f"http {{\n    access_log off;\n{temporary}{site}}}\n"
    )
    command = [program, "-p", str(tmp_path), "-e", "stderr", "-c", str(tmp_path / "nginx.conf")]
    async with running(command, port, tmp_path):
        proxy = Proxy(live, "https", port)
        proxy.login = basic_login()
        yield proxy


@asynccontextmanager
async def traefik(tmp_path: Path, live: Live) -> AsyncIterator[Proxy]:
    program = need("traefik")
    port = free_port()
    env_file = tmp_path / "monaitoring.env"
    run_docs_command("proxy-traefik-env", live, "/etc/traefik/monaitoring.env", env_file)
    name, _, value = env_file.read_text().strip().partition("=")
    hashed = await password_hash()
    dynamic = replace(upstream(block("proxy-traefik-file"), live), "PASSWORD_HASH", hashed)
    (tmp_path / "dynamic.yml").write_text(dynamic)
    static = {
        "global": {"checkNewVersion": False, "sendAnonymousUsage": False},
        "entryPoints": {"websecure": {"address": f"127.0.0.1:{port}"}},
        "providers": {"file": {"filename": str(tmp_path / "dynamic.yml"), "watch": False}},
    }
    (tmp_path / "traefik.yml").write_text(yaml.safe_dump(static))
    command = [program, "--configfile", str(tmp_path / "traefik.yml")]
    async with running(command, port, tmp_path, {name: value}):
        proxy = Proxy(live, "https", port)
        proxy.login = basic_login()
        await route_is_there(proxy)
        yield proxy


async def route_is_there(proxy: Proxy) -> None:
    """Traefik opens its port before it has read the file: until then every answer is 404
    (or the TLS handshake fails)."""
    async with proxy.client(proxy.browser()) as c:
        for _ in range(600):
            try:
                if (await c.get("/api/health")).status_code != 404:
                    return
            except httpx.TransportError:
                pass
            await asyncio.sleep(0.05)
    raise AssertionError("the proxy never served the site")


EXAMPLES = {
    "caddy-basic": caddy_basic,
    "caddy-authelia": caddy_authelia,
    "nginx": nginx,
    "traefik": traefik,
}


@pytest.mark.parametrize("example", EXAMPLES)
async def test_the_example_logs_a_person_in_and_nobody_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, example: str
) -> None:
    async with monaitoring(tmp_path, monkeypatch) as live:
        async with EXAMPLES[example](tmp_path, live) as proxy:
            response = await proxy.ack()  # with the Origin of the browser
            assert (response.status_code, proxy.acked_by()) == (200, "alice"), response.text

            forged = [("Remote-User", "root")]
            secret = ("X-Monaitoring-Proxy-Secret", "g" * 20)
            for extra in (
                forged,
                forged * 2 + [("remote-user", "root")],  # a header that comes twice
                [("Remote_User", "root")],
                [secret],
                [secret, *forged],
            ):
                response = await proxy.ack(*extra)
                assert (response.status_code, proxy.acked_by()) == (200, "alice"), extra

            for extra in ([], forged, [("Remote_User", "root")], [secret, *forged]):
                response = await proxy.ack(*extra, logged_in=False)
                assert response.status_code == 401, extra
                assert proxy.acked_by() is None

            await the_dashboard_loads_and_updates_live(proxy)
            await a_link_of_a_message_works_and_nothing_else(proxy)


# Without a login these give nothing: they look like the path of a link to the proxy or to
# monaitoring, but not to both.
NOT_A_LINK = (
    "/a",
    "/a/",
    "/A/x",
    "//a/x",
    "/a/../api/incidents",
    "/a/%2e%2e/api/incidents",
    "/a/..%2fapi/incidents",
    "/a/x/../../api/incidents",
    "/a//api/incidents",
    "/a/x/x",
    "/api/incidents/../../a/x",
    "/api/incidents/..%2f..%2fa/x",
    "/api/services/../../a/x",
)


def as_it_is(proxy: Proxy, method: str, path: str, headers: dict[str, str]) -> tuple[int, str]:
    """A request without a login, with the path as written (httpx would tidy it)."""
    if proxy.scheme == "https":
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection: HTTPConnection = HTTPSConnection(
            "127.0.0.1", proxy.port, timeout=20, context=context
        )
    else:
        connection = HTTPConnection("127.0.0.1", proxy.port, timeout=20)
    try:
        connection.request(method, path, headers={"Host": f"{SITE}:{proxy.port}", **headers})
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()


async def a_link_of_a_message_works_and_nothing_else(proxy: Proxy) -> None:
    store = proxy.live.monitor.store
    store.set_ack(1, None)
    sign = proxy.live.monitor.auth.sign_link
    link = message_links.make(sign, store.get_incident(1), message_links.SEEN, utcnow())
    assert link

    async def send(method: str, path: str, **headers: str) -> tuple[int, str]:
        return await asyncio.to_thread(as_it_is, proxy, method, path, headers)

    forged = {"Remote-User": "root", "X-Monaitoring-Proxy-Secret": "g" * 20}
    status, text = await send("GET", f"/a/{link}", **forged)
    assert status == 200 and "I have seen it" in text, (status, text)
    status, text = await send("POST", f"/a/{link}", **forged)
    assert (status, proxy.acked_by()) == (200, message_links.ACTOR), (status, text)

    for path in NOT_A_LINK:
        status, text = await send("GET", path, **forged)
        assert status in (400, 401, 404), (path, status, text)
        assert "dashboard</title>" not in text and '"title"' not in text, (path, text)


async def the_dashboard_loads_and_updates_live(proxy: Proxy) -> None:
    async with proxy.client(proxy.browser()) as c:
        page = await c.get("/incidents/1")
        assert (page.status_code, page.text) == (200, "<title>dashboard</title>")
        assert (await c.get("/assets/app.js")).status_code == 200
        async with asyncio.timeout(10), c.stream("GET", "/api/stream") as stream:
            chunks = stream.aiter_text()
            seen = await anext(chunks)
            assert stream.status_code == 200 and "retry:" in seen
            proxy.live.monitor.bus.publish("incident", {"id": 1})
            while "event: incident" not in seen:  # arrives at once: the proxy does not buffer
                seen += await anext(chunks)


@pytest.mark.parametrize("name", [b"", b"nameless"])
async def test_authelia_without_a_name_never_lets_the_client_choose_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: bytes
) -> None:
    async with monaitoring(tmp_path, monkeypatch) as live:
        async with caddy_authelia(tmp_path, live) as proxy:
            proxy.login = {"Cookie": f"session={name.decode()}"}
            response = await proxy.ack(("Remote-User", "root"))
            assert (response.status_code, proxy.acked_by()) == (401, None)
            assert "the proxy sent no user name in Remote-User" in response.json()["detail"]


async def test_caddy_without_its_login_step_logs_nobody_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Caddy then sends the text `{http.auth.user.id}` itself as the user name."""
    async with monaitoring(tmp_path, monkeypatch) as live:
        site, removed = re.subn(
            r" *basic_auth \{[^}]*\}\n", "", block("proxy-caddy-basic"), count=1
        )
        assert removed == 1
        async with caddy(tmp_path, live, site) as proxy:
            for extra in ([], [("Remote-User", "root")]):
                response = await proxy.ack(*extra)
                assert (response.status_code, proxy.acked_by()) == (401, None)
                assert "{http.auth.user.id} instead of a user name" in response.json()["detail"]


def test_the_caddy_drop_in_provides_the_file_the_caddyfiles_read() -> None:
    credential = CADDY_SECRET.rsplit("/", 1)[1]
    dropin = block("proxy-caddy-dropin")
    assert f"LoadCredential={credential}:/var/lib/monaitoring/proxy-secret" in dropin
    assert f"SetCredential={credential}:\n" in dropin  # Caddy starts also without the file
    for name in ("proxy-caddy-basic", "proxy-caddy-authelia"):
        assert f"{{file.{CADDY_SECRET}}}" in block(name)
