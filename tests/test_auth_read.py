"""A login for reading (`auth.read`), the headers on every answer, and wrong tokens."""

from __future__ import annotations

import asyncio
import io
import logging
import re
import time
import urllib.error
import urllib.request
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import ValidationError

from monaitoring import app as app_module
from monaitoring import auth as auth_module
from monaitoring import cli, limits
from monaitoring.config import Config
from monaitoring.newversion import NewVersion, Release
from monaitoring.security import OPEN

from .conftest import Live, live_server, raw_client
from .docs_pages import docs_text

COOKIE = "monaitoring_9130"
PROXY_SECRET = "s" * 40
ROOT = Path(__file__).parents[1]


def make_config(
    tmp_path: Path, listen: str = "127.0.0.1", read: str | None = "login", **extra: Any
) -> Config:
    auth: dict[str, Any] = {
        "trusted_proxies": ["127.0.0.1", "::1"],
        "identity_header": "Remote-User",
        "proxy_secret_file": str(tmp_path / "proxy-secret"),
    }
    if read:
        auth["read"] = read
    (tmp_path / "proxy-secret").write_text(PROXY_SECRET)
    server = {"state_dir": str(tmp_path), "listen": listen, **extra.pop("server", {})}
    return Config.model_validate({"server": server, "auth": auth, **extra})


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def proxy_login() -> dict[str, str]:
    return {"X-Monaitoring-Proxy-Secret": PROXY_SECRET, "Remote-User": "anna"}


def cookie(value: str, name: str = COOKIE) -> dict[str, str]:
    return {"Cookie": f"{name}={value}"}


async def log_in(c: httpx.AsyncClient, token: str, **headers: str) -> str:
    answer = await c.post("/api/session", json={"token": token}, headers=headers)
    assert answer.status_code == 204, answer.text
    value = answer.cookies[COOKIE]
    c.cookies.clear()  # each request below says itself what it carries
    return value


def get_paths(app: FastAPI) -> list[tuple[str, str]]:
    """(declared path, a path to ask for) for every route that answers a GET."""
    found = []
    for route in app.routes:
        methods = getattr(route, "methods", None) or set()
        path = route.path  # type: ignore[attr-defined]
        if "GET" not in methods or path == "/api/stream":  # the stream has a test of its own
            continue
        asked = re.sub(r"\{[^}]*\}", "1", path)
        found.append((path, "/" if path == "/{path:path}" else asked))
    return found


@pytest.mark.parametrize("read", [None, "open", "login"])
@pytest.mark.parametrize("listen", ["127.0.0.1", "0.0.0.0"])
async def test_every_get_route_with_and_without_a_login(
    tmp_path: Path, listen: str, read: str | None
) -> None:
    config = make_config(tmp_path, listen, read)
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        token = live.token("admin-token")
        session = await log_in(c, token)
        ways = {
            "nothing": {},
            "cookie": cookie(session),
            "bearer": bearer(token),
            "proxy": proxy_login(),
        }
        routes = get_paths(live.app)
        assert {"/api/overview", "/api/settings", "/openapi.json"} <= {p for p, _ in routes}
        for way, headers in ways.items():
            for declared, asked in routes:
                status = (await c.get(asked, headers=headers)).status_code
                # The YAML of the checks needs a login whatever the read setting says.
                closed = (read == "login" and way == "nothing" and declared not in OPEN) or (
                    way == "nothing" and declared == "/api/checks/yaml"
                )
                assert (status == 401) == closed or declared == "/internal/mcp", (
                    way,
                    asked,
                    status,
                )
        answer = (await c.get("/api/session")).json()
        assert answer == {
            "read": "login" if read == "login" else "open",
            "signed_in": False,
            "actor": None,
            "exposed": listen == "0.0.0.0" and read is None,
        }
        assert (await c.get("/api/session", headers=proxy_login())).json()["actor"] == "anna"


async def test_head_is_answered_like_get(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        admin = bearer(live.token("admin-token"))
        for path, login in (
            ("/", {}),
            ("/api/health", {}),
            ("/api/drives", {}),
            ("/api/drives", admin),
        ):
            got, asked = await c.get(path, headers=login), await c.head(path, headers=login)
            assert (asked.status_code, asked.content) == (got.status_code, b""), path
            assert asked.headers["content-type"] == got.headers["content-type"]
        assert (await c.head("/api/stream", headers=admin)).status_code == 405  # never ends


async def test_the_open_list_is_closed_to_what_is_not_on_it(tmp_path: Path) -> None:
    """A route that is added later is closed, whatever its path and method."""
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:

        async def later() -> str:
            return "data"

        catch_all = live.app.router.routes.pop()  # the dashboard stays the last one
        for path in ("/later", "/api/later", "/assets2/later"):
            live.app.router.routes.append(APIRoute(path, later, methods=["GET", "POST"]))
        live.app.router.routes.append(catch_all)
        for path in ("/later", "/api/later", "/assets2/later"):
            assert (await c.get(path)).status_code == 401
            assert (await c.post(path)).status_code == 401
            assert (await c.get(path, headers=bearer(live.token("admin-token")))).text == '"data"'
        assert set(OPEN) <= {r.path for r in live.app.routes}  # type: ignore[attr-defined]


async def test_health_names_nothing_without_a_login(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        watch = live.monitor.selfwatch
        now = [0.0]
        watch.clock = lambda: now[0]
        watch.watch("containers", interval_s=60)
        watch.failed("containers", RuntimeError("no socket"))
        now[0] = 301
        answer = await c.get("/api/health")
        assert answer.status_code == 503
        assert set(answer.json()) == {"status", "version"}
        assert answer.json()["status"] == "degraded"
        full = (await c.get("/api/health", headers=bearer(live.token("admin-token")))).json()
        assert "containers" in full["reason"] and full["checks"]


@pytest.mark.parametrize("way", ["changed", "cut", "expired", "foreign", "other name", "junk"])
async def test_a_bad_cookie_opens_nothing(tmp_path: Path, way: str) -> None:
    other = tmp_path / "other"
    other.mkdir()
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        good = await log_in(c, live.token("admin-token"))
        assert (await c.get("/api/overview", headers=cookie(good))).status_code == 200
        value, name = good, COOKIE
        if way == "changed":
            version, ends, rest = good.split(".", 2)
            value = f"{version}.{int(ends) + 1}.{rest}"
        elif way == "cut":
            value = good[:-1]
        elif way == "expired":
            value = live.monitor.auth.new_session(time.time() - auth_module.SESSION_S - 1) or ""
        elif way == "foreign":  # another monaitoring, with another admin token
            config = make_config(other)
            value = auth_module.Auth(config.auth, other).new_session() or ""
        elif way == "other name":
            name = "monaitoring_9131"
        else:
            value = "v1.1.2." + "9" * 300
        answer = await c.get("/api/overview", headers=cookie(value, name))
        assert answer.status_code == 401


async def test_a_restart_keeps_a_session_and_a_new_token_ends_it(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        session = await log_in(c, live.token("admin-token"))
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        assert (await c.get("/api/overview", headers=cookie(session))).status_code == 200
    (tmp_path / "admin-token").write_text("n" * 20)
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        assert (await c.get("/api/overview", headers=cookie(session))).status_code == 401


async def test_without_a_usable_token_file_no_session_counts(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        session = await log_in(c, live.token("admin-token"))
    (tmp_path / "admin-token").unlink()
    (tmp_path / "admin-token").mkdir()
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        assert (await c.get("/api/overview", headers=cookie(session))).status_code == 401
        for _ in range(12):  # and nothing is counted: the right token is not a guess
            answer = await c.post("/api/session", json={"token": "x"})
            assert answer.status_code == 401
            assert "cannot use the file" in answer.json()["detail"]


async def test_the_cookie_and_how_it_ends(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        token = live.token("admin-token")
        plain = await c.post("/api/session", json={"token": f" {token}\n"})
        flags = plain.headers["set-cookie"].lower()
        assert flags.startswith(f"{COOKIE}=")
        for flag in ("httponly", "samesite=lax", "path=/", "max-age=2592000"):
            assert flag in flags
        assert "secure" not in flags and token not in flags
        https = f"https://{httpx.URL(live.url).netloc.decode()}"
        secure = await c.post("/api/session", json={"token": token}, headers={"Origin": https})
        assert "; secure" in secure.headers["set-cookie"].lower()
        gone = await c.delete("/api/session")
        assert gone.status_code == 204 and "max-age=0" in gone.headers["set-cookie"].lower()
        for method in ("POST", "DELETE"):
            foreign = await c.request(
                method,
                "/api/session",
                json={"token": token},
                headers={"Origin": "http://elsewhere.test"},
            )
            assert foreign.status_code == 403
        answer = await c.get("/api/overview", headers={"Origin": "http://elsewhere.test"})
        assert "access-control-allow-origin" not in answer.headers


async def test_a_cookie_changes_nothing(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        session = await log_in(c, live.token("admin-token"))
        tried = 0
        for route in live.app.routes:
            path = route.path  # type: ignore[attr-defined]
            for method in (getattr(route, "methods", None) or set()) & {"POST", "DELETE", "PUT"}:
                if path == "/api/session" or path.startswith("/internal/mcp"):
                    continue
                if path.startswith("/ping"):
                    continue  # the token in the address is the login (test_jobs.py)
                if path == "/a":
                    continue  # the signed link is the login (test_message_links.py)
                asked = re.sub(r"\{[^}]*\}", "1", path)
                body = {"text": "x", "key": "a:b", "subject": "x", "token": "x"}
                answer = await c.request(method, asked, headers=cookie(session), json=body)
                assert answer.status_code == 401, (method, path, answer.status_code)
                tried += 1
        assert tried >= 10


async def _read_stream(url: str, headers: dict[str, str], started: asyncio.Event) -> list[str]:
    parts: list[str] = []
    async with raw_client() as c, c.stream("GET", url, headers=headers) as answer:
        assert answer.status_code == 200
        assert "frame-ancestors" in answer.headers["content-security-policy"]
        async for text in answer.aiter_text():
            parts.append(text)
            started.set()
    return parts


async def test_the_stream_ends_when_the_session_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        session = await log_in(c, live.token("admin-token"))
        started = asyncio.Event()
        task = asyncio.create_task(_read_stream(f"{live.url}/api/stream", cookie(session), started))
        await asyncio.wait_for(started.wait(), 30)
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + auth_module.SESSION_S + 1)
        live.monitor.bus.publish("incident", {"id": 7})
        parts = await asyncio.wait_for(task, 30)  # it ends by itself
        assert "incident" not in "".join(parts)
        assert await _gone(live)


async def _gone(live: Live) -> bool:
    for _ in range(300):
        if live.monitor.bus.subscribers == 0:
            return True
        await asyncio.sleep(0.1)
    return False


async def test_too_many_wrong_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async with live_server(make_config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        token = live.token("admin-token")
        now = [1000.0]
        live.monitor.auth.guesses = limits.WrongGuesses(lambda: now[0])
        session = await log_in(c, token)

        def guess(who: str, what: str = "wrong") -> Any:
            return c.post("/api/session", json={"token": what}, headers={"X-Forwarded-For": who})

        caplog.set_level(logging.WARNING, "monaitoring.auth")
        # The login page, the header of a change and the header of a read all count, once each.
        for _ in range(4):
            assert (await guess("203.0.113.9, 192.0.2.7")).status_code == 401
        attacker = {"X-Forwarded-For": "192.0.2.7", **bearer("wrong")}
        for _ in range(3):
            assert (await c.post("/api/digest/send", headers=attacker)).status_code == 401
        for _ in range(3):
            assert (await c.get("/api/overview", headers=attacker)).status_code == 401
        lines = [r.getMessage() for r in caplog.records]
        assert lines.count("wrong admin token from 192.0.2.7") == 10
        assert (
            sum(line.startswith("too many wrong admin tokens from 192.0.2.7") for line in lines)
            == 1
        )

        caplog.clear()
        for answer in (
            await guess("192.0.2.7"),
            await guess("192.0.2.7", token),  # the right one too, or guessing goes on
            await c.get("/api/overview", headers=attacker),
        ):
            assert answer.status_code == 429
            assert answer.headers["retry-after"] == "60"
            assert "content-security-policy" in answer.headers
        assert not caplog.records
        # The owner behind the same proxy, and people who are logged in, are not touched.
        assert (await guess("192.0.2.8", token)).status_code == 204
        c.cookies.clear()
        with_session = {**attacker, **cookie(session)}
        assert (await c.get("/api/overview", headers=with_session)).status_code == 200
        right = {**with_session, **bearer(token)}
        assert (await c.post("/api/digest/send", headers=right)).status_code == 202
        through_proxy = {**attacker, **proxy_login()}
        assert (await c.get("/api/overview", headers=through_proxy)).status_code == 200
        # Other tokens are not the admin's.
        for path in ("/api/events", "/internal/unit-failed/a.service"):
            answer = await c.post(path, headers=attacker, json={"subject": "a"})
            assert answer.status_code == 401

        now[0] += 59
        assert (await guess("192.0.2.7", token)).headers["retry-after"] == "1"
        now[0] += 2
        assert (await guess("192.0.2.7", token)).status_code == 204


@pytest.mark.parametrize(
    ("peer", "sent", "expected"),
    [
        ("127.0.0.1", ["192.0.2.7"], "192.0.2.7"),
        ("127.0.0.1", ["192.0.2.1", "203.0.113.1, 192.0.2.7:4321"], "192.0.2.7"),
        ("127.0.0.1", ["[2001:db8::1]:443"], "2001:db8::1"),
        ("127.0.0.1", ["fe80::1%\x1b[31m\nwrong"], "fe80::1"),
        ("127.0.0.1", ["not an address"], "127.0.0.1"),
        ("127.0.0.1", [], "127.0.0.1"),
        ("192.0.2.50", ["192.0.2.7"], "192.0.2.50"),  # not a trusted proxy
        ("::ffff:192.0.2.50", [], "192.0.2.50"),
    ],
)
def test_the_address_that_is_counted(
    tmp_path: Path, peer: str, sent: list[str], expected: str
) -> None:
    from starlette.requests import Request

    config = make_config(tmp_path)
    auth = auth_module.Auth(config.auth, tmp_path)
    headers = [(b"x-forwarded-for", value.encode()) for value in sent]
    request = Request({"type": "http", "headers": headers, "client": (peer, 1)})
    assert auth.client_address(request) == expected


def test_ipv6_is_counted_per_network_and_memory_is_bounded() -> None:
    assert auth_module.counted_as("2001:db8::1") == auth_module.counted_as("2001:db8::2")
    assert auth_module.counted_as("2001:db8:0:1::1") != auth_module.counted_as("2001:db8::1")
    guesses = limits.WrongGuesses(lambda: 0.0)
    for _ in range(limits.MAX_WRONG):
        guesses.add("first")
    assert guesses.wait("first") == 60
    for i in range(limits.MAX_ADDRESSES):
        guesses.add(f"other {i}")
    assert len(guesses) == limits.MAX_ADDRESSES
    assert guesses.wait("first") == 0  # the oldest went first


def test_the_fail2ban_pattern_of_the_docs(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    docs = docs_text()
    found = re.search(r"failregex = (.+)", docs)
    assert found, "the docs have no failregex line"
    pattern = found[1].strip().replace("&lt;HOST&gt;", r"(?P<host>\S+)")
    config = make_config(tmp_path)
    auth = auth_module.Auth(config.auth, tmp_path)
    from starlette.requests import Request

    request = Request({"type": "http", "headers": [], "client": ("192.0.2.7", 1)})
    caplog.set_level(logging.WARNING, "monaitoring.auth")
    for _ in range(limits.MAX_WRONG):
        request.scope.pop(auth_module._CHECKED, None)
        assert auth.login(request, "wrong") is None
    hits = []
    for record in caplog.records:  # as `monaitoring run` writes it
        line = f"2026-01-01 10:00:00,000 WARNING {record.name}: {record.getMessage()}"
        if match := re.search(pattern, line):
            hits.append(match["host"])
    assert hits == ["192.0.2.7"] * limits.MAX_WRONG  # not the "too many" line


async def test_headers_on_every_kind_of_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = tmp_path / "web"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text("<title>monaitoring</title>")
    monkeypatch.setattr(app_module, "UI_DIR", ui)
    config = make_config(tmp_path, server={"allowed_hosts": ["myhost"]})
    async with live_server(config) as live, raw_client(base_url=live.url) as c:

        async def broken() -> None:
            raise RuntimeError("a bug")

        live.app.router.routes.insert(0, APIRoute("/api/broken", broken, methods=["GET"]))
        token = bearer(live.token("admin-token"))
        answers = {
            200: await c.get("/"),
            401: await c.get("/api/overview"),
            404: await c.get("/api/nothing", headers=token),
            422: await c.get("/api/incidents/x", headers=token),
            413: await c.post("/api/events", content=b"x" * 70_000),
            400: await c.get("/", headers={"Host": "rebound.test"}),
            500: await c.get("/api/broken", headers=token),
        }
        for status, answer in answers.items():
            assert answer.status_code == status
            policy = answer.headers["content-security-policy"]
            assert policy == (
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'"
            )
            assert answer.headers.get_list("x-content-type-options") == ["nosniff"]
            assert answer.headers["referrer-policy"] == "same-origin"


async def test_frame_ancestors(tmp_path: Path) -> None:
    config = make_config(
        tmp_path, server={"frame_ancestors": ["http://myhost:7575/", "https://Start.example.org"]}
    )
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        policy = (await c.get("/api/health")).headers["content-security-policy"]
        assert policy.endswith(
            "frame-ancestors 'self' http://myhost:7575 https://start.example.org"
        )


@pytest.mark.parametrize(
    "entry",
    [
        "myhost",
        "*",
        "http://myhost/path",
        "http://my host",
        "http://a.test;script-src *",
        "http://a.test,b.test",
        "http://myhost:99999",
        "ftp://myhost",
        "http://[2001:db8::1]",
        "http://a.test\n",
        "http://\u212a.test",
        "'self'",
    ],
)
def test_frame_ancestors_that_are_refused(entry: str) -> None:
    with pytest.raises(ValidationError):
        Config.model_validate({"server": {"frame_ancestors": [entry]}})


async def test_api_pages_are_off(tmp_path: Path) -> None:
    async with live_server(make_config(tmp_path, read=None)) as live, raw_client() as c:
        for path in ("/docs", "/redoc", "/docs/oauth2-redirect", "/redoc/"):
            assert (await c.get(live.url + path)).status_code == 404, path
        assert (await c.get(live.url + "/openapi.json")).status_code == 200


class Scripts(HTMLParser):
    """The scripts that stand in the page itself, not in a file of their own."""

    def __init__(self) -> None:
        super().__init__()
        self.inside: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script" and not dict(attrs).get("src"):
            self.inside.append(self.get_starttag_text() or tag)


def test_no_served_page_names_another_server() -> None:
    """What the browser loads: the page and what it names."""
    pages = [ROOT / "frontend/index.html", ROOT / "frontend/public/theme.js"]
    built = ROOT / "src/monaitoring/web/index.html"
    if built.exists():
        pages.append(built)
    for page in pages:
        text = page.read_text()
        assert not re.findall(r"""(?:src|href)=["'](?:https?:)?//""", text), page
        scripts = Scripts()
        scripts.feed(text if page.suffix == ".html" else "")
        assert not scripts.inside, f"a script inside {page}"


async def test_settings_hide_addresses_and_paths(tmp_path: Path) -> None:
    config = make_config(
        tmp_path,
        read="open",
        server={"public_url": "https://mon.test"},
        detectors={
            "resources": {"disks": ["/srv/private"]},
            "containers": {"sockets": ["/run/private.sock"]},
        },
        models={
            "default": {
                "provider": "openai",
                "model": "/models/private.gguf",
                "url": "http://192.0.2.9:8081/v1",
                "api_key_file": str(tmp_path / "private-key"),
            }
        },
    )
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        newer = NewVersion(live.monitor.store, running="0.3.0")
        newer.found = Release((0, 3, 1), "v0.3.1")
        live.monitor.newversion = newer
        text = (await c.get("/api/settings")).text
        for hidden in ("private", "192.0.2.9", "mon.test", str(tmp_path)):
            assert hidden not in text, hidden
        anonymous = (await c.get("/api/settings")).json()
        assert anonymous["limited"] is True and anonymous["ai"] is None
        assert anonymous["newer"] is None
        full = (await c.get("/api/settings", headers=bearer(live.token("admin-token")))).json()
        assert full["limited"] is False and full["newer"]["version"] == "0.3.1"
        assert full["ai"]["models"][0]["model"] == "/models/private.gguf"
        assert full["detectors"]["resources"]["disks"] == ["/srv/private"]
        assert full["links"]["url"] == "https://mon.test"


async def test_theme_files(tmp_path: Path) -> None:
    themes = tmp_path / "themes"
    themes.mkdir()
    (themes / "theme.css").write_text("a{}")
    (themes / "Inter.var.woff2").write_bytes(b"font")
    (themes / "bg.PNG").write_bytes(b"png")
    (themes / "notes.txt").write_text("no")
    (tmp_path / "outside.png").write_bytes(b"not a part of the theme")
    (themes / "out.png").symlink_to(tmp_path / "outside.png")
    (themes / "in.png").symlink_to(themes / "bg.PNG")
    (themes / "loop.png").symlink_to(themes / "loop.png")
    (themes / "folder.png").mkdir()
    config = make_config(tmp_path, server={"themes_dir": str(themes)})
    async with live_server(config) as live, raw_client(base_url=f"{live.url}/themes/") as c:
        font = await c.get("Inter.var.woff2")  # open, as the other files of the dashboard
        assert font.status_code == 200 and font.headers["content-type"] == "font/woff2"
        assert (await c.get("bg.PNG")).headers["content-type"] == "image/png"
        assert (await c.get("in.png")).content == b"png"
        for name in ("out.png", "loop.png", "folder.png", "notes.txt", "gone.png", ".x.png"):
            assert (await c.get(name)).status_code == 404, name
        assert (await c.get("theme.css")).text == "a{}"
        assert (await c.get("gone.css")).status_code == 200


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (b'{"status":"degraded","version":"1"}', "log in to the dashboard to see why"),
        (b'{"status":"degraded","reason":"cannot save"}', "cannot save"),
        (b"<html>not ours</html>", "HTTP Error 503"),
    ],
)
def test_health_says_where_to_see_why(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], answer: bytes, said: str
) -> None:
    class Opener:
        def open(self, request: Any, timeout: float) -> None:
            raise urllib.error.HTTPError(
                request.full_url, 503, "Service Unavailable", Message(), io.BytesIO(answer)
            )

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
    with pytest.raises(SystemExit) as ended:
        cli.main(["health"])
    assert ended.value.code == 1
    assert said in capsys.readouterr().err
