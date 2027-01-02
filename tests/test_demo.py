"""`monaitoring demo`: the real dashboard on made-up data, and nothing else."""

from __future__ import annotations

import asyncio
import os
import signal
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
import uvicorn
from fastapi.routing import APIRoute

from monaitoring import message_links
from monaitoring.cli import main, server_config
from monaitoring.config import Config, ServerConfig
from monaitoring.demo import (
    BEFORE,
    OLD,
    OPEN,
    SERVICES,
    UNPLUGGED,
    Timing,
    config,
    create_demo_app,
)
from monaitoring.listener import open_sockets
from monaitoring.models import utcnow

from .conftest import live_server, raw_client

AT = datetime(2026, 3, 12, 9, 30, tzinfo=UTC)
AUTH = {"Authorization": "Bearer demo"}

# Runs `monaitoring demo` in its own process and reports whatever it must never do: connect,
# look up a name, start a program, or open a file (or the database) for writing.
GUARD = """
import os, sys
def guard(event, args):
    bad = None
    if event in ("socket.connect", "socket.sendto", "subprocess.Popen", "os.exec",
                 "os.system", "os.mkdir", "os.rename", "os.remove", "os.rmdir"):
        bad = True
    elif event == "socket.getaddrinfo":
        bad = args[0] not in ("127.0.0.1", None)
    elif event == "sqlite3.connect":
        bad = args[0] != ":memory:"
    elif event == "open" and isinstance(args[0], str) and not args[0].startswith("/dev/"):
        bad = bool((args[2] or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
    if bad:
        os.write(2, f"FORBIDDEN {event} {args!r}\\n".encode())
        raise PermissionError(event)
sys.addaudithook(guard)
from monaitoring.cli import main
main(sys.argv[1:])
"""


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _get(url: str) -> Any:
    """Wait for the server, however slow the machine."""
    deadline = time.monotonic() + 60
    while True:
        try:
            return httpx.get(url, timeout=10, trust_env=False).json()
        except httpx.TransportError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.1)


def test_the_command_connects_nowhere_and_writes_nothing(tmp_path: Path) -> None:
    port = _free_port()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "PYTHONDONTWRITEBYTECODE": "1",
        # A config and a state folder of the real program must not matter.
        "MONAITORING_STATE_DIR": str(tmp_path / "state"),
    }
    proc = subprocess.Popen(
        [sys.executable, "-c", GUARD, "demo", "--port", str(port)],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        overview = _get(f"{base}/api/overview")
        assert overview["host"] == "homeserver"
        names = {s["name"] for s in overview["services"]}
        assert {name for name, *_ in SERVICES} <= names
        assert overview["open_count"] == len(OPEN) + 1  # and the late job
        # The buttons: nothing is sent and no model is asked.
        sent = httpx.post(f"{base}/api/notify/test", headers=AUTH, trust_env=False).json()
        assert sent and all(r["ok"] for r in sent)
        for path, body in (("investigate", None), ("messages", {"text": "why?"})):
            r = httpx.post(
                f"{base}/api/incidents/{overview['incidents'][0]['id']}/{path}",
                headers=AUTH,
                json=body,
                trust_env=False,
            )
            assert r.status_code == 202
    finally:
        proc.send_signal(signal.SIGINT)
        out, err = proc.communicate(timeout=60)
    assert proc.returncode == 130
    assert "FORBIDDEN" not in err and "Traceback" not in err, err
    assert "The buttons ask for a key: demo" in out
    assert list(tmp_path.iterdir()) == []


@asynccontextmanager
async def demo_server(**kwargs: Any) -> AsyncIterator[tuple[str, Any]]:
    server = ServerConfig(listen="127.0.0.1")
    app = create_demo_app(server, **kwargs)
    uv = uvicorn.Server(server_config(app, config(server), port=0))
    uv.config.log_level = "warning"
    sockets = open_sockets(server, port=0)
    task = asyncio.create_task(uv.serve(sockets=sockets))
    try:
        while not uv.started:
            await asyncio.sleep(0.01)
            assert not task.done()
        yield f"http://127.0.0.1:{sockets[0].getsockname()[1]}", app
    finally:
        uv.should_exit = True
        await task


async def test_every_route_and_page_answers() -> None:
    async with demo_server(at=AT) as (base, app), raw_client(base_url=base) as c:
        called: set[tuple[str, str]] = set()

        async def call(method: str, path: str, url: str = "", *, ok: int = 200, **kw: Any) -> Any:
            called.add((method, path))
            r = await c.request(method, url or path, **kw)
            assert r.status_code == ok, (method, url or path, r.text)
            return r

        overview = (await call("GET", "/api/overview")).json()
        tab = (await call("GET", "/api/open")).json()
        assert tab == {"host": overview["host"], "open_count": overview["open_count"]}
        usage = (await call("GET", "/api/usage")).json()
        assert usage["entries"][0]["name"] == "container jellyfin" and not usage["reason"]
        incidents = (await call("GET", "/api/incidents")).json()
        assert len(incidents) == len(OPEN) + len(OLD) + len(UNPLUGGED) + 1  # and the late job
        unplugged = min(i["id"] for i in incidents if "network cable" in str(i["summary"]))
        detail = (await call("GET", f"/api/incidents/{unplugged}")).json()
        assert len(detail["diagnoses"][0]["result"]["group"]["others"]) == 4
        for row in incidents:
            url = f"/api/incidents/{row['id']}"
            detail = (await call("GET", "/api/incidents/{incident_id}", url)).json()
            assert row["summary"], row["title"]
            assert detail["signals"] and detail["evidence"]
            assert detail["diagnoses"][0]["quote_check"]["missing"] == [], row["title"]
        for row in incidents[:1]:
            await call(
                "GET", "/api/incidents/{incident_id}/case", f"/api/incidents/{row['id']}/case"
            )
        for summary in overview["services"]:
            url = f"/api/services/{quote(summary['key'], safe='')}"
            await call("GET", "/api/services/{name:path}", url)
        await call("GET", "/api/services")
        drives = (await call("GET", "/api/drives")).json()
        assert [d["health"] for d in drives] == ["good", "good", "worn"]
        health = (await call("GET", "/api/health")).json()
        assert health["status"] == "ok"
        coverage = (await call("GET", "/api/coverage")).json()
        assert {a["state"] for a in coverage["areas"]} == {"watching", "unset"}
        hide = "/api/coverage/suggestions/{ident}/hide"
        first_hint = f"/api/coverage/suggestions/{coverage['suggestions'][0]['id']}/hide"
        await call("POST", hide, first_hint, ok=204, headers=AUTH)
        assert (await c.get("/api/coverage")).json()["suggestions"] == []
        await call("DELETE", hide, first_hint, ok=204, headers=AUTH)
        images = (await call("GET", "/api/images")).json()
        assert images["counts"]["update_available"] == 1 and images["recreate_count"] == 1
        settings = (await call("GET", "/api/settings")).json()
        assert settings["notifiers"] and settings["models"]["escalation"]
        # Made up, and never the address of this computer.
        links = settings["links"]
        assert links["url"] == "https://monaitoring.example.org" and links["source"] == "config"
        assert settings["pressure_available"] and not settings["failing"]
        assert (await call("GET", "/api/settle")).json()["demo"] is True
        await call("GET", "/api/host-events")
        digests = (await call("GET", "/api/digests")).json()
        assert digests
        await call("GET", "/api/mutes")
        month = (await call("GET", "/api/host/history", "/api/host/history?hours=720")).json()
        series = {s["key"]: s["points"] for s in month["series"]}
        assert {"cpu", "memory", "disk:/srv/backup", "temp:k10temp/Tctl"} <= set(series)
        assert series["disk:/srv/backup"][0][1] < 70 < 90 < series["disk:/srv/backup"][-1][1]
        jobs = (await call("GET", "/api/jobs")).json()
        assert [j["state"] for j in jobs].count("late") == 1 and len(jobs) == 3
        forget = "/api/jobs/{name}"
        dump = "/api/jobs/database%20dump"
        assert (await c.delete(dump)).status_code == 401
        await call("DELETE", forget, dump, ok=204, headers=AUTH)
        for method in ("GET", "HEAD", "POST"):  # no job of the demo has a token
            await call(method, "/ping", "/ping/" + "x" * 20, ok=404)
            await call(method, "/ping/{rest:path}", f"/ping/{'x' * 20}/start", ok=404)
        for method in ("GET", "HEAD", "POST"):  # nobody was sent a link
            await call(method, "/a", "/a/1.ack.1." + "x" * 22, ok=404)
        demo = app.state.monitor  # its own key: nothing is sent, so nobody has a link
        link = message_links.make(
            demo.auth.sign_link, demo.store.get_incident(1), "mute8h", utcnow()
        )
        for method in ("GET", "HEAD", "POST"):
            await call(method, "/a", f"/a/{link}")
        await call("POST", "/internal/job", ok=401, json={})
        assert any(s["status"] == "muted" for s in overview["services"])

        first = overview["incidents"][0]["id"]
        url = f"/api/incidents/{first}"
        for method, action, ok, body in (
            ("POST", "investigate", 202, None),
            ("POST", "evidence", 409, None),  # the demo has an AI
            ("POST", "messages", 202, {"text": "why?"}),
            ("POST", "note", 204, {"text": "the router"}),
            ("POST", "ack", 200, None),
            ("POST", "mute", 200, {"hours": 1}),
            ("DELETE", "mute", 200, None),
            ("POST", "resolve", 200, None),
        ):
            path = "/api/incidents/{incident_id}/" + action
            refused = await c.request(method, f"{url}/{action}", json=body)
            assert refused.status_code == 401
            await call(method, path, f"{url}/{action}", ok=ok, headers=AUTH, json=body)
        jellyfin = (await c.get("/api/services/probe%3Ajellyfin")).json()
        assert jellyfin["memory_key"] == "container:jellyfin:memory"
        # One problem came before, and its page says what the owner wrote then.
        details = [(await c.get(f"/api/incidents/{i['id']}")).json() for i in incidents]
        assert any("service:ollama.service:memory" in d["memory_of"] for d in details)
        assert [d["last_time"]["text"] for d in details if d["last_time"]] == [BEFORE]
        explained = next(d for d in details if d["diagnoses"])
        ident = explained["diagnoses"][-1]["id"]
        path = "/api/incidents/{incident_id}/diagnoses/{diagnosis_id}/verdict"
        url = f"/api/incidents/{explained['incident']['id']}/diagnoses/{ident}/verdict"
        await call("POST", path, url, ok=204, headers=AUTH, json={"verdict": "right"})

        await call("POST", "/api/notify/test", headers=AUTH)
        tested = (await call("POST", "/api/models/test", headers=AUTH)).json()
        assert [(r["tier"], r["ok"]) for r in tested] == [(1, True), (2, True)]
        await call("POST", "/api/digest/send", ok=202, headers=AUTH)
        # Open, and nothing to warn about, also for a visitor without the key.
        session = (await call("GET", "/api/session")).json()
        assert session == {"read": "open", "signed_in": True, "actor": "demo", "exposed": False}
        await call("POST", "/api/session", ok=401, json={"token": "no"})
        await call("POST", "/api/session", ok=204, json={"token": "demo"})
        await call("DELETE", "/api/session", ok=204)
        await call("POST", "/api/mutes", headers=AUTH, json={"key": "probe:gitea"})
        await call(
            "DELETE", "/api/mutes/{key:path}", "/api/mutes/probe:gitea", ok=204, headers=AUTH
        )
        await call("POST", "/api/pause", headers=AUTH, json={"minutes": 30})
        assert (await c.get("/api/settle")).json()["cause"]["kind"] == "pause"
        await call("DELETE", "/api/pause", headers=AUTH)
        # Nobody has a token for these three.
        await call("POST", "/api/events", ok=401, headers=AUTH, json={"subject": "x"})
        await call(
            "POST", "/internal/unit-failed/{unit}", "/internal/unit-failed/a.service", ok=401
        )
        await call("POST", "/internal/mcp", ok=401, headers=AUTH, json={})
        await call("GET", "/api/checks")
        await call("GET", "/api/checks/yaml")
        made = (
            await call(
                "POST",
                "/api/checks",
                ok=201,
                headers=AUTH,
                json={"name": "s", "url": "https://demo.test/"},
            )
        ).json()
        await call(
            "PUT",
            "/api/checks/{check_id}",
            f"/api/checks/{made['id']}",
            headers=AUTH,
            json={"name": "s", "url": "https://demo.test/x"},
        )
        await call("POST", "/api/checks/undo", headers=AUTH)
        await call(
            "POST",
            "/api/checks/test",
            headers=AUTH,
            json={"name": "s", "url": "https://demo.test/"},
        )
        await call(
            "DELETE", "/api/checks/{check_id}", f"/api/checks/{made['id']}", ok=204, headers=AUTH
        )
        await call("GET", "/metrics", ok=404)
        await call("GET", "/themes/{name}", "/themes/theme.css")
        for page in (
            "/",
            "/incidents",
            f"/incidents/{first}",
            "/services/probe%3Ajellyfin",
            "/digest",
            "/images",
            "/settings",
        ):
            r = await c.get(page)
            assert r.status_code in (200, 503), page  # 503: the dashboard is not built

        # A new route needs a line above, so that it cannot forget the demo.
        known = {("GET", "/api/stream"), ("GET", "/internal/mcp"), ("DELETE", "/internal/mcp")}
        known.add(("GET", "/{path:path}"))
        missing = (
            {(m, r.path) for r in app.routes if isinstance(r, APIRoute) for m in r.methods}
            - called
            - known
        )
        assert not missing
        async with c.stream("GET", "/api/stream") as stream:
            assert stream.status_code == 200
            app.state.monitor.bus.close()


async def test_the_same_time_gives_the_same_data() -> None:
    seen = []
    for _ in range(2):
        async with demo_server(at=AT) as (base, _app), raw_client(base_url=base) as c:
            paths = ("/api/overview", "/api/incidents/1", "/api/images", "/api/digests")
            seen.append([(await c.get(p)).json() for p in paths])
    assert seen[0] == seen[1]


async def test_a_new_problem_opens_is_explained_and_ends() -> None:
    timing = Timing(begins_s=0.3, explained_s=3, over_s=1.5)
    async with demo_server(timing=timing) as (base, _app), raw_client(base_url=base) as c:

        async def until(want: Callable[[Any], bool]) -> Any:
            async with asyncio.timeout(60):
                while True:
                    rows = (await c.get("/api/incidents")).json()
                    live = [r for r in rows if "137" in r["title"]]
                    if live and want(live[0]):
                        return live[0]
                    await asyncio.sleep(0.05)

        row = await until(lambda r: r["state"] == "open")
        assert row["affected"] == ["jellyfin"] and row["summary"] is None
        await until(lambda r: r["state"] == "diagnosed" and r["summary"])
        await until(lambda r: r["state"] == "recovered")


async def test_the_real_program_shows_no_banner(tmp_path: Path) -> None:
    cfg = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    async with live_server(cfg) as live, raw_client(base_url=live.url) as c:  # type: ignore[attr-defined]
        assert (await c.get("/api/settle")).json()["demo"] is False
        r = await c.post("/api/digest/send", headers=AUTH)
        assert r.status_code == 401


def test_a_port_that_is_taken_is_said_in_one_sentence(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        with pytest.raises(SystemExit) as exc:
            main(["demo", "--port", str(taken.getsockname()[1])])
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "already in use" in err and "--port" in err and "Traceback" not in err


async def test_the_demo_says_how_much_the_model_saw() -> None:
    async with demo_server(at=AT) as (base, _), raw_client(base_url=base) as client:
        tier1 = (await client.get("/api/settings")).json()["models"]["default"]
        assert tier1["context"] == {"tokens": 8192, "source": "config"}
        seen = []
        for row in (await client.get("/api/incidents")).json():
            detail = (await client.get(f"/api/incidents/{row['id']}")).json()
            seen += [d["result"].get("seen") for d in detail["diagnoses"] if d["result"]]
    assert {"percent": 62, "window": 8192, "source": "config"} in seen


async def test_the_demo_shows_a_newer_release() -> None:
    async with demo_server(at=AT) as (base, _), raw_client(base_url=base) as client:
        newer = (await client.get("/api/settings")).json()["newer"]
    assert newer["version"] and newer["url"].endswith(f"/tag/v{newer['version']}")
