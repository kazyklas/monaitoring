"""The app's HTTP clients: no cookies, separate pools, their own limits and names."""

from __future__ import annotations

import asyncio
import re
import tempfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import pytest

import monaitoring
from monaitoring import __version__, clients
from monaitoring.app import create_app
from monaitoring.clients import new_client
from monaitoring.config import Config, NotifierConfig, ServerConfig
from monaitoring.detectors import http_probe
from monaitoring.fetch import fetch
from monaitoring.notifiers import Message, build_notifiers, send_within
from monaitoring.store import Store

from .conftest import live_server

USER_AGENT = f"monaitoring/{monaitoring.__version__} (+https://github.com/kazyklas/monaitoring)"


@dataclass
class Seen:
    """What a small web server was sent."""

    url: str = ""
    requests: list[tuple[str, dict[str, str]]] = field(default_factory=list)

    def headers(self, path: str) -> list[dict[str, str]]:
        return [h for p, h in self.requests if p == path]


@asynccontextmanager
async def web_app(
    answer: Callable[[str, dict[str, str]], tuple[str, list[str], str] | None],
    delay_s: float = 0,
) -> AsyncIterator[Seen]:
    """`answer(path, headers)` gives (status, extra headers, body), or None to hang."""
    seen = Seen()
    running: set[asyncio.Task[None]] = set()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        running.add(task)
        try:
            path = (await reader.readline()).split()[1].decode()
            headers: dict[str, str] = {}
            while line := (await reader.readline()).strip():
                name, _, value = line.decode("latin-1").partition(":")
                headers[name.lower()] = value.strip()
            await reader.readexactly(int(headers.get("content-length", 0)))
            seen.requests.append((path, headers))
            reply = answer(path, headers)
            if reply is None:
                await asyncio.Event().wait()
                return
            await asyncio.sleep(delay_s)
            status, extra, body = reply
            head = [f"HTTP/1.1 {status}", f"Content-Length: {len(body)}", "Connection: close"]
            writer.write("\r\n".join([*head, *extra, "", body]).encode())
            await writer.drain()
        except (ConnectionError, asyncio.CancelledError, asyncio.IncompleteReadError, IndexError):
            pass  # the client hung up, or the test is over
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0, backlog=600)
    seen.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    try:
        yield seen
    finally:
        server.close()
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


def ok(path: str, headers: dict[str, str]) -> tuple[str, list[str], str]:
    return "200 OK", [], "ok"


def config(tmp_path: Path, **sections: object) -> Config:
    detectors = {
        name: {"enabled": False}
        for name in ("systemd", "journal", "resources", "containers", "network", "tls", "pressure")
    }
    detectors.update(sections.pop("detectors", {}))  # type: ignore[call-overload]
    return Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "detectors": detectors,
            "images": {"enabled": False},
            **sections,
        }
    )


def message() -> Message:
    return Message("test", "title", "body", "default", None, {})


async def test_an_app_that_redirects_until_its_cookie_comes_back_is_up(tmp_path: Path) -> None:
    def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str]:
        if "visit=1" in headers.get("cookie", ""):
            return ok(path, headers)
        return "302 Found", ["Location: /", "Set-Cookie: visit=1; Path=/"], ""

    async with web_app(app) as site:
        cfg = config(tmp_path, probes=[{"name": "site", "url": site.url}])
        async with live_server(cfg) as live:
            probes = live.monitor.probe_detector
            assert probes is not None
            await probes.check()
            assert probes.last_ok == {"site": True}
            await probes.check()
            assert probes.last_ok == {"site": True}
    # Each check asks twice, and the first of the two never has a cookie.
    assert [h.get("cookie") for h in site.headers("/")] == [None, "visit=1", None, "visit=1"]


async def test_a_sign_in_on_a_sister_host_can_hand_a_cookie_back() -> None:
    """a -> b, which sets a cookie for their parent domain, -> back to a."""

    def site(request: httpx.Request) -> httpx.Response:
        if request.url.host == "b.example.test":
            return httpx.Response(
                302,
                headers={
                    "Location": "https://a.example.test/",
                    "Set-Cookie": "seen=1; Domain=example.test; Path=/",
                },
            )
        if "seen=1" in request.headers.get("cookie", ""):
            return httpx.Response(200)
        return httpx.Response(302, headers={"Location": "https://b.example.test/"})

    async with new_client(transport=httpx.MockTransport(site)) as client:
        resp = await fetch(
            client,
            "GET",
            "https://a.example.test/",
            deadline_s=10,
            max_bytes=0,
            truncate=True,
            follow_redirects=True,
        )
    assert resp.status_code == 200


async def test_a_cookie_of_one_check_is_not_sent_in_the_next(tmp_path: Path) -> None:
    async with web_app(ok) as other:

        def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str]:
            if path == "/set":
                return "302 Found", ["Location: /", "Set-Cookie: session=abc; Path=/"], ""
            return ok(path, headers)

        async with web_app(app) as first:
            probes_cfg = [
                {"name": "first", "url": first.url + "/set"},
                {"name": "other", "url": other.url},
            ]
            async with live_server(config(tmp_path, probes=probes_cfg)) as live:
                probes = live.monitor.probe_detector
                assert probes is not None
                await probes.check()
                await probes.check()
    assert [h.get("cookie") for h in first.headers("/set")] == [None, None]
    assert [h.get("cookie") for h in other.headers("/")] == [None, None]


async def test_a_cookie_that_cannot_be_sent_back_does_not_break_the_check(tmp_path: Path) -> None:
    """A cookie with letters outside ASCII: no header can carry it as it came."""

    def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str]:
        if path == "/":
            return "302 Found", ["Location: /next", "Set-Cookie: name=\u010d; Path=/"], ""
        return ok(path, headers)

    async with web_app(app) as site:
        cfg = config(tmp_path, probes=[{"name": "site", "url": site.url}])
        async with live_server(cfg) as live:
            probes = live.monitor.probe_detector
            assert probes is not None
            await probes.check()
            assert probes.last_ok == {"site": True}


async def test_hanging_probes_hold_back_neither_a_healthy_one_nor_an_alert(
    tmp_path: Path,
) -> None:
    def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str] | None:
        return None if path == "/hangs" else ok(path, headers)

    async with web_app(app) as site:
        probes_cfg = [{"name": f"p{i}", "url": site.url + "/hangs"} for i in range(130)]
        probes_cfg.append({"name": "healthy", "url": site.url + "/fine"})
        cfg = config(
            tmp_path,
            probes=probes_cfg,
            notify=[{"type": "webhook", "url": site.url + "/alert"}],
            detectors={"probes": {"timeout_s": 8}},
        )
        async with live_server(cfg) as live:
            probes = live.monitor.probe_detector
            assert probes is not None
            round_ = asyncio.create_task(probes.check())
            async with asyncio.timeout(30):
                while len(site.headers("/hangs")) < 100:  # noqa: ASYNC110
                    await asyncio.sleep(0.01)
            (notifier,) = live.monitor.outbox.notifiers.values()
            await send_within(notifier, message())
            assert site.headers("/alert") and not round_.done()
            await round_
            assert probes.last_ok["healthy"] is True
            assert not probes.last_ok["p0"]


async def test_a_probe_that_waits_for_its_turn_is_not_out_of_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert clients.MAX_PROBES_AT_ONCE < clients.CHECK_LIMITS.max_connections
    monkeypatch.setattr(http_probe, "MAX_PROBES_AT_ONCE", 2)

    def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str] | None:
        return None if path == "/hangs" else ok(path, headers)

    async with web_app(app) as site:
        probes_cfg = [{"name": f"p{i}", "url": site.url + "/hangs"} for i in range(4)]
        probes_cfg.append({"name": "healthy", "url": site.url + "/fine"})
        cfg = config(tmp_path, probes=probes_cfg, detectors={"probes": {"timeout_s": 2}})
        async with live_server(cfg) as live:
            probes = live.monitor.probe_detector
            assert probes is not None
            await probes.check()
            assert probes.last_ok["healthy"] is True
    assert [p for p, _ in site.requests] == ["/hangs"] * 4 + ["/fine"]


def notifier_config(kind: str, url: str, tmp_path: Path, timeout_s: float) -> dict[str, object]:
    out: dict[str, object] = {"type": kind, "name": kind, "url": url, "timeout_s": timeout_s}
    if kind == "ntfy":
        out["url"] = url + "/topic"
    if kind == "gotify":
        (tmp_path / "app-key").write_text("t" * 20)
        out["token_file"] = str(tmp_path / "app-key")
    return out


KINDS = ("ntfy", "gotify", "webhook")


async def test_ntfy_gotify_and_webhook_wait_as_long_as_their_own_timeout(tmp_path: Path) -> None:
    async with web_app(ok, delay_s=2) as server:
        cfg = config(
            tmp_path,
            notify=[notifier_config(k, server.url, tmp_path, 30) for k in KINDS],
            detectors={"probes": {"timeout_s": 0.5}},
        )
        async with live_server(cfg) as live:
            notifiers = live.monitor.outbox.notifiers.values()
            await asyncio.gather(*(send_within(n, message()) for n in notifiers))
    assert len(server.requests) == 3


@pytest.mark.parametrize("kind", KINDS)
async def test_a_short_notifier_timeout_counts_too(tmp_path: Path, kind: str) -> None:
    asked: list[object] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.extensions["timeout"])
        return httpx.Response(200)

    cfg = NotifierConfig.model_validate(notifier_config(kind, "https://ntfy.test", tmp_path, 7))
    async with httpx.AsyncClient(timeout=99, transport=httpx.MockTransport(answer)) as client:
        await build_notifiers([cfg], client)[0].send(message())
    assert asked == [{"connect": 7, "read": 7, "write": 7, "pool": 7}]


async def test_only_checks_send_the_user_agent(tmp_path: Path) -> None:
    def app(path: str, headers: dict[str, str]) -> tuple[str, list[str], str]:
        if path == "/v1/chat/completions":
            reply = '{"choices": [{"message": {"content": "hi"}}]}'
            return "200 OK", ["Content-Type: application/json"], reply
        return ok(path, headers)

    async with web_app(app) as server:
        cfg = config(
            tmp_path,
            probes=[{"name": "site", "url": server.url + "/probe"}],
            notify=[{"type": "webhook", "url": server.url + "/alert"}],
            models={"default": {"url": server.url + "/v1", "model": "m"}},
        )
        async with live_server(cfg) as live:
            monitor = live.monitor
            assert monitor.probe_detector is not None
            await monitor.probe_detector.check()
            await monitor.toolbox._t_http_check({"url": server.url + "/health"})
            (notifier,) = monitor.outbox.notifiers.values()
            await send_within(notifier, message())
            ((_, provider),) = monitor.diagnoser.chain(1)
            await provider.complete("s", [{"role": "user", "content": "u"}], json_output=False)
    agents = {path: h["user-agent"] for path, h in server.requests}
    assert agents["/probe"] == agents["/health"] == USER_AGENT
    assert agents["/alert"] == f"monaitoring/{__version__}"  # without the address of the checks
    assert not agents["/v1/chat/completions"].startswith("monaitoring")


async def test_all_clients_are_closed_also_when_one_cannot_be(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(config(tmp_path), start_background=False, store=Store(":memory:"))
    async with app.router.lifespan_context(app):
        monitor = app.state.monitor
        made = [monitor.client, monitor.send_client, monitor.ai_client]
        assert len({id(c) for c in made}) == 3

        async def broken() -> None:
            raise OSError("boom")

        monkeypatch.setattr(made[0], "aclose", broken)
    assert made[1].is_closed and made[2].is_closed
    assert "could not close" in caplog.text


def test_only_one_place_makes_http_clients() -> None:
    source = Path(monaitoring.__file__).parent
    makers = [
        str(path.relative_to(source))
        for path in sorted(source.rglob("*.py"))
        if re.search(r"\bAsyncClient\(|\bhttpx\.Client\(", path.read_text())
    ]
    assert makers == ["clients.py"]


async def test_an_answer_that_comes_too_late_leaves_no_traceback(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A request to a container engine is given up in the moment in which its answer arrives,
    as at a stop. Any other error in a callback is still written."""
    loop = asyncio.get_running_loop()
    asked: asyncio.Queue[asyncio.StreamWriter] = asyncio.Queue()

    async def engine(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readuntil(b"\r\n\r\n")
        await asked.put(writer)

    # Not tmp_path: the path of a unix socket is limited to about 100 bytes.
    with tempfile.TemporaryDirectory() as folder:
        server = await asyncio.start_unix_server(engine, f"{folder}/engine.sock")
        transport = httpx.AsyncHTTPTransport(uds=f"{folder}/engine.sock")
        config = Config(server=ServerConfig(state_dir=tmp_path))
        async with server, live_server(config), new_client(transport=transport) as client:
            request = asyncio.create_task(client.get("http://engine/containers/json"))
            writer = await asked.get()
            await asyncio.sleep(0.05)  # now the request waits for the socket
            writer.write(b"HTTP/1.1 200 OK\r\n")  # on its way before the loop looks again
            loop.call_soon(request.cancel)
            await asyncio.wait([request])
            await asyncio.sleep(0.05)
            assert request.cancelled()
            assert "Exception in callback" not in caplog.text
            loop.call_soon(int, "no number")
            await asyncio.sleep(0.05)
            assert "Exception in callback int" in caplog.text
            writer.close()
