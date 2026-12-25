"""The evidence about a website that is down (issue #68): the service behind it, the
proxy, the page and the certificate."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import httpx
import pytest

from monaitoring import evidence
from monaitoring.config import parse_config
from monaitoring.containers import ContainerInfo
from monaitoring.engine import Engine
from monaitoring.evidence import Collector, bundle_text, fit
from monaitoring.listeners import Listener
from monaitoring.models import ServiceLink, Severity, Signal, SignalStatus, utcnow
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.topology import Topology

SECRET_VALUE = "v" * 24


class Journal:
    available = True

    def __init__(self, logs: dict[str, list[str]] | None = None) -> None:
        self.logs = logs or {}
        self.asked: list[str] = []

    async def read(self, **kw: Any) -> list[str]:
        unit = kw.get("unit") or "errors"
        self.asked.append(unit)
        return self.logs.get(unit, [f"{unit} said something"])


class Units:
    async def unit_properties(self, unit: str) -> dict[str, object]:
        state = {"ActiveState": "failed", "SubState": "failed"}
        if unit == "wiki.service":
            state["Requires"] = ["db.service"]  # type: ignore[assignment]
        return state


class Containers:
    available = True

    def __init__(self, logs: dict[str, list[str]] | None = None) -> None:
        self.lines = logs or {}
        self.since: dict[str, datetime | None] = {}

    async def inspect(self, name: str) -> dict[str, Any]:
        if name == "gone":
            raise httpx.HTTPError("removed")
        return {"Name": f"/{name}", "State": {"Status": "exited", "ExitCode": 1}}

    async def ended(self, name: str, info: dict[str, Any]) -> str:
        return ""

    async def logs(self, name: str, tail: int = 100, since: datetime | None = None) -> list[str]:
        self.since[name] = since
        return self.lines.get(name, [f"log of {name}"])


class Redacting:
    def __call__(self) -> Redactor:
        return Redactor([("key", SECRET_VALUE)])


def box(name: str, **kw: Any) -> ContainerInfo:
    values: dict[str, Any] = {"state": "running", "status": "Up", **kw}
    return ContainerInfo(id=name, name=name, image="i", exit_code=None, **values)


async def collect(
    url: str = "http://127.0.0.1:8080/",
    *,
    message: str = "HTTP 502",
    status: int | None = 502,
    source: str = "probe",
    subject: str = "wiki",
    listening: tuple[Listener, ...] = (),
    containers: list[ContainerInfo] | None = None,
    units: list[str] | None = None,
    links: dict[str, list[ServiceLink]] | None = None,
    journal: Journal | None = None,
    http: httpx.AsyncClient | None = None,
    config: dict[str, Any] | None = None,
    details: dict[str, Any] | None = None,
    listeners: Callable[[], Any] | None = None,
    client: Containers | None = None,
    unverified: httpx.AsyncClient | None = None,
) -> dict[str, str]:
    cfg = parse_config({"probes": [{"name": "wiki", "url": url}], **(config or {})})
    store = Store(":memory:")
    topology = Topology(lambda: cfg.probes, lambda: [], "myhost", lambda: links or {})
    topology.saw_containers(containers or [])
    topology.saw_units(units or sorted({e.unit for e in listening}))
    topology.saw_listeners(listening)
    store.add_probe_result("wiki", utcnow(), False, 5, status, message)
    down = Signal(
        source=source,
        subject=subject,
        status=SignalStatus.FAILING,
        message=message,
        severity=Severity.MAJOR,
        ts=utcnow(),
        details=details or {},
    )
    [event] = Engine(store, cfg.notify_rules).process(down)
    collector = Collector(
        cfg,
        store,
        journal=journal or Journal(),  # type: ignore[arg-type]
        units=Units(),
        containers=client or Containers(),  # type: ignore[arg-type]
        redactor=Redacting(),
        topology=topology,
        http=http,
        listeners=listeners,
        unverified=unverified,
    )
    return await collector.collect(event.incident, utcnow())


def listener(port: int, unit: str, address: str = "127.0.0.1") -> Listener:
    return Listener(address, port, unit, False, datetime.fromisoformat("2026-01-10T10:00:00+00:00"))


WIKI = listener(8080, "wiki.service")


async def test_a_stopped_service_behind_a_website() -> None:
    journal = Journal()
    parts = await collect(listening=(WIKI,), journal=journal)
    assert "## wiki.service" in parts["unit_state"]
    assert "ActiveState=failed" in parts["unit_state"]
    assert "wiki.service said something" in parts["unit_logs"]
    assert "Requires db.service: failed/failed" in parts["dependencies"]
    assert (
        "wiki: served by: wiki.service (listens on 127.0.0.1:8080; last seen"
        in (parts["probe_history"])
    )


async def test_a_container_behind_a_website() -> None:
    parts = await collect(containers=[box("wiki", ports=(("0.0.0.0", 8080),))])
    assert "log of wiki" in parts["containers"]
    assert "served by: container wiki (published on 8080)" in parts["probe_history"]


async def test_nothing_found_is_said() -> None:
    parts = await collect()
    assert (
        "wiki: served by: not found; monaitoring could not see which service answers at "
        "http://127.0.0.1:8080"
    ) in parts["probe_history"]
    assert "unit_state" not in parts


async def test_one_container_that_is_gone_does_not_hide_the_others() -> None:
    found = [box("gone", ports=(("0.0.0.0", 8080),), compose="p/a"), box("db", compose="p/db")]
    parts = await collect(containers=found)
    assert "## gone\n(could not be read: HTTPError)" in parts["containers"]
    assert "## Compose project p\ndb: running (Up)" in parts["dependencies"]


async def test_at_most_20_neighbours() -> None:
    found = [box("web", compose="p/web", ports=(("0.0.0.0", 8080),))]
    found += [box(f"w{i}", compose=f"p/w{i}") for i in range(40)]
    parts = await collect(containers=found)
    assert parts["dependencies"].count(": running") == 20


@pytest.mark.parametrize("status", [502, None])
async def test_the_lines_of_the_proxy(status: int | None) -> None:
    url = "https://wiki.example.org/"
    journal = Journal(
        {
            "caddy.service": [
                "all is well",
                "handled wiki.example.org",
                "dial tcp 127.0.0.1:8080: connection refused",
                "something else: error",
            ]
        }
    )
    links = {"127.0.0.1:8080": [ServiceLink(url=url, source="caddy")]}
    parts = await collect(
        url,
        status=status,
        journal=journal,
        links=links,
        listening=(WIKI, listener(443, "caddy.service", "0.0.0.0")),
    )
    proxy = parts["unit_logs"].split("## caddy.service (the proxy")[1]
    assert "handled wiki.example.org" in proxy and "connection refused" in proxy
    assert "all is well" not in proxy
    assert "behind the proxy: https://wiki.example.org/ -> 127.0.0.1:8080" in parts["probe_history"]
    assert "served by: wiki.service" in parts["probe_history"]


PROXY = listener(443, "caddy.service", "0.0.0.0")


async def test_a_busy_website_does_not_hide_the_reason() -> None:
    url = "https://wiki.example.org/"
    reason = "wiki.example.org: dial tcp 127.0.0.1:8080: connection refused"
    log = [f"other error {i}" for i in range(30)] + [reason]
    log += [f"handled GET /{i} of wiki.example.org" for i in range(500)]
    parts = await collect(
        url,
        journal=Journal({"caddy.service": log}),
        links={"127.0.0.1:8080": [ServiceLink(url=url, source="caddy")]},
        listening=(WIKI, PROXY),
    )
    proxy = parts["unit_logs"].split("## caddy.service (the proxy")[1].split("\n")[1:]
    assert len(proxy) == 40 and reason in proxy
    assert [ln for ln in proxy if "other" in ln] == [f"other error {i}" for i in range(20, 30)]
    assert proxy[-1] == "handled GET /499 of wiki.example.org"


async def test_a_website_that_is_not_known_to_be_served_here() -> None:
    # A gateway error of somebody else's website: the errors of our proxy are not about it.
    url = "https://far.example.net/"
    log = ["blog.example.org: connection refused"]
    parts = await collect(url, listening=(PROXY,), journal=Journal({"caddy.service": log}))
    assert "the proxy" not in parts.get("unit_logs", "")
    log.append("far.example.net: no such host")
    parts = await collect(url, listening=(PROXY,), journal=Journal({"caddy.service": log}))
    assert "far.example.net: no such host" in parts["unit_logs"]
    assert "blog.example.org" not in parts["unit_logs"]


async def test_the_proxy_that_does_not_answer() -> None:
    url = "https://wiki.example.org/"
    parts = await collect(
        url,
        status=None,
        journal=Journal({"caddy.service": ["Stopped Caddy."]}),
        links={"127.0.0.1:8080": [ServiceLink(url=url, source="caddy")]},
        listening=(WIKI, PROXY),
    )
    assert "## caddy.service\nActiveState=failed" in parts["unit_state"]
    assert "(no line about it in that time)" in parts["unit_logs"]


async def test_a_proxy_in_a_container() -> None:
    url = "https://wiki.example.org/"
    client = Containers({"traefik": ["wiki.example.org 502 Bad Gateway", "all is well"]})
    before = utcnow()
    parts = await collect(
        url,
        links={"wiki:80": [ServiceLink(url=url, source="traefik")]},
        containers=[box("wiki"), box("traefik", ports=(("0.0.0.0", 443),))],
        client=client,
    )
    proxy = parts["containers"].split("## traefik (the proxy")[1]
    assert "Status=exited" in proxy and "502 Bad Gateway" in proxy and "all is well" not in proxy
    since = client.since["traefik"]
    assert since is not None and timedelta(0) < before - since < timedelta(minutes=6)


async def test_no_proxy_lines_for_a_500() -> None:
    url = "https://wiki.example.org/"
    parts = await collect(url, status=500, listening=(listener(443, "caddy.service", "0.0.0.0"),))
    assert "the proxy" not in parts.get("unit_logs", "")


async def page(
    web_server: Any, body: bytes, kind: str = "text/html", code: int = 500, **kw: Any
) -> str:
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        head = f"HTTP/1.1 {code} x\r\nContent-Type: {kind}\r\nConnection: close\r\n\r\n"
        writer.write(head.encode() + body)
        await writer.drain()

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        parts = await collect(f"{base}/", status=500, http=client, **kw)
    return parts["probe_history"]


async def test_the_text_of_the_page(web_server: Any) -> None:
    html = (
        "<html><head><style>p {x}</style><script>var a = 1</script></head><body>"
        f"<p>Database   connection failed</p><b>key {SECRET_VALUE}</b></body></html>"
    )
    got = await page(web_server, html.encode())
    assert "text from the website" in got
    assert "> Database connection failed key «redacted:key»" in got
    assert "var a" not in got and SECRET_VALUE not in got


async def test_a_secret_at_the_cut_is_redacted_first(web_server: Any) -> None:
    got = await page(web_server, ("a " * 245 + SECRET_VALUE).encode(), "text/plain")
    assert "vvvv" not in got


async def test_json_is_cut_at_500(web_server: Any) -> None:
    got = await page(web_server, b'{"error": "' + b"word " * 500 + b'"}', "application/json")
    text = "".join(ln[2:] for ln in got.split("\n") if ln.startswith("> "))
    assert '{"error":' in text and len(text) <= 500


async def test_not_text(web_server: Any) -> None:
    got = await page(web_server, b"\0\1\2", "image/png")
    assert "is not text (content type image/png)" in got


async def test_fine_again(web_server: Any) -> None:
    got = await page(web_server, b"welcome", code=200)
    assert "answers fine again now (HTTP 200)" in got and "welcome" not in got


async def test_http_check_off_opens_nothing(web_server: Any) -> None:
    got = await page(web_server, b"secret page", config={"diagnosis": {"http_check": "off"}})
    assert "secret page" not in got and "the page" not in got


async def test_a_page_that_never_ends(
    web_server: Any, drip: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(evidence, "PAGE_DEADLINE_S", 0.5)

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 500 x\r\nContent-Type: text/plain\r\n\r\nstill broken ")
        await drip(writer, b"more ")

    async with web_server(handle) as base, httpx.AsyncClient() as client:
        async with asyncio.timeout(60):
            parts = await collect(f"{base}/", status=500, http=client)
    assert "> still broken" in parts["probe_history"]


async def test_what_is_extra_has_one_time_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evidence, "WEB_BUDGET_S", 0.2)

    async def never() -> None:
        await asyncio.Event().wait()

    class Hanging(Journal):
        async def read(self, **kw: Any) -> list[str]:
            if kw.get("unit"):
                await asyncio.Event().wait()
            return []

    async with asyncio.timeout(60):
        parts = await collect(listening=(WIKI,), journal=Hanging(), listeners=never)
    assert evidence.TOO_SLOW in parts["unit_logs"]
    assert "served by: wiki.service" in parts["probe_history"]
    assert "signals" in parts


async def test_the_list_of_ports_leaves_time_for_the_log(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(evidence, "LISTENERS_S", 0.05)

    async def never() -> None:
        await asyncio.Event().wait()

    async with asyncio.timeout(60):
        parts = await collect(listening=(WIKI,), listeners=never)
    assert "wiki.service said something" in parts["unit_logs"]


async def test_a_certificate_and_the_unit_that_renews_it() -> None:
    journal = Journal({"acme-wiki.example.org.service": ["renewal failed: rate limited"]})
    parts = await collect(
        "https://wiki.example.org/",
        status=None,
        source="tls",
        subject="wiki.example.org:443",
        message="certificate expires in 2 days",
        details={"issuer": "R3", "names": ["wiki.example.org"]},
        units=["acme-other.example.org.service", "acme-wiki.example.org.service"],
        journal=journal,
    )
    assert "acme-wiki.example.org.service (renews certificates" in parts["unit_logs"]
    assert "rate limited" in parts["unit_logs"]
    assert "'issuer': 'R3'" in parts["signals"]


async def test_caddy_says_everything_in_one_log() -> None:
    log = ["renewing wiki.example.org: rate limited", "handled wiki.example.org", "renewing b.test"]
    parts = await collect(
        "https://wiki.example.org/",
        source="tls",
        subject="wiki.example.org:443",
        units=["caddy.service"],
        journal=Journal({"caddy.service": log}),
    )
    assert "## caddy.service (renews certificates" in parts["unit_logs"]
    assert log[0] in parts["unit_logs"]
    assert log[1] not in parts["unit_logs"] and log[2] not in parts["unit_logs"]


async def test_a_proxy_in_a_container_renews_certificates_too() -> None:
    log = ["Unable to obtain ACME certificate for domains [wiki.example.org]", "all is well"]
    parts = await collect(
        "https://wiki.example.org/",
        source="tls",
        subject="wiki.example.org:443",
        containers=[box("traefik", ports=(("0.0.0.0", 443),))],
        client=Containers({"traefik": log}),
    )
    shown = parts["containers"].split("## traefik (renews certificates")[1]
    assert log[0] in shown and log[1] not in shown


async def test_a_small_window_keeps_the_log_of_the_service_before_the_page(
    web_server: Any,
) -> None:
    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 500 x\r\nContent-Type: text/plain\r\n\r\n" + b"oh no " * 200)
        await writer.drain()

    log = [f"line {i} database connection refused {'x' * i}" for i in range(200)]
    async with web_server(handle) as base, httpx.AsyncClient() as client:
        port = int(base.rsplit(":", 1)[1])
        parts = await collect(
            f"{base}/",
            status=500,
            http=client,
            listening=(listener(port, "wiki.service"),),
            journal=Journal({"wiki.service": log}),
        )
    limit = 4096 * 3
    shown = fit(parts, limit).parts
    assert len(bundle_text(shown)) <= limit
    assert "served by: wiki.service" in shown["probe_history"]
    assert len(shown["unit_logs"]) > len(shown["probe_history"])


async def test_a_character_set_that_is_none(web_server: Any) -> None:
    got = await page(web_server, b"broken", "text/plain; charset=base64")
    assert "served by:" in got and "could not look" not in got


async def test_a_certificate_of_an_ipv6_address() -> None:
    parts = await collect(source="tls", subject="2001:db8::5:8443", status=None)
    assert "answers at https://[2001:db8::5]:8443" in parts["probe_history"]
