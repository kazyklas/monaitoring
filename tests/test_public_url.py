"""Issue #101: one address of the dashboard, and a link to it in every message."""

import json
import re
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest

from monaitoring.app import Monitor
from monaitoring.cli import main
from monaitoring.config import Config, NotifierConfig, ServerConfig, dashboard_url
from monaitoring.discovery import Discovery
from monaitoring.engine import Event, EventKind
from monaitoring.hosts import HostNames
from monaitoring.models import Signal, SignalStatus
from monaitoring.notifiers import Message, Outbox, build_notifiers, render
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.references import check_references
from monaitoring.store import Store
from tests.conftest import live_server
from tests.test_notifier_integrations import ncfg, opened

BASE = "https://mon.test"
FIX = "https://forge.test/me/nix/pull/7"

# Every channel type that sends over HTTP; email and apprise send by other means (below).
CHANNELS: dict[str, dict[str, Any]] = {
    "ntfy": {"url": "https://ntfy.test/t"},
    "gotify": {"url": "https://gotify.test", "token": "t" * 20},
    "webhook": {"url": "https://hook.test/x"},
    "pagerduty": {"token": "t" * 32},
    "incidentio": {"url": "https://io.test/x", "token": "t" * 20},
    "jsm": {"token": "t" * 20},
    "splunk_oncall": {"url": "https://splunk.test/x"},
    "slack": {"url": "https://slack.test/x"},
    "discord": {"url": "https://discord.test/x"},
    "teams": {"url": "https://teams.test/x"},
    "telegram": {"token": "t" * 20, "chat_id": "42"},
    "pushover": {"token": "t" * 20, "user_key": "u" * 20},
    "matrix": {"url": "https://matrix.test", "token": "t" * 20, "room_id": "!a:matrix.test"},
}
# Kind of message -> (incident id, the page it leads to)
KINDS = {
    "opened": (5, "/incidents/5"),
    "reopened": (5, "/incidents/5"),
    "escalated": (5, "/incidents/5"),
    "flapping": (5, "/incidents/5"),
    "improved": (5, "/incidents/5"),
    "recovered": (5, "/incidents/5"),
    "resolved": (5, "/incidents/5"),
    "expired": (5, "/incidents/5"),
    "baseline": (5, "/incidents"),
    "open_problems": (0, "/incidents"),
    "digest": (0, "/digest"),
    "channel_failing": (0, "/settings"),
    "test": (0, ""),
}
# On-call tools get only these, and two of them close an alert without any words.
PAGING = ("pagerduty", "incidentio", "jsm", "splunk_oncall")
PAGED = ("opened", "reopened", "escalated", "flapping", "improved", "test")
RESOLVED = ("recovered", "resolved", "expired")


def message(kind: str, incident_id: int, **kw: Any) -> Message:
    return Message(kind, "a title", "a body", "default", incident_id, {}, **kw)


async def wire(kind: str, msg: Message, **cfg: Any) -> str:
    """Everything this channel puts on the wire for one message."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if request.headers.get("content-type", "").startswith("application/x-www-form"):
            body = json.dumps(dict(httpx.QueryParams(body)))
        elif body:
            body = json.dumps(json.loads(body), ensure_ascii=False)
        seen.append(body)
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        [notifier] = build_notifiers([ncfg(kind, **{**CHANNELS[kind], **cfg})], client)
        await notifier.send(msg)
    return "\n".join(seen)


# Each channel with one kind, the other kinds on one channel, and the on-call tools closing.
@pytest.mark.parametrize(
    ("channel", "kind"),
    [(channel, "opened") for channel in CHANNELS]
    + [("discord", kind) for kind in KINDS if kind != "opened"]
    + [(channel, "recovered") for channel in PAGING],
)
async def test_every_channel_and_kind_links_to_its_page(channel: str, kind: str) -> None:
    incident_id, page = KINDS[kind]
    text = await wire(channel, message(kind, incident_id, public_url=BASE))
    if channel in ("pagerduty", "jsm") and kind in RESOLVED:
        assert BASE not in text  # only closes the alert, which carries the link already
        return
    link = BASE + page
    assert f'"{link}"' in text or f"{link}\\n" in text or f'href=\\"{link}' in text
    assert f"{BASE}//" not in text

    nothing = await wire(channel, message(kind, incident_id))
    assert "mon.test" not in nothing
    own = await wire(
        channel, message(kind, incident_id, public_url=BASE), base_url="https://own.test/"
    )
    assert f"https://own.test{page}" in own and "mon.test" not in own


@pytest.mark.parametrize("kind", ["opened", "digest", "test"])
def test_email_links_to_the_page(kind: str) -> None:
    incident_id, page = KINDS[kind]
    cfg = ncfg("email", smtp_host="mail.test", from_address="a@mon.invalid", to=["b@mon.invalid"])
    mail = EmailNotifier("email", cfg).build(message(kind, incident_id, public_url=BASE))
    assert f"\n\n{BASE}{page}\n\n" in mail.get_content()
    plain = EmailNotifier("email", cfg).build(message(kind, incident_id))
    assert "https://" not in plain.get_content()


@pytest.mark.parametrize("kind", ["opened", "digest", "test"])
async def test_apprise_links_to_the_page(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    bodies: list[str] = []

    class Fake:
        def __init__(self, **_: Any) -> None:
            pass

        def add(self, _: str) -> None:
            pass

        def __iter__(self) -> Iterator[Any]:
            return iter(())

        def notify(self, body: str, title: str) -> bool:
            bodies.append(body)
            return True

    module = type("apprise", (), {"Apprise": Fake, "AppriseAsset": lambda **_: None})
    monkeypatch.setitem(sys.modules, "apprise", module)
    async with httpx.AsyncClient() as client:
        [notifier] = build_notifiers([ncfg("apprise", urls=["json://apprise.test"])], client)
        incident_id, page = KINDS[kind]
        await notifier.send(message(kind, incident_id, public_url=BASE))
        await notifier.send(message(kind, incident_id))
    assert bodies == [f"a body\n{BASE}{page}", "a body"]


def diagnosed(store: Store, summary: str = "It broke") -> Event:
    event = opened(store)
    diagnosis = {"summary": summary, "probable_cause": "c" * 800, "pull_request": FIX}
    return Event(EventKind.OPENED, event.incident, True, diagnosis=diagnosis)


@pytest.mark.parametrize("channel", CHANNELS)
async def test_the_proposed_fix_survives_every_cut(channel: str) -> None:
    store = Store(":memory:")
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if request.headers.get("content-type", "").startswith("application/x-www-form"):
            body = json.dumps(dict(httpx.QueryParams(body)))
        sent.append(body)
        return httpx.Response(200, json={"ok": True})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        cfg = ncfg(channel, **CHANNELS[channel], min_severity="minor")
        box = Outbox(store, build_notifiers([cfg], client), Config().notify_rules)
        box.public_url = lambda: BASE
        box.enqueue(diagnosed(store, "<&" * 900))
        await box.deliver_pending()
    [text] = sent
    assert f"{BASE}/incidents/1" in text
    if channel not in ("incidentio", "splunk_oncall", "jsm", "pagerduty", "webhook"):
        assert FIX in text
    elif channel != "webhook":
        assert f"Proposed fix: {FIX}" in text
    else:
        data = json.loads(text)
        assert data["url"] == f"{BASE}/incidents/1" and data["pull_request_url"] == FIX
        assert data["body"].endswith(f"\nProposed fix: {FIX}") and len(data["body"]) <= 1500


def test_a_long_explanation_loses_the_end_of_the_cause_not_the_fix() -> None:
    event = opened(Store(":memory:"))
    fix = "Restart the disk check with systemctl start smartd"
    said = {"summary": "s" * 700, "probable_cause": "c" * 2000, "suggested_fix": [fix, "x"]}
    body = render(Event(EventKind.OPENED, event.incident, True, diagnosis=said))[1]
    summary, cause, steps, tail = body.split("\n")
    assert summary.endswith("s…") and cause.startswith("Cause: ccc") and cause.endswith("c…")
    assert steps == f"Fix: {fix}" and tail.startswith("major · affected: ")
    assert len(body) == 1500


async def test_a_pull_request_that_is_no_plain_link_is_left_out() -> None:
    for bad in ("javascript:alert(1)", "https://a.test/x y", "https://a.test/<!channel>", 7):
        text = await wire(
            "webhook",
            Message("opened", "t", "b", "default", 1, {"diagnosis": {"pull_request": bad}}),
        )
        assert json.loads(text)["pull_request_url"] is None
    assert json.loads(await wire("webhook", message("opened", 1)))["url"] is None


async def test_rows_written_before_the_update_get_the_link_when_sent() -> None:
    store = Store(":memory:")
    urls: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(json.loads(request.content)["url"])
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        notifiers = build_notifiers([ncfg("webhook", url="https://hook.test/x")], client)
        Outbox(store, notifiers, Config().notify_rules).enqueue(opened(store))
        after = Outbox(store, notifiers, Config().notify_rules)
        after.public_url = lambda: BASE
        assert await after.deliver_pending() == 1
    assert urls == [f"{BASE}/incidents/1"]


@pytest.mark.parametrize(
    ("written", "clean"),
    [
        ("https://mon.test", BASE),
        (" HTTPS://Mon.TEST./ ", BASE),
        ("https://mon.test:443/incidents/5", BASE),
        ("https://mon.test//", BASE),
        ("https://mon.test/settings/", BASE),
        ("https://mon.test/incidents", BASE),
        ("https://mon.test/digest", BASE),
        ("https://mon.test/services/probe/jf", BASE),
        ("http://mon.test:80", "http://mon.test"),
        ("http://MyHost.lan:9130/", "http://myhost.lan:9130"),
        ("http://192.0.2.1:9130", "http://192.0.2.1:9130"),
        ("http://[2001:DB8:0::1]:9130/", "http://[2001:db8::1]:9130"),
        ("https://bücher.test", "https://xn--bcher-kva.test"),
        ("https://Straße.test", "https://xn--strae-oqa.test"),
    ],
)
def test_the_forms_people_paste(written: str, clean: str) -> None:
    assert dashboard_url(written) == clean
    assert dashboard_url(clean) == clean


@pytest.mark.parametrize(
    ("written", "says"),
    [
        ("mon.test", "start it with"),
        ("ftp://mon.test", "start it with"),
        ("https://", "not a web address"),
        ("https://me:pw@mon.test", "user name"),
        ("https://mon.test/?a=1", "`?` or `#`"),
        ("https://mon.test/#x", "`?` or `#`"),
        ("https://mon.test/monaitoring/", "below a path"),
        ("https://mon.test/monaitoring/settings", "below a path"),
        ("https://mon .test", "not a web address"),
        ("https://mon.test:99999", "number from 1 to 65535"),
        ("https://mon.test:0", "number from 1 to 65535"),
        ("https://mon.test:abc", "number from 1 to 65535"),
        ("http://0.0.0.0:9130", "nobody can open"),
        ("http://[::]:9130", "nobody can open"),
        ("http://2001:db8::1", "brackets"),
        ("https://*.mon.test", "not a web address"),
    ],
)
def test_addresses_that_are_refused(written: str, says: str) -> None:
    with pytest.raises(ValueError, match=re.escape(says)) as caught:
        Config.model_validate({"server": {"public_url": written}})
    assert "me:pw" not in str(caught.value)
    assert ("brackets" in str(caught.value)) == (says == "brackets")


def found(settings: dict[str, Any]) -> list[tuple[str, str, str]]:
    """What the check of the config says about the two addresses of the dashboard."""
    problems = check_references(Config.model_validate(settings), files=False)
    return [
        (p.level, p.key, p.text) for p in problems if p.key.endswith(("public_url", "base_url"))
    ]


def test_an_old_base_url_never_stops_the_start(caplog: pytest.LogCaptureFixture) -> None:
    written = ["HTTPS://Mon.test/", "https://mon.test/below/", "http://0.0.0.0:9130"]
    settings = {
        "notify": [
            {"type": "webhook", "url": "https://hook.test/x", "base_url": b} for b in written
        ]
    }
    config = Config.model_validate(settings)
    assert [n.base_url for n in config.notify] == [BASE, *written[1:]]
    said = found(settings)
    assert [(level, key) for level, key, _ in said] == [
        ("warning", "notify[1].base_url"),
        ("warning", "notify[2].base_url"),
    ]
    assert "below a path" in said[0][2] and "nobody can open" in said[1][2]
    assert not any("mon.test" in text for _, _, text in said)  # never a value
    assert "base_url" not in caplog.text  # said once, by the check of the config
    assert ServerConfig(public_url="").public_url is None


@pytest.mark.parametrize("name", ["monaitoring.example.org", "dash.example.com", "example.org"])
def test_the_example_address_counts_as_not_set(name: str) -> None:
    settings = {"server": {"public_url": f"https://{name}"}}
    assert Config.model_validate(settings).server.public_url is None
    [(level, key, text)] = found(settings)
    assert (level, key) == ("warning", "server.public_url")
    assert "address from the example, so it counts as not set" in text


@pytest.mark.parametrize("host", ["localhost:9130", "127.0.0.1", "[::1]", "dash.localhost"])
def test_check_config_says_that_a_loopback_link_opens_only_here(
    host: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        f"server: {{public_url: 'http://{host}'}}\nnotify:\n"
        "  - {type: ntfy, url: 'https://ntfy.test/t'}\n"
    )
    path.chmod(0o600)
    check(path)
    out = capsys.readouterr()
    assert f"messages link to http://{host}" in out.out.splitlines()
    assert "hint: such a link opens only on this computer" in out.err
    [(level, _, _)] = found(
        {
            "server": {"public_url": f"http://{host}"},
            "notify": [{"type": "ntfy", "url": "https://ntfy.test/t"}],
        }
    )
    assert level == "hint"


def test_the_default_config_says_nothing_about_addresses() -> None:
    assert found({}) == []


class Recorder(BaseHTTPRequestHandler):
    """A webhook that keeps what it gets, and the admin API of a Caddy."""

    sent: ClassVar[list[dict[str, Any]]] = []
    proxy: ClassVar[dict[str, Any]] = {}

    def do_GET(self) -> None:
        self._answer(json.dumps(self.proxy).encode())

    def do_POST(self) -> None:
        self.sent.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
        self._answer(b"{}")

    def _answer(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@pytest.fixture
def recorder() -> Iterator[str]:
    Recorder.sent.clear()
    Recorder.proxy = caddy(("mon.test", "localhost:9130"))
    server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


async def test_apprise_says_that_the_text_is_plain_where_html_is_shown(recorder: str) -> None:
    """In a mail or in Telegram "<dir>" and the ends of the lines would vanish."""
    pytest.importorskip("apprise")
    said = Message("opened", "a < b", "Fix:\nrun `rm <dir>`", "default", 1, {})
    async with httpx.AsyncClient() as client:
        for query in ("?format=html", ""):
            url = f"{recorder.replace('http:', 'json:')}/x{query}"
            [notifier] = build_notifiers([ncfg("apprise", urls=[url])], client)
            await notifier.send(said)
    html, plain = (sent["message"] for sent in Recorder.sent)
    assert "&lt;dir&gt;" in html and "<br" in html
    assert plain == said.body


@pytest.mark.parametrize("public", [True, False])
def test_check_config_send_test_carries_the_address(
    public: bool, recorder: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """With the setting, and without it from the proxy, as the button does."""
    path = tmp_path / "c.yaml"
    server = f"state_dir: {tmp_path / 'state'}, allowed_hosts: [mon.test]"
    if public:
        server += f", public_url: {BASE}"
    path.write_text(
        f"server: {{{server}}}\n"
        f"discovery: {{caddy: {{enabled: true, admin_url: '{recorder}'}}}}\n"
        f"notify: [{{type: webhook, url: '{recorder}/hook'}}]\n"
    )
    path.chmod(0o600)
    with pytest.raises(SystemExit) as exit_:
        main(["check-config", str(path), "--send-test"])
    assert exit_.value.code == 0
    [body] = Recorder.sent
    assert body["url"] == BASE
    lines = capsys.readouterr().out.splitlines()
    link = next(i for i, line in enumerate(lines) if line.startswith("messages "))
    assert link < lines.index("webhook: ok") and lines[-1] == "config ok"


@pytest.mark.parametrize(
    ("listen", "allowed", "host", "public", "answered"),
    [
        # loopback, no list: the public name is added, others stay refused
        ("127.0.0.1", [], "mon.test", BASE, True),
        ("127.0.0.1", [], "other.test", BASE, False),
        ("127.0.0.1", [], "mon.test", None, False),
        # open to the network, no list: every name, as before
        ("0.0.0.0", [], "other.test", BASE, True),
        ("0.0.0.0", [], "other.test", None, True),
        # a list: it stays in force, plus the public name
        ("127.0.0.1", ["a.test"], "mon.test", BASE, True),
        ("127.0.0.1", ["a.test"], "a.test", BASE, True),
        ("127.0.0.1", ["a.test"], "other.test", BASE, False),
        ("0.0.0.0", ["a.test"], "mon.test", BASE, True),
        ("0.0.0.0", ["a.test"], "other.test", BASE, False),
        ("0.0.0.0", ["a.test"], "mon.test", None, False),
    ],
)
def test_the_public_name_is_answered_and_nothing_else_changes(
    listen: str, allowed: list[str], host: str, public: str | None, answered: bool
) -> None:
    names = HostNames(ServerConfig(listen=listen, allowed_hosts=allowed, public_url=public))
    assert (names.any_name or names.answers(f"{host}:443")[0]) is answered


# -- the guess from the reverse proxy ----------------------------------------------------


def caddy(*routes: tuple[str, str] | tuple[str, str, str]) -> dict[str, Any]:
    out = []
    for host, dial, *path in routes:
        match: dict[str, Any] = {"host": [host]}
        if path:
            match["path"] = [path[0]]
        handle = [{"handler": "reverse_proxy", "upstreams": [{"dial": dial}]}]
        out.append({"match": [match], "handle": handle})
    return {"apps": {"http": {"servers": {"s": {"listen": [":443"], "routes": out}}}}}


async def guess(
    proxy: dict[str, Any], tmp_path: Path, server: dict[str, Any] | None = None, **discovery: Any
) -> tuple[str | None, str | None]:
    settings = {"state_dir": str(tmp_path), "allowed_hosts": ["*"], **(server or {})}
    config = Config.model_validate(
        {"server": settings, "discovery": {"caddy": {"enabled": True, **discovery}}}
    )
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=proxy))
    async with httpx.AsyncClient(transport=transport) as client:
        monitor = Monitor(config, Store(":memory:"), client)
        await monitor.refresh_discovery()
        return monitor.dashboard_address()


@pytest.mark.parametrize("dial", ["localhost:9130", "127.0.0.1:9130", "[::1]:9130", ":9130"])
async def test_one_route_to_the_own_port_is_the_address(dial: str, tmp_path: Path) -> None:
    found = await guess(caddy(("mon.test", dial), ("jf.test", "localhost:8096")), tmp_path)
    assert found == (BASE, "caddy")


@pytest.mark.parametrize(
    "routes",
    [
        [],
        [("jf.test", "localhost:8096")],
        [("mon.test", "localhost:9130"), ("two.test", "127.0.0.1:9130")],
        [("mon.test", "192.0.2.77:9130")],  # another computer
        [("mon.test", "localhost:9130", "/api/*")],  # only a part of the name
        [("mon.test", "localhost:9130", "/mon/*")],
        [("localhost", "localhost:9130")],
        [("{env.DOMAIN}", "localhost:9130")],
    ],
)
async def test_no_certain_guess_no_link(routes: list[Any], tmp_path: Path) -> None:
    assert await guess(caddy(*routes), tmp_path) == (None, None)


async def test_the_guess_needs_a_name_that_is_answered(tmp_path: Path) -> None:
    proxy = caddy(("mon.test", "localhost:9130"))
    assert await guess(proxy, tmp_path, {"allowed_hosts": []}) == (None, None)
    assert await guess(proxy, tmp_path, {"allowed_hosts": ["mon.test"]}) == (BASE, "caddy")
    public = {"public_url": "https://set.test"}
    assert await guess(proxy, tmp_path, public) == ("https://set.test", "config")


@pytest.mark.parametrize(
    ("listen", "found"),
    [("127.0.0.1", False), ("0.0.0.0", True), ("192.0.2.5", True), ("192.0.2.6", False)],
)
async def test_an_upstream_by_address_counts_only_where_monaitoring_listens(
    listen: str, found: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("monaitoring.app.own_addresses", lambda: ["192.0.2.5", "192.0.2.6"])
    address, _ = await guess(caddy(("mon.test", "192.0.2.5:9130")), tmp_path, {"listen": listen})
    assert address == (BASE if found else None)


async def test_a_proxy_elsewhere_or_ignored_gives_no_guess(tmp_path: Path) -> None:
    proxy = caddy(("mon.test", "localhost:9130"))
    remote = {"admin_url": "http://192.0.2.9:2019"}
    assert await guess(proxy, tmp_path, **remote) == (None, None)
    assert await guess(proxy, tmp_path, ignore=["mon.test"]) == (None, None)


async def test_a_proxy_that_comes_later_and_one_that_goes_away() -> None:
    answers: list[dict[str, Any] | None] = [None, caddy(("mon.test", "localhost:9130")), None]

    def handler(_: httpx.Request) -> httpx.Response:
        now = answers.pop(0)
        return httpx.Response(503) if now is None else httpx.Response(200, json=now)

    cfg = Config.model_validate({"discovery": {"caddy": {"enabled": True}}}).discovery
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        discovery = Discovery(cfg, client)
        found = []
        for _ in range(3):
            await discovery.refresh([])
            found.append(discovery.dashboard_urls(9130, set(), set()))
    assert found == [[], [BASE], [BASE]]


async def test_https_and_the_redirect_from_http_are_one_address(tmp_path: Path) -> None:
    proxy = caddy(("mon.test", "localhost:9130"))
    servers = proxy["apps"]["http"]["servers"]
    servers["plain"] = {**servers["s"], "listen": [":80"]}
    assert await guess(proxy, tmp_path) == (BASE, "caddy")


def test_the_public_name_is_checked_in_the_form_browsers_send() -> None:
    names = HostNames(ServerConfig(public_url="https://straße.test"))
    assert names.answers("xn--strae-oqa.test")[0]
    assert not names.answers("strasse.test")[0]


HERE = {"handler": "reverse_proxy", "upstreams": [{"dial": "localhost:9130"}]}
ELSEWHERE = {"handler": "reverse_proxy", "upstreams": [{"dial": "localhost:8096"}]}
# `forward_auth`, as Caddy writes it out
LOGIN = {
    "handler": "reverse_proxy",
    "upstreams": [{"dial": "localhost:9091"}],
    "rewrite": {"method": "GET", "uri": "/api/verify"},
    "handle_response": [{"match": {"status_code": [2]}, "routes": []}],
}


def site(*inner: dict[str, Any], **match: Any) -> dict[str, Any]:
    """A site as a Caddyfile gives it: the host outside, its routes in a subroute."""
    route = {
        "match": [{"host": ["mon.test"], **match}],
        "handle": [{"handler": "subroute", "routes": list(inner)}],
        "terminal": True,
    }
    return {"apps": {"http": {"servers": {"s": {"listen": [":443"], "routes": [route]}}}}}


def does(*handlers: dict[str, Any], **match: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"handle": list(handlers)}
    if match:
        out["match"] = [match]
    return out


REWRITE = {"handler": "rewrite", "uri": "/metrics"}
REDIRECT = {"handler": "static_response", "status_code": 302}


@pytest.mark.parametrize(
    "proxy",
    [
        site(does(HERE)),
        site(does({"handler": "encode"}), does(LOGIN), does(HERE)),
        # a way past the login for one path: the start page does not take it
        site(does(HERE, path=["/api/events"]), does(LOGIN, HERE)),
        site(does(REDIRECT, path=["/old"]), does(HERE)),
        site(does({"handler": "headers"}, path=["/assets/*"]), does(HERE)),
    ],
)
async def test_a_caddy_route_about_the_host_alone_is_guessed(
    proxy: dict[str, Any], tmp_path: Path
) -> None:
    assert await guess(proxy, tmp_path) == (BASE, "caddy")


@pytest.mark.parametrize(
    "proxy",
    [
        site(does(HERE), method=["POST"]),
        site(does(HERE), remote_ip={"ranges": ["192.0.2.0/24"]}),
        site(does(HERE), path=["/*"]),
        site(does(HERE, method=["POST"])),
        site(does(HERE, path=["/api/events"])),
        site(does(HERE, path=["*/events"])),
        site(does(REWRITE), does(HERE)),
        site(does(REWRITE, HERE)),
        site(does({**HERE, "rewrite": {"uri": "/metrics"}})),
        site(does(REDIRECT, path=["/"]), does(HERE)),
        site(does(REWRITE, method=["GET"]), does(HERE)),
        site(does(ELSEWHERE), does(HERE)),
        site(does({"handler": "something_new"}), does(HERE)),
        site(does({**HERE, "upstreams": [*HERE["upstreams"], {"dial": "192.0.2.9:9130"}]})),
    ],
)
async def test_any_other_caddy_route_gives_no_guess(proxy: dict[str, Any], tmp_path: Path) -> None:
    assert await guess(proxy, tmp_path) == (None, None)


@pytest.mark.parametrize(
    ("rule", "middlewares", "found"),
    [
        ("Host(`mon.test`)", [], True),
        (" Host(`mon.test`) || Host(`MON.test`) ", [], True),
        ("Host(`mon.test`)", ["login", "secret@file"], True),
        ("Host(`mon.test`) || Host(`two.test`)", [], 2),
        ("Host(`mon.test`, `two.test`)", [], 2),
        ("Host(`mon.test`) && Path(`/api/events`)", [], False),
        ("Host(`mon.test`) && PathPrefix(`/api`)", [], False),
        ("Host(`mon.test`) && PathRegexp(`^/api$`)", [], False),
        ("Host(`mon.test`) && Method(`POST`)", [], False),
        ("Host(`mon.test`) && ClientIP(`192.0.2.0/24`)", [], False),
        ("PathPrefix(`/`) && !Host(`mon.test`)", [], False),
        ("!Host(`mon.test`)", [], False),
        ("HostRegexp(`mon.test`)", [], False),
        ("Host(`mon.test`)", ["rewrite"], False),
        ("Host(`mon.test`)", ["unheard-of"], False),
    ],
)
async def test_the_traefik_rules_that_are_guessed_from(
    rule: str, middlewares: list[str], found: int
) -> None:
    answers = {
        "/api/http/routers": [
            {
                "rule": rule,
                "service": "m",
                "provider": "file",
                "entryPoints": ["websecure"],
                "tls": {},
                "middlewares": middlewares,
            }
        ],
        "/api/http/services": [
            {"name": "m@file", "loadBalancer": {"servers": [{"url": "http://127.0.0.1:9130"}]}}
        ],
        "/api/http/middlewares": [
            {"name": "login@file", "type": "basicauth"},
            {"name": "secret@file", "type": "headers"},
            {"name": "rewrite@file", "type": "replacepath"},
        ],
    }
    cfg = Config.model_validate({"discovery": {"traefik": {"enabled": True}}}).discovery
    handler = httpx.MockTransport(lambda r: httpx.Response(200, json=answers.get(r.url.path, [])))
    async with httpx.AsyncClient(transport=handler) as client:
        discovery = Discovery(cfg, client)
        await discovery.refresh([])
    # two addresses are no guess: `dashboard_address` takes exactly one
    expected = [BASE, "https://two.test"] if found == 2 else [BASE] * found
    assert discovery.dashboard_urls(9130, set(), set()) == expected


# -- what people are told ----------------------------------------------------------------


def check(path: Path) -> None:
    with pytest.raises(SystemExit) as done:
        main(["check-config", str(path)])
    assert done.value.code == 0


@pytest.mark.parametrize(
    ("extra", "line"),
    [
        ("", "messages have no link: set server.public_url"),
        ("server: {public_url: 'https://mon.test/'}", "messages link to https://mon.test"),
        (
            "discovery: {caddy: {enabled: true}}",
            "messages have no link, unless the settings of Caddy have exactly one address "
            "for monaitoring: set server.public_url",
        ),
    ],
)
def test_check_config_says_where_messages_link(
    extra: str, line: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(f"{extra}\nnotify:\n  - type: ntfy\n    url: https://ntfy.test/t\n")
    path.chmod(0o600)
    check(path)
    assert line in capsys.readouterr().out.splitlines()


def test_check_config_with_own_addresses_and_without_channels(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "c.yaml"
    one = "  - {type: ntfy, url: 'https://ntfy.test/t', base_url: 'https://own.test'}\n"
    for text, line in (
        (f"notify:\n{one}", "messages link to the base_url of each channel"),
        (
            f"notify:\n{one}  - {{type: webhook, url: 'https://hook.test/x'}}\n",
            "messages have no link (except ntfy: own base_url): set server.public_url",
        ),
    ):
        path.write_text(text)
        path.chmod(0o600)
        check(path)
        assert line in capsys.readouterr().out.splitlines()
    path.write_text("{}\n")
    check(path)
    assert "link" not in capsys.readouterr().out


async def test_settings_and_the_test_message_use_the_address(tmp_path: Path) -> None:
    sent: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200)

    config = Config(
        server=ServerConfig(state_dir=tmp_path, public_url=BASE),
        notify=[
            NotifierConfig(type="webhook", url="https://hook.test/x"),  # type: ignore[arg-type]
            NotifierConfig(
                type="webhook",
                name="two",
                url="https://hook.test/y",  # type: ignore[arg-type]
                base_url="https://own.test",
            ),
        ],
    )
    async with (
        live_server(
            config, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        ) as live,
        httpx.AsyncClient() as client,
    ):
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        data = (await client.get(f"{live.url}/api/settings", headers=admin)).json()
        assert data["links"] == {"url": BASE, "source": "config", "own": ["two"]}
        assert (await client.post(f"{live.url}/api/notify/test", headers=admin)).is_success
        assert sorted(s["url"] for s in sent) == [BASE, "https://own.test"]
        named = await client.get(f"{live.url}/api/health", headers={"Host": "mon.test"})
        assert named.status_code == 200


async def test_one_setting_gives_a_link_from_a_real_signal(tmp_path: Path) -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200)

    config = Config(
        server=ServerConfig(state_dir=tmp_path, public_url=BASE),
        notify=[NotifierConfig(type="webhook", url="https://hook.test/x")],  # type: ignore[arg-type]
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        monitor = Monitor(config, Store(":memory:"), client)
        await monitor.emit(
            Signal(source="probe", subject="jf", status=SignalStatus.FAILING, message="down")
        )
        await monitor.outbox.deliver_pending()
    assert [s["url"] for s in sent] == [f"{BASE}/incidents/1"]
    assert [s["pull_request_url"] for s in sent] == [None]


def test_send_test_goes_on_when_the_proxy_answers_nonsense(
    recorder: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def broken(self: Discovery, configured: list[Any]) -> list[Any]:
        raise TypeError("not what was expected")

    monkeypatch.setattr(Discovery, "refresh", broken)
    path = tmp_path / "c.yaml"
    path.write_text(
        f"discovery: {{caddy: {{enabled: true, admin_url: '{recorder}'}}}}\n"
        f"notify: [{{type: webhook, url: '{recorder}/hook'}}]\n"
    )
    path.chmod(0o600)
    with pytest.raises(SystemExit) as exit_:
        main(["check-config", str(path), "--send-test"])
    assert exit_.value.code == 0
    assert Recorder.sent[0]["url"] is None
    assert "webhook: ok" in capsys.readouterr().out.splitlines()
