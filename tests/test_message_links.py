"""Links in messages that say "seen" or "mute 8 h" without a login (message_links.py)."""

import json
import logging
import re
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from monaitoring import message_links
from monaitoring.app import Monitor
from monaitoring.config import AuthConfig, Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import FOREVER, Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import Outbox, build_notifiers
from monaitoring.notifiers.base import Message
from monaitoring.notifiers.smtp import EmailNotifier
from monaitoring.redact import Redactor
from monaitoring.store import Store

from .conftest import live_server

PUBLIC = "http://dash.test"
LINK = re.compile(r"http://dash\.test/a/[0-9]+\.(?:ack|mute8h)\.[0-9]+\.[A-Za-z0-9_-]{22}")


class Service:
    """Every notifier service: keeps what was sent."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.answers: list[int] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.sent.append(json.loads(request.content))
        return httpx.Response(self.answers.pop(0) if self.answers else 200, json={"ok": True})


def ncfg(kind: str, **kw: object) -> NotifierConfig:
    return NotifierConfig(type=kind, **kw)  # type: ignore[arg-type]


NTFY = ncfg("ntfy", url="http://ntfy.test/topic")


def make_config(tmp_path: Path, *notify: NotifierConfig, **kw: object) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path, public_url=PUBLIC),
        notify=list(notify),
        **kw,  # type: ignore[arg-type]
    )


@asynccontextmanager
async def running(
    config: Config, service: Service
) -> AsyncIterator[tuple[httpx.AsyncClient, Monitor]]:
    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(service)) as outside,
        live_server(config, http_client=outside) as live,
        httpx.AsyncClient(base_url=live.url) as client,
    ):
        yield client, live.monitor


async def fail(monitor: Monitor, name: str = "shop", severity: str = "major") -> int:
    await monitor.emit(
        Signal(
            source="probe",
            subject=name,
            status=SignalStatus.FAILING,
            message="HTTP 503 <script>",
            severity=Severity(severity),
        )
    )
    return max(i.id for i in monitor.store.list_incidents())


async def emit_joined(monitor: Monitor, *names: str) -> None:
    """Things that fail of one cause: they are one incident with all of them in it."""
    for name in names:
        await monitor.emit(
            Signal(
                source="probe",
                subject=name,
                status=SignalStatus.FAILING,
                message="HTTP 503",
                severity=Severity.MAJOR,
                cause_marker="test:one-cause",
            )
        )


def path_of(monitor: Monitor, ident: int, action: str, ago: timedelta = timedelta()) -> str:
    incident = monitor.store.get_incident(ident)
    token = message_links.make(monitor.auth.sign_link, incident, action, utcnow() - ago)
    return f"/a/{token}"


async def test_only_a_link_that_we_signed_and_that_is_not_over_is_taken(tmp_path: Path) -> None:
    async with running(make_config(tmp_path), Service()) as (client, monitor):
        ident = await fail(monitor)
        other = await fail(monitor, "blog")
        good = path_of(monitor, ident, "ack")
        head, _, signature = good.rpartition(".")
        cookie = (monitor.auth.new_session() or "").rsplit(".", 1)[1]
        found = monitor.store.get_incident(ident)

        def about(**what: Any) -> str:
            changed = found.model_copy(update=what)
            return f"/a/{message_links.make(monitor.auth.sign_link, changed, 'ack', utcnow())}"

        wrong = [
            f"{head}.{'A' if signature[0] != 'A' else 'B'}{signature[1:]}",
            good.replace(".ack.", ".mute8h."),
            good.replace(f"/a/{ident}.", f"/a/{other}."),
            f"{head}.{cookie}",
            f"{head}.{cookie[:22]}",
            about(id=999),  # signed, but there is no such problem
            # Another problem had this number, before a backup of the database came back.
            about(opened_at=found.opened_at - timedelta(minutes=5)),
        ]
        answers = [await client.post(path) for path in wrong]
        assert {(r.status_code, r.text) for r in answers} == {(404, answers[0].text)}
        # Too old, and an end that only a wrong clock can have made.
        for ago in (timedelta(hours=25), -timedelta(hours=1)):
            late = await client.post(path_of(monitor, ident, "ack", ago))
            assert late.status_code == 410 and "Open the dashboard" in late.text
        assert not monitor.store.get_incident(ident).ack_by
        assert (await client.get(good)).status_code == 200


async def test_opening_a_link_changes_nothing_and_the_page_is_closed_down(tmp_path: Path) -> None:
    async with running(make_config(tmp_path), Service()) as (client, monitor):
        ident = await fail(monitor)
        monitor.store.set_title(ident, "shop: <script>alert(1)</script>")
        for action in ("ack", "mute8h"):
            path = path_of(monitor, ident, action)
            page = await client.get(path)
            head = await client.head(path)
            assert head.status_code == 200 and not head.content
            assert page.text.count("<button") == 1 and "<script" not in page.text
            assert "&lt;script&gt;" in page.text
            for r in (page, head):
                csp = r.headers["content-security-policy"]
                assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
                assert "unsafe-inline" not in csp
                assert r.headers["cache-control"] == "no-store"
                assert r.headers["referrer-policy"] == "no-referrer"
        found = monitor.store.get_incident(ident)
        assert not found.ack_by and not found.muted


async def test_seen_twice_is_the_same_and_the_history_says_who(tmp_path: Path) -> None:
    # The login for reading, a foreign Origin and no Origin: none of them is in the way.
    config = make_config(tmp_path, auth=AuthConfig(read="login"))
    async with running(config, Service()) as (client, monitor):
        ident = await fail(monitor)
        path = path_of(monitor, ident, "ack")
        first = await client.post(path)
        again = await client.post(path, headers={"Origin": "http://elsewhere.test"})
        assert first.status_code == again.status_code == 200 and first.text == again.text
        assert "You said that you have seen it" in first.text
        assert monitor.store.get_incident(ident).ack_by == "a link in a message"
        assert (await client.get(f"/api/incidents/{ident}")).status_code == 401
        token = (tmp_path / "admin-token").read_text().strip()
        detail = await client.get(
            f"/api/incidents/{ident}", headers={"Authorization": f"Bearer {token}"}
        )
        [press] = detail.json()["link_presses"]
        assert press["action"] == "ack" and set(press) == {"ts", "action", "until"}


async def test_a_link_mutes_once_and_never_shortens_a_mute(tmp_path: Path) -> None:
    async with running(make_config(tmp_path), Service()) as (client, monitor):
        ident = await fail(monitor)
        path = path_of(monitor, ident, "mute8h")
        first = await client.post(path)
        until = monitor.store.get_incident(ident).muted_until
        assert until is not None and timedelta(hours=7.9) < until - utcnow() <= timedelta(hours=8)
        again = await client.post(path)
        assert first.text == again.text and f"Quiet until {until.astimezone():%H:%M}" in first.text
        assert monitor.store.get_incident(ident).muted_until == until
        # Somebody unmutes on the dashboard: the old link cannot mute it again.
        monitor.store.unmute_incident(ident)
        assert "used already" in (await client.post(path)).text
        assert not monitor.store.get_incident(ident).muted
        monitor.store.mute_incident(ident, FOREVER)
        assert "until you unmute it" in (await client.post(path_of(monitor, ident, "mute8h"))).text
        assert monitor.store.get_incident(ident).muted_until == FOREVER


async def test_a_problem_that_is_over_or_critical_is_not_muted(tmp_path: Path) -> None:
    async with running(make_config(tmp_path), Service()) as (client, monitor):
        bad = await fail(monitor, "db", "critical")
        refused = await client.post(path_of(monitor, bad, "mute8h"))
        assert refused.status_code == 409 and "critical" in refused.text
        assert "<button" not in (await client.get(path_of(monitor, bad, "mute8h"))).text
        gone = await fail(monitor)
        monitor.engine.resolve_by_hand(gone, utcnow())
        for action in ("ack", "mute8h"):
            over = await client.post(path_of(monitor, gone, action))
            assert over.status_code == 200 and "over already" in over.text
        for ident in (bad, gone):
            found = monitor.store.get_incident(ident)
            assert not found.muted and not found.ack_by


async def test_a_mute_with_an_end_is_told_when_the_problem_becomes_critical(
    tmp_path: Path,
) -> None:
    """A link mute and a mute by hand (both 8 h, both made at major) end at critical: one
    message each, and the text says until when it was muted. A second critical is silent."""
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (client, monitor):
        by_link, by_hand = await fail(monitor), await fail(monitor, "blog")
        await client.post(path_of(monitor, by_link, "mute8h"))
        monitor.store.mute_incident(by_hand, utcnow() + timedelta(hours=8))
        await monitor.outbox.deliver_pending()
        service.sent.clear()
        for name in ("shop", "blog", "shop"):
            await fail(monitor, name, "critical")
        await monitor.outbox.deliver_pending()
        assert json.dumps(service.sent).count("You had muted this until") == 2
        assert not monitor.store.get_incident(by_link).muted
        assert not monitor.store.get_incident(by_hand).muted


async def test_a_mute_made_while_critical_stays_quiet_when_it_comes_back(tmp_path: Path) -> None:
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        ident = await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        monitor.store.mute_incident(ident, utcnow() + timedelta(hours=8))
        service.sent.clear()
        await fail(monitor, "shop", "major")
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        assert service.sent == []
        assert monitor.store.get_incident(ident).muted


async def test_a_watched_thing_muted_while_critical_stays_quiet(tmp_path: Path) -> None:
    """The severity of a thing is kept with its mute (what the API does), so a mute made at
    critical is not ended when the thing is back at major and critical again."""
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        now_severity = monitor.store.severity_of_key("probe:shop")
        assert now_severity is Severity.CRITICAL
        until = utcnow() + timedelta(hours=8)
        monitor.store.set_mute("probe:shop", until, "me", now_severity)
        service.sent.clear()
        await fail(monitor, "shop", "major")
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        assert service.sent == []
        assert monitor.store.key_muted("probe:shop", utcnow())


async def test_a_healthy_thing_muted_stays_quiet_when_it_becomes_critical(tmp_path: Path) -> None:
    """Muting a healthy service before working on it: no severity is kept, so a later
    critical problem does not end the mute."""
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        severity = monitor.store.severity_of_key("probe:shop")
        assert severity is None  # nothing of it fails
        monitor.store.set_mute("probe:shop", utcnow() + timedelta(hours=24), "me", severity)
        await monitor.outbox.deliver_pending()
        service.sent.clear()
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        assert service.sent == []
        assert monitor.store.key_muted("probe:shop", utcnow())


async def test_a_critical_thing_that_joins_a_muted_incident_is_told(tmp_path: Path) -> None:
    """The incident was muted at major. Another thing of the same cause joins it at critical:
    the mute ends, although that thing was not in the incident when the mute was made."""
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        await emit_joined(monitor, "shop")
        [ident] = [i.id for i in monitor.store.list_incidents()]
        monitor.store.mute_incident(ident, utcnow() + timedelta(hours=8))
        await monitor.outbox.deliver_pending()
        service.sent.clear()
        await monitor.emit(
            Signal(
                source="probe",
                subject="blog",
                status=SignalStatus.FAILING,
                message="HTTP 503",
                severity=Severity.CRITICAL,
                cause_marker="test:one-cause",
            )
        )
        await monitor.outbox.deliver_pending()
        assert len(monitor.store.subjects_of(ident)) == 2
        assert json.dumps(service.sent).count("You had muted this until") == 1
        assert not monitor.store.get_incident(ident).muted


async def test_a_mute_forever_is_never_told_when_it_becomes_critical(tmp_path: Path) -> None:
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        ident = await fail(monitor)
        monitor.store.mute_incident(ident, FOREVER)
        await monitor.outbox.deliver_pending()
        service.sent.clear()
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        assert service.sent == []
        assert monitor.store.get_incident(ident).muted


async def test_a_mute_of_a_watched_thing_ends_when_that_thing_becomes_critical(
    tmp_path: Path,
) -> None:
    """The thing that got worse decides: the mute of `probe:shop` ends for shop, and the
    incident with the two things is not muted any more when shop is critical."""
    service = Service()
    async with running(make_config(tmp_path, NTFY), service) as (_, monitor):
        await emit_joined(monitor, "shop", "blog")
        [ident] = [i.id for i in monitor.store.list_incidents()]
        assert len(monitor.store.subjects_of(ident)) == 2
        monitor.store.set_mute("probe:shop", utcnow() + timedelta(hours=8), "me", Severity.MAJOR)
        await monitor.outbox.deliver_pending()
        service.sent.clear()
        await fail(monitor, "shop", "critical")
        await monitor.outbox.deliver_pending()
        assert json.dumps(service.sent).count("You had muted this until") == 1
        assert monitor.store.key_muted("probe:shop", utcnow()) is False
        assert not monitor.store.get_incident(ident).muted


async def test_wrong_links_are_slowed_down_and_right_ones_are_not(tmp_path: Path) -> None:
    async with running(make_config(tmp_path), Service()) as (client, monitor):
        ident = await fail(monitor)
        codes = [(await client.post(f"/a/{ident}.ack.1.{'x' * 22}")).status_code for _ in range(12)]
        assert codes == [404] * 10 + [429] * 2
        assert (await client.post(path_of(monitor, ident, "ack"))).status_code == 200


async def test_each_of_the_five_channels_shows_the_links_its_way(tmp_path: Path) -> None:
    service = Service()
    mail = ncfg(
        "email", smtp_host="mail.test", from_address="m@monitor.test", to=["o@monitor.test"]
    )
    config = make_config(
        tmp_path,
        NTFY,
        ncfg("telegram", token="t" * 20, chat_id="1", url="http://telegram.test"),
        ncfg("slack", url="http://slack.test/x"),
        ncfg("discord", url="http://discord.test/x"),
    )
    async with running(config, service) as (_, monitor):
        await fail(monitor)
        assert await monitor.outbox.deliver_pending() == 4
    by_kind = {
        next(k for k in ("topic", "chat_id", "blocks", "embeds") if k in body): body
        for body in service.sent
    }

    ntfy = by_kind["topic"]["actions"]
    assert [(a["action"], a["label"], a.get("method"), a.get("clear")) for a in ntfy] == [
        ("http", "Seen", "POST", True),
        ("http", "Mute 8 h", "POST", True),
        ("view", "Open", None, None),
    ]
    assert all(LINK.fullmatch(a["url"]) for a in ntfy[:2])
    [row] = by_kind["chat_id"]["reply_markup"]["inline_keyboard"]
    assert [b["text"] for b in row] == ["Seen", "Mute 8 h"]
    assert all(LINK.fullmatch(b["url"]) for b in row)
    blocks = by_kind["blocks"]["blocks"]
    assert re.search(rf"<{LINK.pattern}\|Seen> · <{LINK.pattern}\|Mute 8 h>", str(blocks[2]))
    assert [b["type"] for b in blocks] == ["header", "section", "context", "actions"]
    assert len(blocks[3]["elements"]) == 1  # no new button: only "Open in monaitoring"
    text = by_kind["embeds"]["embeds"][0]["description"]
    assert re.search(rf"\[Seen\]\({LINK.pattern}\) · \[Mute 8 h\]\({LINK.pattern}\)$", text)

    message = Message(
        "opened",
        "t",
        "The body",
        "default",
        1,
        {},
        public_url=PUBLIC,
        buttons=(("Seen", "http://dash.test/a/one"), ("Mute 8 h", "http://dash.test/a/two")),
    )
    plain = EmailNotifier("mail", mail).build(message).get_content()
    assert plain.startswith(
        "The body\n\nSeen: http://dash.test/a/one\nMute 8 h: http://dash.test/a/two\n"
    )


TWO = (("Seen", "http://dash.test/a/one"), ("Mute 8 h", "http://dash.test/a/two"))
LINES = "Seen: http://dash.test/a/one\nMute 8 h: http://dash.test/a/two"


class FakeApprise:
    """Stands in for the package: keeps the body of what was sent."""

    bodies: list[str] = []

    class AppriseAsset:
        def __init__(self, **options: object) -> None: ...

    class Apprise:
        def __init__(self, asset: object) -> None: ...

        def add(self, url: str) -> None: ...

        def __iter__(self) -> Iterator[object]:
            return iter(())

        def notify(self, body: str, title: str) -> bool:
            FakeApprise.bodies.append(body)
            return True


@pytest.mark.parametrize("kind", ["teams", "gotify", "pushover", "matrix", "apprise"])
async def test_the_links_in_the_form_of_each_other_channel(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "apprise", FakeApprise)
    FakeApprise.bodies = []
    sent: list[bytes] = []

    def take(request: httpx.Request) -> httpx.Response:
        sent.append(request.content)
        return httpx.Response(200, json={})

    entry = {
        "teams": ncfg("teams", url="http://teams.test/x"),
        "gotify": ncfg("gotify", url="http://gotify.test", token="t" * 20),
        "pushover": ncfg("pushover", token="t" * 20, user_key="u" * 20),
        "matrix": ncfg("matrix", url="http://matrix.test", token="t" * 20, room_id="!r:test"),
        "apprise": ncfg("apprise", urls=["json://ntfy.test"], action_links=True),
    }[kind]
    message = Message(
        "opened", "t", "a_*<b " * 400, "default", 1, {}, public_url=PUBLIC, buttons=TWO
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(take)) as client:
        [notifier] = build_notifiers([entry], client)
        await notifier.send(message)

    page = f"{PUBLIC}/incidents/1"
    if kind == "teams":
        actions = json.loads(sent[0])["attachments"][0]["content"]["actions"]
        assert [(a["title"], a["url"]) for a in actions] == [("Open in monaitoring", page), *TWO]
    elif kind == "gotify":
        body = json.loads(sent[0])
        assert body["message"] == f"{message.body}\n\n{LINES}"
        assert "client::display" not in body["extras"]  # the app links plain text
    elif kind == "pushover":
        form = parse_qs(sent[0].decode())
        [text] = form["message"]
        assert len(text) == 1024 and text.endswith(f"…\n\n{LINES}")
        assert form["url"] == [page]
    elif kind == "matrix":
        body = json.loads(sent[0])
        assert body["body"].endswith(f"\n{page}\n\n{LINES}")
        assert (
            '<br><a href="http://dash.test/a/one">Seen</a> · '
            '<a href="http://dash.test/a/two">Mute 8 h</a>'
        ) in body["formatted_body"]
    else:
        assert FakeApprise.bodies == [f"{message.body}\n{page}\n\n{LINES}"]


async def test_a_reminder_keeps_its_matrix_id_when_the_links_are_new() -> None:
    paths: list[str] = []

    def take(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(200, json={})

    entry = ncfg("matrix", url="http://matrix.test", token="t" * 20, room_id="!r:test")
    async with httpx.AsyncClient(transport=httpx.MockTransport(take)) as client:
        [notifier] = build_notifiers([entry], client)
        for end in ("first", "second"):
            link = (("Seen", f"http://dash.test/a/{end}"),)
            await notifier.send(
                Message("reminder", "t", "b", "default", 1, {}, 7, PUBLIC, buttons=link)
            )
    assert paths[0] == paths[1]


@pytest.mark.parametrize(
    ("entry", "rules", "public", "expected"),
    [
        (NTFY, NotifyRules(), PUBLIC, ["Seen", "Mute 8 h"]),
        (NTFY, NotifyRules(), None, []),
        (NTFY, NotifyRules(action_links=False), PUBLIC, []),
        (ncfg("ntfy", url="http://ntfy.test/t", action_links=False), NotifyRules(), PUBLIC, []),
        (ncfg("ntfy", url="https://ntfy.sh/a-long-topic-name"), NotifyRules(), PUBLIC, []),
        (
            ncfg("ntfy", url="https://ntfy.sh/a-long-topic-name", action_links=True),
            NotifyRules(),
            PUBLIC,
            ["Seen", "Mute 8 h"],
        ),
        (ncfg("apprise", urls=["ntfys://ntfy.sh/topic"]), NotifyRules(), PUBLIC, []),
    ],
    ids=[
        "on",
        "no address",
        "off",
        "entry off",
        "public topic",
        "public topic, asked for",
        "apprise, not asked for",
    ],
)
def test_when_a_channel_gets_no_links(
    entry: NotifierConfig, rules: NotifyRules, public: str | None, expected: list[str]
) -> None:
    store = Store(":memory:")
    found = store_incident(store)
    got = message_links.buttons(
        kind="opened",
        incident_id=found,
        payload={},
        cfg=entry,
        rules=rules,
        base=public,
        incident=store.get_incident,
        sign=lambda _: "s" * 22,
        now=utcnow(),
    )
    assert [label for label, _ in got] == expected


def store_incident(store: Store, subject: str = "shop") -> int:
    [event] = Engine(store, NotifyRules()).process(
        Signal(source="probe", subject=subject, status=SignalStatus.FAILING, message="down")
    )
    return event.incident.id


def test_which_messages_get_links() -> None:
    store = Store(":memory:")
    one, two = store_incident(store), store_incident(store, "blog")

    def labels(kind: str, incident_id: int = one, listed: tuple[int, ...] = ()) -> list[str]:
        got = message_links.buttons(
            kind=kind,
            incident_id=incident_id,
            payload={"incidents": [{"id": i} for i in listed]},
            cfg=NTFY,
            rules=NotifyRules(),
            base=PUBLIC,
            incident=store.get_incident,
            sign=lambda _: "s" * 22,
            now=utcnow(),
        )
        return [label for label, _ in got]

    for kind in ("recovered", "resolved", "baseline", "open_problems", "digest", "test"):
        assert labels(kind) == []
    assert labels("reminder", 0, (one, two)) == []
    assert labels("reminder", 0, (one,)) == ["Seen", "Mute 8 h"]
    store.set_ack(one, "somebody")
    assert labels("escalated") == ["Mute 8 h"]
    store.mute_incident(one, FOREVER)
    assert labels("escalated") == []


async def test_the_address_is_stored_and_said_nowhere(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    service = Service()
    with caplog.at_level(logging.DEBUG):
        async with running(make_config(tmp_path, NTFY), service) as (client, monitor):
            logging.getLogger("uvicorn.access").addHandler(caplog.handler)
            try:
                ident = await fail(monitor)
                await monitor.outbox.deliver_pending()
                urls = [a["url"] for a in service.sent[0]["actions"][:2]]
                for url in urls:
                    path = url.removeprefix(PUBLIC)
                    assert (await client.post(path)).status_code == 200
                    await client.get(f"{client.base_url}/{path}/")  # doubled and closing slashes
                answers = [
                    (await client.get(route)).text
                    for route in (f"/api/incidents/{ident}", "/api/incidents", "/api/settings")
                ]
                dump = "\n".join(monitor.store._conn.iterdump())
            finally:
                logging.getLogger("uvicorn.access").removeHandler(caplog.handler)
    signatures = [url.rpartition(".")[2] for url in urls]
    assert '"POST /a HTTP' in caplog.text
    for text in (caplog.text, dump, *answers):
        assert not any(s in text for s in signatures) and "/a/" not in text
    # A proxy in front writes the whole path into its log, which monaitoring may read.
    assert signatures[0] not in Redactor()(f"GET {urls[0]} 200")


async def test_a_refused_message_goes_again_whole_and_without_the_links() -> None:
    service = Service()
    service.answers = [400]
    store = Store(":memory:")
    store_incident(store)
    async with httpx.AsyncClient(transport=httpx.MockTransport(service)) as client:
        box = Outbox(store, build_notifiers([NTFY], client), NotifyRules())
        box.sign_link = lambda _: "s" * 22
        box.public_url = lambda: PUBLIC
        found = store.list_incidents()[0]
        box.enqueue(Event(EventKind.OPENED, found, notify=True))
        assert await box.deliver_pending() == 1
    assert "actions" in service.sent[0] and "actions" not in service.sent[1]
    assert service.sent[1]["message"] == service.sent[0]["message"]  # not the short form


async def test_settings_say_who_gets_buttons_and_why_not(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from monaitoring.cli import _report_links

    config = make_config(tmp_path, NTFY, ncfg("webhook", url="http://hook.test/x"))
    async with running(config, Service()) as (client, monitor):
        token = (tmp_path / "admin-token").read_text().strip()
        auth = {"Authorization": f"Bearer {token}"}
        channels = (await client.get("/api/settings", headers=auth)).json()["notifiers"]
        hidden = (await client.get("/api/settings")).json()["notifiers"]
    assert [(c["buttons"], c["no_buttons"]) for c in channels] == [
        (True, None),
        (False, "this kind of channel gets no buttons"),
    ]
    assert hidden[1]["no_buttons"] == "log in to see this"
    _report_links(config)
    printed = capsys.readouterr().out
    assert "ntfy: buttons Seen and Mute 8 h" in printed
    assert "webhook: no buttons: this kind of channel" in printed
