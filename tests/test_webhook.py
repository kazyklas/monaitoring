"""The general webhook: what proves the sender (token, signature, headers), and that its
content is what the docs say."""

import base64
import hashlib
import hmac
import json
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, get_args

import httpx
import pytest

from monaitoring.config import NotifierConfig, NotifierType, NotifyRules, parse_config
from monaitoring.models import utcnow
from monaitoring.notifier_ids import fingerprint
from monaitoring.notifiers import WEBHOOK_EVENTS, Outbox, build_notifiers
from monaitoring.references import NOTIFIER_KEYS, check_references
from monaitoring.store import Store
from tests.test_notifiers import T0, cfg, opened, outbox

DOCS = Path(__file__).parents[1] / "website" / "docs" / "index.html"
KEY = b"k" * 32


def key_file(tmp_path: Path) -> Path:
    path = tmp_path / "signing"
    path.write_text("whsec_" + base64.b64encode(KEY).decode() + "\n")
    return path


def hook(**keys: object) -> NotifierConfig:
    return cfg("webhook", "https://hook.test/x", **keys)


async def deliver(box: Outbox, seen: list[httpx.Request], times: int = 1) -> None:
    box.enqueue(opened(box.store), utcnow())
    for _ in range(times):
        await box.deliver_pending(utcnow())


async def test_a_token_is_sent_as_a_bearer_token(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    store = Store(":memory:")
    # A user name in the address must not take the place of the token.
    entry = cfg("webhook", "https://user:pw@hook.test/x", token="t" * 20)
    box = outbox(store, [entry], lambda r: seen.append(r) or httpx.Response(204))
    await deliver(box, seen)
    [request] = seen
    assert request.headers["Authorization"] == "Bearer " + "t" * 20
    assert request.headers["User-Agent"].startswith("monaitoring/")
    assert request.headers["Content-Type"] == "application/json"


async def test_the_signature_is_over_the_bytes_that_are_sent(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    store = Store(":memory:")
    box = outbox(
        store,
        [hook(secret_file=key_file(tmp_path))],
        lambda r: seen.append(r) or httpx.Response(204),
    )
    await deliver(box, seen)
    [request] = seen
    message_id = request.headers["webhook-id"]
    stamp = request.headers["webhook-timestamp"]
    signed = f"{message_id}.{stamp}.".encode() + request.content
    expected = base64.b64encode(hmac.new(KEY, signed, hashlib.sha256).digest()).decode()
    assert request.headers["webhook-signature"] == f"v1,{expected}"
    assert abs(int(stamp) - utcnow().timestamp()) < 600
    assert "." not in message_id


async def test_a_message_keeps_its_id_at_the_next_try(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    answers = [503, 204, 204]
    database = tmp_path / "db"
    entry = hook(secret_file=key_file(tmp_path))

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(answers.pop(0))

    box = outbox(Store(database), [entry], handler)
    box.enqueue(opened(box.store), T0)
    await box.deliver_pending(T0)
    # After a restart: the random text is in the database.
    box = outbox(Store(database), [entry], handler)
    await box.deliver_pending(utcnow())
    box.enqueue(opened(box.store, "other"), T0)
    await box.deliver_pending(utcnow())
    first, again, other = [r.headers["webhook-id"] for r in seen]
    assert first == again != other


async def test_nothing_is_sent_without_the_key_to_sign_with(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    store = Store(":memory:")
    missing = tmp_path / "signing"
    box = outbox(
        store, [hook(secret_file=missing)], lambda r: seen.append(r) or httpx.Response(204)
    )
    await deliver(box, seen)
    assert not seen
    assert store.waiting_notifications("webhook", utcnow()) == 1
    assert "secret_file" in box._state("webhook").error
    assert box._state("webhook").refusals == 1
    key_file(tmp_path)  # it is read at each send
    box.note_success("webhook")
    await box.deliver_pending(utcnow())
    assert len(seen) == 1


async def test_headers_come_from_the_file_and_a_bad_line_is_named(tmp_path: Path) -> None:
    path = tmp_path / "headers"
    path.write_text("# for the receiver\n\nX-Api-Key: " + "a" * 20 + "\nX-Other: a: b\n")
    seen: list[httpx.Request] = []
    box = outbox(
        Store(":memory:"),
        [hook(headers_file=path)],
        lambda r: seen.append(r) or httpx.Response(204),
    )
    await deliver(box, seen)
    assert seen[0].headers["X-Api-Key"] == "a" * 20
    assert seen[0].headers["X-Other"] == "a: b"

    value = "v" * 20
    path.write_text(f"\n{value}\nHost: {value}\nAuthorization: {value}\nwebhook-id: {value}\n")
    entry = {"type": "webhook", "url": "https://hook.test/x", "token": "t" * 20}
    config = parse_config({"notify": [entry | {"headers_file": str(path)}]})
    problems = [p for p in check_references(config) if p.key == "notify[0].headers_file"]
    assert [p.text.split()[1] for p in problems] == ["2", "3", "4", "5"]
    assert not any(value in p.text for p in problems)
    box = outbox(Store(":memory:"), config.notify, lambda r: seen.append(r) or httpx.Response(204))
    await deliver(box, seen)
    assert len(seen) == 1


async def test_no_secret_in_errors_log_or_settings(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    bearer, value = "t" * 20, "h" * 20
    headers = tmp_path / "headers"
    headers.write_text(f"X-Api-Key: {value}\n")
    entry = hook(token=bearer, secret_file=key_file(tmp_path), headers_file=headers)
    encoded = base64.b64encode(KEY).decode()
    assert {bearer, value, encoded} <= set(entry.secrets())
    store = Store(":memory:")
    echo = f"{bearer} {value} {encoded}"
    box = outbox(store, [entry], lambda r: httpx.Response(401, text=echo))
    await deliver(box, [])
    # An unusable token file too: the error must not say what is in it.
    bad = tmp_path / "bad"
    bad.write_text(bearer + "\nsecond line")
    refused = outbox(Store(":memory:"), [hook(token_file=bad)], lambda r: httpx.Response(204))
    await deliver(refused, [])
    shown = caplog.text + box._state("webhook").error + refused._state("webhook").error
    config = parse_config({"notify": [entry.model_dump(mode="json", exclude_unset=True)]})
    shown += repr(check_references(config))
    for hidden in (bearer, value, encoded):
        assert hidden not in shown
    # Settings gets name, type and severity of a channel, and about its buttons.
    from monaitoring.app import NotifierInfo

    allowed = {"name", "type", "min_severity", "buttons", "no_buttons"}
    assert set(NotifierInfo.model_fields) == allowed


@pytest.mark.parametrize("kind", get_args(NotifierType))
def test_a_key_that_a_type_does_not_use_is_warned_about(kind: str) -> None:
    every: dict[str, Any] = {
        "url": "https://hook.test/x",
        "url_file": "/x",
        "action_links": True,
        "token": "t" * 20,
        "token_file": "/x",
        "secret_file": "/x",
        "headers_file": "/x",
        "urls": ["json://hook.test"],
        "source": "myhost",
        "chat_id": "1234",
        "thread_id": 1,
        "user_key": "u" * 20,
        "user_key_file": "/x",
        "device": "phone",
        "room_id": "!a:hook.test",
        "smtp_host": "mail.hook.test",
        "smtp_port": 25,
        "smtp_security": "tls",
        "username": "me",
        "password": "p" * 20,
        "password_file": "/x",
        "from_address": "a@hook.test",
        "to": ["b@hook.test"],
        "name": "n",
        "min_severity": "major",
        "base_url": "https://mon.test",
        "timeout_s": 5,
    }
    # A new key needs a line here and a type in the table.
    assert set(every) | {"type"} == set(NotifierConfig.model_fields)
    assert set(every) | {"type"} == set().union(*NOTIFIER_KEYS.values())
    config = parse_config({"notify": [every | {"type": kind}]})
    warned = {
        p.key.removeprefix("notify[0].")
        for p in check_references(config, files=False)
        if "does not use this" in p.text
    }
    assert warned == set(every) - NOTIFIER_KEYS[kind]


class _Tables(HTMLParser):
    """The cells of the body rows of each table with an id."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: dict[str, list[list[str]]] = {}
        self.open = ""
        self.cell = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self.open = dict(attrs).get("id") or ""
        elif self.open and tag == "tr":
            self.tables.setdefault(self.open, []).append([])
        elif self.open and tag == "td":
            self.tables[self.open][-1].append("")
            self.cell = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "table":
            self.open = ""
        elif tag == "td":
            self.cell = False

    def handle_data(self, data: str) -> None:
        if self.open and self.cell:
            self.tables[self.open][-1][-1] += data


async def test_the_docs_list_every_field_and_event() -> None:
    parser = _Tables()
    parser.feed(DOCS.read_text(encoding="utf-8"))
    rows = {name: [r for r in table if r] for name, table in parser.tables.items()}
    assert {r[0] for r in rows["webhook-events"]} == WEBHOOK_EVENTS

    seen: list[httpx.Request] = []
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(204))
    )
    box = Outbox(Store(":memory:"), build_notifiers([hook()], client), NotifyRules())
    await deliver(box, seen)
    sent = json.loads(seen[0].content)
    assert [r[0] for r in rows["webhook-fields"]] == list(sent)
    types = {str: "string", int: "number", dict: "object", type(None): "null"}
    for name, kind, *_ in rows["webhook-fields"]:
        assert types[type(sent[name])] in kind.split(" or "), name


def test_the_new_keys_do_not_change_the_fingerprint_of_an_old_entry() -> None:
    old = json.dumps({"type": "webhook", "url": "https://hook.test/x"}, sort_keys=True)
    expected = hmac.new(b"key", old.encode(), hashlib.sha256).hexdigest()
    assert fingerprint(hook(), "key") == expected
