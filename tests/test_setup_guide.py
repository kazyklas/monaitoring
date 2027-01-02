"""`monaitoring init`: whole sessions in a pseudo terminal against small local servers."""

from __future__ import annotations

import ast
import json
import os
import pty
import random
import re
import select
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
from collections.abc import Iterator
from fcntl import ioctl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from monaitoring import service_install, setup_guide
from monaitoring.config import load_config, parse_config_text
from monaitoring.containers import parse_container
from monaitoring.references import check_references

ROOT = Path(__file__).parent.parent
EXAMPLE = (ROOT / "examples" / "monaitoring.yaml").read_bytes()
BOT = "12345678:" + "t" * 35
AI_KEY = "k" * 24
WAIT = 60.0  # for a slow and busy machine; nothing here takes this long when it works


class Fake(ThreadingHTTPServer):
    """ntfy, Telegram, Discord, a model server, the container API and two web pages."""

    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        self.seen: list[tuple[str, str, bytes, dict[str, str]]] = []
        self.fail_sends = 0  # that many messages are refused
        self.chats: list[dict[str, Any]] = [
            {"id": 42, "first_name": "Ada", "username": "ada_l", "type": "private"}
        ]
        self.webhook = False
        self.caddy: dict[str, Any] = {}
        self.models = [{"id": "tiny-chat"}, {"id": "nomic-embed-text"}]
        self.containers: list[dict[str, Any]] = []
        self.bad_models: set[str] = set()  # in the list, but they do not answer
        self.raw = b""  # every GET is answered with this
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def posts(self) -> list[tuple[str, bytes]]:
        return [(path, body) for method, path, body, _ in self.seen if method == "POST"]


class _Handler(BaseHTTPRequestHandler):
    server: Fake

    def log_message(self, *args: Any) -> None:
        pass

    def _say(self, status: int, data: Any, server: str = "") -> None:
        self._raw(status, json.dumps(data).encode(), server)

    def _raw(self, status: int, body: bytes, server: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if server:
            self.send_header("Server", server)
        self.end_headers()
        self.wfile.write(body)

    def version_string(self) -> str:
        return "Docker/27.0" if self.path.startswith("/containers") else "fake"

    def do_GET(self) -> None:
        self.server.seen.append(("GET", self.path, b"", dict(self.headers)))
        path = self.path.split("?")[0]
        if self.server.raw:
            return self._raw(200, self.server.raw)
        if path.endswith("/getMe"):
            if BOT not in path:
                return self._say(401, {"ok": False, "description": "Unauthorized"})
            return self._say(200, {"ok": True, "result": {"username": "my_test_bot"}})
        if path.endswith("/getUpdates"):
            if self.server.webhook:
                return self._say(409, {"ok": False, "description": "Conflict"})
            updates = [{"message": {"chat": c}} for c in self.server.chats]
            return self._say(200, {"ok": True, "result": updates})
        if path.endswith("/models"):
            return self._say(200, {"data": self.server.models})
        if path == "/containers/json":
            return self._say(200, self.server.containers)
        if path == "/config/":
            return self._say(200 if self.server.caddy else 404, self.server.caddy)
        if path == "/locked/":
            return self._say(401, {})
        if path.startswith("/broken"):
            return self._say(502, {})
        return self._say(200, {})

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.seen.append(("POST", self.path, body, dict(self.headers)))
        if self.path.endswith("/chat/completions"):
            if json.loads(body)["model"] in self.server.bad_models:
                return self._say(404, {"error": {"message": "not a chat model"}})
            answer = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
            return self._say(200, answer)
        if self.server.fail_sends > 0:
            self.server.fail_sends -= 1
            return self._say(403, {"ok": False, "description": "no\x1b[31m entry " + "x" * 200})
        return self._say(200, {"ok": True})


@pytest.fixture
def fake() -> Iterator[Fake]:
    server = Fake()
    yield server
    server.shutdown()
    server.server_close()


# Nothing of a test may reach a real service: what is not on this computer goes to a proxy
# that is not there.
_NO_INTERNET = {
    **{
        name: "http://127.0.0.1:1"
        for base in ("http_proxy", "https_proxy", "all_proxy")
        for name in (base, base.upper())
    },
    "no_proxy": "127.0.0.1,localhost",
    "NO_PROXY": "127.0.0.1,localhost",
}


class Session:
    """`monaitoring init` in a terminal of 80 columns. `expect` waits for a text."""

    def __init__(self, spec: dict[str, Any], env: dict[str, str] | None = None) -> None:
        self.master, slave = pty.openpty()
        ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        self.process = subprocess.Popen(
            [sys.executable, "-m", "tests.init_session", json.dumps(spec)],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=ROOT,
            start_new_session=True,
            env={**os.environ, "COLUMNS": "80", **_NO_INTERNET, **(env or {})},
        )
        os.close(slave)
        self.raw = b""
        self.at = 0

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8", "replace").replace("\r\n", "\n")

    def _read(self, timeout: float) -> bool:
        if not select.select([self.master], [], [], timeout)[0]:
            return True
        try:
            chunk = os.read(self.master, 65536)
        except OSError:
            return False
        self.raw += chunk
        return bool(chunk)

    def expect(self, what: str) -> str:
        """What was printed up to and including `what`, after the last expect."""
        deadline = time.monotonic() + WAIT
        while (found := self.text.find(what, self.at)) < 0:
            if time.monotonic() > deadline or not self._read(0.2):
                raise AssertionError(f"no {what!r} in:\n{self.text[self.at :]}")
        part, self.at = self.text[self.at : found + len(what)], found + len(what)
        return part

    def answer(self, after: str, text: str = "") -> str:
        """Wait for `after` and the prompt behind it, then type `text` and Enter."""
        part = self.expect(after)
        part += self.expect("> ")
        os.write(self.master, text.encode() + b"\n")
        return part

    def key(self, after: str, key: bytes) -> None:
        self.expect(after)
        self.expect("> ")
        os.write(self.master, key)
        if key == b"\x03":
            self.press_until_it_ends()

    def press_until_it_ends(self) -> None:
        """Ctrl+C again every few seconds, as a person would: Python does not see one that
        arrives in the instant before it starts to read."""
        deadline = time.monotonic() + WAIT
        while self.process.poll() is None and time.monotonic() < deadline:
            pause = time.monotonic() + 5
            while time.monotonic() < pause and self.process.poll() is None:
                if not self._read(0.1):
                    return
            if self.process.poll() is None:
                os.write(self.master, b"\x03")

    def end(self) -> int:
        deadline = time.monotonic() + WAIT
        while self._read(0.2) and self.process.poll() is None:
            assert time.monotonic() < deadline, self.text
        while select.select([self.master], [], [], 0.1)[0] and self._read(0):
            pass
        return self.process.wait(WAIT)

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        os.close(self.master)


@pytest.fixture
def start(tmp_path: Path, fake: Fake) -> Iterator[Any]:
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /data ext4 rw 0 0\nproc /proc proc\n")
    sessions: list[Session] = []

    def begin(env: dict[str, str] | None = None, **changes: Any) -> Session:
        nothing = "http://127.0.0.1:1"
        spec: dict[str, Any] = {
            "root": str(tmp_path / "root"),
            "sockets": [fake.url],
            "caddy": nothing,
            "traefik": nothing,
            "model_ports": [fake.server_address[1]],
            "ntfy": f"{fake.url}",
            "telegram": fake.url,
            "openai": f"{fake.url}/v1",
            "anthropic": fake.url,
            "address": "192.168.1.20",
            "mounts": str(mounts),
        }
        spec.update(changes)
        (tmp_path / "root").mkdir(exist_ok=True)
        sessions.append(Session(spec, env))
        return sessions[-1]

    yield begin
    for session in sessions:
        session.close()


def config_of(tmp_path: Path) -> Path:
    return tmp_path / "root" / "etc" / "monaitoring" / "config.yaml"


def loaded(path: Path, tmp_path: Path) -> Any:
    """The written config as the service would load it (the paths are those of the real
    system, so they are looked for below the scratch root), without a warning."""
    text = path.read_text()
    text = text.replace('"/etc/monaitoring/', f'"{tmp_path}/root/etc/monaitoring/')
    copy = tmp_path / "loaded.yaml"
    copy.write_text(text)
    copy.chmod(0o640)
    config = load_config(copy)
    bad = [p for p in check_references(config) if p.level in ("error", "warning")]
    # There is no user `monaitoring` here to own the files; the rest must be clean.
    assert not [p for p in bad if "claude" not in p.key], bad
    return config


def secret_file(tmp_path: Path, name: str) -> str:
    path = tmp_path / "root" / "etc" / "monaitoring" / name
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    return path.read_text().strip()


def to_question_one(s: Session) -> str:
    return s.expect("where should problems be sent?")


def quick_rest(s: Session, *, lan: str | None = "") -> None:
    """Questions 2 to 4 with their defaults."""
    s.answer("address to check")
    s.answer("which AI should explain problems?", str(NONE_AI))
    if lan is not None:
        s.answer("open the dashboard?", lan)


NONE_AI = 5  # with one model found: it, "OpenAI", "Claude", "another address", "none"


# -- whole sessions ---------------------------------------------------------------------------


def test_the_whole_way_with_ntfy(start: Any, tmp_path: Path, fake: Fake) -> None:
    fake.containers = [
        {
            "Id": "a" * 64,
            "Names": ["/web\x1b[2J" + "w" * 80],
            "State": "running",
            "Ports": [{"IP": "0.0.0.0", "PublicPort": fake.server_address[1], "Type": "tcp"}],
        }
    ]
    s = start()
    seen = s.expect("Question 1 of 4")
    assert "1 running, 1 failed" in seen and "Docker:" in seen and "Disks:      2" in seen
    s.answer("Your number [1]", "")
    s.answer("your own ntfy server", "")
    steps = s.expect("Press Enter")
    topic = re.search(r"mon-[a-z0-9]{12}", steps)
    assert topic
    s.expect("> ")
    os.write(s.master, b"\n")
    s.answer("Did it arrive?", "")
    s.answer("Which ones?", "")
    s.answer("address to check", f"{fake.url}/locked/")
    s.expect("asks for a password")
    s.answer("address to check", "")
    s.answer("which AI should explain problems?", "")  # the default: the model found here
    s.expect("It answered in")
    s.answer("open the dashboard?", "y")
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    s.expect("DOCTOR RAN")
    assert s.end() == 0

    out = s.text
    assert "\x1b[2J" not in out
    assert max(len(line) for line in out.split("Question 1")[0].splitlines()) <= 80
    assert out.count(topic[0]) == 1
    assert secret_file(tmp_path, "ntfy-url") == f"{fake.url}/{topic[0]}"
    written = config_of(tmp_path).read_text()
    assert topic[0] not in written
    assert stat.S_IMODE(config_of(tmp_path).stat().st_mode) == 0o640
    config = loaded(config_of(tmp_path), tmp_path)
    assert config.notify[0].type == "ntfy"
    assert [p.max_ok_status for p in config.probes] == [399, 499]
    assert len(config.probes[0].name) <= 60
    assert config.models.default and config.models.default.model == "tiny-chat"
    assert config.auth.read == "login" and config.server.listen == "192.168.1.20"
    assert config.server.public_url == "http://192.168.1.20:9130"
    assert (tmp_path / "root/etc/systemd/system/monaitoring.service").exists()
    assert any(topic[0].encode() in body for _, body in fake.posts())


def test_telegram_with_two_chats_and_a_wrong_token(start: Any, tmp_path: Path, fake: Fake) -> None:
    fake.chats = [
        {"id": 42, "first_name": "Ada", "type": "private"},
        {"id": -100200, "title": "Stranger\x1b]0;x\x07 group", "type": "group"},
    ]
    s = start()
    s.answer("Question 1 of 4", "2")
    s.answer("Paste the token here", "nonsense")
    s.answer("Paste the token here", "99999999:" + "u" * 35)
    s.expect("Telegram did not accept it")
    s.answer("Paste the token here", f"  '{BOT}'  ")
    s.answer("press Start")
    s.answer("Your number:", "")  # no default: a chat must be chosen
    s.answer("from 1 to 3", "2")
    s.answer("Did it arrive?", "")
    quick_rest(s)
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    s.expect("DOCTOR RAN")
    assert s.end() == 0
    assert BOT not in s.text and "\x07" not in s.text
    assert secret_file(tmp_path, "telegram-token") == BOT
    config = loaded(config_of(tmp_path), tmp_path)
    assert config.notify[0].chat_id == "-100200"
    assert BOT not in config_of(tmp_path).read_text()


def test_telegram_one_chat_and_a_webhook(start: Any, tmp_path: Path, fake: Fake) -> None:
    fake.webhook = True
    s = start(config=str(tmp_path / "c" / "config.yaml"))
    s.answer("Question 1 of 4", "2")
    s.answer("Paste the token here", BOT)
    s.answer("press Start")
    s.answer("Chat number", "abc")
    s.answer("Chat number", "-100555")
    s.answer("Did it arrive?", "")
    quick_rest(s)
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0
    assert load_config(tmp_path / "c" / "config.yaml").notify[0].chat_id == "-100555"


@pytest.mark.parametrize(
    ("choice", "channel"),
    [("1", "discord"), ("2", "discord"), ("3", "ntfy"), ("4", "discord"), ("5", None)],
)
def test_every_choice_when_it_did_not_arrive(
    start: Any, tmp_path: Path, fake: Fake, choice: str, channel: str | None
) -> None:
    fake.fail_sends = 1
    hook = f"{fake.url}/api/webhooks/1/" + "w" * 30
    s = start(config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "3")
    s.answer("Paste the webhook address", "not an address")
    s.answer("Paste the webhook address", hook)
    s.answer("Use it anyway?", "y")
    part = s.expect("What now?")
    assert "It could not be sent: HTTP 403" in part and "\x1b" not in part
    assert "x" * 201 not in part
    s.answer("Your number [1]", choice)
    if choice == "2":
        s.answer("Paste the webhook address", hook)
        s.answer("Use it anyway?", "y")
    if choice == "3":
        s.answer("Question 1 of 4", "1")
        s.answer("your own ntfy server")
        s.answer("Press Enter")
    if choice in ("1", "2", "3"):
        s.answer("Did it arrive?", "")
    quick_rest(s)
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0
    assert hook not in s.text
    config = load_config(tmp_path / "config.yaml")
    assert [n.type for n in config.notify] == ([channel] if channel else [])


def test_email_and_a_summary_that_is_changed(start: Any, tmp_path: Path, fake: Fake) -> None:
    s = start(config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "5")
    s.answer("Your e-mail address", "nobody")
    s.answer("Your e-mail address", "me@mail.test")
    s.answer("Mail server", "127.0.0.1")
    s.answer("Its port", "1")  # nothing listens there
    s.answer("How is the connection protected?", "")
    s.answer("Name to log in with")
    s.answer("Password", "p" * 16)
    s.expect("It could not be sent")
    s.answer("What now?", "2")  # type it again
    s.key("Your e-mail address", b"\x03")
    assert s.end() == 130


def test_the_summary_asks_a_question_again(start: Any, tmp_path: Path, fake: Fake) -> None:
    s = start(config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "7")
    quick_rest(s, lan="")
    s.answer("Enter = all right", "4")
    s.answer("open the dashboard?", "y")
    s.answer("Enter = all right", "9")
    s.answer("Enter = all right", "")
    s.answer("Do this?", "n")
    assert s.end() == 1
    assert "Stopped. Nothing was changed." in s.text
    assert not (tmp_path / "config.yaml").exists()


def test_an_ai_with_a_key(start: Any, tmp_path: Path, fake: Fake) -> None:
    fake.models = [{"id": "big-chat", "created": 2}, {"id": "old-chat", "created": 1}]
    s = start(config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "7")
    s.answer("address to check")
    s.answer("which AI should explain problems?", "3")  # two models, then OpenAI
    s.answer("API key", AI_KEY)
    s.answer("Which model?", "1")
    s.expect("It answered in")
    s.answer("open the dashboard?")
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0
    assert AI_KEY not in s.text
    key = tmp_path / "ai-key"
    assert key.read_text() == AI_KEY + "\n" and stat.S_IMODE(key.stat().st_mode) == 0o600
    model = load_config(tmp_path / "config.yaml").models.default
    assert model and model.model == "big-chat" and model.api_key_file == key
    assert AI_KEY not in (tmp_path / "config.yaml").read_text()


def test_a_model_that_does_not_answer(start: Any, tmp_path: Path, fake: Fake) -> None:
    """Another one is chosen; the key was right, so it is not asked again."""
    fake.models = [{"id": "gpt-9-pro"}, {"id": "gpt-9"}]
    fake.bad_models = {"gpt-9-pro"}
    s = start(config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "7")
    s.answer("address to check")
    s.answer("which AI should explain problems?", "3")
    s.answer("API key", AI_KEY)
    s.answer("Which model?", "1")
    s.expect("It did not answer")
    s.answer("What now?", "2")
    assert "API key" not in s.answer("Which model?", "2")
    s.expect("It answered in")
    s.answer("open the dashboard?")
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0
    model = load_config(tmp_path / "config.yaml").models.default
    assert model and model.model == "gpt-9" and model.api_key_file == tmp_path / "ai-key"


def test_claude_without_its_package_offers_another_choice(
    start: Any, tmp_path: Path, fake: Fake
) -> None:
    s = start(config=str(tmp_path / "config.yaml"), has_anthropic=False)
    s.answer("Question 1 of 4", "7")
    s.answer("address to check")
    s.answer("which AI should explain problems?", "3")
    s.expect("monaitoring[anthropic]")
    s.answer("which AI should explain problems?", str(NONE_AI))
    s.answer("open the dashboard?")
    s.key("Enter = all right", b"\x04")
    assert s.end() == 130
    assert not (tmp_path / "config.yaml").exists()


# -- stopping ---------------------------------------------------------------------------------

_STEPS = [
    ("Question 1 of 4", ""),
    ("your own ntfy server", ""),
    ("Press Enter", ""),
    ("Did it arrive?", ""),
    ("address to check", ""),
    ("which AI should explain problems?", str(NONE_AI)),
    ("open the dashboard?", ""),
    ("Enter = all right", ""),
    ("Do this?", ""),
]


@pytest.mark.parametrize(
    ("stop_at", "key"),
    [(i, b"\x03") for i in range(len(_STEPS))] + [(4, b"\x04")],
    ids=[f"ctrl-c-{i}" for i in range(len(_STEPS))] + ["ctrl-d-4"],
)
def test_stopping_at_a_question_changes_nothing(
    start: Any, tmp_path: Path, stop_at: int, key: bytes
) -> None:
    s = start()
    for after, text in _STEPS[:stop_at]:
        s.answer(after, text)
    s.key(_STEPS[stop_at][0], key)
    assert s.end() == 130
    assert "Stopped. Nothing was changed." in s.text
    assert not (tmp_path / "root" / "etc" / "monaitoring").exists()
    assert not (tmp_path / "root" / "etc" / "sysusers.d").exists()


def test_ctrl_c_at_a_hidden_question(start: Any, tmp_path: Path) -> None:
    s = start()
    s.answer("Question 1 of 4", "2")
    s.key("Paste the token here", b"\x03")
    assert s.end() == 130
    assert "Stopped. Nothing was changed." in s.text


@pytest.mark.parametrize(
    ("at", "written", "then"),
    [
        ("systemd-sysusers", False, "init again"),
        ("systemctl daemon-reload", True, "finish with: sudo"),
    ],
)
def test_ctrl_c_in_the_writing_and_a_second_run(
    start: Any, tmp_path: Path, at: str, written: bool, then: str
) -> None:
    s = start(interrupt_at=at)
    for after, text in _STEPS:
        s.answer(after, text)
    assert s.end() == 130
    assert then in s.text and "Traceback" not in s.text
    assert config_of(tmp_path).exists() == written

    again = start()
    if written:
        assert again.end() == 1
        assert "There is a config already" in again.text
        assert "install-service" in again.text and "doctor" in again.text
    else:
        for after, text in _STEPS:
            again.answer(after, text)
        again.expect("DOCTOR RAN")
        assert again.end() == 0
        loaded(config_of(tmp_path), tmp_path)


def test_caddy_is_found_and_its_port_is_not_offered(start: Any, tmp_path: Path, fake: Fake) -> None:
    port = fake.server_address[1]
    fake.caddy = {
        "apps": {
            "http": {
                "servers": {
                    "s": {
                        "listen": [":443"],
                        "routes": [
                            {
                                "match": [{"host": ["app.lan"]}],
                                "handle": [
                                    {
                                        "handler": "reverse_proxy",
                                        "upstreams": [{"dial": f"localhost:{port}"}],
                                    }
                                ],
                            }
                        ],
                    }
                }
            }
        }
    }
    fake.containers = [
        {
            "Id": "c" * 64,
            "Names": ["/app"],
            "State": "running",
            "Ports": [{"IP": "0.0.0.0", "PublicPort": port, "Type": "tcp"}],
        }
    ]
    s = start(config=str(tmp_path / "config.yaml"), caddy=fake.url, traefik=fake.url)
    seen = s.answer("Question 1 of 4", "7")
    assert "Caddy:      1 address" in seen
    part = s.answer("address to check")
    assert "Caddy answers here" in part and "These programs answer" not in part
    s.answer("which AI should explain problems?", str(NONE_AI))
    s.answer("open the dashboard?")
    s.answer("Enter = all right")
    s.answer("Do this?")
    assert s.end() == 0
    config = load_config(tmp_path / "config.yaml")
    assert config.discovery.caddy.enabled and not config.discovery.traefik.enabled
    assert not config.probes


# -- where it runs ----------------------------------------------------------------------------


def test_a_config_is_never_overwritten(start: Any, tmp_path: Path) -> None:
    mine = tmp_path / "config.yaml"
    mine.write_text("notify: []\n")
    s = start(config=str(mine))
    assert s.end() == 1
    assert "There is a config already" in s.text and "Question" not in s.text
    assert mine.read_text() == "notify: []\n"


def test_the_untouched_example_counts_as_none(start: Any, tmp_path: Path) -> None:
    config_of(tmp_path).parent.mkdir(parents=True)
    config_of(tmp_path).write_bytes(EXAMPLE)
    s = start()
    for after, text in _STEPS:
        s.answer(after, text)
    s.expect("DOCTOR RAN")
    assert s.end() == 0
    assert loaded(config_of(tmp_path), tmp_path).notify


def test_a_secret_file_that_is_there_is_not_touched(start: Any, tmp_path: Path) -> None:
    folder = config_of(tmp_path).parent
    folder.mkdir(parents=True)
    (folder / "ntfy-url").write_text("mine\n")
    s = start()
    for after, text in _STEPS:
        s.answer(after, text)
    assert s.end() == 0
    assert (folder / "ntfy-url").read_text() == "mine\n"
    assert secret_file(tmp_path, "ntfy-url-2").startswith("http://")


def test_nixos_writes_nothing(start: Any, tmp_path: Path, fake: Fake) -> None:
    s = start(nixos=True)
    for after, text in _STEPS[:-1]:
        s.answer(after, text)
    assert s.end() == 0
    assert "services.monaitoring = {" in s.text and "nixos-rebuild switch" in s.text
    assert 'url_file = "/etc/monaitoring/ntfy-url";' in s.text
    assert not (tmp_path / "root" / "etc" / "monaitoring").exists()

    # The command for a secret, run as it is printed, but in a scratch folder and as we are.
    line = next(line for line in s.text.splitlines() if line.startswith("sudo bash -c "))
    script = shlex.split(line)[-1]
    script = script.replace("/etc/monaitoring", str(tmp_path / "etc")).replace("chgrp", "true")
    subprocess.run(["bash", "-c", script], input=b"a b$c\n", check=True, timeout=WAIT)
    written = tmp_path / "etc" / "ntfy-url"
    assert written.read_bytes() == b"a b$c\n"
    assert stat.S_IMODE(written.stat().st_mode) == 0o640
    assert stat.S_IMODE(written.parent.stat().st_mode) == 0o755


def test_a_failed_step_says_how_to_finish(start: Any, tmp_path: Path) -> None:
    s = start(fail="systemctl enable")
    for after, text in _STEPS:
        s.answer(after, text)
    assert s.end() == 1
    assert "finish with: sudo" in s.text and "Traceback" not in s.text


def test_the_image_prints_the_config(start: Any, tmp_path: Path, fake: Fake) -> None:
    baked = tmp_path / "image.yaml"
    baked.write_text("server:\n  listen: 127.0.0.1   # host\n")
    s = start(image=True, env={"MONAITORING_IMAGE_CONFIG": str(baked)})
    for after, text in _STEPS[:-1]:
        s.answer(after, text)
    assert s.end() == 0
    shown = s.text.split("----- config/config.yaml -----\n")[1].split("----- end -----")[0]
    config = parse_config_text(shown)
    assert config.notify[0].url and "mon-" in str(config.notify[0].url)
    assert "chmod 0640" in s.text
    assert baked.read_text().startswith("server:")


def test_no_terminal(tmp_path: Path) -> None:
    for image, words in ((False, "needs a terminal"), (True, "add -it")):
        env = {**os.environ, "MONAITORING_IMAGE_CONFIG": "/x" if image else ""}
        done = subprocess.run(
            [sys.executable, "-m", "monaitoring", "init"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=env,
            timeout=WAIT,
        )
        assert done.returncode == 2 and words in done.stderr and not done.stdout


def test_not_root_says_the_line_before_any_question(start: Any) -> None:
    s = start(euid=1000)
    assert s.end() == 1
    assert "sudo /usr/local/bin/monaitoring init" in s.text and "Question" not in s.text


@pytest.mark.parametrize("address", ["203.0.114.7", "100.64.0.1", None])
def test_no_home_network_no_question(start: Any, tmp_path: Path, address: str | None) -> None:
    s = start(address=address, config=str(tmp_path / "config.yaml"))
    s.answer("Question 1 of 4", "7")
    quick_rest(s, lan=None)
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0
    assert "stays" in s.text and "open the dashboard?" not in s.text
    assert load_config(tmp_path / "config.yaml").server.listen == "127.0.0.1"


def test_without_utf_8(start: Any, tmp_path: Path, fake: Fake) -> None:
    fake.containers = [
        {
            "Id": "b" * 64,
            "Names": ["/caf\u00e9-\U0001f600"],
            "State": "running",
            "Ports": [{"IP": "0.0.0.0", "PublicPort": fake.server_address[1], "Type": "tcp"}],
        }
    ]
    env = {"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    s = start(config=str(tmp_path / "config.yaml"), env=env)
    s.answer("Question 1 of 4", "7")
    s.answer("Which ones?")
    quick_rest(s)
    s.answer("Enter = all right", "")
    s.answer("Do this?", "")
    assert s.end() == 0, s.text
    assert load_config(tmp_path / "config.yaml").probes


def test_other_programs_that_answer_with_json_that_is_too_deep(
    start: Any, tmp_path: Path, fake: Fake
) -> None:
    fake.raw = b"[" * 100_000
    s = start(config=str(tmp_path / "config.yaml"), caddy=fake.url, traefik=fake.url)
    seen = s.answer("Question 1 of 4", "7")
    assert "Traceback" not in seen and "Docker" not in seen and "Caddy" not in seen
    s.key("address to check", b"\x04")
    assert s.end() == 130


async def test_ports_of_databases_and_mail_are_not_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []

    async def status(url: str, deadline_s: float, local: bool) -> int:
        asked.append(url)
        return 200

    monkeypatch.setattr(setup_guide, "_probe_status", status)
    boxes = [
        parse_container(
            {
                "Id": f"{port:064}",
                "Names": [f"/box-{port}"],
                "State": "running",
                "Ports": [{"IP": "0.0.0.0", "PublicPort": port, "Type": "tcp"}],
            }
        )
        for port in (25, 5432, 6379, 8096, 9130)
    ]
    found = await setup_guide._published(boxes)
    assert asked == ["http://127.0.0.1:8096/"] and [f.name for f in found] == ["box-8096"]


def test_only_models_that_can_answer_are_offered() -> None:
    names = [
        "text-embedding-3-small",
        "gpt-8",
        "gpt-9-2026-01-01",
        "gpt-9",
        "gpt-7-2025-01-01",
        "gpt-image-2",
        "gpt-audio-2",
        "gpt-realtime-2",
        "gpt-9-search-api",
        "sora-2",
        "omni-moderation-latest",
        "computer-use-preview",
    ]
    data = [{"id": name, "created": number} for number, name in enumerate(names)]
    # The newest first; one with a date only when it has no plain name.
    assert setup_guide.model_ids({"data": data}) == ["gpt-7-2025-01-01", "gpt-9", "gpt-8"]


def test_everything_that_is_asked_hangs(start: Any, tmp_path: Path) -> None:
    silent = socket.create_server(("127.0.0.1", 0), backlog=50)  # accepts, says nothing
    url = f"http://127.0.0.1:{silent.getsockname()[1]}"
    try:
        s = start(
            config=str(tmp_path / "config.yaml"),
            sockets=[url],
            caddy=url,
            traefik=url,
            model_ports=[silent.getsockname()[1]],
        )
        started = time.monotonic()
        seen = s.expect("Question 1 of 4")
        assert time.monotonic() - started < 30
        assert "Docker" not in seen and "Caddy" not in seen
        s.key("Your number [1]", b"\x03")
        assert s.end() == 130
    finally:
        silent.close()


# -- YAML, Nix and the small parts -------------------------------------------------------------

_PIECES = [
    "a",
    " ",
    '"',
    "'",
    "''",
    "\\",
    "#",
    ": ",
    "- ",
    "{",
    "}",
    "[",
    "]",
    "${",
    "$",
    "$${",
    "\n",
    "\r",
    "\t",
    "|",
    ">",
    "&",
    "*",
    "!",
    "%",
    "@",
    "`",
    "\U0001f600",
    "\u00e9",
    "\x00",
    "\x1b",
    "\x7f",
    "\x85",
    "\u2028",
    "\ufeff",
    "null",
    "true",
    "0123",
    "12:30",
]


def random_texts(count: int) -> list[str]:
    chance = random.Random(64)
    return ["".join(chance.choices(_PIECES, k=chance.randint(0, 12))) for _ in range(count)]


def test_no_text_changes_the_structure_of_the_yaml() -> None:
    for text in random_texts(3000):
        data = {"probes": [{"name": text, "url": text}], "server": {"listen": text}}
        written = "\n".join(setup_guide.to_yaml(data))
        assert yaml.safe_load(written) == data, repr(text)


def test_our_loader_takes_any_name() -> None:
    for text in random_texts(300):
        name = setup_guide.clean(setup_guide.stripped(text)) or "x"
        data = {"probes": [{"name": name, "url": "http://127.0.0.1/"}]}
        config = parse_config_text(setup_guide.config_text(data))
        assert [p.name for p in config.probes] == [name], repr(text)


@pytest.mark.skipif(not shutil.which("nix-instantiate"), reason="nix is not installed")
def test_no_text_changes_the_structure_of_the_nix(tmp_path: Path) -> None:
    texts = [t.replace("\x00", "") for t in random_texts(400)]
    file = tmp_path / "x.nix"
    file.write_text(setup_guide.to_nix({"a": texts, "b": {"c": True, "d": 5}}))
    done = subprocess.run(
        ["nix-instantiate", "--eval", "--strict", "--json", "--readonly-mode", str(file)],
        capture_output=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stderr.decode(errors="replace")[:2000]
    assert json.loads(done.stdout) == {"a": texts, "b": {"c": True, "d": 5}}


def test_a_config_with_a_mistake_is_never_written() -> None:
    with pytest.raises(service_install.InstallError, match="This is a bug"):
        setup_guide.check_text('notify:\n  - type: "ntfy"\n')
    with pytest.raises(service_install.InstallError, match="This is a bug"):
        setup_guide.check_text("nonsense: 1\n")


def test_what_counts_as_a_home_network() -> None:
    kinds = {a: setup_guide.network_of(a) for a in ("10.1.2.3", "172.31.0.1", "fd00::1")}
    assert set(kinds.values()) == {"home"}
    assert setup_guide.network_of("8.8.8.8") == "public"
    assert setup_guide.network_of("127.0.0.1") == setup_guide.network_of("") == "none"


def test_the_running_service_never_loads_the_guide() -> None:
    package = ROOT / "src" / "monaitoring"
    for file in package.rglob("*.py"):
        if file.name in ("cli.py", "setup_guide.py"):
            continue
        for node in ast.walk(ast.parse(file.read_text())):
            names = []
            if isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(a.name for a in node.names)]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            assert not any("setup_guide" in n for n in names), file
