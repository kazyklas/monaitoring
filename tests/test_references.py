"""check-config looks at the files, folders, commands and extras the config names (#58)."""

import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args

import httpx
import pytest
import yaml
from pydantic import BaseModel

from monaitoring import references
from monaitoring.app import Monitor
from monaitoring.auth import load_or_create_token
from monaitoring.cli import main
from monaitoring.config import (
    Config,
    ConfigError,
    ProbeConfig,
    ProviderConfig,
    load_config,
    parse_config,
)
from monaitoring.config_errors import plain_types
from monaitoring.files import read_secret_file
from monaitoring.notifiers import build_notifiers, channel, send_test
from monaitoring.providers import ProviderError, _read_key, _read_seed
from monaitoring.redact import read_redact_file
from monaitoring.references import Problem, User, become, check_references, user_to_check_as
from monaitoring.store import Store

from .conftest import live_server


def check(tmp_path: Path, text: str, *args: str) -> int:
    path = tmp_path / "c.yaml"
    path.write_text(text)
    path.chmod(0o640)
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path), *args])
    return int(exc.value.code or 0)


@pytest.mark.parametrize(
    "entry",
    [
        "notify:\n  - type: ntfy\n    url_file: {gone}\n",
        "notify:\n  - type: ntfy\n    url: https://ntfy.test/t\n    token_file: {gone}\n",
        "models:\n  default:\n    api_key_file: {gone}\n",
        "site_notes: {gone}\n",
        "heartbeat:\n  url_file: {gone}\n",
        "models:\n  default:\n    provider: claude-code\n    command: {gone}\n",
    ],
)
def test_a_missing_file_or_command_is_not_ok(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], entry: str
) -> None:
    code = check(tmp_path, entry.format(gone=tmp_path / "gone"))
    out = capsys.readouterr()
    assert code == 1
    assert "config ok" not in out.out
    assert "cannot work" in out.out


@pytest.mark.parametrize("args", [(), ("--no-files",)])
def test_an_inline_ntfy_address_without_a_topic_is_an_error_but_loads(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: tuple[str, ...]
) -> None:
    text = "notify:\n  - type: ntfy\n    url: https://ntfy.test/\n"
    assert check(tmp_path, text, *args) == 1
    assert "line 3, notify[0].url: the ntfy address has no topic" in capsys.readouterr().err
    assert load_config(tmp_path / "c.yaml").notify[0].type == "ntfy"  # monaitoring starts


# -- every key that names a file ------------------------------------------------------------

FILE_KEYS = {
    "notify[0].url_file": "notify:\n  - type: webhook\n    url_file: {p}\n",
    "notify[0].secret_file": (
        "notify:\n  - type: webhook\n    url: {hook}\n    secret_file: {p}\n"
    ),
    "notify[0].headers_file": (
        "notify:\n  - type: webhook\n    url: {hook}\n    headers_file: {p}\n"
    ),
    "notify[0].token_file": "notify:\n  - type: ntfy\n    url: {hook}\n    token_file: {p}\n",
    "notify[0].user_key_file": (
        "notify:\n  - type: pushover\n    token: {t}\n    user_key_file: {p}\n"
    ),
    "notify[0].password_file": (
        "notify:\n  - type: email\n    smtp_host: mail.test\n    from_address: a@myhost.lan\n"
        "    to: [b@myhost.lan]\n    username: a\n    password_file: {p}\n"
    ),
    "models.default.api_key_file": "models:\n  default:\n    api_key_file: {p}\n",
    "models.escalation.fallbacks[0].api_key_file": (
        "models:\n  escalation:\n    fallbacks:\n      - api_key_file: {p}\n"
    ),
    "models.default.credentials_seed_file": (
        "models:\n  default:\n    provider: claude-code\n    command: /bin/sh\n"
        "    credentials_seed_file: {p}\n"
    ),
    "probes[0].headers_file": (
        "probes:\n  - name: a\n    url: http://a.test\n    headers_file: {p}\n"
    ),
    "site_notes": "site_notes: {p}\n",
    "jobs[0].token_file": "jobs:\n  - name: a\n    token_file: {p}\n",
    "heartbeat.url_file": "heartbeat:\n  url_file: {p}\n",
    "metrics.token_file": "metrics:\n  enabled: true\n  token_file: {p}\n",
    "nixos.token_file": (
        "nixos:\n  enabled: true\n  repo: https://git.test/o/r\n  token_file: {p}\n"
    ),
}


def put(tmp_path: Path, state: str) -> Path:
    path = tmp_path / "thing"
    if state == "folder":
        path.mkdir()
    elif state != "missing":
        path.write_bytes({"empty": b"", "not text": b"\xff\xfe\0\1", "denied": b"x"}[state])
    if state == "denied":
        path.chmod(0)
    return path


def problems(text: str) -> dict[str, Problem]:
    found = check_references(parse_config(yaml.safe_load(text)))
    return {p.key: p for p in found if p.level != "hint"}


@pytest.mark.parametrize("state", ["missing", "folder", "empty", "denied"])
@pytest.mark.parametrize("key", FILE_KEYS)
def test_every_file_key(tmp_path: Path, key: str, state: str) -> None:
    if state == "denied" and os.geteuid() == 0:
        pytest.skip("root may read everything")
    path = put(tmp_path, state)
    text = FILE_KEYS[key].format(p=path, t="t" * 20, hook="https://ntfy.test/t")
    found = problems(text)[key]
    assert found.level == ("warning" if state == "denied" else "error")
    assert found.path == str(path)
    assert str(path) not in found.text  # the dashboard shows the text
    if state == "denied":
        assert "may not read" in found.text


@pytest.mark.parametrize("key", ["notify[0].url_file", "heartbeat.url_file", "site_notes"])
def test_a_file_that_is_not_text(tmp_path: Path, key: str) -> None:
    text = FILE_KEYS[key].format(p=put(tmp_path, "not text"))
    assert problems(text)[key].level == "error"


def test_a_folder_on_the_way_that_is_closed_is_not_missing(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root may read everything")
    closed = tmp_path / "closed"
    closed.mkdir()
    (closed / "notes").write_text("x")
    closed.chmod(0)
    try:
        assert "may not read" in problems(f"site_notes: {closed / 'notes'}\n")["site_notes"].text
    finally:
        closed.chmod(0o700)


def test_a_pipe_is_never_waited_for(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    text = f"site_notes: {pipe}\nnotify:\n  - type: ntfy\n    url_file: {pipe}\n"
    assert check(tmp_path, text) == 1
    assert "a pipe" in capsys.readouterr().err


def test_every_path_of_the_config_is_looked_at() -> None:
    """A new key that names a file or folder must get its check in references.py."""

    def paths(model: type[BaseModel], at: str) -> set[str]:
        out: set[str] = set()
        for name, field in model.model_fields.items():
            for kind in plain_types(field.annotation):
                inner = get_args(kind) or (kind,)
                for part in inner:
                    if part is Path:
                        out.add(at + name)
                    elif isinstance(part, type) and issubclass(part, BaseModel):
                        out |= paths(part, f"{at}{name}.")
        return out

    looked_at = {re.sub(r"\[\d+\]|\.fallbacks\[0\]", "", key) for key in FILE_KEYS}
    looked_at |= {"models.escalation.api_key_file", "models.default.config_dir"}
    looked_at |= {"server.state_dir", "server.themes_dir", "redact.files", "checks.dir"}
    looked_at |= {"auth.admin_token_file", "auth.hook_token_file", "auth.proxy_secret_file"}
    found = paths(Config, "")
    # The fallbacks of a tier and the second tier go through the same code.
    found = {k for k in found if ".fallbacks." not in k}
    found = {
        k
        for k in found
        if not (k.startswith("models.escalation.") and k.replace("escalation", "default") in found)
    }
    assert found - looked_at == set()


@pytest.mark.parametrize("key", ["admin_token_file", "hook_token_file"])
def test_a_token_file_that_monaitoring_makes_itself(tmp_path: Path, key: str) -> None:
    assert problems(f"auth:\n  {key}: {tmp_path / 'new' / 'token'}\n") == {}
    (tmp_path / "file").write_text("x")
    for bad in (tmp_path, tmp_path / "file" / "token"):
        [found] = problems(f"auth:\n  {key}: {bad}\n").values()
        assert found.level == "error"


def test_folders(tmp_path: Path) -> None:
    gone = tmp_path / "gone"
    (tmp_path / "file").write_text("x")
    assert problems(f"server:\n  themes_dir: {gone}\n")["server.themes_dir"].level == "error"
    assert problems(f"server:\n  state_dir: {gone}\n") == {}
    state = problems(f"server:\n  state_dir: {tmp_path / 'file' / 'x'}\n")
    assert state["server.state_dir"].level == "error"
    assert "relative" in problems("server:\n  state_dir: ./state\n")["server.state_dir"].text
    repo = f"nixos:\n  enabled: true\n  repo: file://{gone}\n"
    assert problems(repo)["nixos.repo"].level == "error"
    disks = f"detectors:\n  resources:\n    disks: [{gone}]\n"
    assert problems(disks)["detectors.resources.disks[0]"].level == "warning"
    sockets = f"detectors:\n  containers:\n    sockets: [{gone}]\n"
    assert problems(sockets)["detectors.containers.sockets"].level == "warning"
    assert problems("") == {}  # the defaults name sockets that are not here


def test_a_claude_folder_without_a_login(tmp_path: Path) -> None:
    text = (
        "models:\n  default:\n    provider: claude-code\n    command: /bin/sh\n"
        f"    config_dir: {tmp_path}\n"
    )
    assert "no login" in problems(text)["models.default.config_dir"].text
    (tmp_path / ".credentials.json").write_text("{}")
    assert problems(text) == {}


def test_redact_files_are_warnings(tmp_path: Path) -> None:
    gone = tmp_path / "gone"
    assert problems(f"redact:\n  files: [{gone}]\n")["redact.files[0]"].level == "warning"
    (tmp_path / "empty").write_text("")
    found = problems(f"redact:\n  files: [{tmp_path / 'empty'}]\n")
    assert found["redact.files[0]"].level == "warning"
    # config.py also lists the file of the repository there: it is reported once.
    text = f"nixos:\n  enabled: true\n  repo: https://git.test/o/r\n  token_file: {gone}\n"
    assert list(problems(text)) == ["nixos.token_file"]


@pytest.mark.parametrize(
    ("value", "words"),
    [
        ("ntfy.test/" + "q" * 20, "https://"),
        ("https://ntfy.test/a\nhttps://ntfy.test/b", "one full address"),
        ("https:///" + "q" * 20, "one full address"),
        ("https://ntfy.test/", "no topic"),
    ],
)
def test_the_address_in_a_url_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str, words: str
) -> None:
    (tmp_path / "url").write_text(value)
    text = f"notify:\n  - type: ntfy\n    url_file: {tmp_path / 'url'}\n"
    assert check(tmp_path, text) == 1
    out = capsys.readouterr()
    assert words in out.err
    assert "q" * 20 not in out.out + out.err and "ntfy.test" not in out.out + out.err


def test_a_server_with_a_path_before_the_topic_is_right(tmp_path: Path) -> None:
    (tmp_path / "url").write_text("https://home.test/ntfy/alerts\n")
    assert problems(f"notify:\n  - type: ntfy\n    url_file: {tmp_path / 'url'}\n") == {}


@pytest.mark.parametrize(
    ("extra", "text"),
    [
        ("apprise", "notify:\n  - type: apprise\n    urls: [json://ntfy.test]\n"),
        ("anthropic", "models:\n  default:\n    provider: anthropic\n"),
    ],
)
def test_an_extra_that_is_not_installed(
    monkeypatch: pytest.MonkeyPatch, extra: str, text: str
) -> None:
    monkeypatch.setattr(references, "_installed", lambda name: name != extra)
    [found] = problems(text).values()
    assert found.level == "error" and f"monaitoring[{extra}]" in found.text


def test_an_apprise_entry_with_two_addresses_is_one_entry_of_the_file() -> None:
    text = (
        "notify:\n  - type: apprise\n    urls: [json://a.test, json://b.test]\n    chat_id: 1\n"
        "  - type: ntfy\n    url: https://ntfy.test\n"
    )
    found = check_references(parse_config(yaml.safe_load(text)))
    keys = sorted(p.key for p in found if p.level != "hint" and not p.key.endswith("type"))
    assert keys == ["notify[0].chat_id", "notify[1].url"]


def test_a_command_on_no_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The service can have another PATH than a shell: an error only when it is the service."""
    monkeypatch.setenv("PATH", str(tmp_path))
    config = parse_config({"models": {"default": {"provider": "claude-code"}}})
    levels = [
        p.level
        for service in (False, True)
        for p in check_references(config, service=service)
        if p.key == "models.default.command"
    ]
    assert levels == ["warning", "error"]


def test_hints(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert check(tmp_path, "{}\n", "--strict") == 0  # hints never change the exit code
    err = capsys.readouterr().err
    for words in ("no `notify`", "no `models.default`", "no `heartbeat`"):
        assert words in err
    assert check(tmp_path, "notify:\n  - type: pagerduty\n    token: " + "t" * 20 + "\n") == 0
    assert "starts at `major`" in capsys.readouterr().err


# -- check-config ---------------------------------------------------------------------------


def test_order_strict_and_no_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    text = f"site_notes: {tmp_path / 'gone'}\nnonsense: 1\n"
    assert check(tmp_path, text) == 1
    out = capsys.readouterr()
    levels = [line.split(":")[1].strip() for line in out.err.splitlines()]
    assert levels == ["error", "warning", "hint", "hint", "hint"]
    assert "line 1, site_notes" in out.err
    assert out.out.startswith("the config can be read, but 1 thing in it cannot work")
    assert check(tmp_path, text, "--no-files") == 0
    out = capsys.readouterr()
    assert "site_notes" not in out.err and "config ok, but 1 warning" in out.out
    assert check(tmp_path, text, "--no-files", "--strict") == 1
    assert "--strict" in capsys.readouterr().out
    assert check(tmp_path, "{}\n", "--strict", "--no-files") == 0


def test_no_files_and_send_test_do_not_go_together(tmp_path: Path) -> None:
    assert check(tmp_path, "{}\n", "--no-files", "--send-test") == 2


class _Server(http.server.BaseHTTPRequestHandler):
    release = threading.Event()

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if "never" in self.path:
            self.release.wait(30)
            return
        status = 401 if "refused" in self.path else 200
        body = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    _Server.release.clear()
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        _Server.release.set()
        httpd.shutdown()
        httpd.server_close()


def test_send_test(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    server: str,
) -> None:
    monkeypatch.setattr(channel, "SEND_LIMIT_S", 1.0)
    hidden = "h" * 20
    (tmp_path / "url").write_text(f"{server}/refused/{hidden}")
    (tmp_path / "key").write_text("k" * 20)
    text = f"""
server:
  state_dir: {tmp_path / "state"}
notify:
  - type: webhook
    name: good
    url: {server}/ok
  - type: webhook
    name: bad
    url_file: {tmp_path / "url"}
    token_file: {tmp_path / "key"}
  - type: webhook
    name: silent
    url: {server}/never
    timeout_s: 1
models:
  default:
    url: {server}/v1
    api_key_file: {tmp_path / "key"}
  escalation:
    url: {server}/never/v1
    timeout_s: 1
    fallbacks:
      - url: {server}/refused/v1
"""
    assert check(tmp_path, text, "--send-test") == 1
    out = capsys.readouterr()
    lines = out.out.splitlines()
    assert "good: ok" in lines and "bad: HTTP 401" in lines
    assert any(line.startswith("silent: no complete answer") for line in lines)
    assert "AI default (openai, qwen4): ok" in lines
    assert any(line.startswith("AI escalation (openai, qwen4): ") for line in lines)
    assert any(line.startswith("AI escalation fallback 1") and "401" in line for line in lines)
    assert "4 tests failed" in lines[-1]
    everything = out.out + out.err
    assert hidden not in everything and "k" * 20 not in everything
    assert not (tmp_path / "state").exists()  # nothing is written into the data folder


def test_send_test_that_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], server: str
) -> None:
    text = f"notify:\n  - type: webhook\n    url: {server}/ok\n"
    assert check(tmp_path, text, "--send-test") == 0
    assert "webhook: ok\n" in capsys.readouterr().out


def test_send_test_without_a_temporary_folder(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    server: str,
) -> None:
    """Our container with Docker: the only place that can be written is the data folder."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "no-such-tmp"))
    state = tmp_path / "state"
    text = (
        f"server:\n  state_dir: {state}\nnotify:\n  - type: webhook\n    url: {server}/ok\n"
        f"models:\n  default:\n    url: {server}/v1\n"
    )
    assert check(tmp_path, text, "--send-test") == 1  # no folder at all: said, no traceback
    out = capsys.readouterr().out
    assert "nothing was sent" in out and str(state) in out and "webhook: ok" not in out

    state.mkdir()
    assert check(tmp_path, text, "--send-test") == 0
    out = capsys.readouterr().out
    assert "webhook: ok\n" in out and "AI default (openai, qwen4): ok\n" in out
    assert list(state.iterdir()) == []


def test_a_claude_login_in_the_data_folder_is_not_touched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "state" / "claude"
    folder.mkdir(parents=True)
    (folder / ".credentials.json").write_text("{}")
    text = (
        f"server:\n  state_dir: {tmp_path / 'state'}\n"
        # Any program that is there: it is not run. (NixOS has no /bin/false.)
        f"models:\n  default:\n    provider: claude-code\n    command: {sys.executable}\n"
        f"    config_dir: {folder}\n"
    )
    assert check(tmp_path, text, "--send-test") == 0
    assert "not asked" in capsys.readouterr().out
    assert [p.name for p in (tmp_path / "state").iterdir()] == ["claude"]


# -- giving up root -------------------------------------------------------------------------


class _Os:
    def __init__(self, uid: int, fail: str = "") -> None:
        self.uid, self.fail, self.calls = uid, fail, list[tuple[Any, ...]]()
        self.groups = [990]

    def geteuid(self) -> int:
        return self.uid

    getuid = geteuid

    def getgroups(self) -> list[int]:
        return self.groups

    def _call(self, name: str, *args: Any) -> None:
        if self.fail == name:
            raise PermissionError(1, "Operation not permitted")
        self.calls.append((name, *args))

    def initgroups(self, name: str, gid: int) -> None:
        self._call("initgroups", name, gid)

    def setgroups(self, groups: list[int]) -> None:
        self._call("setgroups", groups)

    def setgid(self, gid: int) -> None:
        self._call("setgid", gid)

    def setuid(self, uid: int) -> None:
        self._call("setuid", uid)
        self.uid = uid


class _Pwd:
    def __init__(self, *names: str) -> None:
        self.users = {
            name: SimpleNamespace(
                pw_name=name, pw_uid=0 if name == "root" else 990, pw_gid=990, pw_dir="/x"
            )
            for name in names
        }

    def getpwnam(self, name: str) -> SimpleNamespace:
        return self.users[name]


_GRP = SimpleNamespace(getgrnam=lambda name: SimpleNamespace(gr_gid=190))


def test_whom_root_checks_as() -> None:
    both = _Pwd("root", "monaitoring")
    user = user_to_check_as(None, os_mod=_Os(0), pwd_mod=both, grp_mod=_GRP)
    assert user == User("monaitoring", 990, 990, "/x", (190,))
    assert user_to_check_as(None, os_mod=_Os(1000), pwd_mod=both, grp_mod=_GRP) is None
    assert user_to_check_as("root", os_mod=_Os(0), pwd_mod=both, grp_mod=_GRP) is None
    assert user_to_check_as(None, os_mod=_Os(0), pwd_mod=_Pwd("root"), grp_mod=_GRP) is None
    assert user_to_check_as("monaitoring", os_mod=_Os(990), pwd_mod=both, grp_mod=_GRP) is None
    with pytest.raises(ConfigError, match="no user"):
        user_to_check_as("nobody-here", os_mod=_Os(0), pwd_mod=both, grp_mod=_GRP)
    with pytest.raises(ConfigError, match="only root"):
        user_to_check_as("monaitoring", os_mod=_Os(1000), pwd_mod=both, grp_mod=_GRP)


def test_giving_up_root_takes_the_groups_first_and_the_user_last() -> None:
    fake = _Os(0)
    become(User("monaitoring", 990, 990, "/x", (190,)), os_mod=fake)
    assert fake.calls == [
        ("initgroups", "monaitoring", 990),
        ("setgroups", [190, 990]),
        ("setgid", 990),
        ("setuid", 990),
    ]


@pytest.mark.parametrize("step", ["setgroups", "setgid", "setuid"])
def test_a_change_of_user_that_fails_half_way_stops_everything(step: str) -> None:
    with pytest.raises(ConfigError, match="nothing was checked"):
        become(User("monaitoring", 990, 990, "/x", (190,)), os_mod=_Os(0, fail=step))


@pytest.mark.parametrize(("args", "code"), [((), 0), (("--as-user", "monaitoring"), 2)])
def test_a_root_that_may_not_change_its_user_checks_as_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    args: tuple[str, ...],
    code: int,
) -> None:
    """In a container without the right for it; only who asks for a user gets an error."""
    home, fake = os.environ.get("HOME"), _Os(0, fail="initgroups")
    user = User("monaitoring", 990, 990, "/x", (190,))
    monkeypatch.setattr(references, "user_to_check_as", lambda asked: user)
    monkeypatch.setattr(references, "become", lambda user: become(user, os_mod=fake))
    assert check(tmp_path, "", *args) == code
    out = capsys.readouterr()
    if code:
        assert "nothing was checked; run check-config as that user" in out.err
    else:
        assert "as root: it may not become the user monaitoring here" in out.out
    assert ("config ok" in out.out) is (code == 0)
    assert os.environ.get("HOME") == home and fake.calls == []


# -- the running monitor --------------------------------------------------------------------


async def test_settings_shows_a_problem_until_it_is_fixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(references, "AGAIN_S", 0)
    notes = tmp_path / "notes"
    config = Config(server={"state_dir": tmp_path / "state"}, site_notes=notes)  # type: ignore[arg-type]
    async with live_server(config) as live:
        async with httpx.AsyncClient(base_url=live.url) as client:
            got = (await client.get("/api/settings")).json()["problems"]
            [problem] = [p for p in got if p["level"] != "hint"]
            assert problem["key"] == "site_notes" and str(tmp_path) not in json.dumps(got)
            notes.write_text("a note")
            got = (await client.get("/api/settings")).json()["problems"]
            assert got == []  # the hints left are said by "What is watched"


async def test_a_look_that_hangs_holds_up_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    calls = []

    def hang(*args: Any, **kwargs: Any) -> list[Problem]:
        calls.append(1)
        release.wait(30)
        return []

    monkeypatch.setattr(references, "check_references", hang)
    monkeypatch.setattr(references, "AGAIN_S", 0)
    watch = references.References(Config())
    watch.start(tell=True)
    try:
        assert await watch.current(wait_s=0.05) == []
        assert await watch.current(wait_s=0.05) == []
        assert len(calls) == 1  # never twice at once
    finally:
        release.set()


def test_the_start_logs_errors_and_warnings_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = Config(site_notes=tmp_path / "gone")
    watch = references.References(config, tmp_path / "c.yaml")
    watch.start(tell=True)
    assert watch._running is not None
    watch._running.result(timeout=30)
    [line] = [r.getMessage() for r in caplog.records if r.name == "monaitoring.references"]
    assert "site_notes" in line and "does not exist" in line


def test_a_bug_in_one_check_does_not_hide_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(self: object) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(references._Check, "notifiers", broken)
    found = check_references(Config(site_notes=tmp_path / "gone"))
    assert {"site_notes", "broken"} <= {p.key for p in found}
    assert "a check of the config failed" in caplog.text


def test_the_service_user_and_the_folder_that_systemd_makes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The install docs check before the first start: nothing to say about the data folder."""
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    monkeypatch.delenv("MONAITORING_STATE_DIR", raising=False)
    monkeypatch.setattr(references, "_user", lambda: "monaitoring")
    monkeypatch.setattr("monaitoring.config.SYSTEM_STATE_DIR", tmp_path / "not-yet" / "x")
    assert "server.state_dir" not in problems("")


@pytest.mark.parametrize("key", ["notify[0].url_file", "redact.files[0]", "heartbeat.url_file"])
def test_a_file_behind_a_closed_folder_crashes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], key: str
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root may read everything")
    closed = tmp_path / "closed"
    closed.mkdir()
    closed.chmod(0)
    texts = FILE_KEYS | {"redact.files[0]": "redact:\n  files: [{p}]\n"}
    try:
        assert check(tmp_path, texts[key].format(p=closed / "f")) == 0
        assert "may not read" in capsys.readouterr().err
    finally:
        closed.chmod(0o700)


# -- files that must not be waited for or read without end ----------------------------------


def device(tmp_path: Path, kind: str) -> Path:
    path = tmp_path / kind
    if kind == "pipe":
        os.mkfifo(path)
    elif kind == "endless":
        path.symlink_to("/dev/zero")
    else:
        path.write_bytes(b"k" * (300 * 1024))
    return path


@pytest.mark.parametrize("kind", ["pipe", "endless", "huge"])
def test_a_secret_is_only_read_from_a_small_regular_file(tmp_path: Path, kind: str) -> None:
    path = device(tmp_path, kind)
    config = parse_config(
        {
            "notify": [{"type": "webhook", "url_file": str(path)}],
            "metrics": {"token_file": str(path)},
        }
    )
    assert config.notify[0].secret_url() is None
    assert config.metrics.token() == ""  # locked, not open
    with pytest.raises(OSError):
        read_secret_file(path)
    with pytest.raises(OSError):
        load_or_create_token(path)
    with pytest.raises(ProviderError, match="cannot read api_key_file"):
        _read_key(ProviderConfig(api_key_file=path))


@pytest.mark.parametrize("kind", ["pipe", "endless", "huge"])
def test_a_redact_file_that_is_no_small_regular_file_is_skipped(tmp_path: Path, kind: str) -> None:
    found = read_redact_file(device(tmp_path, kind))
    assert found.pairs == [] and found.problem.endswith("skipped")


def test_a_pipe_as_credentials_seed_is_not_waited_for(tmp_path: Path) -> None:
    with pytest.raises(ProviderError, match="is not a regular file"):
        _read_seed(device(tmp_path, "pipe"))


def test_loading_opens_no_file_that_the_config_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Also not `url_file`, for the warning about a short topic: that is said by the check."""
    url = tmp_path / "url"
    url.write_text("https://ntfy.sh/abc")
    opened: list[str] = []
    real = os.open

    def spy(path: Any, *a: Any, **k: Any) -> int:
        opened.append(str(path))
        return real(path, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    monkeypatch.setattr(Path, "read_text", _refuse(Path.read_text, url))
    text = f"notify:\n  - type: ntfy\n    url_file: {url}\n"
    assert check(tmp_path, text, "--no-files", "--strict") == 0
    assert str(url) not in opened
    capsys.readouterr()
    assert check(tmp_path, text) == 0
    err = capsys.readouterr().err
    assert err.count("shorter than 16 characters") == 1 and "abc" not in err


def _refuse(read_text: Any, forbidden: Path) -> Any:
    def read(self: Path, *a: Any, **k: Any) -> str:
        assert self != forbidden, "loading read a file that the config names"
        return str(read_text(self, *a, **k))

    return read


def test_an_example_address_in_a_url_file_is_a_warning(tmp_path: Path) -> None:
    (tmp_path / "url").write_text("https://hooks.example.org/x")
    found = problems(f"notify:\n  - type: webhook\n    url_file: {tmp_path / 'url'}\n")
    assert found["notify[0].url_file"].level == "warning"


@pytest.mark.parametrize("command", ["check-config", "run"])
def test_a_config_from_a_pipe_is_read_once(tmp_path: Path, command: str) -> None:
    """A second read would wait for ever. `run` is stopped by the port that is taken."""
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        text = f"server: {{port: {taken.getsockname()[1]}, state_dir: {tmp_path / 's'}}}\nnope: 1\n"
        if command == "run":
            args = ["run", "--config", str(pipe)]
        else:
            args = ["check-config", str(pipe)]
        writer = threading.Thread(target=pipe.write_text, args=(text,), daemon=True)
        writer.start()
        done = subprocess.run(
            [sys.executable, "-c", "from monaitoring.cli import main; main()", *args],
            capture_output=True,
            text=True,
            timeout=30,
        )
    assert done.returncode == (0 if command == "check-config" else 1), done.stderr
    assert "nope" in done.stderr


def test_as_user_with_no_files_is_refused(tmp_path: Path) -> None:
    assert check(tmp_path, "", "--no-files", "--as-user", "somebody") == 2


def test_no_files_says_nothing_about_this_computer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = "server:\n  listen: 192.0.2.1\nauth:\n  read: open\n"
    assert check(tmp_path, text, "--no-files", "--strict") == 0
    assert "192.0.2.1" not in capsys.readouterr().err


async def test_the_test_line_says_that_apprise_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "apprise", None)
    config = parse_config({"notify": [{"type": "apprise", "urls": ["json://ntfy.test"]}]})
    async with httpx.AsyncClient() as client:
        notifiers = build_notifiers(config.notify, client)
        [(_, error)] = await send_test(notifiers, "by a test", str, None)
    assert error == "the package apprise is not installed; install monaitoring[apprise]"


async def test_a_missing_redact_or_heartbeat_file_is_logged_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = parse_config(
        {
            "redact": {"files": [str(tmp_path / "nored")]},
            "heartbeat": {"url_file": str(tmp_path / "nohb")},
        }
    )
    async with httpx.AsyncClient() as client:
        monitor = Monitor(config, Store(":memory:"), client)
    looked = references.References(config)
    looked.start(tell=True)
    await looked.current()
    assert not await monitor.heartbeat_once() and not await monitor.heartbeat_once()
    assert caplog.text.count("nored") == 1 and caplog.text.count("nohb") == 1
    assert "heartbeat: cannot read" not in caplog.text
    # A file that stops being readable later is still said, once.
    (tmp_path / "nohb").write_text("http://127.0.0.1:1/x")
    assert monitor.heartbeat_url() == "http://127.0.0.1:1/x"
    (tmp_path / "nohb").unlink()
    assert monitor.heartbeat_url() is None and monitor.heartbeat_url() is None
    assert caplog.text.count("heartbeat: cannot read") == 1


def test_effort_without_anthropic_is_reported() -> None:
    text = "models:\n  default:\n    effort: low\n    fallbacks: [{provider: anthropic}]\n"
    found = problems(text)
    assert found["models.default.effort"].level == "warning"
    assert [k for k in found if "effort" in k] == ["models.default.effort"]


@pytest.mark.parametrize(
    ("text", "keys"),
    [
        ("server:\n  listen: 0.0.0.0\n", ["server.listen"]),
        ("server:\n  listen: 100.64.0.1\n", ["server.listen"]),
        ("server:\n  listen: 0.0.0.0\nauth:\n  read: open\n", []),
        ("server:\n  listen: 0.0.0.0\nauth:\n  read: login\n", []),
        ("server:\n  listen: 127.0.0.1\n", []),
        ("auth:\n  read: login\nmetrics:\n  enabled: true\n", ["metrics.enabled"]),
        ("auth:\n  read: login\nmetrics:\n  enabled: true\n  token_file: /x/y\n", []),
        ("metrics:\n  enabled: true\n", []),
    ],
)
def test_who_can_read_the_dashboard(text: str, keys: list[str]) -> None:
    config = parse_config(yaml.safe_load(text))
    found = check_references(config, files=False)
    assert [p.key for p in found if p.level == "warning"] == keys
    if keys == ["server.listen"]:
        [warning] = [p for p in found if p.level == "warning"]
        assert warning.text == (
            "`server.listen` is not an address of this computer alone, so everybody in your "
            "network can read the dashboard (names, addresses and log lines). Set "
            "`auth.read: login`, or "
            "`auth.read: open` if you want that."
        )


def test_a_problem_of_a_dashboard_check_names_the_check_not_a_line_of_the_file() -> None:
    """A check made in the dashboard has no line in the file: its warnings say which check
    it is, and point nowhere else."""
    config = parse_config({"detectors": {"vpn": {"tailscale": False}}})
    probe = ProbeConfig.model_validate({"name": "db", "url": "tcp://db.example.org:3306"})
    probe._from_dashboard = True
    config.probes = [probe]
    problems = references.check_references(config, service=True)
    (warning,) = [p for p in problems if "MySQL" in p.text]
    assert warning.text.startswith("The check db in the dashboard: MySQL")
    assert warning.loc == ("dashboard", "db", "url")
    assert "is not in the config" not in warning.text
