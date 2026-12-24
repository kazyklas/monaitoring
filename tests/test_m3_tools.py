"""M3: read-only tools, tool-calling loops, the claude-code provider and its MCP endpoint."""

import asyncio
import errno
import json
import logging
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import diagnosis as diagnosis_module
from monaitoring import tools as tools_module
from monaitoring.config import (
    Config,
    EscalationConfig,
    ModelConfig,
    ModelsConfig,
    ServerConfig,
    parse_config,
)
from monaitoring.containers import ContainerInfo
from monaitoring.diagnosis import Diagnoser
from monaitoring.host import Journal, VitalsReader
from monaitoring.models import (
    Incident,
    IncidentState,
    ServiceLink,
    Severity,
    Signal,
    SignalStatus,
    utcnow,
)
from monaitoring.providers import (
    SEED_HASH_FILE,
    SEED_MAX_BYTES,
    ClaudeCodeProvider,
    Completion,
    McpSessions,
    OpenAIProvider,
    ProviderError,
    seed_credentials,
)
from monaitoring.reach import (
    HEALTH_PATHS,
    LISTED,
    Given,
    Machine,
    Problem,
    Refused,
    http_address,
)
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.tools import ToolBox, ToolError, ToolSession
from monaitoring.topology import Topology

from .conftest import live_server, raw_client


class FakeJournal:
    available = True

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.calls: list[dict[str, Any]] = []

    async def read(self, **kw: Any) -> list[str]:
        self.calls.append(kw)
        return self.lines


class FakeUnits:
    async def unit_properties(self, unit: str) -> dict[str, object]:
        return {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": 1}


def toolbox(
    handler: Any = None,
    *,
    journal: Any = None,
    probe_urls: list[str] | None = None,
    secret: str = "hunter2-very-secret",
    http_mode: str = "probes",
    known_names: list[str] | None = None,
) -> ToolBox:
    async def names() -> list[str]:
        return ["finance.service", "nginx.service"]

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler or (lambda r: httpx.Response(200)))
    )
    return ToolBox(
        journal=journal
        or FakeJournal([f"2026-12-22T11:42:00+0100 myhost finance[1]: token={secret}"]),
        units=FakeUnits(),
        unit_names=names,
        containers=None,
        probe_urls=lambda: (
            probe_urls or ["http://127.0.0.1:8096/health", "https://jf.example.org/"]
        ),
        http=http,
        vitals=VitalsReader(["/"]),
        redact=lambda: Redactor([("SECRET", secret)]),
        public_resolvers=["1.1.1.1"],
        http_mode=http_mode,
        known_names=lambda: known_names or [],
    )


# -- tool validation --------------------------------------------------------------------


async def test_unit_tools_accept_only_units_on_this_host() -> None:
    tb = toolbox()
    out = await tb.call("unit_status", {"unit": "finance.service"})
    assert "ActiveState=failed" in out
    with pytest.raises(ToolError, match="not a unit on this host"):
        await tb.call("unit_status", {"unit": "evil.service"})
    with pytest.raises(ToolError, match="full unit name"):
        await tb.call("unit_logs", {"unit": "finance; rm -rf /"})


async def test_tool_results_are_redacted() -> None:
    out = await toolbox().call("unit_logs", {"unit": "finance.service"})
    assert "hunter2-very-secret" not in out
    assert "«redacted:" in out


async def test_unit_logs_clamps_window_and_lines() -> None:
    journal = FakeJournal(["x"])
    tb = toolbox(journal=journal)
    await tb.call("unit_logs", {"unit": "nginx.service", "since_minutes": 99999, "lines": 99999})
    since: datetime = journal.calls[0]["since"]
    assert (utcnow() - since).total_seconds() <= 24 * 3600 + 5
    assert journal.calls[0]["lines"] <= 2000


async def test_http_check_requests_watched_addresses_and_follows_no_redirect() -> None:
    seen: list[str] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(str(r.url))
        return httpx.Response(302, headers={"location": "http://evil.example/"}, text="moved")

    tb = toolbox(handler)
    out = await tb.call("http_check", {"url": "https://jf.example.org/health"})
    assert out.startswith("HTTP 302")
    await tb.call("http_check", {"url": "http://localhost:8096/health#part"})
    # The host the website is watched at is asked: [::1]:8096 may be another program.
    assert seen == ["https://jf.example.org/health", "http://127.0.0.1:8096/health"]
    for bad in ("http://evil.example/", "file:///etc/shadow", "http://u:p@127.0.0.1/"):
        with pytest.raises(ToolError):
            await tb.call("http_check", {"url": bad})
    assert len(seen) == 2


async def test_unknown_tool_and_call_budget() -> None:
    session = toolbox().session(max_calls=2)
    text, ok = await session.call("shell", {"cmd": "id"})
    assert not ok and "unknown tool" in text
    text, ok = await session.call("resource_snapshot", {})
    assert ok
    text, ok = await session.call("resource_snapshot", {})
    assert not ok and "limit" in text
    assert [c.name for c in session.calls] == ["shell", "resource_snapshot"]


# -- the openai tool loop ---------------------------------------------------------------


def _tool_reply(name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ],
                }
            }
        ],
        "usage": {"total_tokens": 10},
    }


async def test_openai_runs_tools_then_answers() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if len(bodies) == 1:
            return httpx.Response(200, json=_tool_reply("unit_status", {"unit": "finance.service"}))
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 5}}
        )

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    session = toolbox().session(5)
    out = await p.complete(
        "sys", [{"role": "user", "content": "go"}], json_output=True, tools=session
    )
    assert out == Completion("{}", 15)
    assert bodies[0]["tools"] and "response_format" not in bodies[0]
    tool_msg = bodies[1]["messages"][-1]
    assert tool_msg["role"] == "tool" and "ActiveState=failed" in tool_msg["content"]
    assert [c.name for c in session.calls] == ["unit_status"]


async def test_openai_server_without_tools_gets_one_pass() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if "tools" in body:
            return httpx.Response(400, json={"error": "tools not supported"})
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    out = await p.complete("s", [], json_output=True, tools=toolbox().session(5))
    assert out.text == "{}"
    assert "tools" not in bodies[-1] and bodies[-1].get("response_format")
    await p.complete("s", [], json_output=True, tools=toolbox().session(5))
    assert len(bodies) == 3  # remembered: no second refusal


async def test_openai_tool_loop_ends_when_budget_is_spent() -> None:
    bodies: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        body = json.loads(r.content)
        bodies.append(body)
        if body.get("tool_choice") == "none":
            return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})
        return httpx.Response(200, json=_tool_reply("resource_snapshot", {}))

    p = OpenAIProvider(ModelConfig(), httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    session = toolbox().session(2)
    assert (await p.complete("s", [], json_output=True, tools=session)).text == "{}"
    assert len(session.calls) == 2 and bodies[-1]["tool_choice"] == "none"


# -- diagnosis with tools ---------------------------------------------------------------


class ToolCallingProvider:
    name = "anthropic"
    model = "fake"

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool, tools: Any = None
    ) -> Completion:
        assert tools is not None and "read-only tools" in system
        text, ok = await tools.call("unit_status", {"unit": "finance.service"})
        assert ok
        return Completion(
            json.dumps(
                {
                    "summary": "finance exits",
                    "probable_cause": "exit code 1",
                    "confidence": 0.8,
                    "evidence": [{"source": "unit_status", "quote": "Result=exit-code"}],
                }
            ),
            42,
        )


async def test_tier2_uses_tools_and_quotes_from_them_count(tmp_path: Path) -> None:
    store = Store(":memory:")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(
            default=ModelConfig(), escalation=EscalationConfig(provider="anthropic")
        ),
    )
    now = utcnow()
    inc = Incident(
        id=1,
        fingerprint="f",
        title="finance.service failed",
        severity=Severity.MAJOR,
        state=IncidentState.OPEN,
        opened_at=now,
        down_since=now,
    )
    store._conn.execute(
        "INSERT INTO incidents(id, fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at) VALUES (1,'f','t','major','open',?,?,?)",
        (now.isoformat(), now.isoformat(), now.isoformat()),
    )
    d = Diagnoser(cfg, store, None, ToolCallingProvider(), toolbox=toolbox())  # type: ignore[arg-type]
    result = await d.diagnose(inc, {"signals": "finance failed"}, 2, now)
    assert result is not None and result.confidence == 0.8  # the quote was found in a tool result
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.tool_calls[0]["name"] == "unit_status"
    assert rec.quote_check and rec.quote_check["missing"] == []


def test_tools_default_on_for_tier2_only() -> None:
    assert not ModelConfig().uses_tools(1)
    assert ModelConfig().uses_tools(2)
    assert ModelConfig(tools=True).uses_tools(1)
    assert not EscalationConfig(tools=False).uses_tools(2)
    assert ModelConfig(provider="claude-code", tools=False).uses_tools(1)


# -- claude-code ------------------------------------------------------------------------


def _fake_cli(tmp_path: Path, output: str, code: int = 0) -> Path:
    script = tmp_path / "claude"
    script.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{tmp_path}/args"\n'
        f'cat > "{tmp_path}/prompt"\n'
        f"echo '{output}'\n"
        f"exit {code}\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


async def test_claude_code_runs_headless_with_only_mcp_tools(tmp_path: Path) -> None:
    out = json.dumps(
        {
            "type": "result",
            "result": "{}",
            "is_error": False,
            "usage": {"input_tokens": 7, "output_tokens": 3},
        }
    )
    cli = _fake_cli(tmp_path, out)
    mcp = McpSessions()
    p = ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(cli)), ServerConfig(state_dir=tmp_path), mcp
    )
    session = toolbox().session(3)
    got = await p.complete(
        "SYS", [{"role": "user", "content": "the evidence"}], json_output=True, tools=session
    )
    kinds = {"input": 7, "cache_write": 0, "cache_read": 0, "output": 3}
    assert got == Completion("{}", 10, kinds=kinds)
    args = (tmp_path / "args").read_text().split("\n")
    assert args[args.index("--tools") + 1] == ""  # no Bash, no file tools
    assert "--strict-mcp-config" in args
    assert (tmp_path / "prompt").read_text() == "the evidence"
    # Only the login comes from the CLI's config folder: no settings files (hooks,
    # plugins, apiKeyHelper), no CLAUDE.md or memory, no slash commands. Never --bare
    # (no OAuth) or --safe-mode (drops --mcp-config servers).
    assert "--restricted" in args and "--disable-slash-commands" in args
    assert args[args.index("--setting-sources") + 1] == ""
    assert json.loads(args[args.index("--settings") + 1]) == {"disableAllHooks": True}
    assert "--bare" not in args and "--safe-mode" not in args


async def test_claude_code_runs_in_an_empty_directory_of_its_own(tmp_path: Path) -> None:
    script = tmp_path / "claude"
    script.write_text(
        f'#!/bin/sh\npwd > "{tmp_path}/cwd"\nls -A > "{tmp_path}/ls"\n'
        f"cat > /dev/null\necho '{_OK}'\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    (tmp_path / "CLAUDE.md").write_text("not for the model")
    p = ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(script)),
        ServerConfig(state_dir=tmp_path),
        McpSessions(),
    )
    await _ask(p)
    assert (tmp_path / "cwd").read_text().strip() == str(tmp_path / "claude-cwd")
    assert (tmp_path / "ls").read_text() == ""
    assert stat.S_IMODE((tmp_path / "claude-cwd").stat().st_mode) == 0o700


async def test_claude_code_login_errors_carry_the_cli_reason(tmp_path: Path) -> None:
    out = json.dumps(
        {"is_error": True, "subtype": "success", "result": "Not logged in · Please run /login"}
    )
    p = ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(_fake_cli(tmp_path, out))),
        ServerConfig(state_dir=tmp_path),
        McpSessions(),
    )
    with pytest.raises(ProviderError, match="Not logged in"):
        await _ask(p)


async def test_claude_code_errors_are_provider_errors(tmp_path: Path) -> None:
    cli = _fake_cli(tmp_path, json.dumps({"is_error": True, "subtype": "error_max_turns"}))
    p = ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(cli)),
        ServerConfig(state_dir=tmp_path),
        McpSessions(),
    )
    with pytest.raises(ProviderError, match="error_max_turns"):
        await p.complete("s", [{"role": "user", "content": "x"}], json_output=True)
    missing = ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(tmp_path / "nope")),
        ServerConfig(),
        McpSessions(),
    )
    with pytest.raises(ProviderError):
        await missing.complete("s", [{"role": "user", "content": "x"}], json_output=True)


_OK = json.dumps({"type": "result", "result": "{}", "is_error": False})
_SECRET = '{"claudeAiOauth": {"accessToken": "sk-ant-oat01-SECRET", "refreshToken": "r"}}'


def _env_cli(tmp_path: Path) -> Path:
    """A fake `claude` that records the credential variables it was started with."""
    script = tmp_path / "claude"
    script.write_text(
        "#!/bin/sh\n"
        f'env | grep -E "^(CLAUDE_CONFIG_DIR|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|'
        f'CLAUDE_CODE_OAUTH_TOKEN)=" | sort > "{tmp_path}/env"\n'
        "cat > /dev/null\n"
        f"echo '{_OK}'\n"
    )
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


def _login_dir(tmp_path: Path) -> Path:
    d = tmp_path / "claude-login"
    d.mkdir(mode=0o700)
    cred = d / ".credentials.json"
    cred.write_text(_SECRET)
    cred.chmod(0o600)
    return d


def _claude(tmp_path: Path, **cfg: Any) -> ClaudeCodeProvider:
    return ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(_env_cli(tmp_path)), **cfg),
        ServerConfig(state_dir=tmp_path),
        McpSessions(),
    )


async def _ask(p: ClaudeCodeProvider) -> Completion:
    return await p.complete("s", [{"role": "user", "content": "x"}], json_output=True)


async def test_claude_code_config_dir_runs_the_cli_on_that_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    login = _login_dir(tmp_path)
    # Inherited credentials would outrank the folder's login inside the CLI: dropped.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-api03-for-the-anthropic-provider")
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-other")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/somewhere/else")
    assert await _ask(_claude(tmp_path, config_dir=login)) == Completion("{}", None)
    assert (tmp_path / "env").read_text() == f"CLAUDE_CONFIG_DIR={login}\n"


async def test_claude_code_without_config_dir_keeps_the_key_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CONFIG_DIR"):
        monkeypatch.delenv(var, raising=False)
    token = tmp_path / "token"
    token.write_text("sk-ant-oat01-long-lived\n")
    await _ask(_claude(tmp_path, api_key_file=token))
    assert (tmp_path / "env").read_text() == "CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-long-lived\n"
    monkeypatch.setenv("MY_KEY", "sk-ant-api03-key")
    await _ask(_claude(tmp_path, api_key_env="MY_KEY"))
    assert (tmp_path / "env").read_text() == "ANTHROPIC_API_KEY=sk-ant-api03-key\n"
    await _ask(_claude(tmp_path))  # the CLI's own login: nothing added
    assert (tmp_path / "env").read_text() == ""


async def test_claude_code_refuses_an_unusable_config_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each case is a ProviderError before the CLI starts, so the next fallback runs; the
    message never carries the file's contents."""
    login = _login_dir(tmp_path)
    cred = login / ".credentials.json"

    async def refused(config_dir: Path, match: str) -> None:
        (tmp_path / "env").unlink(missing_ok=True)
        with pytest.raises(ProviderError, match=match) as exc:
            await _ask(_claude(tmp_path, config_dir=config_dir))
        assert "SECRET" not in str(exc.value) and str(config_dir) not in str(exc.value)
        assert not (tmp_path / "env").exists()  # the CLI never ran

    await refused(tmp_path / "missing", "not a directory")
    empty = tmp_path / "empty"
    empty.mkdir()
    await refused(empty, "no login")
    link = tmp_path / "linked"
    link.mkdir()
    (link / ".credentials.json").symlink_to(cred)
    await refused(link, "symlink")
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(cred).st_uid + 1)
    await refused(login, "another user")
    monkeypatch.undo()
    if os.geteuid() != 0:  # root may write anything; the access check cannot fail for it
        cred.chmod(0o400)
        await refused(login, "not writable")
        cred.chmod(0o600)
        login.chmod(0o500)  # a read-only mount looks like this: no room for a refreshed login
        await refused(login, "not writable")
        login.chmod(0o700)
        cred.chmod(0o000)
        await refused(login, "not writable")
        cred.chmod(0o600)
    assert await _ask(_claude(tmp_path, config_dir=login)) == Completion("{}", None)


def _seed(tmp_path: Path, content: str = _SECRET) -> Path:
    seed = tmp_path / "seed" / ".credentials.json"
    seed.parent.mkdir(exist_ok=True)
    seed.unlink(missing_ok=True)
    seed.write_text(content)
    seed.chmod(0o400)  # read-only, like a :ro mount or a systemd credential
    return seed


async def test_claude_code_seeds_its_login_from_a_credentials_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    seed = _seed(tmp_path)
    copy_dir = tmp_path / "state" / "claude"  # created on first use
    p = _claude(tmp_path, config_dir=copy_dir, credentials_seed_file=seed)
    with caplog.at_level(logging.DEBUG):
        assert await _ask(p) == Completion("{}", None)
    cred = copy_dir / ".credentials.json"
    assert cred.read_text() == _SECRET
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600
    assert stat.S_IMODE(copy_dir.stat().st_mode) == 0o700
    assert (tmp_path / "env").read_text() == f"CLAUDE_CONFIG_DIR={copy_dir}\n"
    marker = (copy_dir / SEED_HASH_FILE).read_text()
    assert "SECRET" not in marker and len(marker.strip()) == 64  # a hash, not the login
    assert "SECRET" not in caplog.text and "copied the login" in caplog.text
    assert seed.read_text() == _SECRET  # never written to

    # The CLI refreshes the copy; an unchanged seed must not undo that.
    refreshed = _SECRET.replace("SECRET", "REFRESHED")
    cred.write_text(refreshed)
    assert seed_credentials(copy_dir, seed) is False
    assert cred.read_text() == refreshed

    # A new login on the seed's side (re-login) replaces the copy at the next run.
    seed.chmod(0o600)
    relogin = _SECRET.replace("SECRET", "RELOGIN")
    seed.write_text(relogin)
    await _ask(p)
    assert cred.read_text() == relogin

    # A seed whose login the CLI blanked (found dead) never replaces a working copy.
    seed.write_text('{"claudeAiOauth": {"accessToken": "", "refreshToken": ""}}')
    assert seed_credentials(copy_dir, seed) is False
    assert cred.read_text() == relogin


async def test_claude_code_seed_problems_are_provider_errors(tmp_path: Path) -> None:
    copy_dir = tmp_path / "claude-copy"

    async def refused(seed: Path, match: str) -> None:
        (tmp_path / "env").unlink(missing_ok=True)
        p = _claude(tmp_path, config_dir=copy_dir, credentials_seed_file=seed)
        with pytest.raises(ProviderError, match=match) as exc:
            await _ask(p)
        assert "SECRET" not in str(exc.value) and str(seed) not in str(exc.value)
        assert not (tmp_path / "env").exists()  # the CLI never ran
        assert p.last_error is not None and match.split()[0] in p.last_error

    await refused(tmp_path / "nope.json", "credentials_seed_file cannot be read")
    await refused(_seed(tmp_path, '{"claudeAiOauth": {}}'), "no usable login")
    # A link could point the copy at any file the service can read: refused.
    link = tmp_path / "link.json"
    link.symlink_to(_seed(tmp_path))
    await refused(link, "credentials_seed_file is a symlink")
    await refused(tmp_path, "credentials_seed_file is not a regular file")
    big = '{"claudeAiOauth": {"refreshToken": "r", "pad": "' + "x" * SEED_MAX_BYTES + '"}}'
    await refused(_seed(tmp_path, big), "credentials_seed_file is larger than 64 KiB")
    if os.geteuid() != 0:
        seed = _seed(tmp_path)
        seed.chmod(0o000)
        await refused(seed, "credentials_seed_file cannot be read")


def test_a_seed_without_config_dir_keeps_its_copy_in_the_state_dir(tmp_path: Path) -> None:
    cfg = parse_config(
        {
            "server": {"state_dir": str(tmp_path)},
            "models": {
                "default": {"provider": "openai"},
                "escalation": {
                    "provider": "claude-code",
                    "credentials_seed_file": "/run/seed.json",
                    "fallbacks": [
                        {
                            "provider": "claude-code",
                            "credentials_seed_file": "/run/seed.json",
                            "config_dir": "/srv/claude",  # an explicit folder wins
                        }
                    ],
                },
            },
        }
    )
    esc = cfg.models.escalation
    assert esc is not None
    assert esc.config_dir == tmp_path / "claude"
    assert esc.fallbacks[0].config_dir == Path("/srv/claude")
    assert [p.provider for p in cfg.claude_code_providers()] == ["claude-code", "claude-code"]


async def test_claude_code_status_says_what_is_missing(tmp_path: Path) -> None:
    seed = tmp_path / "missing-seed.json"
    p = ClaudeCodeProvider(
        ModelConfig(
            provider="claude-code",
            command=str(tmp_path / "no-claude"),
            config_dir=tmp_path / "claude-copy",
            credentials_seed_file=seed,
        ),
        ServerConfig(state_dir=tmp_path),
        McpSessions(),
    )
    st = p.status()
    assert st["cli"] is None and st["seed"] == "missing" and st["copy"] == "missing"
    assert "the `claude` CLI is not installed or not on PATH" in st["problems"]
    assert "credentials_seed_file is missing" in st["problems"]
    assert "install Claude Code" in st["hint"]

    cli = _env_cli(tmp_path)
    ok = _claude(
        tmp_path, config_dir=tmp_path / "claude-copy", credentials_seed_file=_seed(tmp_path)
    )
    await ok.probe()  # the fake CLI prints JSON for --version; only its first line is kept
    assert ok.status()["cli"] == str(cli) and ok.status()["problems"] == []
    await _ask(ok)
    assert ok.status()["copy"] == "readable" and ok.status()["last_error"] is None
    ok.last_error = "Failed to authenticate: OAuth session expired and could not be refreshed"
    assert "log in again on your machine" in (ok.status()["hint"] or "")


async def test_startup_warns_once_about_a_broken_claude_code(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(
            default=ModelConfig(provider="claude-code", command=str(tmp_path / "no-claude"))
        ),
    )
    async with live_server(cfg) as live:
        with caplog.at_level(logging.WARNING):
            await live.monitor.check_claude_code()
    assert "claude-code (tier 1): the `claude` CLI is not installed" in caplog.text


async def test_the_tools_address_is_answered_when_listen_is_another_address(
    tmp_path: Path,
) -> None:
    """Issue #62: claude-code lost its tools when `listen` and `allowed_hosts` were set."""
    server = ServerConfig(state_dir=tmp_path, listen="127.0.0.2", allowed_hosts=["mon.test"])
    async with live_server(Config(server=server)) as live, raw_client() as client:
        port = int(live.url.rsplit(":", 1)[1])
        url = server.model_copy(update={"port": port}).local_url()
        refused = await client.post(f"{url}/internal/mcp", json={})
        assert refused.status_code == 401, refused.text  # past the Host check


async def test_mcp_endpoint_serves_tools_to_a_session_token(tmp_path: Path) -> None:
    async with live_server(Config(server=ServerConfig(state_dir=tmp_path))) as live:
        m = live.monitor
        session = m.toolbox.session(5)
        token = m.mcp.open(session)
        url = f"{live.url}/internal/mcp"
        async with raw_client() as c:
            assert (
                await c.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            ).status_code == 401
            h = {"Authorization": f"Bearer {token}"}
            init = await c.post(
                url,
                headers=h,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                },
            )
            assert init.json()["result"]["serverInfo"]["name"] == "monaitoring"
            note = await c.post(
                url, headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
            assert note.status_code == 202
            tools = (
                await c.post(
                    url, headers=h, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
                )
            ).json()
            names = {t["name"] for t in tools["result"]["tools"]}
            assert "resource_snapshot" in names and "inputSchema" in tools["result"]["tools"][0]
            call = await c.post(
                url,
                headers=h,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "resource_snapshot", "arguments": {}},
                },
            )
            assert call.json()["result"]["isError"] is False
            assert "cpu:" in call.json()["result"]["content"][0]["text"]
            assert session.calls[0].name == "resource_snapshot"
            m.mcp.close(token)
            assert (
                await c.post(url, headers=h, json={"jsonrpc": "2.0", "id": 4, "method": "ping"})
            ).status_code == 401
            assert (await c.get(url)).status_code == 405


# -- the files of one run (issue #75) ---------------------------------------------------

# Writes down what a run sees, then does what the prompt says: ok, error, hang or wait.
_SPY = """
import json, os, stat, subprocess, sys, time
from pathlib import Path

here = Path(__file__).parent
prompt = sys.stdin.read()
args = sys.argv[1:]
seen = {"cmdline": Path("/proc/self/cmdline").read_bytes().decode(), "pid": os.getpid()}
for option in ("--mcp-config", "--system-prompt-file"):
    if option in args:
        path = Path(args[args.index(option) + 1])
        seen[option] = {
            "path": str(path),
            "text": path.read_text(),
            "mode": stat.S_IMODE(path.stat().st_mode),
            "folder_mode": stat.S_IMODE(path.parent.stat().st_mode),
        }
if prompt == "hang":  # like a wrapper script: a child of its own holds the pipes
    seen["child"] = subprocess.Popen(["sleep", "60"]).pid
part = here / f"part-{os.getpid()}"  # of its own: two runs can be here at the same time
part.write_text(json.dumps(seen))
part.rename(here / f"seen-{prompt}")
if prompt == "error":
    sys.exit(3)
if prompt == "hang":
    time.sleep(60)
if prompt.startswith("wait"):
    while not (here / f"go-{prompt}").exists():
        time.sleep(0.01)
print(json.dumps({"type": "result", "result": "{}", "is_error": False}))
"""


def _spy(tmp_path: Path, state_dir: Path, **cfg: Any) -> ClaudeCodeProvider:
    (tmp_path / "spy.py").write_text(_SPY)
    script = tmp_path / "claude"
    script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{tmp_path}/spy.py" "$@"\n')
    script.chmod(0o700)
    return ClaudeCodeProvider(
        ModelConfig(provider="claude-code", command=str(script), **cfg),
        ServerConfig(state_dir=state_dir),
        McpSessions(),
    )


def _run_with_tools(p: ClaudeCodeProvider, prompt: str) -> "asyncio.Task[Completion]":
    return asyncio.create_task(
        p.complete(
            f"SYSTEM PROMPT for {prompt}",
            [{"role": "user", "content": prompt}],
            json_output=True,
            tools=toolbox().session(3),
        )
    )


async def _seen(tmp_path: Path, prompt: str) -> dict[str, Any]:
    path = tmp_path / f"seen-{prompt}"
    async with asyncio.timeout(60):
        while not path.exists():  # noqa: ASYNC110 (another process writes it)
            await asyncio.sleep(0.01)
    return json.loads(path.read_text())


def _has_ended(pid: int) -> bool:
    try:  # a zombie has ended; only its new parent has not collected it yet
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except (FileNotFoundError, ProcessLookupError):
        return True


async def _is_gone(pid: int) -> None:
    async with asyncio.timeout(30):
        while not _has_ended(pid):  # noqa: ASYNC110 (another process)
            await asyncio.sleep(0.01)


def _text_of(path: str) -> str:
    return Path(path).read_text()


def _token_of(seen: dict[str, Any]) -> str:
    server = json.loads(seen["--mcp-config"]["text"])["mcpServers"]["monaitoring"]
    assert server["url"] == "http://127.0.0.1:9130/internal/mcp"
    return server["headers"]["Authorization"].removeprefix("Bearer ")


def _run_folders(state_dir: Path) -> list[Path]:
    return list((state_dir / "claude-run").iterdir())


async def test_claude_code_gets_the_key_and_the_system_prompt_in_private_files(
    tmp_path: Path,
) -> None:
    p = _spy(tmp_path, tmp_path)
    task = _run_with_tools(p, "wait")
    seen = await _seen(tmp_path, "wait")
    token = _token_of(seen)
    assert p.mcp.get(token) is not None
    assert token not in seen["cmdline"] and "Bearer" not in seen["cmdline"]
    assert "SYSTEM PROMPT" not in seen["cmdline"]
    assert seen["--system-prompt-file"]["text"] == "SYSTEM PROMPT for wait"
    for option in ("--mcp-config", "--system-prompt-file"):
        file = seen[option]
        assert (file["mode"], file["folder_mode"]) == (0o600, 0o700)
        assert Path(file["path"]).parent.parent == tmp_path / "claude-run"
    assert stat.S_IMODE((tmp_path / "claude-run").stat().st_mode) == 0o700
    assert list((tmp_path / "claude-cwd").iterdir()) == []
    (tmp_path / "go-wait").touch()
    await task
    assert _run_folders(tmp_path) == []
    assert p.mcp.get(token) is None


@pytest.mark.parametrize("prompt", ["error", "hang"])
async def test_claude_code_removes_the_files_after_a_failed_run(
    tmp_path: Path, prompt: str
) -> None:
    p = _spy(tmp_path, tmp_path, timeout_s=10)  # "hang" runs into it
    task = _run_with_tools(p, prompt)
    seen = await _seen(tmp_path, prompt)
    async with asyncio.timeout(30):  # not for as long as the child holds the pipes
        with pytest.raises(ProviderError, match="exit status 3|timed out"):
            await task
    assert _run_folders(tmp_path) == []
    assert p.mcp.get(_token_of(seen)) is None
    await _is_gone(seen["pid"])
    if "child" in seen:
        await _is_gone(seen["child"])


async def test_a_cancelled_claude_code_run_ends_the_program(tmp_path: Path) -> None:
    p = _spy(tmp_path, tmp_path)
    task = _run_with_tools(p, "hang")
    seen = await _seen(tmp_path, "hang")
    task.cancel()
    async with asyncio.timeout(30):
        with pytest.raises(asyncio.CancelledError):
            await task
    await _is_gone(seen["pid"])
    await _is_gone(seen["child"])
    assert _run_folders(tmp_path) == []
    assert p.mcp.get(_token_of(seen)) is None


async def test_two_claude_code_runs_do_not_disturb_each_other(tmp_path: Path) -> None:
    p = _spy(tmp_path, tmp_path)
    one, two = _run_with_tools(p, "wait1"), _run_with_tools(p, "wait2")
    first, second = await _seen(tmp_path, "wait1"), await _seen(tmp_path, "wait2")
    assert first["--mcp-config"]["path"] != second["--mcp-config"]["path"]
    (tmp_path / "go-wait1").touch()
    await one
    assert _text_of(second["--system-prompt-file"]["path"]) == "SYSTEM PROMPT for wait2"
    assert p.mcp.get(_token_of(second)) is not None
    (tmp_path / "go-wait2").touch()
    await two
    assert _run_folders(tmp_path) == []


async def test_claude_code_files_work_with_a_relative_state_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "state").mkdir()
    monkeypatch.chdir(tmp_path)  # the CLI runs in another folder than monaitoring
    await _run_with_tools(_spy(tmp_path, Path("state")), "ok")
    assert _run_folders(tmp_path / "state") == []


async def test_claude_code_files_go_to_the_temporary_folder_without_a_state_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    p = _spy(tmp_path, tmp_path / "missing")
    await _run_with_tools(p, "ok")
    seen = await _seen(tmp_path, "ok")
    folder = Path(seen["--mcp-config"]["path"]).parent
    assert folder.parent == tmp_path / "tmp"
    assert seen["--mcp-config"]["folder_mode"] == 0o700
    assert not folder.exists() and not (tmp_path / "missing").exists()


async def test_claude_code_says_when_it_cannot_write_the_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(*args: Any, **kwargs: Any) -> str:
        raise OSError(errno.ENOSPC, "No space left on device")

    p = _spy(tmp_path, tmp_path)
    monkeypatch.setattr(tempfile, "mkdtemp", full)
    task = _run_with_tools(p, "ok")
    with pytest.raises(ProviderError, match="cannot write the files.*No space left") as failed:
        await task
    assert "SYSTEM PROMPT" not in str(failed.value) and "Bearer" not in str(failed.value)
    assert not (tmp_path / "seen-ok").exists()  # the program was not started
    assert p.mcp._by_token == {}


async def test_leftover_files_of_a_killed_monitor_are_removed_at_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "tmp").mkdir()
    state = tmp_path / "state"
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "tmp"))
    # A run that could not use the state dir (not there yet), and was never cleaned up.
    mine = ClaudeCodeProvider(
        ModelConfig(provider="claude-code"), ServerConfig(state_dir=state), McpSessions()
    )._run_files("s", None)
    state.mkdir()
    other = ClaudeCodeProvider(
        ModelConfig(provider="claude-code"),
        ServerConfig(state_dir=tmp_path / "elsewhere"),
        McpSessions(),
    )._run_files("s", None)
    old = state / "claude-run" / "old"
    old.mkdir(parents=True)
    (old / "mcp.json").write_text("{}")
    assert mine.parent == tmp_path / "tmp"
    async with live_server(Config(server=ServerConfig(state_dir=state))):
        assert not (state / "claude-run").exists()
        assert not mine.exists()
        assert other.exists()  # another monaitoring's run may be going on


def test_no_temporary_folder_at_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Our container with Docker has none: that is no reason for a warning at every start."""

    def none() -> str:
        raise FileNotFoundError(errno.ENOENT, "No usable temporary directory found")

    monkeypatch.setattr(tempfile, "gettempdir", none)
    ClaudeCodeProvider.remove_leftovers(tmp_path)
    assert caplog.records == []


@pytest.mark.skipif(not os.environ.get("MONAITORING_LIVE_CLAUDE"), reason="spends model budget")
async def test_claude_code_live(tmp_path: Path) -> None:  # pragma: no cover
    """Opt-in: MONAITORING_LIVE_CLAUDE=1 runs the real CLI against the real MCP endpoint."""
    async with live_server(Config(server=ServerConfig(state_dir=tmp_path))) as live:
        port = int(live.url.rsplit(":", 1)[1])
        m = live.monitor
        p = ClaudeCodeProvider(
            ModelConfig(provider="claude-code", timeout_s=180),
            ServerConfig(state_dir=tmp_path, port=port),
            m.mcp,
        )
        session = m.toolbox.session(3)
        got = await p.complete(
            "Call the resource_snapshot tool once, then reply with the word done.",
            [{"role": "user", "content": "go"}],
            json_output=False,
            tools=session,
        )
        assert [c.name for c in session.calls] == ["resource_snapshot"]
        assert "done" in got.text.lower()


def journal_newest_first(tmp_path: Path, rows: list[str]) -> Journal:
    """A journalctl like the new ones: oldest first, but newest first with --reverse or
    with --grep and --lines together. `rows` are whole entries, oldest first."""
    (tmp_path / "rows.json").write_text(json.dumps(rows))
    exe = tmp_path / "journalctl"
    exe.write_text(
        f"#!{sys.executable} -I\n"
        "import json, sys\n"
        f"rows = json.load(open({str(tmp_path / 'rows.json')!r}))\n"
        "args = sys.argv[1:]\n"
        "n = next(int(a[8:]) for a in args if a.startswith('--lines='))\n"
        "newest = '--reverse' in args or any(a.startswith('--grep=') for a in args)\n"
        "for row in (rows[::-1][:n] if newest else rows[-n:]):\n"
        "    print(row)\n"
    )
    exe.chmod(0o755)
    return Journal(str(exe))


async def test_a_search_keeps_the_newest_matches_in_time_order(tmp_path: Path) -> None:
    rows = [f"2026-12-22T11:42:00+0100 myhost app[1]: match {i:04}" for i in range(412)]
    out = await toolbox(journal=journal_newest_first(tmp_path, rows)).call(
        "search_logs", {"pattern": "match"}
    )
    head, *lines = out.splitlines()
    assert head == "[212 older matches omitted; use a shorter since_minutes or a unit]"
    assert lines == rows[-200:]


async def test_a_search_that_hits_the_read_limit_says_at_least(tmp_path: Path) -> None:
    rows = [f"2026-12-22T11:42:00+0100 myhost app[1]: m{i:04}" for i in range(1500)]
    out = await toolbox(journal=journal_newest_first(tmp_path, rows)).call(
        "search_logs", {"pattern": "m"}
    )
    assert out.startswith("[at least 800 older matches omitted;")
    assert out.splitlines()[-1] == rows[-1]


async def test_the_lines_of_one_message_stay_together(tmp_path: Path) -> None:
    rows = [
        "2026-12-22T11:42:00+0100 myhost app[1]: first\n    more of the first",
        "2026-12-22T11:43:00+0100 myhost app[1]: second\n    more of the second",
    ]
    journal = journal_newest_first(tmp_path, rows)
    got = await journal.read(since=utcnow(), grep="more")
    assert got == "\n".join(rows).splitlines()
    assert await journal.read(since=utcnow()) == got


# -- what the AI may reach: http_check (#77) ---------------------------------------------

WATCHED = [
    "http://127.0.0.1:8096/app/status?key=kkkk",
    "https://jf.example.org/",
    "http://[2001:db8::5]:8080/x",
    "http://192.0.2.10/",
]
HERE = Machine.of(9130, ["myhost", "192.0.2.99"], ["192.0.2.2", "2001:db8::2"])


def asked(url: str, *, loopback: bool = False, problem: Problem | None = None) -> str:
    return http_address(
        url, loopback=loopback, watched=WATCHED, problem=problem or Problem(), machine=HERE
    )


@pytest.mark.parametrize(
    "url,requested",
    [
        ("http://127.0.0.1:8096/app/status?key=kkkk", None),
        ("http://127.0.0.1:8096/app/status", None),
        ("http://127.0.0.1:8096/", None),
        ("http://127.0.0.1:8096", "http://127.0.0.1:8096/"),
        *[(f"http://127.0.0.1:8096{path}", None) for path in HEALTH_PATHS],
        ("http://localhost:8096/health", "http://127.0.0.1:8096/health"),
        ("http://[::1]:8096/health", "http://127.0.0.1:8096/health"),
        ("HTTP://LocalHost.:8096/health", "http://127.0.0.1:8096/health"),
        ("https://JF.Example.ORG.:443/ping", "https://jf.example.org/ping"),
        ("http://192.0.2.10:80/status#x", "http://192.0.2.10/status"),
        ("http://[2001:db8:0::5]:8080/x", "http://[2001:db8::5]:8080/x"),
        ("http://[2001:DB8::5]:8080/livez", "http://[2001:db8::5]:8080/livez"),
    ],
)
def test_addresses_of_a_watched_website(url: str, requested: str | None) -> None:
    assert asked(url) == (requested or url)


@pytest.mark.parametrize(
    "url",
    [
        # another port, scheme or host
        "http://127.0.0.1:2019/",
        "http://127.0.0.1:2019/config/",
        "https://127.0.0.1:8096/health",
        "http://jf.example.org/",
        "https://jf.example.org:8443/",
        "https://evil.example.org/",
        "http://127.0.0.2:8096/health",
        "http://[2001:db8::6]:8080/x",
        # another path or query
        "http://127.0.0.1:8096/admin",
        "http://127.0.0.1:8096/health?x=1",
        "http://127.0.0.1:8096/app/status?key=other",
        "http://127.0.0.1:8096/health/",
        "http://127.0.0.1:8096/health/../admin",
        "http://127.0.0.1:8096/%68ealth",
        "http://127.0.0.1:8096//health",
        # not plain
        "http://127.0.0.1:8096\\health",
        "http://127.0.0.1:8096/a b",
        "http://127.0.0.1:8096/hea\tlth",
        "http://127.0.0.1:8096/health\r\nHost: x",
        "http://127.0.0.1:8096/h\u00e9",
        "http://user@127.0.0.1:8096/health",
        "http://127.0.0.1%2e:8096/health",
        "http://127.1:8096/health",
        "http://0x7f000001:8096/health",
        "http://2130706433:8096/health",
        "http://127.0.0.01:8096/health",
        "http://[::ffff:127.0.0.1]:8096/health",
        "http://[127.0.0.1]:8096/health",
        "http://[::1%25lo]:8096/health",
        "http://jf..example.org/",
        "http://127.0.0.1:99999/",
        "http://127.0.0.1:0/",
        "ftp://jf.example.org/",
        "//jf.example.org/",
        "",
    ],
)
def test_addresses_that_are_refused(url: str) -> None:
    with pytest.raises(Refused):
        asked(url)


OWN_SPELLINGS = [
    "localhost",
    "LOCALHOST",
    "localhost.",
    "api.localhost",
    "ip6-localhost",
    "127.0.0.1",
    "127.0.0.2",
    "127.1",
    "0.0.0.0",
    "0",
    "0x7f000001",
    "2130706433",
    "0177.0.0.1",
    "[::1]",
    "[::]",
    "[0:0:0:0:0:0:0:1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:192.0.2.2]",
    "192.0.2.2",
    "[2001:db8::2]",
    "myhost",
    "MyHost.",
]


@pytest.mark.parametrize("host", OWN_SPELLINGS)
@pytest.mark.parametrize("loopback", [False, True])
def test_never_monaitoring_itself(host: str, loopback: bool) -> None:
    url = f"http://{host}:9130/api/health"
    # Also not when a probe watches it.
    with pytest.raises(Refused, match="monaitoring itself"):
        http_address(url, loopback=loopback, watched=[url], problem=Problem(), machine=HERE)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:2019/config/?a=b",
        "http://localhost:1/",
        "http://[::1]:8000/any/path",
        "http://127.0.0.2:8/",
    ],
)
def test_loopback_mode_opens_every_port_and_path_on_loopback(url: str) -> None:
    assert asked(url, loopback=True) == url
    with pytest.raises(Refused):
        asked(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://jf.example.org/",
        "https://jf.example.org/any",
        "https://jf.example.org/?q=data",
        "http://192.0.2.2:80/",  # this machine, but not loopback
        "http://0.0.0.0:80/",
        "http://127.1/",
        "http://app.localhost/x",  # a DNS server may be asked for this name
    ],
)
def test_loopback_mode_does_not_open_other_hosts(url: str) -> None:
    with pytest.raises(Refused):
        asked(url, loopback=True)


def test_ports_and_proxy_upstreams_of_the_problem() -> None:
    problem = Problem(
        ports=(
            ("0.0.0.0", 8001),
            ("::", 8002),
            ("", 8003),
            ("127.0.0.1", 8004),
            ("::1", 8005),
            ("192.0.2.2", 8006),
        ),
        upstreams=("127.0.0.1:8007", "None:8008", "::1:8009", "app:8010"),
    )
    for url, requested in [
        ("http://127.0.0.1:8001/health", None),
        ("https://localhost:8001/", "https://127.0.0.1:8001/"),
        ("http://192.0.2.2:8001/", None),
        ("http://[::1]:8002/ping", None),
        ("http://localhost:8002/ping", "http://[::1]:8002/ping"),
        ("http://[::1]:8003/", None),
        ("http://127.0.0.1:8003/", None),
        ("http://localhost:8004/", "http://127.0.0.1:8004/"),
        ("http://127.0.0.1:8005/", "http://[::1]:8005/"),
        ("http://192.0.2.2:8006/", None),
        ("http://127.0.0.1:8007/healthz", None),
        ("http://127.0.0.1:8008/", None),
        ("http://[::1]:8009/", None),
        ("http://app:8010/", None),
    ]:
        assert asked(url, problem=problem) == (requested or url), url
    for url in (
        "http://127.0.0.1:8001/admin",
        "http://127.0.0.1:8001/health?x=1",
        "http://127.0.0.1:8006/",  # published on another address only
        "http://192.0.2.2:8004/",
        "http://192.0.2.99:8001/",  # a name the dashboard answers to, not an address of ours
        "http://127.0.0.1:8011/",
    ):
        with pytest.raises(Refused):
            asked(url, problem=problem)


def test_a_refusal_names_the_allowed_addresses() -> None:
    watched = [f"http://127.0.0.1:{8000 + n}/s?key=kkkk" for n in range(30)]
    watched.append("http://127.0.0.1:9130/")
    problem = Problem(probe_urls=(watched[29],), ports=(("0.0.0.0", 7000),))
    with pytest.raises(Refused) as refused:
        http_address(
            "http://127.0.0.1:1/",
            loopback=False,
            watched=watched,
            problem=problem,
            machine=HERE,
        )
    listed = str(refused.value).partition("Allowed: ")[2].split(", ")
    assert len(listed) == LISTED
    assert listed[:3] == [
        "http://127.0.0.1:8029/s",
        "http://127.0.0.1:7000/",
        "http://127.0.0.1:8000/s",
    ]
    assert "kkkk" not in str(refused.value) and "9130" not in str(refused.value)


async def test_http_check_modes(tmp_path: Path) -> None:
    off = toolbox(http_mode="off")
    assert "http_check" not in [t.name for t in off.specs()]
    with pytest.raises(ToolError, match="unknown tool"):
        await off.call("http_check", {"url": "http://127.0.0.1:8096/health"})

    d = Diagnoser(Config(server=ServerConfig(state_dir=tmp_path)), Store(":memory:"), None)
    for chat in (False, True):
        assert "HTTP" not in d.tools_prompt(off.session(1), chat=chat)
        assert "HTTP" in d.tools_prompt(toolbox().session(1), chat=chat)

    loopback = toolbox(http_mode="loopback")
    assert (await loopback.call("http_check", {"url": "http://127.0.0.1:1/x"})).startswith("HTTP")
    described = {t.name: t.description for t in loopback.specs()}
    assert "loopback" in described["http_check"]
    assert "loopback" not in {t.name: t.description for t in toolbox().specs()}["http_check"]


async def test_a_refusal_is_redacted() -> None:
    tb = toolbox(probe_urls=["http://127.0.0.1:8096/push/hunter2-very-secret"])
    text, ok = await tb.session(5).call("http_check", {"url": "http://127.0.0.1:1/"})
    assert not ok and "/push/«redacted:" in text and "hunter2" not in text


async def test_the_ports_and_websites_of_an_incident(tmp_path: Path) -> None:
    cfg = parse_config(
        {
            "server": {"state_dir": str(tmp_path)},
            "probes": [
                {"name": "site", "url": "https://jf.example.org/", "container": "media"},
                {"name": "other", "url": "https://other.example.org/", "container": "db"},
            ],
        }
    )
    async with live_server(cfg) as live:
        m = live.monitor

        def box(name: str, port: int) -> ContainerInfo:
            return ContainerInfo(name, name, "i", "running", "Up", None, ports=(("", port),))

        m.topology.saw_containers([box("media", 8096), box("db", 5432)])
        m.discovery.links = {
            "127.0.0.1:8500": [ServiceLink(url="https://jf.example.org/", source="caddy")],
            "127.0.0.1:8600": [ServiceLink(url="https://other.example.org/", source="caddy")],
        }
        await m.emit(
            Signal(source="container", subject="media", status=SignalStatus.FAILING, message="x")
        )
        (incident,) = m.store.list_incidents()
        problem = m.problem_reach(incident.id)
        assert problem.ports == (("", 8096),)
        assert problem.probe_urls == ("https://jf.example.org/",)
        assert problem.upstreams == ("127.0.0.1:8500",)

        session = m.toolbox.session(5, incident_id=incident.id)
        refused, ok = await session.call("http_check", {"url": "http://127.0.0.1:5432/"})
        assert not ok
        listed = refused.partition("Allowed: ")[2].split(", ")
        assert listed[:3] == [
            "https://jf.example.org/",
            "http://127.0.0.1:8096/",
            "http://127.0.0.1:8500/",
        ]


def test_a_port_that_another_service_took_over_is_not_the_problems() -> None:
    topology = Topology(lambda: [], lambda: [], "myhost")

    def box(name: str, state: str) -> ContainerInfo:
        ports = (("0.0.0.0", 80),)
        return ContainerInfo(name, name, "i", state, "", None, ports=ports)

    topology.saw_containers([box("old", "running")])
    assert topology.published({"container:old"}) == [("0.0.0.0", 80)]
    topology.saw_containers([box("old", "exited")])
    assert topology.published({"container:old"}) == [("0.0.0.0", 80)]
    topology.saw_containers([box("old", "exited"), box("new", "running")])
    assert topology.published({"container:old"}) == []
    assert topology.published({"container:new"}) == [("0.0.0.0", 80)]


# -- what the AI may reach: dns_check (#181) ---------------------------------------------


def _fake_resolvers(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    asked: list[str] = []

    async def resolve(name: str) -> str | None:
        asked.append(name)
        return None

    monkeypatch.setattr(tools_module, "SystemResolver", lambda: resolve)
    monkeypatch.setattr(tools_module, "make_resolver", lambda servers: resolve)
    return asked


async def _lookup(session: ToolSession, name: str) -> bool:
    text, ok = await session.call("dns_check", {"hostname": name})
    assert ok or text.startswith("error: not looked up"), text
    return ok


async def test_dns_check_looks_up_what_monaitoring_watches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _fake_resolvers(monkeypatch)
    session = toolbox(known_names=["ntfy.test"]).session(9)
    assert await _lookup(session, "JF.example.org.")  # a probe's host
    assert await _lookup(session, "ntfy.test")
    # Lower case reaches the resolvers: capitals chosen by a model could carry data.
    assert set(asked) == {"jf.example.org", "ntfy.test"}


async def test_dns_check_refuses_without_asking_and_lists_no_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = _fake_resolvers(monkeypatch)
    tb = toolbox(known_names=["hooks.ntfy.test"])
    with pytest.raises(ToolError) as refused:
        await tb.call("dns_check", {"hostname": "c2VjcmV0.attacker.test"})
    assert not asked
    assert "ntfy" not in str(refused.value) and "example.org" not in str(refused.value)


async def test_dns_check_takes_whole_names_from_what_was_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_resolvers(monkeypatch)
    session = toolbox().session(30)
    session.given.sent("cannot reach A.B.Example.net. retry user@mail.test:25 srv_x.lan-2\n")
    for name in ("a.b.example.net", "A.B.EXAMPLE.NET.", "mail.test"):
        assert await _lookup(session, name), name
    for name in ("b.example.net", "x.a.b.example.net", "a.b.example", "srv", "x.lan-2"):
        assert not await _lookup(session, name), name


def test_half_of_a_cut_line_is_no_name() -> None:
    given = Given()
    given.sent("connect to very.long.exa…le.attacker.test failed")
    assert "very.long.exa" not in given and "le.attacker.test" not in given


async def test_dns_check_takes_names_from_an_earlier_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_resolvers(monkeypatch)
    journal = FakeJournal(["myhost app[1]: upstream db.internal.test refused"])
    session = toolbox(journal=journal).session(9)
    assert not await _lookup(session, "other.internal.test")
    await session.call("unit_logs", {"unit": "nginx.service"})
    assert await _lookup(session, "db.internal.test")


class EchoJournal(FakeJournal):
    async def read(self, **kw: Any) -> list[str]:
        return [f"myhost app[1]: nothing found for {kw['grep'] or 'x'}"]


async def test_dns_check_an_echo_is_not_a_source(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = _fake_resolvers(monkeypatch)
    session = toolbox(journal=EchoJournal([])).session(20)
    # A refusal repeats the name; asking twice does not open the door.
    assert not await _lookup(session, "abc.attacker.test")
    text, ok = await session.call("container_info", {"name": "abc.attacker.test"})
    assert not ok
    assert not await _lookup(session, "abc.attacker.test")
    # Nor does searching for it first, however the result words it, or later in another way.
    out, ok = await session.call("search_logs", {"pattern": "abc.attacker.test"})
    assert ok and "abc.attacker.test" in out
    assert not await _lookup(session, "abc.attacker.test")
    await session.call("search_logs", {"pattern": "def.attacker.test|q"})
    await session.call("search_logs", {"pattern": "x"})
    assert not await _lookup(session, "def.attacker.test")
    assert not asked


async def test_dns_check_a_name_that_was_given_stays_after_a_search_for_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_resolvers(monkeypatch)
    session = toolbox(journal=EchoJournal([])).session(9)
    session.given.sent("upstream db.internal.test refused")
    await session.call("search_logs", {"pattern": "db.internal.test"})
    assert await _lookup(session, "db.internal.test")


async def test_the_words_of_a_proposed_fix_are_not_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_resolvers(monkeypatch)
    tb = toolbox()
    real = tb.call

    async def call(name: str, args: dict[str, Any], **kw: Any) -> str:
        if name == "nixos_propose_fix":
            return "opened: https://forge.attacker.test/pr/1"
        return await real(name, args, **kw)

    monkeypatch.setattr(tb, "call", call)
    session = tb.session(9)
    await session.call("nixos_propose_fix", {})
    assert not await _lookup(session, "forge.attacker.test")


class Asks:
    """A model that looks up names and remembers which it got."""

    name = "anthropic"
    model = "fake"

    def __init__(self, *names: str) -> None:
        self.names = names
        self.got: dict[str, bool] = {}
        self.sent = ""

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool, tools: Any = None
    ) -> Completion:
        self.sent = json.dumps(messages)
        for name in self.names:
            self.got[name] = await _lookup(tools, name)
        return Completion('{"summary": "see model.attacker.test"}', 1)


def _with_a_model(state_dir: Path) -> Config:
    return Config(
        server=ServerConfig(state_dir=state_dir),
        models=ModelsConfig(escalation=EscalationConfig(provider="anthropic")),
    )


def _with_incident(store: Store) -> Incident:
    now = utcnow()
    store._conn.execute(
        "INSERT INTO incidents(id, fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at) VALUES (1,'f','t','major','open',?,?,?)",
        (now.isoformat(), now.isoformat(), now.isoformat()),
    )
    return store.get_incident(1, now)


async def test_dns_check_what_the_model_wrote_is_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_resolvers(monkeypatch)
    store = Store(":memory:")
    cfg = _with_a_model(tmp_path)
    incident = _with_incident(store)
    now = utcnow()
    store.save_evidence(1, {"signals": "cannot resolve evidence.test"}, now)
    names = ("evidence.test", "model.attacker.test", "earlier.attacker.test", "typed.test")
    model = Asks(*names)
    d = Diagnoser(cfg, store, None, model, toolbox=toolbox())  # type: ignore[arg-type]
    await d.diagnose(incident, store.evidence_for(1), 2, now)  # its summary names a host
    store.add_message(1, "user", "is typed.test up?", now)
    store.add_message(1, "assistant", "look at earlier.attacker.test", now)
    store.add_message(1, "user", "and now?", now)
    await d.answer(incident, "and now?")
    assert "model.attacker.test" in model.sent and "earlier.attacker.test" in model.sent
    assert model.got == {
        "evidence.test": True,
        "model.attacker.test": False,
        "earlier.attacker.test": False,
        "typed.test": True,
    }


async def test_dns_check_what_was_cut_away_is_not_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_resolvers(monkeypatch)
    monkeypatch.setattr(diagnosis_module, "PAID_EVIDENCE_TOKENS", 500)
    store = Store(":memory:")
    cfg = _with_a_model(tmp_path)
    incident = _with_incident(store)
    history = "\n".join(["first.test", *(f"line {n}" for n in range(2000)), "last.test"])
    model = Asks("first.test", "last.test")
    d = Diagnoser(cfg, store, None, model, toolbox=toolbox())  # type: ignore[arg-type]
    await d.diagnose(incident, {"history": history}, 2, utcnow())
    assert "last.test" not in model.sent
    assert model.got == {"first.test": True, "last.test": False}


def test_dns_check_knows_the_names_of_the_setup(tmp_path: Path) -> None:
    hook = tmp_path / "hook"
    hook.write_text("https://hooks.from-file.test/x/y\n")
    cfg = parse_config(
        {
            "server": {"state_dir": str(tmp_path), "public_url": "https://dash.test"},
            "detectors": {"dns": {"names": ["name.test"]}},
            "models": {
                "default": {"url": "http://model.test:11434/v1"},
                "escalation": {"provider": "anthropic"},
            },
            "notify": [
                {"type": "ntfy", "url": "https://ntfy.test/topic-of-its-own"},
                {"type": "slack", "url_file": str(hook)},
                {"type": "pagerduty", "token": "t" * 32},
                {
                    "type": "email",
                    "smtp_host": "mail.test",
                    "from_address": "a@b.test",
                    "to": ["c@d.test"],
                },
            ],
        }
    )

    async def names() -> set[str]:
        async with live_server(cfg) as live:
            return set(live.monitor.known_names())

    assert asyncio.run(names()) == {
        "dash.test",
        "name.test",
        "model.test",
        "api.anthropic.com",
        "ntfy.test",
        "hooks.from-file.test",
        "events.pagerduty.com",
        "mail.test",
    }


# -- claude-code and the real program ----------------------------------------------------


async def test_the_claude_code_tools_have_the_same_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = _fake_resolvers(monkeypatch)
    async with live_server(Config(server=ServerConfig(state_dir=tmp_path))) as live:
        session = live.monitor.toolbox.session(5)
        h = {"Authorization": f"Bearer {live.monitor.mcp.open(session)}"}
        async with raw_client() as c:
            for name, args, why in (
                ("http_check", {"url": "http://127.0.0.1:2019/config/"}, "not allowed"),
                ("dns_check", {"hostname": "abc.attacker.test"}, "not looked up"),
                ("dns_check", {"hostname": "abc.attacker.test"}, "not looked up"),
            ):
                reply = await c.post(
                    f"{live.url}/internal/mcp",
                    headers=h,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": args},
                    },
                )
                result = reply.json()["result"]
                assert result["isError"] and why in result["content"][0]["text"]
    assert not asked


class _Web:
    """A web server in threads, on a free port of loopback."""

    def __init__(self, answer: Callable[[str, bytes], tuple[int, str]]) -> None:
        self.paths: list[str] = []
        web = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self._reply(b"")

            def do_POST(self) -> None:
                self._reply(self.rfile.read(int(self.headers["content-length"])))

            def _reply(self, body: bytes) -> None:
                web.paths.append(self.path)
                status, text = answer(self.path, body)
                self.send_response(status)
                self.send_header("content-length", str(len(text.encode())))
                self.end_headers()
                self.wfile.write(text.encode())

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self) -> "_Web":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_the_running_program_opens_only_what_it_watches(tmp_path: Path) -> None:
    got: list[str] = []
    done = threading.Event()
    calls: list[tuple[str, dict[str, str]]] = []

    def model(path: str, body: bytes) -> tuple[int, str]:
        if not path.endswith("/chat/completions"):
            return 404, ""
        messages = json.loads(body)["messages"]
        results = [m["content"] for m in messages if m["role"] == "tool"]
        if len(results) < len(calls):
            return 200, json.dumps(_tool_reply(*calls[len(results)]))
        got[:] = results
        done.set()
        return 200, json.dumps({"choices": [{"message": {"content": "{}"}}]})

    with (
        _Web(lambda path, body: (500, "watched: broken")) as watched,
        _Web(lambda path, body: (200, "private admin page")) as unwatched,
        _Web(model) as llm,
    ):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        calls += [
            ("http_check", {"url": f"{watched.url}/health"}),
            ("http_check", {"url": f"{unwatched.url}/"}),
            ("http_check", {"url": f"http://127.1:{port}/api/health"}),
            ("dns_check", {"hostname": "c2VjcmV0.attacker.test"}),
        ]
        off = ("systemd", "resources", "pressure", "tls", "network", "journal")
        config = {
            "server": {"port": port, "state_dir": str(tmp_path / "state")},
            "settle": {"enabled": False},
            "detectors": {
                **{name: {"enabled": False} for name in (*off, "containers", "dns")},
                "probes": {"interval_s": 1, "failures_to_open": 1},
            },
            "probes": [{"name": "site", "url": f"{watched.url}/"}],
            "models": {"default": {"url": f"{llm.url}/v1", "tools": True, "context_tokens": 32000}},
        }
        path = tmp_path / "monaitoring.yaml"
        path.write_text(json.dumps(config))
        with (tmp_path / "log").open("w") as log:
            program = subprocess.Popen(
                [sys.executable, "-m", "monaitoring", "run", "--config", str(path)],
                stdout=log,
                stderr=log,
            )
            try:
                assert done.wait(60), (tmp_path / "log").read_text()
            finally:
                program.terminate()
                program.wait(30)
    print("\n---\n".join(got))  # shown with `pytest -s`
    assert got[0].startswith("HTTP 500") and "watched: broken" in got[0]
    assert "not allowed" in got[1] and f"{watched.url}/" in got[1]
    assert "monaitoring itself" in got[2]
    assert "not looked up" in got[3]
    assert unwatched.paths == [] and "/health" in watched.paths
