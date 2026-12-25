"""Issue #6: a linked NixOS configuration repository, read by the model, and pull requests
with proposed fixes (nixos.pr_enabled). Issue #15: every tier in nixos.pr_tiers may propose,
one request per incident across tiers."""

import asyncio
import base64
import json
import logging
import os
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import (
    Config,
    ConfigError,
    EscalationConfig,
    ModelConfig,
    ModelsConfig,
    NixosConfig,
    ServerConfig,
    detect_forge,
    parse_config,
)
from monaitoring.diagnosis import Diagnoser
from monaitoring.host import VitalsReader
from monaitoring.models import Incident, IncidentState, Severity, utcnow
from monaitoring.nixos_repo import NO_GIT, NixosRepo, RepoError
from monaitoring.providers import Completion, OpenAIProvider, ProviderError
from monaitoring.redact import Redactor
from monaitoring.store import Store
from monaitoring.tools import ToolBox, ToolError

from .conftest import live_server, raw_client

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

TOKEN = "ghp_" + "x" * 36
SECRET = "hunter2-very-secret"
GIT_ENV = {
    "PATH": os.environ.get("PATH", ""),
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@t",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@t",
}


def git(*args: str, cwd: Path) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, env=GIT_ENV, check=True, capture_output=True, text=True
    ).stdout


@pytest.fixture
def remote(tmp_path: Path) -> Path:
    """A bare repository with a small flake-style configuration on `main`."""
    src = tmp_path / "src"
    (src / "hosts" / "myhost").mkdir(parents=True)
    (src / "modules").mkdir()
    (src / "flake.nix").write_text("{ outputs = { ... }: { }; }\n")
    (src / "hosts" / "myhost" / "default.nix").write_text(
        "{ ... }:\n{\n  imports = [ ../../modules/web.nix ];\n"
        '  networking.hostName = "myhost";\n}\n'
    )
    (src / "modules" / "web.nix").write_text(
        '{ ... }:\n{\n  services.nginx.enable = true;\n  services.nginx.virtualHosts."x".root = '
        '"/srv/www";\n  services.nginx.package = pkgs.nginxMainline;\n}\n'
    )
    (src / "logo.png").write_bytes(b"\x89PNG\x00\x00binary")
    git("init", "--quiet", "--initial-branch=main", cwd=src)
    git("add", ".", cwd=src)
    git("commit", "--quiet", "-m", "init", cwd=src)
    bare = tmp_path / "remote.git"
    git("clone", "--quiet", "--bare", str(src), str(bare), cwd=tmp_path)
    return bare


def make_repo(
    tmp_path: Path,
    remote: Path,
    *,
    pr: bool = False,
    url: str = "https://github.com/owner/nixos-config",
    handler: Any = None,
    store: Store | None = None,
    **cfg: Any,
) -> NixosRepo:
    token_file = tmp_path / "gh-token"
    token_file.write_text(TOKEN + "\n")
    if pr:
        nixos = NixosConfig(
            enabled=True,
            repo=url,
            pr_enabled=True,
            token_file=token_file,
            path="hosts/myhost",
            **cfg,
        )
    else:
        nixos = NixosConfig(enabled=True, repo=f"file://{remote}", path="hosts/myhost", **cfg)
    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler or (lambda r: httpx.Response(500)))
    )
    state = tmp_path / "state"
    state.mkdir(exist_ok=True)
    repo = NixosRepo(
        nixos,
        state,
        http,
        lambda: Redactor([("SECRET", SECRET), ("gh-token", TOKEN)]),
        store=store or Store(tmp_path / "m.db"),  # the same file: a restart finds it
        host="myhost",
    )
    repo.repo = f"file://{remote}"  # git talks to the local remote; the API URL stays GitHub
    return repo


def toolbox(repo: NixosRepo | None) -> ToolBox:
    async def names() -> list[str]:
        return ["nginx.service"]

    return ToolBox(
        journal=None,
        units=None,
        unit_names=names,
        containers=None,
        probe_urls=lambda: [],
        http=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))),
        vitals=VitalsReader(["/"]),
        redact=lambda: Redactor([("SECRET", SECRET)]),
        public_resolvers=["1.1.1.1"],
        nixos=repo,
    )


# -- config -----------------------------------------------------------------------------


def test_off_by_default() -> None:
    cfg = Config()
    assert not cfg.nixos.enabled and not cfg.nixos.pr_enabled
    assert (cfg.nixos.max_prs_per_day, cfg.nixos.max_open_prs) == (3, 5)
    assert cfg.nixos.pr_tiers == [1, 2]  # once pull requests are on, every tier may propose
    assert not cfg.nixos.may_propose(1) and not cfg.nixos.may_propose(2)


def _pr_config(tmp_path: Path, **nixos: Any) -> dict[str, Any]:
    token = tmp_path / "t"
    token.write_text(TOKEN)
    return {
        "enabled": True,
        "repo": "https://github.com/a/b",
        "pr_enabled": True,
        "token_file": str(token),
    } | nixos


def test_pr_tiers(tmp_path: Path) -> None:
    cfg = parse_config({"nixos": _pr_config(tmp_path)})
    assert cfg.nixos.may_propose(1) and cfg.nixos.may_propose(2)
    cfg = parse_config({"nixos": _pr_config(tmp_path, pr_tiers=[2, 2])})
    assert cfg.nixos.pr_tiers == [2]
    assert not cfg.nixos.may_propose(1) and cfg.nixos.may_propose(2)
    assert parse_config({"nixos": _pr_config(tmp_path, pr_tiers=[2, 1])}).nixos.pr_tiers == [1, 2]
    for bad in ([], [3], ["one"]):
        with pytest.raises(ConfigError) as exc:
            parse_config({"nixos": _pr_config(tmp_path, pr_tiers=bad)})
        assert "nixos.pr_tiers" in str(exc.value)


def test_pr_tier_whose_models_have_no_tools_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="monaitoring.config")
    parse_config({"nixos": _pr_config(tmp_path), "models": {"default": {"tools": False}}})
    assert "pr_tiers includes tier 1, but models.default has tools: false" in caplog.text
    caplog.clear()
    # A fallback that can call tools, `tools: auto`, or tier 1 left out of pr_tiers: fine.
    for models, nixos in [
        ({"default": {"tools": False, "fallbacks": [{"tools": "auto"}]}}, {}),
        ({"default": {}}, {}),
        ({"default": {"tools": False}}, {"pr_tiers": [2]}),
    ]:
        parse_config({"nixos": _pr_config(tmp_path, **nixos), "models": models})
    assert "pr_tiers" not in caplog.text


@pytest.mark.parametrize(
    ("nixos", "message"),
    [
        ({"enabled": True}, "needs `repo`"),
        ({"enabled": True, "repo": "http://github.com/a/b"}, "https:// or file://"),
        ({"enabled": True, "repo": "git@github.com:a/b.git"}, "https:// or file://"),
        ({"enabled": True, "repo": f"https://x:{TOKEN}@github.com/a/b"}, "token_file"),
        ({"enabled": True, "repo": "https://github.com/a/b", "path": "../etc"}, "relative"),
        (
            {"enabled": True, "repo": "https://github.com/a/b", "branch": "--upload-pack=x"},
            "branch",
        ),
        ({"repo": "https://github.com/a/b", "pr_enabled": True}, "needs nixos.enabled"),
        ({"enabled": True, "repo": "https://github.com/a/b", "pr_enabled": True}, "token_file"),
        ({"enabled": True, "repo": "file:///srv/nixos", "pr_enabled": True}, "https://"),
    ],
)
def test_invalid_nixos_config(nixos: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as exc:
        parse_config({"nixos": nixos})
    assert message in str(exc.value)
    assert TOKEN not in str(exc.value)  # input values are never echoed


def test_token_file_is_redacted_everywhere(tmp_path: Path) -> None:
    cfg = parse_config(
        {
            "nixos": {
                "enabled": True,
                "repo": "https://github.com/owner/nixos-config",
                "token_file": str(tmp_path / "tok"),
                "pr_enabled": True,
            }
        }
    )
    assert tmp_path / "tok" in cfg.redact.files


# -- checkout and read-only tools ---------------------------------------------------------


async def test_fetch_and_read(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote)
    assert await repo.refresh()
    assert repo.base_branch == "main" and repo.commit and repo.error is None
    files = repo.list_files()
    assert "hosts/myhost/default.nix" in files and "modules/web.nix" in files
    assert ".git" not in files
    text = repo.read_file("modules/web.nix", 3, 1)
    assert "services.nginx.enable = true;" in text and "of 6" in text
    assert "modules/web.nix:3:" in repo.search("NGINX.ENABLE")
    assert repo.search("(a+)+$") == ""  # plain text, not a regular expression


@pytest.mark.parametrize(
    "path", ["../remote.git/config", ".git/config", "/etc/passwd", "a/../../x"]
)
async def test_paths_stay_inside_the_checkout(tmp_path: Path, remote: Path, path: str) -> None:
    repo = make_repo(tmp_path, remote)
    await repo.refresh()
    with pytest.raises(ToolError):
        repo.read_file(path)


async def test_symlinks_out_of_the_checkout_are_refused(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote)
    await repo.refresh()
    outside = tmp_path / "outside.txt"
    outside.write_text(SECRET)
    (repo.dir / "link.nix").symlink_to(outside)
    with pytest.raises(ToolError):
        repo.read_file("link.nix")
    with pytest.raises(ToolError, match="binary"):
        repo.read_file("logo.png")


async def test_unreachable_remote_is_reported_not_raised(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, tmp_path / "missing.git")
    assert not await repo.refresh()
    assert repo.error and "git" in repo.error
    with pytest.raises(ToolError, match="not checked out"):
        repo.list_files()
    assert "last refresh failed" in repo.context(["nginx.service"])


async def test_missing_git_is_reported_at_startup_and_on_every_refresh(
    tmp_path: Path, remote: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Issue #23: without git on PATH the only trace was "cannot run git
    (FileNotFoundError)", first seen inside an incident's evidence."""
    empty = tmp_path / "bin"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))
    with caplog.at_level(logging.ERROR, logger="monaitoring.nixos_repo"):
        repo = make_repo(tmp_path, remote)
    assert repo.error == NO_GIT
    assert "git is not on the service's PATH" in caplog.text
    assert repo.status()["error"] == NO_GIT
    assert not await repo.refresh()
    assert repo.error == NO_GIT
    assert "pkgs.git" in repo.context(["nginx.service"])


async def test_context_shows_how_the_affected_service_is_configured(
    tmp_path: Path, remote: Path
) -> None:
    repo = make_repo(tmp_path, remote)
    await repo.refresh()
    ctx = repo.context(["nginx.service", "getty@tty1.service"])
    assert "this host's configuration: hosts/myhost" in ctx
    assert "modules/web.nix:3: services.nginx.enable = true;" in ctx


async def test_toolbox_offers_repo_tools_and_redacts(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote)
    await repo.refresh()
    (repo.dir / "modules" / "web.nix").write_text(f'{{ password = "{SECRET}"; }}\n')
    box = toolbox(repo)
    names = {s.name for s in box.specs()}
    assert {"nixos_list_files", "nixos_read_file", "nixos_search"} <= names
    assert "nixos_propose_fix" not in box.specs(write=True)  # pr_enabled is off
    session = box.session(5, incident_id=1, write=True)
    text, ok = await session.call("nixos_read_file", {"path": "modules/web.nix"})
    assert ok and SECRET not in text
    text, ok = await session.call("nixos_propose_fix", {"title": "x", "body": "", "edits": []})
    assert not ok and "unknown tool" in text
    assert "nixos_read_file" not in {s.name for s in toolbox(None).specs()}


# -- pull requests ------------------------------------------------------------------------


EDIT = {
    "path": "modules/web.nix",
    "old": "pkgs.nginxMainline",
    "new": "pkgs.nginxStable",
}


def github(seen: list[httpx.Request]) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":  # which requests are open
            return httpx.Response(200, json=[])
        seen.append(request)
        return httpx.Response(
            201, json={"html_url": "https://github.com/owner/nixos-config/pull/9"}
        )

    return handler


async def test_propose_fix_pushes_a_branch_and_opens_a_pull_request(
    tmp_path: Path, remote: Path
) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    main_before = git("rev-parse", "main", cwd=remote)

    box = toolbox(repo)
    session = box.session(5, incident_id=7, write=True)
    assert "nixos_propose_fix" in {s.name for s in session.specs()}
    text, ok = await session.call(
        "nixos_propose_fix",
        {"title": "nginx: back to stable", "body": "mainline crashes", "edits": [EDIT]},
    )
    assert ok, text
    assert session.pull_request == "https://github.com/owner/nixos-config/pull/9"

    # The default branch is untouched; the fix is on its own branch.
    assert git("rev-parse", "main", cwd=remote) == main_before
    branch = "monaitoring/myhost/incident-7"
    content = git("show", f"{branch}:modules/web.nix", cwd=remote)
    assert "pkgs.nginxStable" in content and "nginxMainline" not in content
    log = git("log", "-1", "--format=%an%n%B", branch, cwd=remote)
    assert log.startswith("monaitoring\nnginx: back to stable") and "incident #7" in log

    (request,) = seen
    assert str(request.url) == "https://api.github.com/repos/owner/nixos-config/pulls"
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    body = json.loads(request.content)
    assert body["head"] == branch and body["base"] == "main"

    # The read checkout is back on the base commit, and the work tree is gone.
    assert "nginxMainline" in repo.read_file("modules/web.nix")
    assert not (repo.state_dir / "nixos-pr").exists()

    # Once per incident.
    again = await repo.propose_fix(7, "again", "", [EDIT])
    assert again == "https://github.com/owner/nixos-config/pull/9" and len(seen) == 1


async def test_sessions_without_write_cannot_propose(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True)
    box = toolbox(repo)
    assert "nixos_propose_fix" not in {s.name for s in box.session(5, write=False).specs()}
    text, ok = await box.session(5, incident_id=1).call(
        "nixos_propose_fix", {"title": "t", "body": "b", "edits": [EDIT]}
    )
    assert not ok and "unknown tool" in text


@pytest.mark.parametrize(
    ("edits", "message"),
    [
        ([{"path": "modules/web.nix", "old": "nope", "new": "x"}], "not found"),
        ([{"path": "modules/web.nix", "old": "services.nginx", "new": "x"}], "3 times"),
        ([{"path": "modules/web.nix", "old": "«redacted:secret»", "new": "x"}], "redacted"),
        ([{"path": "modules/web.nix", "old": "pkgs.nginxMainline", "new": SECRET}], "secret"),
        ([{"path": "modules/web.nix", "old": "pkgs.nginxMainline", "new": TOKEN}], "secret"),
        ([{"path": ".git/config", "old": "", "new": "x"}], "inside the repository"),
        ([{"path": "../evil.nix", "old": "", "new": "x"}], "inside the repository"),
        ([{"path": "flake.nix", "old": "", "new": "x"}], "exists"),
        (
            [{"path": "modules/web.nix", "old": "pkgs.nginxMainline", "new": "pkgs.nginxMainline"}],
            "change nothing",
        ),  # fmt: skip
        ([], "1-20"),
    ],
)
async def test_bad_edits_are_refused_and_nothing_is_pushed(
    tmp_path: Path, remote: Path, edits: list[Any], message: str
) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    with pytest.raises(ToolError, match=message):
        await repo.propose_fix(3, "fix", "body", edits)
    assert "monaitoring/" not in git("branch", "--list", cwd=remote) and not seen


async def test_new_files_and_passwordfile_options_are_fine(tmp_path: Path, remote: Path) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    edits = [
        {"path": "modules/extra.nix", "old": "", "new": '{ passwordFile = "/run/agenix/db"; }\n'},
    ]
    assert (await repo.propose_fix(4, "add extra", "", edits)).endswith("/pull/9")
    assert "passwordFile" in git(
        "show", "monaitoring/myhost/incident-4:modules/extra.nix", cwd=remote
    )


async def test_existing_branch_is_never_overwritten(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True, handler=github([]))
    git("branch", "monaitoring/myhost/incident-5", "main", cwd=remote)
    before = git("rev-parse", "monaitoring/myhost/incident-5", cwd=remote)
    with pytest.raises(RepoError, match="already exists"):
        await repo.propose_fix(5, "fix", "", [EDIT])
    assert git("rev-parse", "monaitoring/myhost/incident-5", cwd=remote) == before


async def test_daily_limit(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True, handler=github([]), max_prs_per_day=1)
    await repo.propose_fix(1, "one", "", [EDIT])
    with pytest.raises(ToolError, match="daily limit"):
        await repo.propose_fix(2, "two", "", [EDIT])


async def test_failed_pull_request_never_shows_the_token(tmp_path: Path, remote: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(422, json={"message": f"bad credentials {TOKEN}"})

    repo = make_repo(tmp_path, remote, pr=True, handler=handler)
    with pytest.raises(RepoError) as exc:
        await repo.propose_fix(6, "fix", "", [EDIT])
    assert "HTTP 422" in str(exc.value) and "pushed" in str(exc.value)
    assert TOKEN not in str(exc.value)


def test_token_goes_in_a_scoped_header_never_the_url(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True)
    repo.repo = "https://github.com/owner/nixos-config"
    env = repo._env(TOKEN)
    keys = [env[f"GIT_CONFIG_KEY_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))]
    assert "http.https://github.com/.extraHeader" in keys
    assert all(TOKEN not in v for v in env.values())  # base64 in a header, not the raw token
    assert repo._scrub(f"fatal: {TOKEN} {repo._basic(TOKEN)}", TOKEN).count("«token»") == 2
    status = json.dumps(repo.status())
    assert TOKEN not in status and "gh-token" not in status
    # A file:// remote never gets the header.
    repo.repo = f"file://{remote}"
    assert "extraHeader" not in json.dumps(repo._env(TOKEN))


# -- diagnosis -----------------------------------------------------------------------------


class ProposingProvider:
    name = "anthropic"
    model = "fake"

    def __init__(self) -> None:
        self.systems: list[str] = []

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool, tools: Any = None
    ) -> Completion:
        self.systems.append(system)
        text, ok = await tools.call("nixos_read_file", {"path": "modules/web.nix"})
        assert ok
        if "nixos_propose_fix" in {s.name for s in tools.specs()}:
            await tools.call(
                "nixos_propose_fix", {"title": "nginx stable", "body": "b", "edits": [EDIT]}
            )
        return Completion(
            json.dumps(
                {
                    "summary": "nginx crashes",
                    "probable_cause": "mainline package",
                    "confidence": 0.8,
                    "evidence": [{"source": "nixos_read_file", "quote": "pkgs.nginxMainline"}],
                }
            ),
            10,
        )


def _incident(store: Store) -> Incident:
    now = utcnow()
    store._conn.execute(
        "INSERT INTO incidents(id, fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at) VALUES (1,'f','t','major','open',?,?,?)",
        (now.isoformat(), now.isoformat(), now.isoformat()),
    )
    return Incident(
        id=1,
        fingerprint="f",
        title="nginx.service failed",
        severity=Severity.MAJOR,
        state=IncidentState.OPEN,
        opened_at=now,
        down_since=now,
    )


async def test_tier2_diagnosis_reads_the_repo_and_records_the_pull_request(
    tmp_path: Path, remote: Path
) -> None:
    repo = make_repo(tmp_path, remote, pr=True, handler=github([]))
    await repo.refresh()
    store = Store(":memory:")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(
            default=ModelConfig(), escalation=EscalationConfig(provider="anthropic")
        ),
    )
    provider = ProposingProvider()
    d = Diagnoser(cfg, store, provider, provider, toolbox=toolbox(repo))  # type: ignore[arg-type]
    result = await d.diagnose(_incident(store), {"signals": "nginx failed"}, 2, utcnow())
    assert result is not None and result.confidence == 0.8
    assert "nixos_* tools" in provider.systems[0] and "hosts/myhost" in provider.systems[0]
    assert "nixos_propose_fix ONCE" in provider.systems[0]
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None
    assert rec.result["pull_request"] == "https://github.com/owner/nixos-config/pull/9"


class RecordingProvider:
    """Records what it was given; calls no tools."""

    name = "openai"
    model = "small"

    def __init__(self) -> None:
        self.systems: list[str] = []
        self.tools: list[list[str] | None] = []

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool, tools: Any = None
    ) -> Completion:
        self.systems.append(system)
        self.tools.append([s.name for s in tools.specs()] if tools is not None else None)
        return Completion(json.dumps({"summary": "s", "probable_cause": "c"}), 5)


def _diagnoser(
    tmp_path: Path,
    repo: NixosRepo,
    tier1: Any,
    tier2: Any = None,
    *,
    default: dict[str, Any] | None = None,
    escalation: dict[str, Any] | None = None,
    fallbacks: dict[int, list[Any]] | None = None,
) -> tuple[Diagnoser, Store]:
    store = Store(":memory:")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(
            default=ModelConfig(**(default or {})),
            escalation=EscalationConfig(**escalation) if escalation is not None else None,
        ),
    )
    d = Diagnoser(cfg, store, tier1, tier2, toolbox=toolbox(repo), fallbacks=fallbacks)
    return d, store


async def test_tier1_proposes_a_fix_with_only_the_repository_tools(
    tmp_path: Path, remote: Path
) -> None:
    """Tier 1 on `tools: auto` (a small local model) gets the nixos_* tools when it may
    propose a fix, and none of the host tools."""
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    provider = ProposingProvider()
    d, store = _diagnoser(tmp_path, repo, provider)
    session = d.tool_session(1, d.model_config(1), provider, 1)  # type: ignore[arg-type]
    assert session is not None and session.nixos_only
    assert {s.name for s in session.specs()} == {
        "nixos_list_files",
        "nixos_read_file",
        "nixos_search",
        "nixos_propose_fix",
    }
    result = await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert result is not None
    system = provider.systems[0]
    assert "nixos_propose_fix ONCE" in system and "sure of the change" in system
    assert "JSON object only" in system
    assert "a journal search" not in system  # the host tools are neither offered nor described
    assert len(seen) == 1
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None
    assert rec.result["pull_request"] == "https://github.com/owner/nixos-config/pull/9"


@pytest.mark.parametrize(
    ("pr", "nixos", "default"),
    [
        (True, {"pr_tiers": [2]}, {}),  # tier 1 left out of pr_tiers
        (False, {}, {}),  # pull requests off: tier 1 on auto stays tool-free
        (True, {}, {"tools": False}),  # tools: false means no tools at all
    ],
)
async def test_tier1_gets_no_tools_unless_it_may_propose(
    tmp_path: Path, remote: Path, pr: bool, nixos: dict[str, Any], default: dict[str, Any]
) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=pr, handler=github(seen), **nixos)
    await repo.refresh()
    provider = RecordingProvider()
    d, store = _diagnoser(tmp_path, repo, provider, default=default)
    await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert provider.tools == [None]
    assert "nixos_propose_fix" not in provider.systems[0] and not seen


async def test_tier1_with_all_tools_but_not_in_pr_tiers_never_proposes(
    tmp_path: Path, remote: Path
) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen), pr_tiers=[2])
    await repo.refresh()
    provider = ProposingProvider()
    d, store = _diagnoser(tmp_path, repo, provider, default={"tools": True})
    await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert "nixos_propose_fix" not in provider.systems[0] and not seen
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None and "pull_request" not in rec.result


async def test_one_pull_request_per_incident_across_tiers(tmp_path: Path, remote: Path) -> None:
    """Tier 1 opens the request; tier 2 then escalates and is told the link instead of
    getting the tool, also after a restart (the link comes from the stored diagnosis)."""
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    tier1, tier2 = ProposingProvider(), ProposingProvider()
    d, store = _diagnoser(tmp_path, repo, tier1, tier2, escalation={"provider": "anthropic"})
    incident = _incident(store)
    await d.diagnose(incident, {"signals": "nginx failed"}, 1, utcnow())
    assert len(seen) == 1
    url = "https://github.com/owner/nixos-config/pull/9"

    repo.store = Store(":memory:")  # an older database: only the diagnosis has the link
    result = await d.diagnose(incident, {"signals": "nginx failed"}, 2, utcnow())
    assert result is not None
    assert "nixos_propose_fix ONCE" not in tier2.systems[0]
    assert f"already opened for this incident: {url}" in tier2.systems[0]
    assert len(seen) == 1  # tier 2 opened nothing
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.tier == 2 and rec.result is not None
    assert rec.result["pull_request"] == url  # the link stays on the newest diagnosis

    # A follow-up question is told about it too, and asked for plain text.
    chat = RecordingProvider()
    d.tiers[2] = chat  # type: ignore[assignment]
    await d.answer(incident, "what now?")
    assert f"already opened for this incident: {url}" in chat.systems[0]
    assert "JSON object only" not in chat.systems[0]


async def test_a_tier1_fallback_may_propose(tmp_path: Path, remote: Path) -> None:
    class Down:
        name = "openai"
        model = "down"

        async def complete(
            self,
            system: str,
            messages: list[dict[str, str]],
            *,
            json_output: bool,
            tools: Any = None,
        ) -> Completion:
            raise ProviderError("HTTP 503")

    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    fallback = ProposingProvider()
    d, store = _diagnoser(
        tmp_path,
        repo,
        Down(),
        default={"fallbacks": [{"provider": "anthropic"}]},
        fallbacks={1: [fallback]},
    )
    result = await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert result is not None and "nixos_propose_fix ONCE" in fallback.systems[0]
    assert len(seen) == 1


async def test_tier1_server_without_tool_calling_still_diagnoses(
    tmp_path: Path, remote: Path
) -> None:
    """A small local model whose server rejects `tools` gets one pass over the evidence:
    the diagnosis still lands, without a pull request."""
    bodies: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        bodies.append(body)
        if "tools" in body:
            return httpx.Response(400)
        reply = json.dumps({"summary": "nginx crashes", "probable_cause": "c", "confidence": 0.7})
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})

    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    cfg = ModelConfig(url="http://llm.invalid/v1")
    provider = OpenAIProvider(cfg, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    d, store = _diagnoser(tmp_path, repo, provider)
    result = await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert result is not None and result.summary == "nginx crashes"
    assert "nixos_propose_fix" in {t["function"]["name"] for t in bodies[0]["tools"]}
    assert "tools" not in bodies[-1] and not seen


# -- app wiring ----------------------------------------------------------------------------


async def test_settings_and_evidence_through_the_app(tmp_path: Path, remote: Path) -> None:
    token_file = tmp_path / "gh-token"
    token_file.write_text(TOKEN)
    (tmp_path / "state").mkdir()
    cfg = parse_config(
        {
            "server": {"state_dir": str(tmp_path / "state")},
            "nixos": {
                "enabled": True,
                "repo": f"file://{remote}",
                "path": "hosts/myhost",
                "token_file": str(token_file),
            },
        }
    )
    async with live_server(cfg) as live:
        nixos = live.monitor.nixos
        assert nixos is not None and await nixos.refresh()
        async with raw_client() as c:
            text = (await c.get(f"{live.url}/api/settings")).text
        data = json.loads(text)
        assert data["nixos"]["commit"] == nixos.commit and data["nixos"]["branch"] == "main"
        assert data["nixos"]["pr_enabled"] is False and data["nixos"]["pr_tiers"] == [1, 2]
        assert TOKEN not in text and "gh-token" not in text
        assert {"nixos_read_file", "nixos_search"} <= set(data["tools"])
        ctx = await live.monitor.collector._nixos_config(["nginx.service"])
        assert "services.nginx.enable" in ctx


async def test_a_fallback_never_opens_a_second_pull_request(tmp_path: Path, remote: Path) -> None:
    """Tier 2's first provider opens the request, then fails; the fallback is told the
    existing link instead of getting the tool, and a stray call is refused."""

    class ProposesThenFails(ProposingProvider):
        async def complete(
            self,
            system: str,
            messages: list[dict[str, str]],
            *,
            json_output: bool,
            tools: Any = None,
        ) -> Completion:
            await super().complete(system, messages, json_output=json_output, tools=tools)
            return Completion("no JSON here", 5)

    class Fallback(ProposingProvider):
        name = "openai"

        def __init__(self) -> None:
            super().__init__()
            self.replies: list[str] = []

        async def complete(
            self,
            system: str,
            messages: list[dict[str, str]],
            *,
            json_output: bool,
            tools: Any = None,
        ) -> Completion:
            text, ok = await tools.call(
                "nixos_propose_fix", {"title": "again", "body": "b", "edits": [EDIT]}
            )
            self.replies.append(text)
            return await super().complete(system, messages, json_output=json_output, tools=tools)

    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    store = Store(":memory:")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(
            default=ModelConfig(),
            escalation=EscalationConfig(
                provider="anthropic", fallbacks=[{"provider": "openai", "model": "gpt-5"}]
            ),
        ),
    )
    first, fallback = ProposesThenFails(), Fallback()
    d = Diagnoser(
        cfg,
        store,
        first,  # type: ignore[arg-type]
        first,  # type: ignore[arg-type]
        toolbox=toolbox(repo),
        fallbacks={2: [fallback]},  # type: ignore[list-item]
    )
    result = await d.diagnose(_incident(store), {"signals": "nginx failed"}, 2, utcnow())
    assert result is not None
    assert "nixos_propose_fix ONCE" not in fallback.systems[0]
    assert "already opened for this incident: https://" in fallback.systems[0]
    assert "unknown tool" in fallback.replies[0], fallback.replies
    assert len(seen) == 1  # one request for the incident, whichever provider answered
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None
    assert rec.result["pull_request"] == "https://github.com/owner/nixos-config/pull/9"


# -- forges --------------------------------------------------------------------------------


def forge_server(seen: list[httpx.Request], reply: dict[str, Any], status: int = 201) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        seen.append(request)
        return httpx.Response(status, json=reply)

    return handler


@pytest.mark.parametrize(
    ("url", "extra", "endpoint", "auth", "reply", "link", "git_user"),
    [
        (
            "https://gitlab.com/infra/nixos/hosts-config",  # nested groups
            {},
            "https://gitlab.com/api/v4/projects/infra%2Fnixos%2Fhosts-config/merge_requests",
            ("private-token", TOKEN),
            {"web_url": "https://gitlab.com/infra/nixos/hosts-config/-/merge_requests/4"},
            "https://gitlab.com/infra/nixos/hosts-config/-/merge_requests/4",
            "oauth2",
        ),
        (
            "https://git.example.org/me/nixos.git",  # self-hosted GitLab, API behind a prefix
            {"forge": "gitlab", "api_url": "https://git.example.org/gitlab/api/v4"},
            "https://git.example.org/gitlab/api/v4/projects/me%2Fnixos/merge_requests",
            ("private-token", TOKEN),
            {"web_url": "https://git.example.org/me/nixos/-/merge_requests/1"},
            "https://git.example.org/me/nixos/-/merge_requests/1",
            "oauth2",
        ),
        (
            "https://codeberg.org/me/nixos-config",
            {},
            "https://codeberg.org/api/v1/repos/me/nixos-config/pulls",
            ("authorization", f"token {TOKEN}"),
            {"html_url": "https://codeberg.org/me/nixos-config/pulls/2"},
            "https://codeberg.org/me/nixos-config/pulls/2",
            "monaitoring",
        ),
        (
            "https://forge.home.arpa/me/nixos",  # Forgejo on a host that gives nothing away
            {"forge": "gitea", "api_url": "https://forge.home.arpa/api/v1"},
            "https://forge.home.arpa/api/v1/repos/me/nixos/pulls",
            ("authorization", f"token {TOKEN}"),
            {"html_url": "https://forge.home.arpa/me/nixos/pulls/3"},
            "https://forge.home.arpa/me/nixos/pulls/3",
            "monaitoring",
        ),
        (
            "https://ghe.corp.example/team/nixos",  # GitHub Enterprise
            {"forge": "github"},
            "https://ghe.corp.example/api/v3/repos/team/nixos/pulls",
            ("authorization", f"Bearer {TOKEN}"),
            {"html_url": "https://ghe.corp.example/team/nixos/pull/5"},
            "https://ghe.corp.example/team/nixos/pull/5",
            "x-access-token",
        ),
    ],
)
async def test_each_forge_opens_its_request(
    tmp_path: Path,
    remote: Path,
    url: str,
    extra: dict[str, Any],
    endpoint: str,
    auth: tuple[str, str],
    reply: dict[str, Any],
    link: str,
    git_user: str,
) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, url=url, handler=forge_server(seen, reply), **extra)
    assert await repo.propose_fix(8, "nginx: stable", "why", [EDIT]) == link
    (request,) = seen
    assert str(request.url) == endpoint
    assert request.headers[auth[0]] == auth[1]
    body = json.loads(request.content)
    branch = "monaitoring/myhost/incident-8"
    assert repo.forge is not None
    if repo.forge.kind == "gitlab":
        assert body["source_branch"] == branch and body["target_branch"] == "main"
        assert body["title"] == "nginx: stable" and "incident #8" in body["description"]
    else:
        assert body["head"] == branch and body["base"] == "main" and "incident #8" in body["body"]
    assert "pkgs.nginxStable" in git("show", f"{branch}:modules/web.nix", cwd=remote)
    # The push credentials use the forge's user name, in a header scoped to its host.
    repo.repo = url
    env = repo._env(TOKEN)
    header = env[f"GIT_CONFIG_VALUE_{int(env['GIT_CONFIG_COUNT']) - 1}"]
    decoded = base64.b64decode(header.removeprefix("Authorization: Basic ")).decode()
    assert decoded == f"{git_user}:{TOKEN}"
    assert repo.status()["forge"] == repo.forge.kind


@pytest.mark.parametrize("forge_url", ["https://gitlab.com/g/p", "https://codeberg.org/o/r"])
async def test_forge_errors_never_show_the_token(
    tmp_path: Path, remote: Path, forge_url: str
) -> None:
    reply = {"message": {"base": [f"bad token {TOKEN}"]}, "error": TOKEN}
    repo = make_repo(
        tmp_path, remote, pr=True, url=forge_url, handler=forge_server([], reply, status=422)
    )
    with pytest.raises(RepoError) as exc:
        await repo.propose_fix(9, "fix", "", [EDIT])
    assert "HTTP 422" in str(exc.value) and "pushed" in str(exc.value)
    assert TOKEN not in str(exc.value)
    # The branch was pushed once; also after a restart it is not tried again.
    again = make_repo(tmp_path, remote, pr=True, url=forge_url, handler=forge_server([], reply))
    with pytest.raises(ToolError, match="not retrying"):
        await again.propose_fix(9, "fix", "", [EDIT])


@pytest.mark.parametrize(
    ("host", "forge"),
    [
        ("github.com", "github"),
        ("gitlab.com", "gitlab"),
        ("gitlab.example.org", "gitlab"),
        ("codeberg.org", "gitea"),
        ("gitea.home.arpa", "gitea"),
        ("forgejo.example.org", "gitea"),
        ("git.example.org", None),
    ],
)
def test_forge_detection(host: str, forge: str | None) -> None:
    assert detect_forge(host) == forge


@pytest.mark.parametrize(
    ("nixos", "message"),
    [
        ({"repo": "https://git.example.org/a/b"}, "set nixos.forge"),
        ({"repo": "https://github.com/a/b/c"}, "OWNER/REPO"),
        ({"repo": "https://gitlab.com/solo"}, "PROJECT"),
        ({"repo": "https://gitlab.com/a/b", "api_url": "http://gitlab.com/api/v4"}, "https://"),
        ({"repo": "https://git.example.org/a/b", "forge": "bitbucket"}, "forge"),
    ],
)
def test_forge_config_validation(tmp_path: Path, nixos: dict[str, Any], message: str) -> None:
    base = {"enabled": True, "pr_enabled": True, "token_file": str(tmp_path / "t")}
    with pytest.raises(ConfigError, match=message):
        parse_config({"nixos": base | nixos})


def test_forge_set_explicitly_for_a_self_hosted_instance(tmp_path: Path) -> None:
    cfg = parse_config(
        {
            "nixos": {
                "enabled": True,
                "repo": "https://git.example.org/a/b",
                "forge": "gitea",
                "pr_enabled": True,
                "token_file": str(tmp_path / "t"),
            }
        }
    )
    assert cfg.nixos.effective_forge() == "gitea"
    # Without pull requests the forge does not matter (a read-only checkout of any host).
    assert parse_config({"nixos": {"enabled": True, "repo": "https://git.example.org/a/b"}})


async def test_the_daily_limit_stays_over_a_restart(tmp_path: Path, remote: Path) -> None:
    first = make_repo(tmp_path, remote, pr=True, handler=github([]), max_prs_per_day=1)
    await first.propose_fix(1, "one", "", [EDIT])
    again = make_repo(tmp_path, remote, pr=True, handler=github([]), max_prs_per_day=1)
    assert again.prs_today() == 1
    with pytest.raises(ToolError, match="daily limit"):
        await again.propose_fix(2, "two", "", [EDIT])


async def test_a_stop_between_the_push_and_the_request_counts(tmp_path: Path, remote: Path) -> None:
    def stopped(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=[])
        raise asyncio.CancelledError  # monaitoring ends while the forge is asked

    first = make_repo(tmp_path, remote, pr=True, handler=stopped)
    with pytest.raises(asyncio.CancelledError):
        await first.propose_fix(1, "one", "", [EDIT])
    seen: list[httpx.Request] = []
    again = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    assert again.prs_today() == 1
    assert [r["state"] for r in again.status()["requests"]] == ["started"]
    with pytest.raises(RepoError, match="already exists"):
        await again.propose_fix(1, "one", "", [EDIT])
    assert not seen


async def test_a_push_that_is_refused_does_not_use_up_the_day(tmp_path: Path, remote: Path) -> None:
    hook = remote / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    repo = make_repo(tmp_path, remote, pr=True, handler=github([]))
    with pytest.raises(RepoError, match="declined"):  # not "already exists"
        await repo.propose_fix(1, "one", "", [EDIT])
    assert [r["state"] for r in repo.status()["requests"]] == ["not pushed"]
    assert repo.prs_today() == 0


def test_the_daily_limit_counts_the_last_24_hours(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True)
    for age in (timedelta(hours=25), timedelta(hours=23), -timedelta(days=900)):
        repo.store.add_pull_request(1, "b", 1, utcnow() - age)
    assert repo.prs_today() == 1  # not the old one, not the one of a wrong clock


def open_requests(kind: str, branches: list[str]) -> Any:
    """A forge that lists these open requests and adds the ones that are opened. Strangers
    have two more, from forks: one of them is deleted."""

    def entry(branch: str, repo: int | None) -> dict[str, Any]:
        if kind == "gitlab":
            return {"source_branch": branch, "source_project_id": repo, "target_project_id": 1}
        head = {"ref": branch, "repo": {"id": repo} if repo else None}
        return {"head": head, "base": {"ref": "main", "repo": {"id": 1}}}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            forks = [entry("monaitoring/myhost/incident-7", repo) for repo in (2, None)]
            return httpx.Response(200, json=[*forks, *(entry(b, 1) for b in branches)])
        sent = json.loads(request.content)
        branches.append(sent.get("head") or sent["source_branch"])
        url = "https://forge.test/pull/9"
        return httpx.Response(201, json={"html_url": url, "web_url": url})

    return handler


@pytest.mark.parametrize(
    ("kind", "url"),
    [
        ("github", "https://github.com/owner/nixos-config"),
        ("gitlab", "https://gitlab.com/g/p"),
        ("gitea", "https://codeberg.org/o/r"),
    ],
)
async def test_two_at_once_with_one_place_left_open_only_one(
    tmp_path: Path, remote: Path, kind: str, url: str
) -> None:
    branches = ["monaitoring/myhost/incident-90", "monaitoring/otherhost/incident-1", "fix"]
    handler = open_requests(kind, branches)
    repo = make_repo(tmp_path, remote, pr=True, url=url, handler=handler, max_open_prs=2)
    first, second = await asyncio.gather(
        repo.propose_fix(1, "one", "", [EDIT]),
        repo.propose_fix(2, "two", "", [EDIT]),
        return_exceptions=True,
    )
    assert first == "https://forge.test/pull/9"
    assert str(second) == ("2 requests of monaitoring are open and wait for a review; no new one")
    assert len(branches) == 4 and repo.prs_today() == 1


async def test_a_forge_that_does_not_list_leaves_the_daily_limit(
    tmp_path: Path, remote: Path, caplog: pytest.LogCaptureFixture
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            raise httpx.ConnectTimeout(f"no answer for {TOKEN}")
        return httpx.Response(201, json={"html_url": "https://forge.test/pull/9"})

    repo = make_repo(tmp_path, remote, pr=True, handler=handler, max_open_prs=1)
    assert await repo.propose_fix(1, "one", "", [EDIT]) == "https://forge.test/pull/9"
    assert caplog.text.count("only the daily limit counts") == 1 and TOKEN not in caplog.text
