"""Issue #6: a linked NixOS configuration repository, read by the model, and pull requests
with proposed fixes (tier 2, nixos.pr_enabled)."""

import base64
import json
import os
import shutil
import subprocess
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
from monaitoring.nixos_repo import NixosRepo, RepoError
from monaitoring.providers import Completion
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
    (src / "hosts" / "beast").mkdir(parents=True)
    (src / "modules").mkdir()
    (src / "flake.nix").write_text("{ outputs = { ... }: { }; }\n")
    (src / "hosts" / "beast" / "default.nix").write_text(
        '{ ... }:\n{\n  imports = [ ../../modules/web.nix ];\n  networking.hostName = "beast";\n}\n'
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
            path="hosts/beast",
            **cfg,
        )
    else:
        nixos = NixosConfig(enabled=True, repo=f"file://{remote}", path="hosts/beast", **cfg)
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
        host="beast",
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
    assert "hosts/beast/default.nix" in files and "modules/web.nix" in files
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


async def test_context_shows_how_the_affected_service_is_configured(
    tmp_path: Path, remote: Path
) -> None:
    repo = make_repo(tmp_path, remote)
    await repo.refresh()
    ctx = repo.context(["nginx.service", "getty@tty1.service"])
    assert "this host's configuration: hosts/beast" in ctx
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
    branch = "monaitoring/beast/incident-7"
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


async def test_tier1_and_disabled_sessions_cannot_propose(tmp_path: Path, remote: Path) -> None:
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
        "show", "monaitoring/beast/incident-4:modules/extra.nix", cwd=remote
    )


async def test_existing_branch_is_never_overwritten(tmp_path: Path, remote: Path) -> None:
    repo = make_repo(tmp_path, remote, pr=True, handler=github([]))
    git("branch", "monaitoring/beast/incident-5", "main", cwd=remote)
    before = git("rev-parse", "monaitoring/beast/incident-5", cwd=remote)
    with pytest.raises(RepoError, match="already exists"):
        await repo.propose_fix(5, "fix", "", [EDIT])
    assert git("rev-parse", "monaitoring/beast/incident-5", cwd=remote) == before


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
    assert "nixos_* tools" in provider.systems[0] and "hosts/beast" in provider.systems[0]
    assert "nixos_propose_fix ONCE" in provider.systems[0]
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None
    assert rec.result["pull_request"] == "https://github.com/owner/nixos-config/pull/9"


async def test_tier1_with_tools_reads_but_never_proposes(tmp_path: Path, remote: Path) -> None:
    seen: list[httpx.Request] = []
    repo = make_repo(tmp_path, remote, pr=True, handler=github(seen))
    await repo.refresh()
    store = Store(":memory:")
    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        models=ModelsConfig(default=ModelConfig(provider="anthropic", tools=True)),
    )
    provider = ProposingProvider()
    d = Diagnoser(cfg, store, provider, None, toolbox=toolbox(repo))  # type: ignore[arg-type]
    await d.diagnose(_incident(store), {"signals": "nginx failed"}, 1, utcnow())
    assert "nixos_propose_fix" not in provider.systems[0] and not seen
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None and "pull_request" not in rec.result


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
                "path": "hosts/beast",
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
        assert data["nixos"]["pr_enabled"] is False
        assert TOKEN not in text and "gh-token" not in text
        assert {"nixos_read_file", "nixos_search"} <= set(data["tools"])
        ctx = await live.monitor.collector._nixos_config(["nginx.service"])
        assert "services.nginx.enable" in ctx


async def test_a_fallback_never_opens_a_second_pull_request(tmp_path: Path, remote: Path) -> None:
    """Tier 2's first provider opens the request, then fails; the fallback gets the tools and
    the prompt too, but is told about the existing request instead of opening another."""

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
    assert "nixos_propose_fix ONCE" in fallback.systems[0]  # the fallback has the tool too
    assert fallback.replies[0].startswith("already proposed for this incident: https://"), (
        fallback.replies,
        store.latest_diagnosis(1),
    )
    assert len(seen) == 1  # one request for the incident, whichever provider answered
    rec = store.latest_diagnosis(1)
    assert rec is not None and rec.result is not None
    assert rec.result["pull_request"] == "https://github.com/owner/nixos-config/pull/9"


# -- forges --------------------------------------------------------------------------------


def forge_server(seen: list[httpx.Request], reply: dict[str, Any], status: int = 201) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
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
    branch = "monaitoring/beast/incident-8"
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
    # The branch was pushed once; a retry is refused instead of pushing again.
    with pytest.raises(ToolError, match="not retrying"):
        await repo.propose_fix(9, "fix", "", [EDIT])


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
