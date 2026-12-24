import asyncio
import http.server
import re
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml

from monaitoring import __version__, cli
from monaitoring.cli import main
from monaitoring.config import Config

from .conftest import live_server


def test_check_config_prints_ok(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("probes: []\n")
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path)])
    assert exc.value.code == 0
    assert "config ok" in capsys.readouterr().out


def test_check_config_warns_when_the_nixos_repo_needs_git(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #23: nixos.enabled without git passed check-config silently."""
    path = tmp_path / "c.yaml"
    path.write_text("nixos:\n  enabled: true\n  repo: https://github.com/o/r\n")
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path)])
    out = capsys.readouterr()
    assert exc.value.code == 0  # valid config; the service may run with another PATH
    assert "config ok" in out.out
    assert "nixos.enabled" in out.err and "git is not on the service's PATH" in out.err


def test_check_config_error_is_clean_and_hides_secrets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review nit: check-config printed a traceback, and pydantic echoed token values."""
    path = tmp_path / "c.yaml"
    path.write_text("apps:\n  - name: finance\n    token: change-me\n")
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path)])
    err = capsys.readouterr().err
    assert exc.value.code == 2
    assert "apps[0].token" in err
    assert "change-me" not in err
    assert "Traceback" not in err


def test_gen_token_is_long_and_random(capsys: pytest.CaptureFixture[str]) -> None:
    tokens = []
    for _ in range(2):
        with pytest.raises(SystemExit):
            main(["gen-token"])
        tokens.append(capsys.readouterr().out.strip())
    assert len(tokens[0]) >= 32 and tokens[0] != tokens[1]


def test_gen_token_topic_suggests_a_random_ntfy_topic(
    capsys: pytest.CaptureFixture[str],
) -> None:
    topics = []
    for _ in range(2):
        with pytest.raises(SystemExit):
            main(["gen-token", "--topic"])
        topics.append(capsys.readouterr().out.strip())
    assert re.fullmatch(r"https://ntfy\.sh/mon-[a-z0-9]{12}", topics[0])
    assert topics[0] != topics[1]


class _Capture(http.server.BaseHTTPRequestHandler):
    seen: list[tuple[str, str | None]] = []
    status = 202

    def do_POST(self) -> None:  # noqa: N802
        _Capture.seen.append((self.path, self.headers.get("Authorization")))
        self.send_response(_Capture.status)
        self.end_headers()

    def log_message(self, *args: object) -> None:  # silence
        pass


def serve() -> tuple[http.server.HTTPServer, str]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_6_report_posts_the_unit_with_the_hook_token(tmp_path: Path) -> None:
    """Review #6: the hook needs no curl, and uses the configured address and a credential."""
    _Capture.seen.clear()
    _Capture.status = 202
    server, url = serve()
    token = tmp_path / "hook-token"
    token.write_text("s3cr3t-token\n")
    try:
        with pytest.raises(SystemExit) as exc:
            main(["report", "my app@1.service", "--url", url, "--token-file", str(token)])
    finally:
        server.shutdown()
    assert exc.value.code == 0
    assert _Capture.seen == [("/internal/unit-failed/my%20app%401.service", "Bearer s3cr3t-token")]


def test_report_reads_the_systemd_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _Capture.seen.clear()
    server, url = serve()
    (tmp_path / "monaitoring-hook").write_text("from-credential")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    monkeypatch.setenv("MONAITORING_URL", url)
    try:
        with pytest.raises(SystemExit) as exc:
            main(["report", "nginx.service"])
    finally:
        server.shutdown()
    assert exc.value.code == 0
    assert _Capture.seen[0][1] == "Bearer from-credential"


def test_report_fails_loudly_when_unreachable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = tmp_path / "t"
    token.write_text("x")
    with pytest.raises(SystemExit) as exc:
        main(["report", "a.service", "--url", "http://127.0.0.1:9", "--token-file", str(token)])
    assert exc.value.code == 1
    assert "monaitoring report" in capsys.readouterr().err


def test_report_without_a_token_is_a_config_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    with pytest.raises(SystemExit) as exc:
        main(["report", "a.service"])
    assert exc.value.code == 2


def test_6_report_takes_address_and_port_from_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review #6: 9130 was hard-coded in the unit file."""
    _Capture.seen.clear()
    server, url = serve()
    port = url.rsplit(":", 1)[1]
    config = tmp_path / "c.yaml"
    config.write_text(f"server:\n  listen: 0.0.0.0\n  port: {port}\n")
    token = tmp_path / "t"
    token.write_text("tok")
    monkeypatch.delenv("MONAITORING_URL", raising=False)
    try:
        with pytest.raises(SystemExit) as exc:
            main(["report", "a.service", "--config", str(config), "--token-file", str(token)])
    finally:
        server.shutdown()
    assert exc.value.code == 0
    assert _Capture.seen[0][0] == "/internal/unit-failed/a.service"


def test_r2_10_every_unit_that_must_not_recurse_masks_the_top_level_dropin_by_name() -> None:
    """Drop-ins sort by file name across directories, so a differently named 'reset' file
    only works by accident of sort order. The mask must have the SAME name as the top-level
    drop-in and point to /dev/null (systemd.unit(5))."""
    root = Path(__file__).parent.parent / "packaging" / "systemd"
    top_level = [p.name for p in (root / "service.d").glob("*.conf")]
    assert top_level, "no top-level OnFailure drop-in found"
    for guarded in ("monaitoring-report@.service.d", "monaitoring.service.d"):
        for name in top_level:
            mask = root / guarded / name
            assert mask.is_symlink(), f"{guarded}/{name} must be a symlink to /dev/null"
            assert str(mask.readlink()) == "/dev/null"
        stray = {p.name for p in (root / guarded).iterdir()} - set(top_level)
        assert not stray, f"{guarded} has files that do not mask anything: {stray}"


async def health_exit(config: Path) -> int:
    """`monaitoring health` in a thread: the server under test runs on this event loop."""

    def run() -> int:
        try:
            main(["health", "--config", str(config)])
        except SystemExit as exc:
            return int(exc.code or 0)
        raise AssertionError("main() did not exit")

    return await asyncio.to_thread(run)


@pytest.mark.parametrize(
    "server",
    [
        {"listen": "127.0.0.1"},
        {"listen": "0.0.0.0"},
        # The Host header would be the listen address, which allowed_hosts does not name.
        {"listen": "127.0.0.2", "allowed_hosts": ["myhost.example.org"]},
    ],
)
async def test_108_health_asks_the_port_in_the_config(
    server: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #108: the image's health check had port 9130 built in."""
    # Podman hands the host's proxy variables to containers; the check must not use them.
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.setenv("MONAITORING_URL", "http://127.0.0.1:9")  # for `report`, not for us
    config = Config.model_validate({"server": {**server, "state_dir": str(tmp_path)}})
    path = tmp_path / "c.yaml"
    async with live_server(config) as live:
        port = int(live.url.rsplit(":", 1)[1])
        path.write_text(yaml.safe_dump({"server": {**server, "port": port}}))
        assert await health_exit(path) == 0


async def test_108_health_fails_when_degraded_or_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    path = tmp_path / "c.yaml"
    async with live_server(config) as live:
        path.write_text(f"server:\n  port: {live.url.rsplit(':', 1)[1]}\n")
        monkeypatch.setattr(live.monitor.store, "given_up", lambda: {"ntfy": 1})
        assert await health_exit(path) == 1
        said = capsys.readouterr().err
        assert "monaitoring health: 1 notification via ntfy was given up on\n" in said
        assert "HTTP Error" not in said
    assert await health_exit(path) == 1  # the server is gone
    assert "monaitoring health" in capsys.readouterr().err


@pytest.mark.parametrize(
    "variables, query",
    [
        ({}, ""),
        (
            {
                "MONITOR_SERVICE_RESULT": "exit-code",
                "MONITOR_EXIT_CODE": "exited",
                "MONITOR_EXIT_STATUS": "1",
            },
            "?result=exit-code&exit_code=exited&exit_status=1",
        ),
        ({"MONITOR_SERVICE_RESULT": "oom-kill"}, "?result=oom-kill"),
    ],
)
def test_43_report_sends_how_the_unit_ended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variables: dict[str, str], query: str
) -> None:
    _Capture.seen.clear()
    _Capture.status = 202
    for name in ("MONITOR_SERVICE_RESULT", "MONITOR_EXIT_CODE", "MONITOR_EXIT_STATUS"):
        monkeypatch.delenv(name, raising=False)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    server, url = serve()
    token = tmp_path / "t"
    token.write_text("t" * 20)
    try:
        with pytest.raises(SystemExit) as exc:
            main(["report", "a.service", "--url", url, "--token-file", str(token)])
    finally:
        server.shutdown()
    assert exc.value.code == 0
    assert _Capture.seen[0][0] == f"/internal/unit-failed/a.service{query}"


async def test_41_health_prints_why(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    path = tmp_path / "c.yaml"
    async with live_server(config) as live:
        path.write_text(f"server:\n  port: {live.url.rsplit(':', 1)[1]}\n")
        now = [0.0]
        live.monitor.selfwatch.clock = lambda: now[0]
        live.monitor.selfwatch.watch("network", interval_s=60)
        now[0] = 600
        assert await health_exit(path) == 1
    assert (
        "monaitoring cannot check the network: no result for 10 minutes" in capsys.readouterr().err
    )


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    """The update steps of the docs use it to show that the update worked."""
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert capsys.readouterr().out == f"monaitoring {__version__}\n"


@pytest.mark.parametrize("how", ["--token-file", "CREDENTIALS_DIRECTORY"])
def test_report_says_in_one_line_that_it_cannot_read_the_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """A unit file from before an update still hands the token over as a credential."""
    missing = tmp_path / "monaitoring-hook"
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    args = ["report", "a.service"]
    if how == "--token-file":
        args += ["--token-file", str(missing)]
    else:
        monkeypatch.setenv(how, str(tmp_path))
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
    [line] = capsys.readouterr().err.splitlines()
    assert str(missing) in line and "No such file or directory" in line
    assert "first start" in line


def test_check_config_says_what_a_redact_file_removes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = tmp_path / "app.env"
    env.write_text("LOG_LEVEL=warning\nDB_PASSWORD=not-a-real-value\nPORT=8080\n")
    config = tmp_path / "config.yaml"
    config.write_text(f"redact:\n  files: [{env}, {tmp_path / 'absent'}]\n")
    with pytest.raises(SystemExit) as done:
        main(["check-config", str(config)])
    assert done.value.code == 0  # a file that cannot be read is a warning, not an error
    out, err = capsys.readouterr()
    assert (
        "redact: app.env: 1 value is removed everywhere; not removed: LOG_LEVEL "
        "(redact.values_from_all_keys removes them too); "
        "not removed, shorter than 6 characters: PORT"
    ) in out
    assert "not-a-real-value" not in out + err
    assert "redact.files[1]" in err and "does not exist" in err


# -- the container image starts without a config --------------------------------------------


def test_the_image_starts_without_a_config_and_only_at_its_own_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "config.yaml"
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", str(path))
    assert cli.missing_image_config(path)
    assert not cli.missing_image_config(tmp_path / "other.yaml")
    path.write_text("server: {port: nonsense}\n")
    assert not cli.missing_image_config(path)  # broken is an error, as before
    path.unlink()
    path.symlink_to(tmp_path / "not-there")
    assert not cli.missing_image_config(path)  # a link to nothing is a mistake
    path.unlink()
    monkeypatch.delenv("MONAITORING_IMAGE_CONFIG")
    assert not cli.missing_image_config(path)


def test_health_of_the_image_without_a_config_says_nothing_about_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "config.yaml"
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", str(path))
    assert cli._config_url(path, "health") == cli.DEFAULT_URL
    assert capsys.readouterr().err == ""
