import http.server
import threading
from pathlib import Path

import pytest

from monaitoring.cli import main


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
    assert "apps.0.token" in err
    assert "change-me" not in err
    assert "Traceback" not in err


def test_gen_token_is_long_and_random(capsys: pytest.CaptureFixture[str]) -> None:
    tokens = []
    for _ in range(2):
        with pytest.raises(SystemExit):
            main(["gen-token"])
        tokens.append(capsys.readouterr().out.strip())
    assert len(tokens[0]) >= 32 and tokens[0] != tokens[1]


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
