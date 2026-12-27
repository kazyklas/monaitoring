import asyncio
import fcntl
import gzip
import http.server
import io
import json
import os
import re
import resource
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from typing import Any

import pytest
import yaml

from monaitoring import __version__, backup, cli, storage_alarm
from monaitoring.app import READ_ONLY_DISKS, SEEN_DISKS
from monaitoring.cli import main
from monaitoring.config import Config, ServerConfig
from monaitoring.detectors import battery, drives, gpu, power, storage
from monaitoring.redact import Redactor
from monaitoring.store import MIGRATIONS, Store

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


def test_every_unit_that_must_not_recurse_masks_the_top_level_dropin_by_name() -> None:
    """Drop-ins sort by file name across directories, so a differently named 'reset' file
    only works by accident of sort order. The mask must have the SAME name as the top-level
    drop-in and point to /dev/null (systemd.unit(5)); install-service makes the link."""
    from monaitoring import service_install

    data = Path(service_install.__file__).parent / "data" / "systemd"
    assert [p.name for p in (data / "service.d").glob("*.conf")] == ["10-monaitoring.conf"]
    name = Path(service_install.DROPIN).name
    assert name == "10-monaitoring.conf"
    for mask, unit in (
        (service_install.MASK, "monaitoring.service.d"),
        (service_install.REPORT_MASK, "monaitoring-report@.service.d"),
    ):
        assert mask == f"{service_install.UNITS}/{unit}/{name}"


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


# -- backup and restore (#114) --------------------------------------------------------------

KEYS = ("admin-token", "hook-token", "proxy-secret", "notifier-key")


def make_state(folder: Path, mark: str = "old") -> Path:
    """A data folder as monaitoring leaves it: the database with one row and the keys."""
    folder.mkdir(exist_ok=True)
    store = Store(folder / "monaitoring.db")
    store._conn.execute("INSERT INTO meta VALUES ('mark', ?)", (mark,))
    store.close()
    for name in KEYS:
        (folder / name).write_text(f"{mark}-{name}\n")
    return folder


def mark_of(folder: Path) -> set[str]:
    """Which state the folder holds: one word when nothing is mixed."""
    with closing(sqlite3.connect(folder / "monaitoring.db")) as db:
        found = {db.execute("SELECT value FROM meta WHERE name='mark'").fetchone()[0]}
    return found | {(folder / name).read_text().split("-")[0] for name in KEYS}


def cli_run(command: str, state: Path, file: str | Path) -> int:
    with pytest.raises(SystemExit) as done:
        main([command, "--state-dir", str(state), str(file)])
    return int(done.value.code or 0)


def members(file: Path) -> dict[str, bytes]:
    with tarfile.open(file) as tar:
        return {m.name: tar.extractfile(m).read() for m in tar}  # type: ignore[union-attr]


def archive(file: Path, entries: list[tuple[tarfile.TarInfo | str, bytes]], **kwargs: Any) -> Path:
    with tarfile.open(file, "w:gz", **kwargs) as tar:
        for info, data in entries:
            if isinstance(info, str):
                info = tarfile.TarInfo(info)
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return file


def test_backup_holds_the_database_and_the_keys_and_only_the_owner_reads_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = make_state(tmp_path / "state")
    file = tmp_path / "b.tar.gz"
    before = os.umask(0)
    try:
        assert cli_run("backup", state, file) == 0
    finally:
        os.umask(before)
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    found = members(file)
    assert set(found) == {"about.json", "monaitoring.db", *KEYS}
    about = json.loads(found["about.json"])
    assert about["version"] == __version__ and about["database_format"] == len(MIGRATIONS)
    said = capsys.readouterr().out
    assert said.count("\n") == 1 and "config file is not in it" in said
    assert not list(state.glob(".backup-*"))

    first = file.read_bytes()
    assert cli_run("backup", state, file) == 1  # never over an existing file
    assert file.read_bytes() == first
    assert "is there already" in capsys.readouterr().err


def test_backup_to_standard_output_gives_only_the_file(
    tmp_path: Path, capsysbinary: pytest.CaptureFixture[bytes]
) -> None:
    state = make_state(tmp_path / "state")
    assert cli_run("backup", state, "-") == 0
    out = capsysbinary.readouterr()
    file = tmp_path / "b.tar.gz"
    file.write_bytes(out.out)
    assert "monaitoring.db" in members(file)
    assert cli_run("restore", state, file) == 0  # nothing before or after the archive
    assert b"standard output" in out.err


def test_backup_while_another_connection_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = make_state(tmp_path / "state")
    writer = Store(state / "monaitoring.db")
    writer._conn.execute("CREATE TABLE filler (x BLOB)")
    for _ in range(50):
        writer._conn.execute("INSERT INTO filler VALUES (randomblob(4000))")
    monkeypatch.setattr(backup, "PAGES_PER_STEP", 1)  # many steps, with writes between
    stop = threading.Event()
    written: list[int] = []

    def write() -> None:
        while not stop.is_set():
            writer._conn.execute("INSERT INTO filler VALUES (randomblob(4000))")
            written.append(1)
            stop.wait(0.001)

    thread = threading.Thread(target=write)
    thread.start()
    try:
        while not written:
            stop.wait(0.001)
        file = tmp_path / "b.tar.gz"
        assert cli_run("backup", state, file) == 0
    finally:
        stop.set()
        thread.join()
        writer.close()
    assert cli_run("restore", state, file) == 0
    assert mark_of(state) == {"old"}
    with closing(sqlite3.connect(state / "monaitoring.db")) as db:
        assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        assert db.execute("SELECT count(*) FROM filler").fetchone()[0] >= 50


@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError(28, "No space left on device")])
def test_a_backup_that_fails_leaves_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    state = make_state(tmp_path / "state")

    def fail(*args: object) -> None:
        raise error

    monkeypatch.setattr(backup, "_add", fail)
    code = cli_run("backup", state, tmp_path / "b.tar.gz")
    assert code == (130 if error is KeyboardInterrupt else 1)
    assert not (tmp_path / "b.tar.gz").exists()
    assert not list(state.glob(".backup-*"))


def test_a_backup_without_room_says_so(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    state = make_state(tmp_path / "state")
    before = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024, before[1]))  # no larger file
    try:
        assert cli_run("backup", state, tmp_path / "b.tar.gz") == 1
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, before)
    said = capsys.readouterr().err
    assert "a backup needs as much free room" in said and "other programs" not in said
    assert not (tmp_path / "b.tar.gz").exists() and not list(state.glob(".backup-*"))


def test_backup_without_a_database_makes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 1
    assert "no database" in capsys.readouterr().err
    assert not list(tmp_path.glob("**/*.db")) and not (tmp_path / "b.tar.gz").exists()


@pytest.mark.parametrize("old_version", [False, True])
def test_restore_stops_while_monaitoring_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], old_version: bool
) -> None:
    state = make_state(tmp_path / "state")
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    if old_version:  # no lock on the folder, only the open database
        running: Any = sqlite3.connect(state / "monaitoring.db", isolation_level=None)
        running.execute("PRAGMA journal_mode=WAL")
        running.execute("SELECT * FROM meta").fetchall()
    else:
        opened = storage_alarm._try_open(state / "monaitoring.db", Redactor())
        assert isinstance(opened, Store)
        running = opened
    try:
        assert cli_run("restore", state, tmp_path / "b.tar.gz") == 1
    finally:
        running.close()
    assert "monaitoring is running" in capsys.readouterr().err
    assert not list(state.glob("*before-restore*")) and not list(state.glob("restore.*"))
    assert cli_run("restore", state, tmp_path / "b.tar.gz") == 0


def test_a_start_during_a_restore_waits(tmp_path: Path) -> None:
    state = make_state(tmp_path / "state")
    fd = os.open(state, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        found = storage_alarm._try_open(state / "monaitoring.db", Redactor())
    finally:
        os.close(fd)
    assert not isinstance(found, Store) and found.busy and "being restored" in found.text


def test_restore_puts_the_backup_back_and_keeps_what_was_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = make_state(tmp_path / "state")
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    other = make_state(tmp_path / "other", mark="new")
    assert cli_run("restore", other, tmp_path / "b.tar.gz") == 0
    assert mark_of(other) == {"old"}
    for name in KEYS:
        assert (other / f"{name}.before-restore").read_text() == f"new-{name}\n"
        assert stat.S_IMODE((other / name).stat().st_mode) == 0o600
    with closing(sqlite3.connect(other / "monaitoring.db.before-restore")) as db:
        assert db.execute("SELECT value FROM meta").fetchone()[0] == "new"
    mode = stat.S_IMODE((other / "monaitoring.db").stat().st_mode)
    assert mode == stat.S_IMODE(other.stat().st_mode) & 0o660 | 0o600
    assert not list(other.glob("restore.*"))
    assert "before-restore" in capsys.readouterr().out


def test_restore_forgets_the_hardware(tmp_path: Path) -> None:
    """On another computer every drive of the old one would be missed."""
    assert set(backup.HARDWARE) == {
        SEEN_DISKS,
        READ_ONLY_DISKS,
        drives.META,
        gpu.META,
        storage.META,
        power.KNOWN_META,
        power.FAILED_META,
        battery.META,
    }
    state = make_state(tmp_path / "state")
    with closing(Store(state / "monaitoring.db")) as store:
        for name in backup.HARDWARE:
            store.set_meta(name, "{}")
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    other = make_state(tmp_path / "other", mark="new")
    assert cli_run("restore", other, tmp_path / "b.tar.gz") == 0
    with closing(sqlite3.connect(other / "monaitoring.db")) as db:
        names = {name for (name,) in db.execute("SELECT name FROM meta")}
    assert not names & set(backup.HARDWARE) and mark_of(other) == {"old"}


def test_restore_from_standard_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = make_state(tmp_path / "state")
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    other = make_state(tmp_path / "other", mark="new")
    data = io.BytesIO((tmp_path / "b.tar.gz").read_bytes())
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(data))
    assert cli_run("restore", other, "-") == 0
    assert mark_of(other) == {"old"}


def test_restore_replaces_a_damaged_database_and_its_second_file(tmp_path: Path) -> None:
    state = make_state(tmp_path / "state")
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    (state / "monaitoring.db").write_bytes(b"broken" * 1000)
    (state / "monaitoring.db-wal").write_bytes(b"left over" * 100)
    assert cli_run("restore", state, tmp_path / "b.tar.gz") == 0
    assert mark_of(state) == {"old"}
    assert not (state / "monaitoring.db-wal").exists()


def test_restore_takes_a_backup_of_an_older_database_format(tmp_path: Path) -> None:
    db_file = tmp_path / "older.db"
    with closing(sqlite3.connect(db_file, isolation_level=None)) as db:
        for step in MIGRATIONS[:13]:
            db.executescript(step)
        db.execute("PRAGMA user_version=13")
    old = archive(
        tmp_path / "b.tar.gz",
        [
            ("about.json", b'{"version": "0.0.9", "made_at": "2026-01-01T00:00:00"}'),
            ("monaitoring.db", db_file.read_bytes()),
        ],
    )
    state = make_state(tmp_path / "state")
    assert cli_run("restore", state, old) == 0
    store = Store(state / "monaitoring.db")
    assert store.schema_version() == len(MIGRATIONS)
    store.close()
    assert (state / "admin-token").read_text() == "old-admin-token\n"  # not in that backup


def _link(name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = "/etc/passwd"
    return info


def _bad_backups(tmp_path: Path) -> dict[str, tuple[Path, str]]:
    state = make_state(tmp_path / "source", mark="bad")
    assert cli_run("backup", state, tmp_path / "good.tar.gz") == 0
    good = members(tmp_path / "good.tar.gz")
    base = [("about.json", good["about.json"]), ("monaitoring.db", good["monaitoring.db"])]

    def database(sql: str) -> bytes:
        file = tmp_path / "changed.db"
        file.write_bytes(good["monaitoring.db"])
        with closing(sqlite3.connect(file, isolation_level=None)) as db:
            db.execute(sql)
        return file.read_bytes()

    def made(name: str, entries: list[Any], why: str, **kwargs: Any) -> tuple[str, Any]:
        return name, (archive(tmp_path / f"{name}.tar.gz", entries, **kwargs), why)

    def raw(name: str, data: bytes, why: str) -> tuple[str, Any]:
        (tmp_path / name).write_bytes(data)
        return name, (tmp_path / name, why)

    whole = (tmp_path / "good.tar.gz").read_bytes()
    damaged = bytearray(good["monaitoring.db"])
    damaged[4096:12288] = b"\xff" * 8192
    newer = database(f"PRAGMA user_version={len(MIGRATIONS) + 1}")
    return dict(
        [
            made("path", [*base, ("../admin-token", b"x")], "does not belong"),
            made("absolute", [*base, ("/etc/passwd", b"x")], "does not belong"),
            made("unknown", [*base, ("config.yaml", b"x")], "does not belong"),
            made("link", [*base, (_link("admin-token"), b"")], "not a file"),
            made("pax", [*base, ("a" * 200, b"x")], "not a file", format=tarfile.PAX_FORMAT),
            made("twice", [*base, ("hook-token", b"x"), ("hook-token", b"y")], "twice"),
            made("large", [*base, ("hook-token", b"x" * 70_000)], "too large"),
            made("no-database", [base[0]], "not in it"),
            made("no-about", [base[1]], "not in it"),
            made("about", [("about.json", b"[]"), base[1]], "cannot be read"),
            made("newer", [base[0], ("monaitoring.db", newer)], "newer monaitoring"),
            made("damaged", [base[0], ("monaitoring.db", bytes(damaged))], "damaged"),
            made("text", [base[0], ("monaitoring.db", b"no" * 500)], "damaged"),
            made("empty", [base[0], ("monaitoring.db", b"")], "not one of monaitoring"),
            raw("cut", whole[: len(whole) // 2], "not a whole backup"),
            raw("no-checksum", whole[:-8], "not a whole backup"),
            raw("not-packed", b"hello\n", "not a whole backup"),
            raw("after", whole + gzip.compress(b"more"), "after its end"),
        ]
    )


def test_restore_refuses_a_file_and_changes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = _bad_backups(tmp_path)
    state = make_state(tmp_path / "state")
    before = {p.name: p.read_bytes() for p in state.iterdir()}
    capsys.readouterr()
    for name, (file, why) in bad.items():
        assert cli_run("restore", state, file) == 1, name
        err = capsys.readouterr().err
        assert why in err and "Nothing was changed" in err, (name, err)
        assert err.count("\n") == 1 and "Traceback" not in err, (name, err)
        assert {p.name: p.read_bytes() for p in state.iterdir()} == before, name


def test_restore_refuses_what_is_not_a_file_or_a_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = make_state(tmp_path / "state")
    os.mkfifo(tmp_path / "pipe")  # reading it would wait for ever
    for file in (tmp_path / "pipe", tmp_path / "not-there", tmp_path):
        assert cli_run("restore", state, file) == 1
        assert capsys.readouterr().err.count("\n") == 1
    assert cli_run("restore", tmp_path / "no-folder", tmp_path / "pipe") == 1
    assert "start monaitoring once" in capsys.readouterr().err
    assert not (tmp_path / "no-folder").exists()


@pytest.mark.parametrize("after", range(12))
def test_an_interrupted_restore_leaves_the_old_or_the_new_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: int
) -> None:
    """Cut off at the `after`th rename, as a crash would."""
    source = make_state(tmp_path / "source", mark="new")
    assert cli_run("backup", source, tmp_path / "b.tar.gz") == 0
    state = make_state(tmp_path / "state")
    done: list[int] = []

    def counted(real: Any) -> Any:
        def rename(a: Any, b: Any) -> None:
            if len(done) == after:
                raise KeyboardInterrupt
            done.append(1)
            real(a, b)

        return rename

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", counted(os.rename))
        patch.setattr(os, "replace", counted(os.replace))
        code = cli_run("restore", state, tmp_path / "b.tar.gz")
    fd = backup.claim(state)  # what the next start does first
    assert fd is not None
    os.close(fd)
    committed = after > 0  # the first rename is the one that decides
    assert mark_of(state) == {"new" if committed else "old"}
    assert code == (130 if after < 11 else 0)  # 11 renames in all
    assert len(done) == min(after, 11)
    assert not list(state.glob("restore.*"))


def test_root_opens_the_file_and_then_becomes_the_owner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Files that SQLite makes as root beside the database would lock the service out."""
    state = make_state(tmp_path / "state")
    file = tmp_path / "b.tar.gz"
    owner = state.stat().st_uid
    if owner == 0:
        pytest.skip("the tests run as root")
    who = {"uid": owner + 1}  # pretend to be another user, namely root
    steps: list[str] = []
    real_open, real_connect = os.open, sqlite3.connect

    def seteuid(uid: int) -> None:
        steps.append("owner" if uid == owner else "root")
        who["uid"] = uid

    def opened(path: Any, *args: Any, **kwargs: Any) -> int:
        if str(path) == str(file):
            steps.append("file")
        return real_open(path, *args, **kwargs)

    def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        steps.append("database")
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(os, "geteuid", lambda: 0 if who["uid"] == owner + 1 else who["uid"])
    monkeypatch.setattr(os, "seteuid", seteuid)
    monkeypatch.setattr(os, "setegid", lambda gid: None)
    monkeypatch.setattr(os, "setgroups", lambda groups: None)
    monkeypatch.setattr(os, "open", opened)
    monkeypatch.setattr(sqlite3, "connect", connect)
    for action, path in ((backup.backup, file), (backup.restore, file)):
        steps.clear()
        who["uid"] = owner + 1
        action(state, str(path))
        assert steps.index("owner") < steps.index("database")
        if action is backup.backup:
            assert steps.index("file") < steps.index("owner")
            assert steps[-1] == "root"  # and back, to remove the file after an error


def test_backup_finds_the_data_folder_in_the_config(tmp_path: Path) -> None:
    state = make_state(tmp_path / "state")
    config = tmp_path / "config.yaml"
    config.write_text(f"server:\n  state_dir: {state}\n")
    with pytest.raises(SystemExit) as done:
        main(["backup", "--config", str(config), str(tmp_path / "b.tar.gz")])
    assert done.value.code == 0
    assert "monaitoring.db" in members(tmp_path / "b.tar.gz")


@pytest.mark.parametrize(("count", "said"), [(0, "0 key files"), (1, "1 key file"), (2, None)])
def test_backup_and_restore_count_the_key_files_in_good_english(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], count: int, said: str | None
) -> None:
    state = make_state(tmp_path / "state")
    for name in KEYS[count:]:
        (state / name).unlink()
    assert cli_run("backup", state, tmp_path / "b.tar.gz") == 0
    saved = capsys.readouterr().out
    assert cli_run("restore", state, tmp_path / "b.tar.gz") == 0
    restored = capsys.readouterr().out
    for text in (saved, restored):
        assert f"the database and {said or '2 key files'} " in text


def test_backup_and_restore_need_no_temporary_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Our container with Docker has a read-only file system and no /tmp: everything that
    is written on the way has to go into the data folder."""
    state = make_state(tmp_path / "state")
    file = tmp_path / "b.tar.gz"

    def none() -> str:
        raise FileNotFoundError("No usable temporary directory found")

    monkeypatch.setattr(tempfile, "_get_default_tempdir", none)
    monkeypatch.setattr(tempfile, "tempdir", None)
    with pytest.raises(FileNotFoundError):
        tempfile.gettempdir()
    # Each only as long as its file is open: Python 3.14 looks at sys.stdout for every command.
    with file.open("w") as out, monkeypatch.context() as patched:
        patched.setattr(sys, "stdout", out)
        assert cli_run("backup", state, "-") == 0
    with file.open() as source, monkeypatch.context() as patched:
        patched.setattr(sys, "stdin", source)
        assert cli_run("restore", state, "-") == 0
    assert mark_of(state) == {"old"}


# -- what the log may hold ---------------------------------------------------------------


def test_logging_setup_silences_httpx_request_lines() -> None:
    """httpx logs every request URL at INFO, which would put secrets in the journal."""
    import logging

    from monaitoring.cli import configure_logging

    configure_logging()
    for name in ("httpx", "httpcore"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


# -- report: the command of the OnFailure hook, and python -m ----------------------------


ENTRY_POINT = Path(sys.executable).parent / "monaitoring"  # the installed console script


@contextmanager
def capture_on(port: int) -> Iterator[str]:
    _Capture.seen.clear()
    _Capture.status = 202
    server = http.server.HTTPServer(("127.0.0.1", port), _Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def unreadable_config(tmp_path: Path) -> Path:
    if os.geteuid() == 0:
        pytest.skip("root can read any file")
    path = tmp_path / "config.yaml"
    path.write_text("server:\n  port: 9130\n")
    path.chmod(0)
    return path


def test_report_with_an_unreadable_config_warns_and_uses_the_default_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from monaitoring import cli

    config = unreadable_config(tmp_path)
    token = tmp_path / "tok"
    token.write_text("hook-token\n")
    monkeypatch.delenv("MONAITORING_URL", raising=False)
    with capture_on(0) as url:
        monkeypatch.setattr(cli, "DEFAULT_URL", url)
        with pytest.raises(SystemExit) as exc:
            cli.main(
                ["report", "nginx.service", "--config", str(config), "--token-file", str(token)]
            )
    assert exc.value.code == 0
    assert _Capture.seen == [("/internal/unit-failed/nginx.service", "Bearer hook-token")]
    err = capsys.readouterr().err
    assert "cannot read" in err and "PermissionError" in err and url in err


def test_real_entry_point_with_an_unreadable_config_still_reports(tmp_path: Path) -> None:
    """The same on the installed `monaitoring` script."""
    config = unreadable_config(tmp_path)
    token = tmp_path / "tok"
    token.write_text("hook-token\n")
    env = {k: v for k, v in os.environ.items() if k != "MONAITORING_URL"}
    with ExitStack() as stack:
        try:
            stack.enter_context(capture_on(9130))  # stands in for the default address
        except OSError:
            pytest.skip("port 9130 is in use")
        r = subprocess.run(
            [str(ENTRY_POINT), "report", "nginx.service", "--config", str(config)]
            + ["--token-file", str(token)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
    assert r.returncode == 0, r.stderr
    assert "cannot read" in r.stderr
    assert _Capture.seen == [("/internal/unit-failed/nginx.service", "Bearer hook-token")]


async def test_real_entry_point_ignores_an_invalid_apps_section(tmp_path: Path) -> None:
    """`report` needs server.listen and server.port only: a bad app token elsewhere in the
    config must not break the hook."""
    state = tmp_path / "state"
    state.mkdir()
    async with live_server(Config(server=ServerConfig(state_dir=state))) as live:
        port = live.url.rsplit(":", 1)[1]
        config = tmp_path / "config.yaml"
        config.write_text(
            f"server:\n  listen: 0.0.0.0\n  port: {port}\n"
            "apps:\n  - name: finance\n    token: short\n"
        )
        config.chmod(0o640)
        token = state / "hook-token"
        env = {k: v for k, v in os.environ.items() if k != "MONAITORING_URL"}
        proc = await asyncio.create_subprocess_exec(
            str(ENTRY_POINT),
            "report",
            "nginx.service",
            "--config",
            str(config),
            "--token-file",
            str(token),
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        _, err = await asyncio.wait_for(proc.communicate(), 30)
        assert proc.returncode == 0, err.decode()
        [incident] = live.monitor.store.list_incidents()
        assert incident.affected == ["nginx.service"]


def test_python_dash_m_monaitoring_works() -> None:
    for module in ("monaitoring", "monaitoring.cli"):
        r = subprocess.run(
            [sys.executable, "-m", module, "gen-token"], capture_output=True, text=True, timeout=30
        )
        assert r.returncode == 0, (module, r.stderr)
        assert len(r.stdout.strip()) >= 32, module
