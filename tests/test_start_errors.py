"""Every way a start can go wrong ends in one sentence, never in a Python trace (issue #63).
Each case runs the real program."""

import asyncio
import http.server
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest

from monaitoring import settle, storage_alarm
from monaitoring.app import create_app
from monaitoring.auth import load_or_create_token
from monaitoring.cli import SYSTEM_STATE_DIR, _can_use, _own_folder
from monaitoring.config import Config, ServerOptions, parse_config, server_options
from monaitoring.models import Severity, UserState, utcnow
from monaitoring.store import MIGRATIONS, Store

from .helpers import free_port

# Ctrl+C as at a terminal, also when the tests run in the background (there it is ignored).
CTRL_C_WORKS = "import signal\nsignal.signal(signal.SIGINT, signal.default_int_handler)\n"
# The real program, only with a short wait between two tries. It never asks the Tailscale
# or the containers of this computer, also when it starts without a config.
PROGRAM = CTRL_C_WORKS + (
    "import sys\n"
    "from monaitoring import auth, cli, config, storage_alarm, tailscale\n"
    "tailscale.SOCKET = '/nonexistent/tailscaled.sock'\n"
    "config.ENGINE_SOCKETS = ('/nonexistent/engine.sock',)\n"
    "storage_alarm.OPEN_RETRY_S = auth.RETRY_S = 0.05\n"
    "cli.main(sys.argv[1:])\n"
)
STARTED = "Application startup complete"
# Nothing of this computer is watched: the start is what is tested.
QUIET = """
detectors:
  systemd: {enabled: false}
  journal: {enabled: false}
  containers: {enabled: false}
  resources: {enabled: false}
  pressure: {enabled: false}
  network: {enabled: false}
  vpn: {enabled: false}
images: {enabled: false}
"""

needs_rights = pytest.mark.skipif(os.geteuid() == 0, reason="root may read and write everything")


def environment(**extra: str) -> dict[str, str]:
    """Without what would choose the data folder."""
    drop = ("MONAITORING_STATE_DIR", "STATE_DIRECTORY", "XDG_STATE_HOME", "NOTIFY_SOCKET")
    return {k: v for k, v in os.environ.items() if k not in drop} | extra


def write_config(tmp_path: Path, state: Path, more: str = "", port: int | None = None) -> Path:
    path = tmp_path / "config.yaml"
    server = f"server:\n  state_dir: {state}\n  port: {port or free_port()}\n"
    path.write_text(server + QUIET + more)
    return path


class Program:
    def __init__(self, process: subprocess.Popen[str], log: Path) -> None:
        self.process = process
        self.log = log

    def output(self) -> str:
        return self.log.read_text()

    def ours(self) -> list[str]:
        return [line for line in self.output().splitlines() if line.strip()]

    def wait_for(self, what: str | Callable[[], bool]) -> None:
        deadline = time.monotonic() + 60
        while not (what in self.output() if isinstance(what, str) else what()):
            assert time.monotonic() < deadline and self.process.poll() is None, self.output()
            time.sleep(0.02)

    def stop(self, sig: signal.Signals) -> int:
        self.process.send_signal(sig)
        return self.process.wait(30)


@contextmanager
def running(tmp_path: Path, *args: str, env: dict[str, str] | None = None) -> Iterator[Program]:
    log = tmp_path / "log"
    with log.open("w") as out:
        process = subprocess.Popen(
            [sys.executable, "-c", PROGRAM, "run", *args], stderr=out, env=env or environment()
        )
        try:
            yield Program(process, log)
        finally:
            process.kill()
            process.wait()
    assert "Traceback" not in log.read_text(), log.read_text()


@contextmanager
def ntfy() -> Iterator[tuple[str, list[bytes]]]:
    got: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            got.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"notify:\n  - type: ntfy\n    url: http://127.0.0.1:{server.server_port}/t\n", got
    finally:
        server.shutdown()
        server.server_close()


def newer(state: Path) -> Callable[[], None]:
    state.mkdir()
    Store(state / "monaitoring.db").close()
    db = sqlite3.connect(state / "monaitoring.db")
    db.execute(f"PRAGMA user_version={len(MIGRATIONS) + 1}")
    db.commit()
    db.close()
    return lambda: (state / "monaitoring.db").unlink()


def pre_release(state: Path) -> Callable[[], None]:
    state.mkdir()
    db = sqlite3.connect(state / "monaitoring.db")
    db.execute("CREATE TABLE incidents (x)")
    db.close()
    return lambda: (state / "monaitoring.db").unlink()


def damaged(state: Path) -> Callable[[], None]:
    state.mkdir()
    (state / "monaitoring.db").write_bytes(b"this is not a database " * 100)
    return lambda: (state / "monaitoring.db").unlink()


def a_file(state: Path) -> Callable[[], None]:
    state.write_text("")
    return state.unlink


def below_a_file(state: Path) -> Callable[[], None]:
    # state is tmp_path/blocker/state
    state.parent.write_text("")
    return state.parent.unlink


def link_to_nothing(state: Path) -> Callable[[], None]:
    state.symlink_to(state.parent / "nowhere" / "x")
    return state.unlink


def database_is_a_folder(state: Path) -> Callable[[], None]:
    (state / "monaitoring.db").mkdir(parents=True)
    return (state / "monaitoring.db").rmdir


def closed_folder(state: Path) -> Callable[[], None]:
    state.mkdir(mode=0o500)
    return lambda: state.chmod(0o700)


def shut_folder(state: Path) -> Callable[[], None]:
    state.mkdir(mode=0)  # as the service's folder looks to another user
    return lambda: state.chmod(0o700)


def cannot_be_made(state: Path) -> Callable[[], None]:
    state.parent.mkdir(mode=0o500)
    return lambda: state.parent.chmod(0o700)


CASES = [
    pytest.param(newer, "was made by a newer monaitoring (format", "Install the newer", id="newer"),
    pytest.param(pre_release, "pre-release version", "delete it", id="pre-release"),
    pytest.param(
        damaged, "is damaged (file is not a database)", "move the file away", id="damaged"
    ),
    pytest.param(a_file, "is a file, not a folder", "Move it away", id="state_dir is a file"),
    pytest.param(below_a_file, "is a file, not a folder", "Move it away", id="below a file"),
    pytest.param(link_to_nothing, "a link to something", "Correct the link", id="dangling link"),
    pytest.param(database_is_a_folder, "it is a folder, not a file", "Move it", id="db folder"),
    pytest.param(
        closed_folder, "its rights do not allow", "Change them", id="closed", marks=needs_rights
    ),
    pytest.param(
        shut_folder, "its rights do not allow", "--state-dir", id="shut", marks=needs_rights
    ),
    pytest.param(
        cannot_be_made, "cannot create", "--state-dir", id="no parent", marks=needs_rights
    ),
]


@pytest.mark.parametrize(("break_it", "what", "what_to_do"), CASES)
def test_the_start_says_one_sentence_waits_and_goes_on(
    tmp_path: Path, break_it: Callable[[Path], Callable[[], None]], what: str, what_to_do: str
) -> None:
    inside = break_it in (below_a_file, cannot_be_made)
    state = tmp_path / "blocker" / "state" if inside else tmp_path / "state"
    repair = break_it(state)
    with ntfy() as (notify, got):
        config = write_config(tmp_path, state, notify)
        with running(tmp_path, "--config", str(config)) as program:
            program.wait_for(lambda: len(got) == 1)
            time.sleep(0.5)  # about ten more tries
            assert len(program.ours()) <= 3, program.output()
            [line] = [s for s in program.ours() if "trying again" in s]
            assert what in line and what_to_do in line
            assert "Ctrl+C" not in line  # nobody at a terminal
            assert len(got) == 1
            assert what in got[0].decode() and "cannot be written" not in got[0].decode()
            repair()
            program.wait_for(STARTED)
            assert program.stop(signal.SIGTERM) == 0


@pytest.mark.parametrize(("sig", "code"), [(signal.SIGTERM, 0), (signal.SIGINT, 130)])
def test_a_stop_ends_a_running_monitor_without_a_trace(
    tmp_path: Path, sig: signal.Signals, code: int
) -> None:
    config = write_config(tmp_path, tmp_path / "state")
    with running(tmp_path, "--config", str(config)) as program:
        program.wait_for(STARTED)
        assert program.stop(sig) == code, program.output()
        assert "Application shutdown complete" in program.output()


def test_a_second_ctrl_c_with_an_open_dashboard_still_stops_in_good_order(
    tmp_path: Path,
) -> None:
    port = free_port()
    config = write_config(tmp_path, tmp_path / "state", port=port)
    with running(tmp_path, "--config", str(config)) as program:
        program.wait_for(STARTED)
        with httpx.stream("GET", f"http://127.0.0.1:{port}/api/stream") as live:
            assert live.status_code == 200
            program.process.send_signal(signal.SIGINT)
            program.wait_for("Shutting down")
            assert program.stop(signal.SIGINT) == 130, program.output()
        assert "Application shutdown complete" in program.output()


def test_ctrl_c_during_the_start_ends_without_a_trace(tmp_path: Path) -> None:
    program = CTRL_C_WORKS + (
        "import os, sys\n"
        "from monaitoring import cli, listener\n"
        "listener.open_sockets = lambda server: os.kill(os.getpid(), signal.SIGINT) or []\n"
        "cli.main(sys.argv[1:])\n"
    )
    config = write_config(tmp_path, tmp_path / "state")
    done = subprocess.run(
        [sys.executable, "-c", program, "run", "--config", str(config)],
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        env=environment(),
    )
    assert (done.returncode, done.stderr) == (130, "")


def test_at_a_terminal_the_wait_says_how_to_stop_it(tmp_path: Path) -> None:
    (tmp_path / "state").write_text("")
    config = write_config(tmp_path, tmp_path / "state")
    ours, theirs = os.openpty()
    process = subprocess.Popen(
        [sys.executable, "-c", PROGRAM, "run", "--config", str(config)],
        stderr=theirs,
        env=environment(),
    )
    os.close(theirs)
    said = b""
    try:
        while b"Press Ctrl+C to stop." not in said:
            said += os.read(ours, 4096)  # raises when the program ends first
        process.send_signal(signal.SIGINT)
        assert process.wait(30) == 130
    finally:
        process.kill()
        os.close(ours)


def is_a_folder(path: Path) -> None:
    path.mkdir()


def not_readable(path: Path) -> None:
    path.write_text("x" * 43 + "\n")
    path.chmod(0)


def is_a_pipe(path: Path) -> None:
    os.mkfifo(path)  # reading it would wait for ever


def not_text(path: Path) -> None:
    path.write_bytes(b"\xff\xfe\x00")


BROKEN = [
    pytest.param(is_a_folder, "it is a folder, not a file", id="folder"),
    pytest.param(not_readable, "Permission denied", id="not readable", marks=needs_rights),
    pytest.param(is_a_pipe, "it is not a regular file", id="pipe"),
    pytest.param(not_text, "it is not text", id="not text"),
]


@pytest.mark.parametrize(("break_it", "reason"), BROKEN)
@pytest.mark.parametrize("name", ["admin-token", "hook-token", "proxy-secret", "notifier-key"])
def test_a_secret_file_that_cannot_be_used_does_not_stop_the_start(
    tmp_path: Path, name: str, break_it: Callable[[Path], None], reason: str
) -> None:
    state = tmp_path / "state"
    state.mkdir()
    break_it(state / name)
    port = free_port()
    more = (
        "auth:\n  identity_header: Remote-User\n  trusted_proxies: [127.0.0.1]\n"
        "notify:\n  - type: ntfy\n    url: https://ntfy.test/t\n"
    )
    config = write_config(tmp_path, state, more, port=port)
    with running(tmp_path, "--config", str(config)) as program:
        program.wait_for(STARTED)
        [line] = [s for s in program.ours() if f"cannot use {state / name}" in s]
        assert reason in line
        where_said = "the admin token, for the buttons" in program.output()
        assert where_said == (name != "admin-token")
        # Closed, never open: neither no token, nor the file's text, nor a guess gets in.
        url = f"http://127.0.0.1:{port}"
        program.wait_for(lambda: _answers(url))
        for headers in (
            {},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer " + "x" * 43},
            {"Remote-User": "someone", "X-Monaitoring-Proxy-Secret": ""},
            {"Remote-User": "someone", "X-Monaitoring-Proxy-Secret": "x" * 43},
        ):
            assert httpx.post(f"{url}/api/notify/test", headers=headers).status_code == 401
            answer = httpx.post(f"{url}/internal/unit-failed/a.service", headers=headers)
            assert answer.status_code == 401
        assert program.stop(signal.SIGTERM) == 0


def test_a_repaired_secret_file_works_without_a_restart(tmp_path: Path) -> None:
    state = tmp_path / "state"
    for name in ("admin-token", "hook-token"):
        (state / name).mkdir(parents=True)
    secret = state / "proxy-secret"
    secret.write_bytes(b"\xff\xfe")  # not text
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    more = "auth:\n  identity_header: Remote-User\n  trusted_proxies: [127.0.0.1]\n"
    config = write_config(tmp_path, state, more, port=port)
    with running(tmp_path, "--config", str(config)) as program:
        program.wait_for(STARTED)
        program.wait_for(lambda: _answers(url))
        time.sleep(0.3)  # some more tries: one line for each file, not one for each try
        assert program.output().count("cannot use ") == 3
        for name in ("admin-token", "hook-token"):  # a new one is made
            (state / name).rmdir()
        # In one step: while there is no file, or an empty one, the program makes its own.
        by_hand = tmp_path / "by-hand"
        by_hand.write_text("made by hand\n")
        by_hand.replace(secret)
        program.wait_for(lambda: program.output().count(" can be used now") == 3)
        token, hook = ((state / f"{name}-token").read_text().strip() for name in ("admin", "hook"))
        for headers in (
            {"Authorization": f"Bearer {token}"},
            {"Remote-User": "someone", "X-Monaitoring-Proxy-Secret": "made by hand"},
        ):
            assert httpx.post(f"{url}/api/notify/test", headers=headers).status_code != 401
        answer = httpx.post(
            f"{url}/internal/unit-failed/a.service", headers={"Authorization": f"Bearer {hook}"}
        )
        assert answer.status_code != 401
        assert program.stop(signal.SIGTERM) == 0


def _answers(url: str) -> bool:
    try:
        return httpx.get(f"{url}/api/health").status_code in (200, 503)
    except httpx.TransportError:
        return False


@pytest.mark.parametrize("name", ["admin-token", "hook-token", "proxy-secret", "notifier-key"])
def test_an_empty_secret_file_gets_a_new_secret(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("")
    assert len(load_or_create_token(tmp_path / name)) >= 32


@needs_rights
def test_a_missing_secret_in_a_folder_we_cannot_write_is_an_os_error(tmp_path: Path) -> None:
    (tmp_path / "ro").mkdir(mode=0o500)
    with pytest.raises(OSError):
        load_or_create_token(tmp_path / "ro" / "admin-token")


@pytest.mark.parametrize("break_it", ["file", "closed"])
def test_a_broken_claude_folder_does_not_stop_the_start(tmp_path: Path, break_it: str) -> None:
    if break_it == "closed" and os.geteuid() == 0:
        pytest.skip("root may read and write everything")
    state = tmp_path / "state"
    state.mkdir()
    if break_it == "file":
        (state / "claude").write_text("")
    else:
        (state / "claude").mkdir(mode=0)
    model = f"models:\n  default:\n    provider: claude-code\n    config_dir: {state / 'claude'}\n"
    config = write_config(tmp_path, state, model)
    with running(tmp_path, "--config", str(config)) as program:
        program.wait_for(STARTED)
        assert f"cannot use config_dir {state / 'claude'}: " in program.output()
        assert program.stop(signal.SIGTERM) == 0
    (state / "claude").chmod(0o700)


def test_after_a_good_start_the_log_says_what_is_set_up(tmp_path: Path) -> None:
    state = tmp_path / "state"
    port = free_port()
    with running(
        tmp_path,
        "--state-dir",
        str(state),
        "--port",
        str(port),
        env=environment(MONAITORING_STATE_DIR=str(tmp_path / "from-the-environment")),
    ) as program:
        program.wait_for(STARTED)
        output = program.output()
        assert f"dashboard and API: http://127.0.0.1:{port}" in output
        assert f"is in {state / 'admin-token'}" in output
        assert (state / "admin-token").read_text().strip() not in output
        assert "off: messages (notify is empty), website checks (probes is empty), AI" in output
        assert not (tmp_path / "from-the-environment").exists()
        assert program.stop(signal.SIGTERM) == 0


def test_the_options_win_and_go_in_before_the_config_is_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MONAITORING_STATE_DIR", "/from/the/environment")
    data = {
        "server": {"state_dir": "/from/the/file", "port": 1111},
        "models": {"default": {"provider": "claude-code", "credentials_seed_file": "/seed"}},
    }
    with server_options(ServerOptions(state_dir=tmp_path, port=2222)):
        config = parse_config(data)
    assert (config.server.state_dir, config.server.port) == (tmp_path, 2222)
    assert config.models.default is not None
    assert config.models.default.config_dir == tmp_path / "claude"
    assert parse_config(data).server.port == 1111  # only inside the block


def test_the_fallback_folder_is_only_for_a_folder_nobody_chose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("MONAITORING_STATE_DIR", "STATE_DIRECTORY"):
        monkeypatch.delenv(name, raising=False)

    def load(data: dict[str, object] | None) -> tuple[Config, bool]:
        options = ServerOptions(fallback_state_dir=tmp_path)
        with server_options(options):
            return parse_config(data), options.fell_back

    assert load(None)[0].server.state_dir == tmp_path and load(None)[1]
    assert load({"server": {"port": 1234}})[1]
    assert load({"server": {"state_dir": "/chosen"}})[1] is False
    monkeypatch.setenv("STATE_DIRECTORY", "/from/systemd")
    config, fell_back = load(None)
    assert config.server.state_dir == Path("/from/systemd") and not fell_back


@needs_rights
def test_root_and_services_get_no_folder_of_their_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("monaitoring.cli.SYSTEM_STATE_DIR", tmp_path / "closed" / "state")
    (tmp_path / "closed").mkdir(mode=0o500)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))
    assert _own_folder(None) == tmp_path / "xdg" / "monaitoring"
    assert _own_folder(Path("config.yaml")) is not None
    assert _own_folder(Path("/etc/monaitoring/config.yaml")) is None
    monkeypatch.setenv("XDG_STATE_HOME", "relative")
    monkeypatch.setenv("HOME", str(tmp_path))
    assert _own_folder(None) == tmp_path / ".local" / "state" / "monaitoring"
    with monkeypatch.context() as patch:
        patch.setattr(os, "geteuid", lambda: 0)
        assert _own_folder(None) is None


@pytest.mark.skipif(
    os.geteuid() == 0 or _can_use(SYSTEM_STATE_DIR),
    reason=f"this user can use {SYSTEM_STATE_DIR}",
)
def test_a_first_try_without_a_config_keeps_the_data_in_the_home_folder(tmp_path: Path) -> None:
    # No config at all: it watches this computer, but sends nothing to anybody.
    env = environment(HOME=str(tmp_path))
    with running(tmp_path, "--port", str(free_port()), env=env) as program:
        program.wait_for(STARTED)
        folder = tmp_path / ".local" / "state" / "monaitoring"
        assert f"keeping the data in {folder}" in program.output()
        assert (folder / "monaitoring.db").is_file()
        assert folder.stat().st_mode & 0o077 == 0
        assert program.stop(signal.SIGTERM) == 0


@pytest.mark.parametrize(
    ("args", "what"),
    [
        ([], "run the monitor"),
        (["run", "--port", "0"], "is not a port"),
        (["run", "--port", "70000"], "is not a port"),
        (["run", "--state-dir", ""], "write the path of a folder"),
    ],
)
def test_wrong_command_lines(args: list[str], what: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "monaitoring.cli", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 2
    assert what in done.stderr and "Traceback" not in done.stderr


# -- a database that cannot be opened: warn and wait -------------------------------------


def config_for(state: Path) -> Config:
    return parse_config(
        {
            "server": {"state_dir": str(state)},
            "notify": [{"type": "ntfy", "url": "https://ntfy.test/topic"}],
        }
    )


async def test_the_start_warns_once_and_goes_on_when_it_can(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(storage_alarm, "OPEN_RETRY_S", 0.01)
    (tmp_path / "monaitoring.db").mkdir()  # SQLite cannot open a directory
    bodies: list[bytes] = []

    def ntfy(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(ntfy)) as client:
        task = asyncio.create_task(storage_alarm.open_store(config_for(tmp_path), client))
        await asyncio.sleep(0.1)
        assert not task.done()
        assert len(bodies) == 1 and b"it is a folder, not a file" in bodies[0]
        (tmp_path / "monaitoring.db").rmdir()
        store, told = await asyncio.wait_for(task, 5)
    assert list(told) == ["ntfy"]  # the running monitor owes it the all-clear
    assert store.recovered_at is not None
    store.close()


async def test_a_boot_that_cannot_be_saved_does_not_end_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The host came up with a full disk: an error here would mean a restart, again and again."""
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("0f0f0f0f-0f0f-0f0f-0f0f-0f0f0f0f0f0f\n")
    booted = int(time.time()) - 60
    (proc / "stat").write_text(f"btime {booted}\n")
    monkeypatch.setattr(settle, "PROC_DIR", proc)
    store = Store(tmp_path / "monaitoring.db")
    store._conn.execute("PRAGMA query_only=1")
    app = create_app(config_for(tmp_path), start_background=False, store=store)
    async with app.router.lifespan_context(app):
        monitor = app.state.monitor
        monitor.poll_settle(utcnow())  # still not possible
        assert store.host_events() == [] and store.write_error is not None
        store._conn.execute("PRAGMA query_only=0")
        monitor.poll_settle(utcnow())
        assert [e.ts.timestamp() for e in store.host_events()] == [booted]  # not "just now"
        assert monitor.settle.active(utcnow())


async def test_waiting_pushes_of_an_older_version_are_cleaned_before_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the full disk does not allow that, they must not go out with the secret in them."""
    monkeypatch.setattr(storage_alarm, "OPEN_RETRY_S", 0.01)
    title = "nightly: login failed, password=correct-horse-battery"
    old = Store(tmp_path / "monaitoring.db")
    incident = old.create_incident(
        fingerprint="f",
        title=title,
        severity=Severity.MAJOR,
        opened_at=utcnow(),
        key="app:x:nightly",
        subject="nightly",
        message=title,
        cause_marker=None,
        user_state=UserState.DOWN,
    )
    old.enqueue_notification(
        incident_id=incident.id,
        ts=utcnow(),
        kind="opened",
        priority="default",
        notifier="ntfy",
        title=title,
        body="major",
        payload={"title": title},
    )
    old.close()

    def full(*args: object) -> None:
        raise sqlite3.OperationalError("database or disk is full")

    bodies: list[bytes] = []

    def ntfy(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(ntfy)) as client:
        with monkeypatch.context() as patch:
            patch.setattr(Store, "rewrite_rows", full)
            task = asyncio.create_task(storage_alarm.open_store(config_for(tmp_path), client))
            await asyncio.sleep(0.1)
            assert not task.done()
            assert len(bodies) == 1 and b"database or disk is full" in bodies[0]
        store, _told = await asyncio.wait_for(task, 5)
    [row] = store.due_notifications(utcnow())
    assert "correct-horse" not in row.title + str(row.payload)
    assert "correct-horse" not in store.get_incident(incident.id).title
    store.close()


async def test_a_bug_while_opening_still_shows_its_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def bug(*args: object) -> None:
        raise RuntimeError("our own mistake")

    monkeypatch.setattr(Store, "rewrite_rows", bug)
    monkeypatch.setattr(storage_alarm, "scrub_live", lambda store, redact: bug())
    with pytest.raises(RuntimeError, match="our own mistake"):
        await storage_alarm.open_store(config_for(tmp_path))


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_waiting_start_can_be_stopped(tmp_path: Path, sig: signal.Signals) -> None:
    (tmp_path / "monaitoring.db").mkdir()
    config = tmp_path / "config.yaml"
    config.write_text(f"server:\n  state_dir: {tmp_path}\n  port: {free_port()}\n")
    log = tmp_path / "log"
    with log.open("w") as out:
        process = subprocess.Popen(
            [sys.executable, "-m", "monaitoring.cli", "run", "--config", str(config)],
            stderr=out,
            env=os.environ,
        )
        try:
            deadline = time.monotonic() + 20
            while "trying again" not in log.read_text():
                assert time.monotonic() < deadline and process.poll() is None, log.read_text()
                time.sleep(0.05)
            process.send_signal(sig)
            assert process.wait(10) == (130 if sig == signal.SIGINT else 0)
        finally:
            process.kill()
    assert "Traceback" not in log.read_text()


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_a_stop_right_after_the_first_line_about_waiting(
    tmp_path: Path, sig: signal.Signals
) -> None:
    (tmp_path / "monaitoring.db").mkdir()
    config = tmp_path / "config.yaml"
    config.write_text(f"server:\n  state_dir: {tmp_path}\n  port: {free_port()}\n")
    # The stop comes at the very moment the line is written, not some time after it.
    program = f"""
import os, sys
from monaitoring import cli, storage_alarm

write = storage_alarm.log.error

def write_and_stop(*args):
    write(*args)
    os.kill(os.getpid(), {int(sig)})

storage_alarm.log.error = write_and_stop
cli.main(sys.argv[1:])
"""
    done = subprocess.run(
        [sys.executable, "-c", program, "run", "--config", str(config)],
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
    )
    assert "trying again" in done.stderr
    assert done.returncode == (130 if sig == signal.SIGINT else 0), done.stderr
    assert "Traceback" not in done.stderr
