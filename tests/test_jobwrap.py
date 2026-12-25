"""`monaitoring job NAME -- command`: the command comes first, then the report."""

import asyncio
import os
import signal
import socket
import subprocess
import sys
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from monaitoring import jobwrap
from monaitoring.config import Config

from .conftest import Live, live_server

WRAPPER = [sys.executable, "-m", "monaitoring", "job"]


def options(tmp_path: Path, url: str, key: str = "k" * 24) -> list[str]:
    file = tmp_path / "hook"
    if not file.exists():
        file.write_text(key + "\n")
    return ["--url", url, "--token-file", str(file)]


def nobody() -> str:
    """The address of a port that nothing listens on."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def wrap(tmp_path: Path, url: str, command: list[str], *more: str) -> subprocess.CompletedProcess:  # type: ignore[type-arg]
    return subprocess.run(
        [*WRAPPER, "a job", *options(tmp_path, url), *more, "--", *command],
        capture_output=True,
        timeout=60,
    )


@contextmanager
def broken_server(behaviour: str) -> Iterator[str]:
    """A server that never answers, answers 500, or closes in the middle of its answer."""
    listener = socket.create_server(("127.0.0.1", 0))
    held: list[socket.socket] = []

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            held.append(connection)
            if behaviour == "hangs":
                continue
            connection.recv(65536)
            if behaviour == "500":
                connection.sendall(b"HTTP/1.1 500 Oh\r\nContent-Length: 2\r\n\r\nno")
            else:
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{")
            connection.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        listener.close()
        for connection in held:
            connection.close()


def test_output_and_exit_code_are_those_of_the_command(tmp_path: Path) -> None:
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(7)"
    done = wrap(tmp_path, nobody(), python(code))
    assert (done.returncode, done.stdout) == (7, b"out\n")
    lines = done.stderr.splitlines()
    assert lines[0] == b"err" and len(lines) == 2
    assert lines[1].startswith(b"monaitoring job: cannot reach")


@pytest.mark.parametrize("name,code", [("missing", 127), ("not a program", 126)])
def test_a_command_that_cannot_start(tmp_path: Path, name: str, code: int) -> None:
    (tmp_path / "not a program").write_text("x")
    assert wrap(tmp_path, nobody(), [str(tmp_path / name)]).returncode == code


@pytest.mark.parametrize("behaviour", ["500", "dies"])
def test_a_broken_server_does_not_change_the_job(tmp_path: Path, behaviour: str) -> None:
    with broken_server(behaviour) as url:
        done = wrap(tmp_path, url, python("print('ran')"))
    assert (done.returncode, done.stdout) == (0, b"ran\n")
    assert done.stderr.count(b"monaitoring job:") == 1, done.stderr


def test_a_server_that_hangs_does_not_hold_the_job_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(jobwrap, "START_S", 0.3)
    monkeypatch.setattr(jobwrap, "END_S", 6.0)
    with broken_server("hangs") as url:
        reporter = jobwrap.Reporter(url, "k" * 24, {"name": "a", "run": "r"})
        assert jobwrap.run(python("print('ran')"), reporter) == 0
    said = capfd.readouterr()
    assert said.out == "ran\n"
    assert "no answer" in said.err or "cannot reach" in said.err
    assert said.err.count("monaitoring job:") == 1


@pytest.mark.parametrize(
    "extra", [["--every", "1x"], ["--nonsense"], ["--severity", "bad"], ["--every"]]
)
def test_a_wrong_option_does_not_keep_the_command_from_running(
    tmp_path: Path, extra: list[str]
) -> None:
    done = wrap(tmp_path, nobody(), python("print('ran')"), *extra)
    assert (done.returncode, done.stdout) == (0, b"ran\n"), done.stderr


@pytest.mark.parametrize(
    ("parent", "cgroup", "unit"),
    [
        (1, "0::/system.slice/backup.service\n", "backup.service"),
        (
            1,
            "2:pids:/system.slice/b@x.service\n1:name=systemd:/system.slice/b@x.service\n",
            "b@x.service",
        ),
        (77, "0::/system.slice/cron.service\n", None),  # it has other jobs too
        (1, "0::/user.slice/user-0.slice/session-3.scope\n", None),
        (1, "0::/\n", None),  # a container
        (1, None, None),
    ],
)
def test_the_service_whose_command_we_are(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    parent: int,
    cgroup: str | None,
    unit: str | None,
) -> None:
    if cgroup is not None:
        (tmp_path / "cgroup").write_text(cgroup)
    monkeypatch.setattr(jobwrap, "CGROUP", str(tmp_path / "cgroup"))
    monkeypatch.setattr(jobwrap.os, "getppid", lambda: parent)
    assert jobwrap.own_unit() == unit


def test_no_token_file_runs_the_command(tmp_path: Path) -> None:
    done = subprocess.run(
        [*WRAPPER, "a", "--token-file", str(tmp_path / "none"), "--", *python("print(1)")],
        capture_output=True,
        timeout=60,
    )
    assert (done.returncode, done.stdout) == (0, b"1\n")
    assert b"cannot read" in done.stderr


def test_without_a_command_it_says_how_to_write_one() -> None:
    done = subprocess.run([*WRAPPER, "a"], capture_output=True, timeout=60)
    assert done.returncode == 2 and b"--" in done.stderr


@pytest.fixture
async def live(tmp_path: Path) -> AsyncIterator[Live]:
    config = Config.model_validate({"server": {"state_dir": str(tmp_path / "state")}})
    async with live_server(config) as running:
        yield running


async def start(live: Live, tmp_path: Path, command: list[str], name: str = "a job", **more: int):  # type: ignore[no-untyped-def]
    key = live.token("hook-token")
    return await asyncio.create_subprocess_exec(
        *WRAPPER,
        name,
        *options(tmp_path, live.url, key),
        "--every",
        "1d",
        "--",
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **more,
    )


async def report(live: Live, tmp_path: Path, command: list[str]) -> tuple[int, bytes]:
    process = await start(live, tmp_path, command)
    out, err = await asyncio.wait_for(process.communicate(), 60)
    assert b"monaitoring job:" not in err, err
    assert process.returncode is not None
    return process.returncode, out


async def test_a_failure_and_a_success_arrive(live: Live, tmp_path: Path) -> None:
    code = "import sys; print('password=hunter2hunter2'); print('disk full'); sys.exit(3)"
    assert (await report(live, tmp_path, python(code)))[0] == 3
    row = live.monitor.store.job("a job")
    assert row and (row.last_result, row.last_exit, row.every_s) == ("failed", 3, 86400)
    assert "disk full" in row.failure_output and "hunter2" not in row.failure_output
    assert (await report(live, tmp_path, python("pass")))[0] == 0
    assert [r.result for r in live.monitor.store.job_runs("a job")] == ["ok", "failed"]


async def test_the_end_of_long_output_is_sent(live: Live, tmp_path: Path) -> None:
    # A two-byte letter over every cut, and no line end at the end.
    code = (
        "import sys; sys.stdout.buffer.write('é'.encode() * 100000 + b'\\nlast words'); sys.exit(1)"
    )
    assert (await report(live, tmp_path, python(code)))[0] == 1
    row = live.monitor.store.job("a job")
    assert row and row.failure_output.endswith("last words")
    assert len(row.failure_output.encode()) <= 10_000 and "�" not in row.failure_output


async def test_two_runs_at_once(live: Live, tmp_path: Path) -> None:
    first = await start(live, tmp_path, python("import time; time.sleep(1)"))
    second = await start(live, tmp_path, python("pass"))
    await asyncio.wait_for(second.communicate(), 60)
    await asyncio.wait_for(first.communicate(), 60)
    assert [r.result for r in live.monitor.store.job_runs("a job")].count("running") == 0


async def test_sigterm_reaches_the_command(live: Live, tmp_path: Path) -> None:
    # It waits for the signal. In a handler, `print` fails when the first one is not over yet.
    code = (
        "import signal, sys\n"
        "signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})\n"
        "print('ready', flush=True)\n"
        "signal.sigwait({signal.SIGTERM})\n"
        "print('cleaning', flush=True)\n"
        "sys.exit(9)\n"
    )
    process = await start(live, tmp_path, python(code))
    assert process.stdout
    assert await asyncio.wait_for(process.stdout.readline(), 30) == b"ready\n"
    process.send_signal(signal.SIGTERM)
    out, _ = await asyncio.wait_for(process.communicate(), 60)
    assert (process.returncode, out) == (9, b"cleaning\n")
    row = live.monitor.store.job("a job")
    assert row and row.last_exit == 9


async def test_a_killed_command_is_128_and_the_signal(live: Live, tmp_path: Path) -> None:
    code = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
    assert (await report(live, tmp_path, python(code)))[0] == 137


async def test_a_child_left_behind_is_not_waited_for(live: Live, tmp_path: Path) -> None:
    mark = tmp_path / "child"
    code = (
        "import subprocess, sys\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(mark)!r}, 'w').write(str(child.pid))\n"
        "print('done')\n"
    )
    try:
        assert await asyncio.wait_for(report(live, tmp_path, python(code)), 30) == (0, b"done\n")
    finally:
        os.kill(int(mark.read_text()), signal.SIGKILL)


async def test_a_command_that_closes_its_output_goes_on(live: Live, tmp_path: Path) -> None:
    code = "import os, time; os.close(1); os.close(2); time.sleep(0.5); os._exit(4)"
    assert (await report(live, tmp_path, python(code)))[0] == 4


def test_a_reader_that_goes_away_stops_the_command_as_without_us(tmp_path: Path) -> None:
    code = "import sys\nwhile True:\n    print('x' * 1000)"
    wrapper = subprocess.Popen(
        [*WRAPPER, "a", *options(tmp_path, nobody()), "--", *python(code)],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert wrapper.stdout
    wrapper.stdout.read(10)
    wrapper.stdout.close()
    assert wrapper.wait(60) != 0


def test_100_mb_of_output_needs_little_memory(tmp_path: Path) -> None:
    # VmHWM starts anew with the program; `ru_maxrss` would hold the size of pytest.
    program = (
        "import sys\n"
        "from monaitoring.cli import main\n"
        "try:\n"
        "    main(sys.argv[1:])\n"
        "finally:\n"
        "    peak = [l for l in open('/proc/self/status') if l.startswith('VmHWM')]\n"
        "    print(peak[0].split()[1], file=sys.stderr)\n"
    )
    noisy = "import os\nfor _ in range(1600):\n    os.write(1, b'a' * 65536)"
    done = subprocess.run(
        [*python(program), "job", "a", *options(tmp_path, nobody()), "--", *python(noisy)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr
    assert int(done.stderr.splitlines()[-1]) < 120_000  # KiB
