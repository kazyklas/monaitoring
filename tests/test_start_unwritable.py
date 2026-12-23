"""A start with a database that cannot be opened: warn and wait, do not crash and restart."""

import asyncio
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from monaitoring import settle, storage_alarm
from monaitoring.app import create_app
from monaitoring.config import Config, parse_config
from monaitoring.models import Severity, UserState, utcnow
from monaitoring.store import Store


def free_port() -> int:
    """For the real program: it takes its port before it opens the database."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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
