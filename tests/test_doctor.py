"""`monaitoring doctor` (doctor.py) and what the running service tells it.

The service behind it is the real one wherever possible. `systemctl` is played by recorded
answers, and the folder `/` is a scratch folder. In the names, paths, addresses and error
texts, `zq` marks what must never be in the output without `--details`.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import logging
import os
import socket
import sys
import threading
import time
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from monaitoring import __version__, cli, doctor, listeners, references
from monaitoring.app import create_app
from monaitoring.config import load_config_document
from monaitoring.coverage import collect
from monaitoring.disks import DiskProblem, DiskUsage
from monaitoring.host import GpuInfo, Vitals
from monaitoring.listener import close, open_sockets
from monaitoring.mounts import NETWORK_DRIVE, REMOVABLE_DRIVE
from monaitoring.service_install import Host, Result
from monaitoring.store import Store

from .conftest import Live, raw_client
from .helpers import free_port
from .test_coverage import Units, full, watching

# -- a system to look at ------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _never_the_usual_port(monkeypatch: pytest.MonkeyPatch) -> None:
    """A config that cannot be read leaves the usual port, where the computer that runs the
    tests may have a monaitoring of its own. Nothing is there for these tests."""

    class Connection(http.client.HTTPConnection):
        def connect(self) -> None:
            if self.port == 9130:
                raise ConnectionRefusedError
            super().connect()

    monkeypatch.setattr(doctor.http.client, "HTTPConnection", Connection)


class System:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.unit: dict[str, str] | None = None
        self.hang_systemctl = False
        self.calls: list[list[str]] = []
        self.port = free_port()
        self.state = root / "var/lib/monaitoring"
        self.config = root / "etc/monaitoring/config.yaml"
        (root / "run/systemd/system").mkdir(parents=True)
        (root / "etc/monaitoring").mkdir(parents=True)
        (root / "etc/os-release").write_text('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n')
        self.state.mkdir(parents=True)

    def write(self, more: str = "", *, listen: str = "127.0.0.1") -> None:
        self.config.write_text(
            f"server:\n  listen: {listen}\n  port: {self.port}\n  state_dir: {self.state}\n"
            f"detectors:\n  containers:\n    sockets: ['http://127.0.0.1:9']\n{more}"
        )
        self.config.chmod(0o640)

    def service(self, **changes: str) -> None:
        self.unit = {
            "LoadState": "loaded",
            "ActiveState": "active",
            "SubState": "running",
            "UnitFileState": "enabled",
            "NRestarts": "0",
            "Result": "success",
            "ExecStart": (
                "{ path=/usr/local/bin/monaitoring ; argv[]=/usr/local/bin/monaitoring run "
                "--config /etc/monaitoring/config.yaml ; ignore_errors=no ; pid=0 }"
            ),
            "User": "",
            "ActiveEnterTimestampMonotonic": "1",
        } | changes

    def run(self, args: Sequence[str], timeout: float) -> Result:
        self.calls.append(list(args))
        if self.hang_systemctl:
            time.sleep(timeout + 5)
        unit = self.unit or {"LoadState": "not-found", "ActiveState": "inactive"}
        return Result(0, "".join(f"{k}={v}\n" for k, v in unit.items()), "")

    def host(self, euid: int = 1000) -> Host:
        return Host(program="/usr/local/bin/monaitoring", root=self.root, run=self.run, euid=euid)

    def look(self, **kwargs: Any) -> doctor.Report:
        kwargs.setdefault("find_user", lambda asked: None)
        kwargs.setdefault("image", False)
        return doctor.look(self.host(), **kwargs)

    async def alook(self, **kwargs: Any) -> doctor.Report:
        return await asyncio.to_thread(self.look, **kwargs)


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> System:
    monkeypatch.delenv("MONAITORING_IMAGE_CONFIG", raising=False)
    monkeypatch.delenv("MONAITORING_STATE_DIR", raising=False)
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    found = System(tmp_path / "zqroot")
    found.write()
    return found


@contextlib.asynccontextmanager
async def served(path: Path) -> AsyncIterator[Live]:
    """The service as `monaitoring run --config` starts it, without its detectors."""
    config, document = load_config_document(path)
    app = create_app(
        config,
        start_background=False,
        store=Store(":memory:"),
        references=references.References(config, path, document),
    )
    server = uvicorn.Server(cli.server_config(app, config))
    server.config.log_level = "critical"
    sockets = open_sockets(config.server)
    task = asyncio.create_task(server.serve(sockets=sockets))
    try:
        while not server.started:
            assert not task.done(), "uvicorn did not start"
            await asyncio.sleep(0.01)
        yield Live(f"http://127.0.0.1:{config.server.port}", app)
    finally:
        server.should_exit = True
        await task
        close(sockets)


def found(report: doctor.Report, ident: str) -> list[doctor.Finding]:
    return [f for f in report.findings if f.id == ident]


def one(report: doctor.Report, ident: str) -> doctor.Finding:
    [finding] = found(report, ident)
    return finding


def assert_shaped(report: doctor.Report) -> None:
    for finding in report.findings:
        assert finding.level in doctor.SYMBOLS, finding
        if finding.level in ("warn", "FAIL", "skip"):
            assert finding.fix, finding


NOTIFY = "notify:\n  - type: ntfy\n    name: zqphone\n    url: https://ntfy.test/zq-topic-of-mine\n"


# -- everything fine ------------------------------------------------------------------------


async def test_everything_fine(system: System) -> None:
    system.write(f"{NOTIFY}heartbeat:\n  url: https://hc.test/zq\n")
    system.service()
    before = tree(system.root)
    async with served(system.config):
        report = await system.alook()
    assert_shaped(report)
    assert report.exit_code == 0, doctor.text(report)
    assert report.install == "systemd"
    assert one(report, "service").text == "runs, and starts with the computer"
    assert one(report, "dashboard").text == "answers; only this computer can open it"
    assert one(report, "config").level == "ok"
    assert one(report, "messages").text.startswith("1 channel (not tried now")
    assert one(report, "not-set-up").level == "off"
    assert "DNS" in one(report, "not-set-up").text
    out = doctor.text(report)
    assert out.startswith(f"monaitoring {__version__} as a systemd service on Debian")
    assert out.endswith(doctor.PUBLIC_NOTE)
    assert "zq" not in out + doctor.as_json(report)
    assert system.calls[0][:2] == ["systemctl", "show"] and len(system.calls) == 1
    # Nothing is written; the keys are made by the service when it starts.
    assert {k: v for k, v in tree(system.root).items() if "var/lib" not in k} == {
        k: v for k, v in before.items() if "var/lib" not in k
    }


def tree(root: Path) -> dict[str, tuple[int, int]]:
    return {
        str(p.relative_to(root)): (p.lstat().st_size, p.lstat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if not p.is_dir()
    }


async def test_json_holds_what_the_text_holds(system: System) -> None:
    system.service()
    async with served(system.config):
        report = await system.alook()
    data = json.loads(doctor.as_json(report))
    assert data["version"] == __version__ and data["install"] == "systemd"
    assert data["system"] in doctor.text(report)
    assert len(data["findings"]) == len(report.findings)
    for finding in data["findings"]:
        assert set(finding) == {"id", "level", "title", "text", "fix", "docs"}
        assert finding["text"] in doctor.text(report)
    # No heartbeat and no channel: a warning each, and no failure.
    assert one(report, "heartbeat").level == one(report, "messages").level == "warn"
    assert report.exit_code == 0


# -- the service ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "level", "words"),
    [
        ({"ActiveState": "inactive", "SubState": "dead"}, "FAIL", "stopped"),
        (
            {"ActiveState": "inactive", "UnitFileState": "disabled"},
            "FAIL",
            "does not start with the computer",
        ),
        (
            {
                "ActiveState": "activating",
                "SubState": "auto-restart",
                "NRestarts": "7",
                "Result": "exit-code",
            },
            "FAIL",
            "again and again, 7 times so far (systemd says: exit-code)",
        ),
        ({"ActiveState": "failed", "Result": "oom-kill"}, "FAIL", "has failed"),
        ({"ActiveState": "activating", "SubState": "start"}, "warn", "is starting"),
        ({"LoadState": "masked", "ActiveState": "inactive"}, "FAIL", "masked"),
        ({"LoadState": "bad-setting", "ActiveState": "inactive"}, "FAIL", "unit file"),
    ],
)
def test_a_service_that_does_not_run(
    system: System, changes: dict[str, str], level: str, words: str
) -> None:
    system.service(**changes)
    report = system.look()
    assert_shaped(report)
    service = one(report, "service")
    assert service.level == level and words in service.text, service
    # One line for all that only the running service knows.
    assert [f.level for f in found(report, "running")] == ["skip"]
    assert not found(report, "services") and not found(report, "dashboard")


@pytest.mark.parametrize(
    ("changes", "level", "words"),
    [
        ({"UnitFileState": "disabled"}, "warn", "does not start with the computer"),
        (
            {"NRestarts": "3", "ActiveEnterTimestampMonotonic": "now"},
            "warn",
            "started it again 3 times",
        ),
        ({"NRestarts": "3"}, "ok", "starts with the computer"),  # long ago
    ],
)
async def test_a_service_that_runs(
    system: System,
    monkeypatch: pytest.MonkeyPatch,
    changes: dict[str, str],
    level: str,
    words: str,
) -> None:
    # "Long ago" is the start of the computer here, and that may be only a minute ago.
    monkeypatch.setattr(doctor, "_RECENT_S", time.monotonic() / 2)
    if changes.get("ActiveEnterTimestampMonotonic") == "now":
        changes["ActiveEnterTimestampMonotonic"] = str(int(time.monotonic() * 1e6))
    system.service(**changes)
    async with served(system.config):
        service = one(await system.alook(), "service")
    assert service.level == level and words in service.text, service


async def test_another_config_than_that_of_the_service(system: System) -> None:
    system.service()
    async with served(system.config):
        same = system.root / "a-link.yaml"
        same.symlink_to(system.config)
        for path in (system.config, same):
            report = await system.alook(config=path)
            assert one(report, "service").level == "ok"
        other = system.root / "other.yaml"
        other.write_text(system.config.read_text())
        runs, differs = found(await system.alook(config=other), "service")
    assert runs.level == "ok" and differs.level == "warn"
    assert "another config file" in differs.text and "other.yaml" not in differs.text


async def test_no_service_and_one_started_by_hand(system: System) -> None:
    report = system.look()
    assert report.install == "manual" and report.exit_code == 1
    assert "not installed as a service" in one(report, "service").text
    assert one(report, "service").fix == "sudo /usr/local/bin/monaitoring install-service"
    assert one(report, "running").level == "skip"
    async with served(system.config):
        report = await system.alook()
    assert one(report, "service").level == "warn"
    assert "not as a service" in one(report, "service").text
    assert one(report, "dashboard").level == "ok"


@pytest.mark.parametrize("sign", ["etc/NIXOS", "etc/os-release"])
def test_nixos(system: System, sign: str) -> None:
    (system.root / sign).write_text("ID=nixos\n")
    report = system.look()
    assert report.install == "nixos"
    assert "services.monaitoring.enable" in one(report, "service").fix
    assert system.calls[0][0] == "/run/current-system/sw/bin/systemctl"


def test_a_config_mistake_is_said_first_when_the_service_is_down(system: System) -> None:
    system.config.write_text("server:\n  port: 1\nnotify:\n - type: [zqsecret\n")
    system.service(ActiveState="failed")
    report = system.look()
    assert report.findings[0].id == "config" and report.findings[0].level == "FAIL"
    assert report.findings[0].text.startswith("line ")
    assert "zq" not in doctor.text(report) + doctor.as_json(report)
    assert "zqsecret" not in doctor.text(system.look(details=True))  # YAML lines stay masked


def test_words_of_the_owner_in_a_mistake_are_not_shown(system: System) -> None:
    system.write(
        "probes:\n  - name: zqweb\n    url: https://zq.example.org/\n"
        "  - name: zqweb\n    url: https://zq.example.org/\n"
        "links:\n  zqlink: [zq]\n"
        "zqunknown: 1\n"
    )
    system.service(ActiveState="inactive")
    report = system.look()
    texts = [f.text for f in found(report, "config")]
    assert any("probes: this value is not allowed." in t for t in texts), texts
    assert any("links....[0]" in t for t in texts), texts
    assert "zq" not in doctor.text(report) + doctor.as_json(report)
    detailed = doctor.text(system.look(details=True))
    assert "zqweb" in detailed and detailed.endswith(doctor.PRIVATE_NOTE)


def test_unknown_keys_and_files_of_a_config(system: System) -> None:
    system.write(
        "zqunknown: 1\nnotify:\n  - type: ntfy\n    url_file: /zq/nothing\n"
        "links:\n  zqlink: [https://zq.example.org]\n"
    )
    system.config.chmod(0o644)
    system.service(ActiveState="inactive")
    report = system.look()
    texts = [f.text for f in found(report, "config")]
    assert "line 8, ...: unknown key, ignored." in texts, texts
    assert any("notify[0].url_file: this file does not exist" in t for t in texts), texts
    assert any("readable by other users" in t for t in texts), texts
    assert "zq" not in doctor.text(report) + doctor.as_json(report)
    detailed = doctor.text(system.look(details=True))
    assert "/zq/nothing" in detailed and "zqunknown" in detailed


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read every file")
def test_a_config_that_may_not_be_read(system: System) -> None:
    system.service()
    system.config.chmod(0)
    finding = one(system.look(), "config")
    assert finding.level == "skip" and finding.fix == "Run: sudo /usr/local/bin/monaitoring doctor"


def test_systemctl_that_hangs_and_a_config_that_is_a_pipe(system: System) -> None:
    system.hang_systemctl = True
    system.config.unlink()
    os.mkfifo(system.config)
    started = time.monotonic()
    report = system.look(budget=3.0)
    assert time.monotonic() - started < 20
    assert one(report, "service").level == "skip"
    assert any(f.level == "FAIL" and "does not answer" in f.text for f in found(report, "config"))
    assert_shaped(report)


def test_a_drive_that_is_gone(system: System, monkeypatch: pytest.MonkeyPatch) -> None:
    gone = threading.Event()
    monkeypatch.setattr(doctor, "check_references", lambda *a, **k: gone.wait(60))
    system.service(ActiveState="inactive")
    started = time.monotonic()
    report = system.look(budget=3.0)
    gone.set()
    assert time.monotonic() - started < 20
    assert any("a network drive" in f.text for f in found(report, "config"))


def test_the_user_is_left_before_files_are_looked_at(
    system: System, monkeypatch: pytest.MonkeyPatch
) -> None:
    system.service(ActiveState="inactive", User="monaitoring")
    order: list[str] = []
    real = doctor.check_references
    monkeypatch.setattr(
        doctor, "check_references", lambda *a, **k: order.append("files") or real(*a, **k)
    )
    who = references.User("monaitoring", 123, 123, "/nonexistent")
    monkeypatch.setenv("HOME", "/root")
    system.look(
        find_user=lambda asked: order.append(f"find {asked}") or who,
        give_up_root=lambda user: order.append("become"),
    )
    assert order == ["find monaitoring", "become", "files"]


# -- the dashboard ------------------------------------------------------------------------


def answering(routes: dict[str, tuple[int, Any]], seen: list[tuple[str, str]]) -> Any:
    """A server that records every header and answers with what `routes` says."""

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = (await reader.readline()).decode().split()
            head = ""
            while (line := await reader.readline()).strip():
                head += line.decode()
            seen.append((request[1], head))
            status, body = routes.get(request[1], (404, {}))
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            where = "Location: http://127.0.0.1:1/\r\n" if status == 302 else ""
            writer.write(
                f"HTTP/1.1 {status} X\r\n{where}Content-Length: {len(data)}\r\n"
                "Connection: close\r\n\r\n".encode()
                + data
            )
            await writer.drain()
        finally:
            writer.close()

    return serve


@contextlib.asynccontextmanager
async def stranger(
    system: System, routes: dict[str, tuple[int, Any]]
) -> AsyncIterator[list[tuple[str, str]]]:
    seen: list[tuple[str, str]] = []
    server = await asyncio.start_server(answering(routes, seen), "127.0.0.1", system.port)
    try:
        yield seen
    finally:
        server.close()


def health(**more: Any) -> tuple[int, Any]:
    return 200, {"status": "ok", "version": __version__} | more


@pytest.mark.parametrize(
    ("running", "routes", "words"),
    [
        (True, {"/api/health": (200, b"<html>zq</html>")}, "another program"),
        (False, {"/api/health": (200, {"zq": 1})}, "another program"),
        (False, {"/api/health": health()}, "not this service"),
    ],
)
async def test_something_else_on_the_port(
    system: System, running: bool, routes: dict[str, Any], words: str
) -> None:
    system.service(**({} if running else {"ActiveState": "failed"}))
    async with stranger(system, routes):
        report = await system.alook()
    assert words in one(report, "dashboard").text
    assert one(report, "running").level == "skip"
    assert "zq" not in doctor.text(report)


def test_nothing_on_the_port_of_a_running_service(system: System) -> None:
    system.service()
    finding = one(system.look(), "dashboard")
    assert finding.level == "FAIL" and "nothing listens" in finding.text


async def test_a_server_that_never_answers(system: System) -> None:
    system.service()
    held = threading.Event()
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", system.port))
        silent.listen()
        started = time.monotonic()
        report = await system.alook(budget=4.0)
    held.set()
    assert time.monotonic() - started < 20
    finding = one(report, "dashboard")
    assert finding.level == "FAIL" and "says nothing" in finding.text


async def test_another_version_and_a_degraded_one(system: System) -> None:
    system.service()
    broken = {
        "status": "degraded",
        "version": "0.0.1",
        "reason": "notifications via zqphone are not arriving: zqerror",
        "failing": [{"notifier": "zqphone"}],
        "checks": [{"check": "containers", "title": "zq"}],
    }
    async with stranger(system, {"/api/health": (503, broken)}):
        report = await system.alook()
    assert "version 0.0.1" in one(report, "dashboard").text
    assert one(report, "dashboard").fix == "sudo systemctl restart monaitoring"
    assert one(report, "health").text == (
        "says that something is wrong: messages do not arrive; it cannot check the containers"
    )
    assert "zq" not in doctor.text(report)


async def test_an_older_version_that_does_not_leave_names_out(system: System) -> None:
    system.service()
    areas = [
        {"id": "disks", "state": "failing", "detail": "/zq", "reason": "Disk /zq.", "fix": "zq"},
        {"id": "dns", "state": "watching", "detail": "1 name: zq.example.org"},
        {"id": "zqnew", "state": "watching", "title": "zq"},
    ]
    routes = {
        "/api/health": health(version="0.0.1"),
        "/api/settings": (200, {"problems": [{"key": "site_notes", "text": "zq", "level": "x"}]}),
        "/api/coverage?names=0": (200, {"areas": areas}),
    }
    async with stranger(system, routes):
        report = await system.alook()
    assert one(report, "disks").level == "FAIL"
    assert one(report, "dns").level == "ok"
    assert "zq" not in doctor.text(report) + doctor.as_json(report)


async def test_messages_that_are_held(system: System) -> None:
    system.write(NOTIFY)
    system.service()
    async with served(system.config) as live:
        store, now = live.monitor.store, live.monitor.now()
        store.add_host_event("boot", now - timedelta(seconds=20), "host boot", "b")
        after_a_boot = await system.alook()
        live.monitor.settle.pause(now, 30, "zq new disk")
        paused = await system.alook()
    assert_shaped(paused)
    held = one(after_a_boot, "held")
    assert "because the computer started a short time ago" in held.text
    held = one(paused, "held")
    until = (now + timedelta(minutes=30)).astimezone()
    assert held.text.startswith(f"held until {until:%H:%M}, because monaitoring is paused.")
    assert held.fix.endswith("monaitoring resume") and paused.exit_code == 0
    assert "zq" not in doctor.text(paused)


async def test_the_network_can_open_it(system: System) -> None:
    system.write(listen="0.0.0.0")
    system.service()
    async with served(system.config):
        report = await system.alook()
    assert "your network can open it, without a login" in one(report, "dashboard").text
    assert any("auth.read: login" in f.text for f in found(report, "config"))


# -- the admin key ------------------------------------------------------------------------


def sent(seen: list[tuple[str, str]]) -> list[str]:
    return [path for path, head in seen if "authorization" in head.lower()]


@pytest.mark.parametrize("status", [200, 302])
async def test_a_stranger_gets_no_key(system: System, status: int) -> None:
    system.write("auth:\n  read: login\n")
    system.service()
    (system.state / "admin-token").write_text("k" * 30)
    routes = {
        "/api/health": health(),
        "/api/session": (200, {"read": "login"}),
        "/api/coverage?names=0": (status, {}),
    }
    other = [listeners.Socket("127.0.0.1", system.port, 1, uid=os.geteuid() + 1)]
    async with stranger(system, routes) as seen:
        report = await system.alook(sockets=lambda: other, send_test=True)
    assert not sent(seen), seen
    assert "was not given the admin key" in one(report, "running").text
    assert "k" * 30 not in doctor.text(report)


async def test_a_redirect_is_not_followed_with_the_key(system: System) -> None:
    system.write("auth:\n  read: login\n")
    system.service()
    (system.state / "admin-token").write_text("k" * 30)
    mine = [listeners.Socket("127.0.0.1", system.port, 1, uid=os.geteuid())]
    routes = {
        "/api/health": health(),
        "/api/session": (200, {"read": "login"}),
        "/api/settings": (302, {}),
    }
    async with stranger(system, routes) as seen:
        report = await system.alook(sockets=lambda: mine)
    assert sent(seen) == ["/api/settings"]
    assert one(report, "running").level == "skip"


def test_who_is_trusted(system: System, tmp_path: Path) -> None:
    def trusted(*sockets: listeners.Socket, group: bool = False) -> bool:
        looker = doctor._Look(
            system.host(),
            config=None,
            send_test=False,
            details=False,
            budget=30,
            image=False,
            sockets=lambda: list(sockets),
            cgroup_root=tmp_path,
            find_user=lambda asked: None,
            give_up_root=lambda user: None,
        )
        looker.server = looker.server.model_copy(update={"port": 9999})
        looker.key_owner = 500
        if group:
            looker.unit = doctor._parse_unit("LoadState=loaded")
        return looker.trusted()

    def sock(address: str = "127.0.0.1", uid: int = 500, cgroup: int = 1) -> listeners.Socket:
        return listeners.Socket(address, 9999, cgroup, uid=uid)

    assert not trusted()
    assert trusted(sock())
    assert trusted(sock("0.0.0.0"))
    assert not trusted(sock(uid=501))
    assert not trusted(sock(), sock(uid=501))
    # The one on the exact address gets the connection, not the one on every address.
    assert not trusted(sock(uid=501), sock("0.0.0.0"))
    assert not trusted(sock("192.0.2.1"))
    (tmp_path / "system.slice/monaitoring.service").mkdir(parents=True)
    inode = (tmp_path / "system.slice/monaitoring.service").stat().st_ino
    assert trusted(sock(uid=501, cgroup=inode), group=True)
    assert not trusted(sock(uid=501, cgroup=inode))  # no such service


def test_a_link_to_the_key_of_another_user_is_refused(
    system: System, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "of-root"
    target.write_text("k" * 30)
    (system.state / "admin-token").symlink_to(target)
    real = os.lstat

    def lstat(path: Any, **kwargs: Any) -> os.stat_result:
        info = list(real(path, **kwargs))
        if str(path).endswith("admin-token"):
            info[4] = os.geteuid() + 1  # the link is of another user than the file
        return os.stat_result(info)

    system.service()
    looker = doctor._Look(
        system.host(),
        config=None,
        send_test=False,
        details=False,
        budget=30,
        image=False,
        sockets=list,
        cgroup_root=tmp_path,
        find_user=lambda asked: None,
        give_up_root=lambda user: None,
    )
    looker.state_dir = system.state
    monkeypatch.setattr(doctor.os, "lstat", lstat)
    looker.read_key()
    assert looker.key is None


async def test_read_login_with_the_key(system: System) -> None:
    """The real service and the real list of what listens: our own user reads the key."""
    system.write(f"auth:\n  read: login\n{NOTIFY}")
    system.service()
    async with served(system.config) as live:
        report = await system.alook()
        assert not live.monitor.auth.guesses.wait("127.0.0.1")
    assert one(report, "messages").level == "ok", doctor.text(report)
    assert not found(report, "running")


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read every file")
async def test_read_login_without_the_key(system: System) -> None:
    system.write("auth:\n  read: login\n")
    system.service()
    async with served(system.config):
        (system.state / "admin-token").chmod(0)
        report = await system.alook()
    running = one(report, "running")
    assert "may not read the admin key" in running.text
    assert running.fix == "Run it as root: sudo /usr/local/bin/monaitoring doctor"
    assert one(report, "dashboard").level == "ok"


async def test_a_key_file_changed_after_the_start(system: System) -> None:
    system.write("auth:\n  read: login\n")
    system.service()
    async with served(system.config) as live:
        (system.state / "admin-token").write_text("n" * 30)
        report = await system.alook(send_test=True)
        counted = live.monitor.auth.guesses
        assert [count for _, count in counted._seen.values()] == [1]  # one try
    running = one(report, "running")
    assert "refuses the admin key" in running.text
    assert running.fix == "sudo systemctl restart monaitoring"


async def test_send_test(system: System) -> None:
    system.write(
        "notify:\n  - type: ntfy\n    name: zqphone\n    url: http://127.0.0.1:1/zq-topic-mine\n"
    )
    system.service()
    async with served(system.config):
        report = await system.alook(send_test=True)
        detailed = await system.alook(send_test=True, details=True)
    finding = one(report, "send-message")
    assert finding.level == "FAIL" and finding.title == "channel 1"
    assert report.exit_code == 1
    assert "zq" not in doctor.text(report) + doctor.as_json(report)
    assert one(detailed, "send-message").title == "channel 1 (zqphone)"


async def test_send_test_asks_the_models(system: System) -> None:
    system.write(
        "models:\n  default:\n    provider: openai\n    url: http://127.0.0.1:1/v1\n"
        "    model: zqmodel\n    fallbacks:\n      - provider: openai\n"
        "        url: http://127.0.0.1:1/v1\n        model: zq2\n"
        "        api_key_env: ZQ_UNSET_KEY\n"
    )
    system.service(ActiveState="inactive")
    report = await system.alook(send_test=True)
    models = found(report, "send-model")
    assert [(f.title, f.level) for f in models] == [
        ("AI default model", "FAIL"),
        ("AI default fallback 1", "skip"),
    ], doctor.text(report)
    assert "zq" not in doctor.text(report).replace("ZQ_UNSET_KEY", "")
    assert_shaped(report)


# -- changed after the start --------------------------------------------------------------


async def test_changed_after_the_start(system: System) -> None:
    system.service()
    async with served(system.config) as live:
        later = time.time() + 100
        os.utime(system.config, (later, later))  # touched only
        kept = await live.app.state.references.current()
        assert not [p for p in kept if p.key == "the config file"]
        system.config.write_text(system.config.read_text() + "# more\n")
        report = await system.alook()
        async with raw_client() as client:
            problems = (await client.get(f"{live.url}/api/settings")).json()["problems"]
        [problem] = [p for p in problems if p["key"] == "the config file"]
        assert problem == {"key": "the config file", "level": "warning", "text": references.CHANGED}
        system.config.unlink()
        kept = await live.app.state.references.current()
        [gone] = [p for p in kept if p.key == "the config file"]
        assert gone.text == references.GONE
    finding = one(report, "config")
    assert finding.level == "warn" and finding.text.startswith("changed after the start")
    assert finding.fix == "sudo systemctl restart monaitoring"


async def test_a_changed_file_is_checked_as_it_is_now(system: System) -> None:
    system.service()
    async with served(system.config):
        system.write("notify:\n  - type: ntfy\n    url_file: /zq/none\n")
        report = await system.alook()
    levels = [(f.level, f.text.split(":")[0]) for f in found(report, "config")]
    assert levels[0] == ("warn", "changed after the start, so the change is not used yet")
    assert ("FAIL", "line 10, notify[0].url_file") in levels, doctor.text(report)


def test_what_is_never_compared(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("server:\n  port: 1\n")
    config, document = load_config_document(path)
    assert document is not None
    kept = references.References(config, path, document)
    assert kept._compare() == []
    store = references.References(config, Path("/nix/store/none.yaml"), document)
    assert store._compare() == []
    document.digest = None  # a pipe
    assert kept._compare() == []
    late = references.References(config, missing=tmp_path / "later.yaml")
    assert late._compare() == []
    (tmp_path / "later.yaml").write_text("")
    assert [p.text for p in late._compare()] == [references.CHANGED]


# -- nothing private ----------------------------------------------------------------------


async def test_no_name_is_in_what_the_service_says_for_doctor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every area in every state, with made-up words wherever the owner or the computer can
    put some."""
    zq = tmp_path / "zqdir"
    zq.mkdir()
    config = load_words(zq)
    units = Units("zqunit.service")
    now = datetime.now(UTC)
    said: list[str] = []
    states: dict[str, set[str]] = {}

    def look(monitor: Any) -> None:
        answer = collect(monitor, names=False)
        assert answer.names_left_out
        said.append(answer.model_dump_json(exclude={"suggestions", "hidden"}))
        for area in answer.areas:
            states.setdefault(area.id, set()).add(area.state)

    async with watching(config, units) as monitor:
        look(monitor)  # starting
        await full(monitor, zq)
        monitor.images.refreshed_at, monitor.images.rows = now, []  # type: ignore[union-attr]
        monitor.heartbeat_last = ("", "")
        monitor.tls.status = {}  # type: ignore[union-attr]
        monitor.tls.status["zq"] = type(  # type: ignore[union-attr]
            "Seen", (), {"expires": now, "error": None}
        )()
        resources = next(d for d in monitor.detectors if d.name == "resources")
        gpu = GpuInfo(
            name="zqgpu",
            temperature_c=50,
            utilization_percent=None,
            memory_used_mb=None,
            memory_total_mb=None,
        )
        last = resources.last  # type: ignore[attr-defined]
        resources.last = last.model_copy(  # type: ignore[attr-defined]
            update={
                "disks": [
                    DiskUsage(path="/zqdisk", total_bytes=1, used_bytes=0, free_bytes=1, percent=0)
                ],
                "gpus": [gpu],
                "disk_problems": [],
            }
        )
        assert isinstance(resources.last, Vitals)  # type: ignore[attr-defined]
        look(monitor)
        for more in (
            {"disks_hidden": ["/zqhome"]},
            {"disks_hidden": [], "disks_left_out": {"/zqnas": NETWORK_DRIVE}},
            {"disks_left_out": {"/zqusb": REMOVABLE_DRIVE, "/zqstick": REMOVABLE_DRIVE}},
            {"disks_left_out": {}},
        ):
            resources.last = resources.last.model_copy(update=more)  # type: ignore[attr-defined]
            look(monitor)
        for reason, kind in (
            ("does not answer", "no-answer"),
            ("cannot be read: Permission denied zq", "error"),
        ):
            resources.last = resources.last.model_copy(  # type: ignore[attr-defined]
                update={
                    "disk_problems": [
                        DiskProblem(path=f"/zqdisk{i}", kind=kind, reason=reason) for i in (1, 2)
                    ]
                }
            )
            look(monitor)
        monitor.images.error = "zqerror at https://zq.example.org"  # type: ignore[union-attr]
        monitor.claude_problem = "no login in /zqhome/.claude"
        monitor.diagnoser.failed.add(1)
        monkeypatch.setattr(
            monitor,
            "failing_notifiers",
            lambda: [type("F", (), {"notifier": "zqphone"})()],
        )
        monitor.selfwatch.failing = lambda check: True  # type: ignore[method-assign]
        look(monitor)
        monitor.diagnoser.failed.clear()
        monkeypatch.setattr(monitor, "failing_notifiers", lambda: [])
        monkeypatch.setattr(monitor.store, "given_up", lambda: {"zqphone": 2})
        look(monitor)
        units.error = "zqunit: org.freedesktop.DBus.Error.AccessDenied"  # type: ignore[attr-defined]
        monitor.selfwatch.failing = lambda check: False  # type: ignore[method-assign]
        monitor.diagnoser.failed.add(1)
        look(monitor)
    everything = "".join(said)
    assert "zq" not in everything, everything[everything.index("zq") - 200 :][:400]
    for area in ("disks", "dns", "vpn", "gpu", "images", "messages"):
        assert states[area] & {"watching", "failing", "no_access"}, (area, states[area])


def load_words(zq: Path) -> Any:
    path = zq / "zq.yaml"
    path.write_text(
        f"server:\n  state_dir: {zq}\n"
        "detectors:\n  containers:\n    sockets: [http://127.0.0.1:9]\n"
        "  dns:\n    names: [zqname.example.org]\n"
        "  network:\n    vpn_interfaces: [zqwg0]\n"
        f"  resources:\n    disks: [{zq}]\n"
        "probes:\n  - name: zqweb\n    url: https://zqweb.example.org/\n"
        "images:\n  enabled: true\n"
        "notify:\n  - name: zqphone\n    type: ntfy\n    url: https://ntfy.test/zq-topic\n"
        "heartbeat:\n  url: https://hc.test/zq\n"
        "models:\n  default:\n    provider: openai\n    url: http://127.0.0.1:9/v1\n"
        "    model: zqmodel\n"
    )
    return load_config_document(path)[0]


async def test_coverage_over_http_with_and_without_names(system: System) -> None:
    system.write("detectors_typo: 1\n" + NOTIFY)
    async with served(system.config) as live, raw_client() as client:
        with_names = (await client.get(f"{live.url}/api/coverage")).json()
        without = (await client.get(f"{live.url}/api/coverage?names=0")).json()
    assert not with_names["names_left_out"] and without["names_left_out"]
    assert "zqphone" in json.dumps(with_names) and "zqphone" not in json.dumps(without)


# -- the container and the command line ---------------------------------------------------


async def test_in_the_container(system: System, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", str(system.config))
    monkeypatch.setenv("MONAITORING_STATE_DIR", str(system.state))
    async with served(system.config):
        report = await system.alook(image=True, config=None)
    assert report.install == "container" and not system.calls
    assert not found(report, "service")
    assert one(report, "dashboard").level == "ok"
    down = system.look(image=True)
    assert "docker compose logs" in one(down, "dashboard").fix


def test_exit_codes_and_a_log_that_stays_quiet(
    system: System, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    system.write("zqunknown: 1\n")
    real = doctor.look
    monkeypatch.setattr(
        doctor,
        "look",
        lambda host, **k: real(
            system.host(), image=False, find_user=lambda a: None, budget=10, **k
        ),
    )
    system.service(ActiveState="failed")
    with pytest.raises(SystemExit) as ended:
        cli.main(["doctor"])
    assert ended.value.code == 1
    out = capsys.readouterr()
    assert "zq" not in out.out + out.err
    assert logging.getLogger("monaitoring").propagate
    system.service(ActiveState="active")
    with pytest.raises(SystemExit) as ended:
        cli.main(["doctor", "--zq"])
    assert ended.value.code == 2

    def stop(*a: Any, **k: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(doctor, "look", stop)
    with pytest.raises(SystemExit) as ended:
        cli.main(["doctor"])
    assert ended.value.code == 130


def test_the_running_service_never_loads_it() -> None:
    import subprocess

    loads = (
        "import sys, monaitoring.cli, monaitoring.app, monaitoring.demo;"
        "sys.exit('monaitoring.doctor' in sys.modules)"
    )
    assert subprocess.run([sys.executable, "-c", loads], timeout=60).returncode == 0


@pytest.mark.parametrize(
    ("install", "how"),
    [("nixos", ""), ("systemd", " as a systemd service"), ("container", " in the container")],
)
def test_the_first_line(install: str, how: str) -> None:
    report = doctor.Report("1.0", install, "SomeOS", [], False)
    assert doctor.text(report).splitlines()[0] == f"monaitoring 1.0{how} on SomeOS"


def test_public_names_are_looked_up_at_once(
    system: System, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def lookup(name: str, rdtype: str) -> list[str] | None:
        address = "8.8.4.4" if name.startswith("zq-old") else "8.8.8.8"
        return [address] if rdtype == "A" else []

    async def ask(url: str) -> str | None:
        return "8.8.8.8"

    monkeypatch.setattr(doctor.publicname, "make_lookup", lambda servers: lookup)
    monkeypatch.setattr(doctor.publicname, "ask_service", ask)
    system.write("  network:\n    public_names: [zq-old.test, zq-new.test]\n")
    said = [f.text for f in found(system.look(), "public-names")]
    assert said == ["1 of 2 does not point to this home", "1 of 2 points to this home"]
    assert "zq-old.test" in found(system.look(details=True), "public-names")[0].text
