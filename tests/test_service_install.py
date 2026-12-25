"""`monaitoring install-service`: the one command that writes outside of the data folder.

Everything runs against a scratch folder as `/`; systemctl and the like are a list of
recorded calls (`FakeHost`).
"""

from __future__ import annotations

import ast
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from monaitoring import __version__, cli, service_install
from monaitoring.service_install import Account, Host, Result

ROOT = Path(__file__).parent.parent
DATA = ROOT / "src" / "monaitoring" / "data" / "systemd"

PROGRAM = "/usr/local/bin/monaitoring"
TARGET = "/opt/monaitoring/tool/monaitoring/bin/monaitoring"
PYTHON = "/opt/monaitoring/tool/monaitoring/bin/python"
BASE = "/opt/monaitoring/python/cpython-3.14"
PREFIX = "/opt/monaitoring/tool/monaitoring"
PACKAGE = "/opt/monaitoring/tool/monaitoring/lib/monaitoring"

UNIT = "etc/systemd/system/monaitoring.service"
REPORT = "etc/systemd/system/monaitoring-report@.service"
DROPIN = "etc/systemd/system/service.d/10-monaitoring.conf"
MASK = "etc/systemd/system/monaitoring.service.d/10-monaitoring.conf"
REPORT_MASK = "etc/systemd/system/monaitoring-report@.service.d/10-monaitoring.conf"
SYSUSERS = "etc/sysusers.d/monaitoring.conf"
CONFIG = "etc/monaitoring/config.yaml"
HOOK = (REPORT, REPORT_MASK, DROPIN)
MARKER = "run/monaitoring-install-restart"


class FakeHost:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.calls: list[list[str]] = []
        self.owners: dict[str, tuple[int, int]] = {}  # config files given away
        self.user: Account | None = None
        self.enabled = False
        self.active = False
        self.pid = 100
        self.version: str | None = __version__  # what the running service answers
        self.answers = True
        self.fail: str = ""  # a call that starts so fails once
        self.clock = 0.0
        root.chmod(0o755)
        for folder in ("run/systemd/system", "etc", "usr/local/bin", PACKAGE.lstrip("/")):
            (root / folder).mkdir(parents=True, exist_ok=True)
        (root / BASE.lstrip("/")).mkdir(parents=True)
        (root / PREFIX.lstrip("/") / "bin").mkdir(exist_ok=True)
        for name in (TARGET, PYTHON, f"{PACKAGE}/__init__.py"):
            (root / name.lstrip("/")).write_text("x")
            (root / name.lstrip("/")).chmod(0o755)
        (root / PROGRAM.lstrip("/")).symlink_to(TARGET)
        for folder in root.rglob("*"):
            if folder.is_dir() and not folder.is_symlink():
                folder.chmod(0o755)

    def run(self, args: Sequence[str], timeout: float) -> Result:
        assert timeout > 0
        self.calls.append(list(args))
        line = " ".join(args)
        if self.fail and line.startswith(self.fail):
            self.fail = ""
            return Result(1, "", "Failed: the disk is full\nand more\n")
        match args:
            case ["systemd-sysusers", _]:
                self.user = Account(990, 990, frozenset({990, 101}), journal=True)
            case ["systemctl", "is-enabled", _]:
                return Result(0 if self.enabled else 1, "", "")
            case ["systemctl", "is-active", _]:
                return Result(0 if self.active else 3, "", "")
            case ["systemctl", "show", *_]:
                return Result(0, f"{self.pid if self.active else 0}\n", "")
            case ["systemctl", "enable", _]:
                self.enabled = True
            case ["systemctl", "restart", _]:
                self.active = True
                self.pid += 1
                self.version = __version__
            case ["systemctl", "disable", "--now", _]:
                self.enabled = self.active = False
            case ["journalctl", *_]:
                return Result(0, "cannot read the config\npassword=hunter2hunter2\n", "")
        return Result(0, "", "")

    def health(self, base: str) -> dict[str, Any] | None:
        if not (self.answers and self.active):
            return None
        return {"status": "ok", "version": self.version}

    def chown(self, path: Path, uid: int, gid: int) -> None:
        self.owners[path.name[1:].rsplit(".", 2)[0]] = (uid, gid)

    def sleep(self, seconds: float) -> None:
        self.clock += seconds

    def host(self, **changes: Any) -> Host:
        values: dict[str, Any] = {
            "root": self.root,
            "run": self.run,
            "program": PROGRAM,
            "interpreter": PYTHON,
            "folders": (BASE, PREFIX),
            "package": PACKAGE,
            "euid": 0,
            "account": lambda: self.user,
            "chown": self.chown,
            "health": self.health,
            "sleep": self.sleep,
            "monotonic": lambda: self.clock,
        }
        return Host(**{**values, **changes})

    def install(self, *, with_hook: bool = False, uninstall: bool = False, **kw: Any) -> int:
        self.calls.clear()
        options = {"dry_run": False, "yes": True, "with_hook": with_hook, "uninstall": uninstall}
        options.update({k: kw.pop(k) for k in list(kw) if k in options})
        return service_install.command(self.host(**kw), **options)

    def changes(self) -> list[str]:
        """The calls that changed something."""
        ask = ("is-enabled", "is-active", "show", "reset-failed")
        return [" ".join(c) for c in self.calls if not (len(c) > 1 and c[1] in ask)]

    def tree(self) -> dict[str, tuple[int, str]]:
        found = {}
        for path in sorted(self.root.rglob("*")):
            name = str(path.relative_to(self.root))
            if name.startswith(("opt", "usr", "run/systemd")):
                continue
            if path.is_symlink():
                found[name] = (0, f"-> {path.readlink()}")
            elif path.is_file():
                found[name] = (stat.S_IMODE(path.stat().st_mode), path.read_text())
        return found

    def read(self, name: str) -> str:
        return (self.root / name).read_text()

    def write(self, name: str, text: str) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.fixture
def fake(tmp_path: Path) -> FakeHost:
    root = tmp_path / "root"
    root.mkdir()
    return FakeHost(root)


def data(name: str) -> str:
    return (DATA / name).read_text()


def body(text: str) -> str:
    """A written file without its checksum line."""
    first, rest = text.split("\n", 1)
    assert first.startswith("# monaitoring-checksum: "), first
    return rest


def test_a_first_run_writes_every_file_with_its_rights(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    old = os.umask(0o077)  # a careful root: the rights must not depend on it
    try:
        assert fake.install() == 0
    finally:
        os.umask(old)
    tree = fake.tree()
    assert set(tree) == {SYSUSERS, CONFIG, UNIT, MASK}
    assert tree[MASK] == (0, "-> /dev/null")
    assert tree[CONFIG] == (0o640, (ROOT / "examples/monaitoring.yaml").read_text())
    assert fake.owners["config.yaml"] == (0, 990)
    for name, source in ((SYSUSERS, "monaitoring.sysusers.conf"), (UNIT, "monaitoring.service")):
        assert tree[name][0] == 0o644 and body(tree[name][1]) == data(source)
    for folder in ("etc/monaitoring", "etc/systemd/system/monaitoring.service.d"):
        assert stat.S_IMODE((fake.root / folder).stat().st_mode) == 0o755, folder
    assert fake.changes() == [
        "systemd-sysusers /etc/sysusers.d/monaitoring.conf",
        "systemctl daemon-reload",
        "systemctl enable monaitoring.service",
        "systemctl restart monaitoring.service",
    ]
    out = capsys.readouterr().out
    assert "write /etc/systemd/system/monaitoring.service" in out
    *last, questions = out.rstrip().splitlines()[-6:]
    assert questions == f"Or let it ask you the questions: sudo {PROGRAM} init"
    assert "http://127.0.0.1:9130" in last[0] and "#home-network" in last[0]
    assert "sudo cat /var/lib/monaitoring/admin-token" in last[1]
    assert f"sudo {PROGRAM} check-config --send-test /etc/monaitoring/config.yaml" in last[2]
    assert "systemctl restart monaitoring" in last[3] and "/etc/monaitoring/config.yaml" in last[3]
    assert last[4] == f"Check it at any time: sudo {PROGRAM} doctor"


def test_a_second_run_changes_nothing(fake: FakeHost, capsys: pytest.CaptureFixture[str]) -> None:
    assert fake.install(with_hook=True) == 0
    before = fake.tree()
    capsys.readouterr()
    assert fake.install() == 0
    assert "nothing to do" in capsys.readouterr().out
    assert fake.tree() == before and fake.changes() == []


def test_after_an_update_the_service_is_restarted(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.install()
    fake.version = "0.0.1"
    assert fake.install() == 0
    assert fake.changes() == ["systemctl restart monaitoring.service"]
    assert "0.0.1" in capsys.readouterr().out


def test_a_unit_of_an_older_version_is_replaced(fake: FakeHost) -> None:
    fake.install()
    older = "[Service]\nExecStart=/usr/local/bin/monaitoring run\n"
    fake.write(UNIT, service_install.with_checksum(older.encode()).decode())
    assert fake.install() == 0
    assert body(fake.read(UNIT)) == data("monaitoring.service")
    assert fake.changes() == ["systemctl daemon-reload", "systemctl restart monaitoring.service"]


def test_a_changed_unit_stays_and_the_new_one_is_beside_it(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.install()
    mine = fake.read(UNIT) + "Environment=A=1\n"
    fake.write(UNIT, mine)
    capsys.readouterr()
    assert fake.install() == 0
    assert fake.read(UNIT) == mine
    assert body(fake.read(f"{UNIT}.new")) == data("monaitoring.service")
    out = capsys.readouterr().out
    assert "systemctl edit monaitoring" in out and "monaitoring.service.new" in out
    fake.install()  # the same again: nothing new, but it says it again
    assert fake.changes() == []
    assert "systemctl edit monaitoring" in capsys.readouterr().out
    (fake.root / UNIT).unlink()  # "take the new one"
    assert fake.install() == 0
    assert body(fake.read(UNIT)) == data("monaitoring.service")
    assert not (fake.root / f"{UNIT}.new").exists()


def test_a_changed_config_is_never_touched(fake: FakeHost) -> None:
    fake.write(CONFIG, "server:\n  port: 9999\n")
    (fake.root / CONFIG).chmod(0o640)
    assert fake.install() == 0
    assert fake.read(CONFIG) == "server:\n  port: 9999\n"
    assert not (fake.root / f"{CONFIG}.new").exists() and "config.yaml" not in fake.owners


def test_a_config_that_this_version_refuses_stops_the_command_before_any_change(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    """After an update the old version goes on, instead of a restart that cannot work."""
    assert fake.install() == 0
    good = fake.read(CONFIG)
    fake.write(CONFIG, "retention:\n  incident_days: -4\n")
    fake.version = "0.0.1"
    before, pid = fake.tree(), fake.pid
    capsys.readouterr()
    assert fake.install() == 1
    err = capsys.readouterr().err
    assert "retention.incident_days" in err and "line 2" in err
    assert "Nothing was changed" in err and "sudoedit /etc/monaitoring/config.yaml" in err
    assert fake.tree() == before and fake.changes() == [] and fake.pid == pid
    assert fake.install(uninstall=True, dry_run=True) == 0  # a removal does not need it
    fake.write(CONFIG, good)
    assert fake.install() == 0 and fake.pid == pid + 1


def test_a_dry_run_of_a_user_who_cannot_read_the_config(fake: FakeHost) -> None:
    fake.write(CONFIG, "no: [yaml\n")
    assert fake.install(dry_run=True) == 1
    if os.geteuid() != 0:
        (fake.root / CONFIG).chmod(0)
        assert fake.install(dry_run=True, euid=1000) == 0


def test_a_config_the_service_cannot_read_is_named(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.write(CONFIG, "{}\n")
    (fake.root / CONFIG).chmod(0o600)
    fake.install()
    capsys.readouterr()
    fake.install()
    assert "sudo chmod 0640" in capsys.readouterr().out


def by_hand(fake: FakeHost, *, hook: bool = True) -> None:
    """What the docs of the version before this command said to type."""
    fake.write(SYSUSERS, data("monaitoring.sysusers.conf"))
    fake.user = Account(990, 990, frozenset({990, 101}), journal=True)
    fake.write(CONFIG, (ROOT / "examples/monaitoring.yaml").read_text())
    (fake.root / CONFIG).chmod(0o640)
    fake.write(UNIT, data("monaitoring.service"))
    masks = [MASK]
    if hook:
        fake.write(REPORT, data("monaitoring-report@.service"))
        fake.write(DROPIN, data("service.d/10-monaitoring.conf"))
        masks.append(REPORT_MASK)
    for mask in masks:
        (fake.root / mask).parent.mkdir(parents=True, exist_ok=True)
        (fake.root / mask).symlink_to("/dev/null")
    fake.enabled = fake.active = True


def test_an_install_by_hand_is_taken_over(fake: FakeHost) -> None:
    by_hand(fake)
    assert fake.install() == 0
    for name in (UNIT, REPORT, DROPIN, SYSUSERS):
        body(fake.read(name))  # has its line now
        assert not (fake.root / f"{name}.new").exists()
    fake.install()
    assert fake.changes() == []


def test_an_install_by_hand_can_be_removed(fake: FakeHost) -> None:
    by_hand(fake)
    assert fake.install(uninstall=True) == 0
    assert set(fake.tree()) == {CONFIG}


def test_a_hand_install_is_ours_from_another_path_too(fake: FakeHost) -> None:
    by_hand(fake)
    program = "/opt/monaitoring/bin/monaitoring"
    (fake.root / "opt/monaitoring/bin").mkdir(mode=0o755)
    (fake.root / program.lstrip("/")).symlink_to(TARGET)
    assert fake.install(program=program) == 0
    assert f"ExecStart={program} " in fake.read(UNIT)
    assert not (fake.root / f"{UNIT}.new").exists()


def test_the_hook_can_come_later_and_stays(fake: FakeHost) -> None:
    fake.install()
    assert fake.install(with_hook=True) == 0
    assert fake.tree()[REPORT_MASK] == (0, "-> /dev/null")
    assert body(fake.read(DROPIN)) == data("service.d/10-monaitoring.conf")
    assert body(fake.read(REPORT)) == data("monaitoring-report@.service")
    assert fake.changes() == ["systemctl daemon-reload", "systemctl restart monaitoring.service"]
    older = service_install.with_checksum(b"[Unit]\n# old\n").decode()
    fake.write(REPORT, older)
    assert fake.install() == 0  # without --with-hook it stays, and is updated
    assert body(fake.read(REPORT)) == data("monaitoring-report@.service")


def test_the_dropin_for_all_services_comes_after_the_masks(
    fake: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    order: list[str] = []
    real_put, real_link = service_install._put, os.symlink

    def put(host: Host, path: str, content: bytes, *a: Any, **kw: Any) -> None:
        order.append(path.lstrip("/"))
        real_put(host, path, content, *a, **kw)

    def link(source: Any, target: Any, **kw: Any) -> None:
        order.append(str(Path(target).relative_to(fake.root)))
        real_link(source, target, **kw)

    monkeypatch.setattr(service_install, "_put", put)
    monkeypatch.setattr(os, "symlink", link)
    fake.install(with_hook=True)
    assert order == [SYSUSERS, CONFIG, MARKER, UNIT, MASK, REPORT, REPORT_MASK, DROPIN]


@pytest.mark.parametrize("target", ["/dev/null", "/nowhere"])
def test_no_dropin_for_all_services_without_a_report_unit(
    fake: FakeHost, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    (fake.root / REPORT).parent.mkdir(parents=True)
    (fake.root / REPORT).symlink_to(target)
    assert fake.install(with_hook=True) == 0
    assert DROPIN not in fake.tree()
    assert "remove the link and run this command again with --with-hook" in capsys.readouterr().out
    (fake.root / REPORT).unlink()
    assert fake.install(with_hook=True) == 0
    assert {DROPIN, REPORT} <= set(fake.tree())


def test_no_dropin_for_all_services_without_its_masks(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.write(MASK, "[Unit]\nOnFailure=mine.service\n")  # a file of the user's under that name
    assert fake.install(with_hook=True) == 0
    assert not (fake.root / DROPIN).exists()
    assert "10-monaitoring.conf" in capsys.readouterr().out


def test_a_dry_run_changes_nothing(fake: FakeHost, capsys: pytest.CaptureFixture[str]) -> None:
    before = fake.tree()
    assert fake.install(dry_run=True, yes=False, euid=1000, with_hook=True) == 0
    assert fake.tree() == before and fake.changes() == []
    out = capsys.readouterr().out
    for text in (CONFIG, UNIT, DROPIN, "start monaitoring", "daemon-reload"):
        assert text in out


@pytest.mark.parametrize(
    "broken",
    [
        "systemd-sysusers",
        "systemctl daemon-reload",
        "systemctl enable",
        "systemctl restart",
    ],
)
def test_a_second_run_completes_what_a_failed_one_began(
    fake: FakeHost, broken: str, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.fail = broken
    assert fake.install(with_hook=True) == 1
    err = capsys.readouterr().err
    assert "Failed: the disk is full" in err and "and more" not in err
    assert fake.install(with_hook=True) == 0
    assert fake.active and fake.enabled and fake.user
    assert set(fake.tree()) == {SYSUSERS, CONFIG, UNIT, MASK, *HOOK}
    fake.install()
    assert fake.changes() == []


def test_a_restart_that_was_missed_is_done_by_the_next_run(fake: FakeHost) -> None:
    fake.install()
    fake.fail = "systemctl restart"
    assert fake.install(with_hook=True) == 1
    assert fake.install() == 0
    assert "systemctl restart monaitoring.service" in fake.changes()
    assert not (fake.root / MARKER).exists()


def test_a_service_on_another_python_is_restarted(fake: FakeHost) -> None:
    fake.install()
    proc = fake.root / "proc" / str(fake.pid)
    proc.mkdir(parents=True)
    (proc / "exe").symlink_to("/opt/monaitoring/python/cpython-3.14.1/bin/python3.14 (deleted)")
    assert fake.install() == 0
    assert fake.changes() == ["systemctl restart monaitoring.service"]


def test_no_answer_prints_the_log_and_leaves_everything(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.answers = False
    assert fake.install() == 1
    assert 60 <= fake.clock < 70
    err = capsys.readouterr().err
    assert "cannot read the config" in err and "hunter2hunter2" not in err
    assert "systemctl restart monaitoring" in err
    assert (fake.root / UNIT).exists()
    assert ["journalctl", "-u", "monaitoring", "-n", "20", "--no-pager"] in fake.calls


def test_an_answer_of_somebody_else_is_not_enough(fake: FakeHost) -> None:
    """The port is taken by another monaitoring, and the service fails over and over."""
    fake.install()
    seen = iter(range(1000, 100000))

    def health(base: str) -> dict[str, Any]:
        fake.pid = next(seen)  # a new process every time
        return {"status": "ok", "version": __version__}

    assert fake.install(health=health) == 1


def test_the_answer_is_asked_at_the_address_of_the_config(fake: FakeHost) -> None:
    fake.write(CONFIG, "server:\n  listen: 127.0.0.2\n  port: 8000\n")
    (fake.root / CONFIG).chmod(0o640)
    asked: list[str] = []

    def health(base: str) -> dict[str, Any] | None:
        asked.append(base)
        return fake.health(base)

    assert fake.install(health=health) == 0
    assert set(asked) == {"http://127.0.0.2:8000"}


def test_another_path_of_the_program_is_in_the_units(fake: FakeHost) -> None:
    program = "/opt/monaitoring/bin/monaitoring"
    (fake.root / "opt/monaitoring/bin").mkdir(mode=0o755)
    (fake.root / program.lstrip("/")).symlink_to(TARGET)
    assert fake.install(with_hook=True, program=program) == 0
    for name in (UNIT, REPORT):
        assert f"ExecStart={program} " in fake.read(name)
        assert PROGRAM + " " not in fake.read(name).split("ExecStart=")[1]


@pytest.mark.parametrize(
    "closed", ["opt/monaitoring/tool", "opt/monaitoring/python", PACKAGE.lstrip("/"), "usr/local"]
)
def test_a_program_the_service_cannot_reach_is_refused(
    fake: FakeHost, closed: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (fake.root / closed).chmod(0o700)
    before = fake.tree()
    try:
        assert fake.install() == 1
    finally:
        (fake.root / closed).chmod(0o755)
    err = capsys.readouterr().err
    assert f"/{closed}," in err and "uv tool install" in err
    assert fake.tree() == before and fake.calls == []


def test_a_program_below_a_closed_home_folder_is_refused(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    home = fake.root / "home/ann/.local/bin"
    home.mkdir(parents=True)
    (fake.root / "home/ann").chmod(0o700)
    (home / "monaitoring").write_text("x")
    assert fake.install(program="/home/ann/.local/bin/monaitoring") == 1
    assert "/home/ann," in capsys.readouterr().err


@pytest.mark.parametrize("folder", ["tmp", "var/tmp"])
def test_a_program_in_a_temporary_folder_is_refused(
    fake: FakeHost, folder: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (fake.root / folder).mkdir(parents=True)
    for above in (fake.root / folder, (fake.root / folder).parent):
        above.chmod(0o755)
    (fake.root / folder / "monaitoring").write_text("x")
    (fake.root / folder / "monaitoring").chmod(0o755)
    assert fake.install(program=f"/{folder}/monaitoring") == 1
    assert "temporary" in capsys.readouterr().err


def test_no_root(fake: FakeHost, capsys: pytest.CaptureFixture[str]) -> None:
    assert fake.install(euid=1000, with_hook=True) == 1
    assert f"sudo {PROGRAM} install-service --with-hook" in capsys.readouterr().err
    assert fake.calls == []


@pytest.mark.parametrize("sign", ["etc/NIXOS", "etc/os-release"])
@pytest.mark.parametrize("uninstall", [False, True])
def test_no_systemd_and_nixos(
    fake: FakeHost, uninstall: bool, sign: str, capsys: pytest.CaptureFixture[str]
) -> None:
    (fake.root / "run/systemd/system").rmdir()
    assert fake.install(uninstall=uninstall) == 1
    assert "container" in capsys.readouterr().err
    fake.write(sign, "NAME=NixOS\nID=nixos\n")
    assert fake.install(uninstall=uninstall) == 1
    assert "#install-nixos" in capsys.readouterr().err
    assert fake.calls == []


@pytest.mark.parametrize("uninstall", [False, True])
def test_no_terminal_and_no_yes(
    fake: FakeHost,
    uninstall: bool,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if uninstall:
        fake.install()
    before = fake.tree()
    monkeypatch.setattr(sys, "stdin", None)
    assert fake.install(yes=False, uninstall=uninstall) == 1
    assert "--yes" in capsys.readouterr().err
    assert fake.tree() == before and fake.changes() == []


@pytest.mark.parametrize(("typed", "done"), [("y\n", True), ("YES\n", True), ("\n", False)])
def test_the_question(
    fake: FakeHost, typed: str, done: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Terminal:
        def isatty(self) -> bool:
            return True

        def readline(self) -> str:
            return typed

    monkeypatch.setattr(sys, "stdin", Terminal())
    assert fake.install(yes=False) == (0 if done else 1)
    assert (fake.root / UNIT).exists() == done


def test_uninstall_leaves_config_data_and_user(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.install(with_hook=True)
    fake.write("var/lib/monaitoring/monaitoring.db", "x")
    capsys.readouterr()
    assert fake.install(uninstall=True) == 0
    assert set(fake.tree()) == {CONFIG, "var/lib/monaitoring/monaitoring.db"}
    assert fake.changes() == [
        "systemctl disable --now monaitoring.service",
        "systemctl daemon-reload",
    ]
    assert fake.user and not fake.active
    out = capsys.readouterr().out
    for text in (
        "sudo rm -rf /etc/monaitoring /var/lib/monaitoring",
        "sudo userdel monaitoring",
        "uv tool uninstall monaitoring",
    ):
        assert text in out
    assert fake.install(uninstall=True) == 0
    assert "nothing to do" in capsys.readouterr().out and fake.changes() == []


def test_uninstall_keeps_changed_files_but_never_the_dropin_for_all(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.install(with_hook=True)
    for name in (UNIT, REPORT, DROPIN):
        fake.write(name, fake.read(name) + "# mine\n")
    fake.write("etc/systemd/system/monaitoring.service.d/override.conf", "[Service]\n")
    mine = fake.read(DROPIN)
    capsys.readouterr()
    assert fake.install(uninstall=True) == 0
    assert not (fake.root / DROPIN).exists()
    assert fake.read(f"{DROPIN}.old") == mine  # kept, and systemd does not read it
    assert fake.read(UNIT).endswith("# mine\n") and fake.read(REPORT).endswith("# mine\n")
    assert (fake.root / "etc/systemd/system/monaitoring.service.d/override.conf").exists()
    out = capsys.readouterr().out
    for name in (UNIT, REPORT, f"{DROPIN}.old"):
        assert name in out


def test_a_second_uninstall_has_nothing_to_do_even_when_a_changed_unit_stays(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    assert fake.install() == 0
    fake.write(UNIT, fake.read(UNIT) + "# mine\n")
    assert fake.install(uninstall=True) == 0
    assert fake.read(UNIT).endswith("# mine\n") and not fake.active
    capsys.readouterr()
    assert fake.install(uninstall=True) == 0
    out = capsys.readouterr().out
    assert "nothing to do" in out and f"sudo rm /{UNIT}" in out and fake.changes() == []


@pytest.mark.parametrize("broken", ["systemctl disable", "systemctl daemon-reload"])
def test_uninstall_after_a_failed_uninstall(fake: FakeHost, broken: str) -> None:
    fake.install(with_hook=True)
    fake.fail = broken
    assert fake.install(uninstall=True) == 1
    assert fake.install(uninstall=True) == 0
    assert set(fake.tree()) == {CONFIG}
    if broken == "systemctl daemon-reload":
        assert fake.changes() == ["systemctl daemon-reload"]


@pytest.mark.parametrize("broken", ["systemd-sysusers", "systemctl enable", "systemctl restart"])
def test_uninstall_after_a_failed_install(fake: FakeHost, broken: str) -> None:
    fake.fail = broken
    assert fake.install(with_hook=True) == 1
    assert fake.install(uninstall=True) == 0
    assert set(fake.tree()) <= {CONFIG}


def test_programs_come_from_fixed_folders_with_a_time_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "systemctl").write_text("#!/bin/sh\necho planted\n")
    (tmp_path / "systemctl").chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(service_install, "PROGRAM_FOLDERS", ("/nowhere",))
    with pytest.raises(service_install.InstallError, match="no systemctl"):
        service_install.run_program(["systemctl", "daemon-reload"], 5)
    monkeypatch.setattr(service_install, "PROGRAM_FOLDERS", (str(tmp_path),))
    assert service_install.run_program(["systemctl"], 5).out == "planted\n"
    # Python and not `sleep`: NixOS has no /bin/sleep.
    (tmp_path / "systemctl").write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n")
    with pytest.raises(service_install.InstallError, match="did not end"):
        service_install.run_program(["systemctl"], 0.2)


def test_the_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def command(host: Host, **kw: Any) -> int:
        seen.update(kw, program=host.program)
        return 0

    monkeypatch.setattr(service_install, "command", command)
    monkeypatch.setattr(sys, "argv", ["bin/monaitoring"])
    with pytest.raises(SystemExit) as done:
        cli.main(["install-service", "--with-hook", "--dry-run", "--yes"])
    assert done.value.code == 0
    assert seen == {
        "with_hook": True,
        "dry_run": True,
        "yes": True,
        "uninstall": False,
        "program": os.path.abspath("bin/monaitoring"),
    }
    with pytest.raises(SystemExit) as done:
        cli.main(["install-service", "--with-hook", "--uninstall"])
    assert done.value.code == 2


def test_the_commands_of_the_refusal_are_those_of_the_docs() -> None:
    docs = (ROOT / "website/docs/index.html").read_text()
    block = docs.split('<pre id="install-monaitoring" data-lang="sh">')[1].split("</pre>")[0]
    assert service_install.INSTALL_COMMANDS == block


def test_the_admin_key_of_another_state_folder_is_named(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.write(CONFIG, "server:\n  state_dir: /srv/mon\n")
    (fake.root / CONFIG).chmod(0o640)
    fake.install()
    assert "sudo cat /srv/mon/admin-token" in capsys.readouterr().out


def test_nothing_of_the_service_reaches_the_installer() -> None:
    """The service stays read-only: only the command line of a person leads here."""
    importers = []
    package = ROOT / "src" / "monaitoring"
    for path in package.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom | ast.Import):
                names = [a.name for a in node.names]
                names.append(getattr(node, "module", None) or "")
                if any("service_install" in n for n in names):
                    importers.append(path.name)
    # doctor only reads with it; setup_guide is `init`, a command of a person too.
    assert sorted(set(importers)) == ["cli.py", "doctor.py", "setup_guide.py"]
    # ... and there not at the top, so `run` does not load it either.
    modules = "('service_install', 'doctor', 'setup_guide')"
    loads = (
        "import sys, monaitoring.cli, monaitoring.app, monaitoring.listener, monaitoring.demo;"
        "sys.exit(any(f'monaitoring.{n}' in sys.modules for n in " + modules + "))"
    )
    assert subprocess.run([sys.executable, "-c", loads], timeout=60).returncode == 0


def test_systemd_accepts_the_written_units(fake: FakeHost, tmp_path: Path) -> None:
    analyze = shutil.which("systemd-analyze")
    if analyze is None:
        pytest.skip("no systemd-analyze")
    program = tmp_path / "monaitoring"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    fake.install(with_hook=True)
    units = []
    for name in (UNIT, REPORT):
        text = fake.read(name).replace(f"ExecStart={PROGRAM}", f"ExecStart={program}")
        units.append(tmp_path / Path(name).name)
        units[-1].write_text(text)
    units[1] = units[1].rename(tmp_path / "monaitoring-report@a.service")
    done = subprocess.run(
        [analyze, "verify", "--man=no", *map(str, units)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if done.returncode and "monaitoring" not in done.stderr:
        pytest.skip(f"systemd-analyze cannot run here: {done.stderr[:200]}")
    assert done.returncode == 0, done.stderr
    assert "checksum" not in done.stderr


def test_uninstall_never_writes_over_a_dropin_kept_before(fake: FakeHost) -> None:
    fake.write(f"{DROPIN}.old", "kept before\n")
    fake.install(with_hook=True)
    fake.write(DROPIN, fake.read(DROPIN) + "# mine\n")
    assert fake.install(uninstall=True) == 0
    assert fake.read(f"{DROPIN}.old") == "kept before\n"
    assert fake.read(f"{DROPIN}.old.1").endswith("# mine\n")


def test_uninstall_moves_a_linked_dropin_that_reports_to_monaitoring(fake: FakeHost) -> None:
    fake.install(with_hook=True)
    fake.write("etc/mine.conf", data("service.d/10-monaitoring.conf") + "# mine\n")
    (fake.root / DROPIN).unlink()
    (fake.root / DROPIN).symlink_to("../../../mine.conf")
    assert fake.install(uninstall=True) == 0
    assert not os.path.lexists(fake.root / DROPIN)
    assert (fake.root / f"{DROPIN}.old").is_symlink()


def test_a_file_of_an_older_version_is_not_called_changed_by_you(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.write(REPORT, "[Service]\nLoadCredential=old\n")
    fake.write(SYSUSERS, "u monaitoring - -\n")
    fake.install(with_hook=True)
    notes = [n for n in capsys.readouterr().out.splitlines() if n.startswith("note: ")]
    report = next(n for n in notes if "report@.service" in n)
    assert "older version" in report
    # `systemctl edit monaitoring` is about the service, not about this file.
    assert not any("systemctl edit" in n for n in notes)


def test_the_admin_key_file_of_the_config_is_named(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.write(CONFIG, "auth:\n  admin_token_file: /etc/monaitoring/admin\n")
    (fake.root / CONFIG).chmod(0o640)
    fake.install()
    assert "Admin key: sudo cat /etc/monaitoring/admin\n" in capsys.readouterr().out


def test_a_hand_install_is_not_called_a_new_version(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    by_hand(fake)
    fake.install(dry_run=True)
    out = capsys.readouterr().out
    assert f"write /{UNIT} (in place of the one that is there)" in out
    assert "new version" not in out


def test_a_masked_unit_is_not_started_and_the_note_of_a_restart_goes(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    (fake.root / UNIT).parent.mkdir(parents=True)
    (fake.root / UNIT).symlink_to("/dev/null")
    assert fake.install() == 0
    assert not any("restart" in c or "enable" in c for c in fake.changes())
    assert not (fake.root / MARKER).exists()
    assert "note that" not in capsys.readouterr().out
    fake.install()
    assert fake.changes() == []


def test_a_failed_step_says_what_to_do(fake: FakeHost, capsys: pytest.CaptureFixture[str]) -> None:
    fake.fail = "systemd-sysusers"
    fake.install()
    assert "run the same command again" in capsys.readouterr().err


def test_a_degraded_answer_without_a_reason_says_where_to_look(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    """With `auth.read: login` the health answer names no services."""
    fake.install()

    def health(base: str) -> dict[str, Any]:
        return {"status": "degraded", "version": __version__}

    fake.install(health=health)
    assert "something is wrong: log in to the dashboard to see why" in capsys.readouterr().out


def test_a_config_of_init_replaces_the_example_and_restarts(fake: FakeHost) -> None:
    assert fake.install() == 0
    host = fake.host()
    secret_path = "/etc/monaitoring/ntfy-url"
    plan = service_install.plan_install(
        host, with_hook=False, config=b"notify: []\n", files=[(secret_path, b"x\n")]
    )
    fake.calls.clear()
    service_install.apply(host, plan)
    assert (fake.root / CONFIG).read_bytes() == b"notify: []\n"
    assert stat.S_IMODE((fake.root / secret_path.lstrip("/")).stat().st_mode) == 0o640
    assert "systemctl restart monaitoring.service" in fake.changes()
    assert any("your new config" in step.text for step in plan.steps)


def test_a_config_of_init_never_replaces_another_one(fake: FakeHost) -> None:
    assert fake.install() == 0
    (fake.root / CONFIG).write_text("notify: []  # mine\n")
    plan = service_install.plan_install(fake.host(), with_hook=False, config=b"notify: []\n")
    with pytest.raises(service_install.InstallError, match="it was not changed"):
        service_install.apply(fake.host(), plan)
    assert "mine" in (fake.root / CONFIG).read_text()


def test_the_example_config_leads_to_init(
    fake: FakeHost, capsys: pytest.CaptureFixture[str]
) -> None:
    assert fake.install() == 0
    assert f"sudo {PROGRAM} init" in capsys.readouterr().out
    (fake.root / CONFIG).write_text("notify: []\n")
    assert fake.install() == 0
    assert f"{PROGRAM} init" not in capsys.readouterr().out
