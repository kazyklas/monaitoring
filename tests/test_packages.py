"""The .deb and .rpm (packaging/linux/): what their scripts do, and what the program says when
it came as one of them. The packages themselves are installed by
`.github/scripts/systemd-install.sh`, which needs containers with systemd.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from .test_service_install import PACKAGE, UNIT, FakeHost
from .test_service_install import fake as fake  # the fixture

ROOT = Path(__file__).parent.parent
SCRIPTS = ROOT / "packaging" / "linux"


def as_package(fake: FakeHost, kind: str) -> None:
    fake.write(f"{PACKAGE.lstrip('/')}/installed-by", f"{kind}\n")
    program = fake.root / "usr/bin/monaitoring"
    program.parent.mkdir(mode=0o755, exist_ok=True)
    program.write_text("x")
    program.chmod(0o755)


def test_a_packaged_copy_writes_its_one_path_into_the_units(fake: FakeHost) -> None:
    as_package(fake, "deb")
    # However it was typed: on a merged /usr, sudo may find it below /usr/sbin.
    assert fake.install(with_hook=True, program="/usr/sbin/monaitoring") == 0
    for name in (UNIT, "etc/systemd/system/monaitoring-report@.service"):
        assert "ExecStart=/usr/bin/monaitoring " in fake.read(name)


@pytest.mark.parametrize(("kind", "tool"), [("deb", "apt"), ("rpm", "dnf")])
def test_a_packaged_copy_names_its_tool_and_never_uv(
    fake: FakeHost,
    kind: str,
    tool: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    as_package(fake, kind)
    (fake.root / PACKAGE.lstrip("/")).chmod(0o700)
    assert fake.install() == 1
    (fake.root / PACKAGE.lstrip("/")).chmod(0o755)
    refused = capsys.readouterr().err
    assert f"sudo {tool} install ./monaitoring" in refused and "uv " not in refused
    assert fake.install() == 0
    assert fake.install(uninstall=True) == 0
    out = capsys.readouterr().out
    assert f"sudo {tool} remove monaitoring" in out and "uv " not in out
    # The removal of the package runs the same command, and must not tell to remove it.
    monkeypatch.setenv("MONAITORING_PACKAGE_SCRIPT", "1")
    assert fake.install(uninstall=True) == 0
    assert "remove monaitoring" not in capsys.readouterr().out


class Script:
    """A script of the package, with its folders moved below `root`, and programs that only
    write down how they were called."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.log = root / "calls"
        self.exit: dict[str, int] = {}  # "systemctl is-enabled" -> 1
        (root / "run/systemd/system").mkdir(parents=True)
        (root / "bin").mkdir()

    def write(self, name: str, text: str) -> Path:
        path = self.root / name.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def unit(self, program: str = "/usr/bin/monaitoring") -> None:
        program = f"{self.root}{program}"
        self.write("etc/systemd/system/monaitoring.service", f"ExecStart={program} run\n")

    def run(self, name: str, *args: str) -> str:
        self.log.write_text("")
        for tool in ("systemctl", "userdel", "getent", "usr/bin/monaitoring"):
            short = tool.rsplit("/", 1)[-1]
            cases = "".join(
                f'  "{key.partition(" ")[2]}"*) exit {code} ;;\n'
                for key, code in self.exit.items()
                if key.startswith(f"{short} ")
            )
            path = self.write(
                tool if "/" in tool else f"bin/{tool}",
                f'#!/bin/sh\necho "{short} $*" >>{self.log}\ncase "$*" in\n{cases}  *) ;;\nesac\n',
            )
            path.chmod(0o755)
        text = (SCRIPTS / name).read_text()
        folders = r"(?<![\w.}])/(etc|run|var/lib|usr/bin|usr/local)/"
        text = re.sub(folders, rf"{self.root}/\1/", text)
        done = subprocess.run(
            ["sh", "-c", text, name, *args],
            env={"PATH": f"{self.root}/bin:{os.environ['PATH']}"},
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert done.returncode == 0, done.stderr  # never a broken apt or dnf
        return done.stdout

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines()


@pytest.fixture
def script(tmp_path: Path) -> Script:
    if sys.platform != "linux":
        pytest.skip("the scripts of a Linux package")
    return Script(tmp_path)


def test_an_install_without_a_service_only_says_the_next_step(script: Script) -> None:
    assert "Next step: sudo monaitoring init\n" in script.run("postinstall.sh", "configure", "")
    script.write("etc/monaitoring/config.yaml", "")
    assert "Next step: sudo monaitoring install-service\n" in script.run("postinstall.sh", "1")
    assert script.calls() == []
    # A copy that was installed with uv is found first by the shell; its service is left alone.
    script.write("usr/local/bin/monaitoring", "")
    script.unit("/usr/local/bin/monaitoring")
    said = script.run("postinstall.sh", "configure", "0.1.0-1")
    assert f"sudo {script.root}/usr/bin/monaitoring install-service" in said
    assert script.calls() == []


def test_an_update_renews_the_service_of_the_package(script: Script) -> None:
    script.unit()
    script.run("postinstall.sh", "configure", "0.1.0-1")
    assert "monaitoring install-service --yes" in script.calls()
    # The new version refuses the config, say: the package stays installed (exit 0).
    script.exit["monaitoring install-service"] = 1
    assert "then run: sudo monaitoring install-service" in script.run("postinstall.sh", "1")


def test_an_update_does_not_switch_on_what_was_switched_off(script: Script) -> None:
    script.unit()
    script.exit["systemctl is-enabled"] = 1
    assert "is not enabled" in script.run("postinstall.sh", "1")
    assert script.calls()[-1] == "systemctl try-restart monaitoring.service"


def test_only_a_removal_removes_the_service_of_the_package(script: Script) -> None:
    script.unit()
    for update in ("upgrade", "1"):
        script.run("preremove.sh", update)
        assert script.calls() == []
    script.run("preremove.sh", "remove")
    assert script.calls() == ["monaitoring install-service --uninstall --yes"]
    script.unit("/usr/local/bin/monaitoring")
    script.run("preremove.sh", "0")
    assert script.calls() == []


def test_purge_removes_what_the_docs_remove_unless_another_copy_uses_it(script: Script) -> None:
    docs = (ROOT / "website/docs/systemd/index.html").read_text()
    block = docs.split('<pre id="install-remove-data" data-lang="sh">')[1].split("</pre>")[0]
    assert block.split("\n") == [
        "sudo rm -rf /etc/monaitoring /var/lib/monaitoring",
        "sudo userdel monaitoring",
    ]
    data = script.write("var/lib/monaitoring/monaitoring.db", "x")
    config = script.write("etc/monaitoring/config.yaml", "x")
    other = script.write("usr/local/bin/monaitoring", "")
    for args, there in ((("remove",), True), (("purge",), True)):
        script.run("postremove-deb.sh", *args)
        assert data.exists() is there and config.exists() is there
    other.unlink()
    script.run("postremove-deb.sh", "purge")
    assert not data.parent.exists() and not config.parent.exists()
    assert "userdel monaitoring" in script.calls()
