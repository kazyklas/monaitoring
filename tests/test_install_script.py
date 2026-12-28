"""packaging/linux/install.sh, the one command that installs the .deb or .rpm: the real script
run by `sh`, with a PATH that holds made-up programs (curl, dpkg, apt-get, rpm, dnf, id) and a
few harmless real ones. The real package managers are tried by
`.github/scripts/systemd-install.sh`.
"""

from __future__ import annotations

import hashlib
import os
import re
import select
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from monaitoring.service_install import DOCS

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "packaging" / "linux" / "install.sh"
REAL = ("sh", "cat", "cp", "chmod", "grep", "sha256sum")
DEBIAN = 'ID=raspbian\nID_LIKE=debian\nVERSION_ID="12"\n'
FEDORA = "ID=almalinux\nID_LIKE='rhel centos fedora'\n"

# Each program writes down how it was called. A "package" is a file that holds its version,
# and `installed` holds the version that is installed.
FAKES = {
    "id": "echo ${FAKE_UID:-0}",
    "sleep": ":",
    # The real one, with the real PATH: the stand-in for `rm` that coding agents have needs it.
    "rm": 'PATH=$REAL_PATH; exec rm "$@"',
    "mktemp": 'made=$("$REAL_MKTEMP" "$@") && echo "$made" && echo "$made" >>$BOX/tmp',
    "dpkg": """case $1 in
--print-architecture) echo ${FAKE_ARCH:-arm64} ;;
--compare-versions) case $3 in eq) [ "$2" = "$4" ] ;; gt) [ "$2" \\> "$4" ] ;; esac ;;
esac""",
    "dpkg-query": '[ -f $BOX/installed ] && echo "installed $(cat $BOX/installed)"',
    "dpkg-deb": 'cat "$2"',
    "apt-get": 'for f; do :; done; cp "$f" $BOX/installed',
    "dnf": 'for f; do :; done; cp "$f" $BOX/installed',
    "rpm": """case "$1 $2" in
"--eval %{_arch}") echo x86_64 ;;
"--eval "*) v=${2#*vercmp(\\'}; a=${v%%\\'*}; b=${v#*, \\'}; b=${b%%\\'*}
  if [ "$a" = "$b" ]; then echo 0; elif [ "$a" \\> "$b" ]; then echo 1; else echo -1; fi ;;
"-qp "*) cat "$4" ;;
"-q "*) [ -f $BOX/installed ] && cat $BOX/installed ;;
esac""",
    # Serves the folder `release`: 404 for what is not there.
    "curl": """while [ $# -gt 1 ]; do [ "$1" != -o ] || out=$2; shift; done
[ -z "${CURL_EXIT:-}" ] || { printf 000; exit $CURL_EXIT; }
if cp "$BOX/release/${1##*/}" "$out" 2>/dev/null; then printf 200; else printf 404; fi""",
}


class Box:
    """A made-up computer, and the folder `release` that the made-up curl serves."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.root = path / "root"
        self.log = path / "calls"
        self.env = {
            "PATH": str(path / "bin"),
            "BOX": str(path),
            "MONAITORING_TEST_ROOT": str(self.root),
            "REAL_MKTEMP": str(shutil.which("mktemp")),
            "REAL_PATH": os.environ["PATH"],
        }
        (path / "bin").mkdir()
        for name in REAL:
            (path / "bin" / name).symlink_to(str(shutil.which(name)))
        for name, body in FAKES.items():
            self.program(f"bin/{name}", f'echo "{name} $*" >>$BOX/calls\n{body}')
        self.write("root/etc/os-release", DEBIAN)
        (self.root / "run/systemd/system").mkdir(parents=True)
        self.program("root/usr/bin/monaitoring", 'read -r typed; echo "$* $typed" >>$BOX/asked\n')
        self.release("0.2.0")

    def write(self, name: str, text: str) -> Path:
        path = self.path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def program(self, name: str, body: str) -> None:
        self.write(name, f"#!/bin/sh\n{body}\n").chmod(0o755)

    def release(self, version: str) -> None:
        sums = ""
        for name in ("monaitoring_arm64.deb", "monaitoring.x86_64.rpm"):
            package = self.write(f"release/{name}", f"{version}-1\n")
            sums += f"{hashlib.sha256(package.read_bytes()).hexdigest()}  {name}\n"
        self.write("release/SHA256SUMS", sums)

    def run(self, *args: str, script: str = "") -> subprocess.CompletedProcess[str]:
        """As in `curl ... | sudo sh`, in a session without a terminal."""
        self.log.write_text("")
        done = subprocess.run(
            ["sh", "-s", "--", *args],
            input=script or SCRIPT.read_text(),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            start_new_session=True,
        )
        left = self.path / "tmp"
        for folder in left.read_text().split() if left.exists() else []:
            assert not Path(folder).exists(), "the temporary folder was left"
        return done

    def calls(self, program: str) -> list[str]:
        return [c for c in self.log.read_text().splitlines() if c.split()[0] == program]

    def installed(self) -> str | None:
        path = self.path / "installed"
        return path.read_text().strip() if path.exists() else None


@pytest.fixture
def box(tmp_path: Path) -> Box:
    if sys.platform != "linux" or not all(map(shutil.which, (*REAL, "rm", "mktemp"))):
        pytest.skip("a script for Linux, and it needs the usual small programs")
    return Box(tmp_path)


def test_a_first_install_downloads_compares_and_installs(box: Box) -> None:
    done = box.run()
    assert done.returncode == 0, done.stderr
    assert box.installed() == "0.2.0-1"
    # It waits for another apt: a new computer often updates itself in the first minutes.
    options = "--no-remove -o DPkg::Lock::Timeout=120"
    assert re.fullmatch(rf"apt-get install -y {options} \S+_arm64\.deb", box.calls("apt-get")[0])
    for call in box.calls("curl"):
        assert "--proto =https --proto-redir =https" in call
        assert "/releases/latest/download/" in call
    # There is no terminal here, so the next step is only named.
    assert done.stdout.endswith("To set it up, run: sudo monaitoring init\n")
    assert not (box.path / "asked").exists()


def test_fedora_and_rhel_take_the_rpm_from_a_folder(box: Box) -> None:
    box.write("root/etc/os-release", FEDORA)
    done = box.run("--from", str(box.path / "release"))
    assert done.returncode == 0, done.stderr
    assert re.fullmatch(r"dnf install -y \S+/monaitoring\.x86_64\.rpm", box.calls("dnf")[0])
    assert box.calls("curl") == []


def test_run_again_it_updates_and_asks_nothing(box: Box) -> None:
    box.write("installed", "0.1.0-1\n")
    done = box.run()
    assert "Installed: 0.1.0. New: 0.2.0." in done.stdout
    assert done.stdout.endswith("monaitoring is updated.\n")
    assert box.installed() == "0.2.0-1"
    done = box.run()
    assert done.returncode == 0 and "0.2.0 is installed already" in done.stdout
    assert box.calls("apt-get") == []


@pytest.mark.parametrize("system", [DEBIAN, FEDORA])
def test_an_older_version_is_never_installed(box: Box, system: str) -> None:
    box.write("root/etc/os-release", system)
    box.write("installed", "0.3.0-1\n")
    done = box.run()
    assert done.returncode == 1 and "newer than 0.2.0" in done.stderr
    assert box.installed() == "0.3.0-1"


@pytest.mark.parametrize(
    ("name", "text", "env", "said", "page"),
    [
        ("os-release", "ID=nixos\n", {}, "NixOS", "nixos/#install-nixos"),
        ("os-release", "ID=arch\n", {}, "no package for this", "systemd/#install-with-uv"),
        ("no systemd", "", {}, "systemd does not run", "container/#install-container"),
        ("silverblue", "", {}, "as a whole image", "container/#install-container"),
        ("", "", {"FAKE_ARCH": "armhf"}, "no package for armhf", "#get-started"),
        ("uv copy", "", {}, "installed in another way", "systemd/#install-change"),
    ],
)
def test_where_it_cannot_help_it_changes_nothing(
    box: Box, name: str, text: str, env: dict[str, str], said: str, page: str
) -> None:
    if name == "os-release":
        box.write("root/etc/os-release", text)
    elif name == "no systemd":
        (box.root / "run/systemd/system").rmdir()
    elif name == "silverblue":
        box.write("root/run/ostree-booted", "")
    elif name == "uv copy":
        box.write("root/usr/local/bin/monaitoring", "")
    box.env.update(env)
    done = box.run()
    assert done.returncode == 1 and said in done.stderr
    assert done.stderr.splitlines()[-1] == f"See {DOCS}{page}"
    assert box.calls("curl") + box.calls("apt-get") + box.calls("mktemp") == []


def test_without_root_it_shows_the_command_with_sudo(box: Box) -> None:
    box.env["FAKE_UID"] = "1000"
    done = box.run("--no-questions")
    assert done.returncode == 1
    assert "/install.sh | sudo sh -s -- --no-questions" in done.stderr
    assert box.calls("curl") + box.calls("apt-get") == []
    assert not any(line.startswith("sudo ") for line in box.log.read_text().splitlines())


def test_a_wrong_checksum_installs_nothing(box: Box) -> None:
    box.write("release/monaitoring_arm64.deb", "something else\n")
    done = box.run()
    assert done.returncode == 1 and "does not match the list" in done.stderr
    assert box.calls("apt-get") == [] and box.installed() is None


def test_a_download_is_tried_three_times_and_says_why(box: Box) -> None:
    box.env["CURL_EXIT"] = "6"
    done = box.run()
    assert len(box.calls("curl")) == 3
    assert done.returncode == 1 and "the server was not reached" in done.stderr
    del box.env["CURL_EXIT"]
    (box.path / "release/monaitoring_arm64.deb").unlink()
    done = box.run()
    assert len(box.calls("curl")) == 2  # a 404 is not tried again
    assert "this release has no package for arm64" in done.stderr


@pytest.mark.parametrize(
    "line",
    [
        "Location: http://mirror.test/x [following]",  # wget
        "Enqueuing http://mirror.test/x",  # wget2, as in Fedora: it was let through
    ],
)
def test_wget_stands_in_and_never_follows_to_http(box: Box, line: str) -> None:
    (box.path / "bin/curl").unlink()
    fetch = 'while [ $# -gt 2 ]; do shift; done; cp "$BOX/release/${2##*/}" "$1"'
    box.program("bin/wget", fetch)
    assert box.run().returncode == 0 and box.installed() == "0.2.0-1"
    (box.path / "installed").unlink()
    box.program("bin/wget", f"echo '{line}'\n{fetch}")
    done = box.run()
    assert done.returncode == 1 and "not https" in done.stderr
    assert box.installed() is None


def test_the_questions_are_read_from_the_terminal_not_from_the_pipe(box: Box) -> None:
    terminal, other = os.openpty()
    # The first program of a new session that opens a terminal gets it as /dev/tty.
    command = f'exec 3<>{os.ttyname(other)}; cat "$1" | sh'
    process = subprocess.Popen(
        ["sh", "-c", command, "sh", str(SCRIPT)],
        env=box.env,
        stdin=subprocess.DEVNULL,
        stdout=other,
        stderr=other,
        start_new_session=True,
    )
    os.write(terminal, b"typed\n")
    said, end = b"", time.monotonic() + 60
    while time.monotonic() < end:
        if select.select([terminal], [], [], 0.1)[0]:
            said += os.read(terminal, 4096)
        elif process.poll() is not None:
            break
    assert process.wait(timeout=10) == 0, said
    os.close(terminal)
    os.close(other)
    assert (box.path / "asked").read_text() == "init typed\n"
    assert b"not set up" not in said
    # `init` left with "no" or Ctrl+C: installed all the same, and how to go on is said.
    (box.path / "installed").unlink()
    box.program("root/usr/bin/monaitoring", "exit 130")
    terminal, other = os.openpty()
    command = f'exec 3<>{os.ttyname(other)}; cat "$1" | sh'
    done = subprocess.run(
        ["sh", "-c", command, "sh", str(SCRIPT)],
        env=box.env,
        stdin=subprocess.DEVNULL,
        stdout=other,
        stderr=other,
        start_new_session=True,
        timeout=60,
    )
    said = os.read(terminal, 65536)
    os.close(terminal)
    os.close(other)
    assert done.returncode == 0 and b"To go on: sudo monaitoring init" in said


def test_a_download_that_breaks_off_does_nothing(box: Box) -> None:
    text = SCRIPT.read_text().rstrip("\n")
    last = text.rindex("\n")
    cuts = [len(text) // 4, len(text) // 2, last, *range(last + 2, len(text))]
    for cut in cuts:
        box.run("--no-questions", script=text[:cut])
        assert box.log.read_text() == "", f"cut after {cut} characters: {text[:cut][-30:]!r}"
    assert box.run().returncode == 0


def test_the_pages_it_names_are_those_of_the_docs() -> None:
    text = SCRIPT.read_text()
    assert re.findall(r"^DOCS=(.*)$", text, re.MULTILINE) == [DOCS]
    named = set(re.findall(r'[ "]((?:[a-z-]+/)?#[a-z-]+)', text))
    assert len(named) >= 5
    for address in named:
        page, anchor = address.split("#")
        assert f'id="{anchor}"' in (ROOT / "website/docs" / page / "index.html").read_text()
