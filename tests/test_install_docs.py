"""The documented commands for the systemd install.

The service runs as the user `monaitoring`, which cannot read `/root`. So every `uv` command
must say where the program and its Python go (#111). The Python is uv's own, never the
system's: an upgrade of the distribution would remove that. The commands themselves are run with
systemd by `.github/scripts/systemd-install.sh`; this is the part that needs no container.
"""

from __future__ import annotations

import html
import http.server
import json
import re
import threading
from pathlib import Path

import pytest
import yaml

from monaitoring.cli import main
from monaitoring.config import SettleConfig

from .docs_pages import docs_text

ROOT = Path(__file__).parent.parent
GUIDES = "website/docs/guides/index.html"
UPKEEP = "website/docs/upkeep/index.html"  # update, back up, move, remove
DOCS = "website/docs/"  # all pages of the docs, as one
PAGES = [DOCS, UPKEEP]  # those with the install by `uv`
VARIABLES = (
    "UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python",
    # Beside the Python, never around it: uv takes a folder inside UV_TOOL_DIR for a tool.
    "UV_TOOL_DIR=/opt/monaitoring/tool",
    "UV_TOOL_BIN_DIR=/usr/local/bin",
)


def lines(page: str) -> list[str]:
    text = html.unescape(docs_text() if page == DOCS else (ROOT / page).read_text())
    # On NixOS monaitoring is in the PATH of sudo too.
    text = re.sub(r'<pre id="nixos-.*?</pre>', "", text, flags=re.DOTALL)
    text = re.sub(r"<pre[^>]*>|</pre>", "\n", text)
    return re.sub(r"\\\n\s*", "", text).splitlines()


def commands(page: str, pattern: str) -> list[str]:
    return [line for line in lines(page) if re.search(pattern, line)]


@pytest.mark.parametrize("page", PAGES)
def test_every_uv_command_of_the_service_says_where_things_go(page: str) -> None:
    found = commands(page, r"sudo .*uv tool (install|upgrade|uninstall)\b")
    assert found, f"{page} has no uv command for the service"
    for line in found:
        # `sudo VAR=...` needs a permission that not every sudo gives; `sudo env` does not.
        assert line.startswith("sudo env "), f"{page}: {line}"
        for variable in VARIABLES:
            assert variable in line, f"{page}: {line}"


@pytest.mark.parametrize("page", PAGES)
def test_the_service_gets_a_python_of_its_own(page: str) -> None:
    fetched = commands(page, r"sudo .*uv python install\b")
    installs = commands(page, r"sudo .*uv tool install\b")
    assert fetched, f"{page}: without `uv python install` no update of Python reaches the service"
    for line in fetched + commands(page, r"sudo .*uv python uninstall\b"):
        assert VARIABLES[0] in line and line.startswith("sudo env "), f"{page}: {line}"
    for line in installs:
        assert re.search(r" --managed-python --python \S+ ", line), f"{page}: {line}"


def test_the_docs_name_one_python_and_ci_tests_it() -> None:
    named = set()
    for page in PAGES:
        for line in commands(page, r"sudo .*uv (tool|python) install\b"):
            found = re.search(r"(?:--python|--no-bin(?: --upgrade)?) (\d\S*)", line)
            assert found, f"{page}: {line}"
            named.add(found[1])
    build = (ROOT / "packaging/linux/build.sh").read_text()
    named.add(re.findall(r"^PYTHON=(\S+)", build, re.M)[0])  # the one in the .deb and .rpm
    assert len(named) == 1, f"the docs name more than one Python: {sorted(named)}"
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    assert named <= set(ci["jobs"]["test"]["strategy"]["matrix"]["python"])


@pytest.mark.parametrize("page", [*PAGES, GUIDES])
def test_sudo_gets_the_full_path(page: str) -> None:
    """sudo's own PATH has no /usr/local/bin on RHEL and its clones. The program of the
    package is /usr/bin/monaitoring, which every sudo finds: its lines say `.deb`."""
    for line in commands(page, r"\bsudo\b"):
        if "<code>.deb</code>" in line or line == "sudo monaitoring init":
            continue
        for command in re.findall(r"\bsudo (?:-u \S+ |[A-Z_]+=\S+ |env )*([^\s<]+)", line):
            assert command not in ("uv", "monaitoring"), f"{page}: {line}"


def test_the_package_is_installed_with_the_same_commands_everywhere() -> None:
    """CI runs those of the systemd page and install.sh. The others would break unseen."""
    release = "https://github.com/kazyklas/monaitoring/releases/latest/download/"
    one = f"curl -fsSL {release}install.sh | sudo sh"
    pages = ["README.md", "website/index.html", "website/docs/index.html"]
    for page in (*pages, "website/docs/systemd/index.html"):
        said = re.findall(r"curl -fsSL \S+ \| sudo sh", (ROOT / page).read_text())
        assert set(said) == {one}, page
    # By hand: the same blocks on the start page of the docs as on the page that CI runs.
    systemd = (ROOT / "website/docs/systemd/index.html").read_text()
    start = html.unescape((ROOT / "website/docs/index.html").read_text())
    for kind in ("deb", "rpm"):
        block = systemd.split(f'<pre id="install-{kind}" data-lang="sh">')[1].split("</pre>")[0]
        assert html.unescape(block) in start, kind


@pytest.mark.parametrize(
    "name",
    ["uv", "monaitoring", "service", "test", "hook", "update", "remove", "remove-program"]
    + ["deb", "rpm", "remove-deb", "purge-deb", "remove-rpm", "package-init"],
)
def test_the_blocks_that_ci_runs_are_there(name: str) -> None:
    # The page that .github/scripts/systemd-install.sh reads.
    assert f'<pre id="install-{name}"' in (ROOT / "website/docs/systemd/index.html").read_text()


@pytest.mark.parametrize(
    "block",
    ["systemd-backup", "systemd-restore"]
    + [
        f"container-{engine}-{name}"
        for engine in ("docker", "podman")
        for name in ("backup", "restore", "update", "remove", "remove-data")
    ],
)
def test_the_blocks_of_the_upkeep_page_that_ci_runs_are_there(block: str) -> None:
    assert f'<pre id="{block}"' in (ROOT / UPKEEP).read_text()


def section(anchor: str, page: str = GUIDES) -> str:
    """The HTML of one `<h2>` of a page."""
    text = (ROOT / page).read_text()
    return text.split(f'<h2 id="{anchor}">')[1].split("</section>")[0]


def steps(anchor: str) -> list[str]:
    """The steps of the first numbered list of a section; no step has a list of its own."""
    items = section(anchor).split("<ol>")[1].split("</ol>")[0]
    return re.findall(r"<li[^>]*>.*?</li>", items, flags=re.DOTALL)


def block(text: str, anchor: str) -> str:
    found = re.search(rf'<pre id="{anchor}"[^>]*>(.*?)</pre>', text, flags=re.DOTALL)
    assert found, anchor
    return found[1]


def test_the_first_alert_checks_with_the_commands_of_the_docs_before_the_restart() -> None:
    docs = docs_text()
    found = steps("first-alert")
    assert len(found) <= 10
    test, restart = found[4], found[5]
    for name in ("install-test", "container-docker-test", "container-podman-test"):
        assert block(docs, name) in test, name
    nixos = re.search(
        r"<pre[^>]*>(sudo /run/current-system/sw/bin/monaitoring .*?)</pre>", docs, re.S
    )
    assert nixos and html.unescape(nixos[1]) in html.unescape(test)
    assert test.index("nixos-rebuild switch") < test.index("run/current-system")
    assert "ntfy: ok" in test and "config ok" in test
    assert "systemctl restart monaitoring" in restart
    first = section("first-alert")
    assert "admin-token" not in first and "/api/notify/test" not in first


def test_links_to_a_step_of_the_first_alert_name_the_right_one() -> None:
    found = steps("first-alert")
    links = re.findall(
        r'href="#([\w-]+)">step (\d+) of the first guide', (ROOT / GUIDES).read_text()
    )
    assert links
    for anchor, number in links:
        step = found[int(number) - 1]
        if anchor.startswith("first-alert-"):
            assert f'id="{anchor}"' in step, (anchor, number)
        else:  # step 4, where the settings file is opened
            assert anchor == "first-alert" and "sudo nano" in step, (anchor, number)


def test_both_ais_are_proven_with_the_check() -> None:
    hosted, local = section("which-ai").split("<h3>A local AI")
    for part, model in ((hosted, "NAME-OF-THE-MODEL"), (local, "qwen3.5:4b")):
        assert f"AI default (openai, {model}): ok" in part
        assert part.index("#first-alert-test") < part.index("#first-alert-restart")
        assert "services.monaitoring.settings" in part  # NixOS has no YAML file to edit


def test_the_lines_that_the_guides_promise_are_the_ones_that_are_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The settings of the guides, with addresses of our own, through the documented check."""

    class Both(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            answer = {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
            body = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Both) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        here = f"http://127.0.0.1:{server.server_address[1]}"
        notify = re.search(r"notify:\n  - type: ntfy\n    url: \S+", section("first-alert"))
        models = re.search(
            r"models:\n.*?model: qwen3.5:4b", section("which-ai").split("<h3>A local AI")[1], re.S
        )
        assert notify and models
        config = tmp_path / "config.yaml"
        config.write_text(
            notify[0].replace("https://ntfy.sh/your-topic", f"{here}/topic")
            + "\n"
            + models[0].replace("http://127.0.0.1:11434", here)
            + f"\nserver:\n  state_dir: {tmp_path / 'state'}\n"
        )
        with pytest.raises(SystemExit) as done:
            main(["check-config", "--send-test", str(config)])
        server.shutdown()
    out = capsys.readouterr().out
    assert done.value.code in (0, None), out
    for line in ("ntfy: ok", "AI default (openai, qwen3.5:4b): ok"):
        assert line in out.splitlines()
    assert out.splitlines()[-1].startswith("config ok")


def test_the_claude_login_is_said_to_be_left_out() -> None:
    lead = re.search(r"<p>(.*?)</p>", section("backup", UPKEEP), re.S)
    assert lead and "Claude login" in " ".join(lead[1].split()).split(". Keep")[0]
    docs = docs_text()
    row = next(line for line in docs.splitlines() if "<code>monaitoring backup FILE" in line)
    assert "Claude login" in row


def test_the_guides_point_to_the_demo_at_the_top() -> None:
    top = (ROOT / GUIDES).read_text().split('<h2 id="first-alert">')[0]
    assert 'href="/docs/#demo"' in top
    assert 'id="demo"' in docs_text()


def test_the_first_alert_says_how_long_it_stays_quiet_after_a_rebuild() -> None:
    text = " ".join(section("first-alert").split())
    assert f"{SettleConfig().boot_s // 60:.0f} minutes ago" in text
    assert f"{SettleConfig().rebuild_s // 60:.0f} minutes after a rebuild" in text
