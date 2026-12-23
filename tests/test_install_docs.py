"""The documented commands for the systemd install.

The service runs as the user `monaitoring`, which cannot read `/root`. So every `uv` command
must say where the program and its Python go (#111). The Python is uv's own, never the
system's: an upgrade of the distribution would remove that. The commands themselves are run with
systemd by `.github/scripts/systemd-install.sh`; this is the part that needs no container.
"""

from __future__ import annotations

import html
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
PAGES = ["README.md", "website/index.html", "website/docs/index.html"]
VARIABLES = (
    "UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python",
    # Beside the Python, never around it: uv takes a folder inside UV_TOOL_DIR for a tool.
    "UV_TOOL_DIR=/opt/monaitoring/tool",
    "UV_TOOL_BIN_DIR=/usr/local/bin",
)


def lines(page: str) -> list[str]:
    text = html.unescape((ROOT / page).read_text())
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
    assert len(named) == 1, f"the docs name more than one Python: {sorted(named)}"
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    assert named <= set(ci["jobs"]["test"]["strategy"]["matrix"]["python"])


@pytest.mark.parametrize("page", PAGES)
def test_sudo_gets_the_full_path(page: str) -> None:
    """sudo's own PATH has no /usr/local/bin on RHEL and its clones."""
    for line in commands(page, r"\bsudo\b"):
        for command in re.findall(r"\bsudo (?:-u \S+ |[A-Z_]+=\S+ |env )*([^\s<]+)", line):
            assert command not in ("uv", "monaitoring"), f"{page}: {line}"


@pytest.mark.parametrize(
    "name", ["uv", "monaitoring", "setup", "service", "test", "update", "remove"]
)
def test_the_blocks_that_ci_runs_are_there(name: str) -> None:
    assert f'<pre id="install-{name}"' in (ROOT / "website/docs/index.html").read_text()
