"""scripts/check_docs.py: one test for each rule, on a copy of the docs with one fault."""

from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).parents[1]


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_docs", ROOT / "scripts/check_docs.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


check_docs = load()


@pytest.fixture(autouse=True)
def _no_real_containers() -> None:
    """In place of the one in conftest.py: the docs name the real defaults."""


@pytest.fixture
def copy(tmp_path: Path) -> Path:
    """The website and the README, and what of the program the check reads."""
    shutil.copytree(ROOT / "website", tmp_path / "website")
    shutil.copy(ROOT / "README.md", tmp_path / "README.md")
    (tmp_path / "src/monaitoring").mkdir(parents=True)
    for name in ("app.py", "coverage.py", "doctor.py"):
        shutil.copy(ROOT / "src/monaitoring" / name, tmp_path / "src/monaitoring" / name)
    return tmp_path


def change(root: Path, page: str, old: str, new: str) -> None:
    path = root / "website" / page
    text = path.read_text()
    assert old in text, old
    path.write_text(text.replace(old, new, 1))


def add(root: Path, page: str, html: str) -> None:
    """At the end of the content of a page."""
    change(root, page, "</main>", f"{html}\n</main>")


def faults(root: Path) -> str:
    return "\n".join(check_docs.check(root))


def test_the_docs_of_the_repository_have_no_fault() -> None:
    assert check_docs.check(ROOT) == []


def test_a_link_to_nowhere_is_named_with_file_and_line(copy: Path) -> None:
    add(copy, "docs/cli/index.html", '<p><a href="/docs/notifiers/#gone">x</a></p>')
    (copy / "README.md").write_text(f"see\n[it]({check_docs.SITE}/docs/#also-gone)\n")
    found = faults(copy)
    assert "website/docs/cli/index.html:" in found and "no id 'gone'" in found
    assert "README.md:2: no id 'also-gone'" in found


def test_every_page_and_link_has_the_address_that_stays(copy: Path) -> None:
    change(copy, "docs/cli/index.html", f'href="{check_docs.SITE}/docs/cli/"', 'href="/docs/cli/"')
    (copy / "README.md").write_text("see https://made-up.6.azurestaticapps.net/docs/\n")
    found = faults(copy)
    assert f"no canonical link to {check_docs.SITE}/docs/cli/" in found
    assert f"README.md:1: write {check_docs.SITE}" in found


def test_an_id_is_on_one_page_only(copy: Path) -> None:
    add(copy, "docs/cli/index.html", '<p id="notifiers">x</p>')
    assert 'id="notifiers" is also on' in faults(copy)


def test_the_map_of_old_addresses_has_to_be_new(copy: Path) -> None:
    add(copy, "docs/cli/index.html", '<p id="a-new-topic">x</p>')
    assert "docs-ids.js:1: not up to date" in faults(copy)
    assert check_docs.check(copy, write=True) == []
    assert '"a-new-topic": "/docs/cli/"' in (copy / "website/assets/docs-ids.js").read_text()


def test_the_list_on_the_left_names_every_page_and_no_other(copy: Path) -> None:
    change(copy, "assets/docs-nav.js", "/docs/cli/", "/docs/gone/")
    found = faults(copy)
    assert "/docs/cli/ is not in website/assets/docs-nav.js" in found
    assert "there is no page /docs/gone/" in found


def test_the_default_of_a_setting_is_that_of_the_program(copy: Path) -> None:
    change(copy, "docs/config/index.html", "<code>9130</code>", "<code>9131</code>")
    assert "server.port: the default is 9130, not 9131" in faults(copy)


def test_a_yaml_example_loads_without_a_warning(copy: Path) -> None:
    add(copy, "docs/cli/index.html", '<pre data-lang="yaml">serverr:\n  port: 1</pre>')
    assert "serverr: unknown key" in faults(copy)


def test_a_block_of_code_has_its_frame(copy: Path) -> None:
    add(copy, "docs/cli/index.html", "<pre>ls</pre>")
    assert "too wide for a phone" in faults(copy)


def test_every_route_of_the_api_is_listed(copy: Path) -> None:
    app = copy / "src/monaitoring/app.py"
    app.write_text(app.read_text() + '\n\n@app.get("/api/new/{ident}")\ndef new() -> None: ...\n')
    assert "the API table has no GET /api/new/{ident}" in faults(copy)


def test_every_command_is_listed(copy: Path) -> None:
    change(copy, "docs/cli/index.html", "<code>monaitoring gen-token", "<code>gen-token")
    assert "the table has no `monaitoring gen-token`" in faults(copy)


def test_a_page_a_paragraph_and_a_sentence_are_not_too_long(copy: Path) -> None:
    add(copy, "docs/cli/index.html", f"<p>{'word. ' * 2000}</p><p>{'word ' * 41}</p>")
    found = faults(copy)
    assert "docs/cli/index.html:1: a page of " in found and "words, at most 2000" in found
    assert "a paragraph of 2000 words, at most 60" in found
    assert "a sentence of 41 words, at most 40" in found


def test_the_readme_and_the_start_page_stay_short(copy: Path) -> None:
    (copy / "README.md").write_text("word " * 851)
    add(copy, "index.html", f"<p>{'word ' * 61}</p>")
    found = faults(copy)
    assert "README.md:1: 851 words, at most 850" in found
    assert "website/index.html:" in found and "a paragraph of 61 words" in found
