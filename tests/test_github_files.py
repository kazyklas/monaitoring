"""The files that GitHub and PyPI read to greet a newcomer (#118).

GitHub shows an invalid issue form as nothing at all and says so nowhere, so the documented
rules (https://docs.github.com/communities/using-templates-to-encourage-useful-issues-and-pull-requests)
are checked here.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[1]
TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"
FORMS = sorted(p for p in TEMPLATES.glob("*.y*ml") if p.stem != "config")
# The name of the file is the short name of the category in Discussions.
QUESTION = ROOT / ".github" / "DISCUSSION_TEMPLATE" / "q-a.yml"
# GitHub's standard labels: a form that names a label nobody made sets none.
LABELS = {"bug", "documentation", "enhancement", "good first issue", "help wanted", "question"}


def read(path: Path) -> Any:
    return yaml.safe_load(path.read_text())


def test_there_is_a_form_for_each_kind_of_report() -> None:
    assert [p.name for p in FORMS] == ["1-bug.yml", "2-missed.yml", "3-idea.yml"]
    names = [read(p)["name"] for p in FORMS]
    assert len(set(names)) == len(names)


@pytest.mark.parametrize("path", [*FORMS, QUESTION], ids=lambda p: p.name)
def test_github_can_show_the_form(path: Path) -> None:
    form = read(path)
    if path == QUESTION:  # a form for Discussions has no name of its own
        assert set(form) <= {"title", "labels", "body"}
    else:
        assert set(form) <= {"name", "description", "title", "labels", "body"}
        for key in ("name", "description"):
            assert isinstance(form[key], str) and form[key].strip(), key
        assert set(form["labels"]) <= LABELS
    body = form["body"]
    assert {item["type"] for item in body} <= {
        "markdown",
        "input",
        "textarea",
        "dropdown",
        "checkboxes",
    }
    fields = [item for item in body if item["type"] != "markdown"]
    assert 1 <= len(fields) <= 6
    ids = [item["id"] for item in fields]
    assert all(re.fullmatch(r"[A-Za-z0-9_-]+", i) for i in ids) and len(set(ids)) == len(ids)
    labels = [item["attributes"]["label"] for item in fields]
    assert all(isinstance(x, str) and x for x in labels) and len(set(labels)) == len(labels)
    assert sum(bool(item.get("validations", {}).get("required")) for item in fields) <= 2
    for item in body:
        if item["type"] == "markdown":
            assert item["attributes"]["value"].strip()
        if item["type"] == "dropdown":
            options = item["attributes"]["options"]
            # Unquoted yes, no or true are not text for YAML, and "None" is GitHub's own.
            assert options and all(isinstance(o, str) and o != "None" for o in options)
            assert len(set(options)) == len(options)


def test_the_chooser_keeps_blank_issues_and_points_to_the_private_form() -> None:
    config = read(TEMPLATES / "config.yml")
    assert config["blank_issues_enabled"] is True
    for link in config["contact_links"]:
        assert set(link) == {"name", "url", "about"} and all(link.values())
        assert link["url"].startswith("https://")
    assert any(x["url"].endswith("/security/advisories/new") for x in config["contact_links"])
    category = f"/discussions/new?category={QUESTION.stem}"
    assert QUESTION.is_file()
    assert any(x["url"].endswith(category) for x in config["contact_links"])


def test_the_release_notes_list_every_pull_request_once_dependencies_last() -> None:
    categories = read(ROOT / ".github" / "release.yml")["changelog"]["categories"]
    assert [c["labels"] for c in categories] == [
        ["enhancement"],
        ["bug"],
        ["documentation"],
        ["*"],
        ["dependencies"],  # Dependabot sets it
    ]
    # GitHub takes the first category that fits, and "*" fits everything.
    assert categories[-2]["exclude"]["labels"] == ["dependencies"]


def test_the_page_on_pypi_has_its_links() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["authors"] == [{"name": "The monaitoring contributors"}]
    assert project["keywords"]
    urls = project["urls"]
    assert set(urls) == {"Documentation", "Source", "Issues", "Changelog"}
    assert urls["Documentation"] in (ROOT / "README.md").read_text()
    # PyPI refuses a license classifier next to `license = "..."`.
    assert not [c for c in project["classifiers"] if c.startswith("License ::")]
