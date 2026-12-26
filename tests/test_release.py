"""The release (.github/workflows/release.yml) and what it relies on.

A release itself only runs for a pushed version tag, so what decides about it is checked here:
the version check, which tags the image gets, the order of the jobs and the pinned actions.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "release.py"
WORKFLOWS = ROOT / ".github" / "workflows"
PUBLISHING = {"pypi", "ghcr", "github-release"}


def script(*args: str, tags: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *args], input=tags, capture_output=True, text=True
    )


@pytest.mark.parametrize(
    ("version", "existing", "expected"),
    [
        ("0.2.0", "v0.1.0 v0.2.0", "0.2.0 0.2 latest"),
        ("0.3.0rc1", "v0.2.0 v0.3.0rc1", "0.3.0rc1"),
        ("0.1.9", "v0.1.8 v0.2.0 v0.1.9", "0.1.9 0.1"),
        ("0.1.8", "v0.1.8 v0.1.9", "0.1.8"),
        ("0.1.0", "", "0.1.0 0.1 latest"),
        ("0.10.0", "v0.9.0 v0.10.0", "0.10.0 0.10 latest"),
        ("0.9.1", "v0.9.0 v0.10.0", "0.9.1 0.9"),
        ("0.2.0", "v0.2.0rc1 v0.2.0 v0.3.0rc1", "0.2.0 0.2 latest"),
        ("0.2.0", "v1 v9.9 vnext v3.0.0-rc1 v09.0.0 v0.2.0", "0.2.0 0.2 latest"),
    ],
)
def test_the_tags_of_the_image(version: str, existing: str, expected: str) -> None:
    result = script("tags", version, tags="\n".join(existing.split()))
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == expected.split()


@pytest.mark.parametrize(
    ("version", "existing", "expected"),
    [
        ("0.2.0", "v0.1.0", "--latest=true"),
        ("0.1.9", "v0.2.0", "--latest=false"),
        ("0.3.0rc1", "v0.2.0", "--latest=false --prerelease"),
    ],
)
def test_the_release_page_follows_the_same_answer(
    version: str, existing: str, expected: str
) -> None:
    result = script("page", version, tags=existing)
    assert result.stdout.split() == expected.split(), result.stderr


def test_a_test_version_of_a_package_is_older_than_the_final_one() -> None:
    assert script("package", "0.2.0rc1").stdout == "0.2.0~rc1\n"
    assert script("package", "0.2.0").stdout == "0.2.0\n"


def project(root: Path, version: str, locked: str | None = None) -> str:
    name = 'name = "monaitoring"'
    (root / "pyproject.toml").write_text(f'[project]\n{name}\nversion = "{version}"\n')
    (root / "uv.lock").write_text(f'[[package]]\n{name}\nversion = "{locked or version}"\n')
    return str(root)


@pytest.mark.parametrize("version", ["0.2.0", "0.2.0rc1", "1.0.0a2", "0.10.0b1"])
def test_a_tag_that_matches_passes(tmp_path: Path, version: str) -> None:
    result = script("check", "--root", project(tmp_path, version), "--tag", f"v{version}")
    assert (result.returncode, result.stdout) == (0, f"{version}\n"), result.stderr


@pytest.mark.parametrize("tag", ["v0.2", "0.2.0", "v0.2.0rc1", "v0.2.1", ""])
def test_another_tag_is_refused(tmp_path: Path, tag: str) -> None:
    result = script("check", "--root", project(tmp_path, "0.2.0"), "--tag", tag)
    assert result.returncode == 1 and "v0.2.0" in result.stderr and not result.stdout


@pytest.mark.parametrize(
    "version", ["0.2", "0.2.0-rc1", "0.2.0.rc1", "v0.2.0", "00.2.0", "0.2.0.post1", "0.2.0.dev1"]
)
def test_a_version_that_is_not_in_its_normal_form_is_refused(tmp_path: Path, version: str) -> None:
    result = script("check", "--root", project(tmp_path, version))
    assert result.returncode == 1 and version in result.stderr


def test_a_lock_file_with_the_old_number_is_refused(tmp_path: Path) -> None:
    result = script("check", "--root", project(tmp_path, "0.2.0", locked="0.1.0"))
    assert result.returncode == 1 and "uv lock" in result.stderr


def test_this_repository_passes_the_check() -> None:
    result = script("check")
    assert result.returncode == 0, result.stderr


def workflow(name: str) -> dict[str, Any]:
    loaded = yaml.safe_load((WORKFLOWS / name).read_text())
    loaded["on"] = loaded.pop(True)  # YAML 1.1 reads the key `on` as true
    return loaded


def needs(jobs: dict[str, Any], name: str) -> set[str]:
    direct = jobs[name].get("needs", [])
    direct = [direct] if isinstance(direct, str) else direct
    return set(direct).union(*(needs(jobs, job) for job in direct))


def test_nothing_is_published_before_everything_was_tried() -> None:
    jobs = workflow("release.yml")["jobs"]
    tried = {"check", "tests", "wheel", "try", "image", "manifest", "packages", "try-packages"}
    assert needs(jobs, "pypi") >= tried
    assert "pypi" in needs(jobs, "ghcr") and "ghcr" in needs(jobs, "github-release")
    for name, job in jobs.items():
        may_write = {k for k, v in job.get("permissions", {}).items() if v == "write"}
        if name in PUBLISHING:
            assert job["if"] == "github.event_name == 'push' && github.ref_type == 'tag'", name
        else:
            assert not may_write, name
        assert ("contents" in may_write) == (name == "github-release"), name
    assert jobs["tests"]["uses"] == "./.github/workflows/ci.yml"
    assert "workflow_call" in workflow("ci.yml")["on"]
    assert workflow("release.yml")["permissions"] == {"contents": "read"}


def test_the_wheel_is_tried_with_the_newest_python_of_the_project() -> None:
    project_data = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    named = [
        line.rsplit(" ", 1)[1]
        for line in project_data["classifiers"]
        if re.search(r"Python :: 3\.\d+$", line)
    ]
    matrix = workflow("release.yml")["jobs"]["try"]["strategy"]["matrix"]["python"]
    assert matrix == [named[0], named[-1]]


def test_every_action_is_pinned_to_a_commit() -> None:
    files = sorted(WORKFLOWS.glob("*.y*ml"))
    assert files
    for path in files:
        for line in path.read_text().splitlines():
            found = re.match(r"\s*(?:- )?uses:\s*(.+)", line)
            if found and not found[1].startswith("./"):
                pinned = re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*", found[1])
                assert pinned, f"{path.name}: {line.strip()}"


def test_no_checkout_leaves_the_token_behind() -> None:
    """The next steps run code of the repository and of others; none of them pushes."""
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        for name, job in workflow(path.name)["jobs"].items():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    given = step.get("with", {}).get("persist-credentials")
                    assert given is False, f"{path.name}: {name}"


def test_the_version_is_written_down_in_pyproject_only() -> None:
    frontend = ROOT / "frontend"
    assert "version" not in json.loads((frontend / "package.json").read_text())
    lock = json.loads((frontend / "package-lock.json").read_text())
    assert "version" not in lock and "version" not in lock["packages"][""]


def test_a_folder_that_is_not_installed_still_has_a_version() -> None:
    # -S: no site-packages, so no metadata of an installed monaitoring.
    code = f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); import monaitoring as m"
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", f"{code}; print(m.__version__)"],
        capture_output=True,
        text=True,
    )
    assert result.stdout == "0+unknown\n", result.stderr
