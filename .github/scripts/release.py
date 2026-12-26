"""What release.yml decides about a version. Standard library only: it runs before any install.

    release.py check [--tag v0.2.0]   is the version fit for a release? Prints it.
    release.py tags 0.2.0 < tags      the tags the image gets, one on each line
    release.py page 0.2.0 < tags      the `gh release create` options for latest and pre-release
    release.py package 0.2.0rc1       the version as the .deb and .rpm say it (0.2.0~rc1)

`tags` and `page` read every tag of the repository from stdin (`git tag --list`).
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

# The normal form of PEP 440, the only one PyPI keeps: 0.2.0, or a test version 0.2.0rc1.
_NUMBER = "(0|[1-9][0-9]*)"
VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}((?:a|b|rc){_NUMBER})?")


def final(version: str) -> tuple[int, int, int] | None:
    """The numbers of a normal (not a test) version, else None."""
    found = VERSION.fullmatch(version)
    if not found or found[4]:
        return None
    return int(found[1]), int(found[2]), int(found[3])


def image_tags(version: str, git_tags: list[str]) -> list[str]:
    """`0.2` and `latest` move only forward, and never to a test version."""
    this = final(version)
    if this is None:
        return [version]
    others = [v for tag in git_tags if (v := final(tag.removeprefix("v")))]
    tags = [version]
    if this >= max([v for v in others if v[:2] == this[:2]], default=this):
        tags.append(f"{this[0]}.{this[1]}")
    if this >= max(others, default=this):
        tags.append("latest")
    return tags


def page_options(version: str, git_tags: list[str]) -> list[str]:
    latest = "latest" in image_tags(version, git_tags)
    options = [f"--latest={'true' if latest else 'false'}"]
    if final(version) is None:
        options.append("--prerelease")
    return options


def package_version(version: str) -> str:
    """For .deb and .rpm, where `~` sorts before the end: the final version is newer."""
    return re.sub(r"(?=(?:a|b|rc)[0-9])", "~", version)


def check(root: Path, tag: str | None) -> str:
    """The version of pyproject.toml, or SystemExit with what is wrong and what to do."""
    version = str(tomllib.loads((root / "pyproject.toml").read_text())["project"]["version"])
    if not VERSION.fullmatch(version):
        sys.exit(
            f"project.version {version!r} in pyproject.toml is not a version we release: "
            "write it as 0.2.0, or as 0.2.0rc1 for a test version."
        )
    locked = [
        package.get("version")
        for package in tomllib.loads((root / "uv.lock").read_text())["package"]
        if package["name"] == "monaitoring"
    ]
    if locked != [version]:
        sys.exit(f"uv.lock does not say {version}: run `uv lock` and commit it.")
    if tag is not None and tag != f"v{version}":
        sys.exit(
            f"The tag {tag!r} does not match the version in pyproject.toml: "
            f"delete it and push v{version}, or change the version first."
        )
    return version


def main() -> None:
    parser = argparse.ArgumentParser(prog="release.py")
    sub = parser.add_subparsers(dest="cmd", required=True)
    checking = sub.add_parser("check")
    checking.add_argument("--tag")
    checking.add_argument("--root", type=Path, default=Path(__file__).parents[2])
    for name in ("tags", "page", "package"):
        sub.add_parser(name).add_argument("version")
    args = parser.parse_args()
    if args.cmd == "check":
        print(check(args.root, args.tag))
        return
    if not VERSION.fullmatch(args.version):
        sys.exit(f"{args.version!r} is not a version we release.")
    if args.cmd == "package":
        print(package_version(args.version))
        return
    decide = image_tags if args.cmd == "tags" else page_options
    print("\n".join(decide(args.version, sys.stdin.read().split())))


if __name__ == "__main__":
    main()
