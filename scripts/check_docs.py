"""Check the docs in website/docs/: links and ids, the list on the left, the map of old
addresses, the settings, the YAML examples, the API, the commands and the length of the pages.

    uv run python scripts/check_docs.py          # one line for each fault
    uv run python scripts/check_docs.py --write  # renew website/assets/docs-ids.js first

It needs only the standard library and the package itself.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import html
import io
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from html.parser import HTMLParser
from pathlib import Path
from typing import Annotated, Any

import yaml
from pydantic import TypeAdapter

from monaitoring.cli import main as cli
from monaitoring.config import Config, DiscoveryConfig, parse_config_text
from monaitoring.config_errors import _sections, is_model, plain_types
from monaitoring.short_forms import written_out

SITE = "https://gray-glacier-0e522ec03.6.azurestaticapps.net"

# How long a page may be: words without tables and code, sentences over 40 words, paragraphs and
# list items over 80 words. The numbers below are the pages that were longer when the docs were
# split. They may only get smaller: write the new number, or remove the line.
MAX_WORDS = 2000
README_WORDS = 850  # all of README.md, with its commands: a summary, the details are in the docs
LONG_PAGES: dict[str, int] = {
    "/docs/ai/": 3130,
    "/docs/ai-models/": 4312,
    "/docs/alerts/": 3990,
    "/docs/checks/": 3018,
    "/docs/config/": 3167,
    "/docs/containers/": 2236,
    "/docs/dashboard/": 2741,
    "/docs/disks/": 2682,
    "/docs/guides/": 2970,
    "/docs/hardware/": 2138,
    "/docs/troubleshooting/": 8880,
}
LONG_SENTENCES: dict[str, int] = {
    "/docs/ai/": 4,
    "/docs/ai-models/": 9,
    "/docs/alerts/": 7,
    "/docs/api/": 1,
    "/docs/checks/": 3,
    "/docs/config/": 2,
    "/docs/container/": 2,
    "/docs/containers/": 4,
    "/docs/dashboard/": 3,
    "/docs/hardware/": 1,
    "/docs/": 2,
    "/docs/metrics/": 2,
    "/docs/nixos-repo/": 3,
    "/docs/notifiers/": 1,
    "/docs/security/": 1,
    "/docs/systemd/": 1,
    "/docs/troubleshooting/": 6,
}
LONG_PARAGRAPHS: dict[str, int] = {
    "/docs/ai/": 6,
    "/docs/ai-models/": 13,
    "/docs/alerts/": 10,
    "/docs/api/": 2,
    "/docs/checks/": 10,
    "/docs/config/": 7,
    "/docs/container/": 3,
    "/docs/containers/": 6,
    "/docs/dashboard/": 13,
    "/docs/disks/": 6,
    "/docs/guides/": 2,
    "/docs/hardware/": 1,
    "/docs/": 1,
    "/docs/metrics/": 2,
    "/docs/names/": 9,
    "/docs/nixos/": 1,
    "/docs/nixos-repo/": 3,
    "/docs/notifiers/": 2,
    "/docs/proxy/": 2,
    "/docs/security/": 4,
    "/docs/systemd/": 4,
    "/docs/troubleshooting/": 16,
}

# What a reader has to replace. The program refuses these on purpose, so they are filled in
# before an example is loaded.
PLACEHOLDERS = (
    ("example.org", "host.test"),
    ("example.com", "site.test"),
    ("your-topic", "a-topic-of-my-own"),
    ("<output of monaitoring gen-token>", "t" * 20),
)

# Settings whose default in the table is words and not the value of the program.
NOT_COMPARED = {
    "server.state_dir",  # where it is comes from the environment
}

# Files that are not pages and hold addresses of the docs.
TEXTS = (
    "*.md",
    ".github/**/*.md",
    ".github/**/*.yml",
    "docs/*.md",
    "pyproject.toml",
    "src/**/*.py",
    "frontend/src/**/*.ts",
    "frontend/src/**/*.tsx",
    "packaging/**/*",
    "examples/**/*",
    "nix/**/*.nix",
)

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}


@dataclass
class Page:
    path: Path
    ids: list[tuple[str, int]] = field(default_factory=list)
    links: list[tuple[str, int]] = field(default_factory=list)
    codes: list[str] = field(default_factory=list)  # <code>, <pre> and headings
    yamls: list[tuple[str, int]] = field(default_factory=list)  # YAML that has to load
    bare: list[int] = field(default_factory=list)  # <pre> outside of <div class="code">
    # (line, id of the heading above, cells), each cell (text, codes)
    rows: list[tuple[int, str, list[tuple[str, list[str]]]]] = field(default_factory=list)
    words: int = 0
    paragraphs: list[tuple[str, int]] = field(default_factory=list)


class _Reader(HTMLParser):
    def __init__(self, page: Page) -> None:
        super().__init__()
        self.page = page
        self.open: list[str] = []
        self.frames: list[int] = []  # how deep each open <div class="code"> is
        self.heading = ""
        self.row: list[tuple[str, list[str]]] | None = None
        self.code: list[str] | None = None
        self.title: list[str] | None = None
        self.yaml: tuple[list[str], int] | None = None
        self.blocks: list[tuple[list[str], int]] = []  # open <p> and <li>
        self.text: list[str] = []  # of <main>, without tables and code

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        line = self.getpos()[0]
        if ident := values.get("id"):
            self.page.ids.append((ident, line))
            if re.fullmatch(r"h[1-6]", tag):
                self.heading = ident
        if tag == "div" and "code" in values.get("class", "").split():
            self.frames.append(len(self.open))
        if tag == "pre" and not self.frames:
            self.page.bare.append(line)
        for name in ("href", "src", "srcset"):
            if name in values:
                self.page.links.append((values[name], line))
        if tag in VOID:
            return
        self.open.append(tag)
        if tag == "tr":
            self.row = []
        elif re.fullmatch(r"h[1-6]", tag):
            self.title = []
        elif tag in ("td", "th") and self.row is not None:
            self.row.append(("", []))
        elif tag in ("code", "pre") and self.code is None:
            self.code = []
            if values.get("data-lang") == "yaml" and values.get("data-check") != "part":
                self.yaml = ([], line)
        elif tag in ("p", "li") and "main" in self.open:
            self.blocks.append(([], line))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag not in self.open:
            return
        while self.open.pop() != tag:
            pass
        self.frames = [depth for depth in self.frames if depth < len(self.open)]
        if re.fullmatch(r"h[1-6]", tag) and self.title is not None:
            self.page.codes.append("".join(self.title))
            self.title = None
        if tag == "tr" and self.row:
            if len(self.row) == 1:  # "detectors.sensors (see ...)"
                self.page.codes.append(self.row[0][0])
            self.page.rows.append((self.getpos()[0], self.heading, self.row))
            self.row = None
        elif tag in ("code", "pre") and self.code is not None:
            if tag == "pre" or "pre" not in self.open:
                code = "".join(self.code)
                self.page.codes.append(code)
                if self.row:
                    self.row[-1][1].append(code)
                self.code = None
            if tag == "pre" and self.yaml:
                self.page.yamls.append(("".join(self.yaml[0]), self.yaml[1]))
                self.yaml = None
        elif tag in ("p", "li") and self.blocks:
            text, line = self.blocks.pop()
            self.page.paragraphs.append((" ".join("".join(text).split()), line))

    def handle_data(self, data: str) -> None:
        if self.code is not None:
            self.code.append(data)
        if self.yaml is not None:
            self.yaml[0].append(data)
        if self.title is not None:
            self.title.append(data)
        if self.row and self.open and self.open[-1] not in ("tr", "table", "tbody", "thead"):
            text, codes = self.row[-1]
            self.row[-1] = (text + data, codes)
        if "main" not in self.open or self.frames or {"table", "button"} & set(self.open):
            return
        self.text.append(data)
        if self.blocks:
            self.blocks[-1][0].append(data)

    def close(self) -> None:
        super().close()
        self.page.words = len("".join(self.text).split())


def read_page(path: Path) -> Page:
    page = Page(path)
    reader = _Reader(page)
    # A space at the end of every block, or the last word of one and the first of the next are one.
    text = path.read_text(encoding="utf-8")
    reader.feed(re.sub(r"</(p|li|h\d|div|b|span)>", r" </\1>", text))
    reader.close()
    return page


def url_of(root: Path, path: Path) -> str:
    return "/" + path.parent.relative_to(root / "website").as_posix().strip(".") + "/"


class Check:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.website = root / "website"
        self.faults: list[str] = []
        self.pages = {
            url_of(root, path): read_page(path)
            for path in sorted((self.website / "docs").glob("**/index.html"))
        }
        self.others = [
            read_page(path)
            for path in (self.website / "index.html", self.website / "404.html")
            if path.exists()
        ]

    def fault(self, path: Path, line: int, text: str) -> None:
        self.faults.append(f"{path.relative_to(self.root)}:{line}: {text}")

    # -- ids, the map and the list on the left ---------------------------------------------

    def ids(self) -> str:
        """Every id once; returns the map of old addresses as it has to be."""
        seen: dict[str, str] = {}
        moved: dict[str, str] = {}
        for url, page in self.pages.items():
            for ident, line in page.ids:
                if ident == "main":
                    continue
                if ident in seen:
                    self.fault(page.path, line, f'id="{ident}" is also on {seen[ident]}')
                seen[ident] = url
                if url not in ("/docs/", "/docs/guides/"):
                    moved[ident] = url
        return (
            "// Written by scripts/check_docs.py --write: the page of every old /docs/#... address."
            f"\nwindow.DOCS_IDS = {json.dumps(moved, indent=2, sort_keys=True)};\n"
        )

    def map_file(self, wanted: str, write: bool) -> None:
        path = self.website / "assets/docs-ids.js"
        if write:
            path.write_text(wanted, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != wanted:
            self.fault(path, 1, "not up to date: run scripts/check_docs.py --write")

    def nav(self) -> None:
        path = self.website / "assets/docs-nav.js"
        text = path.read_text(encoding="utf-8")
        found = re.search(r"window\.DOCS_NAV = (\[.*\]);", text, re.DOTALL)
        assert found, f"{path}: no window.DOCS_NAV"
        listed = {url for _, entries in json.loads(found[1]) for url, _ in entries}
        start = {href for href, _ in self.pages["/docs/"].links}
        for url in sorted(listed - set(self.pages)):
            self.fault(path, 1, f"there is no page {url}")
        for url, page in self.pages.items():
            if url not in listed:
                self.fault(page.path, 1, f"{url} is not in website/assets/docs-nav.js")
            if url != "/docs/" and url not in start:
                self.fault(page.path, 1, f"the list of all pages on /docs/ does not name {url}")

    # -- links -----------------------------------------------------------------------------

    def link(self, path: Path, line: int, href: str, own: Page | None) -> None:
        """A link inside the site. `own`: the page that it is on, if it is a page."""
        target, _, anchor = href.removeprefix(SITE).partition("#")
        if not target:
            page = own
        else:
            file = self.website / target.lstrip("/")
            if target.endswith("/") or file.is_dir():
                file = file / "index.html"
            if not file.is_file():
                self.fault(path, line, f"there is no {target}")
                return
            if not anchor or file.suffix != ".html":
                return
            every = [*self.pages.values(), *self.others]
            page = next((p for p in every if p.path == file), None) or read_page(file)
        if page is None or not anchor or anchor in {i for i, _ in page.ids}:
            return
        inside = own is not None and own in self.pages.values()
        # From outside the docs, /docs/#... is an old address that the map knows.
        docs = self.pages["/docs/"]
        if page is docs and not inside and anchor in self.moved:
            return
        hint = f": it is on {self.moved[anchor]}" if anchor in self.moved else ""
        self.fault(path, line, f"no id {anchor!r} where {href!r} leads{hint}")

    def links(self, moved: dict[str, str]) -> None:
        self.moved = moved
        for page in [*self.pages.values(), *self.others]:
            for href, line in page.links:
                if href.startswith(("/", "#", SITE)) and not href.startswith("//"):
                    self.link(page.path, line, href, page)
        # Addresses in the README, the program and the dashboard.
        anywhere = re.compile(rf"{re.escape(SITE)}[\w/.#-]*")
        short = re.compile(r'(?:\{DOCS\}|\bdocs=")#([a-z][\w-]*)')
        texts = {p for pattern in TEXTS for p in self.root.glob(pattern) if p.is_file()}
        for path in sorted(texts):
            if {"node_modules", "web", "__pycache__"} & set(path.relative_to(self.root).parts):
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for number, line in enumerate(text.splitlines(), 1):
                for href in anywhere.findall(line):
                    self.link(path, number, href.rstrip("."), None)
                for anchor in short.findall(line):
                    self.link(path, number, f"/docs/#{anchor}", None)
        self.program_anchors()

    def program_anchors(self) -> None:
        """coverage.py and doctor.py name anchors without an address beside them."""
        source = self.root / "src/monaitoring"
        coverage = source / "coverage.py"
        if coverage.exists():
            for number, line in enumerate(coverage.read_text().splitlines(), 1):
                for anchor in re.findall(r'"#([a-z][\w-]*)"', line):
                    self.link(coverage, number, f"/docs/#{anchor}", None)
        doctor = source / "doctor.py"
        if not doctor.exists():
            return
        for node in ast.walk(ast.parse(doctor.read_text())):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr != "add":
                continue
            # self.add(part, ident, level, title, text, fix, docs)
            values = node.args[6:7] + [k.value for k in node.keywords if k.arg == "docs"]
            for value in values:
                if isinstance(value, ast.IfExp):
                    parts: list[ast.expr] = [value.body, value.orelse]
                else:
                    parts = [value]
                for part in parts:
                    if isinstance(part, ast.Constant) and part.value:
                        self.link(doctor, part.lineno, f"/docs/#{part.value}", None)

    # -- settings --------------------------------------------------------------------------

    def settings(self) -> None:
        page = self.pages["/docs/config/"]
        named = set(re.findall(r"\w+", " ".join(page.codes)))
        for path, model in _sections(Config):
            for name in model.model_fields:
                if name not in named:
                    self.fault(page.path, 1, f"the setting {path}.{name} is not named")
        self.defaults(page)

    def defaults(self, page: Page) -> None:
        tables = {
            "cfg-server": "server",
            "cfg-auth": "auth",
            "cfg-probes": "probes",
            "cfg-detectors": "detectors",
            "cfg-discovery": "discovery",  # or one of its two proxies
            "cfg-notify": "notify",
            "cfg-notify-rules": "notify_rules",
            "cfg-settle": "settle",
            "cfg-models": "models.default",
            "cfg-apps": "apps",
            "cfg-jobs": "jobs",
            "cfg-nixos": "nixos",
            "cfg-other": "",
        }
        section = prefix = None
        for line, heading, cells in page.rows:
            if heading in tables and tables[heading] != section:
                section = prefix = tables[heading]
            if heading not in tables or prefix is None:
                continue
            if len(cells) == 1:  # a row that names the part of the table
                words = cells[0][0].split()
                if words[0].startswith("detectors."):
                    prefix = words[0]
                elif words[1:2] == ["only"]:
                    prefix = f"models.{words[0]}"
                continue
            if len(cells) < 3 or not cells[0][1]:
                continue
            keys, (text, codes) = cells[0][1], cells[1]
            parent = prefix
            for number, key in enumerate(keys):
                first = key.split(".")[0]
                base = parent if "." not in key else prefix
                dotted = key if first in Config.model_fields else f"{base}.{key}".lstrip(".")
                if "." in dotted:
                    parent = dotted.rsplit(".", 1)[0]  # "`heartbeat.url` / `url_file`"
                if (
                    dotted == f"discovery.{key}"
                    and "." not in key
                    and name_of(dotted) not in DiscoveryConfig.model_fields
                ):
                    dotted = f"discovery.caddy.{name_of(dotted)}"
                # "`io_percent` / `io_for_s`" with "`40` / `10m`": one default for each.
                mine = codes[number : number + 1] if len(keys) == len(codes) > 1 else codes
                self.default(page, line, dotted, (text, mine))

    def default(self, page: Page, line: int, dotted: str, cell: tuple[str, list[str]]) -> None:
        model: Any = Config
        *parents, name = dotted.split(".")
        for part in parents:
            annotation = model.model_fields[part].annotation if part in model.model_fields else None
            kinds = plain_types(annotation)
            kinds += [k for kind in kinds for k in getattr(kind, "__args__", ())]
            model = next((k for kind in kinds for k in plain_types(kind) if is_model(k)), None)
            if model is None:
                break
        if model is None or name not in model.model_fields:
            self.fault(page.path, line, f"the program has no setting {dotted}")
            return
        info = model.model_fields[name]
        if info.is_required() or dotted in NOT_COMPARED:
            return
        real = info.get_default(call_default_factory=True)
        if real is None or is_model(type(real)):
            return  # "none", "not set", "see description"
        text, codes = cell
        if not codes and real in ([], {}) and text.startswith("none"):
            return
        if not codes:
            self.fault(page.path, line, f"{dotted}: the default is {real!r}, the table: {text!r}")
            return
        said: Any = codes[0]
        if len(codes) > 1 and isinstance(real, list):
            said = codes  # `a`, `b`, `c`
        elif not isinstance(real, str):
            said = yaml.safe_load(said)
        elif said.startswith('"'):
            said = said.strip('"')
        kind: Any = info.annotation
        if info.metadata:
            kind = Annotated[(kind, *info.metadata)]
        try:
            written = TypeAdapter(kind).validate_python(written_out(model, {name: said})[name])
        except ValueError:
            written = said
        if _plain(written) != _plain(real):
            self.fault(
                page.path, line, f"{dotted}: the default is {_plain(real)!r}, not {codes[0]}"
            )

    # -- examples --------------------------------------------------------------------------

    def frames(self) -> None:
        for page in [*self.pages.values(), *self.others]:
            for line in page.bare:
                self.fault(
                    page.path, line, '<pre> outside of <div class="code">: too wide for a phone'
                )

    def examples(self) -> None:
        found = [
            (page.path, text, line)
            for page in [*self.pages.values(), *self.others]
            for text, line in page.yamls
        ]
        readme = self.root / "README.md"
        if readme.exists():
            text = readme.read_text(encoding="utf-8")
            for block in re.finditer(r"^```yaml\n(.*?)^```", text, re.DOTALL | re.MULTILINE):
                found.append((readme, block[1], text.count("\n", 0, block.start()) + 1))
        log = logging.getLogger("monaitoring")
        for path, text, line in found:
            said = io.StringIO()
            handler = logging.StreamHandler(said)
            handler.setLevel(logging.WARNING)
            log.addHandler(handler)
            for placeholder, filled in PLACEHOLDERS:
                text = text.replace(placeholder, filled)
            try:
                parse_config_text(text)
            except Exception as exc:  # the text of ConfigError, or of a bug: both are faults
                print(exc, file=said)
            finally:
                log.removeHandler(handler)
            if said.getvalue():
                first = said.getvalue().strip().replace("\n", " ")
                self.fault(path, line, f"the YAML example does not load cleanly: {first}")

    # -- the API and the commands ----------------------------------------------------------

    def routes(self) -> None:
        page = self.pages["/docs/api/"]
        rows = [(cells[0][0], cells[0][1]) for _, _, cells in page.rows if cells]
        app = self.root / "src/monaitoring/app.py"
        for node in ast.walk(ast.parse(app.read_text())):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            method = node.func.attr
            if method not in ("get", "post", "put", "patch", "delete") or not node.args:
                continue
            route = node.args[0]
            if not (isinstance(route, ast.Constant) and str(route.value).startswith("/api/")):
                continue
            path = re.sub(r"\{[^}]*\}", "{}", route.value)
            if not any(
                method.upper() in text and path in [_route(c) for c in _paths(codes)]
                for text, codes in rows
            ):
                self.fault(page.path, 1, f"the API table has no {method.upper()} {route.value}")

    def commands(self) -> None:
        page = self.pages["/docs/cli/"]
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.suppress(SystemExit):
            cli(["--help"])
        found = re.search(r"\{([\w,-]+)\}", said.getvalue())
        assert found, "`monaitoring --help` names no commands"
        first = " ".join(codes[0] for _, _, cells in page.rows for _, codes in cells[:1] if codes)
        for command in found[1].split(","):
            if not re.search(rf"\bmonaitoring {command}\b", first):
                self.fault(page.path, 1, f"the table has no `monaitoring {command}`")

    # -- length ----------------------------------------------------------------------------

    def length(self) -> None:
        readme = self.root / "README.md"
        if (words := len(readme.read_text(encoding="utf-8").split())) > README_WORDS:
            self.fault(readme, 1, f"{words} words, at most {README_WORDS}: make it shorter")
        start = {"/": page for page in self.others if page.path.name == "index.html"}
        for url, page in (self.pages | start).items():
            sentences = [
                line
                for text, line in page.paragraphs
                for sentence in re.split(r"(?<=[.!?])\s+", text)
                if len(sentence.split()) > 40
            ]
            paragraphs = [line for text, line in page.paragraphs if len(text.split()) > 80]
            self.limit(page, url, "words", page.words, MAX_WORDS, LONG_PAGES, 1)
            self.limit(
                page, url, "sentences over 40 words", len(sentences), 0, LONG_SENTENCES,
                sentences[-1] if sentences else 1,
            )  # fmt: skip
            self.limit(
                page, url, "paragraphs over 80 words", len(paragraphs), 0, LONG_PARAGRAPHS,
                paragraphs[-1] if paragraphs else 1,
            )  # fmt: skip

    def limit(
        self,
        page: Page,
        url: str,
        what: str,
        count: int,
        allowed: int,
        longer: dict[str, int],
        line: int,
    ) -> None:
        old = longer.get(url)
        if count > (allowed if old is None else old):
            most = allowed if old is None else old
            self.fault(page.path, line, f"{count} {what}, at most {most}: make it shorter")
        elif old is not None and count < old:
            new = f"remove {url!r}" if count <= allowed else f"write {count} for {url!r}"
            self.fault(page.path, 1, f"only {count} {what} now: {new} in scripts/check_docs.py")


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, list):
        return [_plain(v) for v in value]
    if value is None or isinstance(value, bool | int | float | dict):
        return value
    return str(value).rstrip("/")  # a parsed address ends with a slash


def name_of(dotted: str) -> str:
    return dotted.rsplit(".", 1)[-1]


def _paths(codes: list[str]) -> list[str]:
    """The paths in the first cell of an API row: "GET /api/x", "/api/y/{name}"."""
    return [word for code in codes for word in html.unescape(code).split() if word.startswith("/")]


def _route(path: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", path.split("?")[0])


def check(root: Path, *, write: bool = False) -> list[str]:
    run = Check(root)
    wanted = run.ids()
    run.map_file(wanted, write)
    run.nav()
    run.links(json.loads(wanted[wanted.index("{") : wanted.rindex(";")]))
    run.settings()
    run.frames()
    run.examples()
    run.routes()
    run.commands()
    run.length()
    return run.faults


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true", help="renew website/assets/docs-ids.js")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    faults = check(args.root.resolve(), write=args.write)
    for text in faults:
        print(text)
    print(f"{len(faults)} faults in the docs" if faults else "the docs are fine")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main())
