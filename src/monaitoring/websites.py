"""The pieces of evidence about a website that is down: the text of its page, the lines of
the proxy's log that are about it, and the program that renews its certificate. Plain
functions; `evidence.py` collects with them."""

from __future__ import annotations

import re
import textwrap
from collections.abc import Callable, Iterable
from html.parser import HTMLParser

PAGE_BYTES = 16 * 1024
PAGE_CHARS = 500
PROXY_LINES = 40
OTHER_ERRORS = 10  # of the proxy, that do not name the website
RENEWAL_LINES = 30
_PROXY_ERROR = re.compile(
    r"error|\bfail|refused|timed? ?out|unreachable|no such host|(?<![\d.])50[234]\b", re.I
)
# Units that renew certificates: the first that fits is taken. NixOS 25.11 and newer have two
# for every certificate: "order-renew" asks for it, the other one only prepares.
_RENEWERS = tuple(
    re.compile(rf"{tool}(?:[-@_.](?P<rest>.+))?\.service")
    for tool in (
        "acme-order-renew",
        "acme(?!-selfsigned)",
        r"(?:snap\.)?certbot",
        "lego",
        "dehydrated",
        "caddy",
    )
)
# Caddy says everything in one log: what is about certificates (journalctl searches for it).
CERTIFICATE_WORDS = "certif|acme|renew|obtain"


class _Text(HTMLParser):
    _SKIPPED = ("script", "style", "template", "svg")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._skip += tag in self._SKIPPED

    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIPPED and self._skip:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.out.append(data)


def is_text(content_type: str) -> bool:
    kind = content_type.partition(";")[0].strip().lower()
    return kind.startswith("text/") or kind == "application/json" or kind.endswith("+json")


def page_text(
    body: str, content_type: str, redact: Callable[[str], str], *, cut: bool = False
) -> list[str]:
    """The start of a page as a model reads it: no tags, scripts or repeated blanks, and at
    most `PAGE_CHARS`. `cut`: the body is only the start of the page."""
    if "html" in content_type.lower():
        reader = _Text()
        # Not closed: what is left unread is a tag or a script that does not end here.
        reader.feed(body)
        body = " ".join(reader.out)
    words = body.split()
    if cut and words:
        words.pop()  # half of a word, maybe half of a secret
    # Redacted before it is cut: a cut secret no longer looks like one.
    text = redact(" ".join(words))[:PAGE_CHARS]
    return textwrap.wrap(text, 200)


def proxy_lines(lines: list[str], names: Iterable[str], *, others: int = 0) -> list[str]:
    """What the proxy's log says about a website that is down, at most `PROXY_LINES`, in
    their order. A busy website is named in thousands of lines, and one of them says why it
    is down: so first the errors that name it, then at most `others` errors that do not,
    then what else names it. Of each the newest."""
    wanted = [n.lower() for n in names if n]
    failed: list[int] = []
    other: list[int] = []
    naming: list[int] = []
    for i, line in enumerate(lines):
        named = any(n in line.lower() for n in wanted)
        if _PROXY_ERROR.search(line):
            (failed if named else other).append(i)
        elif named:
            naming.append(i)
    chosen = other[max(0, len(other) - others) :]
    chosen += failed[-(PROXY_LINES - len(chosen)) :]
    room = PROXY_LINES - len(chosen)
    chosen += naming[max(0, len(naming) - room) :]
    return [lines[i] for i in sorted(chosen)]


def certificate_lines(lines: list[str], names: Iterable[str]) -> list[str]:
    """What a proxy that renews certificates by itself says about the one for these names,
    the newest `RENEWAL_LINES`."""
    wanted = [n.removeprefix("*.").lower() for n in names if n]
    about = [
        line
        for line in lines
        if re.search(CERTIFICATE_WORDS, line, re.I) and any(n in line.lower() for n in wanted)
    ]
    return about[-RENEWAL_LINES:]


def _renews(unit: str) -> tuple[int, str] | None:
    """(rank, the website in its name or "" for all) of a unit that renews certificates."""
    for rank, pattern in enumerate(_RENEWERS):
        if found := pattern.fullmatch(unit):
            rest = (found["rest"] or "").lower().removeprefix("renew-")
            if "." in rest:
                return rank, rest
            # `acme-setup.service` and the like prepare something for the others.
            return None if rest and unit.startswith("acme") else (rank, "")
    return None


def renewal_unit(units: Iterable[str], names: Iterable[str]) -> str:
    """The unit that most likely renews the certificate for these names, or ""."""
    found = sorted((*renews, u) for u in units if (renews := _renews(u)) is not None)
    for name in names:
        for _, website, unit in found:
            if website and website == name.removeprefix("*.").lower():
                return unit
    if unit := next((u for _, website, u in found if not website), ""):
        return unit
    # The unit of another website says nothing about this one. A single one may be right: a
    # certificate can be for many names, and only a few of them are known here.
    return found[0][2] if len({website for _, website, _ in found}) == 1 else ""
