"""The docs are one page for each topic: all of them as one text, for tests that do not care
where a topic is. The guides are a page of their own. Links and ids: scripts/check_docs.py."""

from __future__ import annotations

from pathlib import Path

DOCS = Path(__file__).parents[1] / "website" / "docs"


def docs_text() -> str:
    pages = sorted(p for p in DOCS.glob("**/index.html") if p.parent.name != "guides")
    return "\n".join(p.read_text(encoding="utf-8") for p in pages)
