"""What kind of line a log line is, so that "the same error again" can be told from a new one.

Only a hash of the kind is kept, never the text. This runs on the event loop over every
error line, so the work for one line has a fixed limit.
"""

from __future__ import annotations

import hashlib
import re

# Enough for the 80 characters that count, also after long paths have been replaced.
_READ_CHARS = 512
_PATTERN_CHARS = 80
# Text in quotes. A `'` inside a word ("can't") is no quote.
_QUOTED = re.compile(r""""[^"]*"|(?<!\w)'[^']*'(?!\w)|`[^`]*`""")
# A word is what stands between spaces and the usual punctuation around values.
_WORD = re.compile(r"[^\s=,;:()\[\]{}<>|]+")
_DIGIT = re.compile(r"\d")


def _placeholder(found: re.Match[str]) -> str:
    word = found[0]
    if "/" in word:
        return "<path>"
    # Numbers, addresses, ids and UUIDs: every word that has a digit in it.
    return "#" if _DIGIT.search(word) else word


def pattern_of(message: str) -> str:
    """The first line of `message` with what changes from time to time taken out."""
    head = message[:_READ_CHARS].lstrip()
    line, newline, _ = head.partition("\n")
    text = _QUOTED.sub('""', line)
    if not newline and len(message) > _READ_CHARS:
        # A quote that is closed only after the cut: what is in it must not count.
        text = re.split(r'(?<!")"(?!")|`', text, maxsplit=1)[0]
    text = _WORD.sub(_placeholder, text)
    return " ".join(text.split()).lower()[:_PATTERN_CHARS]


def pattern_hash(message: str) -> str:
    text = pattern_of(message).encode("utf-8", "replace")
    return hashlib.blake2b(text, digest_size=8).hexdigest()
