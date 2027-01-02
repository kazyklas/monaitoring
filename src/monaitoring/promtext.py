"""Reads the text format of Prometheus exporters (the answer of `/metrics`) for the checks of
checks.py, and the short selector that a check writes (`tank_level_percent{tank="roof"}`).

Only what a check needs: names, labels and one value. There is no query language: a
selector is one name with optional exact label values. Timestamps are read and ignored,
because the check looks at the answer when it arrives.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

NAME = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
LABEL = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
# Plain numbers, plus the words the format allows (`NaN`, `+Inf`, `-Inf`, `Inf`).
# Plain numbers, and the words of the format in any case (`NaN`, `+Inf`, `-inf`, `Infinity`).
NUMBER = re.compile(
    r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\Z|[+-]?(?:inf|infinity|nan)\Z", re.IGNORECASE
)
ESCAPES = {"\\": "\\", '"': '"', "n": "\n"}


class FormatError(ValueError):
    """The text is not Prometheus text, or a selector is not one. The message says what is
    wrong in general, never a value from the text."""


@dataclass(frozen=True)
class Selector:
    name: str
    labels: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Sample:
    name: str
    labels: dict[str, str]
    value: float  # NaN when the exporter says so


def _head(text: str, pos: int) -> tuple[str, dict[str, str], int]:
    """The name and the labels at `pos`, and the position after them."""
    found = NAME.match(text, pos)
    if found is None:
        raise FormatError("a name of a metric is missing")
    name, pos = found.group(), found.end()
    labels: dict[str, str] = {}
    if pos < len(text) and text[pos] == "{":
        pos += 1
        while True:
            while pos < len(text) and text[pos] == " ":
                pos += 1
            if pos < len(text) and text[pos] == "}":
                return name, labels, pos + 1
            found = LABEL.match(text, pos)
            if found is None or text[found.end() : found.end() + 2] != '="':
                raise FormatError('a label is not written as name="value"')
            key, pos = found.group(), found.end() + 2
            value: list[str] = []
            while True:
                if pos >= len(text):
                    raise FormatError("a label value is not closed")
                char = text[pos]
                if char == '"':
                    pos += 1
                    break
                if char == "\\":
                    if pos + 1 >= len(text) or text[pos + 1] not in ESCAPES:
                        raise FormatError("a label value has a wrong escape")
                    value.append(ESCAPES[text[pos + 1]])
                    pos += 2
                    continue
                value.append(char)
                pos += 1
            labels[key] = "".join(value)
            while pos < len(text) and text[pos] == " ":
                pos += 1
            if pos < len(text) and text[pos] == ",":
                pos += 1
            elif pos < len(text) and text[pos] != "}":
                raise FormatError("labels are not separated by commas")
    return name, labels, pos


def parse_selector(text: str) -> Selector:
    """`name` or `name{label="value", ...}`. Raises `FormatError`."""
    name, labels, end = _head(text, 0)
    if end != len(text):
        raise FormatError("the selector has text after the labels")
    return Selector(name, tuple(sorted(labels.items())))


def read_samples(text: str) -> list[Sample]:
    """Every sample of a `/metrics` answer. Comments, empty lines and lines that are not
    understood are skipped: one odd line must not silence the others. A page with lines
    but none that could be read is not Prometheus text: `FormatError`. An empty page is
    valid: the metric is just not in it."""
    samples: list[Sample] = []
    lines = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        lines += 1
        try:
            samples.append(_sample(line))
        except FormatError:
            continue
    if lines and not samples:
        raise FormatError("no line of the page is a sample")
    return samples


def _sample(line: str) -> Sample:
    name, labels, pos = _head(line, 0)
    parts: list[str] = []
    for part in line[pos:].split():  # tabs and spaces alike
        if part.startswith("#"):  # an OpenMetrics exemplar follows: not read
            break
        parts.append(part)
    if not parts or len(parts) > 2:
        raise FormatError("a sample has no value, or too many parts")
    if not NUMBER.match(parts[0]):
        raise FormatError("a value is not a number")
    if len(parts) == 2 and not NUMBER.match(parts[1]):
        raise FormatError("a timestamp is not a number")
    return Sample(name, labels, float(parts[0]))


def select(samples: list[Sample], selector: Selector) -> list[Sample]:
    """The samples with the name of `selector` whose labels have its values. A sample may
    have more labels than the selector."""
    wanted = dict(selector.labels)
    return [
        sample
        for sample in samples
        if sample.name == selector.name
        and all(sample.labels.get(key) == value for key, value in wanted.items())
    ]
