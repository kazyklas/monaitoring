"""Short ways of writing a value in the config, turned into the long way before it is checked.

What a person clearly meant is accepted, without a message:

- a section, list or table with nothing below it (mostly: all its lines are commented out) is
  like a key that is not there;
- one value, or one section, where a list is expected is a list with this one entry (but not
  a text that looks like several values: `a.lan, b.lan`, or lines without their dashes);
- a key that ends in `_percent` may have a "%", one in `_s` a unit (`5m`), one in `_days` a "d".

Nothing is guessed for a single value with nothing behind it: it stays an error. A text that
is none of these forms is left alone, for config_errors.py to word the mistake.
"""

from __future__ import annotations

import re
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, get_args, get_origin

from pydantic import BaseModel

from .config_errors import SeveralLines, is_model, is_one_entry, plain_types

# No longer text is a value of these forms. It also keeps pydantic from reading thousands of
# digits as "infinite" seconds.
_LONGEST = 100

_PERCENT = re.compile(r"\s*([0-9]{1,20}(?:\.[0-9]{1,20})?)\s*%\s*", re.ASCII)
_DAYS = re.compile(r"\s*([0-9]{1,9})\s*(?:d|(?i:days?))\s*", re.ASCII)
# The one-letter units in small letters only: "5M" could mean months.
_PART = re.compile(
    r"\s*([0-9]{1,12}(?:\.[0-9]{1,9})?)\s*"
    r"((?i:milliseconds?|days?|hours?|hrs?|minutes?|mins?|seconds?|secs?)|ms|d|h|m|s)\s*",
    re.ASCII,
)
_SECONDS = {"d": Decimal(86400), "h": Decimal(3600), "m": Decimal(60), "s": Decimal(1)}


_BETWEEN = re.compile(r"[\s,;]+")
_PLACE = re.compile(r"/|[A-Za-z][A-Za-z0-9+.-]{0,30}://")


class Words:
    """Marks a list of single words (host names, units, addresses). A space or a comma cannot
    be right in them, so `a b` and `a, b` are several values, not one odd entry."""


def written_out(model: type[BaseModel], data: dict[Any, Any]) -> dict[Any, Any]:
    """`data`, the keys of one section, written the long way."""
    data = dict(data)
    for name, field in model.model_fields.items():
        if name not in data:
            continue
        value = data[name]
        if value is None:
            # Where null means something for one value (`expire_after_s`), it is kept.
            if _holds_entries(field.annotation):
                del data[name]
        elif name.endswith("_percent"):
            data[name] = _percent(value)
        elif name.endswith("_s"):
            data[name] = written_seconds(value)
        elif name == "days" or name.endswith("_days"):
            data[name] = _days(value)
        else:
            data[name] = _shaped(field.annotation, value, Words in field.metadata)
    return data


def _holds_entries(annotation: Any) -> bool:
    """A section, a list or a table: something that is written below its key."""
    return any(is_model(k) or get_origin(k) in (list, dict) for k in plain_types(annotation))


def _shaped(annotation: Any, value: Any, words: bool) -> Any:
    kinds = plain_types(annotation)
    # A word of its own beside a list ("auto") is not a list with one entry.
    if any(get_origin(k) is Literal and value in get_args(k) for k in kinds):
        return value
    for kind in kinds:
        if get_origin(kind) is list and not isinstance(value, list):
            item = get_args(kind)[0]
            if is_model(plain_types(item)[0]):
                if is_one_entry(item, value):
                    return [value]
            elif _is_one_value(value, words):
                return [value]
        elif get_origin(kind) is dict and isinstance(value, dict):
            item = get_args(kind)[1]
            return {
                key: _shaped(item, entry, False)
                for key, entry in value.items()
                if entry is not None or not _holds_entries(item)
            }
    return value


def _is_one_value(value: Any, words: bool) -> bool:
    """Is `value` clearly one entry? In doubt no: a real list can hold every text."""
    if not isinstance(value, str):
        return isinstance(value, int | float | Path) and not isinstance(value, bool)
    text = value.strip()
    # Lines without dashes, or a dash without the space behind it.
    if not text or isinstance(value, SeveralLines) or "\n" in value or text[0] == "-":
        return False
    parts = _BETWEEN.split(text, maxsplit=2)
    if words:
        return len(parts) == 1
    # Free text may hold spaces and commas, but not one path or address behind another.
    return len(parts) == 1 or not all(_PLACE.match(part) for part in parts[:2])


def _percent(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    if len(value) > _LONGEST:
        return ""
    found = _PERCENT.fullmatch(value)
    return float(found[1]) if found else value


def _days(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    if len(value) > _LONGEST:
        return ""
    found = _DAYS.fullmatch(value)
    return int(found[1]) if found else value


def written_seconds(value: Any) -> Any:
    """`90s`, `5m`, `1h30m`, `5 minutes` as a number of seconds; anything else unchanged."""
    if not isinstance(value, str):
        return value
    if len(value) > _LONGEST:
        return ""
    total, position, before = Decimal(0), 0, None
    while position < len(value):
        part = _PART.match(value, position)
        if part is None:
            return value
        unit = part[2].lower()
        size = Decimal("0.001") if unit.startswith(("ms", "mil")) else _SECONDS[unit[0]]
        if before is not None and size >= before:  # "5m5m" and "30m1h" are typing mistakes
            return value
        total, position, before = total + Decimal(part[1]) * size, part.end(), size
    if before is None:
        return value
    return int(total) if total == total.to_integral_value() else float(total)


_BYTES = re.compile(r"\s*([0-9]{1,15}(?:\.[0-9]{1,6})?)\s*([A-Za-z]{0,3})\s*", re.ASCII)
# Every unit is 1024 times the one before: "MB" is read as "MiB", as `ls -lh` writes it.
_BYTE_UNITS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
}


def written_bytes(value: Any) -> Any:
    """`500K`, `10M`, `1.5G` or a number of bytes as a number of bytes; anything else
    unchanged (the caller then says what it expects)."""
    if not isinstance(value, str) or len(value) > _LONGEST:
        return value
    found = _BYTES.fullmatch(value)
    if found is None or found[2].lower() not in _BYTE_UNITS:
        return value
    return int(Decimal(found[1]) * _BYTE_UNITS[found[2].lower()])
