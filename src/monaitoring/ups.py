"""Ask a UPS program how the UPS is: NUT (`upsd`) or `apcupsd`, over the network.

Only reads: `LIST UPS`, `LIST VAR` and `LOGOUT` for NUT, `status` for apcupsd. No login, and
never a command to a UPS. One connection for each look, with one time limit and one size
limit for all of it: the other side may hang or never stop. Names and models are text of
strangers: the caller redacts them.
"""

from __future__ import annotations

import asyncio
import math
import re
from dataclasses import dataclass

from .models import one_line

NUT = "nut"
APCUPSD = "apcupsd"
TIMEOUT_S = 5.0
MAX_BYTES = 64 * 1024
MOST_UPS = 8

# Why there is no answer.
ABSENT = "absent"  # nobody there
DENIED = "denied"  # the server does not let this computer ask
GARBAGE = "garbage"  # something else listens there
NO_CONTACT = "no contact"  # the server answers, but has no contact to the UPS

_VAR = re.compile(r'VAR (\S+) (\S+) "((?:[^"\\]|\\.)*)"')
_NAME = re.compile(r'[^\s"\\]{1,64}')
_ESCAPE = re.compile(r"\\(.)")


@dataclass(frozen=True)
class Reading:
    """One UPS. `flags` are NUT's words (OL, OB, LB, RB, OVER, CAL, FSD)."""

    name: str
    model: str = ""
    flags: frozenset[str] = frozenset()
    charge: float | None = None  # percent
    runtime_s: float | None = None
    load: float | None = None  # percent
    failure: str = ""  # NO_CONTACT: nothing else is known


@dataclass(frozen=True)
class Answer:
    units: tuple[Reading, ...] = ()
    failure: str = ""  # ABSENT, DENIED or GARBAGE; then there are no units


class _Bad(Exception):
    def __init__(self, failure: str) -> None:
        super().__init__(failure)
        self.failure = failure


def _number(text: str | None, most: float, factor: float = 1) -> float | None:
    """The first word of `text` as a number from 0 to `most`, else None."""
    try:
        value = float((text or "").split()[0]) * factor
    except (ValueError, IndexError):
        return None
    return value if math.isfinite(value) and 0 <= value <= most else None


def _reading(name: str, model: str, status: str, charge: str | None, runtime: str | None,
             load: str | None, runtime_factor: float = 1) -> Reading:  # fmt: skip
    return Reading(
        name=name,
        model=one_line(model, 60),
        flags=frozenset(status.split()[:16]),
        charge=_number(charge, 100),
        runtime_s=_number(runtime, 1e7, runtime_factor),
        load=_number(load, 1000),
    )


class _Wire:
    """A connection that gives at most `MAX_BYTES`."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        self.left = MAX_BYTES

    def _count(self, data: bytes) -> bytes:
        self.left -= len(data)
        if self.left < 0:
            raise _Bad(GARBAGE)
        return data

    async def line(self) -> str:
        data = self._count(await self.reader.readline())
        if not data.endswith(b"\n"):
            raise _Bad(GARBAGE)
        return data.decode(errors="replace").rstrip("\r\n")

    async def exactly(self, size: int) -> bytes:
        if size > self.left:
            raise _Bad(GARBAGE)
        return self._count(await self.reader.readexactly(size))


async def _nut_list(wire: _Wire, what: str) -> list[str]:
    wire.writer.write(f"LIST {what}\n".encode())
    first = await wire.line()
    if first.startswith("ERR "):
        error = first.split()[1:2]
        if error == ["ACCESS-DENIED"]:
            raise _Bad(DENIED)
        if error in (["DATA-STALE"], ["DRIVER-NOT-CONNECTED"]):
            raise _Bad(NO_CONTACT)
        raise _Bad(GARBAGE)
    if first != f"BEGIN LIST {what}":
        raise _Bad(GARBAGE)
    lines = []
    while (line := await wire.line()) != f"END LIST {what}":
        lines.append(line)
    return lines


async def _ask_nut(wire: _Wire) -> Answer:
    names = []
    for line in await _nut_list(wire, "UPS"):
        parts = line.split(" ", 2)
        if len(parts) > 1 and parts[0] == "UPS" and _NAME.fullmatch(parts[1]):
            names.append(parts[1])
    units = []
    for name in names[:MOST_UPS]:
        try:
            lines = await _nut_list(wire, f"VAR {name}")
        except _Bad as bad:
            if bad.failure != NO_CONTACT:
                raise
            units.append(Reading(name, failure=NO_CONTACT))
            continue
        found = {}
        for line in lines:
            if match := _VAR.fullmatch(line):
                found[match[2]] = _ESCAPE.sub(r"\1", match[3])
        model = found.get("device.model") or found.get("ups.model") or ""
        units.append(
            _reading(
                name,
                model,
                found.get("ups.status", ""),
                found.get("battery.charge"),
                found.get("battery.runtime"),
                found.get("ups.load"),
            )
        )
    wire.writer.write(b"LOGOUT\n")
    return Answer(tuple(units))


_APC_FLAGS = {
    "ONLINE": "OL",
    "ONBATT": "OB",
    "LOWBATT": "LB",
    "REPLACEBATT": "RB",
    "OVERLOAD": "OVER",
    "CAL": "CAL",
}


async def _ask_apcupsd(wire: _Wire) -> Answer:
    wire.writer.write(b"\x00\x06status")
    found: dict[str, str] = {}
    while size := int.from_bytes(await wire.exactly(2), "big"):
        key, sep, value = (await wire.exactly(size)).decode(errors="replace").partition(":")
        if sep:
            found[key.strip()] = value.strip()
    status = found.get("STATUS")
    if status is None:
        raise _Bad(GARBAGE)
    name = found.get("UPSNAME", "")
    if "COMMLOST" in status.split():
        return Answer((Reading(name, failure=NO_CONTACT),))
    flags = [_APC_FLAGS.get(word, "") for word in status.split()]
    if "SHUTTING DOWN" in status:
        flags.append("FSD")
    unit = _reading(
        name,
        found.get("MODEL", ""),
        " ".join(flags),
        found.get("BCHARGE"),
        found.get("TIMELEFT"),
        found.get("LOADPCT"),
        runtime_factor=60,
    )
    return Answer((unit,))


async def ask(kind: str, host: str, port: int) -> Answer:
    """What the program at this address says. Never raises for anything it can do."""
    writer = None
    try:
        async with asyncio.timeout(TIMEOUT_S):
            reader, writer = await asyncio.open_connection(host, port, limit=MAX_BYTES)
            wire = _Wire(reader, writer)
            return await (_ask_nut if kind == NUT else _ask_apcupsd)(wire)
    except _Bad as bad:
        # DATA-STALE for the whole list: the program has no contact to any of them.
        return Answer(failure=ABSENT if bad.failure == NO_CONTACT else bad.failure)
    except (OSError, TimeoutError, asyncio.IncompleteReadError, UnicodeError):
        return Answer(failure=ABSENT)
    except ValueError:  # a line longer than the limit
        return Answer(failure=GARBAGE)
    finally:
        if writer is not None:
            writer.close()
