"""Whether the clock of this computer is right. No signals and no database: only facts.

Two sources. The kernel says whether the clock is synchronized (asked from systemd-timedated
on the system bus; chrony and ntpd count too). And every answer of a web server has a `Date`
header, so the requests that are made anyway say how far the clock is off. Nothing new is
sent. `adjtimex()` is never called: the unit's `ProtectClock=yes` would end the process.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from email.utils import parsedate_to_datetime

log = logging.getLogger(__name__)

WRONG_S = 30.0  # from here on sign-in codes stop working
AGREE_S = 5.0
MAX_AGE_S = 2 * 3600.0
MAX_ROUND_TRIP_S = 10.0
# The wall clock and the monotonic one drift apart only when somebody sets the clock (or the
# computer slept): then what was measured before says nothing.
STEP_S = 5.0
MAX_SOURCES = 50

DEST = "org.freedesktop.timedate1"
PATH = "/org/freedesktop/timedate1"
BUS_S = 10.0


@dataclass(frozen=True)
class Timedate:
    """What systemd-timedated says."""

    synchronized: bool
    ntp: bool  # a time service is switched on
    can_ntp: bool  # there is one that could be
    zone: str = ""  # the time zone of the computer, "Europe/Prague"


@dataclass(frozen=True)
class _Measured:
    host: str
    offset: float  # seconds, positive: this clock is ahead
    at: float  # monotonic
    base: float  # wall minus monotonic clock at that moment


class Measurements:
    """How far off the clock is, by the `Date` headers of the answers of outside servers."""

    def __init__(
        self,
        *,
        wall: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.wall = wall
        self.monotonic = monotonic
        # By the address that answered: many names behind one machine are one source.
        self._by_address: dict[str, _Measured] = {}

    def add(
        self,
        host: str,
        address: str,
        date: str,
        age: str,
        sent: tuple[float, float],
        received: tuple[float, float],
    ) -> None:
        """One answer; `sent` and `received` are (wall, monotonic). A server at home is not
        asked about the time: it can be wrong itself, and this computer always agrees with
        itself. An answer from a cache has an old date."""
        from .connection import is_public  # here: clients.py needs this module first

        if not is_public(address) or age.strip() not in ("", "0"):
            return
        if received[1] - sent[1] > MAX_ROUND_TRIP_S:
            return
        try:
            server = parsedate_to_datetime(date)
            if server.tzinfo is None:
                return
            # The header has whole seconds, rounded down.
            offset = (sent[0] + received[0]) / 2 - (server.timestamp() + 0.5)
        except (TypeError, ValueError, OverflowError, IndexError):
            return
        base = received[0] - received[1]
        self._by_address.pop(address, None)
        self._by_address[address] = _Measured(host, offset, received[1], base)
        while len(self._by_address) > MAX_SOURCES:
            del self._by_address[next(iter(self._by_address))]

    def _current(self) -> list[_Measured]:
        now = self.monotonic()
        base = self.wall() - now
        for address, m in list(self._by_address.items()):
            if now - m.at > MAX_AGE_S or abs(base - m.base) > STEP_S:
                del self._by_address[address]
        return list(self._by_address.values())

    def any(self) -> bool:
        return bool(self._current())

    def offset(self, synchronized: bool | None) -> float | None:
        """The offset that two sources agree on: two different outside hosts, or one and the
        kernel saying that the clock is not synchronized. None: not known. One wrong server
        alone never counts."""
        found = self._current()
        if len(found) == 1:
            return found[0].offset if synchronized is False else None
        best: list[_Measured] = []
        tie = False
        for first in found:
            group = [m for m in found if 0 <= m.offset - first.offset <= AGREE_S]
            if len({m.host for m in group}) < 2:
                continue
            if len(group) > len(best):
                best, tie = group, False
            elif len(group) == len(best) and group[0].offset != best[0].offset:
                tie = tie or not set(group) & set(best)
        if not best or tie:
            return None
        return sorted(m.offset for m in best)[len(best) // 2]


# Fed by every HTTP client (clients.py), read by the upkeep detector.
MEASUREMENTS = Measurements()


def span(seconds: float) -> str:
    """ "3 min 12 s", "2 h 5 min", "3 days 4 h"."""
    s = round(abs(seconds))
    if s < 60:
        return f"{s} s"
    if s < 3600:
        return f"{s // 60} min {s % 60} s"
    if s < 2 * 86400:
        return f"{s // 3600} h {s % 3600 // 60} min"
    return f"{s // 86400} days {s % 86400 // 3600} h"


def today(now: datetime | None = None) -> str:
    """The date as this computer has it, "25 December 2026"."""
    local = (now or datetime.now()).astimezone()
    return f"{local.day} {local:%B %Y}"


async def read_timedate(bus_address: str | None = None) -> Timedate | None:
    """Ask systemd-timedated, on a connection of its own (it is started by the question and
    ends again after 30 s). None: there is no bus or no answer, as in a container."""
    from dbus_fast import BusType, Message, MessageType
    from dbus_fast.aio import MessageBus
    from dbus_fast.errors import DBusFastError

    bus = None
    try:
        async with asyncio.timeout(BUS_S):
            bus = MessageBus(bus_address=bus_address, bus_type=BusType.SYSTEM)
            await bus.connect()
            # A bus that goes away leaves its error in a future that nobody reads.
            lost = getattr(bus, "_disconnect_future", None)
            if lost is not None:
                lost.add_done_callback(lambda f: f.cancelled() or f.exception())
            reply = await bus.call(
                Message(
                    destination=DEST,
                    path=PATH,
                    interface="org.freedesktop.DBus.Properties",
                    member="GetAll",
                    signature="s",
                    body=[DEST],
                )
            )
        if reply is None or reply.message_type is MessageType.ERROR:
            return None
        values = {k: v.value for k, v in reply.body[0].items()}
        return Timedate(
            bool(values["NTPSynchronized"]),
            bool(values.get("NTP", False)),
            bool(values.get("CanNTP", False)),
            str(values.get("Timezone", "")),
        )
    except (OSError, EOFError, TimeoutError, ValueError, KeyError, DBusFastError) as exc:
        log.debug("cannot ask timedated (%s)", type(exc).__name__)
        return None
    finally:
        if bus is not None:
            bus.disconnect()
