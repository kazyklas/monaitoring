"""The local time of the computer: the next and the last time of a wall clock time, and in the
container image the time zone of the computer for the whole process.

The image is in UTC. systemd knows the zone of the computer (over `/run/dbus`, which
compose.yaml mounts), so every time in a message and `digest.at` mean the clock on the wall.
A `TZ` that the owner set wins. Outside of the image nothing is done."""

from __future__ import annotations

import asyncio
import logging
import os
import time
import zoneinfo
from collections.abc import Awaitable, Callable
from datetime import date, datetime, timedelta
from datetime import time as wall_time

from .clock import Timedate, read_timedate
from .host import in_image

log = logging.getLogger(__name__)

AGAIN_S = 3600.0  # not often: each question starts timedated on the computer


def on_day(day: date, at: str) -> datetime:
    """`at` (HH:MM) on that day, on the wall clock. A time that the day does not have (the
    clocks go forward) is the one an hour later; a time it has twice is the first."""
    hour, minute = (int(x) for x in at.split(":"))
    # From the plain date and time: an offset kept from another day would be an hour off.
    return datetime.combine(day, wall_time(hour, minute)).astimezone()


def next_run(now: datetime, at: str) -> datetime:
    """The next local time `at` (HH:MM) after `now` (aware)."""
    day = now.astimezone().date()
    while (run := on_day(day, at)) <= now:
        day += timedelta(days=1)
    return run


def last_run(now: datetime, at: str) -> datetime:
    """The newest local time `at` that is not after `now`."""
    day = now.astimezone().date()
    while (run := on_day(day, at)) > now:
        day -= timedelta(days=1)
    return run


class HostZone:
    def __init__(self, *, ask: Callable[[], Awaitable[Timedate | None]] = read_timedate) -> None:
        self.ask = ask
        # Decided now: later `TZ` is set by this class itself.
        self.follows = in_image() and not os.environ.get("TZ")
        self._said = ""

    async def apply(self, wait_s: float | None = None) -> bool:
        """Take over the zone of the computer. False: not known; what was set stays."""
        if not self.follows:
            return False
        try:
            async with asyncio.timeout(wait_s):
                found = await self.ask()
        except TimeoutError:
            return False
        name = found.zone if found else ""
        try:
            zoneinfo.ZoneInfo(name)  # refuses paths and unknown names
        except (KeyError, ValueError, OSError):
            return False
        if os.environ.get("TZ") != name:
            os.environ["TZ"] = name  # also for the programs that are started
            time.tzset()
        self._say(f"times are in {name}, as on the computer")
        return True

    async def follow(self) -> None:
        """Ask again, also after the computer got another zone."""
        while True:
            # Silent about UTC with a mounted /etc/localtime, which gives another time.
            if not await self.apply() and not self._said and not (time.timezone or time.daylight):
                self._say("times are in UTC: set TZ in compose.yaml, for example TZ: Europe/Prague")
            await asyncio.sleep(AGAIN_S)

    def _say(self, line: str) -> None:
        if line != self._said:
            self._said = line
            log.info(line)
