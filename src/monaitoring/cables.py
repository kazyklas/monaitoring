"""The network cable of the default route: slower than before, a link that comes and goes,
damaged packets.

Read from `/sys/class/net` only. Only real wired cards: not Wi-Fi, not a bridge or a tunnel.
The counters of the last hour are in memory; the highest speed seen and the problems that are
reported are in the `Memory` of connection.py, which the network detector writes down.
"""

from __future__ import annotations

import errno
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .connection import Memory, clean_name, is_wifi, virtual
from .models import utcnow

HOUR_S = 3600.0
SLOW_LOOKS = 3
SETTLE_S = 120.0  # after a link came up its speed may still change
CHANGES = 6  # three times lost and back
ERRORS = 100
ERRORS_PER_PACKET = 10_000  # and more than one in this many packets
SAMPLE_S = 50.0  # no more often than this, however often the detector looks
INTERFACES_KEPT = 16
_HARDWARE_ETHERNET = 1
_UP = 0x1


@dataclass(frozen=True)
class Cable:
    """The problem of one interface's cable. No problem: `message` is empty."""

    interface: str
    message: str = ""
    more: str = ""


@dataclass(frozen=True)
class Reading:
    """What `/sys` says about one interface."""

    exists: bool
    wired: bool = False
    carrier: str | None = None  # "1", "0", "off" while switched off, None when unreadable
    changes: int | None = None
    ifindex: int | None = None
    flags: str = "0"
    speed: int | None = None
    crc: int | None = None
    packets: int | None = None


@dataclass
class _Seen:
    since: float
    carrier: int | None = None
    changes: int | None = None
    ifindex: int | None = None
    up_at: float = 0.0
    slow: int = 0
    changed_at: float = float("-inf")
    # (monotonic, carrier_changes) and (monotonic, rx_crc_errors, rx_packets)
    flaps: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=200))
    errors: deque[tuple[float, int, int]] = field(default_factory=lambda: deque(maxlen=200))


def _text(path: Path) -> str | None:
    try:
        return path.read_text(errors="replace").strip()
    except OSError as exc:
        return "off" if exc.errno == errno.EINVAL else None


def _number(path: Path) -> int | None:
    text = _text(path)
    return int(text) if text is not None and text.isdigit() else None


def asleep_s() -> float:
    """How long this computer has slept since its start: only one of the clocks counts it."""
    both = time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))
    return both - time.monotonic()


class Cables:
    def __init__(
        self,
        memory: Memory,
        sys_net: Path = Path("/sys/class/net"),
        clock: Callable[[], float] = time.monotonic,
        asleep: Callable[[], float] = asleep_s,
    ) -> None:
        self.memory = memory
        self.sys_net = sys_net
        self.clock = clock
        self.asleep = asleep
        self._slept = asleep()
        self._woke = float("-inf")
        self._seen: dict[str, _Seen] = {}

    def wired(self, name: str) -> bool:
        base = self.sys_net / name
        return (
            not virtual(name)
            and (base / "device").exists()
            and _number(base / "type") == _HARDWARE_ETHERNET
            and not is_wifi(self.sys_net, name)
        )

    def names(self, route_interfaces: list[str]) -> list[str]:
        """What to read: the default route's, and those with a problem that is open."""
        found = dict.fromkeys(clean_name(n) for n in [*route_interfaces, *self.memory.bad])
        return [n for n in found if n][:INTERFACES_KEPT]

    def read(self, names: list[str]) -> dict[str, Reading]:
        """Reads files only, so that it can run in a thread: a driver that crashed can
        block them."""
        found: dict[str, Reading] = {}
        for name in names:
            base = self.sys_net / name
            if not base.exists():
                found[name] = Reading(exists=False)
                continue
            if not self.wired(name):
                found[name] = Reading(exists=True)
                continue
            carrier = _text(base / "carrier")
            found[name] = Reading(
                exists=True,
                wired=True,
                carrier=carrier,
                changes=_number(base / "carrier_changes"),
                ifindex=_number(base / "ifindex"),
                flags=_text(base / "flags") or "0",
                speed=_number(base / "speed") if carrier == "1" else None,
                crc=_number(base / "statistics" / "rx_crc_errors"),
                packets=_number(base / "statistics" / "rx_packets"),
            )
        return found

    def look(
        self, readings: dict[str, Reading], resolved: Callable[[str, datetime], bool]
    ) -> tuple[list[Cable], list[str]]:
        """What to report about each cable, and the interfaces that are gone. `resolved` says
        whether a person pressed Resolve on the problem of an interface since a time."""
        slept = self.asleep()
        if slept - self._slept > 1:
            self._woke = self.clock()
        self._slept = slept
        out: list[Cable] = []
        gone: list[str] = []
        for name, reading in readings.items():
            if not reading.exists:
                if self.memory.bad.pop(name, None) is not None:
                    gone.append(name)
                self._seen.pop(name, None)
            elif reading.wired:
                out.append(self._one(name, reading, resolved))
        return out, gone

    def _one(self, name: str, reading: Reading, resolved: Callable[[str, datetime], bool]) -> Cable:
        now = self.clock()
        seen = self._seen.get(name)
        if seen is None:
            if len(self._seen) >= INTERFACES_KEPT:
                self._seen.clear()
            seen = self._seen[name] = _Seen(since=now)
        carrier_text = reading.carrier
        carrier = 1 if carrier_text == "1" else 0 if carrier_text == "0" else None
        changes, ifindex = reading.changes, reading.ifindex
        switched_off = carrier_text == "off" or not int(reading.flags, 16) & _UP

        restarted = seen.ifindex is not None and ifindex != seen.ifindex
        if seen.changes is not None and changes is not None and changes < seen.changes:
            restarted = True  # the counter starts again: the driver was loaded again
        # Every sleep takes the link down and brings it back some seconds after waking up.
        woke = now - self._woke < SETTLE_S
        if restarted or switched_off or woke:
            seen.flaps.clear()
            seen.errors.clear()
        if carrier != seen.carrier or changes != seen.changes:
            seen.up_at = now
        if seen.changes is not None and changes != seen.changes and not (restarted or woke):
            seen.changed_at = now
        seen.carrier, seen.changes, seen.ifindex = carrier, changes, ifindex

        bad = dict(self.memory.bad.get(name, {}))
        speed = reading.speed
        if speed:
            top = self.memory.speeds.get(name, 0)
            if speed > top and (name in self.memory.speeds or len(self.memory.speeds) < 16):
                self.memory.speeds[name] = top = speed
            if speed >= top:
                seen.slow = 0
                bad.pop("slow", None)
            elif now - seen.up_at >= SETTLE_S:
                seen.slow += 1
                if seen.slow >= SLOW_LOOKS:
                    bad.setdefault("slow", utcnow().isoformat())

        flapped = self._flaps(seen, now, changes, switched_off)
        if flapped >= CHANGES:
            bad.setdefault("flaps", utcnow().isoformat())
        elif "flaps" in bad and now - max(seen.changed_at, seen.since) >= HOUR_S:
            del bad["flaps"]

        errors = self._errors(seen, now, reading, switched_off)
        if errors:
            bad.setdefault("errors", utcnow().isoformat())
        elif "errors" in bad and now - seen.since >= HOUR_S:
            del bad["errors"]

        if bad and resolved(name, min(datetime.fromisoformat(t) for t in bad.values())):
            # "That is right so": this speed is the normal one from now on.
            if speed:
                self.memory.speeds[name] = speed
            seen.slow = 0
            seen.flaps.clear()
            seen.errors.clear()
            bad = {}
        if bad:
            self.memory.bad[name] = bad
        else:
            self.memory.bad.pop(name, None)
        return self._describe(name, bad, speed, flapped, errors)

    def _flaps(self, seen: _Seen, now: float, changes: int | None, off: bool) -> int:
        """How often the link changed within the last hour."""
        if changes is None or off:
            return 0
        if not seen.flaps or now - seen.flaps[-1][0] >= SAMPLE_S or changes != seen.flaps[-1][1]:
            seen.flaps.append((now, changes))
        while seen.flaps and now - seen.flaps[0][0] > HOUR_S:
            seen.flaps.popleft()
        return changes - seen.flaps[0][1] if seen.flaps else 0

    def _errors(self, seen: _Seen, now: float, reading: Reading, off: bool) -> int:
        """Damaged packets of the last hour, when they are many; else 0."""
        crc, packets = reading.crc, reading.packets
        if crc is None or packets is None or off:
            return 0
        if seen.errors and (crc < seen.errors[-1][1] or packets < seen.errors[-1][2]):
            seen.errors.clear()  # the counters started again
        if not seen.errors or now - seen.errors[-1][0] >= SAMPLE_S:
            seen.errors.append((now, crc, packets))
        while seen.errors and now - seen.errors[0][0] > HOUR_S:
            seen.errors.popleft()
        if not seen.errors:
            return 0
        _, first_crc, first_packets = seen.errors[0]
        more, of = crc - first_crc, packets - first_packets
        return more if more >= ERRORS and more * ERRORS_PER_PACKET > of else 0

    def _describe(
        self, name: str, bad: dict[str, str], speed: int | None, flapped: int, errors: int
    ) -> Cable:
        probably = "Probably a bad cable or plug."
        if "flaps" in bad:
            times = f"{flapped // 2} times in an hour" if flapped >= CHANGES else "several times"
            return Cable(
                name, f"lost its connection {times}. {probably}", "Try another cable or port."
            )
        if "slow" in bad:
            top = self.memory.speeds.get(name, 0)
            runs = f"runs with {speed} Mbit/s" if speed else "runs slower"
            return Cable(
                name,
                f"{runs} instead of {top}. {probably}",
                "Try another cable or port. If this speed is right, press Resolve.",
            )
        if "errors" in bad:
            count = f"{errors} damaged packets in an hour" if errors else "many damaged packets"
            return Cable(name, f"had {count}. {probably}", "Try another cable or port.")
        return Cable(name)
