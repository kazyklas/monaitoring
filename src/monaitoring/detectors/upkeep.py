"""What is easy to forget on a computer that runs in a corner: a wrong clock, a restart that
is needed, and a system whose security updates end.

No program is started and no request is sent for this (but `rpm`, see restart.py): files, one
question on the system bus, and what the answers that come anyway say (clock.py). A wrong
clock is a problem at once; a restart only after `restart_after_days`, the end of support only
when it has passed. Until then both are a line on the dashboard and in the daily summary.
"""

from __future__ import annotations

import asyncio
import csv
import logging
import platform
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from ..clock import WRONG_S, Measurements, Timedate, span
from ..config import UpkeepDetector as UpkeepSettings
from ..models import Severity, Signal, SignalStatus, utcnow
from ..restart import SAME_BOOT, Found, RestartReader
from ..store import Store

log = logging.getLogger(__name__)

SOURCE = "upkeep"
FIRST_S = 120.0
SYNCED_META = "upkeep_synced"  # written once: the clock was synchronized
SINCE_META = "upkeep_restart_since"
LOST_AFTER_S = 3600  # of uptime, before "not synchronized any more" counts
WARN_DAYS = 60
RECHECK_S = 300  # a clock found wrong is looked at again soon, so that it is told soon
PROVEN = "wrong_while_synchronized"  # in the details of a report
_FILE_BYTES = 64 * 1024

SET_NTP = "sudo timedatectl set-ntp true"
_GOES_WRONG = "Sign-in codes, certificates and backups go wrong."
_PI = (
    "On a computer without a battery-backed clock (Raspberry Pi) it is right again after the "
    "first contact with a time server."
)


@dataclass(frozen=True)
class Release:
    name: str  # "Fedora 43"
    end: date


def _day(value: date) -> str:
    return f"{value.day} {value:%B %Y}"


def _read(path: Path) -> str:
    """The start of a regular file, or "". Never blocks on a pipe."""
    if not path.is_file():
        return ""
    with suppress(OSError), path.open("rb") as f:
        return f.read(_FILE_BYTES).decode(errors="replace")
    return ""


def read_release(
    os_release: tuple[Path, ...] = (Path("/etc/os-release"), Path("/usr/lib/os-release")),
    distro_info: Path = Path("/usr/share/distro-info"),
) -> Release | None:
    """The release and when its security updates end. From `SUPPORT_END`, else for Debian
    and Ubuntu from the table of the package distro-info-data. None: no date is known. There
    is no table of our own: it would be wrong a year later."""
    text = next(filter(None, map(_read, os_release)), "")
    values = {
        key: value.strip().strip("\"'")
        for key, sep, value in (line.partition("=") for line in text.splitlines())
        if sep
    }
    version = values.get("VERSION_ID", "")
    name = values.get("NAME", "").removesuffix(" GNU/Linux").removesuffix(" Linux")
    name = f"{name[:40]} {version[:20]}".strip() or "This system"
    end = _date(values.get("SUPPORT_END", ""))
    ident = values.get("ID", "")
    if end is None and version and ident in ("debian", "ubuntu"):
        # Debian's "eol-lts" updates come without any setting, so they count.
        first = "eol-lts" if ident == "debian" else "eol-server"
        rows = csv.DictReader(_read(distro_info / f"{ident}.csv").splitlines())
        for row in rows:
            if (row.get("version") or "").split(" ")[0] == version:
                end = _date(row.get(first) or "") or _date(row.get("eol") or "")
                break
    return None if end is None else Release(name, end)


def _date(text: str) -> date | None:
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


class UpkeepDetector:
    name = "upkeep"
    sources = (f"{SOURCE}:",)
    first_delay_s = FIRST_S

    def __init__(
        self,
        cfg: UpkeepSettings,
        store: Store,
        *,
        close: Callable[[int, str, str, str], None],
        clock: Measurements,
        timedate: Callable[[], Awaitable[Timedate | None]],
        restart: RestartReader,
        release: Callable[[], Release | None] = read_release,
        booted: Callable[[], datetime | None],
        connection: Callable[[], str] = lambda: "unknown",
        image: bool = False,  # in the container image: /etc/os-release is the image's
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.store = store
        self.close = close
        self.clock = clock
        self.timedate = timedate
        self.restarts = restart
        self.releases = release
        self.booted = booted
        self.connection = connection
        self.image = image
        self.now = now
        # What the last look found, for the dashboard, the summary, the AI and /metrics.
        self.looked = False
        self.running = platform.release()  # the kernel that runs
        self.sync: Timedate | None = None
        self.offset: float | None = None
        self.found = Found()
        self.since: datetime | None = None  # since when the restart is needed
        self.release: Release | None = None
        self._wrong = self._lost = self._blind = 0

    # -- what is shown ---------------------------------------------------------------

    def synced_before(self) -> bool:
        return self.store.meta(SYNCED_META) is not None

    @property
    def restart_needed(self) -> bool | None:
        if self.found.reasons:
            return True
        return False if self.found.known else None

    def restart_line(self, now: datetime) -> str:
        if not self.found.reasons or self.since is None:
            return ""
        days = max(0, (now - self.since).days)
        age = "since today" if not days else f"for {days} day{'' if days == 1 else 's'}"
        parts = [
            r.text + (f" ({', '.join(r.names)})" if r.names else "") for r in self.found.reasons
        ]
        running = ""
        if any(r.kernel for r in self.found.reasons):
            running = f", {self.running} is running"
        return f"Restart needed {age}: {'; '.join(parts)}{running}."

    def support_line(self, now: datetime) -> str:
        if self.release is None:
            return ""
        left = (self.release.end - now.astimezone().date()).days
        name, end = self.release.name, _day(self.release.end)
        if left < 0:
            return f"{name} gets no security updates any more (since {end})"
        if left > WARN_DAYS:
            return ""
        when = "today is the last day" if not left else f"in {left} day{'' if left == 1 else 's'}"
        return f"{name} gets no security updates after {end} ({when})"

    def clock_line(self) -> str:
        if self.offset is None or abs(self.offset) < WRONG_S:
            return ""
        return f"the clock is {self._off_by()}"

    def _off_by(self) -> str:
        assert self.offset is not None
        return f"{span(self.offset)} {'ahead' if self.offset > 0 else 'behind'}"

    # -- the check -------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        signals: list[Signal] = []
        self.interval_s = self.cfg.interval_s
        if self.cfg.clock:
            signals += await self._check_clock()
            if self._wrong == 1:
                self.interval_s = min(self.cfg.interval_s, RECHECK_S)
        else:
            self.sync = self.offset = None
            self._wrong = self._lost = self._blind = 0
            self._close("clock", "the clock is not checked any more")
        signals += await self._check_restart()
        signals += await self._check_support()
        self.looked = True
        return signals

    def _open(self, subject: str) -> list[tuple[int, str, str]]:
        key = f"{SOURCE}:{subject}"
        return [f for f in self.store.active_failing_keys(key) if f[1] == key]

    def _close(self, subject: str, note: str) -> None:
        for incident_id, key, name in self._open(subject):
            self.close(incident_id, key, name, note)

    def _signal(
        self,
        subject: str,
        message: str,
        severity: Severity = Severity.MINOR,
        advice: str = "",
        ok: bool = False,
        details: dict[str, object] | None = None,
    ) -> Signal:
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.OK if ok else SignalStatus.FAILING,
            message=message,
            severity=severity,
            ts=self.now(),
            retitle=not ok,
            new_numbers=not ok,
            details=({"what_to_do": advice, "more": advice} if advice else {}) | (details or {}),
        )

    async def _check_clock(self) -> list[Signal]:
        self.sync = await self.timedate()
        synced = None if self.sync is None else self.sync.synchronized
        ever = self.store.meta(SYNCED_META) is not None
        if synced and not ever:
            self.store.set_meta(SYNCED_META, "1")
        self.offset = self.clock.offset(synced)
        down = self.connection() == "down"

        wrong = self.offset is not None and abs(self.offset) >= WRONG_S
        self._wrong = self._wrong + 1 if wrong else 0
        booted = self.booted()
        lost = (
            synced is False
            and ever
            and not down
            and booted is not None
            and (self.now() - booted).total_seconds() >= LOST_AFTER_S
        )
        self._lost = self._lost + 1 if lost else 0
        # Found wrong although synchronized: the time server is wrong itself, so being
        # synchronized says nothing. Only a measurement can end such a problem.
        proven = any(
            self.store.last_details(incident_id, SOURCE, subject).get(PROVEN)
            for incident_id, _, subject in self._open("clock")
        )
        blind = synced is None and not down and not proven and not self.clock.any()
        self._blind = self._blind + 1 if blind else 0

        if self._wrong >= 2:
            return [
                self._signal(
                    "clock",
                    self._off_by(),
                    Severity.MAJOR,
                    self._advice(),
                    details={PROVEN: synced is True},
                )
            ]
        if wrong:
            return []
        if self._lost >= 2:
            return [
                self._signal(
                    "clock",
                    "not synchronized any more",
                    advice=self._lost_advice(),
                    details={PROVEN: proven},
                )
            ]
        if self._blind >= 2:
            self._close("clock", "the clock cannot be checked here any more")
        if synced is False and ever:
            return []  # still not synchronized: that is not all right
        if self.offset is not None or (synced and not proven and not self.clock.any()):
            return [self._signal("clock", "the clock is right", ok=True)]
        return []

    def _advice(self) -> str:
        sync = self.sync
        if sync is None:
            todo = "Set the clock of this computer, or of the computer it gets its time from."
        elif sync.synchronized:
            todo = (
                "The clock is synchronized, so its time server may be wrong: see which one "
                "is used (timedatectl show-timesync, or chronyc sources)."
            )
        elif sync.ntp:
            todo = (
                "A time service is switched on but has not set the clock: check that it "
                "reaches its server (timedatectl timesync-status, or chronyc sources)."
            )
        elif sync.can_ntp:
            todo = f"Run: {SET_NTP}. {_PI}"
        else:
            todo = f"Install a time service (systemd-timesyncd or chrony). {_PI}"
        return f"{_GOES_WRONG} {todo}"

    def _lost_advice(self) -> str:
        if self.sync is not None and not self.sync.ntp:
            return f"No time service is switched on, so the clock drifts. Run: {SET_NTP}"
        return (
            "No time server sets it any more, so it drifts. Check that the time service "
            "reaches its server: timedatectl timesync-status, or chronyc sources."
        )

    async def _check_restart(self) -> list[Signal]:
        booted = self.booted()
        if booted is None:
            return []
        self.found = await self.restarts.read(booted)
        reasons = self.found.reasons
        stored = self.store.meta(SINCE_META)
        now = self.now()
        limit = self.cfg.restart_after_days
        if not limit:
            self._close("restart", "a needed restart is not reported any more")
        if reasons:
            first = min(r.since for r in reasons)
            # The marker files are written again by every update: keep the first time.
            with suppress(ValueError, TypeError):
                if stored and (before := datetime.fromisoformat(stored)) >= booted - SAME_BOOT:
                    first = min(first, before)
            self.since = min(now, max(booted, first))
            if stored != self.since.isoformat():
                self.store.set_meta(SINCE_META, self.since.isoformat())
            days = (now - self.since).days
            if not limit or days < limit:
                return []
            message = f"needed for {days} day{'' if days == 1 else 's'}, {reasons[0].text}"
            advice = f"{self.restart_line(now)} Restart when it suits you: sudo systemctl reboot"
            return [self._signal("restart", message, advice=advice)]
        self.since = None
        if stored and self.found.known:
            self.store.set_meta(SINCE_META, "")
        restarted = any(
            self.store.get_incident(incident_id, now).opened_at < booted
            for incident_id, _, _ in self._open("restart")
        )
        if self.found.known or restarted:
            return [self._signal("restart", "no restart is needed", ok=True)]
        return []

    async def _check_support(self) -> list[Signal]:
        if not self.cfg.support_end or self.image:
            self.release = None
            self._close("support", "the end of support is not watched any more")
            return []
        self.release = await asyncio.to_thread(self.releases)
        if self.release is None:
            self._close("support", "no end of support is known for this system")
            return []
        name = self.release.name
        if self.now().astimezone().date() - self.release.end > timedelta(0):
            advice = f"Its support ended on {_day(self.release.end)}. Upgrade to a newer release."
            message = f"{name} gets no security updates any more"
            return [self._signal("support", message, advice=advice)]
        return [self._signal("support", f"{name} still gets security updates", ok=True)]
