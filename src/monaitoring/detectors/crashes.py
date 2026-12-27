"""Crashes: of the computer, of programs, and what the kernel says about itself and the hardware.

All of it is an event that is over at once: nobody ever says that it is fixed, so the engine
closes its incident 26 h after the last new one, without "Recovered" (`Engine.ttl`).

The restart is judged once per boot, from the end of the log of the boot before. What was seen
is kept in one row of `meta`, saved only after the engine has the signals of a check: the boot
that was judged, whether monaitoring was stopped cleanly, the records of kernel crashes, the
crashes of each program in the last 7 days, and the counts of memory errors. After a kill the
same signal is sent again and joins its incident.
"""

from __future__ import annotations

import asyncio
import copy
import fnmatch
import functools
import json
import logging
import re
import sqlite3
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

import httpx

from .. import mounts, volumes
from ..config import CrashesDetector as CrashesSettings
from ..containers import Engines
from ..crashrules import (
    BOOT_FIELDS,
    DRIVE_RULES,
    HARDWARE_SUBJECT,
    KERNEL_GREP,
    PROGRAM_FIELDS,
    PROGRAM_MATCHES,
    RESTART_KEY,
    RESTART_SUBJECT,
    SHUTDOWN_SIGNS,
    SIGN_AGE,
    Crash,
    KernelLine,
    how_it_ended,
    parse_crash,
    parse_kernel,
    parse_report,
    report_number,
)
from ..drives import Drive, folders_by_disk
from ..host import DENIED, Journal, JournalError, in_image, journal_advice
from ..models import Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from .drives import TITLE_CHARS, folders_sentence
from .journalwatch import LogPosition, LogRead, logged_at
from .power import failed_power

log = logging.getLogger(__name__)

# Subjects that are not programs.
_FIXED = frozenset({RESTART_SUBJECT, HARDWARE_SUBJECT, "kernel", "processor"})

SOURCE = "crashes"
META = "crashes"
# So that something that happens every night stays one incident.
TTL_S = 26 * 3600
RESTART_CAUSE = timedelta(minutes=5)  # a hardware error this soon after a boot explains it
PSTORE = Path("/var/lib/systemd/pstore")  # where systemd-pstore puts the records of a crash
EDAC = Path("/sys/devices/system/edac/mc")
BOOT_LINES = 200
BOOT_TRIES = 3  # failed reads of the log before our own record has to do
NEW_INCIDENT = timedelta(hours=1)  # a restart this long after the last one is told again
KEPT = timedelta(days=7)
DAY = timedelta(hours=24)
REPORT_GAP_US = 5_000_000  # lines of one report of the firmware are closer than this
PAIR_US = 120_000_000  # a core dump and the exit of the same crash are this close at most
MAJOR_CRASHES = 3  # within an hour
CORRECTED_CHECKS = 3  # within a day
CORRECTED_ERRORS = 100  # within a day
MOST_SUBJECTS = 100
MOST_CRASHES = 50  # of one program
MOST_RECORDS = 64
MOST_SIGNALS = 20  # of one check, or a storm of crashes holds up everything else
LINE_CHARS = 500
YIELD_EVERY = 500
# What journalctl says when it has no log of the boot that is asked for.
_NO_BOOT = re.compile(r"boot", re.IGNORECASE)


def _when(at: datetime, now: datetime) -> str:
    then = at.astimezone()
    day = "" if then.date() == now.astimezone().date() else f"{then.day} {then:%b} "
    return f"{day}{then:%H:%M}"


def _duration(span: timedelta) -> str:
    minutes = int(span.total_seconds() // 60)
    if minutes < 90:
        number, unit = minutes, "minute"
    elif minutes < 48 * 60:
        number, unit = round(minutes / 60), "hour"
    else:
        number, unit = round(minutes / 1440), "day"
    return f"{number} {unit}{'' if number == 1 else 's'}"


def _ordinal(n: int) -> str:
    end = "th" if 10 < n % 100 < 14 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{end}"


def _usec(at: datetime) -> int:
    return int(at.timestamp() * 1e6)


def _records(folder: Path) -> list[tuple[str, int]] | None:
    """(name, when in seconds) of the records of kernel crashes. None: it cannot be read."""
    found = []
    try:
        for entry in folder.iterdir():
            name = entry.name
            if name.isascii() and name.isdigit() and len(name) <= 12:
                found.append((name, int(name)))
            elif name.startswith("dmesg"):  # older systemd puts the files here
                found.append((name, int(entry.stat().st_mtime)))
    except FileNotFoundError:
        return []
    except OSError:
        return None
    return sorted(found, key=lambda r: r[1])[-MOST_RECORDS:]


_GONE = "It is not there any more: if you did not pull it out, check its cable and power."


def _empty_reader(drive: str) -> bool:
    """A card reader without a card."""
    block = volumes.SYS / "class/block" / drive
    return all(
        mounts.read_text(str(block / name)).strip() == said
        for name, said in (("removable", "1"), ("size", "0"))
    )


def _on_drive(drive: str) -> tuple[tuple[str, ...], bool, bool]:
    """(folders on the drive, whether they are on other drives too, whether it is gone)."""
    blocks = volumes.SYS / "class/block"
    if blocks.is_dir() and not (blocks / drive).exists():
        # Pulled out. The mount table still says what was mounted from it.
        table = mounts.read_mounts(str(volumes.PROC / "1/mountinfo"))
        table = table or mounts.read_mounts(str(volumes.PROC / "self/mountinfo"))
        source = re.compile(rf"/dev/{drive}(?:p?\d+)?")
        held = [point for point, m in table.items() if source.fullmatch(m.source)]
        return tuple(mounts.printable(p) for p in held), False, True
    on = folders_by_disk(volumes.PROC, volumes.SYS, container=in_image()).get(drive, [])
    on.sort(key=lambda f: (f[0] != "/", f[0]))
    return tuple(dict.fromkeys(f for f, _ in on)), any(shared for _, shared in on), False


def _edac(folder: Path) -> tuple[int, int] | None:
    """(corrected, uncorrected) errors of the memory since the boot, or None."""
    total, seen = [0, 0], False
    try:
        controllers = sorted(folder.glob("mc*"))[:64]
    except OSError:
        return None
    for controller in controllers:
        for i, name in enumerate(("ce_count", "ue_count")):
            try:
                total[i] += int((controller / name).read_text()[:20])
                seen = True
            except (OSError, ValueError):
                continue
    return (total[0], total[1]) if seen else None


class CrashesDetector:
    name = "crashes"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: CrashesSettings,
        journal: Journal,
        store: Store,
        close: Callable[[int, str, str, str], None],
        *,
        boot: str | None,
        booted: datetime | None,
        containers: Engines | None = None,
        redact: Callable[[str], str] = str,
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
        pstore: Path = PSTORE,
        edac: Path = EDAC,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.journal = journal
        self.store = store
        self.close = close
        self.boot = boot
        self.booted = booted
        self.containers = containers
        self.redact = redact
        self.position = position
        self.pstore = pstore
        self.edac = edac
        self._health = [] if health is None else health
        self._programs = LogRead("program crashes", cfg.interval_s)
        self._kernel = LogRead("kernel errors", cfg.interval_s)
        if position is not None and journal.available:
            position.follow(self._programs, utcnow())
            position.follow(self._kernel, utcnow())
        self.checked = False  # for the coverage page
        self._boot_failures = 0
        self._saved = ""
        self._memory: dict[str, Any] = {}
        self._load()
        self._next = self._memory
        # What the kernel said while a boot was starting is news too, once: not at the first
        # run ever, and not when only monaitoring starts again. The position alone would
        # start at the end after a clean stop.
        if booted is not None and boot is not None and self._memory.get("boot", boot) != boot:
            self._kernel.resume(min(booted, self._kernel.since or booted), self._kernel.mark)
            self._kernel.confirm()

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read what was seen of crashes")
            return
        if text is None:
            return
        try:
            data = json.loads(text)
            memory: dict[str, Any] = {
                "restarts": [int(t) for t in data.get("restarts", [])],
                "pstore": [str(n) for n in data.get("pstore", [])],
                "crashes": {
                    str(k): [[int(d), int(x)] for d, x in v]
                    for k, v in data.get("crashes", {}).items()
                },
                "corrected": [int(t) for t in data.get("corrected", [])],
                "rose": {str(int(k)): int(v) for k, v in data.get("rose", {}).items()},
            }
            if "boot" in data:
                memory |= {"boot": str(data["boot"]), "stopped": data["stopped"] is True}
            if "edac" in data:
                boot, ce, ue = data["edac"]
                memory["edac"] = [str(boot), int(ce), int(ue)]
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("what was seen of crashes is damaged; starting anew")
            return
        self._memory = memory
        self._saved = text

    def _save(self) -> None:
        text = json.dumps(self._memory, sort_keys=True)
        if text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = text

    def handed_over(self) -> None:
        """The engine has the signals of the last check: what it saw can be saved."""
        self._memory = self._next
        self._save()
        self._programs.confirm()
        self._kernel.confirm()
        if self.position is not None:
            self.position.save(utcnow())

    def stop(self) -> None:
        """A clean stop. Without a log of the boot before, only this tells it from a crash."""
        if self.boot is not None and self._memory.get("boot") == self.boot:
            self._memory["stopped"] = True
            self._save()

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        now = utcnow()
        memory = copy.deepcopy(self._memory)
        for key in ("restarts", "pstore", "corrected"):
            memory.setdefault(key, [])
        for key in ("crashes", "rose"):
            memory.setdefault(key, {})
        kernel = await self._kernel_errors(memory, now)
        # The restart comes first: what explains it joins its incident.
        explained = any(s.cause_marker == self._boot_cause for s in kernel)
        out = await self._restart(memory, now, explained)
        out += self._limit(await self._program_crashes(memory, now), "programs", now)
        out += self._limit(kernel, "kernel errors", now)
        self._next = memory
        self.checked = True
        for signal in out:
            signal.subject = one_line(self.redact(signal.subject), 120)
            signal.message = self.redact(signal.message)
        return out

    def _limit(self, signals: list[Signal], what: str, now: datetime) -> list[Signal]:
        """The worst ones, and one signal for the rest."""
        if len(signals) <= MOST_SIGNALS:
            return signals
        signals = sorted(signals, key=lambda s: -s.severity.rank)
        rest = signals[MOST_SIGNALS - 1 :]
        see = "journalctl -k -p err"
        if what == "programs":
            see = "coredumpctl list and journalctl _PID=1 -g 'Main process exited'"
        message = f"{len(rest)} more at the same time. See {see}."
        more = self._signal(f"more {what}", message, now, rest[0].severity, {})
        return [*signals[: MOST_SIGNALS - 1], more]

    def _ignored(self, rule: str, *names: str) -> bool:
        return rule in self.cfg.ignore or any(
            fnmatch.fnmatchcase(name, p) for p in self.cfg.ignore_units for name in names if name
        )

    def _signal(
        self,
        subject: str,
        message: str,
        now: datetime,
        severity: Severity,
        details: dict[str, object],
        *,
        cause: str | None = None,
    ) -> Signal:
        return Signal(
            source=SOURCE,
            subject=subject,
            status=SignalStatus.FAILING,
            message=message,
            severity=severity,
            ts=now,
            cause_marker=cause,
            retitle=True,
            new_numbers=True,
            details=details,
        )

    # -- the computer ----------------------------------------------------------------------

    @property
    def _boot_cause(self) -> str:
        return f"restart:{self.boot}"

    async def _restart(
        self, memory: dict[str, Any], now: datetime, explained: bool
    ) -> list[Signal]:
        if self.boot is None:
            return []
        if memory.get("boot") == self.boot:
            memory["stopped"] = False
            return []
        records = await asyncio.to_thread(_records, self.pstore)
        if "boot" not in memory:  # the first run: nothing that is old is news
            memory |= {"boot": self.boot, "stopped": False}
            memory["pstore"] = [name for name, _ in records or []]
            return []
        unreadable: JournalError | None = None  # there may be a log, but we did not get it
        try:
            entries = await self._previous_boot(memory["boot"])
        except JournalError as exc:
            self._boot_failures += 1
            if self._boot_failures < BOOT_TRIES:
                return []
            log.warning("cannot read the log of the boot before: %s", self.redact(str(exc)))
            entries, unreadable = None, exc
        ending = how_it_ended(entries) if entries else ""
        ends = logged_at(entries[-1], now) if entries else None
        if ending == "crash" and ends and await self._shut_down(ends, now):
            ending = "shutdown"
        new = [r for r in records or [] if r[0] not in memory["pstore"]]
        if ends:
            earliest = ends.timestamp() - 3600
        else:  # not one from before the last boot that we saw
            seen = self.store.host_event_time(f"boot:{memory['boot']}")
            earliest = (seen or self.booted or now).timestamp() - (0 if seen else 86400)
        latest = (self.booted or now).timestamp() + 600
        crash = next((name for name, at in reversed(new) if earliest <= at <= latest), None)
        stopped, last_boot = memory["stopped"], memory["boot"]
        previous = entries[-1].get("_BOOT_ID", "") if entries else ""
        memory |= {"boot": self.boot, "stopped": False}
        if records is not None:
            memory["pstore"] = [name for name, _ in records]
        if not crash and (ending == "shutdown" or (not ending and stopped)):
            return []
        if "restart" in self.cfg.ignore:
            return []

        times = [t for t in memory["restarts"] if t > _usec(now - KEPT)]
        times.append(_usec(ends or self.booted or now))
        memory["restarts"] = times[-32:]
        severity = Severity.MAJOR
        details: dict[str, object] = {
            "line": "Possible reasons: a power cut, a crash of the kernel, or somebody held "
            "the power button."
        }
        log_end = f"the log ends at {_when(ends, now)}" if ends else ""
        if ends and previous:
            details |= {"previous_boot": previous, "log_ends": ends.isoformat()}
            if (up := self._ran(previous, ends)) is not None:
                log_end += f", after {_duration(up)}"
        if crash:
            where = f"{self.pstore}/{crash}"
            message = "restarted because the kernel crashed"
            message += f"; {log_end}" if log_end else ""
            message += f". Read the record with sudo in {where}."
            details["line"] = f"The record of the kernel crash is in {where} (for root only)."
        elif ending == "asleep":
            severity = Severity.INFO
            message = f"lost power while it was asleep; {log_end}. An empty battery does this."
        elif ending:
            message = (
                f"restarted without a shutdown; {log_end}. A power cut, a kernel crash or a "
                "held power button? See journalctl -b -1 -e."
            )
        elif unreadable:
            message = "may have crashed; the log of before could not be read."
        else:
            message = (
                "it seems that it restarted without a shutdown; there is no log of before to "
                "read. Set Storage=persistent for journald to see why next time."
            )
        if len(memory["restarts"]) > 1:
            message += f" {_ordinal(len(memory['restarts']))} time in 7 days."
        if unreadable and not crash:  # last: a title that is cut loses the least here
            reason = unreadable.advice or f"({self.redact(str(unreadable))[:80]})"
            message += f" {reason}"
            details["line"] = self.redact(f"{unreadable} {unreadable.advice}".strip())
        # Not compared with the end of the log: what the journal had not written to the disk
        # yet (up to 5 minutes) is lost with the power.
        same_boot = previous in ("", last_boot.replace("-", ""))
        failed = failed_power(self.store, last_boot) if same_boot and not crash else None
        if failed:
            what = f"the power had failed at {_when(failed[0], now)}"
            if failed[1] is not None:
                which = "the UPS battery" if failed[2] else "the battery"
                what += f" and {which} was last at {failed[1]:.0f} %"
            message = f"restarted without a shutdown; {what}"
            message += f"; {log_end}." if log_end else "."
            details["line"] = f"Before the restart {what}."
            if len(memory["restarts"]) > 1:
                message += f" {_ordinal(len(memory['restarts']))} time in 7 days."
        if explained and not crash:
            message = (
                f"restarted without a shutdown; {log_end or 'its log was not read'}. The "
                "processor or the memory reported an error that could not be repaired."
            )
        self._close_old_restart(now)
        cause = self._boot_cause
        return [self._signal(RESTART_SUBJECT, message, now, severity, details, cause=cause)]

    def _close_old_restart(self, now: datetime) -> None:
        """A restart hours after the last one gets a message of its own. Restarts in a row
        stay one incident, or a computer in a boot loop would send one every few minutes."""
        incident = self.store.find_active_by_key(RESTART_KEY)
        if incident is not None and now - incident.opened_at > NEW_INCIDENT:
            note = "the computer restarted again: see the next incident"
            self.close(incident.id, RESTART_KEY, RESTART_SUBJECT, note)

    async def _previous_boot(self, last_seen: str) -> list[dict[str, str]] | None:
        """The end of the log of the boot before, oldest first; None when there is none."""
        if not self.journal.available:
            raise JournalError("journalctl not found")
        try:
            entries = await self.journal.records(boot="-1", fields=BOOT_FIELDS, lines=BOOT_LINES)
            # A user who may not read the log of the system sees only their own lines, and
            # those never show a shutdown.
            if entries and not any(e.get("_PID") == "1" for e in entries):
                if not await self.journal.records(
                    boot="-1", fields=BOOT_FIELDS, matches=("_PID=1",), lines=1
                ):
                    raise JournalError("only its own log may be read", journal_advice())
        except JournalError as exc:
            if _NO_BOOT.search(str(exc)) and DENIED not in str(exc):
                return None
            raise
        if not entries:
            return None
        ident = entries[-1].get("_BOOT_ID", "")
        if ident == (self.boot or "").replace("-", ""):
            return None
        # A log that is older than a boot that we saw is left from another time: the boot
        # before was only kept in memory.
        seen = self.store.host_event_time(f"boot:{last_seen}")
        if ident != last_seen.replace("-", "") and seen and logged_at(entries[-1], seen) < seen:
            return None
        return entries

    async def _shut_down(self, ends: datetime, now: datetime) -> bool:
        """Whether the boot before shows a sign of a shutdown shortly before its end."""
        try:
            signs = await self.journal.records(
                boot="-1", fields=BOOT_FIELDS, matches=SHUTDOWN_SIGNS, lines=1
            )
        except JournalError as exc:
            log.warning("cannot search the boot before: %s", self.redact(str(exc)))
            return False
        return bool(signs) and ends - logged_at(signs[-1], now) <= SIGN_AGE

    def _ran(self, previous: str, ends: datetime) -> timedelta | None:
        dashed = "-".join(
            (previous[:8], previous[8:12], previous[12:16], previous[16:20], previous[20:])
        )
        started = self.store.host_event_time(f"boot:{dashed}")
        if started is None or ends <= started:
            return None
        return ends - started

    # -- programs ----------------------------------------------------------------------------

    async def _read(self, log_read: LogRead, now: datetime, fetch: Any) -> list[dict[str, str]]:
        if not self.journal.available:
            return []
        if log_read not in self._health:
            self._health.append(log_read)
        return await log_read.read(now, lambda since, until: fetch(since=since, until=until)) or []

    async def _program_crashes(self, memory: dict[str, Any], now: datetime) -> list[Signal]:
        fetch = partial(self.journal.records, matches=PROGRAM_MATCHES, fields=PROGRAM_FIELDS)
        entries = await self._read(self._programs, now, fetch)
        found: list[tuple[Crash, dict[str, str]]] = []
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            if crash := parse_crash(entry):
                found.append((crash, entry))
        if not found or "coredump" in self.cfg.ignore:
            return []
        names = await self._container_names({c.container for c, _ in found if c.container})
        crashes: dict[str, list[list[int]]] = memory["crashes"]
        oldest = _usec(now - KEPT)
        new: dict[str, tuple[Crash, dict[str, str]]] = {}
        for i, (crash, entry) in enumerate(found, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            name = ""
            if crash.container:
                name = names.get(crash.container) or crash.container[:12]
                subject = f"{name} (container)"
            elif crash.user:
                user = "" if crash.user == "?" else f" {crash.user}"
                subject = f"{crash.program} (user{user})"
            else:
                subject = crash.unit or crash.program
                if subject in _FIXED:  # not the computer's or the kernel's own incident
                    subject += " (program)"
            subject = one_line(self.redact(subject), 120)
            if self._ignored("coredump", subject, crash.unit, crash.program, name):
                continue
            times = crashes.pop(subject, [])
            crashes[subject] = times  # the newest last, the oldest is forgotten first
            if self._count(times, crash):
                new[subject] = crash, entry
        for subject in list(crashes):
            crashes[subject] = [t for t in crashes[subject] if max(t) > oldest][-MOST_CRASHES:]
            if not crashes[subject]:
                del crashes[subject]
        signals = [
            self._crashed(subject, crash, entry, crashes[subject], now)
            for subject, (crash, entry) in new.items()
            if subject in crashes
        ]
        while len(crashes) > MOST_SUBJECTS:
            del crashes[next(iter(crashes))]
        return signals

    def _count(self, times: list[list[int]], crash: Crash) -> bool:
        """Add this crash to [core dump, exit] pairs. False when it is counted already."""
        mine = 0 if crash.source == "dump" else 1
        if any(t[mine] == crash.at for t in times):
            return False
        for t in reversed(times):
            if not t[mine] and abs(t[1 - mine] - crash.at) <= PAIR_US:
                t[mine] = crash.at
                return False
        times.append([crash.at, 0] if mine == 0 else [0, crash.at])
        return True

    def _crashed(
        self,
        subject: str,
        crash: Crash,
        entry: dict[str, str],
        times: list[list[int]],
        now: datetime,
    ) -> Signal:
        stamps = [max(t) for t in times]
        newest = max(stamps)
        in_an_hour = sum(newest - t < 3_600_000_000 for t in stamps)
        if crash.user:
            severity = Severity.INFO
        else:
            severity = Severity.MAJOR if in_an_hour >= MAJOR_CRASHES else Severity.MINOR
        logged = logged_at(entry, now)
        earlier: str = ""
        more: dict[str, str] = {}
        if self.position is not None:
            earlier, more = self.position.earlier(logged, now)
        message = f"crashed ({crash.signal}){earlier}"
        if len(stamps) > 1:
            count = f"{MOST_CRASHES} or more" if len(stamps) >= MOST_CRASHES else len(stamps)
            message += f", {count} times in 7 days"
        if crash.container:
            message += ". Look at the log of the container."
        elif crash.unit:
            message += f". See journalctl -u {crash.unit}."
        else:
            message += ". See coredumpctl info."
        details: dict[str, object] = {"signal": crash.signal, **more}
        if crash.program:
            details["program"] = one_line(self.redact(crash.program), 120)
        return self._signal(subject, message, now, severity, details)

    async def _container_names(self, ids: set[str]) -> dict[str, str]:
        if not ids or self.containers is None:
            return {}
        try:
            listed = await self.containers.ps()
        except (httpx.HTTPError, OSError, ValueError) as exc:  # the containers detector says so
            log.debug("no names of containers: %s", type(exc).__name__)
            return {}
        return {c.id: c.name for c in listed if c.id in ids}

    # -- kernel and hardware -----------------------------------------------------------------

    async def _kernel_errors(self, memory: dict[str, Any], now: datetime) -> list[Signal]:
        fetch = partial(
            self.journal.entries, grep=KERNEL_GREP, matches=("_TRANSPORT=kernel",), lines=2000
        )
        entries = await self._read(self._kernel, now, fetch)
        found: dict[tuple[str, str], tuple[KernelLine, dict[str, str]]] = {}
        hardware: list[tuple[KernelLine, dict[str, str]]] = []
        # A dying drive writes thousands of lines: each name is looked up once.
        below = functools.cache(volumes.drive_below)
        reports: dict[str, list[list[dict[str, str]]]] = {}  # number -> reports
        for i, entry in enumerate(entries, 1):
            if i % YIELD_EVERY == 0:
                await asyncio.sleep(0)
            if entry["transport"] != "kernel":
                continue
            if number := report_number(entry["message"]):
                same = reports.setdefault(number, [])
                if not same or int(entry["ts"]) - int(same[-1][-1]["ts"]) > REPORT_GAP_US:
                    same.append([])
                same[-1].append(entry)
            elif line := parse_kernel(entry["message"]):
                if line.rule == "hardware":
                    hardware.append((line, entry))
                elif line.rule in DRIVE_RULES:
                    # One signal for each drive, under its name; a sector beats a timeout.
                    drive = below(line.name)
                    if drive and _empty_reader(drive):
                        continue
                    # An array that is no one drive keeps its own name.
                    several = line.name.startswith(("md", "dm-"))
                    subject = f"{'device' if several and not drive else 'drive'} "
                    subject += drive or line.name
                    before = found.get(("drive", subject))
                    if before is None or line.severity.rank >= before[0].severity.rank:
                        line = replace(line, subject=subject)
                        found["drive", subject] = line, entry
                else:
                    found[line.rule, line.subject] = line, entry
        for report in (r for same in reports.values() for r in same):
            if line := parse_report([e["message"] for e in report]):
                said = next((e for e in report if "severity" in e["message"]), report[0])
                if line.rule == "hardware":
                    hardware.append((line, said))
                else:
                    found[line.rule, line.subject] = line, said

        out = []
        for line, entry in found.values():
            if self._ignored(line.rule, line.subject, line.name):
                continue
            earlier: str = ""
            more: dict[str, str] = {}
            if self.position is not None:
                earlier, more = self.position.earlier(logged_at(entry, now), now)
            severity, advice = line.severity, line.advice
            holds, drive = "", ""
            marks: tuple[str, ...] = ()
            if line.rule in DRIVE_RULES:
                kind, drive = line.subject.split(" ", 1)
                marks = volumes.drive_marks([line.name])
                advice = advice.format(drive)
                if kind == "device":
                    advice = "Check that your backup is current, and see journalctl -k."
            if line.rule == "drive-io":
                folders, shared, gone = await asyncio.to_thread(_on_drive, drive)
                if gone:
                    advice = _GONE
                    if not folders:
                        severity = Severity.INFO  # a stick that was pulled out
                room = TITLE_CHARS - len(line.subject) - len(line.what) - len(advice) - 5
                on = Drive(name="", folders=folders, shared=shared)
                holds = folders_sentence(on, room)
            message = f"{line.what}{earlier}. " + " ".join(filter(None, (holds, advice)))
            details: dict[str, object] = {
                "line": self.redact(entry["message"])[:LINE_CHARS],
                **more,
            }
            cause = None
            if line.rule in DRIVE_RULES:
                cause = "drive-lost"
                # A drive is dying, and nobody knows which one this line means: it is part
                # of that, not a second message. With a name the engine sorts it out.
                unknown = line.rule == "drive-timeout" and not below(line.name)
                if unknown and self._a_drive_is_dying(now):
                    severity = Severity.INFO
            signal = self._signal(line.subject, message, now, severity, details, cause=cause)
            signal.drive = marks
            if line.rule in DRIVE_RULES:
                known = self.store.find_active_by_key(signal.key)
                if known is not None and known.severity.rank > severity.rank:
                    signal.retitle = signal.new_numbers = False  # it keeps saying the worst
            out.append(signal)
        # One error is many lines: "not repaired" wins over "repaired", and both over a line
        # that does not say.
        rank = {False: 2, True: 1, None: 0}
        worst = max(hardware, key=lambda h: rank[h[0].repaired], default=None)
        return out + await self._hardware(memory, worst, now)

    def _a_drive_is_dying(self, now: datetime) -> bool:
        return any(
            self.store.get_incident(ident, now).severity.rank >= Severity.MAJOR.rank
            for ident, _, _ in self.store.active_failing_keys("drive:")
        )

    async def _hardware(
        self,
        memory: dict[str, Any],
        logged: tuple[KernelLine, dict[str, str]] | None,
        now: datetime,
    ) -> list[Signal]:
        counted = await asyncio.to_thread(_edac, self.edac)
        corrected = uncorrected = 0
        if counted is not None and self.boot is not None:
            before = memory.get("edac")
            if before is not None:
                # The counters start at 0 with every boot.
                base = before[1:] if before[0] == self.boot else (0, 0)
                corrected = max(0, counted[0] - base[0])
                uncorrected = max(0, counted[1] - base[1])
            memory["edac"] = [self.boot, *counted]
        if "hardware" in self.cfg.ignore:
            return []
        bad = bool(uncorrected) or (logged is not None and logged[0].repaired is False)
        if not (bad or corrected or logged):
            return []
        open_one = self.store.find_active_by_key(f"{SOURCE}:{HARDWARE_SUBJECT}")
        if logged and logged[0].repaired is None and not (bad or corrected):
            # Such a line says nothing by itself: it never changes what is known.
            if open_one is not None:
                return []
            message = "reported a hardware error. See journalctl -k what it was."
            details: dict[str, object] = {"line": self.redact(logged[1]["message"])[:LINE_CHARS]}
            return [self._signal(HARDWARE_SUBJECT, message, now, Severity.INFO, details)]

        at = logged_at(logged[1], now) if logged else now
        hour = _usec(now) // 3_600_000_000
        rose = {k: v for k, v in memory["rose"].items() if int(k) > hour - 24}
        if corrected:
            rose[str(hour)] = rose.get(str(hour), 0) + corrected
        memory["rose"] = rose
        checks = [t for t in memory["corrected"] if t > _usec(now - DAY)]
        if not bad:
            if _usec(at) in checks:
                return []  # read again
            checks.append(_usec(at))
        memory["corrected"] = checks[-16:]

        earlier: str = ""
        more: dict[str, str] = {}
        if logged and self.position is not None:
            earlier, more = self.position.earlier(at, now)
        if bad:
            severity = Severity.MAJOR
            message = (
                f"made an error that could not be repaired{earlier}; data can be wrong. "
                "Test the memory with memtest86+."
            )
        elif len(checks) >= CORRECTED_CHECKS or sum(rose.values()) >= CORRECTED_ERRORS:
            severity = Severity.MINOR
            message = (
                f"report repaired errors again and again{earlier}. Test the memory with memtest86+."
            )
        else:
            severity = Severity.INFO
            message = f"reported an error that was repaired{earlier}. One now and then is normal."
        details = {**more}
        if logged:
            details["line"] = self.redact(logged[1]["message"])[:LINE_CHARS]
        cause = None
        if bad and logged and self.booted and at <= self.booted + RESTART_CAUSE:
            cause = self._boot_cause
        signal = self._signal(HARDWARE_SUBJECT, message, now, severity, details, cause=cause)
        if open_one is not None and open_one.severity.rank > severity.rank:
            signal.retitle = signal.new_numbers = False  # it keeps saying the worst
        return [signal]
