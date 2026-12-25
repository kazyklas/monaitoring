"""The health of drives, from what the drives say about themselves (drives.py).

One drive is one subject, whatever is wrong with it. Some problems are a state ("the drive
says that it is failing"): reported as long as the drive says so. Others are an event (new bad
sectors, wear, old bad sectors): nobody ever says "repaired", so they are reported once, no
"ok" follows, and the engine closes their incident after `EVENT_TTL_S` without a word.

What was seen is kept in one row of `meta`, written only after the engine took the signals:
a crash in between says a thing twice rather than not at all.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Literal, Protocol

from pydantic import BaseModel

from ..config import DrivesDetector as DrivesSettings
from ..disks import READ_ONLY_MARKER
from ..drives import Drive, Reading
from ..models import Severity, Signal, SignalStatus, utcnow
from ..store import Store, is_storage_error
from ..volumes import drive_marks

log = logging.getLogger(__name__)

SOURCE = "drive"
META = "drives"
EVENT_TTL_S = 7 * 86400
STALE_AFTER = timedelta(days=2)  # an older reading says nothing about now
GONE_AFTER = timedelta(days=1)  # so that a drive that is unplugged at night keeps its incident
GONE_READS = 3  # and this many readings without it: a clock can jump
FORGET_AFTER = timedelta(days=365)
HOT_READS = 2
MAX_RECORDS = 256
TITLE_CHARS = 200  # of an incident title, which is "<name>: <message>"

Health = Literal["good", "worn", "warning", "failing", "asleep", "unknown"]

REPLACE = "Copy your data now, then replace the drive."
PLAN = "Check your backup now and plan to replace the drive."
BACKUP = "Check that your backup is current."


class Reader(Protocol):
    async def read(self) -> Reading: ...


class DriveView(BaseModel):
    name: str
    health: Health
    note: str = ""  # what is wrong, in a few words
    device: str = ""  # a detail: it can be another one after a restart
    temperature_c: float | None = None
    wear_percent: int | None = None
    wear_about: bool = False
    age_years: float | None = None
    size_bytes: int = 0
    bad_sectors: int | None = None
    media_errors: int | None = None
    folders: list[str] = []


@dataclass(frozen=True)
class Finding:
    severity: Severity
    text: str  # completes "<name>: ", without a full stop
    advice: str


@dataclass
class Record:
    """What is remembered about one drive."""

    bad: int | None = None
    media: int | None = None
    wear_said: int = 0  # the level that was reported
    hold: str = ""  # "minor" or "major": an event's incident is open, no "ok" for it
    state: bool = False  # a state is being reported
    critical: bool = False  # and a critical one
    hot: bool = False
    gone: str = ""  # since when the drive is not there
    said_severity: str = ""  # of the held event, to name it again when a state is over
    said_text: str = ""
    said_advice: str = ""


def folders_sentence(drive: Drive, room: int) -> str:
    """ "It holds /srv and /home." with as many folders as fit, at most three."""
    verb = "It is part of" if drive.shared else "It holds"
    for count in range(min(3, len(drive.folders)), 0, -1):
        shown = list(drive.folders[:count])
        more = " and more" if len(drive.folders) > count else ""
        listed = ", ".join(shown) if more or count < 2 else ""
        listed = listed or (", ".join(shown[:-1]) + f" and {shown[-1]}" if count > 1 else shown[0])
        sentence = f"{verb} {listed}{more}."
        if len(sentence) <= room:
            return sentence
    return ""


def message(drive: Drive, found: Finding) -> str:
    start = f"{found.text}."
    room = TITLE_CHARS - len(drive.name) - 2 - len(start) - len(found.advice) - 2
    return " ".join(filter(None, (start, folders_sentence(drive, room), found.advice)))


def states(drive: Drive, hot: bool) -> list[Finding]:
    """What the drive says is wrong right now, the worst first."""
    found: list[Finding] = []
    critical, major = Severity.CRITICAL, Severity.MAJOR
    if "readonly" in drive.warnings:
        found.append(
            Finding(critical, "the drive has made itself read-only, it is failing", REPLACE)
        )
    if drive.failing or "degraded" in drive.warnings:
        found.append(Finding(critical, "the drive says that it is failing", REPLACE))
    if "spare" in drive.warnings:
        found.append(Finding(critical, "the drive is running out of spare blocks", REPLACE))
    if drive.selftest_failed:
        found.append(Finding(critical, "the last self-test of the drive failed", REPLACE))
    if (drive.attributes_failing or 0) > 0 and not drive.failing:
        found.append(Finding(major, "a health value of the drive is below its limit", PLAN))
    if (
        "spare" not in drive.warnings
        and drive.spare is not None
        and drive.spare_limit is not None
        and drive.spare <= drive.spare_limit
    ):
        text = f"only {drive.spare}% of spare blocks are left, the limit is {drive.spare_limit}%"
        found.append(Finding(major, text, PLAN))
    if hot:
        text = "the drive is too hot"
        if drive.temperature_c is not None:
            text += f", {drive.temperature_c:.0f} °C"
            limits = []
            if drive.hot_limit_c is not None:
                limits.append(f"warns at {drive.hot_limit_c:.0f} °C")
            if drive.critical_limit_c is not None:
                limits.append(f"critical at {drive.critical_limit_c:.0f} °C")
            if limits:
                text += f" (it {', '.join(limits)})"
        found.append(Finding(major, text, "Give it more air: check the fans and the space."))
    if "volatile_mem" in drive.warnings:
        found.append(Finding(major, "its protection against a power cut does not work", PLAN))
    return found


def events(drive: Drive, record: Record, wear_limit: int) -> list[Finding]:
    """What is new since the last reading. Updates the numbers in `record`."""
    found: list[Finding] = []
    old: list[str] = []
    for what, now, field in (
        ("bad sectors", drive.bad_sectors, "bad"),
        ("media errors", drive.media_errors, "media"),
    ):
        if now is None:
            continue
        before: int | None = getattr(record, field)
        if before is None:
            if now > 0:
                old.append(f"{now} {what}")
        elif now > before:
            text = f"the drive has new {what}: {now} now, {before} before"
            found.append(Finding(Severity.MAJOR, text, BACKUP))
        setattr(record, field, now)  # also when it fell: a new firmware, a reset
    if old:
        text = f"the drive already has {' and '.join(old)}; you hear when there are more"
        found.append(Finding(Severity.MINOR, text, BACKUP))
    wear = drive.wear_percent
    if wear is not None:
        level = 100 if wear >= 100 else wear_limit if wear >= wear_limit else 0
        if level > record.wear_said:
            about = "about " if drive.wear_about else ""
            if level >= 100:
                text = f"the drive has used up its planned life ({about}{wear}%)"
            else:
                text = f"{about}{wear}% of the planned life of the drive is used up"
            found.append(Finding(Severity.MINOR, text, "It can go on working; plan a new one."))
            record.wear_said = level
        elif wear < wear_limit - 10:
            record.wear_said = 0
    return sorted(found, key=lambda f: -f.severity.rank)


class DrivesDetector:
    name = "drives"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: DrivesSettings,
        reader: Reader,
        store: Store,
        *,
        ttl_keys: dict[str, int] | None = None,
        close: Callable[[int, str, str, str], None] | None = None,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader
        self.store = store
        self.close = close
        self.clock = clock
        self.ttl_keys = {} if ttl_keys is None else ttl_keys
        self.reading: Reading | None = None  # of the last check
        self.views: list[DriveView] = []
        self.records: dict[str, Record] = {}
        self._pending: dict[str, Record] | None = None
        self._saved = ""
        self._mine: set[str] = set()
        self._hot: dict[str, tuple[float, int]] = {}  # name -> (reading, readings in a row)
        self._missed: dict[str, int] = {}
        self._said = ""
        self._load()
        self._expiries()

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> None:
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read what is known about the drives")
            return
        if text is None:
            return
        try:
            data = json.loads(text)
            self.records = {str(k): Record(**v) for k, v in data.items()}
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("what is known about the drives is damaged; starting anew")
            return
        self._saved = text

    def _save(self) -> None:
        text = json.dumps({k: asdict(r) for k, r in self.records.items()}, sort_keys=True)
        if text == self._saved or (not self._saved and not self.records):
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = text

    def _expiries(self) -> None:
        """Which incidents the engine closes when nothing more is heard of them."""
        want = {
            f"{SOURCE}:{name}": EVENT_TTL_S
            for name, r in self.records.items()
            if r.hold and not r.state and not r.gone
        }
        for key in self._mine - want.keys():
            self.ttl_keys.pop(key, None)
        self.ttl_keys.update(want)
        self._mine = set(want)

    def handed_over(self) -> None:
        if self._pending is not None:
            self.records, self._pending = self._pending, None
        self._expiries()
        self._save()

    # -- a check ----------------------------------------------------------------------------

    def _ignored(self, name: str) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in self.cfg.ignore)

    async def check(self) -> list[Signal]:
        self._pending = None
        reading = self.reading = await self.reader.read()
        self._say(reading)
        if reading.state != "ok":
            return []  # nothing is known: nothing opens and nothing closes
        now = self.clock()
        records = {k: replace(r) for k, r in self.records.items()}
        open_names = {
            subject: (incident_id, key)
            for incident_id, key, subject in self.store.active_failing_keys(f"{SOURCE}:")
        }
        out: list[Signal] = []
        views: list[DriveView] = []
        watched = [d for d in reading.drives if not self._ignored(d.name)]
        for drive in watched:
            record = records.setdefault(drive.name, Record())
            record.gone = ""
            self._missed.pop(drive.name, None)
            if record.hold and drive.name not in open_names:
                record.hold = ""  # resolved by hand, or closed by the engine
            fresh = drive.updated is not None and (
                now - datetime.fromtimestamp(drive.updated, UTC) <= STALE_AFTER
            )
            found: list[Finding] = []
            if fresh:
                found = states(drive, self._is_hot(drive, record))
                new = events(drive, record, self.cfg.wear_percent)
                signal = self._signal(drive, record, found, new, drive.name in open_names, now)
                if signal is not None:
                    out.append(signal)
                found = found or new
            views.append(self._view(drive, record, found, fresh))
        self._gone(records, {d.name for d in watched}, open_names, now)
        self.views = views
        self._pending = records
        return out

    def _is_hot(self, drive: Drive, record: Record) -> bool:
        if "temperature" not in drive.warnings:
            self._hot.pop(drive.name, None)
            record.hot = False
            return False
        assert drive.updated is not None
        last, count = self._hot.get(drive.name, (0.0, 0))
        if drive.updated != last:  # the same reading is not another one
            count += 1
            self._hot[drive.name] = drive.updated, count
        record.hot = record.hot or count >= HOT_READS
        return record.hot

    def _signal(
        self,
        drive: Drive,
        record: Record,
        found: list[Finding],
        new: list[Finding],
        is_open: bool,
        now: datetime,
    ) -> Signal | None:
        was_state, held = record.state, record.hold
        # Without the answer about spare blocks, a problem with them is not seen to be over.
        if drive.partial and was_state and not found:
            return None
        record.state = bool(found)
        critical = bool(found) and found[0].severity is Severity.CRITICAL
        # Told also when the incident of its disk is open: "copy your data" is news.
        dying = critical and not record.critical
        record.critical = critical
        if new:
            worst = new[0]
            if worst.severity is Severity.MAJOR or record.hold != "major":
                record.said_severity = worst.severity.value
                record.said_text, record.said_advice = worst.text, worst.advice
            record.hold = "major" if Severity.MAJOR.value == record.said_severity else "minor"
        if found and record.hold == "minor":
            record.hold = ""  # the end of a worse problem may end the incident
        retitle = True
        if found:
            worst = found[0]
            if new and new[0].severity.rank > worst.severity.rank:
                worst = new[0]
        elif new:
            worst = new[0]
            # A worse event names the incident; a lesser one must not.
            retitle = not is_open or (worst.severity is Severity.MAJOR and held != "major")
        elif was_state and record.hold and is_open:
            # The state is over, the event is not: the title must not name the state.
            worst = Finding(Severity(record.said_severity), record.said_text, record.said_advice)
        elif record.hold or drive.partial:
            return None
        else:
            return self._make(drive, "the drive reports no problem", Severity.MAJOR, now, ok=True)
        details: dict[str, object] = {
            "device": ", ".join(drive.devices),
            "folders": list(drive.folders),
            "temperature_c": drive.temperature_c,
            "wear_percent": drive.wear_percent,
            "bad_sectors": drive.bad_sectors,
            "media_errors": drive.media_errors,
            "what_to_do": worst.advice,
            "problems": [f.text for f in (*found, *new)],
        }
        signal = self._make(
            drive,
            message(drive, worst),
            worst.severity,
            now,
            details=details,
            retitle=retitle,
            # A file system on it that became read-only is the same problem.
            headline=critical,
            cause=READ_ONLY_MARKER if critical and drive.folders else None,
        )
        signal.worse = dying
        # One drive, however many devices the kernel gives it.
        marks = [m for device in drive.devices for m in drive_marks([device])]
        if drive.identity:
            marks.append(drive.identity)
        signal.drive = tuple(dict.fromkeys(marks))
        return signal

    def _make(
        self,
        drive: Drive,
        text: str,
        severity: Severity,
        now: datetime,
        *,
        ok: bool = False,
        details: dict[str, object] | None = None,
        retitle: bool = True,
        headline: bool = False,
        cause: str | None = None,
    ) -> Signal:
        return Signal(
            source=SOURCE,
            subject=drive.name,
            status=SignalStatus.OK if ok else SignalStatus.FAILING,
            message=text,
            severity=severity,
            ts=now,
            details=details or {},
            retitle=retitle,
            headline=headline,
            cause_marker=cause,
        )

    def _gone(
        self,
        records: dict[str, Record],
        present: set[str],
        open_names: dict[str, tuple[int, str]],
        now: datetime,
    ) -> None:
        """Ends the incidents of drives that are not there any more, without "recovered":
        that a drive is missing is not this check's to say."""
        for name, record in list(records.items()):
            if name in present:
                continue
            if not record.gone:
                record.gone = now.isoformat()
            try:
                since = now - datetime.fromisoformat(record.gone)
            except (ValueError, TypeError):
                since = timedelta()
                record.gone = now.isoformat()
            if since >= FORGET_AFTER:
                del records[name]
        while len(records) > MAX_RECORDS:
            del records[min(records, key=lambda n: (not records[n].gone, records[n].gone))]
        for name, (incident_id, key) in open_names.items():
            if name in present or self.close is None:
                continue
            gone = records.get(name)
            ignored = self._ignored(name)
            if not ignored:
                self._missed[name] = self._missed.get(name, 0) + 1
                if (
                    gone is None
                    or self._missed[name] < GONE_READS
                    or now - datetime.fromisoformat(gone.gone) < GONE_AFTER
                ):
                    continue
            if gone is not None:
                gone.hold, gone.state, gone.critical, gone.hot = "", False, False, False
            why = "is ignored by the config" if ignored else "is not there any more"
            self.close(incident_id, key, name, f"the drive {why}")

    def _view(self, drive: Drive, record: Record, found: list[Finding], fresh: bool) -> DriveView:
        health: Health = "good"
        note = found[0].text if found else ""
        if not fresh:
            asleep = drive.updated is not None and drive.rotation > 0
            health = "asleep" if asleep else "unknown"
            note = "no reading of the last two days" if drive.updated else "never read yet"
            if record.state:
                note += "; it reported a problem when it was last read"
        elif found and found[0].severity is Severity.CRITICAL:
            health = "failing"
        elif record.state or record.hold == "major":
            health = "warning"
            note = note or record.said_text
        elif drive.wear_percent is not None and drive.wear_percent >= self.cfg.wear_percent:
            health = "worn"
        hours = drive.power_hours
        return DriveView(
            name=drive.name,
            health=health,
            note=note,
            device=", ".join(drive.devices),
            temperature_c=drive.temperature_c,
            wear_percent=drive.wear_percent,
            wear_about=drive.wear_about,
            age_years=None if hours is None else round(hours / 8766, 1),
            size_bytes=drive.size_bytes,
            bad_sectors=drive.bad_sectors,
            media_errors=drive.media_errors,
            folders=list(drive.folders),
        )

    def _say(self, reading: Reading) -> None:
        """Once for each change, never at every check."""
        said = f"{reading.state} {reading.error} {reading.nvme_unread}"
        said += f" {len(reading.drives)} {len(reading.silent)}"
        if said == self._said:
            return
        self._said = said
        if reading.state == "ok":
            log.info(
                "drive health: watching %d drive(s); %d more report nothing about their health",
                len(reading.drives),
                len(reading.silent),
            )
            if reading.nvme_unread:
                log.info("drive health: %s", reading.nvme_unread)
        elif reading.state in ("missing", "no bus"):
            log.info("drive health: not watched, there is no udisks2 to ask (%s)", reading.error)
        else:
            log.warning("drive health: udisks2 cannot be asked (%s)", reading.error)

    def lines(self) -> list[str]:
        """The drives as text, for the model. Never a serial number."""
        return [describe(v) for v in self.views]


def describe(v: DriveView) -> str:
    parts = [f"drive {v.name}: {v.health}"]
    if v.note:
        parts.append(v.note)
    if v.temperature_c is not None:
        parts.append(f"{v.temperature_c:.0f} C")
    if v.wear_percent is not None:
        parts.append(f"wear {'about ' if v.wear_about else ''}{v.wear_percent}%")
    if v.bad_sectors is not None:
        parts.append(f"bad sectors {v.bad_sectors}")
    if v.media_errors is not None:
        parts.append(f"media errors {v.media_errors}")
    if v.age_years is not None:
        parts.append(f"powered on {v.age_years} years")
    if v.folders:
        parts.append("holds " + ", ".join(v.folders))
    if v.device:
        parts.append(f"now /dev/{v.device}")
    return "; ".join(parts)
