"""SQLite store (WAL). One file in the state directory holds everything.

Timestamps are stored as fixed-width UTC strings, so comparing them as text is correct.
The schema is versioned with `PRAGMA user_version`; add new steps to MIGRATIONS.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

from .logsources import is_covered
from .models import (
    FOREVER,
    DashboardChange,
    DashboardCheck,
    DiagnosisRecord,
    HostEvent,
    Incident,
    IncidentState,
    LinkPress,
    MessageRecord,
    MuteRecord,
    NotificationRecord,
    ProbeRow,
    Severity,
    Signal,
    SignalRecord,
    SignalStatus,
    UserState,
    incident_title,
    utcnow,
    without_earlier_note,
)
from .mounts import MISSING_MARKER
from .notifier_ids import Changes, Known, match, match_old_names

MIGRATIONS: list[str] = [
    # v1
    """
    CREATE TABLE incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fingerprint TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        state TEXT NOT NULL,
        opened_at TEXT NOT NULL,
        down_since TEXT NOT NULL,
        recovered_at TEXT,
        resolved_at TEXT,
        cause_marker TEXT,
        ack_by TEXT,
        flapping INTEGER NOT NULL DEFAULT 0,
        user_state TEXT,
        last_signal_at TEXT NOT NULL,
        reopen_times TEXT NOT NULL DEFAULT '[]'
    );
    CREATE INDEX incidents_state ON incidents(state);
    CREATE INDEX incidents_fp ON incidents(fingerprint);

    CREATE TABLE incident_subjects (
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        key TEXT NOT NULL,
        subject TEXT NOT NULL,
        failing INTEGER NOT NULL,
        last_seen TEXT NOT NULL,
        last_message TEXT NOT NULL,
        last_logged_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, key)
    );
    CREATE INDEX subjects_key ON incident_subjects(key);

    CREATE TABLE signals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        source TEXT NOT NULL,
        subject TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        cause_marker TEXT,
        fingerprint TEXT NOT NULL,
        details TEXT NOT NULL,
        incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE
    );
    CREATE INDEX signals_incident ON signals(incident_id);

    CREATE TABLE probe_results (
        service TEXT NOT NULL,
        ts TEXT NOT NULL,
        ok INTEGER NOT NULL,
        latency_ms REAL,
        status_code INTEGER,
        error TEXT
    );
    CREATE INDEX probe_service_ts ON probe_results(service, ts);

    CREATE TABLE probe_hourly (
        service TEXT NOT NULL,
        hour TEXT NOT NULL,
        n INTEGER NOT NULL,
        ok_n INTEGER NOT NULL,
        avg_latency_ms REAL,
        max_latency_ms REAL,
        PRIMARY KEY (service, hour)
    );

    -- Mutes are per watched thing (source:subject), as in the design's services.muted_until.
    CREATE TABLE mutes (
        key TEXT PRIMARY KEY,
        until TEXT NOT NULL,
        by TEXT
    );

    -- Doubles as the delivery outbox: one row per notification per notifier.
    CREATE TABLE notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        kind TEXT NOT NULL,
        priority TEXT NOT NULL,
        notifier TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        payload TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        last_error TEXT
    );
    CREATE INDEX notifications_due ON notifications(state, next_attempt_at);
    """,
    # v2: a mute started from an incident belongs to that incident, not to its subjects.
    """
    ALTER TABLE incidents ADD COLUMN muted_until TEXT;
    """,
    # v3: M1/M2: evidence bundles, diagnoses, follow-up chat.
    """
    CREATE TABLE evidence (
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        part TEXT NOT NULL,
        content TEXT NOT NULL,
        bytes INTEGER NOT NULL,
        collected_at TEXT NOT NULL,
        PRIMARY KEY (incident_id, part)
    );

    CREATE TABLE diagnoses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        tier INTEGER NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        started_at TEXT NOT NULL,
        duration_ms INTEGER,
        tokens INTEGER,
        status TEXT NOT NULL,
        error TEXT,
        result TEXT,
        tool_calls TEXT NOT NULL DEFAULT '[]',
        quote_check TEXT
    );
    CREATE INDEX diagnoses_incident ON diagnoses(incident_id);
    CREATE INDEX diagnoses_started ON diagnoses(started_at);

    CREATE TABLE messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        role TEXT NOT NULL,
        text TEXT NOT NULL
    );
    CREATE INDEX messages_incident ON messages(incident_id);
    """,
    # v4: M4: notifications not tied to one incident (the daily digest), and the digests.
    """
    CREATE TABLE notifications_v4 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        kind TEXT NOT NULL,
        priority TEXT NOT NULL,
        notifier TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        payload TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        last_error TEXT
    );
    INSERT INTO notifications_v4 SELECT id, incident_id, ts, kind, priority, notifier, title,
        body, payload, state, attempts, next_attempt_at, last_error FROM notifications;
    DROP TABLE notifications;
    ALTER TABLE notifications_v4 RENAME TO notifications;
    CREATE INDEX notifications_due ON notifications(state, next_attempt_at);

    CREATE TABLE digests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        data TEXT NOT NULL
    );
    CREATE INDEX digests_ts ON digests(ts);
    """,
    # v5: a tier can fall back to other providers; those attempts are rows of their own that
    # do not count against the daily budget.
    """
    ALTER TABLE diagnoses ADD COLUMN fallback INTEGER NOT NULL DEFAULT 0;
    """,
    # v6: the Images page's registry checks, kept so a restart does not ask every registry
    # again at once. `digest` is the tag's remote digest; `error` why the check failed.
    """
    CREATE TABLE image_checks (
        reference TEXT PRIMARY KEY,
        checked_at TEXT NOT NULL,
        digest TEXT,
        error TEXT
    );
    """,
    # v7: the newer version tags a check found (same major, higher major), and why the tag
    # list could not be read.
    """
    ALTER TABLE image_checks ADD COLUMN newer TEXT;
    ALTER TABLE image_checks ADD COLUMN newer_major TEXT;
    ALTER TABLE image_checks ADD COLUMN tags_error TEXT;
    """,
    # v8: host events (boots, NixOS activations) that open a settle period, and the event
    # an incident opened shortly after. `ident` keeps one row per event across restarts;
    # `ref` is what the watcher compares against (the boot id, the system store path).
    """
    CREATE TABLE host_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        ts TEXT NOT NULL,
        detail TEXT NOT NULL,
        ident TEXT NOT NULL UNIQUE,
        ref TEXT
    );
    CREATE INDEX host_events_ts ON host_events(ts);
    ALTER TABLE incidents ADD COLUMN host_event_id INTEGER
        REFERENCES host_events(id) ON DELETE SET NULL;
    """,
    # v9: rows written before signals were redacted are cleaned once, in the background
    # (scrub.py). A row here is removed when its step has finished: rewriting the rows, then
    # writing the file anew.
    """
    CREATE TABLE cleanups (name TEXT PRIMARY KEY);
    INSERT INTO cleanups VALUES ('redact'), ('vacuum');
    """,
    # v10: automatic restarts of systemd services, per unit and hour.
    """
    CREATE TABLE unit_restarts (
        unit TEXT NOT NULL,
        hour TEXT NOT NULL,
        n INTEGER NOT NULL,
        PRIMARY KEY (unit, hour)
    );
    """,
    # v11: the notify entries of the last run, so that stored messages follow their notifier
    # when the config changes (notifier_ids.py). `forgiven`: a failure that a later test
    # message ended. The mark: rows called `ntfy:0` by older versions still need their name.
    """
    CREATE TABLE notifiers (
        name TEXT PRIMARY KEY,
        chosen INTEGER NOT NULL,
        type TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        position INTEGER NOT NULL
    );
    ALTER TABLE notifications ADD COLUMN forgiven INTEGER NOT NULL DEFAULT 0;
    INSERT INTO cleanups VALUES ('notifier-names');
    """,
    # v12: the incidents a notifier has not heard of, because it was added or its address
    # changed while they were open. Empty in normal use.
    """
    CREATE TABLE unheard (
        notifier TEXT NOT NULL,
        incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
        PRIMARY KEY (notifier, incident_id)
    );
    """,
    # v13: the redactor knows many more secrets, so the stored rows are cleaned once more.
    """
    INSERT OR IGNORE INTO cleanups VALUES ('redact'), ('vacuum');
    """,
    # v14: the kinds of log lines that are known for each source (only their hashes,
    # logpatterns.py), and when the journal detector began to learn them.
    """
    CREATE TABLE journal_patterns (
        source TEXT NOT NULL,
        pattern TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        PRIMARY KEY (source, pattern)
    );
    CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
    """,
    # v15: what the AI uses, added up by UTC day. Its own table: it must outlive incidents
    # (the daily limit is counted here) and hold the chat too. `counted` and `counted_paid`
    # are the runs of the daily limit: all of them, and those that asked a paid model.
    """
    CREATE TABLE ai_use (
        day TEXT NOT NULL,
        tier INTEGER NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        purpose TEXT NOT NULL,
        runs INTEGER NOT NULL DEFAULT 0,
        counted INTEGER NOT NULL DEFAULT 0,
        counted_paid INTEGER NOT NULL DEFAULT 0,
        done INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        untold INTEGER NOT NULL DEFAULT 0,
        input INTEGER NOT NULL DEFAULT 0,
        cache_write INTEGER NOT NULL DEFAULT 0,
        cache_read INTEGER NOT NULL DEFAULT 0,
        output INTEGER NOT NULL DEFAULT 0,
        unsplit INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (day, tier, provider, model, purpose)
    );
    """,
    # v16: jobs that are expected to report (jobs.py): one row each, and its last runs.
    # `every_s` and the other numbers are set for jobs of the wrapper; those of the config
    # are read from the config. `moved_until`: a deadline that fell into a time in which the
    # computer was off, moved once until the next success.
    """
    CREATE TABLE jobs (
        name TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        every_s INTEGER,
        grace_s INTEGER,
        max_runtime_s INTEGER,
        severity TEXT,
        known_at TEXT NOT NULL,
        last_success TEXT,
        last_failure TEXT,
        last_result TEXT,
        last_exit INTEGER,
        last_output TEXT NOT NULL DEFAULT '',
        failure_output TEXT NOT NULL DEFAULT '',
        pending_output TEXT NOT NULL DEFAULT '',
        moved_until TEXT
    );
    CREATE TABLE job_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job TEXT NOT NULL REFERENCES jobs(name) ON DELETE CASCADE,
        run TEXT,
        started_at TEXT,
        ended_at TEXT,
        duration_s REAL,
        exit_code INTEGER,
        result TEXT NOT NULL
    );
    CREATE INDEX job_runs_job ON job_runs(job, id);
    """,
    # v17: the history of the values of the computer (history.py). `step` is the seconds one
    # row stands for, `ts` when they began (seconds since 1970), `avg` and `high` are whole
    # tenths. Without a rowid and with short numbers a row stays small.
    """
    CREATE TABLE host_samples (
        key TEXT NOT NULL,
        step INTEGER NOT NULL,
        ts INTEGER NOT NULL,
        avg INTEGER NOT NULL,
        high INTEGER NOT NULL,
        PRIMARY KEY (key, step, ts)
    ) WITHOUT ROWID;
    """,
    # v18: reminders. `told_at`: the newest message that said the problem is down.
    # `ack_at`: when it was acknowledged. `reminded_until`: reminder times up to here are
    # done. Old acknowledgements count from the update.
    """
    ALTER TABLE incidents ADD COLUMN told_at TEXT;
    ALTER TABLE incidents ADD COLUMN ack_at TEXT;
    ALTER TABLE incidents ADD COLUMN reminded_until TEXT;
    UPDATE incidents SET told_at=(
        SELECT MAX(n.ts) FROM notifications n WHERE n.incident_id=incidents.id
        AND n.kind IN ('opened','reopened','escalated','flapping','improved','baseline'))
        WHERE user_state='down' AND state!='resolved';
    UPDATE incidents SET ack_at=strftime('%Y-%m-%dT%H:%M:%f000+00:00','now')
        WHERE ack_by IS NOT NULL;
    """,
    # v19: which drive each problem is about, so that all that one dying drive does is one
    # incident, also after a restart of monaitoring.
    """
    ALTER TABLE incident_subjects ADD COLUMN drive TEXT NOT NULL DEFAULT '';
    """,
    # v20: the requests opened in the NixOS repository (nixos_repo.py), for the daily limit
    # and "one per incident" after a restart. No foreign key: a row of the last day must
    # outlive its incident. `state`: started (written before the push), not pushed (the push
    # failed: not counted), open, failed (pushed, but the request failed).
    """
    CREATE TABLE pull_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        incident_id INTEGER NOT NULL,
        branch TEXT NOT NULL,
        url TEXT NOT NULL DEFAULT '',
        tier INTEGER,
        state TEXT NOT NULL,
        ts TEXT NOT NULL
    );
    CREATE INDEX pull_requests_incident ON pull_requests(incident_id);
    """,
    # v21: a pause that a person starts is a host event that also says when it ends.
    """
    ALTER TABLE host_events ADD COLUMN until TEXT;
    """,
    # v22: when the image behind a newer version tag was built, so a registry is asked once
    # (a GET of a manifest counts as a pull). `created` NULL: the image gives no date;
    # `failed`: the registry did not answer. Checks that named a new major are done again,
    # because that major may be an old image with a high number.
    """
    CREATE TABLE image_dates (
        reference TEXT PRIMARY KEY,
        created TEXT,
        asked_at TEXT NOT NULL,
        failed INTEGER NOT NULL DEFAULT 0
    );
    DELETE FROM image_checks WHERE newer_major IS NOT NULL;
    """,
    # v23: "Was this right?" The owner's answer to an explanation, and what a problem was
    # in the owner's own words. Both are asked for by the next problem like it, so the
    # answered explanations have a small index of their own.
    """
    ALTER TABLE diagnoses ADD COLUMN verdict TEXT;
    CREATE INDEX diagnoses_verdict ON diagnoses(incident_id) WHERE verdict IS NOT NULL;
    CREATE TABLE owner_notes (
        incident_id INTEGER PRIMARY KEY REFERENCES incidents(id) ON DELETE CASCADE,
        text TEXT NOT NULL
    );
    """,
    # v24: how bad a problem was when it was muted. A mute with an end ends when the problem
    # becomes critical and was less than that then. NULL (mutes from before) stays quiet.
    """
    ALTER TABLE incidents ADD COLUMN muted_severity TEXT;
    ALTER TABLE mutes ADD COLUMN severity TEXT;
    """,
    # v25: checks that a person adds in the dashboard (websites, ports, pings, DNS names), and
    # the changes to them, so that the newest one can be undone. The config file wins.
    """
    CREATE TABLE dashboard_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        entry TEXT NOT NULL,
        created TEXT NOT NULL,
        changed TEXT NOT NULL,
        by_whom TEXT NOT NULL,
        UNIQUE (kind, name)
    );
    CREATE TABLE dashboard_check_changes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        by_whom TEXT NOT NULL,
        what TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        old TEXT,
        new TEXT,
        undone_at TEXT,
        undone_by TEXT
    );
    """,
]

JOB_RUNS_KEPT = 30
LINK_PRESSES = "links:"  # in `meta`, followed by the id of the incident
LINK_PRESSES_KEPT = 20
SAMPLE_BATCH = 2000  # rows of `host_samples` that one step of the clean-up may change
PROBE_BATCH = 5000  # website results after which a step of the clean-up ends
PATTERN_KEEP = timedelta(days=35)  # weekly and monthly jobs must stay known
PATTERNS_PER_SOURCE = 500
PATTERNS_KEPT = 20_000
LEARNING_STARTED = "journal_learning_started"  # in `meta`
SYSTEM_IMAGE = "system_image"  # in `meta`: {"version", "boot", "seen"} of the booted image
SYSTEM_IMAGE_CHANGES = "system_image_changes"  # in `meta`: [[boot time, old, new], ...]
SYSTEM_IMAGE_KEPT = 10
_PUT_META = "INSERT INTO meta VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value"
SIGNAL_LOG_REFRESH = timedelta(hours=1)
# The problems that the owner said something about; small, and both sides have an index.
_ANSWERED = (
    "(SELECT incident_id FROM owner_notes UNION"
    " SELECT incident_id FROM diagnoses WHERE verdict IS NOT NULL)"
)
OLD_NAMES = "notifier-names"  # the mark in `cleanups` of migration v11
OPEN_PROBLEMS = "open_problems"  # the message kind: the list a new notifier gets
REMINDER = "reminder"  # the message kind: problems that are still open
# A waiting message of one of these kinds tells its notifier about the incident anyway.
_TELLS_DOWN = ("opened", "reopened", "escalated", "flapping", "improved", "baseline")
# What waits in the queue during quiet hours: alerts, lists and "Recovered". An on-call tool
# still gets every end of a problem at once.
WAIT_AT_NIGHT = (*_TELLS_DOWN, OPEN_PROBLEMS, REMINDER, "recovered")
PAGES_WAIT_AT_NIGHT = _TELLS_DOWN
_TELLS_OVER = ("recovered", "resolved", "expired")  # the last two only for on-call tools
RESTART_DAYS = 2  # only the last 24 h are shown
VACUUM_IN_MEMORY = 128 * 1024 * 1024  # a VACUUM in memory takes about 1.4 times the size
# After a failed write, saving counts as working again only if this much new data fits and
# the disk has this much room. A small write can fit into a full database.
PROBE_BYTES = 64 * 1024
MIN_FREE_BYTES = 1024 * 1024
# While saving works, a test write this often; every one is a commit, and small machines
# (SD cards, sleeping drives) should not get one every few seconds.
HEALTHY_TEST_EVERY_S = 60
# Another program holds the database (a backup, VACUUM): often over in a moment.
_BUSY = {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}
# DatabaseErrors that mean a bug in a statement, not a database that cannot be written.
_BUGS = (
    sqlite3.IntegrityError,
    sqlite3.ProgrammingError,
    sqlite3.DataError,
    sqlite3.NotSupportedError,
)
# A damaged file does not repair itself, and writing something new may still work.
_CORRUPT = {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}

log = logging.getLogger(__name__)


AI_USE_DAYS = 400  # what the AI used is kept this long
AI_COUNTS = (
    "runs",
    "counted",
    "counted_paid",
    "done",
    "failed",
    "untold",
    "input",
    "cache_write",
    "cache_read",
    "output",
    "unsplit",
)


PAUSE_MAX = timedelta(days=1)  # the longest pause that can be started
PAUSE_OWED = "pause_owed"  # meta: the pause whose summary is still to be made
PAUSE_HELD = "pause_held"  # meta: what that summary, or the one of quiet hours, must look at
NIGHT_OWED = "night_owed"  # meta: "start end" of quiet hours whose summary is still to be made
NIGHT_RECOVERED = "night_recovered"  # meta: "Recovered" that waits for the end of quiet hours
NIGHT_RECOVERED_KEPT = 500


def is_storage_error(exc: BaseException) -> bool:
    """True when the database could not be read or written; False for a bug in our own
    statements (a broken constraint, a wrong query), which must not be taken for that."""
    if not isinstance(exc, sqlite3.DatabaseError) or isinstance(exc, _BUGS):
        return False
    # SQLite's generic code is what it gives for a wrong statement.
    return getattr(exc, "sqlite_errorcode", None) != sqlite3.SQLITE_ERROR


def _severity_clause(info: bool | None) -> tuple[str, tuple[str, ...]]:
    """For a query on `incidents i`: only severity `info` (True) or all others (False)."""
    if info is None:
        return "", ()
    return (" AND i.severity=?" if info else " AND i.severity!=?"), (Severity.INFO.value,)


def _ts(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def _note_change(
    c: sqlite3.Connection,
    now: datetime,
    by: str,
    what: str,
    kind: str,
    name: str,
    old: dict[str, Any] | None,
    new: dict[str, Any] | None,
) -> None:
    """Keep the newest 200 changes: the page shows them and undo needs the last one."""
    c.execute(
        "INSERT INTO dashboard_check_changes(ts, by_whom, what, kind, name, old, new)"
        " VALUES (?,?,?,?,?,?,?)",
        (_ts(now), by, what, kind, name, _dumps(old), _dumps(new)),
    )
    c.execute(
        "DELETE FROM dashboard_check_changes WHERE id NOT IN"
        " (SELECT id FROM dashboard_check_changes ORDER BY id DESC LIMIT 200)"
    )


def _dumps(value: dict[str, Any] | None) -> str | None:
    return None if value is None else json.dumps(value, sort_keys=True)


def _check(r: sqlite3.Row) -> DashboardCheck:
    return DashboardCheck(
        id=r["id"],
        kind=r["kind"],
        name=r["name"],
        entry=json.loads(r["entry"]),
        created=datetime.fromisoformat(r["created"]),
        changed=datetime.fromisoformat(r["changed"]),
        by=r["by_whom"],
    )


def _change(r: sqlite3.Row) -> DashboardChange:
    return DashboardChange(
        id=r["id"],
        ts=datetime.fromisoformat(r["ts"]),
        by=r["by_whom"],
        what=r["what"],
        kind=r["kind"],
        name=r["name"],
        old=json.loads(r["old"]) if r["old"] is not None else None,
        new=json.loads(r["new"]) if r["new"] is not None else None,
        undone=r["undone_at"] is not None,
    )


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _critical_end(until: str | None, severity: str | None, now: datetime) -> datetime | None:
    """The end of a mute that a critical problem ends: one that still runs, has an end (not
    forever) and was made below critical. A mute without a severity (made before it was
    kept) is never ended, so it stays quiet."""
    if not until or not severity:
        return None
    ends = datetime.fromisoformat(until)
    if ends <= now or ends >= FOREVER or Severity(severity).rank >= Severity.CRITICAL.rank:
        return None
    return ends


def _full_hour(when: datetime) -> datetime:
    return when.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def _names_in(table: str) -> str:
    """The websites in a table, by jumping through its index from one to the next. With them a
    question about old rows can use the index too, which starts with the name."""
    return (
        f"(WITH RECURSIVE names(service) AS (SELECT MIN(service) FROM {table} UNION ALL"
        f" SELECT (SELECT MIN(t.service) FROM {table} t WHERE t.service>names.service)"
        " FROM names WHERE names.service IS NOT NULL)"
        " SELECT service FROM names WHERE service IS NOT NULL)"
    )


class Watched(NamedTuple):
    """A watched thing in an incident."""

    key: str
    subject: str
    failing: bool
    seen: datetime  # when it last failed or became healthy


@dataclass(frozen=True)
class SubjectTouch:
    is_new: bool
    was_failing: bool


@dataclass(frozen=True)
class HeldRow:
    """A notification that waits for its time, never tried yet."""

    id: int
    incident_id: int
    kind: str
    notifier: str
    more: str = ""  # lines about the problem, to write the message again
    due: datetime | None = None  # only from `first_waiting`: its time, unless it was tried


@dataclass(frozen=True)
class Reminding:
    """An open problem that is known to be down, with what its reminders go by."""

    incident: Incident
    told_at: datetime | None
    ack_at: datetime | None
    reminded_until: datetime | None


@dataclass(frozen=True)
class OutboxRow:
    id: int
    incident_id: int | None  # None: not about one incident (the daily digest)
    kind: str
    priority: str
    notifier: str
    title: str
    body: str
    payload: dict[str, Any]
    attempts: int
    created_at: datetime


@dataclass(frozen=True)
class JobRow:
    name: str
    source: str  # "config" or "wrapper"
    every_s: int | None
    grace_s: int | None
    max_runtime_s: int | None
    severity: str | None
    known_at: datetime
    last_success: datetime | None
    last_failure: datetime | None
    last_result: str | None  # "ok" or "failed"; None until a run has ended
    last_exit: int | None
    last_output: str
    failure_output: str
    pending_output: str
    moved_until: datetime | None


@dataclass(frozen=True)
class JobRun:
    started_at: datetime | None  # None: an end without a start
    ended_at: datetime | None
    duration_s: float | None
    exit_code: int | None
    result: str  # "running", "ok", "failed" or "lost" (never ended)


class SampleJob(NamedTuple):
    """One piece of the clean-up of `host_samples`: the rows of `key` and `step` with
    lo <= ts < hi are deleted, or with `roll_to` added up into rows of that step."""

    key: str
    step: int
    lo: int
    hi: int
    roll_to: int = 0


class DatabaseVersionError(Exception):
    """The database is of a format this version cannot use. The text says what is wrong
    with the file and what to do; it reads after the file's path."""


class Store:
    def __init__(self, path: Path | str) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._joined = False  # inside `one_write()`
        # Why the last write failed, and since when; None while saving works.
        self.write_error: str | None = None
        self.write_error_since: datetime | None = None
        self.write_error_busy = False  # the last failure was only another program's lock
        self.recovered_at: datetime | None = None  # when saving last started to work again
        self._corrupt = False
        self.folder_lock: int | None = None  # see backup.claim; held until close()
        self._next_test = 0.0  # monotonic; the next test write while all is well
        try:
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA foreign_keys=ON")
                self._migrate()
        except BaseException:
            self._conn.close()  # the caller may try again every few seconds
            raise
        self._path = None if str(path) == ":memory:" else Path(path)
        self._inode = self._file_id()

    def _migrate(self) -> None:
        version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        if (
            version == 0
            and self._conn.execute("SELECT 1 FROM sqlite_master WHERE name='incidents'").fetchone()
        ):
            raise DatabaseVersionError(
                "comes from a pre-release version without a schema version; delete it (or the "
                "whole state directory) and start again."
            )
        if version > len(MIGRATIONS):
            raise DatabaseVersionError(
                f"was made by a newer monaitoring (format {version}, this one knows "
                f"{len(MIGRATIONS)}). Install the newer version again. If you made a copy of "
                "this file before the update, you can put that back instead."
            )
        for step in range(version, len(MIGRATIONS)):
            try:
                self._conn.execute("BEGIN")
                for statement in _split(MIGRATIONS[step]):
                    self._conn.execute(statement)
                self._conn.execute(f"PRAGMA user_version={step + 1}")
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:  # as in _tx: keep the first error
                    with suppress(sqlite3.Error):
                        self._conn.execute("ROLLBACK")
                raise

    def schema_version(self) -> int:
        with self._lock:
            return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def close(self) -> None:
        with self._lock:  # a thread may be in the middle of a query (history.py)
            self._conn.close()
        if self.folder_lock is not None:
            os.close(self.folder_lock)
            self.folder_lock = None

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._joined:  # only the thread that holds the lock can get here
                yield self._conn
                return
            try:
                self._conn.execute("BEGIN")
                yield self._conn
                self._conn.execute("COMMIT")
            except BaseException as exc:
                # A full disk can make SQLite roll back by itself, and a failed COMMIT can
                # leave the transaction open. Either way, the first error is the one to raise.
                if self._conn.in_transaction:
                    with suppress(sqlite3.Error):
                        self._conn.execute("ROLLBACK")
                if is_storage_error(exc):
                    code = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF
                    self._corrupt |= code in _CORRUPT
                    self._cannot_write(str(exc), busy=code in _BUSY)
                raise

    @contextmanager
    def one_write(self) -> Iterator[None]:
        """The writes inside become one: all of them or none, with one wait for the disk
        instead of hundreds. Nothing inside may await or catch a database error."""
        with self._tx():
            self._joined = True
            try:
                yield
            finally:
                self._joined = False

    def _cannot_write(self, reason: str, *, busy: bool = False) -> None:
        if self.write_error is None:
            log.error("cannot save to the database: %s", reason)
            self.write_error_since = utcnow()
        self.write_error = reason
        self.write_error_busy = busy

    def _file_id(self) -> tuple[int, int] | None:
        if self._path is None:
            return None
        try:
            st = os.stat(self._path)
        except OSError:
            return None
        return st.st_dev, st.st_ino

    def check_writable(self) -> None:
        """Try a write, so that a problem and its end are noticed with no news to save: at
        every call while there is a problem, else once a minute. Only this clears
        `write_error`."""
        if self._file_id() != self._inode:
            # SQLite keeps writing to a file that was moved or deleted, and nobody sees it.
            self._cannot_write("the database file was moved or deleted")
            return
        try:
            if self.write_error is None:
                if time.monotonic() < self._next_test:
                    return
                self._next_test = time.monotonic() + HEALTHY_TEST_EVERY_S
                with self._tx() as c:
                    c.execute(f"PRAGMA user_version={len(MIGRATIONS)}")
                return
            if self._corrupt:
                return
            # A table made for the test and dropped again, so the schema stays as it is.
            with self._tx() as c:
                c.execute("DROP TABLE IF EXISTS write_probe")
                c.execute("CREATE TABLE write_probe(data BLOB)")
                c.execute("INSERT INTO write_probe VALUES (zeroblob(?))", (PROBE_BYTES,))
            with self._tx() as c:
                c.execute("DROP TABLE write_probe")
            if self._path and shutil.disk_usage(self._path.parent).free < MIN_FREE_BYTES:
                return
        except OSError:
            return
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # already recorded by _tx
        log.warning("saving to the database works again")
        self.write_error = self.write_error_since = None
        self.write_error_busy = False
        self.recovered_at = utcnow()

    def _all(self, query: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(query, params).fetchall()

    def _one(self, query: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            row: sqlite3.Row | None = self._conn.execute(query, params).fetchone()
        return row

    # -- incidents -----------------------------------------------------------------------

    def _incident(self, row: sqlite3.Row, now: datetime | None = None) -> Incident:
        subjects = self._all(
            "SELECT subject FROM incident_subjects WHERE incident_id=? ORDER BY rowid", (row["id"],)
        )
        return Incident(
            id=row["id"],
            fingerprint=row["fingerprint"],
            title=row["title"],
            severity=Severity(row["severity"]),
            state=IncidentState(row["state"]),
            opened_at=datetime.fromisoformat(row["opened_at"]),
            down_since=datetime.fromisoformat(row["down_since"]),
            recovered_at=_dt(row["recovered_at"]),
            resolved_at=_dt(row["resolved_at"]),
            affected=_affected([s["subject"] for s in subjects], row["title"]),
            cause_marker=row["cause_marker"],
            ack_by=row["ack_by"],
            flapping=bool(row["flapping"]),
            muted_until=_dt(row["muted_until"]),
            user_state=UserState(row["user_state"]) if row["user_state"] else None,
            muted=self.is_muted(row["id"], now or utcnow()),
            host_event=self.host_event(row["host_event_id"]) if row["host_event_id"] else None,
        )

    def create_incident(
        self,
        *,
        fingerprint: str,
        title: str,
        severity: Severity,
        opened_at: datetime,
        key: str,
        subject: str,
        message: str,
        cause_marker: str | None,
        user_state: UserState | None,
        host_event_id: int | None = None,
        drive: str = "",
    ) -> Incident:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO incidents(fingerprint, title, severity, state, opened_at, down_since,"
                " cause_marker, user_state, last_signal_at, host_event_id)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    fingerprint,
                    title,
                    severity.value,
                    IncidentState.OPEN.value,
                    _ts(opened_at),
                    _ts(opened_at),
                    cause_marker,
                    user_state.value if user_state else None,
                    _ts(opened_at),
                    host_event_id,
                ),
            )
            incident_id = int(cur.lastrowid or 0)
            c.execute(
                "INSERT INTO incident_subjects VALUES (?,?,?,1,?,?,?,?)",
                (incident_id, key, subject, _ts(opened_at), message, _ts(opened_at), drive),
            )
        return self.get_incident(incident_id, opened_at)

    def get_incident(self, incident_id: int, now: datetime | None = None) -> Incident:
        row = self._one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if row is None:
            raise KeyError(incident_id)
        return self._incident(row, now)

    def list_incidents(
        self,
        states: list[IncidentState] | None = None,
        *,
        service: str | None = None,
        since: datetime | None = None,
        limit: int = 200,
        info: bool | None = None,
        severity: Severity | None = None,
        before: int | None = None,
    ) -> list[Incident]:
        """`info`: True for those of severity `info` only, False for all others, so that
        many of one kind cannot push the other out of the `limit`. `before`: only those
        with a smaller id."""
        where: list[str] = []
        params: list[Any] = []
        if info is not None:
            where.append("severity=?" if info else "severity!=?")
            params.append(Severity.INFO.value)
        if severity:
            where.append("severity=?")
            params.append(severity.value)
        if before is not None:
            where.append("id<?")
            params.append(before)
        if states:
            where.append(f"state IN ({','.join('?' * len(states))})")
            params += [s.value for s in states]
        if service:
            where.append(
                "id IN (SELECT incident_id FROM incident_subjects WHERE subject=? OR key=?)"
            )
            params += [service, service]
        if since:
            where.append("opened_at>=?")
            params.append(_ts(since))
        query = "SELECT * FROM incidents"
        if where:
            query += " WHERE " + " AND ".join(where)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return [self._incident(r) for r in self._all(query, tuple(params))]

    def find_active_by_key(self, key: str, info: bool | None = None) -> Incident | None:
        """`info` as in `list_incidents`, here and in the two searches below."""
        only, params = _severity_clause(info)
        row = self._one(
            "SELECT i.* FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            f" WHERE s.key=? AND i.state IN ('open','diagnosed'){only} ORDER BY i.id DESC LIMIT 1",
            (key, *params),
        )
        return self._incident(row) if row else None

    def find_active_by_marker(
        self, marker: str, since: datetime, info: bool | None = None
    ) -> Incident | None:
        only, params = _severity_clause(info)
        row = self._one(
            "SELECT i.* FROM incidents i WHERE i.cause_marker=? AND i.state IN ('open','diagnosed')"
            f" AND i.last_signal_at>=?{only} ORDER BY i.id DESC LIMIT 1",
            (marker, _ts(since), *params),
        )
        return self._incident(row) if row else None

    def find_recovered_by_key(
        self, key: str, since: datetime, info: bool | None = None
    ) -> Incident | None:
        only, params = _severity_clause(info)
        row = self._one(
            "SELECT i.* FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            f" WHERE s.key=? AND i.state='recovered' AND i.recovered_at>=?{only}"
            " ORDER BY i.id DESC LIMIT 1",
            (key, _ts(since), *params),
        )
        return self._incident(row) if row else None

    def resolved_by_hand(self, key: str, since: datetime) -> bool:
        """Whether a person pressed Resolve on an incident in which `key` still failed, at or
        after `since`. Every other way to close one clears the subject first."""
        row = self._one(
            "SELECT 1 FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            " WHERE s.key=? AND s.failing=1 AND i.state='resolved' AND i.resolved_at>=? LIMIT 1",
            (key, _ts(since)),
        )
        return row is not None

    def find_active_by_drive(
        self, marks: tuple[str, ...], info: bool | None = None
    ) -> Incident | None:
        """The newest open incident in which something about this drive still fails."""
        only, params = _severity_clause(info)
        rows = self._all(
            "SELECT i.id, s.drive FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            " WHERE s.failing=1 AND s.drive!='' AND i.state IN ('open','diagnosed')"
            f"{only} ORDER BY i.id DESC",
            params,
        )
        for row in rows:
            if set(marks) & set(row["drive"].split()):
                return self.get_incident(row["id"])
        return None

    def drive_marks_of(self, incident_id: int) -> set[str]:
        """The marks of the drives of what still fails in this incident."""
        rows = self._all(
            "SELECT drive FROM incident_subjects WHERE incident_id=? AND failing=1", (incident_id,)
        )
        return {mark for r in rows for mark in r["drive"].split()}

    def active_failing_keys(self, prefix: str) -> list[tuple[int, str, str]]:
        """(incident_id, key, subject) for failing subjects whose key starts with `prefix`."""
        rows = self._all(
            "SELECT s.incident_id, s.key, s.subject FROM incident_subjects s"
            " JOIN incidents i ON i.id=s.incident_id"
            " WHERE s.failing=1 AND i.state IN ('open','diagnosed') AND substr(s.key,1,?)=?",
            (len(prefix), prefix),
        )
        return [(r["incident_id"], r["key"], r["subject"]) for r in rows]

    def active_markers(self) -> dict[str, str]:
        """key -> the cause marker of the newest active incident that has it, "" for none.
        One query, however many there are."""
        rows = self._all(
            "SELECT s.key, i.cause_marker FROM incident_subjects s"
            " JOIN incidents i ON i.id=s.incident_id"
            " WHERE i.state IN ('open','diagnosed') ORDER BY i.id"
        )
        return {r["key"]: r["cause_marker"] or "" for r in rows}

    def failing_keys(self, incident_id: int) -> list[str]:
        rows = self._all(
            "SELECT key FROM incident_subjects WHERE incident_id=? AND failing=1", (incident_id,)
        )
        return [r["key"] for r in rows]

    def stale_failing(self, prefixes: list[str], before: datetime) -> list[tuple[int, str, str]]:
        """Failing subjects of push-style sources that have been silent since `before`."""
        out: list[tuple[int, str, str]] = []
        for prefix in prefixes:
            rows = self._all(
                "SELECT s.incident_id, s.key, s.subject FROM incident_subjects s"
                " JOIN incidents i ON i.id=s.incident_id"
                " WHERE s.failing=1 AND i.state IN ('open','diagnosed')"
                " AND substr(s.key,1,?)=? AND s.last_seen<?",
                (len(prefix), prefix, _ts(before)),
            )
            out += [(r["incident_id"], r["key"], r["subject"]) for r in rows]
        return out

    def active_subjects(self, since: datetime) -> dict[int, list[Watched]]:
        """The subjects of the active incidents that saw a signal since `since`."""
        return self._subjects_by_incident(
            "i.state IN ('open','diagnosed') AND i.last_signal_at>=?", (_ts(since),)
        )

    def recovered_subjects(self, since: datetime) -> dict[int, list[Watched]]:
        """The same for incidents that recovered since `since` and whose recovery the user
        has not heard of yet."""
        return self._subjects_by_incident(
            "i.state='recovered' AND i.user_state='down' AND i.recovered_at>=?", (_ts(since),)
        )

    def active_info_subjects(self) -> dict[int, list[Watched]]:
        """The subjects of the active incidents of severity `info`."""
        return self._subjects_by_incident(
            "i.state IN ('open','diagnosed') AND i.severity=?", (Severity.INFO.value,)
        )

    def subject_message(self, incident_id: int, key: str) -> str:
        """What `key` last said in this incident."""
        row = self._one(
            "SELECT last_message FROM incident_subjects WHERE incident_id=? AND key=?",
            (incident_id, key),
        )
        return str(row["last_message"]) if row else ""

    def cleared_since(self, since: datetime) -> dict[int, list[Watched]]:
        """The same for the incidents, active or just recovered, in which something became
        healthy since `since`."""
        return self._subjects_by_incident(
            "i.state IN ('open','diagnosed','recovered') AND EXISTS"
            " (SELECT 1 FROM incident_subjects c WHERE c.incident_id=i.id AND c.failing=0"
            "  AND c.last_seen>=?)",
            (_ts(since),),
        )

    def _subjects_by_incident(
        self, where: str, params: tuple[Any, ...]
    ) -> dict[int, list[Watched]]:
        rows = self._all(
            "SELECT s.incident_id, s.key, s.subject, s.failing, s.last_seen FROM incidents i"
            f" JOIN incident_subjects s ON s.incident_id=i.id WHERE {where} ORDER BY s.rowid",
            params,
        )
        out: dict[int, list[Watched]] = {}
        for r in rows:
            seen = datetime.fromisoformat(r["last_seen"])
            entry = Watched(r["key"], r["subject"], bool(r["failing"]), seen)
            out.setdefault(r["incident_id"], []).append(entry)
        return out

    def touch_subject(
        self, incident_id: int, key: str, subject: str, signal: Signal
    ) -> SubjectTouch:
        """Record that `key` is failing in this incident. Also bumps the incident activity."""
        with self._tx() as c:
            row = c.execute(
                "SELECT failing FROM incident_subjects WHERE incident_id=? AND key=?",
                (incident_id, key),
            ).fetchone()
            if row is None:
                c.execute(
                    "INSERT INTO incident_subjects VALUES (?,?,?,1,?,?,?,?)",
                    (
                        incident_id,
                        key,
                        subject,
                        _ts(signal.ts),
                        signal.message,
                        _ts(signal.ts),
                        " ".join(signal.drive),
                    ),
                )
            else:
                # A disk that is gone may not be known any more (after a restart of
                # monaitoring): what was seen of its drive stays.
                keep = not signal.drive and signal.cause_marker == MISSING_MARKER
                c.execute(
                    "UPDATE incident_subjects SET failing=1, last_seen=?,"
                    " drive=CASE WHEN ? THEN drive ELSE ? END WHERE incident_id=? AND key=?",
                    (_ts(signal.ts), keep, " ".join(signal.drive), incident_id, key),
                )
            c.execute(
                "UPDATE incidents SET last_signal_at=? WHERE id=?", (_ts(signal.ts), incident_id)
            )
        return SubjectTouch(is_new=row is None, was_failing=bool(row and row["failing"]))

    def should_log_signal(self, incident_id: int, key: str, signal: Signal) -> bool:
        """A steady failure is logged on change and hourly, not on every probe cycle."""
        with self._tx() as c:
            row = c.execute(
                "SELECT last_message, last_logged_at FROM incident_subjects"
                " WHERE incident_id=? AND key=?",
                (incident_id, key),
            ).fetchone()
            if row is None:
                return True
            said = without_earlier_note(row["last_message"])
            changed = said != without_earlier_note(signal.message)
            stale = signal.ts - datetime.fromisoformat(row["last_logged_at"]) >= SIGNAL_LOG_REFRESH
            if changed or stale:
                c.execute(
                    "UPDATE incident_subjects SET last_message=?, last_logged_at=?"
                    " WHERE incident_id=? AND key=?",
                    (signal.message, _ts(signal.ts), incident_id, key),
                )
                return True
        return False

    def clear_subject(self, incident_id: int, key: str, when: datetime) -> int:
        """Mark `key` healthy. Returns how many subjects of the incident still fail."""
        with self._tx() as c:
            c.execute(
                "UPDATE incident_subjects SET failing=0, last_seen=? WHERE incident_id=? AND key=?",
                (_ts(when), incident_id, key),
            )
            c.execute("UPDATE incidents SET last_signal_at=? WHERE id=?", (_ts(when), incident_id))
            row = c.execute(
                "SELECT COUNT(*) FROM incident_subjects WHERE incident_id=? AND failing=1",
                (incident_id,),
            ).fetchone()
        return int(row[0])

    def set_state(
        self,
        incident_id: int,
        state: IncidentState,
        when: datetime | None = None,
        *,
        resume: bool = False,
    ) -> None:
        """`resume`: open again, and it is still the same outage (`down_since` stays)."""
        when = when or utcnow()
        with self._tx() as c:
            if state is IncidentState.RECOVERED:
                c.execute(
                    "UPDATE incidents SET state=?, recovered_at=? WHERE id=?",
                    (state.value, _ts(when), incident_id),
                )
            elif state is IncidentState.RESOLVED:
                c.execute(
                    "UPDATE incidents SET state=?, resolved_at=? WHERE id=?",
                    (state.value, _ts(when), incident_id),
                )
            elif resume:
                c.execute(
                    "UPDATE incidents SET state=?, recovered_at=NULL WHERE id=?",
                    (state.value, incident_id),
                )
            else:  # reopening: a new outage period starts now
                c.execute(
                    "UPDATE incidents SET state=?, recovered_at=NULL, down_since=? WHERE id=?",
                    (state.value, _ts(when), incident_id),
                )

    def mark_diagnosed(self, incident_id: int) -> bool:
        """open -> diagnosed. Leaves every other state alone (a diagnosis can finish after the
        incident recovered), and never touches down_since."""
        with self._tx() as c:
            cur = c.execute(
                "UPDATE incidents SET state='diagnosed' WHERE id=? AND state='open'",
                (incident_id,),
            )
        return cur.rowcount > 0

    def raise_severity(self, incident_id: int, severity: Severity) -> None:
        with self._tx() as c:
            c.execute("UPDATE incidents SET severity=? WHERE id=?", (severity.value, incident_id))

    def promote(self, incident_id: int, severity: Severity, when: datetime) -> None:
        """An `info` incident got worse: the outage that counts starts now, and how often the
        known noise came and went before says nothing about it (it is not flapping)."""
        with self._tx() as c:
            c.execute(
                "UPDATE incidents SET severity=?, down_since=?, reopen_times='[]', flapping=0 "
                "WHERE id=?",
                (severity.value, _ts(when), incident_id),
            )

    def set_title(self, incident_id: int, title: str) -> None:
        with self._tx() as c:
            c.execute("UPDATE incidents SET title=? WHERE id=?", (title, incident_id))

    def set_cause_marker(self, incident_id: int, marker: str) -> None:
        with self._tx() as c:
            c.execute("UPDATE incidents SET cause_marker=? WHERE id=?", (marker, incident_id))

    def set_user_state(self, incident_id: int, state: UserState | None) -> None:
        with self._tx() as c:
            c.execute(
                "UPDATE incidents SET user_state=? WHERE id=?",
                (state.value if state else None, incident_id),
            )

    def set_flapping(self, incident_id: int, flapping: bool) -> None:
        with self._tx() as c:
            c.execute("UPDATE incidents SET flapping=? WHERE id=?", (int(flapping), incident_id))

    def set_ack(self, incident_id: int, by: str | None, when: datetime | None = None) -> None:
        at = _ts(when or utcnow()) if by else None
        with self._tx() as c:
            c.execute("UPDATE incidents SET ack_by=?, ack_at=? WHERE id=?", (by, at, incident_id))

    # -- links in messages --------------------------------------------------------------

    def link_presses(self, incident_id: int) -> list[LinkPress]:
        found = json.loads(self.meta(f"{LINK_PRESSES}{incident_id}") or "[]")
        return [LinkPress.model_validate(p) for p in found]

    def add_link_press(self, incident_id: int, press: LinkPress) -> None:
        kept = [*self.link_presses(incident_id), press][-LINK_PRESSES_KEPT:]
        # `end` is left out of answers of the API, but not of the database.
        rows = [p.model_dump(mode="json") | {"end": p.end} for p in kept]
        self.set_meta(f"{LINK_PRESSES}{incident_id}", json.dumps(rows))

    # -- reminders -----------------------------------------------------------------------

    def set_told(self, incident_ids: Sequence[int], when: datetime) -> None:
        """A message says that these are down: reminders count from here."""
        with self._tx() as c:
            c.executemany(
                "UPDATE incidents SET told_at=? WHERE id=?",
                [(_ts(when), i) for i in incident_ids],
            )

    def reminding(self, now: datetime, ids: Sequence[int] | None = None) -> list[Reminding]:
        """The open problems the user knows to be down, of `ids` if given."""
        query = "SELECT * FROM incidents WHERE state IN ('open','diagnosed') AND user_state=?"
        params: list[Any] = [UserState.DOWN.value]
        if ids is not None:
            query += f" AND id IN ({','.join('?' * len(ids))})"
            params += ids
        return [
            Reminding(
                self._incident(r, now),
                _dt(r["told_at"]),
                _dt(r["ack_at"]),
                _dt(r["reminded_until"]),
            )
            for r in self._all(query, tuple(params))
        ]

    def last_reminder_at(self) -> datetime | None:
        row = self._one(
            "SELECT ts FROM notifications WHERE kind=? ORDER BY id DESC LIMIT 1", (REMINDER,)
        )
        return _dt(row["ts"]) if row else None

    def pending_reminders(self, notifier: str) -> list[tuple[int, datetime, list[int]]]:
        """(row id, when queued, incident ids) of the reminders that wait for this notifier."""
        rows = self._all(
            "SELECT id, ts, payload FROM notifications"
            " WHERE kind=? AND notifier=? AND state='pending'",
            (REMINDER, notifier),
        )
        return [
            (r["id"], datetime.fromisoformat(r["ts"]), reminded_ids(json.loads(r["payload"])))
            for r in rows
        ]

    def waiting_news(self, notifier: str) -> set[int]:
        """Incidents about which a message that says "down" still waits for this notifier."""
        marks = ",".join("?" for _ in _TELLS_DOWN)
        rows = self._all(
            "SELECT incident_id, payload FROM notifications WHERE state='pending'"
            f" AND notifier=? AND kind IN ({marks})",
            (notifier, *_TELLS_DOWN),
        )
        found: set[int] = set()
        for r in rows:
            found.add(r["incident_id"])
            covers = _json_object(r["payload"]).get("covers")  # the start-up summary
            if isinstance(covers, list):
                found.update(covers)
        return found

    def listed_since(self, notifier: str, since: datetime) -> set[int]:
        """Incidents in a list of open problems that was written for this notifier since."""
        rows = self._all(
            "SELECT payload FROM notifications WHERE kind=? AND notifier=? AND ts>?"
            " AND state IN ('pending','sent')",
            (OPEN_PROBLEMS, notifier, _ts(since)),
        )
        return {i for r in rows for i in reminded_ids(json.loads(r["payload"]))}

    def add_reminders(
        self,
        done: dict[int, datetime],
        messages: Sequence[dict[str, Any]],
        replaced: Sequence[int],
    ) -> None:
        """In one transaction, so that a crash neither loses nor repeats a reminder:
        `done` is how far each incident is reminded, `messages` are keyword arguments of
        `enqueue_notification`, `replaced` the waiting rows they take over from."""
        with self._tx() as c:
            c.executemany(
                "UPDATE incidents SET reminded_until=? WHERE id=?",
                [(_ts(until), i) for i, until in done.items()],
            )
            c.executemany(
                "UPDATE notifications SET state='superseded' WHERE id=?",
                [(i,) for i in replaced],
            )
            for message in messages:
                _insert_notification(c, **message)

    def record_reopen(self, incident_id: int, when: datetime, window_s: int) -> int:
        """Record a reopen and return how many happened within the flap window."""
        with self._tx() as c:
            row = c.execute(
                "SELECT reopen_times FROM incidents WHERE id=?", (incident_id,)
            ).fetchone()
            times = [datetime.fromisoformat(t) for t in json.loads(row["reopen_times"])]
            times.append(when)
            recent = [t for t in times if (when - t).total_seconds() <= window_s]
            c.execute(
                "UPDATE incidents SET reopen_times=? WHERE id=?",
                (json.dumps([_ts(t) for t in recent]), incident_id),
            )
        return len(recent)

    def reopen_count(self, incident_id: int, now: datetime, window_s: int) -> int:
        row = self._one("SELECT reopen_times FROM incidents WHERE id=?", (incident_id,))
        if row is None:
            return 0
        times = (datetime.fromisoformat(t) for t in json.loads(row["reopen_times"]))
        return sum(1 for t in times if (now - t).total_seconds() <= window_s)

    def recovered_incidents(self) -> list[Incident]:
        rows = self._all("SELECT * FROM incidents WHERE state='recovered'")
        return [self._incident(r) for r in rows]

    # -- signals -------------------------------------------------------------------------

    def add_signal(self, signal: Signal, incident_id: int | None) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO signals(ts, source, subject, status, severity, message, cause_marker,"
                " fingerprint, details, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    _ts(signal.ts),
                    signal.source,
                    signal.subject,
                    signal.status.value,
                    signal.severity.value,
                    signal.message,
                    signal.cause_marker,
                    signal.fingerprint,
                    json.dumps(signal.details, default=str),
                    incident_id,
                ),
            )
            return int(cur.lastrowid or 0)

    def signals_for(self, incident_id: int) -> list[SignalRecord]:
        rows = self._all("SELECT * FROM signals WHERE incident_id=? ORDER BY id", (incident_id,))
        return [
            SignalRecord(
                id=r["id"],
                ts=datetime.fromisoformat(r["ts"]),
                source=r["source"],
                subject=r["subject"],
                status=SignalStatus(r["status"]),
                severity=Severity(r["severity"]),
                message=r["message"],
                cause_marker=r["cause_marker"],
                details=json.loads(r["details"]),
            )
            for r in rows
        ]

    def last_details(self, incident_id: int, source: str, subject: str) -> dict[str, Any]:
        """The details of the newest signal about one thing in an incident."""
        rows = self._all(
            "SELECT details FROM signals WHERE incident_id=? AND source=? AND subject=?"
            " ORDER BY id DESC LIMIT 1",
            (incident_id, source, subject),
        )
        found = json.loads(rows[0]["details"]) if rows else {}
        return found if isinstance(found, dict) else {}

    # -- mutes ---------------------------------------------------------------------------

    def set_mute(
        self, key: str, until: datetime, by: str | None = None, severity: Severity | None = None
    ) -> None:
        """`severity` is how bad the thing was when it was muted (see `severity_of_key`); None for
        a healthy thing, whose mute then lasts its full time."""
        with self._tx() as c:
            c.execute(
                "INSERT INTO mutes(key, until, by, severity) VALUES (?,?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET until=excluded.until, by=excluded.by,"
                " severity=excluded.severity",
                (key, _ts(until), by, severity.value if severity else None),
            )

    def mute_incident(self, incident_id: int, until: datetime, by: str | None = None) -> None:
        """Mute one incident. It ends with the incident: a later, unrelated failure of the same
        thing opens a new incident that is not muted. It records the incident's severity now."""
        with self._tx() as c:
            c.execute(
                "UPDATE incidents SET muted_until=?,"
                " muted_severity=(SELECT severity FROM incidents WHERE id=?) WHERE id=?",
                (_ts(until), incident_id, incident_id),
            )

    def unmute_incident(self, incident_id: int) -> None:
        with self._tx() as c:
            c.execute(
                "UPDATE incidents SET muted_until=NULL, muted_severity=NULL WHERE id=?",
                (incident_id,),
            )

    def severity_of_key(self, key: str) -> Severity | None:
        """How bad a watched thing is now: its newest failing signal in an open incident. None
        when nothing of it fails: a mute of a healthy thing is kept quiet, also when the thing
        becomes critical later (people mute before they work on it)."""
        row = self._one(
            "SELECT s.severity FROM signals s JOIN incident_subjects sub"
            " ON sub.incident_id=s.incident_id AND sub.key=s.source || ':' || s.subject"
            " JOIN incidents i ON i.id=s.incident_id"
            " WHERE sub.key=? AND sub.failing=1 AND s.status=? AND i.state IN ('open','diagnosed')"
            " ORDER BY s.id DESC LIMIT 1",
            (key, SignalStatus.FAILING.value),
        )
        return Severity(row["severity"]) if row else None

    def mute_severity(self, key: str) -> Severity | None:
        """The severity that a mute of this watched thing was made at (None: not known)."""
        row = self._one("SELECT severity FROM mutes WHERE key=?", (key,))
        return Severity(row["severity"]) if row and row["severity"] else None

    def end_worse_mutes(self, incident_id: int | None, key: str, now: datetime) -> list[datetime]:
        """A problem became critical. The mutes with an end that were made below critical end:
        the mute of the incident (if it has one) and the mute of the watched thing that got
        worse. Returns the times until which they were muted."""
        ended: list[datetime] = []
        with self._tx() as c:
            if incident_id is not None:
                row = c.execute(
                    "SELECT muted_until, muted_severity FROM incidents WHERE id=?", (incident_id,)
                ).fetchone()
                if row and (ends := _critical_end(row[0], row[1], now)):
                    c.execute(
                        "UPDATE incidents SET muted_until=NULL, muted_severity=NULL WHERE id=?",
                        (incident_id,),
                    )
                    ended.append(ends)
            row = c.execute("SELECT until, severity FROM mutes WHERE key=?", (key,)).fetchone()
            if row and (ends := _critical_end(row[0], row[1], now)):
                c.execute("DELETE FROM mutes WHERE key=?", (key,))
                ended.append(ends)
        return ended

    def clear_mute(self, key: str) -> bool:
        with self._tx() as c:
            return c.execute("DELETE FROM mutes WHERE key=?", (key,)).rowcount > 0

    def list_mutes(self, now: datetime) -> list[MuteRecord]:
        rows = self._all("SELECT key, until, by FROM mutes WHERE until>? ORDER BY key", (_ts(now),))
        out = []
        for r in rows:
            until = datetime.fromisoformat(r["until"])
            out.append(MuteRecord(key=r["key"], until=until, by=r["by"], forever=until >= FOREVER))
        return out

    def clear_forever_mutes(self, keys: list[str]) -> int:
        """Lift the permanent mutes of these keys (time-limited ones run out by themselves)."""
        if not keys:
            return 0
        with self._tx() as c:
            return c.execute(
                f"DELETE FROM mutes WHERE until>=? AND key IN ({','.join('?' * len(keys))})",
                (_ts(FOREVER), *keys),
            ).rowcount

    def muted_keys(self, now: datetime) -> dict[str, datetime]:
        rows = self._all("SELECT key, until FROM mutes WHERE until>?", (_ts(now),))
        return {r["key"]: datetime.fromisoformat(r["until"]) for r in rows}

    def key_muted(self, key: str, now: datetime) -> bool:
        return is_covered(key, self.muted_keys(now))

    def is_muted(self, incident_id: int, now: datetime) -> bool:
        """Muted by an incident-level mute, or because every subject is muted as a service."""
        row = self._one(
            "SELECT muted_until>? AS incident_muted FROM incidents WHERE id=?",
            (_ts(now), incident_id),
        )
        if row is None:
            return False
        if row["incident_muted"]:
            return True
        keys = [k for k, _, _ in self.subjects_of(incident_id)]
        muted = self.muted_keys(now) if keys else {}
        return bool(keys) and all(is_covered(k, muted) for k in keys)

    # -- host events ---------------------------------------------------------------------

    def add_host_event(
        self, kind: str, ts: datetime, detail: str, ident: str, ref: str | None = None
    ) -> HostEvent | None:
        """Record a boot or rebuild once. None when `ident` is already recorded (the same
        event, seen again after a restart of monaitoring)."""
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO host_events(kind, ts, detail, ident, ref) VALUES (?,?,?,?,?)"
                " ON CONFLICT(ident) DO NOTHING",
                (kind, _ts(ts), detail, ident, ref),
            )
            if not cur.rowcount:
                return None
            event_id = int(cur.lastrowid or 0)
        return HostEvent(id=event_id, kind=kind, ts=ts, detail=detail)

    def start_pause(self, now: datetime, until: datetime, reason: str) -> HostEvent:
        """A new pause, or a new end and reason for the running one. The running one keeps
        its start: the rule about critical problems counts from there."""
        with self.one_write():
            running = self.running_pause(now)
            if running is None:
                self.end_pause(now)
                with self._tx() as c:
                    cur = c.execute(
                        "INSERT INTO host_events(kind, ts, detail, ident, until)"
                        " VALUES ('pause',?,?,?,?)",
                        (_ts(now), reason, f"pause:{_ts(now)}:{os.urandom(4).hex()}", _ts(until)),
                    )
                    event_id = int(cur.lastrowid or 0)
                started = now
            else:
                event_id, started = running.id, running.ts
                with self._tx() as c:
                    # A planned pause that a person changes is theirs now.
                    c.execute(
                        "UPDATE host_events SET until=?, detail=?,"
                        " ident=replace(ident, 'planned:', 'pause:') WHERE id=?",
                        (_ts(until), reason, event_id),
                    )
            self.set_meta(PAUSE_OWED, str(event_id))
        return HostEvent(id=event_id, kind="pause", ts=started, detail=reason, until=until)

    def planned_pause(
        self, now: datetime, since: datetime, until: datetime, reason: str
    ) -> HostEvent | None:
        """Start the pause of the planned window `since`-`until`, once: its mark stands in
        `ident` of the pause, so one that a person ended does not come back. A pause that
        runs, or ended just as the window begins, goes on to the later end. None when
        nothing changed."""
        mark = f"{_ts(since)}/{_ts(until)}"
        with self.one_write():
            # Not one of a later time: the clock was ahead when it was written.
            done = self._one(
                "SELECT 1 FROM host_events WHERE kind='pause' AND ts<=?"
                " AND instr(ident || ' ', ?)>0",
                (_ts(now + timedelta(minutes=1)), f" {mark} "),
            )
            if done:
                return None
            row = self._one(
                "SELECT * FROM host_events WHERE kind='pause' AND until>=? AND ts<=?"
                " ORDER BY until DESC LIMIT 1",
                (_ts(since), _ts(now)),
            )
            running = self.running_pause(now) or (_host_event(row) if row else None)
            if running is None or running.until is None:
                self.end_pause(now)  # one from a clock that was ahead
                ident = f"planned:{_ts(now)}:{os.urandom(4).hex()} {mark}"
                with self._tx() as c:
                    cur = c.execute(
                        "INSERT INTO host_events(kind, ts, detail, ident, until)"
                        " VALUES ('pause',?,?,?,?)",
                        (_ts(now), reason, ident, _ts(until)),
                    )
                    event = HostEvent(
                        id=int(cur.lastrowid or 0),
                        kind="pause",
                        ts=now,
                        detail=reason,
                        until=until,
                    )
            else:
                later = until > running.until
                end, detail = (until, reason) if later else (running.until, running.detail)
                with self._tx() as c:
                    c.execute(
                        "UPDATE host_events SET until=?, detail=?, ident=ident || ? WHERE id=?",
                        (_ts(end), detail, f" {mark}", running.id),
                    )
                event = running.model_copy(update={"until": end, "detail": detail})
            self.set_meta(PAUSE_OWED, str(event.id))
        return event

    def end_pause(self, now: datetime) -> bool:
        """False when none runs. One that a clock started that was ahead ends too: else it
        would begin by itself when its time comes."""
        running = self.running_pause(now) is not None
        with self._tx() as c:
            c.execute(
                "UPDATE host_events SET until=? WHERE kind='pause' AND until>?",
                (_ts(now), _ts(now)),
            )
        return running

    def running_pause(self, now: datetime) -> HostEvent | None:
        # A start later than now: the clock was ahead, or has not been set yet after a boot.
        # The minute is for the small steps of a time server.
        row = self._one(
            "SELECT * FROM host_events WHERE kind='pause' AND until>? AND ts<=?"
            " ORDER BY ts DESC, id DESC LIMIT 1",
            (_ts(now), _ts(now + timedelta(minutes=1))),
        )
        return _host_event(row) if row else None

    def planned_events(self, since: datetime, limit: int = 100) -> list[HostEvent]:
        """The pauses that the clock started, newest first."""
        rows = self._all(
            "SELECT * FROM host_events WHERE ident LIKE 'planned:%' AND ts>=?"
            " ORDER BY ts DESC, id DESC LIMIT ?",
            (_ts(since), limit),
        )
        return [_host_event(r) for r in rows]

    def is_planned(self, event_id: int) -> bool:
        """Did the clock start this pause, and no person change it?"""
        sql = "SELECT 1 FROM host_events WHERE id=? AND ident LIKE 'planned:%'"
        return self._one(sql, (event_id,)) is not None

    def pause_at(self, at: datetime) -> HostEvent | None:
        """The pause that was running at `at`."""
        row = self._one(
            "SELECT * FROM host_events WHERE kind='pause' AND ts<=? AND until>=?"
            " ORDER BY ts DESC, id DESC LIMIT 1",
            (_ts(at), _ts(at)),
        )
        return _host_event(row) if row else None

    def owed_pause(self) -> HostEvent | None:
        """The pause whose summary at the end has not been made yet (it may still run)."""
        owed = self.meta(PAUSE_OWED)
        return self.host_event(int(owed)) if owed else None

    def pause_held(self) -> tuple[set[int], set[int]]:
        """(held, worse): the incidents that the summary of the pause must look at, also
        after a restart of monaitoring."""
        raw = _json_object(self.meta(PAUSE_HELD) or "{}")
        return set(raw.get("held", [])), set(raw.get("worse", []))

    def set_pause_held(self, held: set[int], worse: set[int]) -> None:
        if (held, worse) != self.pause_held():
            self.set_meta(PAUSE_HELD, json.dumps({"held": sorted(held), "worse": sorted(worse)}))

    def pause_told(self) -> None:
        """The summary of what a pause or quiet hours held is made."""
        with self.one_write():
            self.set_meta(PAUSE_OWED, "")
            self.set_meta(PAUSE_HELD, "")
            self.set_meta(NIGHT_OWED, "")

    def night_owed(self) -> tuple[datetime, datetime] | None:
        """(start, end) of quiet hours that held something and have no summary yet."""
        raw = self.meta(NIGHT_OWED)
        if not raw:
            return None
        since, until = raw.split(" ")
        return datetime.fromisoformat(since), datetime.fromisoformat(until)

    def set_night_owed(self, since: datetime, until: datetime) -> None:
        if not self.meta(NIGHT_OWED):
            self.set_meta(NIGHT_OWED, f"{_ts(since)} {_ts(until)}")

    def night_recovered(self) -> list[int]:
        return [int(i) for i in (self.meta(NIGHT_RECOVERED) or "").split()]

    def set_night_recovered(self, ids: list[int]) -> None:
        if ids != self.night_recovered():
            self.set_meta(NIGHT_RECOVERED, " ".join(str(i) for i in ids[-NIGHT_RECOVERED_KEPT:]))

    def host_event(self, event_id: int) -> HostEvent | None:
        row = self._one("SELECT * FROM host_events WHERE id=?", (event_id,))
        return _host_event(row) if row else None

    def host_event_time(self, ident: str) -> datetime | None:
        row = self._one("SELECT ts FROM host_events WHERE ident=?", (ident,))
        return datetime.fromisoformat(row["ts"]) if row else None

    def host_events(
        self,
        since: datetime | None = None,
        limit: int = 100,
        *,
        pauses: bool = True,
        planned: bool = True,
    ) -> list[HostEvent]:
        """Newest first. `planned=False`: without the pauses that the clock started."""
        kinds = "" if pauses else " AND kind!='pause'"
        if not planned:
            kinds += " AND ident NOT LIKE 'planned:%'"
        rows = self._all(
            f"SELECT * FROM host_events WHERE ts>=?{kinds} ORDER BY ts DESC, id DESC LIMIT ?",
            (_ts(since) if since else "", limit),
        )
        return [_host_event(r) for r in rows]

    def last_host_event_ref(self, kind: str) -> str | None:
        row = self._one(
            "SELECT ref FROM host_events WHERE kind=? ORDER BY ts DESC, id DESC LIMIT 1", (kind,)
        )
        return str(row["ref"]) if row and row["ref"] is not None else None

    def unannounced_incidents(self) -> list[Incident]:
        """Active incidents the user was never told about (opened while muted)."""
        rows = self._all(
            "SELECT * FROM incidents WHERE state IN ('open','diagnosed') AND user_state IS NULL"
        )
        return [self._incident(r) for r in rows]

    # -- jobs (jobs.py) ------------------------------------------------------------------

    def jobs(self) -> list[JobRow]:
        return [_job(r) for r in self._all("SELECT * FROM jobs ORDER BY name COLLATE NOCASE")]

    def job(self, name: str) -> JobRow | None:
        row = self._one("SELECT * FROM jobs WHERE name=?", (name,))
        return _job(row) if row else None

    def add_job(self, name: str, source: str, known_at: datetime) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT OR IGNORE INTO jobs(name, source, known_at) VALUES (?,?,?)",
                (name, source, _ts(known_at)),
            )

    def update_job(self, name: str, **values: Any) -> None:
        """Set columns of one job. The column names are ours (jobs.py), never input."""
        if not values:
            return
        columns = ", ".join(f"{column}=?" for column in values)
        given = [_ts(v) if isinstance(v, datetime) else v for v in values.values()]
        with self._tx() as c:
            c.execute(f"UPDATE jobs SET {columns} WHERE name=?", (*given, name))

    def delete_job(self, name: str) -> None:
        with self._tx() as c:
            c.execute("DELETE FROM jobs WHERE name=?", (name,))  # its runs go with it

    def job_runs(self, name: str, limit: int = JOB_RUNS_KEPT) -> list[JobRun]:
        """Newest first."""
        rows = self._all(
            "SELECT * FROM job_runs WHERE job=? ORDER BY id DESC LIMIT ?", (name, limit)
        )
        return [_job_run(r) for r in rows]

    def running_since(self, name: str) -> datetime | None:
        """When the oldest run of the job that has not ended was started."""
        row = self._one(
            "SELECT MIN(started_at) AS since FROM job_runs WHERE job=? AND result='running'",
            (name,),
        )
        return _dt(row["since"]) if row else None

    def start_job_run(self, name: str, run: str | None, when: datetime) -> None:
        """A start. The same run id again (sent twice, or late after its end) is ignored."""
        with self._tx() as c:
            if (
                run
                and c.execute(
                    "SELECT 1 FROM job_runs WHERE job=? AND run=?", (name, run)
                ).fetchone()
            ):
                return
            c.execute(
                "INSERT INTO job_runs(job, run, started_at, result) VALUES (?,?,?,'running')",
                (name, run, _ts(when)),
            )
            c.execute("UPDATE jobs SET pending_output='' WHERE name=?", (name,))
            _keep_runs(c, name)

    def end_job_run(
        self,
        name: str,
        run: str | None,
        when: datetime,
        *,
        exit_code: int | None,
        failed: bool,
        duration_s: float | None,
        output: str,
    ) -> bool:
        """The end of a run: its row, and what the job says about its last run, in one
        transaction. False when this run has ended already (the message was sent twice)."""
        result = "failed" if failed else "ok"
        with self._tx() as c:
            if run:
                row = c.execute(
                    "SELECT * FROM job_runs WHERE job=? AND run=?", (name, run)
                ).fetchone()
                if row is not None and row["result"] in ("ok", "failed"):
                    return False
            else:  # a ping without an id: the newest run that has not ended
                row = c.execute(
                    "SELECT * FROM job_runs WHERE job=? AND result='running'"
                    " ORDER BY id DESC LIMIT 1",
                    (name,),
                ).fetchone()
            started = _dt(row["started_at"]) if row is not None else None
            if duration_s is None and started is not None:
                duration_s = max(0.0, (when - started).total_seconds())
            if started is None and duration_s is not None:
                started = when - timedelta(seconds=duration_s)
            ended = (_ts(when), duration_s, exit_code, result)
            if row is None:
                c.execute(
                    "INSERT INTO job_runs(ended_at, duration_s, exit_code, result, job, run,"
                    " started_at) VALUES (?,?,?,?,?,?,?)",
                    (*ended, name, run, _ts(started) if started else None),
                )
            else:
                c.execute(
                    "UPDATE job_runs SET ended_at=?, duration_s=?, exit_code=?, result=?"
                    " WHERE id=?",
                    (*ended, row["id"]),
                )
            # Runs from before this one that never ended are given up: a later one is over.
            c.execute(
                "UPDATE job_runs SET result='lost' WHERE job=? AND result='running'"
                " AND started_at<?",
                (name, _ts(started or when)),
            )
            job = c.execute("SELECT pending_output FROM jobs WHERE name=?", (name,)).fetchone()
            said = output or (job["pending_output"] if job else "")
            values: dict[str, Any] = {
                "last_result": result,
                "last_exit": exit_code,
                "last_output": said,
                "pending_output": "",
            }
            if failed:
                values |= {"last_failure": _ts(when), "failure_output": said}
            else:
                values |= {"last_success": _ts(when), "moved_until": None}
            columns = ", ".join(f"{column}=?" for column in values)
            c.execute(f"UPDATE jobs SET {columns} WHERE name=?", (*values.values(), name))
            _keep_runs(c, name)
        return True

    # -- dashboard checks ----------------------------------------------------------------
    # Checks that a person adds in the dashboard. The rows are only kept here: the config
    # file wins over them and the service decides which ones run. Each change is noted
    # with its old and new value, so that the newest one can be undone.

    def list_dashboard_checks(self) -> list[DashboardCheck]:
        return [_check(r) for r in self._all("SELECT * FROM dashboard_checks ORDER BY id")]

    def add_dashboard_check(
        self, kind: str, name: str, entry: dict[str, Any], by: str, now: datetime
    ) -> DashboardCheck:
        """Raises sqlite3.IntegrityError when the name is taken."""
        ts = _ts(now)
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO dashboard_checks(kind, name, entry, created, changed, by_whom)"
                " VALUES (?,?,?,?,?,?)",
                (kind, name, json.dumps(entry), ts, ts, by),
            )
            _note_change(c, now, by, "added", kind, name, None, entry)
            check_id = int(cur.lastrowid or 0)
        return DashboardCheck(
            id=check_id, kind=kind, name=name, entry=entry, created=now, changed=now, by=by
        )

    def change_dashboard_check(
        self, check_id: int, name: str, entry: dict[str, Any], by: str, now: datetime
    ) -> DashboardCheck | None:
        """None when there is no such check. Raises sqlite3.IntegrityError for a taken name."""
        with self._tx() as c:
            row = c.execute("SELECT * FROM dashboard_checks WHERE id=?", (check_id,)).fetchone()
            if row is None:
                return None
            c.execute(
                "UPDATE dashboard_checks SET name=?, entry=?, changed=?, by_whom=? WHERE id=?",
                (name, json.dumps(entry), _ts(now), by, check_id),
            )
            old = json.loads(row["entry"])
            _note_change(c, now, by, "changed", row["kind"], name, old, entry)
        return DashboardCheck(
            id=check_id,
            kind=row["kind"],
            name=name,
            entry=entry,
            created=datetime.fromisoformat(row["created"]),
            changed=now,
            by=by,
        )

    def remove_dashboard_check(self, check_id: int, by: str, now: datetime) -> bool:
        with self._tx() as c:
            row = c.execute("SELECT * FROM dashboard_checks WHERE id=?", (check_id,)).fetchone()
            if row is None:
                return False
            c.execute("DELETE FROM dashboard_checks WHERE id=?", (check_id,))
            old = json.loads(row["entry"])
            _note_change(c, now, by, "removed", row["kind"], row["name"], old, None)
        return True

    def list_dashboard_changes(self, limit: int = 200) -> list[DashboardChange]:
        rows = self._all("SELECT * FROM dashboard_check_changes ORDER BY id DESC LIMIT ?", (limit,))
        return [_change(r) for r in rows]

    def undo_dashboard_change(self, by: str, now: datetime) -> None:
        """Take back the newest change, only that one, and only when nothing has changed since.
        Raises ValueError with a sentence for the page when that is not possible."""
        with self._tx() as c:
            row = c.execute(
                "SELECT * FROM dashboard_check_changes ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise ValueError("There is no change to undo.")
            if row["undone_at"] is not None:
                raise ValueError("The last change was undone already. Only one can be undone.")
            current = c.execute(
                "SELECT * FROM dashboard_checks WHERE kind=? AND name=?",
                (row["kind"], row["name"]),
            ).fetchone()
            now_entry = json.loads(current["entry"]) if current is not None else None
            new = json.loads(row["new"]) if row["new"] is not None else None
            if now_entry != new:
                raise ValueError(
                    "This entry was changed after that change, so it cannot be undone. "
                    "Change it back by hand."
                )
            old = json.loads(row["old"]) if row["old"] is not None else {}
            if row["what"] == "added":
                c.execute("DELETE FROM dashboard_checks WHERE id=?", (current["id"],))
            elif row["what"] == "changed":
                # The entry holds its name, so a renamed check gets its old name back.
                try:
                    c.execute(
                        "UPDATE dashboard_checks SET name=?, entry=?, changed=?, by_whom=?"
                        " WHERE id=?",
                        (str(old["name"]), json.dumps(old), _ts(now), by, current["id"]),
                    )
                except sqlite3.IntegrityError:
                    raise ValueError(
                        "Another check has the old name now, so the change cannot be undone."
                    ) from None
            else:  # removed: it comes back as it was
                try:
                    c.execute(
                        "INSERT INTO dashboard_checks(kind, name, entry, created, changed,"
                        " by_whom) VALUES (?,?,?,?,?,?)",
                        (row["kind"], row["name"], json.dumps(old), _ts(now), _ts(now), by),
                    )
                except sqlite3.IntegrityError:
                    raise ValueError(
                        "Another check has this name now, so the change cannot be undone."
                    ) from None
            c.execute(
                "UPDATE dashboard_check_changes SET undone_at=?, undone_by=? WHERE id=?",
                (_ts(now), by, row["id"]),
            )

    # -- probes --------------------------------------------------------------------------

    def add_probe_result(
        self,
        service: str,
        ts: datetime,
        ok: bool,
        latency_ms: float | None,
        status_code: int | None,
        error: str | None,
    ) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO probe_results VALUES (?,?,?,?,?,?)",
                (service, _ts(ts), int(ok), latency_ms, status_code, error),
            )

    def probe_history(self, service: str, limit: int = 60) -> list[ProbeRow]:
        rows = self._all(
            "SELECT ts, ok, latency_ms, status_code, error FROM probe_results WHERE service=?"
            " ORDER BY ts DESC LIMIT ?",
            (service, limit),
        )
        return [
            ProbeRow(
                ts=datetime.fromisoformat(r["ts"]),
                ok=bool(r["ok"]),
                latency_ms=r["latency_ms"],
                status_code=r["status_code"],
                error=r["error"],
            )
            for r in rows
        ]

    def probe_buckets(
        self, service: str, since: datetime, bucket_s: int
    ) -> list[tuple[datetime, int, int, float | None]]:
        """(bucket start, checks, ok checks, avg latency) per bucket since `since`, from raw
        results and, where those were already rolled up, the hourly aggregates."""
        since_ts = _ts(since)
        with self._lock:  # the clean-up may move an hour from one table to the other
            hours = self._all(
                "SELECT hour, n, ok_n, avg_latency_ms FROM probe_hourly"
                " WHERE service=? AND hour>=?",
                (service, since_ts),
            )
            single = self._all(
                "SELECT ts, ok, latency_ms FROM probe_results WHERE service=? AND ts>=?",
                (service, since_ts),
            )
        out: dict[datetime, list[float]] = {}

        def add(ts: datetime, n: int, ok_n: int, latency: float | None) -> None:
            epoch = int(ts.timestamp()) // bucket_s * bucket_s
            start = datetime.fromtimestamp(epoch, UTC)
            acc = out.setdefault(start, [0, 0, 0.0, 0])
            acc[0] += n
            acc[1] += ok_n
            if latency is not None:
                acc[2] += latency * n
                acc[3] += n

        for r in hours:
            add(datetime.fromisoformat(r["hour"]), r["n"], r["ok_n"], r["avg_latency_ms"])
        for r in single:
            add(datetime.fromisoformat(r["ts"]), 1, r["ok"], r["latency_ms"])
        return [
            (start, int(a[0]), int(a[1]), (a[2] / a[3]) if a[3] else None)
            for start, a in sorted(out.items())
        ]

    # -- evidence, diagnoses, messages ---------------------------------------------------

    def save_evidence(self, incident_id: int, parts: dict[str, str], when: datetime) -> None:
        """In place of all that was there: a part that no longer exists does not stay from the
        last time. Nothing for an incident that was deleted while it was collected."""
        with self._tx() as c:
            if c.execute("SELECT 1 FROM incidents WHERE id=?", (incident_id,)).fetchone() is None:
                return
            c.execute("DELETE FROM evidence WHERE incident_id=?", (incident_id,))
            for part, content in parts.items():
                c.execute(
                    "INSERT INTO evidence VALUES (?,?,?,?,?)",
                    (incident_id, part, content, len(content.encode()), _ts(when)),
                )

    def evidence_at(self, incident_id: int) -> datetime | None:
        """When the stored evidence was collected."""
        row = self._one(
            "SELECT MAX(collected_at) AS at FROM evidence WHERE incident_id=?", (incident_id,)
        )
        return datetime.fromisoformat(row["at"]) if row and row["at"] else None

    def evidence_for(self, incident_id: int) -> dict[str, str]:
        rows = self._all(
            "SELECT part, content FROM evidence WHERE incident_id=? ORDER BY rowid",
            (incident_id,),
        )
        return {r["part"]: r["content"] for r in rows}

    def start_diagnosis(
        self,
        incident_id: int,
        tier: int,
        provider: str,
        model: str,
        when: datetime,
        *,
        fallback: bool = False,
    ) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO diagnoses(incident_id, tier, provider, model, started_at, status,"
                " fallback) VALUES (?,?,?,?,?,'running',?)",
                (incident_id, tier, provider, model, _ts(when), int(fallback)),
            )
        return int(cur.lastrowid or 0)

    def finish_diagnosis(
        self,
        diagnosis_id: int,
        *,
        status: str,
        duration_ms: int,
        tokens: int | None = None,
        result: dict[str, Any] | None = None,
        tool_calls: list[dict[str, Any]] | None = None,
        quote_check: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        with self._tx() as c:
            c.execute(
                "UPDATE diagnoses SET status=?, duration_ms=?, tokens=?, result=?, tool_calls=?,"
                " quote_check=?, error=? WHERE id=?",
                (
                    status,
                    duration_ms,
                    tokens,
                    json.dumps(result) if result is not None else None,
                    json.dumps(tool_calls or []),
                    json.dumps(quote_check) if quote_check is not None else None,
                    error,
                    diagnosis_id,
                ),
            )

    def diagnoses_for(self, incident_id: int) -> list[DiagnosisRecord]:
        rows = self._all("SELECT * FROM diagnoses WHERE incident_id=? ORDER BY id", (incident_id,))
        return [_diagnosis(r) for r in rows]

    def latest_diagnosis(self, incident_id: int) -> DiagnosisRecord | None:
        row = self._one(
            "SELECT * FROM diagnoses WHERE incident_id=? AND status='done' ORDER BY id DESC"
            " LIMIT 1",
            (incident_id,),
        )
        return _diagnosis(row) if row else None

    def diagnoses_since(self, tier: int, since: datetime) -> int:
        """Runs of `tier` since then; a fallback attempt is part of its run, not a new one."""
        row = self._one(
            "SELECT COUNT(*) AS n FROM diagnoses WHERE tier=? AND started_at>=? AND fallback=0",
            (tier, _ts(since)),
        )
        return int(row["n"]) if row else 0

    # -- what the owner says about it ----------------------------------------------------

    def same_answer(self, diagnosis: DiagnosisRecord) -> list[tuple[int, int]]:
        """(explanation, problem) of all that got this explanation: a common question
        (together.py) stores one for each of its problems. What the owner says about one
        counts for all. The second AI is asked about one of them, and its answer is alone."""
        first = _group_of(diagnosis)
        if first is None:
            return [(diagnosis.id, diagnosis.incident_id)]
        rows = self._all(
            "SELECT id, incident_id FROM diagnoses WHERE started_at=?"
            " AND json_extract(result,'$.group.first')=? ORDER BY incident_id",
            (_ts(diagnosis.started_at), first),
        )
        return [(r["id"], r["incident_id"]) for r in rows]

    def explained_together(self, incident_id: int) -> list[int]:
        """The problems whose newest explanation is the same common one: what the owner
        writes about one of them is about all. Asked about again on its own, a problem
        stands alone from then on."""
        done = [d for d in self.diagnoses_for(incident_id) if d.status == "done" and d.result]
        first = _group_of(done[-1]) if done else None
        common = [d for d in done if d.tier == 1 and _group_of(d) == first]
        if first is None or not common:
            return [incident_id]
        return [
            problem
            for ident, problem in self.same_answer(common[-1])
            if not self._one(
                "SELECT 1 FROM diagnoses WHERE incident_id=? AND id>? AND status='done'"
                " AND json_extract(result,'$.group.first') IS NOT ?",
                (problem, ident, first),
            )
        ]

    def set_verdict(self, diagnosis_ids: list[int], verdict: str | None) -> None:
        with self._tx() as c:
            c.executemany(
                "UPDATE diagnoses SET verdict=? WHERE id=?",
                [(verdict, ident) for ident in diagnosis_ids],
            )

    def set_owner_note(self, incident_ids: list[int], text: str) -> None:
        """What these problems were, in the owner's words. An empty text removes it."""
        with self._tx() as c:
            if not text:
                c.executemany(
                    "DELETE FROM owner_notes WHERE incident_id=?", [(i,) for i in incident_ids]
                )
                return
            c.executemany(
                "INSERT INTO owner_notes(incident_id, text) SELECT id, ? FROM incidents WHERE id=?"
                " ON CONFLICT(incident_id) DO UPDATE SET text=excluded.text",
                [(text, i) for i in incident_ids],
            )

    def owner_note(self, incident_id: int) -> str:
        row = self._one("SELECT text FROM owner_notes WHERE incident_id=?", (incident_id,))
        return str(row["text"]) if row else ""

    def last_time(self, fingerprint: str, before: int) -> sqlite3.Row | None:
        """The newest older problem of this fingerprint about which the owner said
        something: `id`, `opened_at`, `note`, and `cause` of an explanation called right.
        It starts from what was answered, which stays small however often a problem comes."""
        return self._one(
            "SELECT i.id, i.opened_at, n.text AS note, (SELECT json_extract(d.result,"
            " '$.probable_cause') FROM diagnoses d WHERE d.incident_id=i.id"
            " AND d.verdict='right' ORDER BY d.id DESC LIMIT 1) AS cause"
            f" FROM {_ANSWERED} a JOIN incidents i ON i.id=a.incident_id"
            " LEFT JOIN owner_notes n ON n.incident_id=i.id"
            " WHERE i.fingerprint=? AND i.id<? AND (n.text IS NOT NULL OR cause!='')"
            " ORDER BY i.id DESC LIMIT 1",
            (fingerprint, before),
        )

    def answered_like(self, incident: Incident, limit: int) -> list[sqlite3.Row]:
        """Older problems about which the owner said something: the same fingerprint
        first, then the same source and subject with another message. Newest first."""
        keys = [key for key, _, _ in self.subjects_of(incident.id)]
        return self._all(
            "SELECT i.id, i.title, i.opened_at FROM"
            f" {_ANSWERED} a JOIN incidents i ON i.id=a.incident_id"
            " WHERE i.id<? AND (i.fingerprint=? OR EXISTS (SELECT 1 FROM incident_subjects s"
            f" WHERE s.incident_id=i.id AND s.key IN ({','.join('?' * len(keys))})))"
            " ORDER BY i.fingerprint!=?, i.id DESC LIMIT ?",
            (incident.id, incident.fingerprint, *keys, incident.fingerprint, limit),
        )

    def answered_diagnoses(self, incident_id: int) -> list[DiagnosisRecord]:
        """The explanations that the owner called right or wrong, newest first."""
        rows = self._all(
            "SELECT * FROM diagnoses WHERE incident_id=? AND verdict IS NOT NULL ORDER BY id DESC",
            (incident_id,),
        )
        return [_diagnosis(r) for r in rows]

    def verdict_counts(self) -> list[sqlite3.Row]:
        """By model: how often the owner said "right" and "wrong". One common question
        counts once, however many problems it explained."""
        return self._all(
            "SELECT tier, provider, model, verdict, COUNT(DISTINCT CASE WHEN"
            " json_extract(result,'$.group.first') IS NULL THEN CAST(id AS TEXT) ELSE"
            " started_at || ' ' || json_extract(result,'$.group.first') END) AS n"
            " FROM diagnoses WHERE verdict IS NOT NULL GROUP BY tier, provider, model, verdict"
        )

    def mark_left_out(
        self, incident_id: int, provider: str, model: str, when: datetime, text: str, limit: int
    ) -> None:
        """No model was asked because of the daily limit. One such row per incident."""
        with self._tx() as c:
            c.execute(
                "DELETE FROM diagnoses WHERE incident_id=? AND status='limit'", (incident_id,)
            )
            c.execute(
                "INSERT INTO diagnoses(incident_id, tier, provider, model, started_at, status,"
                " error, result) VALUES (?,1,?,?,?,'limit',?,?)",
                (incident_id, provider, model, _ts(when), text, json.dumps({"limit": limit})),
            )

    # -- what the AI uses ----------------------------------------------------------------

    def add_ai_use(
        self,
        day: str,
        tier: int,
        provider: str,
        model: str,
        purpose: str,
        **counts: int,
    ) -> None:
        """Add to the numbers of one day; `counts` are columns of `ai_use`."""
        assert counts and set(counts) <= set(AI_COUNTS), counts  # they go into the SQL
        names = ", ".join(counts)
        marks = ",".join("?" * len(counts))
        adds = ", ".join(f"{name}={name}+excluded.{name}" for name in counts)
        with self._tx() as c:
            c.execute(
                f"INSERT INTO ai_use(day, tier, provider, model, purpose, {names})"
                f" VALUES (?,?,?,?,?,{marks})"
                f" ON CONFLICT(day, tier, provider, model, purpose) DO UPDATE SET {adds}",
                (day, tier, provider, model, purpose, *counts.values()),
            )

    def ai_runs_counted(self, day: str) -> tuple[int, int]:
        """The runs of the daily limit on `day`: all, and those that asked a paid model."""
        row = self._one(
            "SELECT TOTAL(counted) AS a, TOTAL(counted_paid) AS p FROM ai_use WHERE day=?",
            (day,),
        )
        return (int(row["a"]), int(row["p"])) if row else (0, 0)

    def ai_use_since(self, day: str) -> list[sqlite3.Row]:
        return self._all(
            "SELECT * FROM ai_use WHERE day>=? ORDER BY tier, provider, model, day", (day,)
        )

    def interrupted_diagnoses(self, error: str) -> int:
        """Diagnoses left `running` by a restart can never finish; mark them so."""
        with self._tx() as c:
            return c.execute(
                "UPDATE diagnoses SET status='failed', error=? WHERE status='running'",
                (error,),
            ).rowcount

    def answer_lost_questions(self, note: str, when: datetime) -> int:
        """A question that is still the newest message of its incident at the start gets
        `note` as its answer: whoever was working on it is gone."""
        with self._tx() as c:
            return c.execute(
                "INSERT INTO messages(incident_id, ts, role, text)"
                " SELECT incident_id, ?, 'assistant', ? FROM messages WHERE role='user' AND id IN"
                " (SELECT MAX(id) FROM messages GROUP BY incident_id)",
                (_ts(when), note),
            ).rowcount

    def opened_between(
        self, start: datetime, end: datetime, exclude_id: int
    ) -> list[tuple[int, datetime, str]]:
        """(id, opened, title) of the incidents above `info` that opened then, oldest
        first."""
        rows = self._all(
            "SELECT id, opened_at, title FROM incidents WHERE opened_at BETWEEN ? AND ?"
            " AND id!=? AND severity!=? ORDER BY opened_at, id",
            (_ts(start), _ts(end), exclude_id, Severity.INFO.value),
        )
        return [(r["id"], datetime.fromisoformat(r["opened_at"]), r["title"]) for r in rows]

    def recent_by_fingerprint(
        self, fingerprint: str, exclude_id: int, limit: int = 5
    ) -> list[Incident]:
        rows = self._all(
            "SELECT * FROM incidents WHERE fingerprint=? AND id!=? ORDER BY id DESC LIMIT ?",
            (fingerprint, exclude_id, limit),
        )
        return [self._incident(r) for r in rows]

    def add_message(self, incident_id: int, role: str, text: str, when: datetime) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO messages(incident_id, ts, role, text) VALUES (?,?,?,?)",
                (incident_id, _ts(when), role, text),
            )
        return int(cur.lastrowid or 0)

    def messages_for(self, incident_id: int) -> list[MessageRecord]:
        rows = self._all("SELECT * FROM messages WHERE incident_id=? ORDER BY id", (incident_id,))
        return [
            MessageRecord(
                id=r["id"], ts=datetime.fromisoformat(r["ts"]), role=r["role"], text=r["text"]
            )
            for r in rows
        ]

    def last_state_of(self, key: str) -> str:
        """The state of the newest incident with this watched thing, "" when there is none."""
        row = self._one(
            "SELECT i.state FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            " WHERE s.key=? ORDER BY i.id DESC LIMIT 1",
            (key,),
        )
        return str(row["state"]) if row else ""

    def last_message(self, incident_id: int, key: str) -> str:
        """What the last logged failure of a watched thing in an incident said."""
        row = self._one(
            "SELECT last_message FROM incident_subjects WHERE incident_id=? AND key=?",
            (incident_id, key),
        )
        return str(row["last_message"]) if row else ""

    def subjects_of(self, incident_id: int) -> list[tuple[str, str, bool]]:
        """(key, subject, failing) of every watched thing in an incident, in join order."""
        rows = self._all(
            "SELECT key, subject, failing FROM incident_subjects WHERE incident_id=?"
            " ORDER BY rowid",
            (incident_id,),
        )
        return [(r["key"], r["subject"], bool(r["failing"])) for r in rows]

    def subject_keys(self) -> list[tuple[str, str]]:
        """Every (key, subject) that ever had an incident still in the store."""
        rows = self._all("SELECT DISTINCT key, subject FROM incident_subjects")
        return [(r["key"], r["subject"]) for r in rows]

    # -- notifications / outbox -----------------------------------------------------------

    def enqueue_notification(
        self,
        *,
        incident_id: int | None,
        ts: datetime,
        kind: str,
        priority: str,
        notifier: str,
        title: str,
        body: str,
        payload: dict[str, Any],
        not_before: datetime | None = None,
        heard: Sequence[int] = (),
    ) -> int:
        """`heard`: incidents this message tells the notifier about."""
        with self._tx() as c:
            _heard(c, notifier, heard)
            return _insert_notification(
                c,
                incident_id=incident_id,
                ts=ts,
                kind=kind,
                priority=priority,
                notifier=notifier,
                title=title,
                body=body,
                payload=payload,
                not_before=not_before,
            )

    # -- what a notifier has not heard of -------------------------------------------------

    def is_unheard(self, notifier: str, incident_id: int) -> bool:
        query = "SELECT 1 FROM unheard WHERE notifier=? AND incident_id=?"
        return self._one(query, (notifier, incident_id)) is not None

    def unheard_down(self, notifier: str, now: datetime) -> list[Incident]:
        """The open incidents that are known to be down and that this notifier was not
        told about."""
        rows = self._all(
            "SELECT i.* FROM unheard u JOIN incidents i ON i.id=u.incident_id"
            " WHERE u.notifier=? AND i.state IN ('open','diagnosed') AND i.user_state=?"
            " ORDER BY i.id",
            (notifier, UserState.DOWN.value),
        )
        return [self._incident(r, now) for r in rows]

    def first_waiting(self, incident_id: int, notifier: str) -> HeldRow | None:
        """The message that tells this notifier of the problem, or that it is back, while it
        did not get through: it waits for the AI, for its turn or for the next try."""
        r = self._one(
            "SELECT * FROM notifications WHERE state='pending' AND incident_id=? AND notifier=?"
            " AND kind IN ('opened','reopened') ORDER BY id LIMIT 1",
            (incident_id, notifier),
        )
        if r is None:
            return None
        more = str(_json_object(r["payload"]).get("more") or "")
        due = None if r["attempts"] else _dt(r["next_attempt_at"])
        return HeldRow(r["id"], incident_id, r["kind"], notifier, more, due)

    def had_own_message(self, incident_id: int, notifier: str) -> bool:
        """Did this notifier get, or will it get, a message about this problem itself (also
        "Worse" or "Flapping", not a summary or a list) since it was last over?"""
        kinds = ("opened", "reopened", "escalated", "flapping", *_TELLS_OVER)
        r = self._one(
            "SELECT kind FROM notifications WHERE incident_id=? AND notifier=?"
            f" AND state IN ('sent','pending') AND kind IN ({','.join('?' * len(kinds))})"
            " ORDER BY id DESC LIMIT 1",
            (incident_id, notifier, *kinds),
        )
        return r is not None and r["kind"] not in _TELLS_OVER

    def told_explanation(self, incident_id: int, notifier: str) -> dict[str, Any] | None:
        """The explanation that the newest message about the problem to this notifier
        carries, sent or waiting. None: it was told no cause."""
        r = self._one(
            "SELECT json_extract(payload, '$.diagnosis') AS told FROM notifications"
            " WHERE incident_id=? AND notifier=? AND state IN ('sent','pending')"
            " AND json_type(payload, '$.diagnosis')='object'"
            " ORDER BY id DESC LIMIT 1",
            (incident_id, notifier),
        )
        return _json_object(r["told"]) if r else None

    def last_word(self, incident_id: int, notifier: str) -> bool | None:
        """What the newest message that got through to this notifier said about the problem:
        down (True) or over (False). None: it never heard of it."""
        down = ",".join("?" for _ in _TELLS_DOWN)
        over = ",".join("?" for _ in _TELLS_OVER)
        r = self._one(
            "SELECT kind FROM notifications WHERE state='sent' AND notifier=? AND ("
            f"(incident_id=? AND kind IN ({down},{over}))"
            " OR (kind='baseline' AND EXISTS"
            " (SELECT 1 FROM json_each(payload, '$.covers') WHERE value=?))"
            " OR (kind=? AND EXISTS (SELECT 1 FROM json_each(payload, '$.incidents') AS named"
            " WHERE json_extract(named.value, '$.id')=?))"
            ") ORDER BY next_attempt_at DESC, id DESC LIMIT 1",
            (notifier, incident_id, *_TELLS_DOWN, *_TELLS_OVER)
            + (incident_id, OPEN_PROBLEMS, incident_id),
        )
        return r["kind"] not in _TELLS_OVER if r else None

    def has_open_list(self, notifier: str, failed_after: datetime) -> bool:
        """Does a list wait for this notifier, or was one given up since `failed_after`?"""
        return (
            self._one(
                "SELECT 1 FROM notifications WHERE kind=? AND notifier=? AND (state='pending'"
                " OR (state='failed' AND forgiven=0 AND next_attempt_at>?)) LIMIT 1",
                (OPEN_PROBLEMS, notifier, _ts(failed_after)),
            )
            is not None
        )

    def mark_list_sent(
        self,
        row: OutboxRow,
        now: datetime,
        listed: Sequence[int],
        late: Sequence[dict[str, Any]],
    ) -> None:
        """The list got through: its incidents are heard of, and the row takes the text that
        was sent (`row`; it is written again before each try). `late` are the messages that
        are due because of that (keyword arguments of `enqueue_notification`)."""
        with self._tx() as c:
            _mark_sent(c, row.id, now)
            c.execute(
                "UPDATE notifications SET priority=?, title=?, body=?, payload=? WHERE id=?",
                (
                    row.priority,
                    row.title,
                    row.body,
                    json.dumps(row.payload, default=str),
                    row.id,
                ),
            )
            _heard(c, row.notifier, listed)
            for message in late:
                _insert_notification(c, **message)

    def supersede_pending(self, incident_id: int, notifier: str) -> int:
        """A newer state message makes older pending ones for the same incident pointless.
        Not the start-up summary: it is about other incidents too."""
        with self._tx() as c:
            return c.execute(
                "UPDATE notifications SET state='superseded' WHERE incident_id=? AND notifier=?"
                " AND state='pending' AND kind!='baseline'",
                (incident_id, notifier),
            ).rowcount

    def held_notifications(
        self, now: datetime, incident_id: int | None = None, *, night: bool = False
    ) -> list[HeldRow]:
        """Rows still waiting for their first attempt. A row that is due may be on its way
        out, so it is never among them; at `night` (quiet hours) most that are due wait."""
        waits = "next_attempt_at>?"
        params: list[Any] = [_ts(now)]
        if night:
            sql, kinds = _nothing_critical(_TELLS_DOWN)
            waits = f"({waits} OR {sql})"
            params += kinds
        query = (
            "SELECT id, incident_id, kind, notifier, payload FROM notifications"
            f" WHERE state='pending' AND {waits} AND attempts=0 AND incident_id IS NOT NULL"
        )
        if incident_id is not None:
            query += " AND incident_id=?"
            params.append(incident_id)
        return [
            HeldRow(
                r["id"],
                r["incident_id"],
                r["kind"],
                r["notifier"],
                str(json.loads(r["payload"] or "{}").get("more") or ""),
            )
            for r in self._all(query + " ORDER BY id", tuple(params))
        ]

    def rewrite_notification(
        self,
        notification_id: int,
        *,
        kind: str,
        priority: str,
        title: str,
        body: str,
        payload: dict[str, Any],
        due: datetime | None = None,
    ) -> None:
        """Write a waiting row again and make it due at `due`. Without `due` it keeps its
        time, and a row that already says this is not written."""
        text = json.dumps(payload, default=str)
        with self._tx() as c:
            c.execute(
                "UPDATE notifications SET kind=?, priority=?, title=?, body=?, payload=?,"
                " next_attempt_at=COALESCE(?, next_attempt_at) WHERE id=?"
                " AND (? OR priority!=? OR title!=? OR body!=? OR payload!=?)",
                (
                    kind,
                    priority,
                    title,
                    body,
                    text,
                    _ts(due) if due else None,
                    notification_id,
                    due is not None,
                    priority,
                    title,
                    body,
                    text,
                ),
            )

    def release_waiting(self, now: datetime) -> int:
        """Make every waiting row due: after a start. Also those that were tried before, so
        that a corrected key works at once."""
        with self._tx() as c:
            return c.execute(
                "UPDATE notifications SET next_attempt_at=? WHERE state='pending'"
                " AND next_attempt_at>?",
                (_ts(now), _ts(now)),
            ).rowcount

    def drop_notification(self, notification_id: int) -> None:
        with self._tx() as c:
            c.execute("UPDATE notifications SET state='superseded' WHERE id=?", (notification_id,))

    def sync_notifiers(self, known: list[Known]) -> None:
        """Bring the stored rows to the names of this config: renamed notifiers keep their
        messages, those of gone ones are cancelled and kept under a name of their own, and
        what a new one has not heard of is noted in `unheard`. One transaction; with nothing
        changed, only a list of open problems that still waits is dropped."""
        # A list that still waits was written by the last run; a new one is written when the
        # checks of this run had time to find what is over by now.
        waiting = "kind=? AND state='pending'"
        if self._one(f"SELECT 1 FROM notifications WHERE {waiting}", (OPEN_PROBLEMS,)):
            with self._tx() as c:
                c.execute(
                    f"UPDATE notifications SET state='superseded' WHERE {waiting}",
                    (OPEN_PROBLEMS,),
                )
        old_names = self.cleanup_pending(OLD_NAMES)
        stored = [
            Known(r["name"], bool(r["chosen"]), r["type"], r["fingerprint"], r["position"])
            for r in self._all("SELECT * FROM notifiers ORDER BY position")
        ]
        if stored == known and not old_names:
            return
        cancelled: list[tuple[str, int]] = []
        with self._tx() as c:
            warnings = [
                (row, _json_object(row["payload"]))
                for row in self._all(
                    "SELECT id, state, title, body, payload FROM notifications"
                    " WHERE kind='channel_failing'"
                )
            ]
            if old_names:
                names = [r[0] for r in self._all("SELECT DISTINCT notifier FROM notifications")]
                names += [str(p.get("notifier")) for _, p in warnings]
                changes = match_old_names(list(dict.fromkeys(names)), known)
                c.execute("DELETE FROM cleanups WHERE name=?", (OLD_NAMES,))
            else:
                changes = match(stored, known)
            for name, reason in changes.gone.items():
                count = c.execute(
                    "UPDATE notifications SET state='cancelled', last_error=?"
                    " WHERE state='pending' AND notifier=?",
                    (reason, name),
                ).rowcount
                if count:
                    cancelled.append((name, count))
            moved = {a: changes.new_name(a) for a in [*changes.renamed, *changes.gone]}
            if moved:
                # One statement: two entries that change places must not mix their rows.
                cases = " ".join("WHEN ? THEN ?" for _ in moved)
                marks = ",".join("?" for _ in moved)
                c.execute(
                    f"UPDATE notifications SET notifier=CASE notifier {cases} END"
                    f" WHERE notifier IN ({marks})",
                    [v for pair in moved.items() for v in pair] + list(moved),
                )
            # The warnings "alerts to X are not arriving" name X too.
            for row, payload in warnings:
                was = str(payload.get("notifier"))
                if was not in moved:
                    continue
                new = moved[was]
                title, body = row["title"], row["body"]
                if row["state"] == "pending" and was in changes.gone:
                    c.execute(
                        "UPDATE notifications SET state='cancelled', last_error=? WHERE id=?",
                        (changes.gone[was], row["id"]),
                    )
                elif row["state"] == "pending":
                    title = title.replace(f"Alerts to {was} ", f"Alerts to {new} ")
                    body = body.replace(f"when {was} works", f"when {new} works")
                c.execute(
                    "UPDATE notifications SET title=?, body=?, payload=? WHERE id=?",
                    (title, body, json.dumps(payload | {"notifier": new}), row["id"]),
                )
            # After an update from a version without the table `notifiers` the channels
            # are old ones, so nobody is new.
            _sync_unheard(c, changes, () if old_names else changes.new)
            c.execute("DELETE FROM notifiers")
            c.executemany(
                "INSERT INTO notifiers(name, chosen, type, fingerprint, position)"
                " VALUES (?,?,?,?,?)",
                [(k.name, k.chosen, k.type, k.fingerprint, k.position) for k in known],
            )
        for before, after in changes.renamed.items():
            log.info("notifier %s is now called %s; its messages follow", before, after)
        for name, count in cancelled:
            log.warning(
                "%s waiting notification(s) via %s cancelled: %s", count, name, changes.gone[name]
            )

    def forgive_failures(self, notifier: str) -> None:
        """A test message got through: what was given up before is no problem any more."""
        where = "state='failed' AND forgiven=0 AND notifier=?"
        if self._one(f"SELECT 1 FROM notifications WHERE {where} LIMIT 1", (notifier,)) is None:
            return
        with self._tx() as c:
            c.execute(f"UPDATE notifications SET forgiven=1 WHERE {where}", (notifier,))

    def due_notifications(
        self,
        now: datetime,
        limit: int = 50,
        *,
        notifier: str | None = None,
        new_since: datetime | None = None,
        only_critical: Sequence[str] = (),
    ) -> list[OutboxRow]:
        """The oldest pending row per (notifier, incident), if it is due.

        A newer row never overtakes an older one that is still waiting for its retry, so
        the last message a notifier delivers for an incident is always the latest one.
        Rows that failed less often come first: one that always fails cannot hold up the
        others. With `new_since`, only rows never tried that became due after that time.
        Of the kinds in `only_critical`, only rows about a critical problem.
        """
        where = "next_attempt_at<=?"
        params: list[Any] = []
        heads = "state='pending'"
        if notifier is not None:
            heads += " AND notifier=?"
            params.append(notifier)
        params.append(_ts(now))
        if new_since is not None:
            where += " AND attempts=0 AND next_attempt_at>?"
            params.append(_ts(new_since))
        if only_critical:
            sql, kinds = _nothing_critical(only_critical)
            where += f" AND NOT {sql}"
            params += kinds
        rows = self._all(
            "SELECT * FROM notifications WHERE id IN (SELECT MIN(id) FROM notifications"
            f" WHERE {heads} GROUP BY notifier, incident_id) AND {where}"
            " ORDER BY attempts, id LIMIT ?",
            (*params, limit),
        )
        return [
            OutboxRow(
                id=r["id"],
                incident_id=r["incident_id"],
                kind=r["kind"],
                priority=r["priority"],
                notifier=r["notifier"],
                title=r["title"],
                body=r["body"],
                payload=json.loads(r["payload"]),
                attempts=r["attempts"],
                created_at=datetime.fromisoformat(r["ts"]),
            )
            for r in rows
        ]

    def cancel_pending(self, notifier: str, reason: str) -> None:
        with self._tx() as c:
            c.execute(
                "UPDATE notifications SET state='cancelled', last_error=?"
                " WHERE state='pending' AND notifier=?",
                (reason, notifier),
            )

    def pending_notifiers(self) -> list[str]:
        rows = self._all("SELECT DISTINCT notifier FROM notifications WHERE state='pending'")
        return [r["notifier"] for r in rows]

    def release_retries(self, notifier: str, now: datetime) -> None:
        """Make this notifier's failed rows due. A row that was never tried keeps its time:
        it waits for something else."""
        with self._tx() as c:
            c.execute(
                "UPDATE notifications SET next_attempt_at=? WHERE state='pending'"
                " AND notifier=? AND attempts>0 AND next_attempt_at>?",
                (_ts(now), notifier, _ts(now)),
            )

    def waiting_notifications(self, notifier: str, now: datetime) -> int:
        """Pending rows of this notifier that are due or were tried; not those that still
        wait for the AI."""
        row = self._one(
            "SELECT COUNT(*) FROM notifications WHERE state='pending' AND notifier=?"
            " AND (attempts>0 OR next_attempt_at<=?)",
            (notifier, _ts(now)),
        )
        return int(row[0]) if row else 0

    def has_channel_warning(self, about: str, after: datetime) -> bool:
        """Was a warning about this notifier queued since `after`? One that was never sent,
        because the notifier worked again or its receiver was removed, does not count."""
        return (
            self._one(
                "SELECT 1 FROM notifications WHERE kind='channel_failing'"
                " AND state NOT IN ('superseded', 'cancelled') AND ts>?"
                " AND json_extract(payload, '$.notifier')=?"
                " LIMIT 1",
                (_ts(after), about),
            )
            is not None
        )

    def drop_channel_warnings(self, about: str) -> None:
        """Drop the waiting warnings about a notifier that works again."""
        where = (
            "state='pending' AND kind='channel_failing' AND json_extract(payload, '$.notifier')=?"
        )
        if self._one(f"SELECT 1 FROM notifications WHERE {where} LIMIT 1", (about,)) is None:
            return
        with self._tx() as c:
            c.execute(f"UPDATE notifications SET state='superseded' WHERE {where}", (about,))

    def expire_notifications(
        self, notifier: str, before: datetime, error: str, now: datetime
    ) -> int:
        """Give up on this notifier's pending rows created before `before`, without
        counting an attempt."""
        where = "state='pending' AND notifier=? AND ts<=?"
        params = (notifier, _ts(before))
        if self._one(f"SELECT 1 FROM notifications WHERE {where} LIMIT 1", params) is None:
            return 0
        with self._tx() as c:
            return c.execute(
                "UPDATE notifications SET state='failed', last_error=?, next_attempt_at=?"
                f" WHERE {where}",
                (error[:500], _ts(now), *params),
            ).rowcount

    def active_incident_counts(self) -> dict[tuple[str, str], int]:
        """(state, severity) -> number of incidents that are not resolved yet."""
        rows = self._all(
            "SELECT state, severity, COUNT(*) AS n FROM incidents WHERE state != 'resolved'"
            " GROUP BY state, severity"
        )
        return {(r["state"], r["severity"]): int(r["n"]) for r in rows}

    def notification_counts(self) -> tuple[int, int]:
        """(pending, failed), failed as in `given_up`."""
        return self.pending_count(), sum(self.given_up().values())

    def pending_count(self) -> int:
        row = self._one("SELECT COUNT(*) FROM notifications WHERE state='pending'")
        return int(row[0]) if row else 0

    def given_up(self) -> dict[str, int]:
        """Failed messages by notifier. Only rows of notifiers in the config that are newer
        than that notifier's last success and that no test message ended since, so it shows a
        current problem and clears itself once delivery works again."""
        rows = self._all(
            # The last success of each notifier is looked up once, not once per failed row.
            "SELECT f.notifier, COUNT(*) FROM notifications f"
            " JOIN notifiers n ON n.name=f.notifier"
            " LEFT JOIN (SELECT notifier, MAX(id) AS last FROM notifications WHERE state='sent'"
            " GROUP BY notifier) s ON s.notifier=f.notifier"
            " WHERE f.state='failed' AND f.forgiven=0 AND f.id>COALESCE(s.last, 0)"
            " GROUP BY f.notifier ORDER BY f.notifier"
        )
        return {r[0]: int(r[1]) for r in rows}

    def mark_sent(self, notification_id: int, now: datetime) -> None:
        with self._tx() as c:
            _mark_sent(c, notification_id, now)

    def mark_failed_attempt(
        self,
        notification_id: int,
        error: str,
        retry_at: datetime | None,
        now: datetime | None = None,
    ) -> None:
        """Schedule a retry, or give up for good when `retry_at` is None. A row that was
        given up keeps the time of that in `next_attempt_at`."""
        with self._tx() as c:
            c.execute(
                "UPDATE notifications SET attempts=attempts+1, last_error=?, state=?,"
                " next_attempt_at=? WHERE id=?",
                (
                    error[:500],
                    "pending" if retry_at else "failed",
                    _ts(retry_at or now or utcnow()),
                    notification_id,
                ),
            )

    def notifications_for(self, incident_id: int) -> list[NotificationRecord]:
        # A reminder is one message about several: it stands in the history of each.
        rows = self._all(
            "SELECT * FROM notifications WHERE incident_id=? OR (kind=? AND EXISTS ("
            "SELECT 1 FROM json_each(payload, '$.incidents') AS j"
            " WHERE json_extract(j.value, '$.id')=?)) ORDER BY id",
            (incident_id, REMINDER, incident_id),
        )
        return [
            NotificationRecord(
                id=r["id"],
                incident_id=incident_id,
                ts=datetime.fromisoformat(r["ts"]),
                kind=r["kind"],
                priority=r["priority"],
                notifier=r["notifier"],
                state=r["state"],
                attempts=r["attempts"],
                last_error=r["last_error"],
            )
            for r in rows
        ]

    # -- digests -------------------------------------------------------------------------

    def add_digest(self, ts: datetime, title: str, body: str, data: dict[str, Any]) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO digests(ts, title, body, data) VALUES (?,?,?,?)",
                (_ts(ts), title, body, json.dumps(data, default=str)),
            )
        return int(cur.lastrowid or 0)

    def last_digest_at(self, until: datetime | None = None) -> datetime | None:
        """The newest summary; with `until`, a later one is not counted."""
        where = "" if until is None else " WHERE ts<=?"
        row = self._one(
            "SELECT MAX(ts) AS ts FROM digests" + where, () if until is None else (_ts(until),)
        )
        return _dt(row["ts"]) if row else None

    def list_digests(self, limit: int = 30) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM digests ORDER BY id DESC LIMIT ?", (limit,))
        return [
            {
                "id": r["id"],
                "ts": datetime.fromisoformat(r["ts"]),
                "title": r["title"],
                "body": r["body"],
                "data": json.loads(r["data"]),
            }
            for r in rows
        ]

    def incidents_opened_since(self, since: datetime) -> list[Incident]:
        """Also those whose present outage began since then: an `info` incident that got
        worse, or one that came back."""
        rows = self._all("SELECT * FROM incidents WHERE down_since>=? ORDER BY id", (_ts(since),))
        return [self._incident(r) for r in rows]

    # -- what the journal detector knows ---------------------------------------------------

    def journal_patterns(self, source: str, now: datetime) -> dict[str, tuple[datetime, datetime]]:
        """hash -> (first seen, last seen) of the kinds of lines known for a source."""
        rows = self._all(
            "SELECT pattern, first_seen, last_seen FROM journal_patterns"
            " WHERE source=? AND last_seen>=?",
            (source, _ts(now - PATTERN_KEEP)),
        )
        of = datetime.fromisoformat
        return {r["pattern"]: (of(r["first_seen"]), of(r["last_seen"])) for r in rows}

    def save_journal_patterns(self, rows: list[tuple[str, str]], now: datetime) -> None:
        """(source, hash) pairs that are known and were part of a burst at `now`. The
        longest unseen go first when there are too many."""
        if not rows:
            return
        newest_first = "ORDER BY last_seen DESC, rowid DESC LIMIT -1 OFFSET ?"
        with self._tx() as c:
            c.executemany(
                "INSERT INTO journal_patterns VALUES (?,?,?,?)"
                " ON CONFLICT(source, pattern) DO UPDATE SET last_seen=excluded.last_seen",
                [(source, pattern, _ts(now), _ts(now)) for source, pattern in rows],
            )
            for source in {source for source, _ in rows}:
                c.execute(
                    "DELETE FROM journal_patterns WHERE rowid IN (SELECT rowid FROM"
                    f" journal_patterns WHERE source=? {newest_first})",
                    (source, PATTERNS_PER_SOURCE),
                )
            c.execute(
                "DELETE FROM journal_patterns WHERE rowid IN"
                f" (SELECT rowid FROM journal_patterns {newest_first})",
                (PATTERNS_KEPT,),
            )

    def subject_seen(self, key: str, since: datetime) -> bool:
        """Whether an incident recorded something about `key` at or after `since`."""
        query = "SELECT 1 FROM incident_subjects WHERE key=? AND last_seen>=? LIMIT 1"
        return self._one(query, (key, _ts(since))) is not None

    def minor_incidents(self, key: str, since: datetime) -> int:
        """How many incidents of severity `minor` with `key` began since `since`."""
        row = self._one(
            "SELECT COUNT(*) AS n FROM incidents i JOIN incident_subjects s ON s.incident_id=i.id"
            " WHERE s.key=? AND i.severity=? AND i.down_since>=?",
            (key, Severity.MINOR.value, _ts(since)),
        )
        return int(row["n"]) if row else 0

    def meta(self, name: str) -> str | None:
        row = self._one("SELECT value FROM meta WHERE name=?", (name,))
        return str(row["value"]) if row else None

    def set_meta(self, name: str, value: str) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO meta VALUES (?,?)"
                " ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (name, value),
            )

    def note_system_image(
        self, version: str, boot: str, booted: datetime | None, now: datetime
    ) -> bool:
        """Remember the version of the image that this boot runs. Called at every start. The
        first version ever is only remembered. Another version after another boot is a change,
        dated at the boot time; the same boot writes nothing. True when a change was recorded."""
        with self._tx() as c:  # one transaction: a crash cannot record the change twice
            last = _json_object(self.meta(SYSTEM_IMAGE) or "{}")
            if last.get("boot") == boot:
                return False
            changed = bool(last) and last.get("version") != version
            if changed:
                changes = _json_list(self.meta(SYSTEM_IMAGE_CHANGES) or "[]")
                changes.append([_ts(booted or now), last.get("version"), version])
                value = json.dumps(changes[-SYSTEM_IMAGE_KEPT:])
                c.execute(_PUT_META, (SYSTEM_IMAGE_CHANGES, value))
            seen = {"version": version, "boot": boot, "seen": _ts(now)}
            c.execute(_PUT_META, (SYSTEM_IMAGE, json.dumps(seen)))
        return changed

    def system_image_changes(self) -> list[tuple[datetime, str, str]]:
        """The newest changes of the booted image, oldest first: (boot time, old, new)."""
        out: list[tuple[datetime, str, str]] = []
        for row in _json_list(self.meta(SYSTEM_IMAGE_CHANGES) or "[]"):
            with suppress(TypeError, ValueError):  # a damaged entry is left out
                when, old, new = row
                out.append((datetime.fromisoformat(when), str(old), str(new)))
        return out

    def learning_started(self) -> datetime | None:
        return _dt(self.meta(LEARNING_STARTED))

    def start_learning(self, when: datetime) -> None:
        self.set_meta(LEARNING_STARTED, _ts(when))

    # -- one-off cleanups ----------------------------------------------------------------
    # Table and column names come from scrub.py, never from input.

    def cleanup_pending(self, name: str) -> bool:
        return self._one("SELECT 1 FROM cleanups WHERE name=?", (name,)) is not None

    def finish_cleanup(self, name: str) -> None:
        with self._tx() as c:
            c.execute("DELETE FROM cleanups WHERE name=?", (name,))

    def overwrite_deleted(self) -> None:
        """Zero what is freed from now on, so less old text is left if `vacuum` fails."""
        with self._lock:
            self._conn.execute("PRAGMA secure_delete=ON")

    def vacuum(self) -> None:
        """Write the file anew and empty the write-ahead log. Rewritten rows leave their old
        bytes in unused parts of pages, which `secure_delete` does not reach. The temporary
        copy is kept in memory: a container with a read-only root has nowhere to put it. A
        large one goes to a temporary file instead, so a small machine cannot run out of
        memory here, and again at every start after that."""
        with self._lock:
            pages, page_size = (
                self._conn.execute(f"PRAGMA {name}").fetchone()[0]
                for name in ("page_count", "page_size")
            )
            if pages * page_size <= VACUUM_IN_MEMORY:
                self._conn.execute("PRAGMA temp_store=MEMORY")
            try:
                self._conn.execute("VACUUM")
            finally:
                self._conn.execute("PRAGMA temp_store=DEFAULT")
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def rows_after(self, table: str, after: int, limit: int, where: str = "1") -> list[sqlite3.Row]:
        return self._all(
            f"SELECT rowid AS row_id, * FROM {table} WHERE rowid>? AND {where}"
            " ORDER BY rowid LIMIT ?",
            (after, limit),
        )

    def first_signal(self, incident_id: int) -> sqlite3.Row | None:
        return self._one(
            "SELECT source, subject, message FROM signals WHERE incident_id=? ORDER BY id LIMIT 1",
            (incident_id,),
        )

    def rewrite_rows(self, table: str, rows: list[tuple[int, dict[str, str]]]) -> None:
        """One transaction for many rows: a commit (and its fsync) per row takes seconds."""
        if not rows:
            return
        with self._tx() as c:
            for row_id, values in rows:
                columns = ", ".join(f"{name}=?" for name in values)
                c.execute(f"UPDATE {table} SET {columns} WHERE rowid=?", (*values.values(), row_id))

    # -- unit restarts -------------------------------------------------------------------

    def add_restarts(self, counts: dict[str, int], now: datetime) -> None:
        hour = _ts(now.replace(minute=0, second=0, microsecond=0))
        with self._tx() as c:
            c.executemany(
                "INSERT INTO unit_restarts(unit, hour, n) VALUES (?,?,?)"
                " ON CONFLICT(unit, hour) DO UPDATE SET n=n+excluded.n",
                [(unit, hour, n) for unit, n in counts.items()],
            )

    def restarts_since(self, since: datetime) -> dict[str, int]:
        """unit -> restarts in the hours that began after `since`."""
        rows = self._all(
            "SELECT unit, SUM(n) AS n FROM unit_restarts WHERE hour>? GROUP BY unit", (_ts(since),)
        )
        return {r["unit"]: int(r["n"]) for r in rows}

    # -- history of the values of the computer (history.py) ------------------------------

    def add_samples(self, rows: list[tuple[str, int, int, int, int]]) -> None:
        """(key, step, time, average, highest), one transaction. The same time again (the
        clock went back) takes the place of what is there."""
        with self._tx() as c:
            c.executemany(
                "INSERT OR REPLACE INTO host_samples(key, step, ts, avg, high) VALUES (?,?,?,?,?)",
                rows,
            )

    def sample_keys(self) -> list[str]:
        # One look into the index for each key, not through all rows.
        rows = self._all(
            "WITH RECURSIVE k(key) AS (SELECT MIN(key) FROM host_samples UNION ALL"
            " SELECT (SELECT MIN(key) FROM host_samples WHERE key>k.key) FROM k"
            " WHERE k.key IS NOT NULL) SELECT key FROM k WHERE key IS NOT NULL"
        )
        return [r["key"] for r in rows]

    def newest_sample(self, key: str, step: int) -> int:
        """The time of the newest row, 0 without one."""
        row = self._one(
            "SELECT MAX(ts) AS ts FROM host_samples WHERE key=? AND step=?", (key, step)
        )
        return 0 if row is None else row["ts"] or 0

    def sample_before(self, key: str, step: int, after: int, last: int) -> int | None:
        """The average of the newest row with `after` < time <= `last`."""
        row = self._one(
            "SELECT avg FROM host_samples WHERE key=? AND step=? AND ts>? AND ts<=?"
            " ORDER BY ts DESC LIMIT 1",
            (key, step, after, last),
        )
        return None if row is None else row["avg"]

    def sample_series(
        self, key: str, levels: Sequence[int], start: int, end: int, width: int
    ) -> list[tuple[int, float, int]]:
        """(number of the piece, average, highest) for pieces of `width` seconds from
        `start`. `levels`: the steps to read, the coarsest first; each finer one only adds
        what is newer than the rows before it."""
        parts: list[str] = []
        params: list[Any] = [start, width]
        lo = start
        with self._lock:
            for step in levels:
                parts.append(
                    "SELECT ts, step, avg, high FROM host_samples"
                    " WHERE key=? AND step=? AND ts>=? AND ts<=?"
                )
                params += [key, step, lo, end]
                newest = self._one(
                    "SELECT MAX(ts) AS ts FROM host_samples"
                    " WHERE key=? AND step=? AND ts>=? AND ts<=?",
                    (key, step, lo, end),
                )
                if newest is not None and newest["ts"] is not None:
                    lo = newest["ts"] + step
            rows = self._all(
                "SELECT (ts-?)/? AS n, SUM(avg*step)*1.0/SUM(step) AS a, MAX(high) AS h"
                f" FROM ({' UNION ALL '.join(parts)}) GROUP BY n ORDER BY n",
                tuple(params),
            )
        return [(r["n"], r["a"], r["h"]) for r in rows]

    def tidy_samples(self, jobs: deque[SampleJob], budget_s: float) -> None:
        """One transaction: jobs from the front until `budget_s` or enough rows. A delete
        with rows left stays at the front."""
        began = time.monotonic()
        changed = 0
        with self._tx() as c:
            while jobs and changed < SAMPLE_BATCH and time.monotonic() - began < budget_s:
                job = jobs[0]
                if job.roll_to:
                    # Only buckets that have no row yet, so a missed pass is made up for.
                    cur = c.execute(
                        "INSERT INTO host_samples(key, step, ts, avg, high)"
                        " SELECT f.key, ?1, f.ts - f.ts % ?1,"
                        " CAST(ROUND(AVG(f.avg)) AS INTEGER), MAX(f.high)"
                        " FROM host_samples f WHERE f.key=?2 AND f.step=?3"
                        " AND f.ts>=?4 AND f.ts<?5 AND NOT EXISTS"
                        " (SELECT 1 FROM host_samples c WHERE c.key=f.key AND c.step=?1"
                        " AND c.ts = f.ts - f.ts % ?1)"
                        " GROUP BY f.ts - f.ts % ?1",
                        (job.roll_to, job.key, job.step, job.lo, job.hi),
                    )
                    jobs.popleft()
                    changed += max(cur.rowcount, 0)
                else:
                    cur = c.execute(
                        "DELETE FROM host_samples WHERE key=?1 AND step=?2 AND ts IN"
                        " (SELECT ts FROM host_samples WHERE key=?1 AND step=?2"
                        " AND ts>=?3 AND ts<?4 LIMIT ?5)",
                        (job.key, job.step, job.lo, job.hi, SAMPLE_BATCH),
                    )
                    changed += cur.rowcount
                    if cur.rowcount < SAMPLE_BATCH:
                        jobs.popleft()

    # -- requests in the NixOS repository ------------------------------------------------

    def add_pull_request(
        self, incident_id: int, branch: str, tier: int | None, ts: datetime
    ) -> int:
        with self._tx() as c:
            cur = c.execute(
                "INSERT INTO pull_requests(incident_id, branch, tier, state, ts)"
                " VALUES (?,?,?,'started',?)",
                (incident_id, branch, tier, _ts(ts)),
            )
        return int(cur.lastrowid or 0)

    def finish_pull_request(self, row: int, state: str, url: str = "") -> None:
        with self._tx() as c:
            c.execute("UPDATE pull_requests SET state=?, url=? WHERE id=?", (state, url, row))

    def pull_requests_between(self, since: datetime, until: datetime) -> int:
        row = self._one(
            "SELECT COUNT(*) AS n FROM pull_requests WHERE ts>? AND ts<=? AND state!='not pushed'",
            (_ts(since), _ts(until)),
        )
        return int(row["n"]) if row else 0

    def pull_request_of(self, incident_id: int) -> tuple[str, str, str] | None:
        """(state, address, branch) of the newest row; an opened one wins."""
        row = self._one(
            "SELECT state, url, branch FROM pull_requests WHERE incident_id=?"
            " ORDER BY url='', state!='failed', id DESC LIMIT 1",
            (incident_id,),
        )
        return (row["state"], row["url"], row["branch"]) if row else None

    def recent_pull_requests(self, limit: int = 10) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT incident_id, branch, url, state, ts FROM pull_requests"
            " ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(r) for r in rows]

    # -- retention -----------------------------------------------------------------------

    def prune(
        self,
        now: datetime,
        *,
        probe_days: int | None,
        probe_hourly_days: int | None,
        incident_days: int | None,
    ) -> None:
        """Everything that has aged out, at once. None keeps everything of its kind."""
        for _ in self.tidy_probes(now, probe_days, probe_hourly_days):
            pass
        self.prune_records(now, incident_days)

    def tidy_probes(
        self, now: datetime, days: int | None, hourly_days: int | None
    ) -> Iterator[int]:
        """Website results older than `days` become one row for each hour, and those rows go
        after `hourly_days`. One short transaction before every `yield`: millions of results
        at once would stop everything else for a minute and need as much room on the disk."""
        if days is not None:
            # Only whole hours, so that no hour is put together from two halves.
            until = _full_hour(now - timedelta(days=days))
            while (taken := self._add_up_probes(until)) > 0:
                yield taken
        if hourly_days is not None:
            before = _ts(now - timedelta(days=hourly_days))
            while (taken := self._drop_probe_hours(before)) > 0:
                yield taken

    def _add_up_probes(self, until: datetime) -> int:
        """The oldest hours of all websites together: their rows lie next to each other in the
        file. Returns how many results it took, 0 when nothing before `until` is left."""
        names, taken = _names_in("probe_results"), 0
        with self._tx() as c:
            while taken < PROBE_BATCH:
                [oldest] = c.execute(
                    "SELECT MIN((SELECT MIN(ts) FROM probe_results p WHERE p.service=n.service))"
                    f" FROM {names} n"
                ).fetchone()
                if (first := _dt(oldest)) is None or first >= until:
                    break
                hour = _full_hour(first)
                end = _ts(hour + timedelta(hours=1))
                # The hour can have a row: an older version took a part of it, or the clock
                # was set back. A part in which nothing answered has no times.
                c.execute(
                    "INSERT INTO probe_hourly"
                    "(service, hour, n, ok_n, avg_latency_ms, max_latency_ms)"
                    " SELECT service, ?, COUNT(*), SUM(ok), AVG(latency_ms), MAX(latency_ms)"
                    f" FROM probe_results WHERE service IN {names} AND ts<? GROUP BY service"
                    " ON CONFLICT(service, hour) DO UPDATE SET"
                    " avg_latency_ms=COALESCE((avg_latency_ms*n"
                    " + excluded.avg_latency_ms*excluded.n) / (n+excluded.n),"
                    " avg_latency_ms, excluded.avg_latency_ms),"
                    " n=n+excluded.n, ok_n=ok_n+excluded.ok_n,"
                    " max_latency_ms=COALESCE(MAX(max_latency_ms, excluded.max_latency_ms),"
                    " max_latency_ms, excluded.max_latency_ms)",
                    (hour.isoformat(), end),
                )
                gone = c.execute(
                    f"DELETE FROM probe_results WHERE service IN {names} AND ts<?", (end,)
                ).rowcount
                if gone < 1:  # never round and round with the lock held
                    break
                taken += gone
        return taken

    def _drop_probe_hours(self, before: str) -> int:
        with self._tx() as c:
            return c.execute(
                "DELETE FROM probe_hourly WHERE rowid IN (SELECT rowid FROM probe_hourly"
                f" WHERE service IN {_names_in('probe_hourly')} AND hour<? LIMIT ?)",
                (before, PROBE_BATCH),
            ).rowcount

    def prune_records(self, now: datetime, incident_days: int | None) -> None:
        """Resolved incidents with all that belongs to them, sent messages, summaries, mutes
        that are over and other small things."""
        incident_cutoff = None
        if incident_days is not None:
            incident_cutoff = _ts(now - timedelta(days=incident_days))
        with self._tx() as c:
            if incident_cutoff is not None:
                c.execute(
                    "DELETE FROM incidents WHERE state='resolved' AND resolved_at<?",
                    (incident_cutoff,),
                )
                c.execute(
                    "DELETE FROM meta WHERE name LIKE ? AND CAST(substr(name, ?) AS INTEGER)"
                    " NOT IN (SELECT id FROM incidents)",
                    (f"{LINK_PRESSES}%", len(LINK_PRESSES) + 1),
                )
            restart_cutoff = _ts(now - timedelta(days=RESTART_DAYS))
            c.execute("DELETE FROM unit_restarts WHERE hour<?", (restart_cutoff,))
            use_cutoff = (now - timedelta(days=AI_USE_DAYS)).astimezone(UTC).date().isoformat()
            c.execute("DELETE FROM ai_use WHERE day<?", (use_cutoff,))
            c.execute("DELETE FROM mutes WHERE until<?", (_ts(now),))
            pattern_cutoff = _ts(now - PATTERN_KEEP)
            c.execute("DELETE FROM journal_patterns WHERE last_seen<?", (pattern_cutoff,))
            c.execute(
                "DELETE FROM unheard WHERE incident_id IN"
                " (SELECT id FROM incidents WHERE state='resolved')"
            )
            if incident_cutoff is not None:
                # Sent notifications of live incidents are history too, kept like incidents.
                c.execute(
                    "DELETE FROM notifications WHERE state!='pending' AND ts<?",
                    (incident_cutoff,),
                )
                c.execute("DELETE FROM digests WHERE ts<?", (incident_cutoff,))
                c.execute(
                    "DELETE FROM host_events WHERE ts<? AND (until IS NULL OR until<?)",
                    (incident_cutoff, incident_cutoff),
                )
                # At least a day old (the key's lower bound), so the daily limit keeps what
                # it counts. A live incident keeps its row: one request per incident.
                c.execute(
                    "DELETE FROM pull_requests WHERE ts<?"
                    " AND incident_id NOT IN (SELECT id FROM incidents)",
                    (incident_cutoff,),
                )

    # -- image registry checks -----------------------------------------------------------

    def save_image_check(
        self,
        reference: str,
        when: datetime,
        digest: str | None,
        error: str | None,
        *,
        newer: str | None = None,
        newer_major: str | None = None,
        tags_error: str | None = None,
    ) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO image_checks(reference, checked_at, digest, error, newer,"
                " newer_major, tags_error) VALUES (?,?,?,?,?,?,?)"
                " ON CONFLICT(reference) DO UPDATE SET checked_at=excluded.checked_at,"
                " digest=excluded.digest, error=excluded.error, newer=excluded.newer,"
                " newer_major=excluded.newer_major, tags_error=excluded.tags_error",
                (reference, _ts(when), digest, error, newer, newer_major, tags_error),
            )

    def image_checks(
        self,
    ) -> dict[str, tuple[datetime, str | None, str | None, str | None, str | None, str | None]]:
        """reference -> (checked_at, digest, error, newer, newer_major, tags_error)."""
        rows = self._all("SELECT * FROM image_checks")
        return {
            r["reference"]: (
                datetime.fromisoformat(r["checked_at"]),
                r["digest"],
                r["error"],
                r["newer"],
                r["newer_major"],
                r["tags_error"],
            )
            for r in rows
        }

    def save_image_date(
        self, reference: str, asked_at: datetime, created: datetime | None, *, failed: bool = False
    ) -> None:
        """A failed question keeps the date that an earlier one gave."""
        with self._tx() as c:
            c.execute(
                "INSERT INTO image_dates(reference, created, asked_at, failed) VALUES (?,?,?,?)"
                " ON CONFLICT(reference) DO UPDATE SET asked_at=excluded.asked_at,"
                " failed=excluded.failed,"
                " created=CASE WHEN excluded.failed THEN created ELSE excluded.created END",
                (reference, _ts(created) if created else None, _ts(asked_at), failed),
            )

    def image_date(self, reference: str) -> tuple[datetime, datetime | None, bool] | None:
        """(asked_at, created, failed) for one tag."""
        row = self._one("SELECT * FROM image_dates WHERE reference=?", (reference,))
        if row is None:
            return None
        return datetime.fromisoformat(row["asked_at"]), _dt(row["created"]), bool(row["failed"])

    def prune_image_checks(self, before: datetime) -> int:
        """Drop checks older than `before`. Build dates stay 30 days longer: they are asked
        again after 30 days, and until the registry answers the old one still holds."""
        with self._tx() as c:
            cur = c.execute("DELETE FROM image_checks WHERE checked_at<?", (_ts(before),))
            c.execute(
                "DELETE FROM image_dates WHERE asked_at<?", (_ts(before - timedelta(days=30)),)
            )
        return cur.rowcount


def _job(r: sqlite3.Row) -> JobRow:
    return JobRow(
        name=r["name"],
        source=r["source"],
        every_s=r["every_s"],
        grace_s=r["grace_s"],
        max_runtime_s=r["max_runtime_s"],
        severity=r["severity"],
        known_at=datetime.fromisoformat(r["known_at"]),
        last_success=_dt(r["last_success"]),
        last_failure=_dt(r["last_failure"]),
        last_result=r["last_result"],
        last_exit=r["last_exit"],
        last_output=r["last_output"],
        failure_output=r["failure_output"],
        pending_output=r["pending_output"],
        moved_until=_dt(r["moved_until"]),
    )


def _job_run(r: sqlite3.Row) -> JobRun:
    return JobRun(
        started_at=_dt(r["started_at"]),
        ended_at=_dt(r["ended_at"]),
        duration_s=r["duration_s"],
        exit_code=r["exit_code"],
        result=r["result"],
    )


def _keep_runs(c: sqlite3.Connection, name: str) -> None:
    c.execute(
        "DELETE FROM job_runs WHERE job=? AND id NOT IN"
        " (SELECT id FROM job_runs WHERE job=? ORDER BY id DESC LIMIT ?)",
        (name, name, JOB_RUNS_KEPT),
    )


def _nothing_critical(kinds: Sequence[str]) -> tuple[str, list[str]]:
    """SQL and its parameters: a notification of these kinds that is about nothing critical,
    neither its incident nor one in its list of problems."""
    marks = ",".join("?" for _ in kinds)
    return (
        f"(kind IN ({marks}) AND NOT EXISTS (SELECT 1 FROM incidents"
        " WHERE id=notifications.incident_id AND severity='critical')"
        " AND NOT EXISTS (SELECT 1 FROM json_each(notifications.payload, '$.incidents') AS named"
        " WHERE json_extract(named.value, '$.severity')='critical'))",
        list(kinds),
    )


def reminded_ids(payload: dict[str, Any]) -> list[int]:
    """The incidents that a reminder or a list of open problems names."""
    return [int(i["id"]) for i in payload.get("incidents", [])]


def _insert_notification(
    c: sqlite3.Connection,
    *,
    incident_id: int | None,
    ts: datetime,
    kind: str,
    priority: str,
    notifier: str,
    title: str,
    body: str,
    payload: dict[str, Any],
    not_before: datetime | None = None,
) -> int:
    cur = c.execute(
        "INSERT INTO notifications(incident_id, ts, kind, priority, notifier, title, body,"
        " payload, next_attempt_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (
            incident_id,
            _ts(ts),
            kind,
            priority,
            notifier,
            title,
            body,
            json.dumps(payload, default=str),
            _ts(not_before or ts),
        ),
    )
    return int(cur.lastrowid or 0)


def _mark_sent(c: sqlite3.Connection, notification_id: int, now: datetime) -> None:
    c.execute(
        "UPDATE notifications SET state='sent', attempts=attempts+1, last_error=NULL,"
        " next_attempt_at=? WHERE id=?",
        (_ts(now), notification_id),
    )


def _heard(c: sqlite3.Connection, notifier: str, incident_ids: Sequence[int]) -> None:
    c.executemany(
        "DELETE FROM unheard WHERE notifier=? AND incident_id=?",
        [(notifier, incident_id) for incident_id in incident_ids],
    )


def _sync_unheard(c: sqlite3.Connection, changes: Changes, new: Sequence[str]) -> None:
    """Rows follow a renamed notifier and go with a removed one. A notifier at a new place
    has not heard of any incident that is not resolved, unless a message about it waits."""
    rows = c.execute("SELECT notifier, incident_id FROM unheard").fetchall()
    # All at once: two entries that change places must not collide in the primary key.
    c.execute("DELETE FROM unheard")
    c.executemany(
        "INSERT OR IGNORE INTO unheard VALUES (?,?)",
        [(changes.new_name(r[0]), r[1]) for r in rows if r[0] not in changes.gone],
    )
    marks = ",".join("?" for _ in _TELLS_DOWN)
    for name in new:
        # A list that the old address refused does not hold back the one for the new.
        c.execute(
            "UPDATE notifications SET forgiven=1 WHERE kind=? AND notifier=? AND state='failed'",
            (OPEN_PROBLEMS, name),
        )
        told: set[int] = set()
        for row in c.execute(
            "SELECT incident_id, payload FROM notifications WHERE state='pending'"
            f" AND notifier=? AND kind IN ({marks})",
            (name, *_TELLS_DOWN),
        ).fetchall():
            told.add(row[0])
            covers = _json_object(row[1]).get("covers")  # the start-up summary
            if isinstance(covers, list):
                told.update(covers)
        open_ids = c.execute("SELECT id FROM incidents WHERE state!='resolved'").fetchall()
        c.executemany(
            "INSERT OR IGNORE INTO unheard VALUES (?,?)",
            [(name, r[0]) for r in open_ids if r[0] not in told],
        )


def _affected(subjects: list[str], title: str) -> list[str]:
    """Each name once, the one the title is about first (summaries take `affected[0]`)."""
    names = list(dict.fromkeys(subjects))
    about = [
        n
        for n in names
        if title == incident_title(n, "") or title.startswith(f"{incident_title(n, '')}: ")
    ]
    if about:
        first = max(about, key=len)
        names.remove(first)
        names.insert(0, first)
    return names


def _host_event(row: sqlite3.Row) -> HostEvent:
    return HostEvent(
        id=row["id"],
        kind=row["kind"],
        ts=datetime.fromisoformat(row["ts"]),
        detail=row["detail"],
        until=_dt(row["until"]),
    )


def _group_of(diagnosis: DiagnosisRecord) -> int | None:
    """The first problem of the common question that this explanation is from (together.py)."""
    first: int | None = ((diagnosis.result or {}).get("group") or {}).get("first")
    return first


def _diagnosis(row: sqlite3.Row) -> DiagnosisRecord:
    return DiagnosisRecord(
        id=row["id"],
        incident_id=row["incident_id"],
        tier=row["tier"],
        provider=row["provider"],
        model=row["model"],
        started_at=datetime.fromisoformat(row["started_at"]),
        duration_ms=row["duration_ms"],
        tokens=row["tokens"],
        status=row["status"],
        error=row["error"],
        result=json.loads(row["result"]) if row["result"] else None,
        tool_calls=json.loads(row["tool_calls"] or "[]"),
        quote_check=json.loads(row["quote_check"]) if row["quote_check"] else None,
        fallback=bool(row["fallback"]),
        verdict=row["verdict"],
    )


def _json_object(raw: str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except ValueError:  # a damaged row must not stop the sync
        return {}
    return value if isinstance(value, dict) else {}


def _json_list(raw: str) -> list[Any]:
    try:
        value = json.loads(raw)
    except ValueError:  # a damaged row must not stop the start
        return []
    return value if isinstance(value, list) else []


def _split(script: str) -> list[str]:
    """Split a migration script into statements (our DDL has no semicolons inside strings)."""
    return [s.strip() for s in script.split(";") if s.strip()]
