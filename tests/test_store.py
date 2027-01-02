import asyncio
import json
import sqlite3
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from httpx import AsyncClient

from monaitoring import app
from monaitoring import store as store_mod
from monaitoring.config import Config, NotifyRules, ServerConfig
from monaitoring.engine import Engine
from monaitoring.models import IncidentState, Signal, SignalStatus, utcnow
from monaitoring.redact import Redactor, RedactorCache
from monaitoring.scrub import scrub_history, scrub_live
from monaitoring.store import MIGRATIONS, DatabaseVersionError, Store

from .helpers import until

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)


def test_new_database_is_stamped_with_the_schema_version(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    assert store.schema_version() == len(MIGRATIONS)


def test_reopening_does_not_rerun_migrations(tmp_path: Path) -> None:
    Store(tmp_path / "m.db").close()
    assert Store(tmp_path / "m.db").schema_version() == len(MIGRATIONS)


def test_database_from_the_future_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA user_version=999")
    conn.close()
    with pytest.raises(DatabaseVersionError, match="newer"):
        Store(path)


def test_2_incident_state_survives_a_restart(tmp_path: Path) -> None:
    """N6: all state is in the one SQLite file; a restart resumes where it left off."""
    path = tmp_path / "m.db"
    first = Store(path)
    Engine(first, NotifyRules()).process(
        Signal(
            source="probe", subject="jellyfin", status=SignalStatus.FAILING, message="down", ts=T0
        )
    )
    first.close()

    second = Store(path)
    engine = Engine(second, NotifyRules())
    [event] = engine.process(
        Signal(
            source="probe", subject="jellyfin", status=SignalStatus.OK, ts=T0 + timedelta(minutes=1)
        )
    )
    assert event.incident.state is IncidentState.RECOVERED
    assert len(second.list_incidents()) == 1


def test_timestamps_compare_correctly_as_text(tmp_path: Path) -> None:
    store = Store(":memory:")
    tz = timezone_plus_two()
    store.set_mute("a", datetime(2026, 12, 22, 12, 0, tzinfo=tz))  # 10:00 UTC
    assert "a" not in store.muted_keys(datetime(2026, 12, 22, 10, 30, tzinfo=UTC))
    assert "a" in store.muted_keys(datetime(2026, 12, 22, 9, 30, tzinfo=UTC))


def timezone_plus_two():  # type: ignore[no-untyped-def]
    from datetime import timezone

    return timezone(timedelta(hours=2))


def test_14_retention_rolls_up_then_deletes() -> None:
    store = Store(":memory:")
    now = T0 + timedelta(days=100)
    old = now - timedelta(days=10)
    for i in range(4):
        store.add_probe_result("svc", old + timedelta(minutes=i), i != 3, 10.0 * (i + 1), 200, None)
    store.add_probe_result("svc", now - timedelta(hours=1), True, 5.0, 200, None)

    store.prune(now, probe_days=7, probe_hourly_days=90, incident_days=365)
    raw = store._all("SELECT * FROM probe_results")
    assert len(raw) == 1  # the recent one stays at full resolution
    [hour] = store._all("SELECT * FROM probe_hourly")
    assert (hour["n"], hour["ok_n"], hour["max_latency_ms"]) == (4, 3, 40.0)

    store.prune(now + timedelta(days=100), probe_days=7, probe_hourly_days=90, incident_days=365)
    assert store._all("SELECT * FROM probe_hourly") == []


def test_an_hour_with_an_outage_keeps_its_average() -> None:
    """It is added up when all of it is old enough. An older version took the first part of it
    alone, and what failed after that has no time that could be counted."""
    store = Store(":memory:")
    start = T0.replace(minute=0)
    for minute in range(60):
        up = minute < 20
        store.add_probe_result(
            "whole", start + timedelta(minutes=minute), up, 20.0 if up else None, None, None
        )
        if not up:
            store.add_probe_result("half", start + timedelta(minutes=minute), up, None, None, None)
    with store._tx() as c:
        c.execute(
            "INSERT INTO probe_hourly VALUES ('half',?,20,20,20.0,20.0)", (start.isoformat(),)
        )

    for minute, count in ((40, 20), (60, 120)):
        store.prune(
            start + timedelta(days=7, minutes=minute),
            probe_days=7,
            probe_hourly_days=90,
            incident_days=365,
        )
        hours = [tuple(r) for r in store._all("SELECT * FROM probe_hourly ORDER BY service")]
        assert sum(n for _, _, n, *_ in hours) == count
    hour = start.isoformat()
    assert hours == [("half", hour, 60, 20, 20.0, 20.0), ("whole", hour, 60, 20, 20.0, 20.0)]


def test_a_long_clean_up_goes_in_steps_and_can_stop_after_any(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(store_mod, "PROBE_BATCH", 100)
    store = Store(":memory:")
    # The clock was wrong once: this result must not keep the others from being cleaned up.
    store.add_probe_result("a", datetime(2040, 1, 1, tzinfo=UTC), True, 5.0, 200, None)
    for five in range(48 * 12):
        for name in ("a", "b", "c"):
            store.add_probe_result(name, T0 + timedelta(minutes=5 * five), True, 5.0, 200, None)
    now = T0 + timedelta(days=10)

    def results() -> tuple[int, int]:
        """Single ones, and those in the hourly rows."""
        [[single]] = store._all("SELECT COUNT(*) FROM probe_results")
        [[added]] = store._all("SELECT COALESCE(SUM(n), 0) FROM probe_hourly")
        return single, added

    seen = [results() for _ in store.tidy_probes(now, 7, 90)]
    assert len(seen) > 10 and all(sum(step) == 48 * 12 * 3 + 1 for step in seen)
    assert results()[0] == 1
    assert len(list(store.tidy_probes(now + timedelta(days=90), 7, 90))) == 2
    assert results() == (1, 0)


async def test_the_running_program_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app, "TIDY_FIRST_S", 0)
    monkeypatch.setattr(app, "utcnow", lambda: T0 + timedelta(days=366))
    store = Store(":memory:")
    store.add_probe_result("svc", T0, True, 5.0, 200, None)
    store.add_digest(T0, "title", "body", {})
    monitor = app.Monitor(Config(server=ServerConfig(state_dir=tmp_path)), store, AsyncClient())
    task = asyncio.create_task(monitor.prune_forever())
    await until(lambda: not store.list_digests())  # goes last
    assert store._all("SELECT * FROM probe_results") == []
    assert store._all("SELECT * FROM probe_hourly") == []
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


def test_14_old_resolved_incidents_are_deleted_with_their_signals() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(
        Signal(source="probe", subject="a", status=SignalStatus.FAILING, message="x", ts=T0)
    )
    engine.resolve_by_hand(1, T0)
    store.prune(T0 + timedelta(days=366), probe_days=7, probe_hourly_days=90, incident_days=365)
    assert store.list_incidents() == []
    assert store._all("SELECT * FROM signals") == []
    assert store._all("SELECT * FROM incident_subjects") == []


def test_prune_with_forever_keeps_everything() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(
        Signal(source="probe", subject="a", status=SignalStatus.FAILING, message="x", ts=T0)
    )
    engine.resolve_by_hand(1, T0)
    store.add_probe_result("svc", T0, True, 5.0, 200, None)
    store.add_digest(T0, "title", "body", {})

    later = T0 + timedelta(days=20 * 365)
    store.prune(later, probe_days=None, probe_hourly_days=None, incident_days=None)

    assert len(store.list_incidents()) == 1
    assert len(store._all("SELECT * FROM probe_results")) == 1
    assert len(store._all("SELECT * FROM digests")) == 1
    assert store._all("SELECT * FROM probe_hourly") == []
    # Hourly values are kept too, once they are made.
    store.prune(later, probe_days=1, probe_hourly_days=None, incident_days=None)
    assert len(store._all("SELECT * FROM probe_hourly")) == 1


def test_open_incidents_are_never_pruned() -> None:
    store = Store(":memory:")
    Engine(store, NotifyRules()).process(
        Signal(source="probe", subject="a", status=SignalStatus.FAILING, message="x", ts=T0)
    )
    store.prune(T0 + timedelta(days=900), probe_days=7, probe_hourly_days=90, incident_days=365)
    assert len(store.list_incidents()) == 1


def test_pre_release_database_gets_a_clear_error_not_a_sql_error(tmp_path: Path) -> None:
    """The very first M0 build created the tables without stamping a schema version."""
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY)")
    conn.commit()
    conn.close()
    with pytest.raises(DatabaseVersionError, match="pre-release"):
        Store(path)


def test_migration_v2_adds_the_incident_mute_column(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    Store(path).close()
    cols = [r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(incidents)")]
    assert "muted_until" in cols


def test_migration_v24_keeps_old_mutes_without_a_severity(tmp_path: Path) -> None:
    """A format-23 database keeps its mutes. They have no severity, so they stay quiet."""
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in range(23):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=23")
    ts = "2026-12-22T11:42:00.000000+00:00"
    later = "2027-12-22T11:42:00.000000+00:00"
    conn.execute(
        "INSERT INTO incidents(fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at, muted_until) VALUES ('f', 'old', 'minor', 'open', ?, ?, ?, ?)",
        (ts, ts, ts, later),
    )
    conn.execute("INSERT INTO mutes(key, until, by) VALUES ('probe:x', ?, 'me')", (later,))
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 24
    assert store.get_incident(1).muted
    assert store.key_muted("probe:x", T0)
    check = sqlite3.connect(path)
    assert check.execute("SELECT muted_severity FROM incidents").fetchall() == [(None,)]
    assert check.execute("SELECT severity FROM mutes").fetchall() == [(None,)]


def test_migration_v8_adds_host_events_to_an_older_database(tmp_path: Path) -> None:
    """A v7 database (before settle periods) keeps its incidents and gains host_events."""
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in range(7):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=7")
    ts = "2026-12-22T11:42:00.000000+00:00"
    conn.execute(
        "INSERT INTO incidents(fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at) VALUES ('f', 'old', 'major', 'open', ?, ?, ?)",
        (ts, ts, ts),
    )
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 8
    assert store.get_incident(1).host_event is None
    event = store.add_host_event("boot", T0, "host boot", "boot:abc", "abc")
    assert event is not None
    assert store.add_host_event("boot", T0, "host boot", "boot:abc", "abc") is None  # once
    assert store.last_host_event_ref("boot") == "abc"
    assert [e.detail for e in store.host_events(T0 - timedelta(days=1))] == ["host boot"]


def _old_database(path: Path, password: str) -> None:
    """A database as version 7 left it, with a password in every kind of stored text."""
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:7]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=7")
    message = f"login failed, password={password}"
    unit = "systemd-ask-password-wall.service"
    now = "2026-12-22T11:42:00.000000+00:00"
    for i, (subject, text) in enumerate((("nightly", message), (unit, "unit failed")), 1):
        title = f"{subject}: {text}"
        conn.execute(
            "INSERT INTO incidents(id, fingerprint, title, severity, state, opened_at, down_since,"
            " last_signal_at) VALUES (?,?,?,'major','open',?,?,?)",
            (i, f"app:x|{subject}|{text}", title, now, now, now),
        )
        conn.execute(
            "INSERT INTO incident_subjects VALUES (?,?,?,1,?,?,?)",
            (i, f"app:x:{subject}", subject, now, text, now),
        )
        conn.execute(
            "INSERT INTO signals(ts, source, subject, status, severity, message, fingerprint,"
            " details, incident_id) VALUES (?,'app:x',?,'failing','major',?,?,?,?)",
            (now, subject, text, f"app:x|{subject}|{text}", json.dumps({"line": text}), i),
        )
        for state in ("pending", "sent"):
            payload = {
                "title": title,
                "fingerprint": f"app:x|{subject}|{text}",
                "affected": [subject],
                "diagnosis": None,
            }
            conn.execute(
                "INSERT INTO notifications(incident_id, ts, kind, priority, notifier, title, body,"
                " payload, state, next_attempt_at, last_error) VALUES"
                " (?,?,'opened','default','ntfy:0',?,?,?,?,?,?)",
                (
                    i,
                    now,
                    title,
                    f"major · affected: {subject}",
                    json.dumps(payload),
                    state,
                    now,
                    f"refused: {text}",
                ),
            )
    conn.execute(
        "INSERT INTO digests(ts, title, body, data) VALUES (?,'Daily digest',?,?)",
        (now, f"- #1 nightly: {message}", json.dumps({"warnings": [message]})),
    )
    conn.execute("INSERT INTO probe_results VALUES ('web',?,0,1,NULL,?)", (now, message))
    # A value that needs overflow pages.
    conn.execute(
        "INSERT INTO signals(ts, source, subject, status, severity, message, fingerprint,"
        " details, incident_id) VALUES (?,'app:x','nightly','failing','major','long','f',?,1)",
        (now, json.dumps({"log": [message] * 500})),
    )
    # Enough rows that rewriting them leaves old bytes behind in the file.
    conn.executemany(
        "INSERT INTO signals(ts, source, subject, status, severity, message, fingerprint,"
        " details, incident_id) VALUES (?,'app:x','nightly','failing','major',?,'f','{}',1)",
        [(now, message)] * 2000,
    )
    conn.commit()
    conn.close()


def _dump(path: Path) -> str:
    conn = sqlite3.connect(path)
    out = "\n".join(conn.iterdump())
    conn.close()
    return out


def _raw_bytes(folder: Path) -> bytes:
    return b"".join(f.read_bytes() for f in folder.iterdir())


async def test_rows_of_an_older_version_are_redacted_once(tmp_path: Path) -> None:
    password = "correct-horse-battery"
    path = tmp_path / "m.db"
    _old_database(path, password)
    store = Store(path)
    redactor = Redactor()

    scrub_live(store, redactor)  # what cannot wait for the background task
    assert password not in store.get_incident(1).title
    assert password not in store.get_incident(1).fingerprint
    assert all(
        password not in r.title + r.body + json.dumps(r.payload)
        for r in store.due_notifications(datetime.now(UTC) + timedelta(days=365))
    )

    await scrub_history(store, lambda: redactor)
    assert not store.cleanup_pending("redact") and not store.cleanup_pending("vacuum")
    unit = "systemd-ask-password-wall.service"
    assert store.get_incident(2).title == f"{unit}: unit failed"  # identity is left alone
    assert [s.subject for s in store.signals_for(2)] == [unit]
    assert store.get_incident(1).title == "nightly: login failed, password=«redacted:secret»"
    assert (tmp_path / "m.db-wal").exists()
    assert password.encode() not in _raw_bytes(tmp_path)  # nor in freed pages or the WAL
    store.close()
    assert password not in _dump(path)


async def test_a_v12_database_is_cleaned_again_with_the_new_rules(tmp_path: Path) -> None:
    """Rows stored since the first cleanup can hold what the redactor did not know then."""
    key = "glpat" + "-" + "a" * 20
    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:12]:
        conn.executescript(step)
    conn.execute("DELETE FROM cleanups")  # the first cleanup finished long ago
    conn.execute("PRAGMA user_version=12")
    now = "2026-12-22T11:42:00.000000+00:00"
    unit = "nightly.service"
    first, later = f"{unit}: unit failed", f"push with {key} failed"
    conn.execute(
        "INSERT INTO incidents(id, fingerprint, title, severity, state, opened_at, down_since,"
        " last_signal_at) VALUES (1,'f',?,'major','open',?,?,?)",
        (f"{unit}: {later}", now, now, now),
    )
    conn.execute("INSERT INTO incident_subjects VALUES (1,'k',?,1,?,?,?)", (unit, now, later, now))
    for text in (first, later):
        conn.execute(
            "INSERT INTO signals(ts, source, subject, status, severity, message, fingerprint,"
            " details, incident_id) VALUES (?,'s',?,'failing','major',?,'f','{}',1)",
            (now, unit, text),
        )
    conn.execute("INSERT INTO evidence VALUES (1,'unit_logs',?,1,?)", (later, now))
    conn.execute(
        "INSERT INTO messages(incident_id, ts, role, text) VALUES (1,?,'u',?)", (now, later)
    )
    result = {"summary": later, "affected": [unit]}
    conn.execute(
        "INSERT INTO diagnoses(incident_id, tier, provider, model, started_at, status, error,"
        " result, tool_calls) VALUES (1,1,'p','m',?,'ok',?,?,?)",
        (now, later, json.dumps(result), json.dumps([{"arguments": {"q": later}}])),
    )
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.cleanup_pending("redact") and store.cleanup_pending("vacuum")
    scrub_live(store, Redactor())
    await scrub_history(store, Redactor)
    # The title followed a later problem; it stays that problem's, without the key.
    assert store.get_incident(1).title == f"{unit}: push with «redacted:token» failed"
    store.close()
    dump = _dump(path)
    assert key not in dump and key.encode() not in _raw_bytes(tmp_path)


async def test_a_failed_vacuum_is_retried_alone(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    _old_database(path, "correct-horse-battery")
    store = Store(path)

    def full() -> None:
        raise sqlite3.OperationalError("database or disk is full")

    real, store.vacuum = store.vacuum, full  # type: ignore[method-assign]
    await scrub_history(store, Redactor)
    assert not store.cleanup_pending("redact") and store.cleanup_pending("vacuum")
    store.vacuum = real  # type: ignore[method-assign]
    await scrub_history(store, Redactor)
    assert not store.cleanup_pending("vacuum")
    assert b"correct-horse" not in _raw_bytes(tmp_path)


@pytest.mark.parametrize(("limit", "in_memory"), [(10**9, True), (0, False)])
def test_only_a_small_database_is_copied_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int, in_memory: bool
) -> None:
    monkeypatch.setattr("monaitoring.store.VACUUM_IN_MEMORY", limit)
    store = Store(tmp_path / "m.db")
    ran: list[str] = []
    store._conn.set_trace_callback(ran.append)
    store.vacuum()
    assert "VACUUM" in ran
    assert ("PRAGMA temp_store=MEMORY" in ran) is in_memory


def test_redactor_is_rebuilt_only_when_a_file_changes(tmp_path: Path) -> None:
    env_file = tmp_path / "env"
    env_file.write_text("A=first-value\n")
    now = [0.0]
    cache = RedactorCache([env_file], clock=lambda: now[0])
    first = cache()
    now[0] = 61
    assert cache() is first  # unchanged
    env_file.write_text("A=second-value-longer\n")
    now[0] = 100
    assert cache() is first  # looked at 39 s ago
    now[0] = 122
    assert cache()("second-value-longer") == "«redacted:A»"
    env_file.unlink()
    now[0] = 200
    assert cache()("second-value-longer") == "second-value-longer"


def test_a_failed_write_raises_the_original_error_and_is_recorded(tmp_path: Path) -> None:
    """SQLite may roll back by itself (a full disk does); the ROLLBACK that followed hid why."""
    store = Store(tmp_path / "monaitoring.db")
    with pytest.raises(sqlite3.OperationalError, match="database or disk is full"):
        with store._tx() as c:
            c.execute("ROLLBACK")
            raise sqlite3.OperationalError("database or disk is full")
    assert store.write_error == "database or disk is full"
    assert store.write_error_since is not None
    store.check_writable()
    assert store.write_error is None and store.write_error_since is None


def test_a_bug_in_a_write_is_not_reported_as_an_unwritable_database(tmp_path: Path) -> None:
    store = Store(tmp_path / "monaitoring.db")
    with pytest.raises(sqlite3.IntegrityError):
        store.add_message(999, "user", "no such incident", datetime.now(UTC))
    assert store.write_error is None


def test_migration_v10_adds_unit_restarts_to_an_older_database(tmp_path: Path) -> None:
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path, isolation_level=None)
    for step in range(9):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=9")
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 10
    now = datetime.now(UTC)
    store.add_restarts({"a.service": 2}, now)
    store.add_restarts({"a.service": 1}, now)
    assert store.restarts_since(now - timedelta(hours=24)) == {"a.service": 3}


def test_a_version_10_database_gets_the_notifier_table_and_the_mark(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:10]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=10")
    conn.execute(
        "INSERT INTO notifications(ts,kind,priority,notifier,title,body,payload,state,"
        "next_attempt_at) VALUES ('x','digest','low','ntfy:0','t','b','{}','failed','x')"
    )
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 11
    assert store.cleanup_pending("notifier-names")  # its rows still need their new name
    assert store._all("SELECT * FROM notifiers") == []
    assert store._all("SELECT notifier, forgiven FROM notifications")[0]["forgiven"] == 0


def test_a_v11_database_gets_the_table_unheard(tmp_path: Path) -> None:
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:11]:
        for statement in _split(step):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=11")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 12
    assert store._all("SELECT notifier, incident_id FROM unheard") == []


def test_migration_v16_adds_jobs_to_a_v15_database(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:15]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=15")
    conn.commit()
    conn.close()

    store = Store(path)
    now = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
    store.add_job("backup", "wrapper", now)
    store.start_job_run("backup", "1", now)
    assert store.running_since("backup") == now
    store.delete_job("backup")
    assert store.job_runs("backup") == []
    store.close()


def test_migration_v17_adds_the_history_to_an_older_database(tmp_path: Path) -> None:
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path, isolation_level=None)
    for step in range(16):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=16")
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 17
    store.add_samples([("memory", 60, 120, 400, 500)])
    assert store.sample_keys() == ["memory"]


def test_a_database_without_the_drive_column_gets_it(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    store = Store(path)
    with store._tx() as c:
        c.execute("ALTER TABLE incident_subjects DROP COLUMN drive")
        c.execute("DROP TABLE pull_requests")  # a later step
        c.execute("DROP TABLE owner_notes")
        c.execute("DROP INDEX diagnoses_verdict")
        c.execute("ALTER TABLE diagnoses DROP COLUMN verdict")
        c.execute("DROP TABLE image_dates")
        c.execute("ALTER TABLE host_events DROP COLUMN until")
        c.execute("ALTER TABLE incidents DROP COLUMN muted_severity")  # v24
        c.execute("ALTER TABLE mutes DROP COLUMN severity")  # v24
        c.execute("DROP TABLE dashboard_check_changes")  # v25
        c.execute("DROP TABLE dashboard_checks")  # v25
        c.execute("PRAGMA user_version=18")
    store.close()
    assert Store(path).drive_marks_of(1) == set()


def test_migration_v20_adds_pull_requests_and_the_clean_up_keeps_what_counts(
    tmp_path: Path,
) -> None:
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in range(19):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=19")
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 20
    store.add_pull_request(5, "old", 1, T0 - timedelta(days=2))
    store.add_pull_request(6, "young", 2, T0 - timedelta(hours=23))
    store.prune(T0, probe_days=1, probe_hourly_days=1, incident_days=1)
    assert [r["branch"] for r in store.recent_pull_requests()] == ["young"]


def test_a_database_without_the_end_of_a_pause_gets_it(tmp_path: Path) -> None:
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in range(20):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute(
        "INSERT INTO host_events(kind, ts, detail, ident) VALUES ('boot', ?, 'host boot', 'a')",
        (T0.isoformat(),),
    )
    conn.execute("PRAGMA user_version=20")
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 21
    assert [e.until for e in store.host_events()] == [None]


# -- an old database keeps its waiting messages ------------------------------------------


def test_v3_database_migrates_and_keeps_notifications(tmp_path: Path) -> None:
    path = tmp_path / "db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:3]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=3")
    conn.execute(
        "INSERT INTO incidents(id,fingerprint,title,severity,state,opened_at,down_since,last_signal_at)"  # noqa: E501
        " VALUES (1,'f','t','major','open','x','x','x')"
    )
    conn.execute(
        "INSERT INTO notifications(incident_id,ts,kind,priority,notifier,title,body,payload,next_attempt_at)"  # noqa: E501
        " VALUES (1,'2026-01-01T00:00:00.000000+00:00','opened','default','ntfy','t','b','{}',"
        "'2026-01-01T00:00:00.000000+00:00')"
    )
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS)
    assert len(store.notifications_for(1)) == 1
    store.enqueue_notification(
        incident_id=None,
        ts=utcnow(),
        kind="digest",
        priority="low",
        notifier="ntfy",
        title="d",
        body="b",
        payload={},
    )
    due = store.due_notifications(utcnow())
    assert {r.incident_id for r in due} == {1, None}


def test_a_new_image_after_a_boot_is_a_change_dated_at_the_boot(tmp_path: Path) -> None:
    db = tmp_path / "m.db"
    first = datetime(2026, 12, 20, 7, tzinfo=UTC)
    booted = datetime(2026, 12, 27, 7, 5, tzinfo=UTC)
    store = Store(db)
    assert not store.note_system_image("43.1", "boot-a", first, first)  # the first look
    assert not store.note_system_image("43.1", "boot-a", first, first)  # a start in the same boot
    assert store.note_system_image("43.2", "boot-b", booted, booted + timedelta(minutes=9))
    store.close()
    store = Store(db)  # a restart of the process keeps the change
    assert store.system_image_changes() == [(booted, "43.1", "43.2")]
    assert store.note_system_image("43.1", "boot-c", booted, booted)  # a rollback is a change too
    store.close()


def test_only_the_newest_ten_image_changes_are_kept(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    start = datetime(2026, 12, 1, tzinfo=UTC)
    for n in range(12):  # the first one only remembers, so eleven changes are made
        at = start + timedelta(days=n)
        store.note_system_image(f"v{n}", f"boot-{n}", at, at)
    changes = store.system_image_changes()
    assert len(changes) == 10
    assert [new for _, _, new in changes] == [f"v{n}" for n in range(2, 12)]
    store.close()


@pytest.mark.parametrize("damaged", ["{", '[["not a time", "a", "b"], 5]'])
def test_a_damaged_image_record_does_not_stop_the_start(tmp_path: Path, damaged: str) -> None:
    store = Store(tmp_path / "m.db")
    store.set_meta(store_mod.SYSTEM_IMAGE_CHANGES, damaged)
    store.set_meta(store_mod.SYSTEM_IMAGE, "{")
    now = datetime(2026, 12, 27, 7, tzinfo=UTC)
    assert not store.note_system_image("43.1", "boot-a", now, now)  # the first look again
    assert store.system_image_changes() == []
    store.close()


def test_migration_v25_adds_the_dashboard_checks_to_an_old_database(tmp_path: Path) -> None:
    """A format-24 database gets the tables, and its incidents and mutes stay."""
    from monaitoring.store import _split

    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in range(24):
        for statement in _split(MIGRATIONS[step]):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=24")
    conn.execute("INSERT INTO mutes(key, until, by) VALUES ('probe:x', '2030-01-01', 'me')")
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 25
    assert store.list_dashboard_checks() == []
    assert store.key_muted("probe:x", T0)
