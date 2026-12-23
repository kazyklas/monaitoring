import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring.config import NotifyRules
from monaitoring.engine import Engine
from monaitoring.models import IncidentState, Signal, SignalStatus
from monaitoring.store import MIGRATIONS, Store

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
    with pytest.raises(RuntimeError, match="newer"):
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

    deleted = store.prune(now, probe_days=7, probe_hourly_days=90, incident_days=365)
    assert deleted["probe_results"] == 4
    raw = store._all("SELECT * FROM probe_results")
    assert len(raw) == 1  # the recent one stays at full resolution
    [hour] = store._all("SELECT * FROM probe_hourly")
    assert (hour["n"], hour["ok_n"], hour["max_latency_ms"]) == (4, 3, 40.0)

    store.prune(now + timedelta(days=100), probe_days=7, probe_hourly_days=90, incident_days=365)
    assert store._all("SELECT * FROM probe_hourly") == []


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
    with pytest.raises(RuntimeError, match="pre-release"):
        Store(path)


def test_migration_v2_adds_the_incident_mute_column(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    Store(path).close()
    cols = [r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(incidents)")]
    assert "muted_until" in cols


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
