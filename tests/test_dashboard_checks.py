"""Checks that a person adds in the dashboard: the rows, their change log and undo (store)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring.store import Store

T0 = datetime(2027, 1, 2, 9, 0, tzinfo=UTC)


def _entry(name: str, url: str = "https://example.org/") -> dict[str, object]:
    return {"name": name, "url": url}


def test_an_added_check_is_kept_and_its_change_is_noted(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    assert [c.id for c in store.list_dashboard_checks()] == [check.id]
    (change,) = store.list_dashboard_changes()
    assert (change.what, change.old, change.new, change.undone) == (
        "added",
        None,
        _entry("site"),
        False,
    )


def test_a_taken_name_is_refused_by_the_database(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    with pytest.raises(sqlite3.IntegrityError):
        store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)


def test_a_change_keeps_the_old_value_and_a_removal_keeps_the_last_one(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    new = _entry("site", "https://example.org/new")
    store.change_dashboard_check(check.id, "site", new, "admin", T0 + timedelta(minutes=1))
    assert store.remove_dashboard_check(check.id, "admin", T0 + timedelta(minutes=2))
    assert store.list_dashboard_checks() == []
    removed, changed, *_ = store.list_dashboard_changes()  # newest first
    assert (changed.what, changed.old, changed.new) == ("changed", _entry("site"), new)
    assert (removed.what, removed.old, removed.new) == ("removed", new, None)


def test_undo_takes_back_the_newest_change_only(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    store.change_dashboard_check(
        check.id, "site", _entry("site", "https://example.org/x"), "admin", T0
    )
    store.undo_dashboard_change("admin", T0)
    (kept,) = store.list_dashboard_checks()
    assert kept.entry == _entry("site")
    with pytest.raises(ValueError, match="undone already"):
        store.undo_dashboard_change("admin", T0)


def test_undo_of_an_added_check_removes_it_and_of_a_removed_one_brings_it_back(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("dns", "example.org", {"name": "example.org"}, "a", T0)
    store.undo_dashboard_change("a", T0)
    assert store.list_dashboard_checks() == []
    again = store.add_dashboard_check("dns", "example.org", {"name": "example.org"}, "a", T0)
    store.remove_dashboard_check(again.id, "a", T0)
    store.undo_dashboard_change("a", T0)
    (back,) = store.list_dashboard_checks()
    assert (back.kind, back.name) == ("dns", "example.org")
    assert check.id != back.id


def test_undo_is_refused_when_the_entry_changed_outside_the_log(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    store.change_dashboard_check(check.id, "site", _entry("site", "https://a.test/"), "a", T0)
    with store._tx() as c:  # a change that was not noted
        c.execute("UPDATE dashboard_checks SET entry=? WHERE id=?", ('{"name": "site"}', check.id))
    with pytest.raises(ValueError, match="changed after that change"):
        store.undo_dashboard_change("admin", T0)


def test_the_change_log_keeps_the_newest_200(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    check = store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    for n in range(210):
        store.change_dashboard_check(
            check.id, "site", _entry("site", f"https://{n}.test/"), "a", T0
        )
    changes = store.list_dashboard_changes()
    assert len(changes) == 200
    assert changes[0].new == _entry("site", "https://209.test/")
