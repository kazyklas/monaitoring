"""Checks that a person adds in the dashboard: the rows, their change log and undo (store)."""

from __future__ import annotations

import socket
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring.dashboard_checks import FILE_WINS, FILE_WINS_DNS, SWITCHED_OFF, probe_entry
from monaitoring.models import IncidentState, utcnow
from monaitoring.store import Store

from .conftest import live_server
from .test_clients import config, ok, web_app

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


def test_a_taken_name_is_refused_by_the_database_but_a_dns_name_may_match(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    with pytest.raises(sqlite3.IntegrityError):
        store.add_dashboard_check("probe", "site", _entry("site"), "admin", T0)
    store.add_dashboard_check("dns", "site", {"name": "site"}, "admin", T0)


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


def _closed_port() -> int:
    """A port that nothing listens on now: a connection to it is refused."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_a_website_added_in_the_dashboard_is_checked_at_once(tmp_path: Path) -> None:
    """No website in the file, no restart: the first check is used by the next round."""
    async with web_app(ok) as site, live_server(config(tmp_path)) as live:
        monitor = live.monitor
        entry = probe_entry({"name": "site", "url": site.url})
        monitor.store.add_dashboard_check("probe", "site", entry, "admin", utcnow())
        monitor.checks_changed()
        detector = monitor.probe_detector
        assert detector is not None
        await detector.check()
        assert detector.last_ok == {"site": True}


async def test_a_changed_address_is_used_at_once(tmp_path: Path) -> None:
    async with web_app(ok) as site, live_server(config(tmp_path)) as live:
        monitor = live.monitor
        check = monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": site.url}), "admin", utcnow()
        )
        monitor.checks_changed()
        closed = f"tcp://127.0.0.1:{_closed_port()}"
        new = probe_entry({"name": "site", "url": closed, "failures_to_open": 1})
        monitor.store.change_dashboard_check(check.id, "site", new, "admin", utcnow())
        monitor.checks_changed()
        detector = monitor.probe_detector
        assert detector is not None
        await detector.check()
        assert detector.last_ok == {"site": False}


async def test_a_removed_check_closes_its_open_problem_without_recovered(tmp_path: Path) -> None:
    entry = probe_entry({"name": "port", "url": f"tcp://127.0.0.1:{_closed_port()}"})
    entry["failures_to_open"] = 1
    async with live_server(config(tmp_path)) as live:
        monitor = live.monitor
        check = monitor.store.add_dashboard_check("probe", "port", entry, "admin", utcnow())
        monitor.checks_changed()
        detector = monitor.probe_detector
        assert detector is not None
        for signal in await detector.check():
            await monitor.emit(signal)
        ((incident_id, key, _),) = monitor.store.active_failing_keys("probe:")
        assert key == "probe:port"
        monitor.store.remove_dashboard_check(check.id, "admin", utcnow())
        monitor.checks_changed()
        assert monitor.store.get_incident(incident_id).state is IncidentState.RESOLVED
        assert monitor.store.active_failing_keys("probe:") == []
        assert monitor.config.probes == []


async def test_the_config_file_wins_over_a_check_with_the_same_name(tmp_path: Path) -> None:
    cfg = config(tmp_path, probes=[{"name": "site", "url": "https://file.test/"}])
    cfg.detectors.dns.names = ["ntfy.test"]
    async with live_server(cfg) as live:
        monitor = live.monitor
        site = monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": "https://dash.test/"}), "a", T0
        )
        name = monitor.store.add_dashboard_check("dns", "ntfy.test", {"name": "ntfy.test"}, "a", T0)
        monitor.checks.load()  # what a start does with the rows
        assert [str(p.url) for p in monitor.config.probes] == ["https://file.test/"]
        assert monitor.config.detectors.dns.names == ["ntfy.test"]
        assert monitor.checks.reason(site.id) == FILE_WINS
        assert monitor.checks.reason(name.id) == FILE_WINS_DNS


async def test_with_editing_off_the_dashboard_checks_are_not_used(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    cfg.server.edit_in_dashboard = False
    async with live_server(cfg) as live:
        monitor = live.monitor
        row = monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": "https://dash.test/"}), "a", T0
        )
        monitor.checks.load()
        assert monitor.config.probes == []
        assert monitor.checks.reason(row.id) == SWITCHED_OFF


async def test_a_damaged_row_does_not_stop_the_start(tmp_path: Path) -> None:
    """The row is not valid JSON: the monitor starts, uses none of the dashboard checks and
    says so in the log."""
    cfg = config(tmp_path)
    async with live_server(cfg) as live:
        monitor = live.monitor
        monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": "https://dash.test/"}), "a", T0
        )
        with monitor.store._tx() as c:
            c.execute("UPDATE dashboard_checks SET entry='{not json'")
        monitor.checks.load()
        assert monitor.config.probes == []
