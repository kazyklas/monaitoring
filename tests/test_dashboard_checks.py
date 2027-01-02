"""Checks that a person adds in the dashboard: the rows, their change log and undo (store)."""

from __future__ import annotations

import socket
import sqlite3
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI

from monaitoring.app import create_app
from monaitoring.config import parse_config_text
from monaitoring.dashboard_checks import (
    FILE_WINS,
    FILE_WINS_DNS,
    MAX_CHECKS,
    SWITCHED_OFF,
    complete_address,
    probe_entry,
)
from monaitoring.models import IncidentState, utcnow
from monaitoring.store import Store

from .conftest import live_server
from .test_api import admin, client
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
        monitor.dashboard_checks_changed()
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
        monitor.dashboard_checks_changed()
        closed = f"tcp://127.0.0.1:{_closed_port()}"
        new = probe_entry({"name": "site", "url": closed, "failures_to_open": 1})
        monitor.store.change_dashboard_check(check.id, "site", new, "admin", utcnow())
        monitor.dashboard_checks_changed()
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
        monitor.dashboard_checks_changed()
        detector = monitor.probe_detector
        assert detector is not None
        for signal in await detector.check():
            await monitor.emit(signal)
        ((incident_id, key, _),) = monitor.store.active_failing_keys("probe:")
        assert key == "probe:port"
        monitor.store.remove_dashboard_check(check.id, "admin", utcnow())
        monitor.dashboard_checks_changed()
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
        monitor.dashboard_checks.load()  # what a start does with the rows
        assert [str(p.url) for p in monitor.config.probes] == ["https://file.test/"]
        assert monitor.config.detectors.dns.names == ["ntfy.test"]
        assert monitor.dashboard_checks.reason(site.id) == FILE_WINS
        assert monitor.dashboard_checks.reason(name.id) == FILE_WINS_DNS


async def test_with_editing_off_the_dashboard_checks_are_not_used(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    cfg.server.edit_in_dashboard = False
    async with live_server(cfg) as live:
        monitor = live.monitor
        row = monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": "https://dash.test/"}), "a", T0
        )
        monitor.dashboard_checks.load()
        assert monitor.config.probes == []
        assert monitor.dashboard_checks.reason(row.id) == SWITCHED_OFF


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
        monitor.dashboard_checks.load()
        assert monitor.config.probes == []


@pytest.fixture
async def api(tmp_path: Path) -> AsyncIterator[FastAPI]:
    cfg = config(tmp_path)
    cfg.server.allowed_hosts = ["test"]
    application = create_app(cfg, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application):
        yield application


async def test_the_api_adds_a_website_that_is_checked_at_once(api: FastAPI, tmp_path: Path) -> None:
    async with web_app(ok) as site, client(api) as c:
        sent = await c.post(
            "/api/checks", json={"name": "site", "url": site.url}, headers=admin(api)
        )
        assert sent.status_code == 201, sent.text
        listing = (await c.get("/api/checks")).json()
        assert [(x["name"], x["used"]) for x in listing["checks"]] == [("site", True)]
        detector = api.state.monitor.probe_detector
        await detector.check()
        assert detector.last_ok == {"site": True}


async def test_a_change_needs_the_admin_key(api: FastAPI) -> None:
    async with client(api) as c:
        sent = await c.post("/api/checks", json={"name": "s", "url": "https://x.test/"})
        assert sent.status_code == 401
        sent = await c.post(
            "/api/checks",
            json={"name": "s", "url": "https://x.test/"},
            headers={"Authorization": "Bearer no"},
        )
        assert sent.status_code == 401


async def test_a_wrong_value_is_refused_in_words_and_a_secret_is_never_echoed(api: FastAPI) -> None:
    async with client(api) as c:
        with_password = {"name": "s", "url": "https://user:hunter2-pass@x.test/"}
        sent = await c.post("/api/checks", json=with_password, headers=admin(api))
        assert sent.status_code == 400
        assert "password" in sent.json()["detail"]
        assert "hunter2" not in sent.text
        headers = {"name": "s", "url": "https://x.test/", "headers": {"Authorization": "x"}}
        sent = await c.post("/api/checks", json=headers, headers=admin(api))
        assert sent.status_code == 400
        assert "config file" in sent.json()["detail"]


async def test_a_name_that_the_file_has_is_refused(tmp_path: Path) -> None:
    cfg = config(tmp_path, probes=[{"name": "site", "url": "https://file.test/"}])
    cfg.server.allowed_hosts = ["test"]
    application = create_app(cfg, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application), client(application) as c:
        sent = await c.post(
            "/api/checks",
            json={"name": "site", "url": "https://dash.test/"},
            headers=admin(application),
        )
        assert sent.status_code == 409
        assert sent.json()["detail"] == FILE_WINS


async def test_undo_takes_back_the_last_change_only(api: FastAPI) -> None:
    async with client(api) as c:
        made = await c.post(
            "/api/checks", json={"name": "s", "url": "https://a.test/"}, headers=admin(api)
        )
        check_id = made.json()["id"]
        changed = {"name": "s", "url": "https://b.test/"}
        assert (
            await c.put(f"/api/checks/{check_id}", json=changed, headers=admin(api))
        ).status_code == 200
        assert [str(p.url) for p in api.state.monitor.config.probes] == ["https://b.test/"]
        assert (await c.post("/api/checks/undo", headers=admin(api))).status_code == 200
        assert [str(p.url) for p in api.state.monitor.config.probes] == ["https://a.test/"]
        again = await c.post("/api/checks/undo", headers=admin(api))
        assert again.status_code == 409
        assert "undone already" in again.json()["detail"]


async def test_with_editing_off_the_api_answers_403(tmp_path: Path) -> None:
    cfg = config(tmp_path)
    cfg.server.allowed_hosts = ["test"]
    cfg.server.edit_in_dashboard = False
    application = create_app(cfg, start_background=False, store=Store(":memory:"))
    async with application.router.lifespan_context(application), client(application) as c:
        sent = await c.post(
            "/api/checks", json={"name": "s", "url": "https://a.test/"}, headers=admin(application)
        )
        assert sent.status_code == 403
        assert "server.edit_in_dashboard" in sent.json()["detail"]


async def test_the_yaml_of_the_checks_is_valid_config(api: FastAPI) -> None:
    async with client(api) as c:
        await c.post(
            "/api/checks", json={"name": "site", "url": "https://a.test/"}, headers=admin(api)
        )
        await c.post("/api/checks", json={"kind": "dns", "name": "ntfy.test"}, headers=admin(api))
        text = (await c.get("/api/checks/yaml", headers=admin(api))).text
    loaded = parse_config_text(text)
    assert [str(p.url) for p in loaded.probes] == ["https://a.test/"]
    assert loaded.detectors.dns.names == ["ntfy.test"]


async def test_a_dns_name_is_one_name_by_the_rules_of_the_config(api: FastAPI) -> None:
    async with client(api) as c:
        sent = await c.post(
            "/api/checks", json={"kind": "dns", "name": "two names.test"}, headers=admin(api)
        )
        assert sent.status_code == 400
        sent = await c.post(
            "/api/checks", json={"kind": "dns", "name": "ntfy.test"}, headers=admin(api)
        )
        assert sent.status_code == 201
        assert api.state.monitor.config.detectors.dns.names == ["ntfy.test"]


async def test_the_test_answers_the_reason_and_writes_no_history(api: FastAPI) -> None:
    closed = f"tcp://127.0.0.1:{_closed_port()}"
    async with client(api) as c:
        answer = (
            await c.post(
                "/api/checks/test", json={"name": "port", "url": closed}, headers=admin(api)
            )
        ).json()
        assert answer["works"] is False
        assert answer["reason"]
        assert api.state.monitor.store.probe_history("port", limit=5) == []
        assert api.state.monitor.store.list_dashboard_checks() == []


async def test_the_test_is_one_at_a_time_and_ten_a_minute(api: FastAPI) -> None:
    closed = f"tcp://127.0.0.1:{_closed_port()}"
    async with client(api) as c:
        answers = [
            await c.post("/api/checks/test", json={"name": "p", "url": closed}, headers=admin(api))
            for _ in range(11)
        ]
    assert [a.status_code for a in answers[:10]] == [200] * 10
    assert answers[10].status_code == 429


async def test_a_full_list_of_checks_refuses_one_more(api: FastAPI) -> None:
    store = api.state.monitor.store
    for n in range(MAX_CHECKS):
        store.add_dashboard_check("dns", f"n{n}.test", {"name": f"n{n}.test"}, "a", T0)
    async with client(api) as c:
        sent = await c.post(
            "/api/checks", json={"kind": "dns", "name": "last.test"}, headers=admin(api)
        )
    assert sent.status_code == 409
    assert "Remove one first" in sent.json()["detail"]


TOKEN_URL = "https://example.org/hook?token=open-sesame"


async def test_without_a_login_the_addresses_and_changes_are_not_listed(api: FastAPI) -> None:
    """Reading is open when no login is set, so nothing that shows an address, a value or a
    change may answer to an anonymous visitor: not the list, not the YAML, not the settings,
    not the services."""
    async with client(api) as c:
        await c.post("/api/checks", json={"name": "hook", "url": TOKEN_URL}, headers=admin(api))
        await c.post("/api/checks", json={"name": "gone", "url": TOKEN_URL}, headers=admin(api))
        listed = (await c.get("/api/checks", headers=admin(api))).json()["checks"]
        gone_id = next(x["id"] for x in listed if x["name"] == "gone")
        assert (await c.delete(f"/api/checks/{gone_id}", headers=admin(api))).status_code == 204
        assert "open-sesame" in (await c.get("/api/checks/yaml", headers=admin(api))).text
        answers = [
            (await c.get("/api/checks")).text,
            (await c.get("/api/checks/yaml")).text,
            (await c.get("/api/settings")).text,
            (await c.get("/api/services")).text,
            (await c.get("/api/overview")).text,
        ]
        for text in answers:
            assert "open-sesame" not in text
            assert "expect_text" not in text
        listed = (await c.get("/api/checks")).json()
        assert listed["limited"] is True
        assert set(listed["checks"][0]) == {"kind", "name", "from", "used", "why"}
        assert "changes" not in listed
        assert (await c.get("/api/checks/yaml")).status_code == 401
        assert (await c.post("/api/checks/undo")).status_code == 401
        # The link on the overview stays: most people at home never log in to read.
        shown = {s["name"]: s["url"] for s in (await c.get("/api/services")).json()}
        assert shown["hook"] == TOKEN_URL.partition("?")[0]


async def test_the_dashboard_checks_come_before_the_ones_from_the_file(api: FastAPI) -> None:
    async with client(api) as c:
        await c.post(
            "/api/checks", json={"name": "mine", "url": "https://x.test/"}, headers=admin(api)
        )
        listed = (await c.get("/api/checks", headers=admin(api))).json()["checks"]
        assert [x["from"] for x in listed] == ["dashboard"]


async def test_a_name_is_trimmed_and_a_name_with_a_line_break_is_refused(api: FastAPI) -> None:
    async with client(api) as c:
        sent = await c.post(
            "/api/checks", json={"name": "  site  ", "url": "https://x.test/"}, headers=admin(api)
        )
        assert sent.status_code == 201
        assert sent.json()["name"] == "site"
        sent = await c.post(
            "/api/checks", json={"name": "x\ny\x1b", "url": "https://x.test/"}, headers=admin(api)
        )
        assert sent.status_code == 400
        assert sent.json()["field"] == "name"


def test_an_address_without_a_scheme_gets_https_or_http() -> None:
    assert complete_address("example.org") == "https://example.org"
    assert complete_address("192.168.0.10:8080") == "http://192.168.0.10:8080"
    assert complete_address("example.org:443") == "https://example.org:443"
    assert complete_address("tcp://127.0.0.1:22") == "tcp://127.0.0.1:22"


async def test_the_api_stores_the_completed_address(api: FastAPI) -> None:
    async with client(api) as c:
        sent = await c.post(
            "/api/checks", json={"name": "box", "url": "192.168.0.10:8080"}, headers=admin(api)
        )
        assert sent.status_code == 201
        assert sent.json()["entry"]["url"] == "http://192.168.0.10:8080/"


async def test_a_wrong_number_is_refused_under_its_field_in_plain_words(api: FastAPI) -> None:
    async with client(api) as c:
        sent = await c.post(
            "/api/checks",
            json={"name": "s", "url": "https://x.test/", "timeout_s": "abc"},
            headers=admin(api),
        )
        assert sent.status_code == 400
        assert sent.json()["field"] == "timeout_s"
        assert "Write a number" in sent.json()["detail"]
        assert "pydantic" not in sent.json()["detail"]


def test_every_refusal_sentence_starts_with_a_capital() -> None:
    for text in (FILE_WINS, FILE_WINS_DNS, SWITCHED_OFF):
        assert text[0].isupper()


async def test_a_change_of_address_ends_the_open_problem_as_not_watched(tmp_path: Path) -> None:
    """The old address is not watched any more: the problem closes with that reason, not
    with "Recovered", and the new address is judged from its first check."""
    first = f"tcp://127.0.0.1:{_closed_port()}"
    entry = probe_entry({"name": "port", "url": first, "failures_to_open": 1})
    async with live_server(config(tmp_path)) as live:
        monitor = live.monitor
        check = monitor.store.add_dashboard_check("probe", "port", entry, "admin", utcnow())
        monitor.dashboard_checks_changed()
        detector = monitor.probe_detector
        assert detector is not None
        for signal in await detector.check():
            await monitor.emit(signal)
        ((incident_id, _, _),) = monitor.store.active_failing_keys("probe:")
        new = probe_entry({"name": "port", "url": f"tcp://127.0.0.1:{_closed_port()}"})
        monitor.store.change_dashboard_check(check.id, "port", new, "admin", utcnow())
        monitor.dashboard_checks_changed()
        incident = monitor.store.get_incident(incident_id)
        assert incident.state is IncidentState.RESOLVED
        assert incident.recovered_at is None
        assert "port" not in detector.last_ok  # judged again from its next check


async def test_a_change_starts_the_discovery_in_the_background(tmp_path: Path) -> None:
    """The answer does not wait for the proxies: the refresh runs as its own task."""
    async with live_server(config(tmp_path)) as live:
        monitor = live.monitor
        called: list[bool] = []

        async def fake_refresh() -> None:
            called.append(True)

        monitor.refresh_discovery = fake_refresh  # type: ignore[method-assign]
        monitor.store.add_dashboard_check(
            "probe", "site", probe_entry({"name": "site", "url": "https://x.test/"}), "a", utcnow()
        )
        monitor.dashboard_checks_changed()
        assert monitor._discovery_again is not None
        await monitor._discovery_again
        assert called == [True]
