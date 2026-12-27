"""The pause that a person starts (issue #125): everything is recorded, nothing is sent,
and it ends by itself with one summary."""

import asyncio
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import cli
from monaitoring.config import Config, NotifyRules, PlannedPause, SettleConfig, parse_config_text
from monaitoring.config_errors import ConfigError
from monaitoring.engine import Engine, EventKind
from monaitoring.models import (
    ACCOUNT_SOURCE,
    LOGIN_SOURCE,
    POWER_MARKER,
    Severity,
    UserState,
    utcnow,
)
from monaitoring.notifiers import render
from monaitoring.settle import Settle, describe, window
from monaitoring.store import Store

from .conftest import live_server, raw_client
from .test_settle import OK, at, clock, pushes, report, sig, zone

__all__ = ["zone"]  # the fixture


def paused_engine(store: Store, minutes: int = 60) -> tuple[Engine, Settle]:
    # `enabled=False`: the pause does not need the quiet time after a boot.
    settle = Settle(SettleConfig(enabled=False), store, [])
    settle.pause(at(0), minutes, "new disk")
    return Engine(store, NotifyRules(), settle=settle), settle


def test_what_starts_and_ends_in_a_pause_is_never_told() -> None:
    engine, _ = paused_engine(Store(":memory:"))
    [opened] = engine.process(sig("web", 60))
    assert not opened.notify and opened.quiet  # no message, no AI
    info = engine.process(sig("noise", 61, severity=Severity.INFO))
    assert pushes(info) == []
    engine.process(sig("web", 120, OK))
    engine.process(sig("noise", 121, OK))
    for t in (300, 600, 3601, 7200):
        assert pushes(engine.sweep(at(t))) == []


def test_what_is_still_broken_at_the_end_is_one_message() -> None:
    store = Store(":memory:")
    engine, settle = paused_engine(store)
    engine.process(sig("web", 60))
    engine.process(sig("db", 61))
    assert engine.sweep(at(3599)) == []
    [summary] = engine.sweep(at(3600))
    assert summary.kind is EventKind.BASELINE and summary.notify
    title, body, _ = render(summary)
    assert title == "The pause is over: 2 problems are still open"
    assert "web" in body and "db" in body
    assert engine.sweep(at(3615)) == []
    cause = store.list_incidents()[0].host_event
    assert cause is not None
    text = describe(cause, at=at(180))
    assert text.startswith("opened 3 min after monaitoring was paused at ")
    assert text.endswith(" (new disk)")


def test_ending_by_hand_names_what_got_worse_and_recovered_is_still_said() -> None:
    store = Store(":memory:")
    settle = Settle(SettleConfig(), store, [])
    engine = Engine(store, NotifyRules(), settle=settle)
    engine.process(sig("before", -200, severity=Severity.MINOR))
    engine.process(sig("fixed", -200))
    settle.pause(at(0), 60, "")
    assert pushes(engine.process(sig("before", 10))) == []  # worse now
    engine.process(sig("fixed", 20, OK))
    assert pushes(engine.sweep(at(400))) == [EventKind.RECOVERED]
    assert settle.resume(at(500))
    [summary] = engine.sweep(at(501))
    assert summary.subjects == ("before",)


def test_a_restart_in_the_pause_forgets_nothing_and_waits_for_the_checks(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    settle = Settle(SettleConfig(), store, [])
    engine = Engine(store, NotifyRules(), settle=settle)
    engine.process(sig("again", -600))
    engine.process(sig("again", -500, OK))
    engine.sweep(at(-100))  # told: recovered
    settle.pause(at(0), 60, "")
    engine.process(sig("again", 10))  # down again, held
    engine.process(sig("fresh", 20))
    store.close()

    store = Store(tmp_path / "m.db")
    settle = Settle(SettleConfig(), store, [])
    engine = Engine(store, NotifyRules(), settle=settle)
    # The computer was off when the pause ended: the checks run first.
    settle.poll(at(5000))
    assert engine.sweep(at(5000)) == []
    settle.poll(at(5030))
    engine.process(sig("fresh", 5040, OK))
    for t in range(5060, 5150, 30):
        settle.poll(at(t))
    [summary] = engine.sweep(at(5150))
    assert summary.subjects == ("again",)


def test_a_critical_problem_is_sent_once_the_pause_is_4_hours_old() -> None:
    store = Store(":memory:")
    engine, settle = paused_engine(store, minutes=600)
    engine.process(sig("early", 60, severity=Severity.CRITICAL))
    engine.process(sig("major", 61))
    assert pushes(engine.sweep(at(4 * 3600 - 1))) == []
    [overdue] = engine.sweep(at(4 * 3600))
    assert overdue.notify and overdue.incident.affected == ["early"]
    pause = settle.paused(at(4 * 3600))
    assert pause is not None and pause.until is not None
    line = f"Sent although monaitoring is paused until {pause.until.astimezone():%H:%M}."
    assert line in render(overdue)[1]
    [new] = engine.process(sig("late", 4 * 3600 + 5, severity=Severity.CRITICAL))
    assert new.notify and line in render(new)[1]
    assert pushes(engine.sweep(at(4 * 3600 + 30))) == []  # once


def test_a_second_pause_replaces_the_first_and_keeps_its_start() -> None:
    store = Store(":memory:")
    settle = Settle(SettleConfig(), store, [])
    first = settle.pause(at(0), 60, "a")
    second = settle.pause(at(1800), 30, "b")
    assert (second.id, second.ts, second.detail) == (first.id, at(0), "b")
    assert second.until == at(3600)
    assert len(store.host_events()) == 1
    # Clearing out old history never takes a running pause.
    store.prune(at(3000), probe_days=1, probe_hourly_days=1, incident_days=0)
    assert settle.paused(at(3000)) is not None


def test_a_pause_from_a_clock_that_was_ahead_does_not_begin_again() -> None:
    store = Store(":memory:")
    engine, settle = paused_engine(store)
    engine.process(sig("web", 60))
    yesterday = -30 * 3600  # the clock is set right
    told = []
    for t in range(yesterday, yesterday + 300, 15):
        settle.poll(at(t))
        told += pushes(engine.sweep(at(t)))
    assert told == [EventKind.BASELINE]
    assert settle.paused(at(600)) is None


def config(tmp_path: Path) -> Config:
    return Config.model_validate({"server": {"state_dir": str(tmp_path)}})


async def test_only_an_admin_pauses_and_the_minutes_are_limited(tmp_path: Path) -> None:
    async with live_server(config(tmp_path)) as live, raw_client(base_url=live.url) as client:
        assert (await client.post("/api/pause", json={})).status_code == 401
        assert (await client.delete("/api/pause")).status_code == 401
        client.headers["Authorization"] = f"Bearer {live.token('admin-token')}"
        for minutes in (0, 1441):
            answer = await client.post("/api/pause", json={"minutes": minutes})
            assert answer.status_code == 422
        answer = await client.post("/api/pause", json={"reason": "a\n<b> password=" + "t" * 20})
        assert answer.status_code == 200
        cause = answer.json()["cause"]
        assert cause["kind"] == "pause"
        assert "\n" not in cause["detail"] and "<" not in cause["detail"]
        assert "t" * 20 not in cause["detail"]
        length = datetime.fromisoformat(cause["until"]) - datetime.fromisoformat(cause["ts"])
        assert length == timedelta(minutes=60)
        assert (await client.get("/api/settle")).json()["active"]
        assert not (await client.delete("/api/pause")).json()["active"]
        assert (await client.delete("/api/pause")).status_code == 404


async def run_cli(*args: str) -> int:
    def run() -> int:
        with pytest.raises(SystemExit) as stop:
            cli.main(list(args))
        return int(stop.value.code or 0)

    return await asyncio.to_thread(run)


async def test_pause_and_resume_on_the_command_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    async with live_server(config(tmp_path)) as live:
        where: list[Any] = ["--url", live.url, "--token-file", str(tmp_path / "admin-token")]
        assert await run_cli("pause", "30", "--reason", "upgrade " * 50, *where) == 0
        assert "paused until" in capsys.readouterr().out
        assert live.monitor.settle.paused(utcnow()) is not None
        assert await run_cli("resume", *where) == 0
        assert live.monitor.settle.paused(utcnow()) is None

        wrong = tmp_path / "wrong"
        wrong.write_text("t" * 40)
        wrong.chmod(0o600)
        assert await run_cli("pause", "--url", live.url, "--token-file", str(wrong)) == 1
        capsys.readouterr()

        def closed(path: Path) -> str:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(cli, "read_secret_file", closed)
        assert await run_cli("pause", *where) == 1
        assert "Permission denied; run it as root" in capsys.readouterr().err


async def test_the_admin_token_does_not_follow_a_redirect(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    asked: list[bytes] = []

    async def answer(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        asked.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(answer, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    key = tmp_path / "key"
    key.write_text("t" * 40)
    key.chmod(0o600)
    assert await run_cli("pause", "--url", url, "--token-file", str(key)) == 1
    server.close()
    assert len(asked) == 1
    assert "points to another address" in capsys.readouterr().err


async def test_a_pause_holds_reminders_and_says_so_in_the_daily_summary(tmp_path: Path) -> None:
    async with live_server(config(tmp_path)) as live:
        monitor = live.monitor
        now = utcnow()
        [opened] = monitor.engine.process(sig("web", 0).model_copy(update={"ts": now}))
        assert opened.incident.user_state is UserState.DOWN
        monitor.settle.pause(now, 1440, "")
        asked: list[str] = []
        monitor.outbox.remind = lambda t: asked.append("remind")  # type: ignore[method-assign]
        monitor.outbox.tell_unheard = lambda t: asked.append("list")  # type: ignore[method-assign]
        monitor._lists_from = 0
        monitor.tell_new_notifiers(now + timedelta(hours=13))
        assert asked == []
        digest = monitor.store.list_digests
        monitor.send_digest(now)
        assert "monaitoring is paused until" in digest()[0]["body"]


# -- planned pauses (notify_rules.pauses) ----------------------------------------------------


def planned(store: Store, *entries: dict[str, Any]) -> tuple[Engine, Settle]:
    """A new start of monaitoring over `store`; 27 December 2026 is a Sunday."""
    pauses = [PlannedPause.model_validate(e) for e in entries]
    settle = Settle(SettleConfig(enabled=False), store, [], pauses=pauses)
    return Engine(store, NotifyRules(), settle=settle), settle


def look(engine: Engine, settle: Settle, now: datetime) -> list[EventKind]:
    """One sweep of the program."""
    settle.poll(now)
    return pushes(engine.sweep(now))


BACKUP = {"time": "03:00-04:30", "days": "Sunday", "reason": "weekly backup"}


def test_a_planned_pause_begins_and_ends_by_itself_with_one_summary(
    zone: pytest.MonkeyPatch,
) -> None:
    engine, settle = planned(Store(":memory:"), BACKUP)
    assert settle.poll(clock(2, 59, day=27)) == [] and settle.paused(clock(2, 59, day=27)) is None
    [pause] = settle.poll(clock(3, 0, day=27))
    assert (pause.detail, pause.until) == ("weekly backup", clock(4, 30, day=27))
    [opened] = engine.process(report("web", clock(3, 1, day=27)))
    assert not opened.notify and opened.quiet
    for minute in (27, 28, 29):
        assert look(engine, settle, clock(4, minute, day=27)) == []
    assert look(engine, settle, clock(4, 30, day=27)) == [EventKind.BASELINE]
    assert look(engine, settle, clock(4, 31, day=27)) == []
    assert settle.poll(clock(3, 0, day=28)) == []  # a Monday


def test_a_planned_pause_that_was_ended_by_hand_stays_ended(
    zone: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    store = Store(tmp_path / "m.db")
    engine, settle = planned(store, BACKUP)
    look(engine, settle, clock(3, 40, day=27))  # started in the middle: the rest of it
    pause = settle.paused(clock(3, 40, day=27))
    assert pause is not None and pause.until == clock(4, 30, day=27)
    assert settle.resume(clock(3, 50, day=27))
    store.close()
    engine, settle = planned(Store(tmp_path / "m.db"), BACKUP)
    look(engine, settle, clock(3, 51, day=27))
    assert settle.paused(clock(3, 51, day=27)) is None
    look(engine, settle, clock(3, 0, day=3).replace(year=2027, month=1))
    assert settle.paused(clock(3, 0, day=3).replace(year=2027, month=1)) is not None


def test_a_window_over_midnight_belongs_to_the_day_it_begins(zone: pytest.MonkeyPatch) -> None:
    def saturday(now: datetime) -> tuple[datetime, datetime] | None:
        return window("23:00-01:00", now, ["sat"])

    night = (clock(23, day=26), clock(1, day=27))
    assert saturday(clock(23, day=26)) == night
    assert saturday(clock(0, 59, day=27)) == night
    assert saturday(clock(1, day=27)) is None
    assert saturday(clock(23, 30, day=27)) is None  # Sunday evening
    assert saturday(clock(0, 30, day=26)) is None  # the night before


@pytest.mark.parametrize(
    ("times", "start", "end"),
    [
        # 29 March 2026, the clocks go from 02:00 to 03:00 (01:00 UTC)
        ("02:00-03:00", (3, 29, 1, 0), (3, 29, 2, 0)),
        ("02:30-03:00", (3, 29, 1, 30), (3, 29, 2, 0)),
        # 25 October 2026, 02:00-03:00 comes twice: the first one counts
        ("02:15-02:45", (10, 25, 0, 15), (10, 25, 0, 45)),
    ],
)
def test_a_window_at_a_change_of_the_clock_is_neither_lost_nor_a_day_long(
    zone: pytest.MonkeyPatch,
    times: str,
    start: tuple[int, int, int, int],
    end: tuple[int, int, int, int],
) -> None:
    zone.setenv("TZ", "Europe/Prague")
    time.tzset()
    since, until = (datetime(2026, *x, tzinfo=UTC) for x in (start, end))
    assert window(times, since) == (since, until)
    assert window(times, until) is None
    assert window(times, since - timedelta(seconds=1)) is None
    # Quiet hours as well: 02:30-03:00 lasted until the next night.
    settle = Settle(SettleConfig(), Store(":memory:"), [], quiet_hours=times)
    assert settle.night(since) == (since, until) and settle.night(until) is None


def test_a_planned_pause_does_not_hold_what_a_backup_never_explains(
    zone: pytest.MonkeyPatch,
) -> None:
    """A power failure, a login, a new user: often nobody is at the computer."""
    engine, settle = planned(Store(":memory:"), BACKUP)
    now = clock(3, 1, day=27)
    settle.poll(now)
    power, login = {"cause_marker": f"{POWER_MARKER}UPS"}, {"source": LOGIN_SOURCE}
    user = {"source": ACCOUNT_SOURCE}
    for subject, extra in (("UPS", power), ("anna", login), ("cora", user)):
        [event] = engine.process(report(subject, now, **extra))
        assert event.notify and "paused until 04:30" in event.more
    settle.pause(now, 30, "new disk")  # now a person is there
    for subject, extra in (("UPS 2", power), ("ben", login), ("dana", user)):
        [event] = engine.process(report(subject, now, **extra))
        assert not event.notify


def test_the_later_end_wins_and_a_person_has_the_last_word(zone: pytest.MonkeyPatch) -> None:
    engine, settle = planned(Store(":memory:"), BACKUP, {"time": "04:30-05:00", "days": "sun"})
    begun = clock(2, 0, day=27)
    first = settle.pause(begun, 90, "new disk")  # by hand until 03:30
    look(engine, settle, clock(3, day=27))
    pause = settle.paused(clock(3, day=27))
    assert pause is not None
    assert (pause.id, pause.ts, pause.detail) == (first.id, begun, "weekly backup")
    assert pause.until == clock(4, 30, day=27)
    # The next window begins as this one ends: still one pause, so the 4 hours go on.
    look(engine, settle, clock(4, 30, day=27))
    pause = settle.paused(clock(4, 30, day=27))
    assert pause is not None and (pause.id, pause.detail) == (first.id, "planned")
    settle.pause(clock(4, 31, day=27), 5, "shorter")
    look(engine, settle, clock(4, 32, day=27))
    look(engine, settle, clock(4, 40, day=27))
    assert settle.paused(clock(4, 40, day=27)) is None

    engine, settle = planned(Store(":memory:"), BACKUP)
    settle.pause(clock(2, day=27), 600, "long")
    look(engine, settle, clock(3, day=27))
    pause = settle.paused(clock(3, day=27))
    assert pause is not None and (pause.detail, pause.until) == ("long", clock(12, day=27))
    assert settle.resume(clock(3, 5, day=27))
    look(engine, settle, clock(3, 6, day=27))
    assert settle.paused(clock(3, 6, day=27)) is None


def test_a_window_seen_by_a_clock_that_was_ahead_still_comes(zone: pytest.MonkeyPatch) -> None:
    engine, settle = planned(Store(":memory:"), BACKUP)
    look(engine, settle, clock(3, 40, day=27))  # the clock is days ahead
    look(engine, settle, clock(12, day=22))  # set right
    assert settle.paused(clock(12, day=22)) is None
    look(engine, settle, clock(3, 10, day=27))
    assert settle.paused(clock(3, 10, day=27)) is not None


async def test_planned_pauses_are_no_news_and_push_nothing_out_of_the_lists(
    tmp_path: Path, zone: pytest.MonkeyPatch
) -> None:
    cfg = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "notify_rules": {"pauses": [BACKUP | {"reason": "a password=" + "t" * 20}]},
        }
    )
    async with live_server(cfg) as live, raw_client(base_url=live.url) as client:
        monitor, store = live.monitor, live.monitor.store
        now = utcnow()
        store.add_host_event("boot", now - timedelta(days=2), "host boot", "boot:x")
        for n in range(105):
            begun = now - timedelta(hours=n / 10 + 1)
            store.planned_pause(begun, begun, begun + timedelta(minutes=1), "planned")
        kinds = [e.kind for e in store.host_events(planned=False)]
        assert kinds == ["boot"]
        client.headers["Authorization"] = f"Bearer {live.token('admin-token')}"
        listed = (await client.get("/api/host-events")).json()
        assert [e["kind"] for e in listed].count("boot") == 1 and len(listed) == 101
        store.planned_pause(now, now, now + timedelta(hours=1), "planned")
        monitor.send_digest(now)
        assert "pause" not in store.list_digests()[0]["body"]
        [words] = (await client.get("/api/settings")).json()["notify_rules"]["pauses"]
        assert words.startswith("Sunday 03:00–04:30 (a password=") and "t" * 20 not in words


def test_wrong_words_in_planned_pauses_are_named() -> None:
    cfg = parse_config_text("notify_rules: {pauses: {time: 3:00-4:30, days: [Sun, monday]}}")
    [pause] = cfg.notify_rules.pauses
    assert (pause.time, pause.days) == ("03:00-04:30", ["mon", "sun"])
    assert pause.words() == "Monday, Sunday 03:00–04:30"
    for wrong, said in [
        ("{time: '3:00-4:30', days: [sunday, weekend]}", "mon, tue, wed, thu, fri, sat or sun"),
        ("{time: '3:00-4:30', days: []}", "mon, tue, wed, thu, fri, sat or sun"),
        ("{time: '3:00-3:00'}", "two different times"),
    ]:
        with pytest.raises(ConfigError, match=said):
            parse_config_text(f"notify_rules: {{pauses: [{wrong}]}}")
