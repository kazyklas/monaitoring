"""A problem that nobody has looked at is said again, rarely (issue #102)."""

import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import digest, notifiers
from monaitoring.config import Config
from monaitoring.config_errors import ConfigError
from monaitoring.models import utcnow
from monaitoring.store import MIGRATIONS, _split

from .test_open_problems import HOOK, NTFY, PAGER, SLACK, World

HOUR, DAY = 3600, 86400
CRITICAL_ONLY = NTFY | {"url": "https://critical.test/topic", "min_severity": "critical"}


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    world = World(tmp_path)
    monkeypatch.setattr(notifiers, "utcnow", lambda: world.t)  # "told at" follows the test
    return world


def reminders(world: World, host: str = "ntfy.test") -> list[dict[str, Any]]:
    return [
        body
        for got, body in world.got
        if got == host and str(body.get("title")).startswith(("Still ", "2 ", "5 "))
    ]


async def after(world: World, start: datetime, host: str = "ntfy.test") -> list[int]:
    """Run ten days and say at which full hour after `start` each reminder came."""
    hours, seen = [], len(reminders(world, host))
    while world.t < start + timedelta(days=10):
        await world.run(seconds=HOUR / 2, step=HOUR / 4)
        if len(reminders(world, host)) > seen:
            seen += 1
            hours.append(int((world.t - start).total_seconds() // HOUR))
    return hours


async def test_a_critical_problem_is_said_again_at_the_set_times_and_no_more(
    world: World,
) -> None:
    world.start(NTFY)
    start = world.t
    await world.signal("nextcloud", severity="critical")
    assert await after(world, start) == [1, 6, 24, 72, 168]
    first = reminders(world)[0]
    assert first["title"] == "Still open for 1 h: nextcloud: it broke"
    assert "Press Acknowledge on the page of the problem" in first["message"]


async def test_major_is_said_after_a_day_and_a_week_and_minor_never(world: World) -> None:
    world.start(NTFY)
    start = world.t
    await world.signal("backup")
    await world.signal("printer", severity="minor")
    assert await after(world, start) == [24, 168]
    assert all("printer" not in m["title"] + m["message"] for m in reminders(world))


async def test_an_acknowledged_problem_gets_one_reminder_after_a_week(world: World) -> None:
    m = world.start(NTFY)
    start = world.t
    await world.signal("nextcloud", severity="critical")
    await world.run()
    m.store.set_ack(1, "me", world.t)
    assert await after(world, start) == [168]
    assert "acknowledged 7 days ago" in reminders(world)[0]["message"]


async def test_no_reminder_when_muted_recovered_or_going_up_and_down(world: World) -> None:
    m = world.start(NTFY, notify_rules={"remind_critical": ["10m"]})
    for subject in ("muted", "gone", "flaps"):
        await world.signal(subject, severity="critical")
    await world.run()
    m.store.mute_incident(1, world.t + timedelta(days=30))
    await world.signal("gone", ok=True)
    for _ in range(2):
        await world.signal("flaps", ok=True, severity="critical")
        await world.run(seconds=60)
        await world.signal("flaps", severity="critical")
    await world.run(seconds=30 * 60, step=60)
    assert m.store.get_incident(3).flapping
    assert reminders(world) == []


async def test_several_problems_are_one_message_and_an_hour_lies_between_two(
    world: World,
) -> None:
    m = world.start(NTFY, HOOK)
    start = world.t
    for n in range(5):
        await world.signal(f"site{n}", severity="critical")
        await world.run(seconds=60)
    await world.run(seconds=20 * 60, step=60)
    await world.signal("late", severity="critical")
    await world.run(seconds=start.timestamp() + 2.5 * HOUR - world.t.timestamp(), step=60)
    first, second = reminders(world)
    assert first["title"] == "5 problems are still open"
    assert "1 h: site0: it broke" in first["message"] or "59 min: site0" in first["message"]
    assert second["title"].startswith("Still open for") and "late" in second["title"]
    events = [body for host, body in world.got if body.get("event") == "reminder"]
    assert [i["id"] for i in events[0]["incident"]["incidents"]] == [1, 2, 3, 4, 5]
    assert "reminder" in [n.kind for n in m.store.notifications_for(3)]


async def test_a_restart_neither_repeats_nor_loses_a_reminder(world: World) -> None:
    world.start(NTFY)
    await world.signal("nextcloud", severity="critical")
    await world.run(seconds=2 * HOUR, step=300)
    assert len(reminders(world)) == 1
    world.start(NTFY)
    await world.run(seconds=3 * HOUR, step=300)
    assert len(reminders(world)) == 1
    await world.run(seconds=2 * HOUR, step=300)
    assert len(reminders(world)) == 2


async def test_what_was_missed_is_one_message_after_the_update(tmp_path: Path) -> None:
    old = sqlite3.connect(tmp_path / "old.db")
    for step in MIGRATIONS[:17]:
        for statement in _split(step):
            old.execute(statement)
    month = (utcnow() - timedelta(days=30)).isoformat()
    old.execute(
        "INSERT INTO incidents(fingerprint, title, severity, state, opened_at, down_since,"
        " user_state, last_signal_at, ack_by) VALUES"
        " ('a','disk: full','critical','open',?1,?1,'down',?1,NULL),"
        " ('b','nas: gone','critical','open',?1,?1,'down',?1,'me')",
        (month,),
    )
    old.execute("PRAGMA user_version=17")
    old.commit()
    old.close()
    world = World(tmp_path, "old.db")
    world.start(NTFY)
    await world.run(seconds=DAY, step=600)
    assert [m["title"] for m in reminders(world)] == ["Still open for 30 days: disk: full"]
    # An old acknowledgement counts from the update on.
    assert world.store.reminding(world.t)[1].ack_at is not None


async def test_each_channel_gets_what_reaches_its_severity_and_on_call_tools_nothing(
    world: World,
) -> None:
    world.start(NTFY, CRITICAL_ONLY, PAGER)
    await world.signal("web", severity="critical")
    await world.signal("backup")
    await world.run(seconds=25 * HOUR, step=600)
    assert any("backup" in m["message"] for m in reminders(world))
    assert all("backup" not in str(m) for m in reminders(world, "critical.test"))
    assert len(reminders(world, "critical.test")) == 3
    assert [action for action, _ in world.pages()] == ["trigger", "trigger"]


async def test_a_waiting_reminder_is_true_when_it_goes_out(world: World) -> None:
    world.start(NTFY)
    await world.signal("web", severity="critical")
    await world.signal("db", severity="critical")
    await world.run()
    world.code["ntfy.test"] = 503
    await world.run(seconds=HOUR, step=300)
    await world.signal("web", ok=True)
    await world.run(seconds=600)
    world.code["ntfy.test"] = 200
    await world.run(seconds=HOUR / 2, step=60)
    titles = world.titles("ntfy.test")
    assert [t for t in titles if t.startswith("Still ")] == ["Still open for 1 h: db: it broke"]
    assert "Recovered: web: it broke" in titles and "2 problems are still open" not in titles


async def test_a_problem_that_got_worse_counts_from_that_message(world: World) -> None:
    world.start(NTFY)
    await world.signal("web")
    await world.run(seconds=20 * HOUR, step=600)
    start = world.t
    await world.signal("web", severity="critical")
    assert (await after(world, start))[0] == 1


async def test_a_new_channel_does_not_hear_a_reminder_on_top_of_its_list(world: World) -> None:
    world.start(NTFY)
    await world.signal("web", severity="critical")
    await world.run()
    world.t += timedelta(minutes=50)
    world.start(NTFY, SLACK)
    await world.run(seconds=15 * 60, step=60)
    assert len(reminders(world)) == 1
    assert [t.split(":")[0] for t in world.titles("slack.test") if "open" in t] == [
        "1 problem is open right now"
    ]
    assert not any("Still" in t for t in world.titles("slack.test"))


def test_the_times_are_put_in_order_and_have_limits() -> None:
    rules = Config.model_validate(
        {"notify_rules": {"remind_critical": ["1d", "1h", "1d"], "remind_major": []}}
    ).notify_rules
    assert (rules.remind_critical, rules.remind_major) == ([HOUR, DAY], [])
    for wrong in (["5m"], ["soon"], [f"{h}h" for h in range(1, 12)]):
        with pytest.raises((ValueError, ConfigError)):
            Config.model_validate({"notify_rules": {"remind_critical": wrong}})


async def test_the_digest_names_first_what_is_open_for_days(world: World) -> None:
    world.start(NTFY)
    await world.signal("web")
    body = digest.build(
        world.store,
        world.t + timedelta(days=3),
        vitals=None,
        certs={},
        cert_warn_days=14,
        disk_warn_percent=90,
    )[1]
    assert body.startswith("Open for more than a day:\n- 3 days: #1 web: it broke\n")
    assert "Still open from before" not in body


async def test_a_waiting_reminder_merged_into_the_next_drops_the_acknowledged(
    world: World,
) -> None:
    m = world.start(NTFY)
    await world.signal("web", severity="critical")
    await world.run(seconds=30 * 60, step=300)
    await world.signal("db", severity="critical")
    await world.run()
    world.code["ntfy.test"] = 503
    await world.run(seconds=35 * 60, step=300)  # the reminder about web waits
    m.store.set_ack(1, "me", world.t)
    # The next one is due before the channel tries the waiting one again.
    m.outbox.remind(world.t + timedelta(hours=1))
    [(_, _, listed)] = m.store.pending_reminders("ntfy")
    assert listed == [2]
