"""Timers that do not start their job any more (issue #89, step 1)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from monaitoring.config import NotifyRules, SystemdDetector
from monaitoring.detectors.timers import HUNG_UNKNOWN_S, STOPPED_S, TimersDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import IncidentState, Severity, utcnow
from monaitoring.notifiers import render
from monaitoring.store import Store
from tests.unit_bus import FakeSystemd, Unit, dbus_units, job, target, timer

HOUR = 3600
DAY = 86400
SECOND = 1_000_000


class World:
    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        units: dict[str, Unit],
        cfg: SystemdDetector | None = None,
    ) -> None:
        self.fake: FakeSystemd
        self.fake, self.source = dbus_units(
            monkeypatch, tmp_path, {"timers.target": target(), **units}
        )
        self.cfg = cfg or SystemdDetector()
        self.store = Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.now = 10_000.0  # the monotonic clock
        self.closed: list[str] = []
        self.restart()

    def restart(self) -> None:
        self.detector = TimersDetector(
            self.source, self.store, self.cfg, self._close, lambda: self.now
        )

    def _close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.closed.append(note)
        self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())

    async def look(self, after: float = 300) -> list[Event]:
        self.now += after
        events = []
        for signal in await self.detector.check():
            events += self.engine.process(signal)
        return events

    async def told(self, after: float = 300) -> list[str]:
        return [e.incident.title for e in await self.look(after) if e.notify]

    async def for_a_while(self, seconds: float) -> list[str]:
        out = []
        for _ in range(int(seconds // 300)):
            out += await self.told()
        return out


def stopped(**how: object) -> Unit:
    return timer("inactive", "dead", **how)  # type: ignore[arg-type]


async def test_a_stopped_timer_is_told_after_one_hour(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"backup.timer": stopped()})
    assert await world.for_a_while(STOPPED_S) == []
    [event] = [e for e in await world.look() if e.notify]
    title, body, _ = render(event)
    assert title == (
        "backup.timer: is switched on but stopped, so it does not start backup.service any more"
    )
    assert "sudo systemctl start backup.timer" in body
    assert event.incident.severity is Severity.MINOR
    assert await world.for_a_while(3 * HOUR) == []


async def test_the_hour_has_no_gap(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    unit = stopped()
    world = World(monkeypatch, tmp_path, {"backup.timer": unit})
    await world.for_a_while(STOPPED_S - 300)
    world.fake.units["backup.timer"] = timer()  # started for a moment
    await world.look()
    world.fake.units["backup.timer"] = unit
    assert await world.for_a_while(STOPPED_S) == []
    assert len(await world.told()) == 1


async def test_a_long_silence_or_a_lost_bus_starts_the_hour_again(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The computer slept, or monaitoring could not look: one look is not an hour."""
    world = World(monkeypatch, tmp_path, {"backup.timer": stopped()})
    await world.look()
    assert await world.told(after=8 * HOUR) == []
    await world.for_a_while(STOPPED_S - 600)
    world.fake.lost = True
    assert await world.look() == []
    world.fake.lost = False
    world.source._retry_at = 0
    assert await world.for_a_while(STOPPED_S) == []
    assert len(await world.told()) == 1


@pytest.mark.parametrize(
    "unit",
    [
        stopped(condition=(False, 123)),  # ua-timer, snapd.snap-repair, fstrim in a container
        stopped(wanted_by=()),  # disabled: a decision of a person
        stopped(wanted_by=("sleeping.target",)),  # its target is not active
        stopped(wanted_by=("multi-user.service",)),
        stopped(transient=True),  # systemd-run --on-...
        stopped(load="masked"),
    ],
    ids=["condition", "disabled", "inactive target", "no target", "transient", "masked"],
)
async def test_these_stopped_timers_are_fine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, unit: Unit
) -> None:
    world = World(monkeypatch, tmp_path, {"backup.timer": unit})
    assert await world.for_a_while(3 * HOUR) == []


async def test_a_timer_that_ends_after_its_last_run_is_fine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """`RemainAfterElapse=no`: systemd itself stops it, and nobody has to start it."""
    unit = stopped(last=5)
    unit.props["Timer"]["RemainAfterElapse"] = False
    world = World(monkeypatch, tmp_path, {"once.timer": unit})
    assert await world.for_a_while(3 * HOUR) == []


async def test_a_condition_that_was_never_tried_is_not_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"backup.timer": stopped(condition=(False, 0))})
    assert len(await world.for_a_while(2 * HOUR)) == 1


async def test_another_active_target_counts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = {"multi-user.target": target(), "b.timer": stopped(wanted_by=("multi-user.target",))}
    world = World(monkeypatch, tmp_path, units)
    assert len(await world.for_a_while(2 * HOUR)) == 1


async def test_ignored_timers_are_not_read(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    cfg = SystemdDetector(ignore_units=["backup.*"])
    world = World(monkeypatch, tmp_path, {"backup.timer": stopped()}, cfg)
    assert await world.for_a_while(2 * HOUR) == []
    assert world.fake.asked("GetAll") == 0


async def _opened(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> World:
    world = World(monkeypatch, tmp_path, {"backup.timer": stopped()})
    assert len(await world.for_a_while(2 * HOUR)) == 1
    return world


async def test_a_started_timer_recovers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    world = await _opened(monkeypatch, tmp_path)
    world.fake.units["backup.timer"] = timer()
    assert [e.kind for e in await world.look()] == [EventKind.RECOVERED]


@pytest.mark.parametrize("gone", ["disabled", "removed", "ignored"])
async def test_a_timer_that_was_switched_off_ends_without_recovered(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, gone: str
) -> None:
    world = await _opened(monkeypatch, tmp_path)
    if gone == "disabled":
        world.fake.units["backup.timer"] = stopped(wanted_by=())
    elif gone == "removed":  # not in the list any more, and LoadUnit says so
        world.fake.units["backup.timer"] = stopped(load="not-found", wanted_by=())
    else:
        world.cfg.ignore_units.append("backup.timer")
    events = await world.look()
    assert not any(e.notify for e in events)
    assert len(world.closed) == 1
    [incident] = world.store.list_incidents()
    assert incident.state is IncidentState.RESOLVED
    assert world.engine.sweep(utcnow() + timedelta(hours=1)) == []


async def test_a_restart_keeps_the_incident_and_tells_nothing_twice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = await _opened(monkeypatch, tmp_path)
    world.restart()
    assert await world.for_a_while(2 * HOUR) == []
    [incident] = world.store.list_incidents()
    assert incident.state is IncidentState.OPEN


def daily(began: float) -> dict[str, Unit]:
    """A daily timer whose job started at `began` on the monotonic clock."""
    return {
        "backup.timer": timer("active", "running"),
        "backup.service": job(began_mono=int(began * SECOND)),
    }


async def test_a_job_that_runs_for_longer_than_two_periods(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    waiting = timer(last=DAY * SECOND, next_real=2 * DAY * SECOND)
    world = World(monkeypatch, tmp_path, {"backup.timer": waiting})
    await world.look()
    world.fake.units.update(daily(world.now))
    assert await world.for_a_while(2 * DAY) == []
    [title] = await world.told()
    assert title == (
        "backup.timer: its job backup.service has been running for 2 days, and the timer "
        "starts no other run until it ends"
    )


def waiting(world: World, last: float, coming: float, started: float = 0, **more: object) -> Unit:
    """Ran `last` seconds ago and runs again in `coming` seconds."""
    unit = timer(
        last=1_000_000 * SECOND,
        next_real=int((1_000_000 + last + coming) * SECOND),
        last_mono=int((world.now - last) * SECOND),
    )
    unit.props["Unit"]["ActiveEnterTimestampMonotonic"] = int(started * SECOND)
    unit.props["Timer"].update(more)
    return unit


async def test_a_run_that_was_caught_up_does_not_say_how_often_it_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The computer was off at midnight, and somebody starts it at half past eleven: the daily
    backup runs at once and again half an hour later. That is not a job for every 30 minutes."""
    world = World(monkeypatch, tmp_path, {})
    late = {"Persistent": True, "RandomizedDelayUSec": 600 * SECOND}
    started = world.now - 60
    world.fake.units["backup.timer"] = waiting(world, 10, 1800, started, **late)
    await world.look()
    world.fake.units.update(daily(world.now))
    assert await world.for_a_while(6 * HOUR) == []
    # After the next run the distance is known: one day.
    world.fake.units["backup.timer"] = waiting(world, 60, DAY - 60, started, **late)
    await world.look()
    world.fake.units.update(daily(world.now))
    assert await world.for_a_while(2 * DAY) == []
    assert len(await world.told()) == 1


async def test_the_longest_time_between_two_runs_counts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """At two and at three o'clock: 23 hours, then one hour."""
    world = World(monkeypatch, tmp_path, {})
    world.fake.units["backup.timer"] = waiting(world, 10, 23 * HOUR)
    await world.look()
    world.fake.units["backup.timer"] = waiting(world, 10, HOUR)
    await world.look()
    world.fake.units.update(daily(world.now))
    assert await world.for_a_while(40 * HOUR) == []
    # Changed to every hour, and started again.
    world.fake.units["backup.timer"] = waiting(world, 10, HOUR, world.now)
    await world.look()
    world.fake.units.update(daily(world.now))
    assert len(await world.for_a_while(3 * HOUR)) == 1


async def test_a_short_period_still_waits_one_hour(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    waiting = timer(last_mono=100 * SECOND, next_mono=160 * SECOND)  # every minute
    world = World(monkeypatch, tmp_path, {"backup.timer": waiting})
    await world.look()
    world.fake.units.update(daily(world.now))
    assert await world.for_a_while(HOUR) == []
    assert len(await world.told()) == 1


async def test_an_unknown_period_waits_three_days_and_keeps_an_open_incident(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, daily(10_000))
    assert await world.for_a_while(HUNG_UNKNOWN_S) == []
    assert len(await world.told()) == 1
    world.restart()  # the period is forgotten: the job is still the same
    world.fake.units.update(daily(world.now - HOUR))
    assert await world.look() == []  # not "works again"
    [incident] = world.store.list_incidents()
    assert incident.state is IncidentState.OPEN
    world.fake.units["backup.timer"] = timer()
    world.fake.units["backup.service"] = job("inactive")
    assert [e.kind for e in await world.look()] == [EventKind.RECOVERED]


@pytest.mark.parametrize(("state", "kind"), [("active", "simple"), ("activating", "notify")])
async def test_a_timer_that_starts_a_daemon_is_fine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, state: str, kind: str
) -> None:
    units = {"d.timer": timer("active", "running", job="d.service"), "d.service": job(state, kind)}
    world = World(monkeypatch, tmp_path, units)
    assert await world.for_a_while(4 * DAY) == []


def never(**how: object) -> Unit:
    return timer("active", "elapsed", **{"monotonic": ("OnUnitActiveUSec",), **how})  # type: ignore[arg-type]


async def test_a_timer_that_never_starts_is_told_at_the_second_look(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"backup.timer": never()})
    assert await world.told() == []
    [event] = [e for e in await world.look() if e.notify]
    title, body, _ = render(event)
    assert title.startswith("backup.timer: never starts: it counts from the last run of")
    assert "Add OnBootSec=5min to its [Timer] section" in body
    assert await world.for_a_while(HOUR) == []
    world.fake.units["backup.timer"] = timer()
    assert [e.kind for e in await world.look()] == [EventKind.RECOVERED]


@pytest.mark.parametrize(
    "unit",
    [
        never(last=5),  # it ran once
        never(last_mono=5),
        never(monotonic=("OnBootUSec",)),  # once after the boot
        never(monotonic=("OnBootUSec", "OnUnitActiveUSec")),
        never(monotonic=(), calendar=("OnCalendar",)),  # a date that is over
        never(monotonic=("OnUnitInactiveUSec",), calendar=("OnCalendar",)),
    ],
)
async def test_these_elapsed_timers_are_fine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, unit: Unit
) -> None:
    world = World(monkeypatch, tmp_path, {"backup.timer": unit})
    assert await world.for_a_while(HOUR) == []


async def test_a_lost_bus_says_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    world = await _opened(monkeypatch, tmp_path)
    world.fake.units["backup.timer"] = timer()
    world.fake.lost = True
    assert await world.look() == []
    assert world.closed == []
    [incident] = world.store.list_incidents()
    assert incident.state is IncidentState.OPEN
