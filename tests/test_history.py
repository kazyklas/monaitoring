"""The history of the values of the computer: rows, steps of detail, clock, size, words."""

from __future__ import annotations

import logging
import sqlite3
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring.config import Config, HistoryConfig
from monaitoring.disks import DiskUsage
from monaitoring.history import DAY, HOUR, MINUTE, TEN, History, Minute, values_of
from monaitoring.host import Vitals
from monaitoring.memstat import Pressure, PressureStat, PressureValues
from monaitoring.models import GpuInfo, SensorInfo
from monaitoring.store import Store

from .conftest import live_server

START = datetime(2026, 3, 2, tzinfo=UTC)
T0 = int(START.timestamp())


def disk(path: str, percent: float, total: int = 100 * 2**30) -> DiskUsage:
    used = int(total * percent / 100)
    return DiskUsage(
        path=path, total_bytes=total, used_bytes=used, percent=percent, free_bytes=total - used
    )


def vitals(ts: datetime, **more: object) -> Vitals:
    values: dict[str, object] = dict(
        ts=ts,
        cpu_percent=10.0,
        load=(0.5, 0.4, 0.3),
        cpu_count=4,
        memory_total_bytes=1000,
        memory_used_bytes=400,
        memory_percent=40.0,
        disks=[disk("/", 50.0)],
        gpus=[],
        uptime_s=1.0,
        last_switch=None,
    )
    return Vitals.model_validate(values | more)


def history(days: int = 30, store: Store | None = None, enabled: bool = True) -> History:
    return History(HistoryConfig(days=days, enabled=enabled), store or Store(":memory:"))


def rows(store: Store, key: str, step: int) -> list[tuple[int, int, int]]:
    found = store._all(
        "SELECT ts, avg, high FROM host_samples WHERE key=? AND step=? ORDER BY ts", (key, step)
    )
    return [(r["ts"], r["avg"], r["high"]) for r in found]


def fill(h: History, first: int, last: int, value: int = 400, keys: tuple[str, ...] = ("memory",)):
    """A row every minute, as `write` makes them, in one transaction."""
    h.store.add_samples(
        [(k, MINUTE, ts, value, value + 10) for ts in range(first, last, MINUTE) for k in keys]
    )


def tidy(h: History, now: int, running: int | None = None) -> int:
    h.running = lambda: now if running is None else running
    return sum(1 for _ in h.tidy(datetime.fromtimestamp(now, UTC)))


def test_what_of_a_reading_is_kept() -> None:
    v = vitals(
        START,
        swap_total_bytes=200,
        swap_used_bytes=50,
        pressure=Pressure(
            memory=PressureStat(some=PressureValues(avg10=1, avg60=2, avg300=3), full=None),
            io=None,
            cpu=None,
        ),
        gpus=[GpuInfo(name="card", index=0, temperature_c=50, memory_used_mb=1, memory_total_mb=4)],
        sensors=[SensorInfo(key="k10temp/Tctl", group="processor", celsius=60.5)],
    )
    assert values_of(v) == {
        "cpu": 10.0,
        "memory": 40.0,
        "swap": 25.0,
        "load": 0.5,
        "pressure:memory": 2,
        "disk:/": 50.0,
        "gpu:0:temp": 50,
        "gpu:0:memory": 25.0,
        "temp:k10temp/Tctl": 60.5,
    }
    # What is not known gives no row, and 200 disks do not make more than 60 values.
    assert (
        values_of(vitals(START, cpu_percent=None, load=None, memory_percent=None, disks=[])) == {}
    )
    keys = list(values_of(vitals(START, disks=[disk(f"/mnt/{n}", 1) for n in range(200)])))
    assert len(keys) == 60 and keys[:4] == ["cpu", "memory", "load", "disk:/mnt/0"]


def test_a_minute_has_the_average_and_the_highest() -> None:
    h = history()
    for seconds, percent in ((0, 10.0), (15, 20.0), (30, 60.0)):
        assert h.add(vitals(START + timedelta(seconds=seconds), memory_percent=percent)) is None
    minute = h.add(vitals(START + timedelta(seconds=60)))
    assert minute is not None and minute.ts == T0
    h.write(minute)
    assert rows(h.store, "memory", MINUTE) == [(T0, 300, 600)]


def test_the_rows_of_a_day_a_week_and_a_month() -> None:
    h = history(days=30)
    end = T0 + 32 * DAY
    for first in range(T0, end, DAY):
        fill(h, first, first + DAY)
        tidy(h, first + DAY + 180)
    now = end + 180
    minutes, tens, hours = (rows(h.store, "memory", step) for step in (MINUTE, TEN, HOUR))
    assert now - DAY <= minutes[0][0] and len(minutes) <= 1440
    assert now - 7 * DAY <= tens[0][0] and 6 * 144 < len(tens) <= 7 * 144
    assert now - 30 * DAY <= hours[0][0] and 29 * 24 < len(hours) <= 30 * 24
    assert hours[-1] == (end - HOUR, 400, 410)


def test_a_restart_and_a_missed_clean_up_lose_nothing() -> None:
    store = Store(":memory:")
    before = history(store=store)
    fill(before, T0, T0 + 30 * MINUTE, value=100)
    tidy(before, T0 + 30 * MINUTE)
    assert rows(store, "memory", HOUR) == []  # the hour is not finished
    after = history(store=store)  # nothing was kept in memory
    fill(after, T0 + 30 * MINUTE, T0 + HOUR, value=300)
    tidy(after, T0 + 3 * DAY)  # off for three days: added up before anything is deleted
    assert rows(store, "memory", MINUTE) == []
    assert len(rows(store, "memory", TEN)) == 6
    assert rows(store, "memory", HOUR) == [(T0, 200, 310)]


def test_a_clock_that_jumps() -> None:
    h = history()
    for value in (100, 200):  # back: the same minute again
        h.write(Minute(T0, [("memory", value, value)]))
    assert rows(h.store, "memory", MINUTE) == [(T0, 200, 200)]
    year = T0 + 365 * DAY
    fill(h, year, year + HOUR)  # a year ahead, and back
    answer = h.read(["memory"], T0, T0 + HOUR, 300, datetime.fromtimestamp(T0 + HOUR, UTC))
    assert len(answer.series[0].points) == 1  # they do not hide the real ones
    tidy(h, T0 + HOUR)
    tidy(h, T0 + 26 * HOUR)  # and do not stay
    assert [ts for ts, _, _ in rows(h.store, "memory", TEN)] == [T0]
    assert rows(h.store, "memory", MINUTE) == []


@pytest.mark.parametrize("wrong", [-40 * DAY, 400 * DAY])
def test_a_wrong_clock_does_not_cost_the_history(wrong: int) -> None:
    h = history()
    fill(h, T0 - 2 * HOUR, T0)
    tidy(h, T0 + 180, running=0)
    # While the program runs, and once more at a start with the wrong date.
    tidy(h, T0 + wrong, running=600)
    tidy(history(store=h.store), T0 + wrong, running=0)
    tidy(h, T0 + 1800, running=1800)
    assert len(rows(h.store, "memory", MINUTE)) == 120 and len(rows(h.store, "memory", HOUR)) == 2
    tidy(h, T0 + 2 * DAY, running=2 * DAY)  # right again for a day: old rows go
    assert rows(h.store, "memory", MINUTE) == []


def test_reading_leaves_gaps_and_stays_below_the_points() -> None:
    h = history()
    fill(h, T0, T0 + 10 * MINUTE)  # then the computer slept for 8 hours
    fill(h, T0 + 8 * HOUR, T0 + DAY)
    tidy(h, T0 + DAY + 180)
    now = datetime.fromtimestamp(T0 + DAY + 180, UTC)
    day = h.read(["memory", "nothing"], T0 + 180, T0 + DAY + 180, 48, now)
    points = day.series[0].points
    assert day.step_s >= 1800 and len(points) <= 48
    assert not [p for p in points if T0 + HOUR < p[0] < T0 + 7 * HOUR]
    assert day.series[1].key == "nothing" and day.series[1].points == []
    # A week back: rows of 10 minutes, and the newest minutes that have none yet.
    fill(h, T0 + DAY, T0 + DAY + 5 * MINUTE, value=900)
    week = h.read(None, T0 - 5 * DAY, T0 + DAY + 5 * MINUTE, 300, now)
    assert [s.key for s in week.series] == ["memory"]
    assert len(week.series[0].points) <= 300 and week.series[0].points[-1][2] == 91.0


def test_switched_off() -> None:
    store = Store(":memory:")
    fill(history(store=store), T0, T0 + DAY)
    off = history(store=store, enabled=False)
    assert off.add(vitals(START)) is None and off.add(vitals(START + timedelta(hours=1))) is None
    now = datetime.fromtimestamp(T0 + DAY, UTC)
    assert off.read(None, T0, T0 + DAY, 300, now).series == []
    assert off.read(None, T0, T0 + DAY, 300, now).days == 0
    assert off.trend(now, now, []) == ""
    tidy(off, T0 + DAY)
    assert store.sample_keys() == []


def test_from_a_year_to_one_day_in_small_steps() -> None:
    h = history(days=365)
    keys = tuple(f"disk:/mnt/{n}" for n in range(60))
    h.store.add_samples([(k, HOUR, T0 - n * HOUR, 1, 1) for n in range(1, 365 * 24) for k in keys])
    now = datetime.fromtimestamp(T0, UTC)
    began = time.monotonic()
    answer = h.read(None, T0 - 365 * DAY, T0, 300, now)
    assert len(answer.series) == 60 and time.monotonic() - began < 20
    short = history(days=1, store=h.store)
    longest = 0.0
    steps = short.tidy(now)
    count = 0
    while True:
        began = time.monotonic()
        if next(steps, False) is False:
            break
        longest = max(longest, time.monotonic() - began)
        count += 1
    assert count > 100 and longest < 2  # generous: a slow machine
    assert min(ts for ts, _, _ in rows(h.store, keys[0], HOUR)) >= T0 - DAY


def test_the_table_of_a_month_of_40_values_is_small(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    keys = [f"temp:drive/A drive with a long name (…{n:04})" for n in range(40)]
    # What is kept at the end of 30 days: a day of minutes, a week of 10, a month of hours.
    every = [
        (key, step, T0 - n * step, 455, 470)
        for step, keep in ((MINUTE, DAY), (TEN, 7 * DAY), (HOUR, 30 * DAY))
        for n in range(keep // step)
        for key in keys
    ]
    store.add_samples(sorted(every, key=lambda row: row[2]))  # in the order of time
    store.close()
    assert (tmp_path / "db").stat().st_size < 10_000_000


def test_a_locked_database_loses_the_minute_and_logs_once(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = Store(tmp_path / "db")
    store._conn.execute("PRAGMA busy_timeout=10")
    h = history(store=store)
    other = sqlite3.connect(tmp_path / "db", isolation_level=None)
    other.execute("BEGIN EXCLUSIVE")
    with caplog.at_level(logging.WARNING):
        for n in range(3):
            h.write(Minute(T0 + n * MINUTE, [("memory", 1, 1)]))
    other.execute("ROLLBACK")
    assert len([r for r in caplog.records if "cannot save" in r.message]) == 1
    h.write(Minute(T0 + 3 * MINUTE, [("memory", 1, 1)]))
    assert rows(store, "memory", MINUTE) == [(T0 + 3 * MINUTE, 1, 1)]


# -- the words for the AI ------------------------------------------------------------------


def curve(h: History, key: str, value, hours: int = 30, step: int = MINUTE) -> None:  # type: ignore[no-untyped-def]
    """`value(hours before the end)` in percent, a row every `step` until T0."""
    h.store.add_samples(
        [
            (
                key,
                step,
                ts,
                round(10 * value((T0 - ts) / HOUR)),
                round(10 * value((T0 - ts) / HOUR)),
            )
            for ts in range(T0 - hours * HOUR, T0 - step + 1, step)
        ]
    )


def words(h: History, about: tuple[str, ...] = ()) -> str:
    now = datetime.fromtimestamp(T0 + 5 * MINUTE, UTC)
    return h.trend(datetime.fromtimestamp(T0, UTC), now, about)


def test_memory_grows_only_when_that_is_clear() -> None:
    def said(value) -> str:  # type: ignore[no-untyped-def]
        h = history()
        curve(h, "memory", value)
        return words(h)

    growing = said(lambda ago: 96 - 2.1 * ago)
    assert "memory: 46 % 24 h ago, 94 % 1 h ago, 96 % now (highest 96 %); grows by about 2.1" in (
        growing
    )
    for flat_falling_jumping_noisy in (
        lambda ago: 41,
        lambda ago: 40 + 2 * ago,
        lambda ago: 90 if ago < 3 else 40,
        lambda ago: 40 + (int(ago * 60) % 7),
    ):
        text = said(flat_falling_jumping_noisy)
        assert "now" in text and "grows" not in text


def test_less_than_an_hour_of_values_is_no_part() -> None:
    h = history()
    assert words(h) == ""
    fill(h, T0 - 8 * HOUR, T0 - 8 * HOUR + MINUTE)  # one reading and a long sleep
    fill(h, T0 - 50 * MINUTE, T0)
    assert words(h) == ""


def test_the_growth_of_a_disk() -> None:
    def line(value) -> str:  # type: ignore[no-untyped-def]
        h = history()
        curve(h, "memory", lambda ago: 40)
        curve(h, "disk:/srv", value, hours=7 * 24, step=TEN)
        curve(h, "disk:/srv", value, hours=24)
        h.disk_sizes = {"disk:/srv": 100 * 2**30}
        return next(ln for ln in words(h, ("disk:/srv",)).splitlines() if "disk /srv" in ln)

    full = "grows by about 1.4 GiB per day, at this rate it is full in about 14 days"
    assert full in line(lambda ago: 80 - ago / 24 * 1.4)
    months = line(lambda ago: 20 - ago / 24 * 0.5)  # more than 90 days away: no date
    assert "grows by about 512 MiB per day" in months and "full in" not in months
    assert "grows" not in line(lambda ago: 80 + ago / 24 * 1.4)  # shrinks
    assert "grows" not in line(lambda ago: 80 if ago < 40 else 30)  # a new big file


def test_the_words_stay_short_and_name_what_matters() -> None:
    h = history()
    curve(h, "memory", lambda ago: 40)
    curve(h, "cpu", lambda ago: 5)
    curve(h, "swap", lambda ago: 5)
    curve(h, "pressure:memory", lambda ago: 20)
    curve(h, "pressure:io", lambda ago: 2)
    curve(h, "temp:" + "x" * 190, lambda ago: 50)
    for n in range(30):
        curve(h, f"disk:/mnt/{n}/" + "y" * 80, lambda ago: 50 - ago / 10)
    about = tuple(k for k in h.store.sample_keys() if k.startswith("disk:"))
    text = words(h, about)
    assert len(text) < 1000
    assert "memory:" in text and "processor:" in text
    assert "temperature" not in words(h)


async def test_the_readings_of_the_dashboard_are_written_a_minute_at_a_time(tmp_path: Path) -> None:
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    async with live_server(config) as live:
        monitor = live.monitor
        await monitor.keep_history(vitals(START))
        assert monitor.store.sample_keys() == []  # the running minute
        await monitor.keep_history(vitals(START + timedelta(minutes=1)))
        assert rows(monitor.store, "memory", MINUTE) == [(T0, 400, 400)]
