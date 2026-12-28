"""The history of the values of the computer: rows, steps of detail, clock, size, words."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from monaitoring.config import Config, HistoryConfig
from monaitoring.disks import DiskUsage
from monaitoring.history import (
    DAY,
    HOUR,
    MINUTE,
    TEN,
    History,
    Minute,
    ServiceMemory,
    choose,
    memory_about,
    memory_key,
    values_of,
)
from monaitoring.host import NetRate, Vitals
from monaitoring.memstat import Pressure, PressureStat, PressureValues
from monaitoring.memusers import describe_memory_users
from monaitoring.models import (
    GpuInfo,
    SensorInfo,
    Severity,
    Signal,
    SignalRecord,
    SignalStatus,
)
from monaitoring.oomkills import NO_MEMORY_LEFT
from monaitoring.store import Store

from .conftest import live_server
from .test_usage import GIB, MIB, Tree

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


# -- the memory of services and containers -------------------------------------------------


def mib(h: History, key: str, *values: tuple[float, float], step: int = MINUTE) -> None:
    """Rows (hours before T0, MiB)."""
    h.store.add_samples(
        [(key, step, T0 - int(ago * HOUR), round(10 * v), round(10 * v)) for ago, v in values]
    )


def test_the_tenth_and_the_eleventh_do_not_take_turns() -> None:
    found = {f"service:s{n:02}.service:memory": 2000.0 - n for n in range(20)}
    tenth, eleventh, sixteenth = (f"service:s{n:02}.service:memory" for n in (9, 10, 15))
    assert list(choose(found, set())) == sorted(found)[:10]
    again = choose(found, {eleventh, sixteenth})
    assert set(again) == {*sorted(found)[:10], eleventh}  # still near: stays
    assert tenth in again
    assert choose({"service:a.service:memory": 31.0}, set()) == {}


async def test_which_services_and_containers_are_read(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    one, two, temp, unknown = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
    tree.unit("system.slice/wiki.service", 3 * GIB, file=GIB)
    for once in ("run-u12", "run-r0a1f", "run-p12-i34"):
        tree.unit(f"system.slice/{once}.service", 2 * GIB)
    tree.unit("system.slice/session.scope", 2 * GIB)
    tree.unit(f"machine.slice/libpod-{one}.scope", 2 * GIB)
    tree.unit(f"system.slice/docker-{two}.scope", GIB)  # the same name in a second engine
    tree.unit(f"system.slice/docker-{temp}.scope", GIB)
    tree.unit(f"system.slice/docker-{unknown}.scope", GIB)
    asked: list[int] = []

    class Named:
        available = True

        async def ps(self):  # type: ignore[no-untyped-def]
            asked.append(1)
            names = {one: "web", two: "web", temp: "0123456789ab_photos"}
            return [SimpleNamespace(id=i, name=n) for i, n in names.items()]

    now = [0.0]
    reader = ServiceMemory(history(), Named(), tree.root, clock=lambda: now[0])  # type: ignore[arg-type]
    rows = {key: avg / 10 for key, avg, _ in await reader.rows(T0)}
    assert rows == {
        "service:wiki.service:memory": 2048.0,  # without the file cache
        "container:web:memory": 2048.0,
        "container:photos:memory": 1024.0,
    }
    for now[0] in (60.0, 120.0, 301.0):  # one number stays unknown: asked every 5 minutes
        await reader.rows(T0)
    assert len(asked) == 2
    assert memory_key("service", "x" * 300) is None and memory_key("container", "a\nb") is None


async def test_a_reading_that_hangs_costs_only_its_own_numbers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("monaitoring.history.MEMORY_READ_S", 0.05)
    release, calls = threading.Event(), []

    def hang():  # type: ignore[no-untyped-def]
        calls.append(1)
        release.wait(30)
        return []

    reader = ServiceMemory(history(), read=hang)
    try:
        assert await reader.rows(T0) == [] and await reader.rows(T0 + MINUTE) == []
        assert len(calls) == 1
    finally:
        release.set()


async def test_after_a_restart_the_names_of_just_now_are_still_kept(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    for n in range(12):
        tree.unit(f"system.slice/s{n:02}.service", (100 - n) * MIB)
    h = history()
    mib(h, "service:s10.service:memory", (MINUTE / HOUR, 90))
    mib(h, "service:s11.service:memory", (1, 89))  # an hour old: not kept any more
    keys = {key for key, _, _ in await ServiceMemory(h, root=tree.root).rows(T0)}
    assert len(keys) == 11 and "service:s10.service:memory" in keys


def test_at_most_40_services_stay_in_the_table() -> None:
    h = history()
    for n in range(43):
        mib(h, f"service:s{n:02}.service:memory", ((100 - n) / 60, 100))
    mib(h, "memory", (1, 40))
    tidy(h, T0)
    left = h.store.sample_keys()
    assert len(left) == 41 and "service:s02.service:memory" not in left
    assert "service:s03.service:memory" in left


def test_which_one_grew() -> None:
    h = history()
    # hour: more than half and 200 MiB since an hour ago. day and week: since then only.
    mib(h, "service:hour.service:memory", (1.02, 1000), (0.02, 1600))
    mib(h, "service:day.service:memory", (24.02, 1000), (1.02, 2900), (0.02, 3000))
    mib(h, "service:week.service:memory", (24.02, 900), (1.02, 900), (0.02, 900))
    mib(h, "service:week.service:memory", (168 + 1, 100), step=HOUR)
    mib(h, "service:big.service:memory", (1.02, 8000), (0.02, 8100))
    mib(h, "service:small.service:memory", (1.02, 50), (0.02, 240))  # less than 200 MiB more
    mib(h, "service:little.service:memory", (1.02, 1000), (0.02, 1400))  # less than half
    for name, then in (("hour", 1000), ("big", 8000), ("small", 50), ("little", 1000)):
        mib(h, f"service:{name}.service:memory", (24.02, then))  # recorded a day ago too
    found = h.who_grew(T0)
    assert [(g.key.split(":")[1].split(".")[0], g.ago) for g in found] == [
        ("day", DAY),
        ("week", 7 * DAY),
        ("hour", HOUR),
        ("big", 0),
        ("little", 0),
        ("small", 0),
    ]


async def test_one_that_was_not_among_the_biggest_has_grown(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.unit("system.slice/leak.service", 6 * GIB)
    h = history()
    mib(h, "service:leak.service:memory", (0.02, 6144))

    def grew(current):  # type: ignore[no-untyped-def]
        return h.who_grew(T0, current)

    # Nothing was recorded an hour ago, of nobody: nothing to say.
    assert await describe_memory_users(tree.root, grew=grew) == "leak 6.0 GiB"
    mib(h, "service:other.service:memory", (1.02, 100), (0.02, 100))
    said = await describe_memory_users(tree.root, grew=grew)
    assert said == "leak 6.0 GiB (less than 32 MiB an hour ago)"
    curve(h, "memory", lambda ago: 40)
    began = datetime.fromtimestamp(T0, UTC)
    lines = h.trend(began, began, [], (), ["service:leak.service:memory"]).splitlines()
    assert lines[2].startswith("service leak: less than 32 MiB 1 h ago, 6.0 GiB now")
    for n in range(9):  # with `other` ten were kept: it can have had more than 32 MiB
        mib(h, f"service:s{n}.service:memory", (1.02, 200))
    said = await describe_memory_users(tree.root, grew=grew)
    assert said == "leak 6.0 GiB (not among the 10 biggest an hour ago)"


def test_places_ten_and_eleven_are_not_growth() -> None:
    h = history()
    for n in range(10):  # an hour ago ten rows, the tenth with 300 MiB
        mib(h, f"service:s{n}.service:memory", (1.02, 300 + 20 * n), (0.02, 300 + 20 * n))
    mib(h, "service:eleventh.service:memory", (0.02, 310))
    mib(h, "service:slow.service:memory", (1.02, 600), (0.02, 910))
    mib(h, "service:leak.service:memory", (0.02, 6000))
    found = {g.key.split(":")[1]: g for g in h.who_grew(T0)}
    assert [k for k, g in found.items() if g.ago] == ["leak.service", "slow.service"]
    assert found["leak.service"].before is None and found["leak.service"].most == 320


def test_only_rows_of_the_same_kind_say_that_something_was_recorded() -> None:
    h = history()
    mib(h, "service:wiki.service:memory", (24.02, 100), (1.02, 100), (0.02, 100))
    mib(h, "container:new:memory", (0.02, 4000))  # the engine was connected today
    assert not any(g.ago for g in h.who_grew(T0))
    mib(h, "container:old:memory", (1.02, 100), (0.02, 100))
    assert [(g.key, g.ago) for g in h.who_grew(T0) if g.ago] == [("container:new:memory", HOUR)]


async def test_the_message_names_the_one_that_grew(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    tree = Tree(tmp_path)
    for name, size in (("postgres", 8), ("jellyfin", 7), ("other", 6), ("immich", 5)):
        tree.unit(f"system.slice/{name}.service", size * GIB)
    h = history()
    now = T0
    mib(h, "service:immich.service:memory", (24.02, 1229))
    for name, size in (("postgres", 8192), ("jellyfin", 7168), ("other", 6144)):
        mib(h, f"service:{name}.service:memory", (24.02, size))

    def grew(current):  # type: ignore[no-untyped-def]
        return h.who_grew(now, current)

    said = await describe_memory_users(tree.root, grew=grew)
    assert said == "postgres 8.0 GiB, jellyfin 7.0 GiB, immich 5.0 GiB (1.2 GiB a day ago)"

    def broken(current):  # type: ignore[no-untyped-def]
        raise sqlite3.OperationalError("disk I/O error")

    said = await describe_memory_users(tree.root, grew=broken)
    assert said == "postgres 8.0 GiB, jellyfin 7.0 GiB, other 6.0 GiB"
    assert "looking up what grew failed" in caplog.text


def signal_of(source: str, subject: str, message: str = "", **details: str) -> SignalRecord:
    return SignalRecord(
        id=1,
        ts=START,
        source=source,
        subject=subject,
        status=SignalStatus.FAILING,
        severity=Severity.MAJOR,
        message=message,
        cause_marker=None,
        details=details,
    )


def test_which_problems_are_about_memory() -> None:
    killed = (
        "out of memory: the kernel killed java of wiki.service, which had reached its own limit"
    )
    wiki = signal_of("oom", "java", killed, of="wiki.service", of_kind="service")
    assert memory_about([wiki]) == ["service:wiki.service:memory"]
    everywhere = killed.replace("which had reached its own limit", NO_MEMORY_LEFT)
    assert memory_about([wiki.model_copy(update={"message": everywhere})]) == []
    near = signal_of("container", "web", "uses 96 % of its memory limit (1 of 2 MiB)")
    assert memory_about([near]) == ["container:web:memory"]
    assert memory_about([wiki, signal_of("memory", "ram")]) == []
    assert memory_about([signal_of("pressure", "swap")]) == []
    # Not about memory: the unit or container itself, never one behind a website.
    crashed = signal_of("systemd", "wiki.service", "failed")
    assert memory_about([crashed, signal_of("probe", "web")]) == ["service:wiki.service:memory"]
    assert memory_about([signal_of("container", "web", "down")]) == ["container:web:memory"]
    assert memory_about([signal_of("probe", "web"), signal_of("pressure", "io")]) is None


def test_the_words_tell_which_service_grew() -> None:
    h = history()
    curve(h, "memory", lambda ago: 96 - 2 * ago)
    mib(h, "service:immich.service:memory", *[(n / 60, 6451 - 210 * n / 60) for n in range(1, 400)])
    mib(h, "service:immich.service:memory", *[(a, 1229) for a in (24.0, 24.02)])
    # Started again after the kill: the minute in which it began does not count.
    mib(h, "service:immich.service:memory", (0, 40))
    began = datetime.fromtimestamp(T0, UTC)
    memory = h.memory_of(began, [signal_of("memory", "ram")])
    assert memory == ["service:immich.service:memory"]
    lines = h.trend(began, began, [], (), memory).splitlines()
    assert lines[2].startswith("service immich: 1.2 GiB 24 h ago, 6.1 GiB 1 h ago, 6.3 GiB now")
    assert lines[2].endswith("grows by about 210 MiB per hour")


async def test_services_are_written_with_the_minute_and_read_by_name(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.unit("system.slice/wiki.service", GIB)
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    key = "service:wiki.service:memory"
    async with live_server(config) as live:
        monitor = live.monitor
        monitor.service_memory = ServiceMemory(monitor.history, root=tree.root)
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        await monitor.keep_history(vitals(now - timedelta(minutes=3)))
        await monitor.keep_history(vitals(now - timedelta(minutes=2)))
        assert set(monitor.store.sample_keys()) >= {"memory", key}
        [event] = monitor.engine.process(
            Signal(
                source="memory",
                subject="ram",
                status=SignalStatus.FAILING,
                message="memory 96% used",
                severity=Severity.MAJOR,
                ts=datetime.now(UTC),
            )
        )
        async with httpx.AsyncClient(base_url=live.url) as c:
            every = (await c.get("/api/host/history")).json()
            assert key not in [s["key"] for s in every["series"]]
            one = (await c.get("/api/host/history", params={"key": key})).json()
            assert one["series"][0]["points"][-1][1] == 1024.0
            detail = (await c.get(f"/api/incidents/{event.incident.id}")).json()
            assert detail["memory_of"] == [key]
            monitor.engine.process(
                Signal(
                    source="systemd",
                    subject="wiki.service",
                    status=SignalStatus.FAILING,
                    message="failed",
                    severity=Severity.MAJOR,
                    ts=datetime.now(UTC),
                )
            )
            page = (await c.get("/api/services/systemd:wiki.service")).json()
            assert page["memory_key"] == key


def test_the_traffic_of_the_network(tmp_path: Path) -> None:
    proc, sys_net = tmp_path / "proc", tmp_path / "net"
    (proc / "net").mkdir(parents=True)
    route = "header\nenp3s0 00000000 0101A8C0 0003 0 0 100 00000000\n"
    (proc / "net" / "route").write_text(route)
    (sys_net / "enp3s0" / "statistics").mkdir(parents=True)

    def counters(rx: int, tx: int) -> None:
        for way, value in (("rx", rx), ("tx", tx)):
            (sys_net / "enp3s0" / "statistics" / f"{way}_bytes").write_text(f"{value}\n")

    now = [0.0]
    rate = NetRate(sys_net, clock=lambda: now[0])
    counters(1_000_000, 0)
    assert rate.read(proc) is None
    now[0], _ = 10.0, counters(16_000_000, 2_000_000)
    found = rate.read(proc)
    assert found is not None and (found.rx_mbit, found.tx_mbit) == (12.0, 1.6)
    assert values_of(vitals(START, net=found))["net:enp3s0:rx"] == 12.0
    now[0], _ = 20.0, counters(5, 5)  # the counter began again
    assert rate.read(proc) is None
    now[0], _ = 30.0, counters(10, 10)
    assert rate.read(proc) is not None
    now[0], _ = 200.0, counters(20, 20)  # the computer slept: not the traffic of now
    assert rate.read(proc) is None
