"""The daily digest comes at the hour of the wall clock, and the container knows that hour."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Iterator
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import AsyncClient

from monaitoring import app as app_mod
from monaitoring.app import Monitor
from monaitoring.clock import Timedate
from monaitoring.config import Config, DigestConfig, NotifierConfig, ServerConfig
from monaitoring.digest import last_run, next_run
from monaitoring.hostzone import HostZone
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store

from .conftest import live_server


@pytest.fixture
def zone(monkeypatch: pytest.MonkeyPatch) -> Iterator[pytest.MonkeyPatch]:
    """TZ may be changed here; it is put back, and Python is told."""
    monkeypatch.setenv("TZ", "Europe/Prague")
    time.tzset()
    try:
        yield monkeypatch
    finally:
        monkeypatch.undo()
        time.tzset()


@pytest.mark.parametrize(
    ("start", "at", "days"),
    [
        # the clocks go back on 25 October and forward on 29 March
        (datetime(2026, 10, 24, 1, tzinfo=UTC), "08:00", ["24 08:00", "25 08:00", "26 08:00"]),
        (datetime(2026, 3, 28, 1, tzinfo=UTC), "08:00", ["28 08:00", "29 08:00", "30 08:00"]),
        # 02:30 comes twice on one day and not at all on the other
        (datetime(2026, 10, 24, 1, tzinfo=UTC), "02:30", ["25 02:30", "26 02:30", "27 02:30"]),
        (datetime(2026, 3, 28, 2, tzinfo=UTC), "02:30", ["29 03:30", "30 02:30", "31 02:30"]),
    ],
)
def test_the_digest_is_due_once_a_day_at_the_wall_clock_hour(
    zone: pytest.MonkeyPatch, start: datetime, at: str, days: list[str]
) -> None:
    now, seen = start, []
    for _ in days:
        run = next_run(now, at)
        seen.append(run.astimezone().strftime("%d %H:%M"))
        assert last_run(run, at) == run
        now = run + timedelta(seconds=61)
    assert seen == days


async def test_the_digest_comes_once_whatever_the_clock_does(
    zone: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zone.setattr(app_mod, "DIGEST_FIRST_S", 0)
    zone.setattr(app_mod, "DIGEST_LOOK_S", 0.001)
    clock = [datetime(2026, 12, 22, 0, 0).astimezone()]
    zone.setattr(app_mod, "utcnow", lambda: clock[0])
    store = Store(":memory:")
    store.add_digest(clock[0] - timedelta(hours=16), "yesterday", "", {})
    monitor = Monitor(Config(server=ServerConfig(state_dir=tmp_path)), store, AsyncClient())

    async def look(at: datetime) -> int:
        """Let the running loop look at this time a few times; the digests so far."""
        clock[0] = at
        await asyncio.sleep(0.05)
        return len(store.list_digests()) - 1

    async def stop(task: asyncio.Task[None]) -> None:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    night = clock[0]
    task = asyncio.create_task(monitor.digest_forever())
    assert await look(night) == 0
    # the computer slept over 08:00: at once, and once
    assert await look(night + timedelta(hours=8, minutes=30)) == 1
    # set back by an hour by hand: not a second one
    assert await look(night + timedelta(hours=7, minutes=30)) == 1
    await stop(task)
    # a restart just after the hour sends nothing twice
    task = asyncio.create_task(monitor.digest_forever())
    assert await look(night + timedelta(hours=8, minutes=30, seconds=30)) == 1
    # a summary from 2030 (the clock was wrong once) does not silence the next days
    store.add_digest(datetime(2030, 1, 1, tzinfo=UTC), "wrong clock", "", {})
    assert await look(night + timedelta(days=1, hours=9)) == 3
    await stop(task)


async def test_a_new_install_does_not_send_for_long_ago(
    zone: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    zone.setattr(app_mod, "DIGEST_FIRST_S", 0)
    zone.setattr(app_mod, "DIGEST_LOOK_S", 0.001)
    clock = [datetime(2026, 12, 22, 10, 0).astimezone()]
    zone.setattr(app_mod, "utcnow", lambda: clock[0])
    store = Store(":memory:")
    monitor = Monitor(Config(server=ServerConfig(state_dir=tmp_path)), store, AsyncClient())
    task = asyncio.create_task(monitor.digest_forever())
    await asyncio.sleep(0.05)
    assert store.list_digests() == []
    clock[0] += timedelta(days=1)  # asleep over the next 08:00, awake at 10:00
    await asyncio.sleep(0.05)
    assert len(store.list_digests()) == 1
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


def _answers(name: str) -> HostZone:
    async def ask() -> Timedate:
        return Timedate(True, True, True, name)

    return HostZone(ask=ask)


async def test_in_the_image_the_zone_of_the_computer_is_used(
    zone: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    zone.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    zone.delenv("TZ")
    time.tzset()
    caplog.set_level("INFO")
    host = _answers("Europe/Prague")
    await host.apply()
    await host.apply()
    assert os.environ["TZ"] == "Europe/Prague"
    assert datetime(2026, 7, 1, 12, tzinfo=UTC).astimezone().hour == 14
    assert caplog.text.count("times are in Europe/Prague, as on the computer") == 1


async def test_an_odd_name_changes_nothing(zone: pytest.MonkeyPatch) -> None:
    zone.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    zone.delenv("TZ")
    for name in ("../../etc/passwd", "", "Europe", "x" * 5000):
        await _answers(name).apply()
        assert "TZ" not in os.environ


async def test_a_tz_of_the_owner_wins_and_a_silent_bus_does_not_hold_the_start(
    zone: pytest.MonkeyPatch,
) -> None:
    zone.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    await _answers("Asia/Tokyo").apply()
    assert os.environ["TZ"] == "Europe/Prague"
    zone.delenv("TZ")

    async def never() -> Timedate | None:
        await asyncio.Event().wait()
        return None

    began = time.monotonic()
    await HostZone(ask=never).apply(wait_s=0.05)
    assert time.monotonic() - began < 5 and "TZ" not in os.environ


# -- when the digest comes and where it goes ---------------------------------------------


def test_next_digest_run_is_later_today_or_tomorrow() -> None:
    now = datetime(2026, 12, 22, 7, 0, tzinfo=UTC).astimezone()
    run = next_run(now, f"{(now.hour + 1) % 24:02d}:00")
    assert timedelta(0) < run - now <= timedelta(hours=1)
    run = next_run(now, f"{now.hour:02d}:{now.minute:02d}")
    assert run - now == timedelta(days=1) - timedelta(
        seconds=now.second, microseconds=now.microsecond
    )


async def test_digest_is_stored_and_sent_to_every_notifier(tmp_path: Path) -> None:
    sent: list[dict[str, Any]] = []

    def handler(r: httpx.Request) -> httpx.Response:
        sent.append(json.loads(r.content))
        return httpx.Response(200)

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        notify=[
            NotifierConfig(
                type="ntfy", url="https://ntfy.example/topic", base_url="https://mon.example"
            ),  # type: ignore[arg-type]
            NotifierConfig(
                type="webhook", url="https://hook.example/x", min_severity=Severity.CRITICAL
            ),  # type: ignore[arg-type]
        ],
        digest=DigestConfig(enabled=True),
    )
    async with live_server(
        cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as live:
        m = live.monitor
        await m.emit(
            Signal(source="probe", subject="jf", status=SignalStatus.FAILING, message="down")
        )
        await m.outbox.deliver_pending()
        sent.clear()
        m.send_digest(utcnow())
        assert await m.outbox.deliver_pending() == 2  # severity filters do not apply to it
        ntfy = next(s for s in sent if "topic" in s)
        assert ntfy["title"].startswith("Daily digest: 1 incident")
        assert ntfy["click"] == "https://mon.example/digest"
        assert "probe:jf" in ntfy["message"] or "jf" in ntfy["message"]
        hook = next(s for s in sent if s.get("event") == "digest")
        assert hook["incident"]["incidents"] == [1]
        async with httpx.AsyncClient() as c:
            digests = (await c.get(f"{live.url}/api/digests")).json()
        assert digests[0]["title"] == ntfy["title"]
