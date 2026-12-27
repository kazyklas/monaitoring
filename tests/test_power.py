"""The battery backup (UPS), asked through NUT and apcupsd (issue #95, step 1).

The answers are those of the real `upsd` with its driver `dummy-ups`, and of the real
`apcupsd`, with made-up names and numbers.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import yaml

from monaitoring import app as app_module
from monaitoring import coverage, powerhold, ups
from monaitoring.app import Monitor
from monaitoring.config import (
    Config,
    ConfigError,
    NotifyRules,
    ProbeConfig,
    SettleConfig,
    parse_config,
)
from monaitoring.config import CrashesDetector as CrashesSettings
from monaitoring.config import PowerDetector as Settings
from monaitoring.detectors import battery, resources
from monaitoring.detectors.crashes import CrashesDetector
from monaitoring.detectors.dns import SystemResolver
from monaitoring.detectors.http_probe import HttpProbeDetector
from monaitoring.detectors.power import PowerDetector
from monaitoring.detectors.systemd import unit_signal
from monaitoring.detectors.unitwords import words
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import OUTAGE_MARKER, Severity, Signal, SignalStatus, asks_no_model, utcnow
from monaitoring.mounts import Mount
from monaitoring.notifiers import render
from monaitoring.settle import Settle
from monaitoring.store import Store

from .conftest import live_server, raw_client
from .test_crashes import BOOT, OLD_DASHED, FakeJournal, line

ASK = ups.ask  # the real one: conftest.py replaces it for every test


@dataclass
class Unit:
    status: str = "OL CHRG"
    charge: int | None = 100
    runtime: int | None = 2100
    load: int | None = 23
    error: str = ""  # "DATA-STALE", ...


@dataclass
class Nut:
    """A `upsd`: LIST UPS, LIST VAR and LOGOUT."""

    units: dict[str, Unit] = field(default_factory=lambda: {"rack": Unit()})
    refuse: bool = False
    endless: bool = False
    port: int = 0

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(ConnectionError):
            while command := (await reader.readline()).decode().strip():
                writer.write("".join(f"{x}\n" for x in self.answer(command)).encode())
                while self.endless:
                    writer.write(b'UPS more "and more"\n' * 100)
                    await writer.drain()
                await writer.drain()
        writer.close()

    def answer(self, command: str) -> list[str]:
        if command == "LOGOUT":
            return ["OK Goodbye"]
        if self.refuse:
            return ["ERR ACCESS-DENIED"]
        if command == "LIST UPS":
            listed = [f'UPS {name} "Test \\"rack\\" UPS"' for name in self.units]
            return ["BEGIN LIST UPS", *listed, "END LIST UPS"]
        name = command.removeprefix("LIST VAR ")
        unit = self.units[name]
        if unit.error:
            return [f"ERR {unit.error}"]
        values = {
            "battery.charge": unit.charge,
            "battery.runtime": unit.runtime,
            "device.model": 'Rack 900 \\"Pro\\"',
            "device.serial": "0000000000",
            "ups.load": unit.load,
            "ups.status": unit.status,
        }
        found = [f'VAR {name} {k} "{v}"' for k, v in values.items() if v is not None]
        return [f"BEGIN LIST VAR {name}", *found, f"END LIST VAR {name}"]


@contextlib.asynccontextmanager
async def serving(handle: object) -> AsyncIterator[int]:
    server = await asyncio.start_server(handle, "127.0.0.1", 0)  # type: ignore[arg-type]
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        server.close()


@contextlib.asynccontextmanager
async def nut_server(nut: Nut) -> AsyncIterator[Nut]:
    async with serving(nut.serve) as port:
        nut.port = port
        yield nut


class Watch:
    """The detector and the engine, with a clock that the test moves."""

    def __init__(self, store: Store | None = None, settle: Settle | None = None, **cfg: object):
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules(), settle=settle)
        self.mono = 1000.0
        self.detector = PowerDetector(
            Settings.model_validate({"apcupsd": False} | cfg),
            self.store,
            boot=OLD_DASHED,
            clock=lambda: self.mono,
            ask=ASK,
        )
        self.events: list[Event] = []

    async def look(self, later: float = 30) -> list[Signal]:
        self.mono += later
        signals = await self.detector.check()
        self.events = [e for s in signals for e in self.engine.process(s)]
        return signals

    def titles(self) -> list[str]:
        return [e.incident.title for e in self.events if e.notify]


async def test_a_power_failure_is_told_at_the_second_look_and_recovers() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        await watch.look()
        assert watch.events == []
        [view] = watch.detector.views()
        assert (view.name, view.model, view.state) == ("rack", 'Rack 900 "Pro"', "on line")
        assert (view.charge, view.runtime_s, view.load) == (100, 2100, 23)

        nut.units["rack"] = Unit("OB DISCHRG", 80, 1500)
        await watch.look()
        assert watch.events == []  # one look is not a power failure
        assert watch.detector.interval_s == 10
        await watch.look(10)
        assert watch.titles() == ["UPS: power failed, running on battery, 80 % charge, 25 min left"]
        [event] = watch.events
        assert event.incident.severity is Severity.MAJOR and asks_no_model(event.incident)

        nut.units["rack"] = Unit("OB DISCHRG", 70, 1400)
        await watch.look(10)
        assert [e.notify for e in watch.events] == [False]  # new numbers are no news

        nut.units["rack"] = Unit("OL CHRG", 70)
        await watch.look(10)
        [event] = watch.events
        assert event.kind is EventKind.RECOVERED
        assert render(event)[0] == "Recovered: UPS: on line again"
        assert watch.detector.interval_s == 30


async def test_an_almost_empty_battery_is_critical_at_once() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OL CHRG LB", 9)  # charged again after a power cut
        await watch.look()
        assert watch.events == []
        nut.units["rack"] = Unit("OB DISCHRG", 30, 240)  # less than 5 minutes
        await watch.look()
        assert [e.incident.severity for e in watch.events] == [Severity.CRITICAL]
        assert watch.titles() == ["UPS: battery almost empty, 30 % charge, 4 min left"]
        nut.units["rack"] = Unit("OB CAL LB", 9, 60)  # a calibration is no power failure
        assert [s.subject for s in await watch.look()] == ["UPS battery", "UPS load"]


async def test_a_battery_to_replace_and_a_ups_without_numbers() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OL RB", None, None, None)
        await watch.look()
        await watch.look()
        assert watch.titles() == ["UPS battery: the battery must be replaced"]
        nut.units["rack"] = Unit("OB", None, None, None)
        await watch.look()
        await watch.look(10)
        assert watch.titles() == ["UPS: power failed, running on battery"]


async def test_a_high_load_after_five_minutes() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit(load=95)
        for _ in range(10):
            await watch.look()
            assert watch.events == []
        await watch.look()
        assert watch.titles() == ["UPS load: high load, 95 % load"]


async def test_a_refusal_and_stale_data_are_told_after_five_minutes() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        await watch.look()
        nut.units["rack"].error = "DATA-STALE"  # upsd or its driver was restarted
        await watch.look()
        nut.units["rack"].error = ""
        await watch.look()
        nut.units["rack"].error = "DRIVER-NOT-CONNECTED"
        for _ in range(10):
            await watch.look()
            assert watch.events == []
        await watch.look()
        assert watch.titles() == ["UPS connection: upsd has no contact to the UPS"]
        nut.units["rack"].error = ""
        await watch.look()
        assert [e.kind for e in watch.events] == [EventKind.RECOVERED]

        nut.refuse = True
        other = Watch(nut=f"127.0.0.1:{nut.port}")  # it never answered this one
        for _ in range(11):
            await other.look()
        [event] = [e for e in other.events if e.notify]
        assert "refuses this computer" in event.incident.title
        assert "Synology" in event.more
        nut.refuse = False
        await other.look()
        assert [e.kind for e in other.events] == [EventKind.RECOVERED]


async def test_each_of_two_ups_has_its_name() -> None:
    async with nut_server(Nut({"rack": Unit(), "desk": Unit()})) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        await watch.look()
        nut.units["desk"] = Unit("OB", 60, 900)
        await watch.look()
        await watch.look(10)
        assert watch.titles() == [
            "UPS desk: power failed, running on battery, 60 % charge, 15 min left"
        ]


async def test_apcupsd_on_battery() -> None:
    lines = [
        "APC      : 001,029,0701",
        "UPSNAME  : office",
        "STATUS   : ONBATT ",
        "MODEL    : Back-UPS 700",
        "LOADPCT  : 23.0 Percent",
        "BCHARGE  : 040.0 Percent",
        "TIMELEFT : 12.5 Minutes",
        "SERIALNO : 0000000000",
    ]

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        assert await reader.readexactly(8) == b"\x00\x06status"
        for text in lines:
            data = f"{text}\n".encode()
            writer.write(len(data).to_bytes(2, "big") + data)
        writer.write(b"\x00\x00")
        writer.close()

    async with serving(serve) as port:
        watch = Watch(nut=False, apcupsd=f"127.0.0.1:{port}")
        await watch.look()
        await watch.look(10)
        assert watch.titles() == ["UPS: power failed, running on battery, 40 % charge, 12 min left"]
        assert watch.detector.lines() == [
            "UPS office (Back-UPS 700): on battery, charge 40 %, 12 min left, load 23 %"
        ]


async def test_an_endless_answer_and_a_silent_one_end(monkeypatch: pytest.MonkeyPatch) -> None:
    async with nut_server(Nut(endless=True)) as nut:
        assert (await ASK(ups.NUT, "127.0.0.1", nut.port)).failure == ups.GARBAGE

    hang = asyncio.Event()

    async def silent(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await hang.wait()
        writer.close()

    monkeypatch.setattr(ups, "TIMEOUT_S", 0.2)
    async with serving(silent) as port:
        assert (await ASK(ups.APCUPSD, "127.0.0.1", port)).failure == ups.ABSENT
        hang.set()


async def test_auto_with_nobody_there_is_quiet() -> None:
    asked: list[str] = []

    async def nobody(kind: str, host: str, port: int) -> ups.Answer:
        asked.append(kind)
        return ups.Answer(failure=ups.ABSENT)

    mono = [0.0]
    detector = PowerDetector(Settings(), Store(":memory:"), clock=lambda: mono[0], ask=nobody)
    assert await detector.check() == []
    mono[0] = 599
    assert await detector.check() == [] and len(asked) == 2
    mono[0] = 600
    assert await detector.check() == [] and len(asked) == 4
    assert detector.views() == [] and detector.known == {}


async def test_a_power_failure_does_not_wait_for_the_end_of_a_boot() -> None:
    store = Store(":memory:")
    settle = Settle(SettleConfig(), store, [])
    store.add_host_event("boot", utcnow(), "host boot", "boot:1")
    async with nut_server(Nut()) as nut:
        watch = Watch(store, settle, nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OB", 90)
        await watch.look()
        await watch.look(10)
        assert watch.titles(), "held until the computer had started"


async def _crash_report(store: Store, **last_line: str) -> str:
    """The report of the restart, when the log of the boot before just ends. Its last minutes
    were lost with the power."""
    journal = FakeJournal()
    ended = utcnow() - timedelta(minutes=4)
    journal.previous = [line(ended, message="all is well", **last_line)]
    store.set_meta("crashes", f'{{"boot": "{OLD_DASHED}", "stopped": false}}')
    detector = CrashesDetector(
        CrashesSettings(),
        journal,  # type: ignore[arg-type]
        store,
        lambda *a: None,
        boot=BOOT,
        booted=utcnow(),
        pstore=Path("/nonexistent"),
        edac=Path("/nonexistent"),
    )
    [signal] = [s for s in await detector.check() if s.subject == "computer"]
    return signal.message


async def test_the_report_of_the_restart_says_that_the_power_had_failed() -> None:
    async with nut_server(Nut()) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OB", 42)
        await watch.look()
        await watch.look(10)
        nut.units["rack"] = Unit("OB", 38)  # the next 10 %
        await watch.look(10)
        since = datetime.now(UTC).astimezone()
        message = await _crash_report(watch.store)
        assert f"the power had failed at {since:%H:%M}" in message
        assert "the UPS battery was last at 38 %" in message
        # monaitoring did not run in the boot that ended last: that one is another story.
        assert "the power had" not in await _crash_report(watch.store, _BOOT_ID="c" * 32)

        # monaitoring was started again, then the power came back before the crash.
        watch = Watch(watch.store, nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OL", 40)
        await watch.look()
        assert "power" not in (await _crash_report(watch.store)).split(" A power cut")[0]


async def test_after_a_shutdown_the_first_look_ends_the_problem(tmp_path: Path) -> None:
    async with nut_server(Nut()) as nut:
        store = Store(tmp_path / "db")
        watch = Watch(store, nut=f"127.0.0.1:{nut.port}")
        nut.units["rack"] = Unit("OB", 12)
        await watch.look()
        await watch.look(10)
        [opened] = watch.events
        nut.units["rack"] = Unit("OL", 20)
        after = Watch(store, nut=f"127.0.0.1:{nut.port}")  # the program was started again
        back = opened.incident.opened_at + timedelta(minutes=40)
        after.detector.now = lambda: back
        await after.look()
        [event] = after.events
        assert event.kind is EventKind.RECOVERED
        assert event.incident.recovered_at == back
        assert event.incident.down_since == opened.incident.down_since


async def test_resolve_forgets_a_ups_that_is_gone() -> None:
    async with nut_server(Nut({"rack": Unit(), "old": Unit()})) as nut:
        watch = Watch(nut=f"127.0.0.1:{nut.port}")
        await watch.look()
        del nut.units["old"]
        for _ in range(11):
            await watch.look()
        [event] = watch.events
        assert event.incident.title == "UPS connection old: upsd does not list it any more"
        watch.engine.resolve_by_hand(event.incident.id, utcnow())
        await watch.look()
        assert [v.name for v in watch.detector.views()] == ["rack"]


def test_the_addresses() -> None:
    cfg = parse_config({"detectors": {"power": {"nut": "nas.test", "apcupsd": False}}})
    assert cfg.detectors.power.nut == ["nas.test"] and cfg.detectors.power.apcupsd is False
    with pytest.raises(ConfigError, match="power.nut: .*not an address"):
        parse_config({"detectors": {"power": {"nut": ["http://nas.test"]}}})


async def test_the_dashboard_and_the_metrics(tmp_path: Path) -> None:
    async with nut_server(Nut()) as nut:
        config = Config.model_validate(
            {
                "server": {"state_dir": str(tmp_path)},
                "metrics": {"enabled": True},
                "detectors": {"power": {"nut": f"127.0.0.1:{nut.port}", "apcupsd": False}},
            }
        )
        async with live_server(config) as live, raw_client(base_url=live.url) as client:
            monitor = live.monitor
            assert monitor.power is not None
            monitor.power.ask = ASK
            nut.units["rack"] = Unit("OB", 50, 600, 30)
            await monitor.power.check()
            [shown] = (await client.get("/api/overview")).json()["ups"]
            assert (shown["name"], shown["state"], shown["charge"]) == ("rack", "on battery", 50)
            text = (await client.get("/metrics")).text
            for sample in (
                'monaitoring_ups_on_battery{ups="rack"} 1.0',
                'monaitoring_ups_battery_charge_ratio{ups="rack"} 0.5',
                'monaitoring_ups_runtime_seconds{ups="rack"} 600.0',
                'monaitoring_ups_load_ratio{ups="rack"} 0.3',
            ):
                assert sample in text
            [area] = [a for a in coverage.collect(monitor).areas if a.id == "power"]
            assert (area.state, area.detail) == ("watching", "rack")


# -- the battery of a laptop ----------------------------------------------------------------
# Folders as those of real laptops (the tests of UPower, the fixtures of prometheus/procfs).

DAY = 86400.0


def supply(folder: Path, name: str, **files: object) -> None:
    (folder / name).mkdir(parents=True, exist_ok=True)
    for key, value in files.items():
        path = folder / name / key
        if value is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(f"{value}\n")


def thinkpad(folder: Path) -> None:
    """A full battery and the charger. `energy_full` above the design is real."""
    supply(folder, "AC", type="Mains", online=1)
    supply(
        folder,
        "BAT0",
        type="Battery",
        present=1,
        status="Not charging",
        capacity=98,
        energy_now=49450000,
        energy_full=50060000,
        energy_full_design=47520000,
        power_now=4830000,
        manufacturer="LGC",
        model_name="LNV-45N1",
        serial_number=38109,
    )


def pull(folder: Path, percent: int = 80, watts: int = 12) -> None:
    supply(folder, "AC", online=0)
    now = 50060000 * percent // 100
    supply(folder, "BAT0", status="Discharging", energy_now=now, power_now=watts * 1000000)


def plug(folder: Path) -> None:
    supply(folder, "AC", online=1)
    supply(folder, "BAT0", status="Charging")


class Laptop:
    """The detector on a folder, and the engine. The clock of the wall and the one of the
    looks move together."""

    def __init__(self, folder: Path, store: Store | None = None, **cfg: object) -> None:
        self.folder = folder
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.mono = 1000.0
        self.start = utcnow()
        self.slept = 0.0
        self.told: list[Event] = []  # messages, and the end of a problem
        self.detector = self.new(**cfg)

    def new(self, **cfg: object) -> PowerDetector:
        """As after a start of the program."""
        return PowerDetector(
            Settings.model_validate({"nut": False, "apcupsd": False} | cfg),
            self.store,
            boot=OLD_DASHED,
            now=lambda: self.start + timedelta(seconds=self.mono),
            clock=lambda: self.mono,
            battery_folder=self.folder,
            asleep=lambda: self.slept,
        )

    async def look(self, later: float = 30) -> None:
        self.mono += later
        for signal in await self.detector.check():
            self.told += [
                e for e in self.engine.process(signal) if e.notify or e.kind is EventKind.RECOVERED
            ]

    async def run(self, seconds: float, step: float = 30) -> list[str]:
        """The titles of what happened meanwhile."""
        before = len(self.told)
        for _ in range(round(seconds / step)):
            await self.look(step)
        return [e.incident.title for e in self.told[before:]]

    def coverage(self) -> str:
        assert self.detector.laptop
        return self.detector.laptop.learning()


async def test_messages_come_after_seven_days_plugged_in(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path)
    await laptop.run(6 * DAY, 60)
    assert "messages from " in laptop.coverage()
    pull(tmp_path)
    assert await laptop.run(3600) == []  # carried around
    plug(tmp_path)
    await laptop.run(8 * DAY, 60)
    assert laptop.coverage() == "messages are on"
    pull(tmp_path, 3)
    assert await laptop.run(60) == ["Battery: almost empty, 3 % charge, about 8 minutes left"]


async def test_a_computer_that_sleeps_never_learns_it(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path)
    for _ in range(4):
        await laptop.run(3 * DAY, 60)
        laptop.slept += 3600  # the lid was closed
    pull(tmp_path, 3)
    assert await laptop.run(3600) == []

    # A long time without a look starts it again too; a restart does not.
    plug(tmp_path)
    await laptop.run(4 * DAY, 60)
    laptop.detector = laptop.new()
    await laptop.run(4 * DAY, 60)
    assert laptop.coverage() == "messages are on"
    laptop.detector = laptop.new()
    laptop.mono += 3 * 3600
    await laptop.run(60)
    assert "plugged in since" in laptop.coverage()


async def test_a_night_on_battery_is_two_messages_and_a_recovery(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path, battery=True)
    await laptop.run(120)
    pull(tmp_path)
    assert await laptop.run(290, 10) == []  # somebody moved the plug
    assert await laptop.run(30, 10) == [
        "Battery: no power from the charger, 80 % charge, about 3 hours left"
    ]
    assert "set detectors.power.battery" not in laptop.told[-1].more  # written by hand
    assert laptop.detector.interval_s == 10
    pull(tmp_path, 10)
    assert await laptop.run(60, 10) == ["Battery: almost empty, 10 % charge, about 25 minutes left"]
    assert laptop.told[-1].incident.severity is Severity.CRITICAL
    plug(tmp_path)
    await laptop.run(300)
    assert [e.kind for e in laptop.told] == [
        EventKind.OPENED,
        EventKind.ESCALATED,
        EventKind.RECOVERED,
    ]
    assert render(laptop.told[-1])[0] == "Recovered: Battery: on the charger again"


async def test_a_server_hears_of_every_power_cut_until_it_sleeps(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path)
    await laptop.run(8 * DAY, 60)
    pull(tmp_path)
    [title] = await laptop.run(360)
    assert "no power from the charger" in title
    assert "set detectors.power.battery: false" in laptop.told[-1].more
    laptop.mono += 5 * 3600  # the battery was empty, and the power came back
    laptop.detector = laptop.new()
    plug(tmp_path)
    await laptop.run(3600)
    assert laptop.told[-1].kind is EventKind.RECOVERED
    pull(tmp_path)  # the next storm, on the same day
    assert title.partition(",")[0] in (await laptop.run(360))[0]
    plug(tmp_path)
    await laptop.run(3600)
    laptop.slept += 60  # the lid was closed: it is carried around
    await laptop.run(60)
    assert "plugged in since" in laptop.coverage()
    told = len(laptop.told)
    pull(tmp_path)
    await laptop.run(3600)
    assert len(laptop.told) == told


async def test_a_restart_on_battery_tells_nothing_twice(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path, Store(tmp_path / "db"), battery=True)
    await laptop.run(60)
    pull(tmp_path, 4)
    assert len(await laptop.run(30)) == 1
    message = await _crash_report(laptop.store)
    assert "the power had failed at" in message and "and the battery was last at 4 %" in message
    laptop.detector = laptop.new(battery=True)  # also after kill -9: nothing was saved since
    assert await laptop.run(600) == []
    laptop.detector = laptop.new(battery=True)
    plug(tmp_path)
    await laptop.run(300)
    assert [e.kind for e in laptop.told] == [EventKind.OPENED, EventKind.RECOVERED]


async def test_false_closes_what_is_open(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path, battery=True)
    pull(tmp_path, 4)
    await laptop.run(30)
    off = laptop.new(battery=False)
    assert off.laptop is None and off.not_watched("power:Battery")
    assert await off.check() == []
    # YAML reads `on` and `off` as true and false.
    for written, value in (("on", True), ("off", False), ("auto", "auto")):
        text = f"detectors: {{power: {{battery: {written}}}}}"
        assert parse_config(yaml.safe_load(text)).detectors.power.battery == value


async def test_a_charger_that_is_too_weak_is_critical(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    laptop = Laptop(tmp_path, battery=True)
    supply(tmp_path, "BAT0", status="Discharging", energy_now=4000000)
    [title] = await laptop.run(30)
    assert title.startswith("Battery: almost empty although plugged in, 8 % charge")


async def test_what_counts_as_plugged_in(tmp_path: Path) -> None:
    """As systemd does it, and missing files are "not known"."""
    supply(tmp_path, "BAT0", type="Battery", status="Not charging", capacity=60)
    supply(tmp_path, "hidpp_0", type="Battery", scope="Device", status="Discharging", capacity=3)
    supply(tmp_path, "BAT1", type="Battery", present=0, status="Discharging")
    got = battery.read(tmp_path)
    assert (got.plugged, got.charge, got.health) == (True, 60, None)
    supply(tmp_path, "BAT0", status="Discharging")
    assert battery.read(tmp_path).plugged is False
    # A USB-C port that powers a phone is no charger.
    supply(tmp_path, "ucsi", type="USB", online=1)
    supply(tmp_path, "ucsi/device/typec/port0", power_role="[source] sink")
    assert battery.read(tmp_path).plugged is False
    supply(tmp_path, "ucsi/device/typec/port0", power_role="source [sink]")
    assert battery.read(tmp_path).plugged is True
    supply(tmp_path, "ucsi", online=0)
    supply(tmp_path, "BAT0", status=None, capacity="?")
    assert (battery.read(tmp_path).plugged, battery.read(tmp_path).charge) == (None, None)


async def test_two_batteries_are_one(tmp_path: Path) -> None:
    for name, now, full, design in (("BAT0", 5, 20, 24), ("BAT1", 45, 60, 56)):
        supply(tmp_path, name, type="Battery", status="Unknown")
        supply(tmp_path, name, charge_now=now, charge_full=full, charge_full_design=design)
    got = battery.read(tmp_path)
    assert got.charge == 62.5 and got.health == 100


def test_a_minus_is_no_amount_but_a_drain_may_have_one(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    supply(tmp_path, "BAT0", energy_full=-1, capacity=-5, power_now=-12000000)
    got = battery.read(tmp_path)
    assert (got.charge, got.health, got.drain) == (None, None, 12000000)


async def test_a_worn_battery_is_told_once(tmp_path: Path) -> None:
    thinkpad(tmp_path)
    supply(tmp_path, "BAT0", energy_full=20000000)
    laptop = Laptop(tmp_path, battery=True)
    assert await laptop.run(DAY - 60, 60) == []
    assert await laptop.run(600, 60) == [
        "Battery wear: it holds only 42 % of what it held when new"
    ]
    laptop.engine.resolve_by_hand(laptop.told[-1].incident.id, laptop.detector.now())
    laptop.detector = laptop.new(battery=True)
    assert await laptop.run(3 * DAY, 60) == []


async def test_files_that_hang_stop_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()
    calls: list[int] = []

    def hang(folder: Path) -> battery.Reading:
        calls.append(1)
        release.wait(30)
        return battery.Reading()

    monkeypatch.setattr(battery, "read", hang)
    monkeypatch.setattr(battery, "WAIT_S", 0.05)
    laptop = Laptop(tmp_path)
    await laptop.look()
    await laptop.look()
    assert len(calls) == 1 and laptop.detector.laptop and laptop.detector.laptop.silent
    release.set()


async def test_the_laptop_on_the_dashboard_and_in_the_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    thinkpad(tmp_path / "supply")
    pull(tmp_path / "supply", 50)
    monkeypatch.setattr(battery, "FOLDER", tmp_path / "supply")
    config = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "metrics": {"enabled": True},
            "detectors": {"power": {"battery": True, "nut": False, "apcupsd": False}},
        }
    )
    async with live_server(config) as live, raw_client(base_url=live.url) as client:
        monitor = live.monitor
        assert monitor.power is not None
        await monitor.power.check()
        [shown] = (await client.get("/api/overview")).json()["ups"]
        assert (shown["name"], shown["laptop"], shown["state"]) == ("laptop", True, "on battery")
        assert (shown["charge"], round(shown["health"])) == (50, 105)
        text = (await client.get("/metrics")).text
        assert 'monaitoring_ups_on_battery{ups="laptop"} 1.0' in text
        [area] = [a for a in coverage.collect(monitor).areas if a.id == "power"]
        assert (area.state, area.detail) == ("watching", "laptop battery: messages are on")
        assert monitor.power_lines()[0].startswith("Battery of this computer (LNV-45N1): on")


# -- one message for a power failure (powerhold.py) --------------------------------------


class Home:
    """A server on a UPS: the whole program without its loops. The clock of the power
    detector is moved by hand."""

    def __init__(self, tmp_path: Path, client: httpx.AsyncClient, store: Store) -> None:
        config = Config.model_validate(
            {
                "server": {"state_dir": str(tmp_path)},
                "probes": [
                    {"name": "near", "url": "http://127.0.0.1:9"},
                    {"name": "far", "url": "http://192.0.2.10"},
                ],
                "detectors": {"power": {"apcupsd": False, "battery": False}},
            }
        )
        self.monitor = Monitor(config, store, client)
        assert self.monitor.power is not None
        self.power = self.monitor.power
        self.later = timedelta()
        self.power.now = lambda: utcnow() + self.later

    def power_is(self, state: str) -> None:
        self.power.ask = _says(state)

    async def look(self, later: float = 10) -> None:
        self.later += timedelta(seconds=later)
        self.power.clock = lambda: self.later.total_seconds() + 1000
        await self.monitor.emit_together(await self.power.check())

    async def fails(self, source: str, subject: str, **more: object) -> None:
        await self._emit(source, subject, SignalStatus.FAILING, **more)

    async def answers(self, source: str, subject: str) -> None:
        await self._emit(source, subject, SignalStatus.OK)

    async def _emit(self, source: str, subject: str, status: SignalStatus, **more: object) -> None:
        await self.monitor.emit(
            Signal(source=source, subject=subject, status=status, **more)  # type: ignore[arg-type]
        )

    def open(self) -> list[str]:
        """What has an incident, besides the UPS."""
        found = self.monitor.store.list_incidents()
        return sorted(s for i in found for s in i.affected if not s.startswith("UPS"))

    def recovered(self) -> str:
        """The body of "Recovered" of the UPS, a few minutes after its second look."""
        sent = self.monitor.engine.sweep(utcnow() + self.later + timedelta(seconds=130))
        [event] = [e for e in sent if e.kind is EventKind.RECOVERED]
        return render(event)[1]


def _says(state: str) -> Callable[[str, str, int], Awaitable[ups.Answer]]:
    async def ask(kind: str, host: str, port: int) -> ups.Answer:
        if state == "silent":
            return ups.Answer(failure=ups.ABSENT)
        unit = ups.Reading("rack", "", frozenset(state.split()), 80, 900, 20)
        return ups.Answer(units=(unit,))

    return ask


@contextlib.asynccontextmanager
async def home(tmp_path: Path, store: Store | None = None) -> AsyncIterator[Home]:
    async with httpx.AsyncClient() as client:
        yield Home(tmp_path, client, store or Store(":memory:"))


async def _power_fails(house: Home) -> None:
    house.power_is("OB DISCHRG")
    await house.look()
    await house.look()


async def _power_is_back(house: Home) -> None:
    house.power_is("OL CHRG")
    await house.look()
    await house.look()


async def test_only_what_is_outside_waits_for_a_power_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module, "resolver_elsewhere", lambda: True)
    async with home(tmp_path) as house:
        await _power_fails(house)
        props = {"Where": "/mnt/nas", "What": "nas:/x", "Type": "nfs4"}
        await house.monitor.emit(
            unit_signal("mnt-nas.mount", "x", words("mnt-nas.mount", props), ts=utcnow())
        )
        for source, subject in (("probe", "far"), ("dns", "example.org"), ("vpn", "wg0")):
            await house.fails(source, subject)
        await house.fails("network", "internet")
        await house.fails("disk", "/mnt/media", outside=True)
        assert house.open() == []
        await house.fails("probe", "near")
        await house.fails("disk", "/")
        await house.fails("systemd", "app.service")
        await house.fails("probe", "far", severity=Severity.INFO)
        assert house.open() == ["/", "app.service", "far", "near"]


async def test_what_is_back_in_time_is_only_named_in_the_recovery(tmp_path: Path) -> None:
    async with home(tmp_path) as house:
        await _power_fails(house)
        since = (utcnow() - timedelta(minutes=12)).isoformat()
        await house.fails("network", "internet", details={"since": since})
        for name in ("router", "switch", "nas", "printer", "camera", "tv", "phone", "pi"):
            await house.fails("network", name)
            await house.fails("network", name)  # every look says it again
        await house.fails("probe", "far", cause_marker=OUTAGE_MARKER, message="HTTP 500")
        await house.answers("network", "internet")
        assert house.open() == []
        await _power_is_back(house)
        body = house.recovered()
        assert (
            "Also failed in that time: internet, router, switch, nas, printer and 4 more. "
            "No internet for 12 min. What is still broken in 10 minutes gets its own message."
        ) in body
        assert "far" not in body  # it only failed with the internet
        [incident] = house.monitor.store.list_incidents()
        history = [r.message for r in house.monitor.store.signals_for(incident.id)]
        assert "HTTP 500" in history and "answers again" in history


async def test_what_is_not_back_after_ten_minutes_is_told_once(tmp_path: Path) -> None:
    async with home(tmp_path) as house:
        await house.fails("network", "cable of eth9")  # before: stays as it was
        await _power_fails(house)
        await house.fails("network", "cable of eth9")
        await house.fails("probe", "far")
        await _power_is_back(house)
        await house.look(500)
        await house.fails("probe", "far")
        assert house.open() == ["cable of eth9"]
        await house.look(120)
        await house.fails("probe", "far")
        await house.fails("probe", "far")
        assert house.open() == ["cable of eth9", "far"]
        assert [i.affected for i in house.monitor.store.list_incidents()].count(["far"]) == 1


async def test_a_hold_ends_two_hours_after_the_power_failed(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    async with home(tmp_path, store) as house:
        await _power_fails(house)
        for _ in range(11):
            await house.look(600)
        await house.fails("network", "nas")
        assert house.open() == []
        await house.look(600)
        await house.look()  # still on battery: that is no new power failure
        await house.fails("network", "nas")
        assert house.open() == ["nas"]
        later = house.later
    async with home(tmp_path, store) as house:  # nor is it after a restart
        house.later = later
        await _power_fails(house)
        await house.fails("probe", "far")
        assert house.open() == ["far", "nas"]
        await _power_is_back(house)
        await house.fails("network", "switch")
        assert "switch" in house.open()
        await _power_fails(house)  # a new one
        await house.fails("network", "printer")
        assert "printer" not in house.open()


async def test_the_hold_survives_a_restart(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    async with home(tmp_path, store) as house:
        await _power_fails(house)
        await _power_is_back(house)
        # The end is written in full here, not the one of up to a minute before.
        assert house.power.hold.until is not None
        kept = json.loads(store.meta("power_hold") or "{}")["until"]
        assert kept == house.power.hold.until.isoformat()
    async with home(tmp_path, store) as house:  # also after kill -9
        await house.fails("probe", "far")
        assert house.open() == []


async def test_a_ups_that_stops_answering_on_battery_is_believed_for_ten_minutes(
    tmp_path: Path,
) -> None:
    async with home(tmp_path) as house:
        await _power_fails(house)
        house.power_is("silent")
        for _ in range(10):
            await house.look(55)
        await house.fails("probe", "far")
        assert house.open() == []
        await house.look(60)
        await house.fails("probe", "far")
        assert house.open() == ["far"]


async def test_a_power_cut_that_was_never_told_holds_nothing(tmp_path: Path) -> None:
    async with home(tmp_path) as house:
        house.power_is("OB")
        await house.look()  # one look is no message
        house.power_is("OL")
        await house.look()
        await house.fails("probe", "far")
        assert house.open() == ["far"]


def test_which_website_and_name_server_are_on_another_computer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    names = SystemResolver()
    names.found = {"nas.test": ["192.0.2.20"], "me.test": ["127.0.0.1"]}
    probes = [
        ProbeConfig(name=n, url=u)  # type: ignore[arg-type]
        for n, u in (
            ("lo", "http://localhost:1"),
            ("nas", "http://nas.test"),
            ("me", "http://me.test"),
            ("unknown", "http://printer.test"),
        )
    ]
    web = HttpProbeDetector(probes, None, Store(":memory:"), names=names)  # type: ignore[arg-type]
    assert [web.elsewhere(p.name) for p in probes] == [False, True, False, True]

    own, upstream = tmp_path / "resolv.conf", tmp_path / "upstream.conf"
    monkeypatch.setattr(powerhold, "RESOLV", own)
    monkeypatch.setattr(powerhold, "UPSTREAM", upstream)
    own.write_text("nameserver 127.0.0.1\n")
    assert not powerhold.resolver_elsewhere()
    own.write_text("nameserver 127.0.0.53\n")  # systemd-resolved passes on to the router
    upstream.write_text("nameserver 192.0.2.1\n")
    assert powerhold.resolver_elsewhere()


def test_a_folder_of_another_computer_is_outside() -> None:
    table = {
        "/": Mount("/", "8:1", "/", "ext4", "/dev/sda1"),
        "/mnt/nas": Mount("/mnt/nas", "0:50", "/", "nfs4", "nas:/x"),
    }
    assert resources._on_network("/mnt/nas/films", table)
    assert not resources._on_network("/mnt/disk", table)


HELD = {"subject": "nas", "source": "probe", "ts": "2026-01-03T12:00:00+00:00", "message": "gone"}
HELD |= {"outage": False, "since": None, "back": None, "noted": False, "back_noted": False}


@pytest.mark.parametrize(
    "damage",
    [
        {"until": "2026-01-03T12:00:00"},
        {"began": ""},
        {"held": {"probe:nas": {"subject": "nas"}}},
        {"held": {"probe:nas": HELD | {"ts": "soon"}}},
        {"held": {"probe:nas": HELD | {"back": "2026-01-03T12:00:00"}}},
    ],
)
def test_a_damaged_row_holds_nothing_and_breaks_nothing(damage: dict[str, object]) -> None:
    store = Store(":memory:")
    now = datetime(2026, 1, 3, 12, tzinfo=UTC)
    row = {"until": (now + timedelta(minutes=5)).isoformat(), "told": True, "back": False}
    row |= {"began": now.isoformat(), "incident": 1, "held": {}} | damage
    store.set_meta(powerhold.META, json.dumps(row))
    hold = powerhold.PowerHold(store, lambda: now)
    assert not hold.holding() and hold.held == {}
    hold.looked(on_battery=True, told=True, back=False)
    hold.note(1)
    assert hold.holding()
