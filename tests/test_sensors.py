"""Temperatures and fans: the reader (sensors.py) and the rules (detectors/sensors.py), with
made-up hwmon folders."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring.config import NotifyRules, parse_config
from monaitoring.config import SensorsDetector as Settings
from monaitoring.config_errors import ConfigError
from monaitoring.coverage import collect
from monaitoring.dashboard import services
from monaitoring.detectors.sensors import FAN_SUBJECT, HOT_SUBJECT, META, SensorsDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.evidence import format_vitals
from monaitoring.host import VitalsReader
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import render
from monaitoring.sensors import MAX_FANS, MAX_SENSORS, Reading, SensorReader
from monaitoring.store import Store

from .conftest import live_server, raw_client
from .test_coverage import make_config, watching


class Machine:
    """A made-up computer: /sys/class/hwmon, /sys/devices/system/cpu, /proc."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.hwmon = root / "hwmon"
        self.cpu = root / "cpu"
        self.proc = root / "proc"
        self.model = root / "model"
        for folder in (self.hwmon, self.cpu, self.proc):
            folder.mkdir(parents=True)
        self.number = 0
        self.cpus = 4
        self.busy = 0.0  # share of the time in which all the processors work
        self.idle = self.total = 0.0
        self.tick(60)

    def chip(
        self,
        name: str,
        temps: list[tuple[str, int | None, int | None]] | None = None,
        *,
        fans: list[tuple[str, int]] | None = None,
        address: str = "",
        pci_class: str = "",
        folder: int | None = None,
        namespace: str = "",
    ) -> Path:
        """`temps`: (label or "", °C or None for no file, crit in °C or None)."""
        number = self.number if folder is None else folder
        self.number += 1
        at = self.hwmon / f"hwmon{number}"
        at.mkdir()
        (at / "name").write_text(f"{name}\n")
        if address or pci_class or namespace:
            device = self.root / "devices" / (address or f"dev{number}")
            device.mkdir(parents=True, exist_ok=True)
            if pci_class:
                (device / "class").write_text(pci_class)
            if namespace:  # an NVMe controller: a class device with a link to its PCI device
                controller = self.root / "devices" / f"nvme{number}"
                (controller / f"nvme{number}n1").mkdir(parents=True)
                (controller / "device").symlink_to(device)
                device = controller
            (at / "device").symlink_to(device)
        for i, (label, value, crit) in enumerate(temps or [], 1):
            if label:
                (at / f"temp{i}_label").write_text(f"{label}\n")
            if value is not None:
                (at / f"temp{i}_input").write_text(f"{value * 1000}\n")
            if crit is not None:
                (at / f"temp{i}_crit").write_text(f"{crit * 1000}\n")
        for i, (label, rpm) in enumerate(fans or [], 1):
            if label:
                (at / f"fan{i}_label").write_text(f"{label}\n")
            (at / f"fan{i}_input").write_text(f"{rpm}\n")
        return at

    def throttle(self, package_ms: int, cpus: int = 2, package: int = 0, first: int = 0) -> None:
        for n in range(first, first + cpus):
            at = self.cpu / f"cpu{n}"
            (at / "thermal_throttle").mkdir(parents=True, exist_ok=True)
            (at / "topology").mkdir(exist_ok=True)
            (at / "thermal_throttle/package_throttle_total_time_ms").write_text(str(package_ms))
            (at / "topology/physical_package_id").write_text(str(package))

    def tick(self, seconds: float) -> None:
        self.total += seconds * 100 * self.cpus
        self.idle += seconds * 100 * self.cpus * (1 - self.busy)
        self.write_stat()

    def write_stat(self) -> None:
        busy = int(self.total - self.idle)
        (self.proc / "stat").write_text(f"cpu  {busy} 0 0 {int(self.idle)} 0 0 0 0\n")

    def reader(self, **more: Any) -> SensorReader:
        return SensorReader(self.hwmon, self.cpu, self.model, **more)


class Run:
    """The detector and the engine, with a clock of their own."""

    def __init__(self, machine: Machine, store: Store | None = None, **settings: Any) -> None:
        self.machine = machine
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.now = 1000.0
        self.days = 0.0  # added to the clock on the wall
        self.watched: set[str] | None = set()
        self.settings = Settings.model_validate(settings)
        self.events: list[Event] = []
        self.restart()

    def restart(self) -> None:
        self.engine = Engine(self.store, NotifyRules())
        self.detector = SensorsDetector(
            self.settings,
            self.machine.reader(),
            self.store,
            watched_drives=lambda: self.watched,
            close=self.close,
            clock=lambda: self.now,
            wall=lambda: 1_800_000_000 + self.now + self.days * 86400,
            proc=self.machine.proc,
            cpus=self.machine.cpus,
        )

    def close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.events += self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())

    async def minutes(self, number: int) -> list[Event]:
        """One check every minute. Returns what a channel sends, which leaves out `info`."""
        before = len(self.events)
        for _ in range(number):
            self.now += 60
            self.machine.tick(60)
            for signal in await self.detector.check():
                self.events += self.engine.process(signal)
            self.detector.handed_over()
        new = [e for e in self.events[before:] if e.notify]
        return [e for e in new if e.incident.severity is not Severity.INFO]

    def recovered(self) -> list[Event]:
        later = utcnow() + timedelta(hours=1)
        return [e for e in self.engine.sweep(later) if e.kind is EventKind.RECOVERED]

    def told(self) -> str:
        said = [render(e) for e in self.events if e.notify]
        return "\n".join(f"{title}\n{body}" for title, body, _ in said)


def put(chip: Path, sensor: str, value: int | str) -> None:
    (chip / f"{sensor}_input").write_text(f"{value}\n")


def release(fifo: Path) -> None:
    """Lets a thread that waits to open the fifo end."""
    with open(fifo, "w"):
        pass


async def read(machine: Machine, doubled: set[str] | None = None) -> Reading:
    return await machine.reader().read(set() if doubled is None else doubled)


def keys(reading: Reading) -> list[str]:
    return sorted(t.key for t in reading.temperatures)


# -- the reading -------------------------------------------------------------------------------


async def test_amd_with_tdie_judges_tdie_and_not_tctl(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 97, None), ("Tdie", 70, None)])
    found = {t.key: t for t in (await read(machine)).temperatures}
    assert found["k10temp/Tdie"].judged and not found["k10temp/Tdie"].aside
    assert not found["k10temp/Tctl"].judged and found["k10temp/Tctl"].aside
    run = Run(machine)
    assert await run.minutes(20) == []


async def test_what_cannot_be_read_is_missing_and_nothing_more(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("coretemp", [("Package id 0", 50, 100), ("Core 0", None, None)])
    (chip / "temp2_input").mkdir()  # a file that cannot be read
    machine.chip("nct6798", [("SYSTIN", -60, None), ("AUXTIN0", 127, None), ("CPUTIN", 0, None)])
    put(chip, "temp3", "not a number")
    found = {t.key: t.celsius for t in (await read(machine)).temperatures}
    assert found["coretemp/Package id 0"] == 50
    assert found["coretemp/Core 0"] is None and found["coretemp/temp3"] is None
    assert [v for k, v in found.items() if k.startswith("nct")] == [None, None, None]


async def test_a_limit_of_the_device_counts_only_when_it_can_be_one(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("jc42", [("", 40, 0)])
    machine.chip("nvme", [("Composite", 40, 65261)])
    assert [t.crit for t in (await read(machine)).temperatures] == [None, None]


async def test_two_equal_chips_keep_their_keys_after_a_reboot(tmp_path: Path) -> None:
    keys_of = []
    for number, order in enumerate([(0, 1, 2, 3), (3, 2, 1, 0)]):
        machine = Machine(tmp_path / str(number))
        a, b, c, d = order
        machine.chip(
            "nvme", [("Composite", 40, 85)], address="0000:01:00.0", namespace="y", folder=a
        )
        machine.chip(
            "nvme", [("Composite", 40, 85)], address="0000:02:00.0", namespace="y", folder=b
        )
        bus = 7 * number  # the driver of a graphics card was faster and took the numbers
        machine.chip("spd5118", [("", 40, 85)], address=f"{bus}-0051", folder=c)
        machine.chip("spd5118", [("", 40, 85)], address=f"{bus}-0053", folder=d)
        keys_of.append(keys(await read(machine)))
    assert keys_of[0] == keys_of[1]
    assert keys_of[0] == [
        "nvme@0000:01:00.0/Composite",
        "nvme@0000:02:00.0/Composite",
        "spd5118@0051/temp1",
        "spd5118@0053/temp1",
    ]


async def test_a_key_does_not_change_when_one_of_two_chips_is_gone(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("spd5118", [("", 40, 85)], address="0-0051")
    second = machine.chip("spd5118", [("", 40, 85)], address="0-0053")
    run = Run(machine)
    await run.minutes(1)
    shutil.rmtree(second)
    run.restart()
    await run.minutes(1)
    assert [s.key for s in run.detector.sensors] == ["spd5118@0051/temp1"]


async def test_graphics_cards_are_left_out(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("amdgpu", [("edge", 100, 100)], address="0000:03:00.0", pci_class="0x030000")
    assert (await read(machine)).temperatures == ()


async def test_a_device_that_sleeps_is_not_read(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("mlx5", [("", 40, 100)], address="0000:04:00.0", pci_class="0x020000")
    (chip / "device/power").mkdir()
    (chip / "device/power/runtime_status").write_text("suspended\n")
    reading = await read(machine)
    assert reading.temperatures == () and reading.units == {"mlx5": "other"}


async def test_drivetemp_is_never_opened(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("drivetemp")
    for name in ("temp1_input", "temp1_crit", "temp1_label"):
        os.mkfifo(chip / name)  # opening it would hang
    started = time.monotonic()
    reading = await read(machine)
    assert reading.temperatures == () and reading.hung == ()
    assert reading.units == {"drivetemp": "drive"}
    assert time.monotonic() - started < 30


async def test_a_chip_that_hangs_takes_nothing_from_the_others(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    broken = machine.chip("nct6798")
    os.mkfifo(broken / "temp1_input")
    machine.chip("coretemp", [("Package id 0", 50, 100)])
    reader = machine.reader(wait_s=0.2)
    for _ in range(2):
        reading = await reader.read(set())
        assert reading.hung == ("nct6798",)
        assert keys(reading) == ["coretemp/Package id 0"]
    release(broken / "temp1_input")


async def test_a_stop_while_a_read_hangs_takes_seconds(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    broken = machine.chip("nct6798")
    os.mkfifo(broken / "temp1_input")
    task = asyncio.create_task(machine.reader(wait_s=60).read(set()))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 30)
    release(broken / "temp1_input")


async def test_a_virtual_machine_has_nothing_and_says_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    machine = Machine(tmp_path)
    machine.hwmon.rmdir()
    run = Run(machine)
    with caplog.at_level(logging.INFO):
        assert await run.minutes(30) == []
    assert caplog.text == ""
    assert run.detector.sensors == [] and run.detector.fans == []


async def test_no_more_than_the_limits_are_kept(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    for package in range(2):
        machine.chip(
            "coretemp",
            [(f"Package id {package}" if i == 0 else f"Core {i}", 40, 100) for i in range(65)],
            address=f"coretemp.{package}",
        )
    machine.chip("spd5118", [("", 40, 85)])
    machine.chip("nct6798", fans=[("", 900)] * 40)
    reading = await read(machine)
    assert len(reading.temperatures) == MAX_SENSORS and len(reading.fans) == MAX_FANS
    found = keys(reading)
    assert "coretemp@coretemp.0/Package id 0" in found
    assert "coretemp@coretemp.1/Package id 1" in found
    assert "spd5118/temp1" in found


# -- the processor -----------------------------------------------------------------------------


async def test_hot_and_busy_for_an_hour_says_nothing(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.busy = 0.9
    machine.chip("k10temp", [("Tctl", 95, None)])
    run = Run(machine)
    assert await run.minutes(60) == []
    assert run.detector.sensors[0].hot  # marked on the dashboard


@pytest.mark.parametrize(
    ("cpus", "working", "told"),
    [
        (32, 8, 0),  # a game or a build on a quarter of them: hot on purpose
        (32, 3, 1),
        (16, 2, 0),
        (4, 1.1, 0),
        (4, 0.9, 1),
        (2, 1, 0),
        (1, 0.6, 0),
        (1, 0.4, 1),
    ],
)
async def test_what_little_to_do_means(
    tmp_path: Path, cpus: int, working: float, told: int
) -> None:
    machine = Machine(tmp_path)
    machine.cpus, machine.busy = cpus, working / cpus
    machine.chip("k10temp", [("Tctl", 95, None)])
    assert len(await Run(machine).minutes(30)) == told


async def test_without_the_load_nothing_is_said(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 95, None)])
    (machine.proc / "stat").unlink()
    run = Run(machine)
    run.machine.write_stat = lambda: None  # type: ignore[method-assign]
    assert await run.minutes(30) == []


async def test_hot_and_idle_is_told_once_after_five_minutes(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.busy = 0.1
    chip = machine.chip("coretemp", [("Package id 0", 97, 100)])
    run = Run(machine)
    assert await run.minutes(5) == []
    [opened] = await run.minutes(1)
    assert opened.kind is EventKind.OPENED and opened.incident.severity is Severity.MAJOR
    title, body, _ = render(opened)
    assert title == "The computer is too hot: processor 97 °C"
    assert "The computer has little to do, so its cooling seems to fail. Check that" in body
    assert body.count("97 °C") == 0  # the title says it
    assert await run.minutes(30) == []
    put(chip, "temp1", 89_000)  # 6 degrees below the number that counts (95)
    assert await run.minutes(5) == []
    assert run.recovered() == []
    await run.minutes(1)
    assert [e.incident.title for e in run.recovered()] == [title]
    assert await run.minutes(10) == []


async def test_between_the_two_numbers_the_incident_stays(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("coretemp", [("Package id 0", 96, 100)])
    run = Run(machine)
    assert len(await run.minutes(6)) == 1
    put(chip, "temp1", 92_000)
    assert await run.minutes(30) == []
    [incident] = run.store.list_incidents()
    assert incident.state is IncidentState.OPEN


async def test_a_short_peak_and_one_good_value_say_nothing(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("k10temp", [("Tctl", 92, None)])
    run = Run(machine)
    for _ in range(5):
        assert await run.minutes(5) == []
        put(chip, "temp1", 60_000)
        assert await run.minutes(1) == []
        put(chip, "temp1", 92_000)
    put(chip, "temp1", 200_000)  # nonsense
    assert await run.minutes(10) == []


async def test_the_load_is_that_of_the_last_five_minutes(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.busy = 1.0
    machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    assert await run.minutes(60) == []
    machine.busy = 0.0  # the work ends and it stays hot: the cooling does not work
    assert await run.minutes(2) == []
    assert len(await run.minutes(2)) == 1


async def test_a_gap_starts_the_time_anew(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    assert await run.minutes(3) == []
    run.now += 8 * 3600  # the computer slept
    assert await run.minutes(5) == []
    assert len(await run.minutes(1)) == 1


async def test_a_restart_neither_tells_twice_nor_ends_early(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    assert len(await run.minutes(6)) == 1
    run.restart()
    assert await run.minutes(10) == []
    run.restart()
    put(chip, "temp1", 50_000)
    await run.minutes(5)
    assert run.recovered() == []
    await run.minutes(1)
    assert len(run.recovered()) == 1
    assert run.store.meta(META) is not None


async def test_a_value_that_is_missing_ends_nothing(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    assert len(await run.minutes(6)) == 1
    (chip / "temp1_input").unlink()
    assert await run.minutes(30) == []
    assert run.recovered() == []


async def test_a_crash_before_the_engine_has_it_loses_nothing(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    await run.minutes(5)
    run.now += 60
    machine.tick(60)
    assert await run.detector.check()  # and nobody takes it
    run.restart()
    assert len(await run.minutes(6)) == 1


async def test_resolved_by_hand_is_told_again_if_it_lasts(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 96, None)])
    run = Run(machine)
    [first] = await run.minutes(6)
    run.engine.resolve_by_hand(first.incident.id, utcnow())
    [again] = await run.minutes(7)
    assert again.incident.id != first.incident.id


# -- a processor that slows down ----------------------------------------------------------------


class Slowing(Run):
    """An Intel processor at work that slows itself down for a share of the time."""

    def __init__(self, machine: Machine, **settings: Any) -> None:
        machine.busy = 1.0
        machine.chip("coretemp", [("Package id 0", 99, 100)])
        machine.throttle(0)
        self.spent = 0
        super().__init__(machine, **settings)

    async def at(self, share: float, minutes: int) -> list[Event]:
        told = []
        for _ in range(minutes):
            self.spent += int(share * 60_000)
            self.machine.throttle(self.spent)
            told += await self.minutes(1)
        return told


@pytest.mark.parametrize(("share", "told"), [(0.4, 0), (0.6, 1)])
async def test_slowing_down(tmp_path: Path, share: float, told: int) -> None:
    run = Slowing(Machine(tmp_path))
    events = await run.at(share, 30)
    assert len(events) == told
    if told:
        assert events[0].incident.severity is Severity.MINOR
        title, body, _ = render(events[0])
        assert title.endswith("The computer is too hot: processor slows itself down (99 °C)")
        assert "in every long job" in body and "99 °C" not in body
        await run.at(0, 20)
        assert len(run.recovered()) == 1


async def test_slowing_down_is_told_once_and_then_only_shown(tmp_path: Path) -> None:
    run = Slowing(Machine(tmp_path))
    assert len(await run.at(0.8, 20)) == 1
    await run.at(0, 20)
    run.recovered()
    for _ in range(3):  # the next long jobs
        run.days += 9
        run.restart()
        assert await run.at(0.8, 20) == []
        [shown] = [i for i in run.store.list_incidents() if i.state is IncidentState.OPEN]
        assert shown.severity is Severity.INFO
        await run.at(0, 20)
        run.recovered()
    run.days += 31
    assert len(await run.at(0.8, 20)) == 1


async def test_the_cooling_fails_while_slowing_down_is_only_shown(tmp_path: Path) -> None:
    run = Slowing(Machine(tmp_path))
    assert len(await run.at(0.8, 20)) == 1
    await run.at(0, 20)
    run.recovered()
    assert await run.at(0.8, 20) == []
    run.machine.busy = 0.0  # the job ends, and it stays hot
    [told] = await run.at(0.8, 10)
    assert told.incident.severity is Severity.MAJOR
    assert told.incident.title == "The computer is too hot: processor 99 °C"


async def test_throttling_of_the_second_socket_counts(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    run = Run(machine)
    events = []
    for minute in range(15):
        machine.throttle(0, package=0)
        machine.throttle(minute * 50_000, package=1, first=2)
        events += await run.minutes(1)
    assert len(events) == 1


# -- other parts -------------------------------------------------------------------------------


async def test_a_raspberry_pi_at_work(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.busy = 1.0
    machine.model.write_bytes(b"Raspberry Pi 5 Model B Rev 1.0\x00")
    chip = machine.chip("cpu_thermal", [("", 82, 110)])
    run = Run(machine)
    [opened] = await run.minutes(6)
    assert opened.incident.severity is Severity.MINOR
    title, body, _ = render(opened)
    assert title == "The computer is too hot: processor slows itself down (82 °C)"
    assert "A Raspberry Pi does so from 80 °C. Give it more air, a heat sink or a fan." in body
    put(chip, "temp1", 76_000)
    assert await run.minutes(20) == []
    assert run.recovered() == []
    [incident] = run.store.list_incidents()
    assert incident.title == title  # nothing about 76 degrees: it does not slow down there
    put(chip, "temp1", 70_000)
    await run.minutes(6)
    assert len(run.recovered()) == 1
    put(chip, "temp1", 82_000)
    assert await run.minutes(20) == []  # told once


async def test_a_raspberry_pi_with_little_to_do(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.model.write_bytes(b"Raspberry Pi 5 Model B Rev 1.0\x00")
    machine.chip("cpu_thermal", [("", 82, 110)])
    [opened] = await Run(machine).minutes(20)
    assert opened.incident.severity is Severity.MAJOR
    assert opened.incident.title == "The computer is too hot: processor 82 °C"


async def test_memory_drives_and_cards_near_their_own_limit(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("spd5118", [("", 82, 85)])
    machine.chip("jc42", [("", 90, 0)])  # no limit set
    machine.chip(
        "nvme",
        [("Composite", 81, 85), ("Sensor 1", 120, None)],
        address="0000:01:00.0",
        namespace="y",
    )
    machine.chip("ixgbe", [("", 111, 115)], address="0000:05:00.0", pci_class="0x020000")
    machine.chip("nct6798", [("SYSTIN", 110, 80), ("AUXTIN", 110, None)])
    run = Run(machine)
    assert await run.minutes(5) == []
    [opened] = await run.minutes(1)
    assert len(run.store.list_incidents()) == 1
    told = run.told()
    assert "The limit of spd5118/temp1 is 85 °C. Give it more air" in told
    assert "drive 81 °C" in told and "ixgbe 111 °C" in told
    assert "nct6798" not in told and "jc42" not in told and "120" not in told
    assert opened.incident.title == "The computer is too hot: memory module 82 °C"


async def test_a_drive_that_the_drive_check_watches_gets_no_second_alert(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("nvme", [("Composite", 84, 85)], address="0000:01:00.0", namespace="y")
    run = Run(machine)
    run.watched = None  # the drive check has not looked yet
    assert await run.minutes(10) == []
    run.watched = {"nvme0n1"}
    assert await run.minutes(10) == []
    run.watched = set()
    assert len(await run.minutes(6)) == 1
    run.watched = {"nvme0n1"}
    await run.minutes(1)
    assert run.recovered() == []  # closed without "recovered"
    assert [i.state for i in run.store.list_incidents()] == [IncidentState.RESOLVED]


async def test_limits_replace_the_rules(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.busy = 1.0
    machine.chip("k10temp", [("Tctl", 92, None)])
    machine.chip("nct6798", [("SYSTIN", 61, None)])
    run = Run(machine, limits={"nct6798/SYSTIN": 60, "k10temp/Tctl": 100, "nct6798/nope": 50})
    [opened] = await run.minutes(6)
    assert opened.incident.title == "The computer is too hot: nct6798/SYSTIN 61 °C"
    assert "You set a limit of 60 °C for this sensor" in run.told()
    assert any("nct6798/nope" in r for r in run.detector.remarks)


async def test_ignore(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("spd5118", [("", 84, 85)])
    machine.chip("nct6798", [("SYSTIN", 61, None)], fans=[("", 0)])
    run = Run(machine, ignore=["spd5118/*", "nct6798/*"], limits={"nct6798/SYSTIN": 60})
    assert await run.minutes(20) == []
    assert run.detector.sensors == [] and run.detector.fans == []


async def test_a_fan_that_stands_still(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    chip = machine.chip("nct6798", fans=[("", 900), ("", 0), ("", 0)])
    run = Run(machine, fans=["nct6798/fan2"])
    put(chip, "fan2", 800)
    assert await run.minutes(10) == []
    put(chip, "fan2", 0)
    [opened] = await run.minutes(6)
    title, body, _ = render(opened)
    assert title == "A fan stands still: nct6798/fan2"
    assert "Check that nothing blocks it" in body
    (chip / "fan2_input").unlink()
    (chip / "fan2_input").mkdir()  # there, and cannot be read
    assert await run.minutes(10) == []
    assert run.recovered() == []
    assert any("cannot be read" in r for r in run.detector.remarks)
    (chip / "fan2_input").rmdir()
    put(chip, "fan2", 700)
    await run.minutes(6)
    assert len(run.recovered()) == 1


async def test_heat_and_a_fan_are_one_incident_and_heat_names_it(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    cpu = machine.chip("k10temp", [("Tctl", 50, None)])
    chip = machine.chip("nct6798", fans=[("", 0)])
    run = Run(machine, fans=["nct6798/fan1"])
    [fan] = await run.minutes(6)
    put(cpu, "temp1", 97_000)
    [worse] = await run.minutes(6)
    assert worse.kind is EventKind.ESCALATED and worse.incident.id == fan.incident.id
    assert worse.incident.title == "The computer is too hot: processor 97 °C"
    assert "Check the fan nct6798/fan1, which stands still, and clean" in run.told()
    put(cpu, "temp1", 50_000)
    await run.minutes(6)
    assert run.recovered() == []  # the fan still stands
    put(chip, "fan1", 900)
    await run.minutes(6)
    assert len(run.recovered()) == 1
    assert {i.id for i in run.store.list_incidents()} == {fan.incident.id}


async def test_a_fan_beside_heat_is_no_second_message(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 97, None)])
    machine.chip("nct6798", fans=[("", 0)])
    run = Run(machine, fans=["nct6798/fan1"])
    [opened] = await run.minutes(10)
    assert opened.incident.title.startswith(HOT_SUBJECT)
    assert run.told().count("the fan nct6798/fan1, which stands still") == 1
    [incident] = run.store.list_incidents()
    assert set(incident.affected) == {HOT_SUBJECT, FAN_SUBJECT}


async def test_what_the_config_no_longer_asks_for_is_closed(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("nct6798", fans=[("", 0)])
    run = Run(machine, fans=["nct6798/fan1"])
    assert len(await run.minutes(6)) == 1
    run.settings = Settings()
    run.restart()
    await run.minutes(1)
    assert [i.state for i in run.store.list_incidents()] == [IncidentState.RESOLVED]
    assert run.recovered() == []


async def test_64_sensors_cost_the_loop_nothing(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    for n in range(8):
        machine.chip(f"chip{n}", [(f"t{i}", 40, 90) for i in range(8)])
    run = Run(machine)
    await run.minutes(1)
    assert len(run.detector.sensors) == MAX_SENSORS
    longest, done = 0.0, False

    async def watch() -> None:
        nonlocal longest
        last = time.monotonic()
        while not done:
            await asyncio.sleep(0)
            now = time.monotonic()
            longest, last = max(longest, now - last), now

    task = asyncio.create_task(watch())
    await run.minutes(20)
    done = True
    await task
    assert longest < 1.0


# -- where it is shown --------------------------------------------------------------------------


async def test_the_card_of_what_is_watched(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 50, None)])
    machine.chip("spd5118", [("", 40, 85)], address="0-0051")
    machine.chip("spd5118", [("", 40, 85)], address="0-0053")
    machine.chip("nvme", [("Composite", 40, 85)], address="0000:01:00.0", namespace="y")
    config = make_config(tmp_path, detectors={"sensors": {"fans": ["nct6798/fan2"]}})
    async with watching(config) as monitor:
        assert monitor.sensors is not None
        monitor.sensors.reader = machine.reader()
        monitor.sensors.proc = machine.proc
        await monitor.sensors.check()
        [area] = [a for a in collect(monitor).areas if a.id == "sensors"]
        assert area.state == "watching"
        assert area.detail == "processor, 2 memory modules, 1 drive"
        assert "nct6798/fan2" in area.reason
        monitor.sensors.reader = SensorReader(tmp_path / "none", machine.cpu, machine.model)
        await monitor.sensors.check()
        [area] = [a for a in collect(monitor).areas if a.id == "sensors"]
        assert area.state == "missing"
        assert area.reason.startswith("This computer reports no temperatures. That is normal")


async def test_dashboard_metrics_and_evidence(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 93, None)])
    machine.chip("nct6798", [("SYSTIN", 110, None)], fans=[("", 0)])
    async with watching(make_config(tmp_path)) as monitor:
        assert monitor.sensors is not None
        monitor.sensors.reader = machine.reader()
        await monitor.sensors.check()
        vitals = await monitor.vitals_reader.read(disk_wait_s=0.5, gpu_wait_s=0.5)
        monitor.vitals = vitals
        found = {s.key: s for s in vitals.sensors}
        assert found["k10temp/Tctl"].hot and found["k10temp/Tctl"].limit == 95
        assert not found["nct6798/SYSTIN"].hot and found["nct6798/SYSTIN"].aside
        said = format_vitals(vitals)
        assert "temperatures: processor 93 C (k10temp/Tctl, limit 95)" in said
        assert "other" not in said  # an input that may not be connected is not the hottest
        assert "fans that stand still: nct6798/fan1" in said
        metrics = monitor.metrics.render(None)[0].decode()
        assert 'monaitoring_temperature_celsius{sensor="k10temp/Tctl"} 93.0' in metrics
        assert 'monaitoring_fan_rpm{sensor="nct6798/fan1"} 0.0' in metrics


async def test_heat_is_no_service_and_what_is_only_shown_is_not_down(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 97, None)])
    run = Run(machine)
    assert len(await run.minutes(6)) == 1
    for name, severity in (("program chromium", Severity.INFO), ("shop", Severity.MAJOR)):
        run.engine.process(
            Signal(
                source="crashes",
                subject=name,
                status=SignalStatus.FAILING,
                message="crashed",
                severity=severity,
                ts=utcnow(),
            )
        )
    tiles = services(run.store, utcnow(), [], [])
    assert [(s.name, s.status) for s in tiles] == [("shop", "down")]
    # Every one of them has a page, which the incident links to.
    pages = {s.name: s.status for s in services(run.store, utcnow(), [], [], pages=True)}
    assert pages == {"shop": "down", "program chromium": "ok", HOT_SUBJECT: "down"}


async def test_the_config(tmp_path: Path) -> None:
    config = parse_config({})
    assert config.detectors.sensors.for_s == 300 and config.detectors.sensors.limits == {}
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"sensors": {"limits": {"a/b": 200}}}})
    assert (await VitalsReader().read(disk_wait_s=0.5)).sensors == []


async def test_a_name_with_spaces_stays_one_name() -> None:
    config = parse_config({"detectors": {"sensors": {"ignore": "coretemp/Package id 0"}}})
    assert config.detectors.sensors.ignore == ["coretemp/Package id 0"]


async def test_the_card_when_the_only_chip_hangs(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    broken = machine.chip("nct6798")
    os.mkfifo(broken / "temp1_input")
    async with watching(make_config(tmp_path)) as monitor:
        assert monitor.sensors is not None
        monitor.sensors.reader = machine.reader(wait_s=0.2)
        await monitor.sensors.check()
        [area] = [a for a in collect(monitor).areas if a.id == "sensors"]
        assert area.state == "failing" and area.reason == "No answer from nct6798."
    release(broken / "temp1_input")


# -- fans that are learned ----------------------------------------------------------------------


class Fanned(Run):
    """A processor at 50 °C and one fan that nobody named."""

    def __init__(self, machine: Machine, **settings: Any) -> None:
        machine.busy = 1.0
        self.cpu = machine.chip("k10temp", [("Tctl", 50, None)])
        self.chip = machine.chip("nct6798", fans=[("", 900)])
        super().__init__(machine, **settings)

    async def learn(self) -> None:
        """14 days in three looks: the watched time is put into the memory."""
        await self.minutes(2)
        self.detector.known["nct6798/fan1"].turned = 14 * 86400 - 60
        await self.minutes(1)
        assert self.detector.fans[0].always
        self.warm(60)  # it turned at 50, so a stop is told from 55

    def fan(self, rpm: int) -> None:
        put(self.chip, "fan1", rpm)

    def warm(self, celsius: int) -> None:
        put(self.cpu, "temp1", celsius * 1000)


async def test_a_fan_is_learned_after_14_watched_days_and_a_restart_does_not_begin_again(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    await run.minutes(2)
    run.detector.known["nct6798/fan1"].turned = 14 * 86400 - 3600  # an hour is missing
    await run.minutes(10)
    run.restart()
    run.now += 30 * 86400  # off for a month, which is not watched
    run.days += 365  # and the clock on the wall says anything
    await run.minutes(30)
    assert not run.detector.fans[0].always and run.detector.learning == 1
    await run.minutes(40)  # a restart loses at most the 10 minutes since the last write
    assert run.detector.fans[0].always and run.detector.learning == 0
    run.warm(60)
    run.fan(0)
    assert await run.minutes(5) == []
    [opened] = await run.minutes(1)
    assert opened.incident.severity is Severity.MINOR
    title, body, _ = render(opened)
    assert title == "A fan stands still: nct6798/fan1"
    assert (
        "nct6798/fan1 turned without a stop for 14 days (about 900 turns a minute). Check that "
        "nothing blocks it, and replace it if it does not turn. If it may stop, press Resolve."
    ) in body
    run.restart()
    run.warm(30)  # it was told: cooling down does not take it back
    assert await run.minutes(10) == []
    assert run.recovered() == []
    run.fan(900)
    await run.minutes(6)
    assert len(run.recovered()) == 1
    run.warm(60)
    run.fan(0)  # it turned again without a Resolve, so it stays learned
    await run.minutes(6)
    assert "used to turn without a stop" in run.detector._why("nct6798/fan1")


async def test_a_fan_that_stops_colder_than_ever_may_stop_and_is_learned_again(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.warm(45)
    run.fan(0)
    await run.minutes(2)
    run.warm(70)  # it warms up without the fan
    assert await run.minutes(20) == []
    assert not run.detector.fans[0].always and run.detector.known == {}
    run.fan(900)
    await run.minutes(1)
    run.fan(0)
    assert await run.minutes(20) == []


async def test_a_fan_waiting_to_start_is_not_told_until_it_is_5_degrees_warmer(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.restart()  # the controller begins with "off" and waits for more warmth
    run.warm(52)
    run.fan(0)
    assert await run.minutes(20) == []
    assert run.detector.known["nct6798/fan1"].learned
    run.warm(55)
    assert await run.minutes(5) == []
    assert len(await run.minutes(1)) == 1


def booted(run: Fanned, name: str) -> None:
    """The computer starts: cold, and the fan does not turn."""
    file = run.machine.proc / "sys/kernel/random/boot_id"
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(name * 8 + "\n")
    run.restart()


async def test_a_fan_that_does_not_start_with_the_computer_is_told_when_it_is_warm(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    booted(run, "a")
    await run.learn()
    run.warm(30)
    run.fan(0)
    booted(run, "b")
    assert await run.minutes(30) == []
    run.warm(55)
    [opened] = await run.minutes(6)
    body = render(opened)[1]
    assert "(about 900 turns a minute), but has not turned since the computer started. " in body


async def test_a_fan_that_starts_late_after_a_boot_may_stop(tmp_path: Path) -> None:
    run = Fanned(Machine(tmp_path))
    booted(run, "a")
    await run.learn()
    run.warm(30)
    run.fan(0)
    booted(run, "b")
    await run.minutes(3)
    assert run.detector.fans[0].always  # nobody knows yet
    run.warm(48)
    run.fan(900)
    await run.minutes(1)
    assert not run.detector.fans[0].always and run.detector.learning == 1
    # And one that is never warm enough to tell is forgotten after a day.
    run.detector.known["nct6798/fan1"].learned = True
    run.detector.handed_over()  # saves it
    run.warm(30)
    run.fan(0)
    booted(run, "c")
    await run.minutes(24 * 60)
    assert run.detector.known
    await run.minutes(2)
    assert run.detector.known == {}


async def test_one_look_with_0_and_a_look_without_a_value_change_nothing(tmp_path: Path) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    turned = run.detector.known["nct6798/fan1"].turned
    run.warm(30)  # as after a boot
    run.fan(0)
    await run.minutes(1)
    (run.chip / "fan1_input").unlink()
    assert await run.minutes(10) == []
    run.warm(50)
    run.fan(900)
    await run.minutes(3)
    known = run.detector.known["nct6798/fan1"]
    assert known.learned and known.low == 50 and not known.stopped
    assert known.turned >= turned
    run.detector.interval_s = 10  # looks close together: some seconds of 0 are still a slip
    run.warm(30)
    run.fan(0)
    for _ in range(2):
        run.now += 10
        await run.detector.check()
    assert run.detector.known["nct6798/fan1"].learned


async def test_resolve_after_the_fan_turned_again_counts_too(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    cpu = machine.chip("k10temp", [("Tctl", 50, None)])
    chip = machine.chip("nct6798", fans=[("", 900)])
    now = [1000.0]
    async with live_server(make_config(tmp_path)) as live:
        monitor = live.app.state.monitor
        detector = monitor.sensors
        detector.reader, detector.proc, detector.clock = (
            machine.reader(),
            machine.proc,
            lambda: now[0],
        )

        async def minutes(number: int) -> None:
            for _ in range(number):
                now[0] += 60
                for signal in await detector.check():
                    monitor.engine.process(signal)
                detector.handed_over()

        await minutes(2)
        detector.known["nct6798/fan1"].learned = True
        put(chip, "fan1", 0)
        put(cpu, "temp1", 60_000)
        await minutes(8)
        put(chip, "fan1", 900)
        await minutes(7)  # recovered, and the button is still there
        [incident] = monitor.store.list_incidents()
        assert incident.state is IncidentState.RECOVERED and detector.known
        admin = (monitor.config.server.state_dir / "admin-token").read_text().strip()
        async with raw_client(base_url=live.url) as client:
            answer = await client.post(
                f"/api/incidents/{incident.id}/resolve",
                headers={"Authorization": f"Bearer {admin}"},
            )
        assert answer.status_code == 200, answer.text
        assert detector.known == {}


async def test_resolve_means_this_fan_may_stop(tmp_path: Path) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.fan(0)
    [opened] = await run.minutes(6)
    run.engine.resolve_by_hand(opened.incident.id, utcnow())
    assert await run.minutes(20) == []
    assert run.detector.known == {} and not run.detector.fans[0].always


async def test_named_and_ignored_fans_are_not_learned(tmp_path: Path) -> None:
    for settings in ({"fans": ["nct6798/fan1"]}, {"ignore": ["nct6798/*"]}):
        run = Fanned(Machine(tmp_path / next(iter(settings))), **settings)
        await run.minutes(3)
        assert run.detector.known == {}
    # Named while its alert is open: the same alert goes on, as major like every named one.
    run = Fanned(Machine(tmp_path / "later"))
    await run.learn()
    run.fan(0)
    assert len(await run.minutes(6)) == 1
    run.settings = Settings(fans=["nct6798/fan1"])
    run.restart()
    [raised] = await run.minutes(10)
    assert raised.kind is EventKind.ESCALATED and len(run.store.list_incidents()) == 1
    assert run.detector.known == {} and list(run.detector.on) == ["fan:nct6798/fan1"]


async def test_a_fan_that_is_gone_for_30_days_is_forgotten_and_its_alert_closed(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.fan(0)
    await run.minutes(6)
    (run.chip / "fan1_input").unlink()
    await run.minutes(1)
    run.detector.known["nct6798/fan1"].gone = 30 * 86400 - 90
    await run.minutes(1)
    assert run.detector.known
    await run.minutes(1)
    assert run.detector.known == {}
    assert [i.state for i in run.store.list_incidents()] == [IncidentState.RESOLVED]
    assert run.recovered() == []


async def test_heat_names_the_learned_fan_that_stands_still(tmp_path: Path) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.machine.busy = 0.0
    run.fan(0)
    [fan] = await run.minutes(6)
    run.warm(97)
    [worse] = await run.minutes(6)
    assert worse.incident.id == fan.incident.id and worse.incident.severity is Severity.MAJOR
    assert "Check the fan nct6798/fan1, which stands still, and clean out the dust." in run.told()


async def test_resolve_of_a_heat_problem_does_not_forget_the_fan(tmp_path: Path) -> None:
    run = Fanned(Machine(tmp_path))
    await run.learn()
    run.machine.busy = 0.0
    run.fan(0)
    run.warm(97)
    [opened] = await run.minutes(7)
    assert opened.incident.title.startswith(HOT_SUBJECT) and "press Resolve" not in run.told()
    run.engine.resolve_by_hand(opened.incident.id, utcnow())
    run.detector.resolved_by_hand(opened.incident.id)
    run.warm(60)
    [again] = await run.minutes(12)
    assert again.incident.title == "A fan stands still: nct6798/fan1"


async def test_what_is_learned_is_saved_every_10_minutes_and_damage_starts_anew(
    tmp_path: Path,
) -> None:
    run = Fanned(Machine(tmp_path))
    await run.minutes(30)
    stored = json.loads(run.store.meta(META) or "")["fans"]["nct6798/fan1"]
    assert 19 * 60 <= stored["turned"] < 29 * 60
    run.store.set_meta(META, '{"on": {}, "doubled": [], "slowed_at": null}')  # the old row
    run.restart()
    await run.minutes(2)
    assert run.detector.known["nct6798/fan1"].turned == 60
    run.store.set_meta(
        META, '{"on": {}, "doubled": [], "slowed_at": null, "fans": {"a": {"low": NaN}}}'
    )
    run.restart()
    await run.minutes(1)
    assert list(run.detector.known) == ["nct6798/fan1"]


async def test_the_card_and_the_page_show_which_fans_are_watched(tmp_path: Path) -> None:
    machine = Machine(tmp_path)
    machine.chip("k10temp", [("Tctl", 50, None)])
    machine.chip("nct6798", fans=[("", 900), ("", 800), ("", 0)])
    async with watching(make_config(tmp_path)) as monitor:
        detector = monitor.sensors
        assert detector is not None
        detector.reader = machine.reader()
        await detector.check()
        [area] = [a for a in collect(monitor).areas if a.id == "sensors"]
        assert area.detail == "processor, 1 other chip, 2 fans are being learned"
        detector.known["nct6798/fan1"].learned = True
        await detector.check()
        [area] = [a for a in collect(monitor).areas if a.id == "sensors"]
        assert area.detail == "processor, 1 other chip, 1 fan, 1 more is being learned"
        vitals = await monitor.vitals_reader.read(disk_wait_s=0.5, gpu_wait_s=0.5)
        assert [f.always for f in vitals.fans] == [True, False, False]
