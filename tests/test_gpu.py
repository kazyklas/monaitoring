"""The graphics cards: the reader (gpu.py) and the detector (detectors/gpu.py)."""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import os
import shutil
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import coverage, gpu, gpu_sysfs
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import ResourcesDetector as ResourcesSettings
from monaitoring.config import parse_config
from monaitoring.detectors.gpu import GpuDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.evidence import _format_gpu
from monaitoring.gpu import GpuReader, find_smi, parse
from monaitoring.host import VitalsReader
from monaitoring.models import (
    GpuInfo,
    Incident,
    IncidentState,
    Severity,
    Signal,
    SignalStatus,
    utcnow,
)
from monaitoring.onethread import OneThread
from monaitoring.store import Store

MODEL = "NVIDIA GeForce RTX 3090"
OTHER = "NVIDIA GeForce RTX 3060"

FAKE = """#!{python}
import json, sys, time
from pathlib import Path
from types import SimpleNamespace
here = Path(__file__).parent
with open(here / "starts", "a") as f:
    f.write("x")
said = json.loads((here / "answer.json").read_text())
if said.get("hang"):
    time.sleep(600)
query = next(a for a in sys.argv if a.startswith("--query-gpu=")).partition("=")[2].split(",")
with open(here / "queries", "a") as f:
    f.write(",".join(query) + "\\n")
for field in said["unknown"]:
    if field in query:
        print(f'Field "{{field}}" is not a valid field to query.')
        sys.exit(2)
if not said["code"]:  # the fields after the first eight, as the real one adds them
    more = "".join(", " + said["extra"].get(field, "[N/A]") for field in query[8:])
    said["out"] = "".join(line + more + "\\n" for line in said["out"].splitlines())
sys.stdout.write(said["out"])
sys.exit(said["code"])
"""


def row(index: int, temp: object = 45, model: str = MODEL, bus: int | None = None) -> str:
    bus = index + 1 if bus is None else bus
    uuid = f"GPU-{index:08d}"
    return f"{index}, {uuid}, 00000000:{bus:02X}:00.0, {model}, {temp}, 100, 24576, 5\n"


class Machine:
    """A fake computer: `nvidia-smi`, the cards in /sys and the driver's files."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.bin = root / "bin"
        self.sys = root / "pci"
        self.dev = root / "dev"
        self.module = root / "module"
        for folder in (self.bin, self.sys, self.dev, self.module):
            folder.mkdir()
        (self.dev / "nvidiactl").touch()
        (self.dev / "nvidia0").touch()
        monkeypatch.setenv("PATH", str(self.bin))
        self.install()
        self.say(row(0))
        self.plug(1)

    def install(self) -> None:
        exe = self.bin / "nvidia-smi"
        exe.write_text(FAKE.format(python=sys.executable))
        exe.chmod(0o755)

    def uninstall(self) -> None:
        (self.bin / "nvidia-smi").unlink()

    def say(
        self,
        out: str = "",
        code: int = 0,
        *,
        hang: bool = False,
        extra: dict[str, str] | None = None,
        unknown: tuple[str, ...] = (),
    ) -> None:
        answer = {"out": out, "code": code, "hang": hang}
        answer |= {"extra": extra or {}, "unknown": unknown}
        (self.bin / "answer.json").write_text(json.dumps(answer))

    def queries(self) -> list[str]:
        return (self.bin / "queries").read_text().splitlines()

    def starts(self) -> int:
        path = self.bin / "starts"
        return len(path.read_text()) if path.exists() else 0

    def plug(self, *buses: int) -> None:
        for bus in buses:
            folder = self.sys / f"0000:{bus:02x}:00.0"
            folder.mkdir(exist_ok=True)
            (folder / "vendor").write_text("0x10de\n")
            (folder / "class").write_text("0x030000\n")

    def unplug(self, bus: int) -> None:
        folder = self.sys / f"0000:{bus:02x}:00.0"
        for name in ("vendor", "class"):
            (folder / name).unlink()
        folder.rmdir()

    def power(self, bus: int, status: str, driver: str = "nvidia") -> None:
        folder = self.sys / f"0000:{bus:02x}:00.0"
        (folder / "power").mkdir(exist_ok=True)
        (folder / "power/runtime_status").write_text(f"{status}\n")
        (folder / "driver").unlink(missing_ok=True)
        (folder / "driver").symlink_to(f"../../../bus/pci/drivers/{driver}")

    def reader(self, **kw: Any) -> GpuReader:
        options: dict[str, Any] = {
            "sys_pci": self.sys,
            "sys_module": self.module,
            "dev": self.dev,
            "good_for_s": 0,
            "timeout_s": 60,
            "udev": self.sys.parent / "udev",
        }
        return GpuReader(**(options | kw))


class Journal:
    available = True

    def __init__(self) -> None:
        self.lines: list[dict[str, str]] = []

    def log(self, message: str, transport: str = "kernel") -> None:
        ts = str(int(utcnow().timestamp() * 1e6) + len(self.lines))
        self.lines.append({"ts": ts, "transport": transport, "message": message, "unit": ""})

    async def entries(self, **query: object) -> list[dict[str, str]]:
        return list(self.lines)


class Watch:
    """The detector and the engine, as `Monitor` wires them."""

    def __init__(
        self,
        machine: Machine,
        store: Store,
        *,
        boot: str = "boot-1",
        settings: ResourcesSettings | None = None,
        **kw: Any,
    ):
        self.machine = machine
        self.store = store
        self.engine = Engine(store, parse_config({}).notify_rules)
        self.journal = kw.pop("journal", None) or Journal()
        self.detector = GpuDetector(
            settings or ResourcesSettings(),
            machine.reader(**kw),
            store,
            ttl_keys=self.engine.ttl_keys,
            journal=self.journal,  # type: ignore[arg-type]
            boot=boot,
        )
        self.signals: list[Signal] = []
        self.events: list[Event] = []

    async def check(self, times: int = 1) -> list[Signal]:
        for _ in range(times):
            self.signals = await self.detector.check()
            for signal in self.signals:
                self.events += self.engine.process(signal)
            self.detector.handed_over()
        return self.signals

    def told(self) -> list[tuple[EventKind, str]]:
        return [(e.kind, e.incident.title) for e in self.events if e.notify]

    def incidents(self) -> list[Incident]:
        return self.store.list_incidents()

    def open(self) -> list[Incident]:
        active = (IncidentState.OPEN, IncidentState.DIAGNOSED)
        return [i for i in self.incidents() if i.state in active]

    def sweep(self, later: float) -> None:
        self.events += self.engine.sweep(utcnow() + timedelta(seconds=later))


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Machine:
    return Machine(tmp_path, monkeypatch)


@pytest.fixture
def no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """For tests of other things: a hot card is told at the first reading."""
    monkeypatch.setattr("monaitoring.detectors.gpu.HOT_FOR_S", 0)


@pytest.fixture
def store() -> Store:
    return Store(":memory:")


@pytest.mark.usefixtures("no_wait")
async def test_one_card_keeps_its_model_as_name(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, "35.08"))
    [signal] = await watch.check()
    assert (signal.subject, signal.status) == (MODEL, SignalStatus.OK)
    assert signal.details["temperature_c"] == 35.08
    assert signal.details["address"] == "0000:01:00.0"
    assert signal.details["uuid"] == "GPU-00000000" and signal.details["index"] == 0
    machine.say(row(0, 92))
    await watch.check(3)
    [incident] = watch.open()
    assert incident.title == f"{MODEL}: GPU at 92 °C"


@pytest.mark.usefixtures("no_wait")
async def test_two_equal_cards_one_hot(machine: Machine, store: Store) -> None:
    machine.say(row(0, 92) + row(1, 45))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check(10)
    [incident] = watch.incidents()
    assert incident.affected == [f"{MODEL} (01:00.0)"]
    assert len(watch.told()) == 1 and incident.state is IncidentState.OPEN


async def test_two_different_cards(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1, model=OTHER))
    watch = Watch(machine, store)
    assert [s.subject for s in await watch.check()] == [MODEL, OTHER]


async def test_the_name_has_commas_quotes_and_unknown_values(machine: Machine) -> None:
    line = '0, GPU-1, 00000000:01:00.0, Card "Max, Q", [N/A], [Not Supported], 8, [N/A]\n'
    [card] = parse(line + "WARNING: infoROM is corrupted\n")
    assert card.name == 'Card "Max, Q"'
    assert (card.temperature_c, card.memory_used_mb, card.memory_total_mb) == (None, None, 8)


async def test_a_temperature_that_is_not_known(machine: Machine, store: Store) -> None:
    machine.say(row(0, "[N/A]"))
    watch = Watch(machine, store)
    [signal] = await watch.check()
    assert signal.status is SignalStatus.OK and not watch.incidents()


@pytest.mark.parametrize(
    ("code", "out", "words"),
    [
        (18, "Failed to initialize NVML: Driver/library version mismatch\n", "was updated"),
        (9, "NVIDIA-SMI has failed because it couldn't communicate\n", "is not loaded"),
        (15, "Unable to determine the device handle: GPU is lost\n", "fallen off the bus"),
        (1, "something new\n", "nvidia-smi fails (exit 1: something new)"),
    ],
)
async def test_a_broken_driver(
    machine: Machine, store: Store, code: int, out: str, words: str
) -> None:
    watch = Watch(machine, store)
    await watch.check()
    machine.say(out, code)
    await watch.check(2)
    assert not watch.incidents()  # 3 checks in a row
    await watch.check()
    [incident] = watch.open()
    assert incident.severity is Severity.MAJOR and words in incident.title
    assert len(watch.told()) == 1
    await watch.check(3)
    assert len(watch.told()) == 1
    machine.say(row(0))
    await watch.check()
    assert not watch.open()


async def test_one_failed_check_is_nothing(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    for _ in range(4):
        machine.say(row(0))
        await watch.check()
        machine.say("no", 9)
        await watch.check(2)
    assert not watch.incidents()


async def test_the_same_answer_is_not_a_second_failure(machine: Machine, store: Store) -> None:
    clock = [0.0]
    watch = Watch(machine, store, good_for_s=30, clock=lambda: clock[0])
    await watch.check()
    machine.say("no", 9)
    clock[0] = 100
    await watch.check(5)  # one reading, five checks
    assert not watch.incidents()


async def test_two_cards_and_a_dead_driver_are_one_message(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    machine.say("Driver/library version mismatch", 18)
    await watch.check(3)
    [incident] = watch.open()
    assert len(incident.affected) == 2 and len(watch.told()) == 1


async def test_the_error_names_the_card_that_is_lost(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    machine.say("Unable to determine the device handle for GPU0000:02:00.0: Unknown Error", 15)
    signals = await watch.check(3)
    by_name = {s.subject: s.message for s in signals}
    assert by_name[f"{MODEL} (02:00.0)"].startswith("the card stopped answering")
    assert "since the card at 02:00.0" in by_name[f"{MODEL} (01:00.0)"]


@pytest.mark.parametrize("number", [79, 119])
async def test_the_message_of_the_driver_and_then_silence_are_one_incident(
    machine: Machine, store: Store, number: int
) -> None:
    """The lost card is in the log first, then nvidia-smi fails for the other one too."""
    machine.say(row(0) + row(1))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    watch.journal.log(LINE + f"{number}, pid='<unknown>', name=<unknown>, lost")
    await watch.check()
    machine.say("Unable to determine the device handle for GPU0000:01:00.0: GPU is lost", 15)
    await watch.check(4)
    [incident] = watch.incidents()
    assert incident.affected == [f"{MODEL} (01:00.0)", f"{MODEL} (02:00.0)"]
    assert [kind for kind, _ in watch.told()] == [EventKind.OPENED]


async def test_one_of_two_is_gone(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    machine.say(row(0))
    await watch.check(3)
    [incident] = watch.open()
    # The one that is left keeps its name.
    assert incident.affected == [f"{MODEL} (02:00.0)"]
    assert "does not list this card" in incident.title
    machine.say(row(0) + row(1))
    await watch.check()
    assert not watch.open()


@pytest.mark.usefixtures("no_wait")
async def test_an_open_temperature_incident_gets_the_new_words(
    machine: Machine, store: Store
) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, 92))
    await watch.check()
    machine.say("Driver/library version mismatch", 18)
    await watch.check(3)
    [incident] = watch.incidents()
    assert "driver was updated" in incident.title
    machine.say(row(0, 50))
    await watch.check()
    assert not watch.open()


@pytest.mark.parametrize("installed", [False, True])
async def test_a_card_that_never_worked_is_no_incident(
    machine: Machine, store: Store, installed: bool
) -> None:
    if installed:
        machine.say("couldn't communicate", 9)
    else:
        machine.uninstall()
    watch = Watch(machine, store)
    await watch.check(5)
    assert not watch.incidents() and store.meta("gpu_cards") is None
    assert watch.detector.state is not None
    assert watch.detector.state.state == ("failed" if installed else "no program")


async def test_the_program_is_gone(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    machine.uninstall()
    await watch.check(3)
    [incident] = watch.open()
    assert "not installed any more" in incident.title


async def test_no_files_in_dev(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    (machine.dev / "nvidia0").unlink()
    machine.say("No devices were found", 6)
    await watch.check(3)
    [incident] = watch.open()
    assert "may not see the card" in incident.title


async def test_a_restart_of_monaitoring(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    machine.say("no", 9)
    await watch.check(2)
    second = Watch(machine, store)  # restarted before the third check: counts again
    await second.check(2)
    assert not second.incidents()
    await second.check()
    assert len(second.told()) == 1
    third = Watch(machine, store)
    await third.check()  # known to be broken: said at once, and not sent again
    assert third.signals[0].status is SignalStatus.FAILING
    third.sweep(100_000)
    assert len(third.open()) == 1 and not third.told()


async def test_taken_out_before_another_boot(machine: Machine, store: Store) -> None:
    await Watch(machine, store).check()
    machine.unplug(1)
    machine.say("No devices were found", 6)
    watch = Watch(machine, store, boot="boot-2")
    await watch.check(3)
    [incident] = watch.open()
    assert "no longer in this computer" in incident.title
    await watch.check(3)
    assert len(watch.told()) == 1
    watch.sweep(3600)
    assert watch.open()  # not after the 30 min of an Xid
    again = Watch(machine, store, boot="boot-2")
    await again.check()
    again.sweep(86_500)
    assert not again.open() and not again.told()  # closed, without "recovered"
    data = json.loads(store.meta("gpu_cards") or "")
    data["cards"][0]["told"] = (utcnow() - timedelta(seconds=90_000)).isoformat()
    store.set_meta("gpu_cards", json.dumps(data))
    last = Watch(machine, store, boot="boot-2")
    await last.check()
    assert last.detector.cards == {}


async def test_another_card_in_the_same_slot(machine: Machine, store: Store) -> None:
    await Watch(machine, store).check()
    machine.say(row(5, model=OTHER, bus=1))
    watch = Watch(machine, store, boot="boot-2")
    await watch.check(3)
    [incident] = watch.open()
    assert "no longer in this computer" in incident.title


async def test_gone_from_sys_without_a_reboot_is_broken(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    machine.unplug(1)
    machine.say("GPU is lost", 15)
    await watch.check(3)
    assert "stopped answering" in watch.open()[0].title


@pytest.mark.usefixtures("no_wait")
async def test_a_second_card_of_the_model(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, 92))
    await watch.check()
    machine.say(row(0, 92) + row(1))
    machine.plug(2)
    await watch.check()
    watch.sweep(20)  # the incident under the old name closes without a "recovered"
    assert [i.affected for i in watch.open()] == [[f"{MODEL} (01:00.0)"]]
    assert all(kind is not EventKind.RECOVERED for kind, _ in watch.told())


LINE = "NVRM: Xid (PCI:0000:01:00): "


async def test_xid_of_a_known_card(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    watch.journal.log(LINE + "79, pid='<unknown>', name=<unknown>, GPU has fallen off the bus.")
    await watch.check(3)
    [incident] = watch.open()
    assert incident.affected == [MODEL] and incident.severity is Severity.MAJOR
    assert "Xid 79" in incident.title and "program" not in incident.title.split(":")[1]
    assert len(watch.told()) == 1
    assert len(store.signals_for(incident.id)) == 1  # the line is read once
    watch.sweep(1700)
    assert watch.open()
    watch.sweep(1900)
    assert not watch.open() and len(watch.told()) == 1


async def test_xid_names_the_program_and_never_its_arguments(
    machine: Machine, store: Store
) -> None:
    watch = Watch(machine, store)
    await watch.check()
    watch.journal.log(LINE + "13, pid=7, name=/opt/x/python3 --key abc, Graphics Exception")
    [xid, ok] = [*await watch.check(), None]
    assert ok is None  # no "ok" for the card beside the event
    assert xid is not None and xid.severity is Severity.MINOR
    assert "(program python3)" in xid.message and "abc" not in xid.message
    assert "usually a fault of the program" in xid.message


async def test_xid_of_an_address_without_a_card(machine: Machine, store: Store) -> None:
    machine.say("couldn't communicate", 9)
    watch = Watch(machine, store)
    watch.journal.log("NVRM: Xid (PCI:0000:01:00): 119, Timeout waiting for RPC")
    watch.journal.log("NVRM: Xid (PCI:0000:01:00): 79, x", transport="stdout")
    [signal] = await watch.check()
    assert signal.subject == "01:00" and "119" in signal.message
    watch.sweep(1900)
    assert not watch.open()


@pytest.mark.usefixtures("no_wait")
async def test_a_card_that_comes_back_hot_or_cool_after_xid(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, 92))
    await watch.check()
    watch.journal.log(LINE + "31, pid=7, name=app, x")
    await watch.check()
    machine.say(row(0, 50))
    await watch.check()
    assert not watch.open()  # it was hot: that end is a recovery


async def test_a_hang_leaves_disks_and_memory_alone(machine: Machine, store: Store) -> None:
    machine.say(hang=True)
    reader = machine.reader(timeout_s=1.0)
    vitals = VitalsReader(["/"], gpu=reader, gpu_wait_s=0)
    started = time.monotonic()
    got = await vitals.read()
    assert got.memory_total_bytes and got.gpus == [] and time.monotonic() - started < 30
    state = await reader.read()
    assert state.state == "hangs"
    assert machine.starts() == 1
    await reader.aclose()


class Unkillable:
    """A process that is stuck in the kernel."""

    pid = 4242
    returncode: int | None = None

    def __init__(self) -> None:
        self.stdout = asyncio.StreamReader()
        self.kills = 0

    def kill(self) -> None:
        self.kills += 1

    async def wait(self) -> int:
        while self.returncode is None:  # noqa: ASYNC110
            await asyncio.sleep(0.01)
        return self.returncode


async def test_a_process_that_cannot_be_killed(
    machine: Machine, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[Unkillable] = []

    async def start(*argv: str, **kw: Any) -> Unkillable:
        started.append(Unkillable())
        return started[-1]

    watch = Watch(machine, store)
    await watch.check()  # a real process, so with the normal time limits
    reader = watch.detector.reader
    reader.timeout_s = reader.kill_wait_s = 0.05
    monkeypatch.setattr(asyncio, "create_subprocess_exec", start)
    await watch.check(6)
    assert len(started) == 1 and started[0].kills >= 1
    [incident] = watch.open()
    assert "driver probably hangs" in incident.title
    started[0].returncode = -9  # it ended after all
    await watch.check()
    assert len(started) == 2


async def test_a_stop_while_nvidia_smi_hangs(machine: Machine) -> None:
    machine.say(hang=True)
    reader = machine.reader()
    await reader.read(wait_s=0.5)
    started = time.monotonic()
    await reader.aclose()
    assert time.monotonic() - started < 10


async def test_endless_output(machine: Machine) -> None:
    exe = machine.bin / "nvidia-smi"
    exe.write_text(f"#!{sys.executable}\nwhile True:\n    print('x' * 1000)\n")
    state = await machine.reader(timeout_s=1.0).read()
    assert state.state == "hangs"


@pytest.mark.usefixtures("no_wait")
async def test_a_sleeping_card_is_not_woken(machine: Machine, store: Store) -> None:
    """Of a laptop: asked every 30 s, it would never sleep."""
    machine.power(1, "active")
    watch = Watch(machine, store)
    machine.say(row(0, 91))
    await watch.check()
    [incident] = watch.open()
    asked = machine.starts()
    machine.power(1, "suspended")
    signals = await watch.check(5)
    assert machine.starts() == asked
    assert [(s.subject, s.status) for s in signals] == [(MODEL, SignalStatus.OK)]
    watch.sweep(300)
    assert not watch.open()  # it was hot, and switched off it is not
    got = coverage_of(watch)
    assert got["state"] == "watching" and "asleep" in got["detail"]
    [card] = (await watch.detector.reader.read()).cards
    assert (card.name, card.temperature_c, card.memory_used_mb) == (MODEL, None, None)
    machine.power(1, "active")
    machine.say(row(0, 40))
    await watch.check()
    assert machine.starts() == asked + 1 and coverage_of(watch)["detail"].endswith(MODEL)


async def test_sleep_does_not_end_a_broken_driver(machine: Machine, store: Store) -> None:
    machine.power(1, "active")
    watch = Watch(machine, store)
    await watch.check()
    machine.say("Driver/library version mismatch", 18)
    await watch.check(3)
    machine.power(1, "suspended")
    assert await watch.check(3) == []
    assert len(watch.open()) == 1
    # Without a driver a card can be off as well. That is no sleep.
    machine.power(1, "suspended", driver="nouveau")
    [signal] = await watch.check()
    assert signal.status is SignalStatus.FAILING


async def test_one_of_two_cards_sleeps(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1, model=OTHER))
    machine.plug(2)
    machine.power(1, "suspended")
    machine.power(2, "active")
    watch = Watch(machine, store)
    await watch.check()
    assert machine.starts() == 1


async def test_a_card_of_a_virtual_machine(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    await watch.check()
    asked = machine.starts()
    machine.power(1, "active", driver="vfio-pci")
    machine.say("No devices were found", 6)
    await watch.check(5)
    assert not watch.incidents() and machine.starts() == asked
    assert "virtual machine" in coverage_of(watch)["reason"]
    # The driver was gone first, and reported: that is over too.
    machine.power(1, "active", driver="nouveau")
    await watch.check(3)
    assert len(watch.open()) == 1
    machine.power(1, "active", driver="vfio-pci")
    await watch.check()
    watch.sweep(300)
    assert not watch.open()


@pytest.mark.usefixtures("no_wait")
async def test_only_one_of_two_cards_is_lent(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1, model=OTHER))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    machine.power(2, "active", driver="vfio-pci")
    machine.say(row(0, 91))
    await watch.check(4)
    assert [i.title for i in watch.incidents()] == [f"{MODEL}: GPU at 91 °C"]


async def test_the_programs_of_a_card_are_only_asked_while_it_answers(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from monaitoring import app

    asked: list[object] = []

    async def programs(containers: object) -> list[str]:
        asked.append(containers)
        return ["a program: 100 MiB"]

    monkeypatch.setattr(app, "gpu_processes", programs)
    reader = machine.reader(good_for_s=3600)
    monitor = SimpleNamespace(gpu_reader=reader, containers=None)
    users = app.Monitor._graphics_users
    assert await users(monitor) == []  # type: ignore[arg-type]
    await reader.read()
    assert await users(monitor) == ["a program: 100 MiB"]  # type: ignore[arg-type]
    machine.say("Driver/library version mismatch", 18)
    broken = SimpleNamespace(gpu_reader=machine.reader(good_for_s=3600), containers=None)
    await broken.gpu_reader.read()
    assert await users(broken) == [] and len(asked) == 1  # type: ignore[arg-type]


async def test_what_the_computer_says_about_its_cards(machine: Machine) -> None:
    (machine.sys / "0000:01:00.1").mkdir()  # the card's sound part
    (machine.sys / "0000:01:00.1/vendor").write_text("0x10de")
    (machine.sys / "0000:01:00.1/class").write_text("0x040300")
    assert gpu.pci_cards(machine.sys) == ("0000:01:00.0",)
    assert gpu.address("00000000:01:00.0") == gpu.address("0000:01:00.0")
    assert gpu.address("0000:0A:00.0") == "0000:0a:00.0"
    assert gpu.pci_cards(machine.sys / "nowhere") is None


def test_where_nvidia_smi_is(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", str(tmp_path / "none"))
    elsewhere = tmp_path / "nvidia-smi"
    assert find_smi(elsewhere) is None
    elsewhere.write_text("")
    elsewhere.chmod(0o755)
    assert find_smi(elsewhere) == str(elsewhere)
    assert os.path.basename(find_smi(elsewhere) or "") == "nvidia-smi"


@pytest.mark.parametrize(
    ("case", "line"),
    [
        ("works", f"graphics cards: 1 x {MODEL}"),
        ("no program", "an NVIDIA card is present, but nvidia-smi is not on the PATH"),
        ("fails", "nvidia-smi failed: the NVIDIA driver is not loaded"),
    ],
)
async def test_the_line_at_the_start(
    machine: Machine, store: Store, case: str, line: str, caplog: pytest.LogCaptureFixture
) -> None:
    if case == "no program":
        machine.uninstall()
    elif case == "fails":
        machine.say("couldn't communicate", 9)
    caplog.set_level(logging.INFO, logger="monaitoring.detectors.gpu")
    await Watch(machine, store).check(3)
    said = [r.message for r in caplog.records if r.name == "monaitoring.detectors.gpu"]
    assert len(said) == 1 and said[0].startswith(line)


async def test_a_damaged_list_of_cards(machine: Machine, store: Store) -> None:
    store.set_meta("gpu_cards", "{nonsense")
    watch = Watch(machine, store)
    assert [s.status for s in await watch.check()] == [SignalStatus.OK]


async def test_the_log_watch_leaves_xid_lines_to_the_card(store: Store) -> None:
    for elsewhere in (True, False):
        watch = JournalDetector(
            JournalSettings(),
            Journal(),
            store,
            xids_reported_elsewhere=elsewhere,  # type: ignore[arg-type]
        )
        entry = {"transport": "kernel", "message": LINE + "79, x", "unit": ""}
        assert watch._left_out(entry) is elsewhere
        assert not watch._left_out(entry | {"transport": "stdout"})


class Failing:
    def failing(self, check: str) -> bool:
        return False


def coverage_of(watch: Watch | None, enabled: bool = True) -> dict[str, Any]:
    config = parse_config({"detectors": {"resources": {"enabled": enabled}}})
    detectors = [watch.detector] if watch else []
    monitor = SimpleNamespace(config=config, detectors=detectors, selfwatch=Failing())
    return coverage._gpu(monitor)  # type: ignore[arg-type]


async def test_coverage_tells_the_cases_apart(machine: Machine, store: Store) -> None:
    assert coverage_of(None, enabled=False)["state"] == "off"
    watch = Watch(machine, store)
    assert coverage_of(watch)["state"] == "starting"
    await watch.check()
    got = coverage_of(watch)
    assert (got["state"], got["detail"]) == ("watching", f"temperature of {MODEL}")
    machine.say("Driver/library version mismatch", 18)
    await watch.check()
    assert "updated" in coverage_of(watch)["reason"]
    await watch.check(2)
    assert coverage_of(watch)["reason"] == f"{MODEL}: the NVIDIA driver was updated."
    without = coverage._WITH_NAMES.set(False)  # as `monaitoring doctor` asks
    try:
        got = coverage_of(watch)
    finally:
        coverage._WITH_NAMES.reset(without)
    assert MODEL not in str(got) and got["reason"] == "A graphics card does not answer."
    assert "restart the computer" in got["fix"].lower()

    empty = Store(":memory:")
    machine.uninstall()
    watch = Watch(machine, empty)
    await watch.check()
    got = coverage_of(watch)
    assert got["state"] == "missing" and "nvidia-smi was not found" in got["reason"]
    machine.unplug(1)
    await watch.check()
    reason = coverage_of(watch)["reason"]
    assert reason == "No NVIDIA, AMD or Intel Arc graphics card was found."


async def test_the_dashboard_and_the_detector_use_one_name(machine: Machine, store: Store) -> None:
    machine.say(row(0) + row(1))
    machine.plug(2)
    watch = Watch(machine, store)
    await watch.check()
    machine.say(row(1))
    await watch.check()
    state = await watch.detector.reader.read()
    assert [c.name for c in state.cards] == [f"{MODEL} (02:00.0)"]


def test_the_unit_gives_the_card_and_nothing_else() -> None:
    root = Path(__file__).parents[1]
    unit = (root / "src/monaitoring/data/systemd/monaitoring.service").read_text()
    [paths] = [line for line in unit.splitlines() if line.startswith("BindPaths=")]
    want = ["nvidiactl", "nvidia-caps", *(f"nvidia{i}" for i in range(8))]
    assert paths.removeprefix("BindPaths=").split() == [f"-/dev/{name}" for name in want]
    assert "PrivateDevices=yes" in unit and "DeviceAllow=char-nvidia* rw" in unit
    report = (root / "src/monaitoring/data/systemd/monaitoring-report@.service").read_text()
    assert "/dev/nvidia" not in report


# -- more values of NVIDIA cards -------------------------------------------------------------

BITS = "clocks_event_reasons.active"
VALUES = {
    "temperature.memory": "70",
    "power.draw": "210.40",
    "power.limit": "300.00",
    "fan.speed": "38",
    BITS: "0x0000000000000004",
    "ecc.errors.uncorrected.volatile.total": "3",
}


async def test_the_new_values_of_a_card(machine: Machine) -> None:
    machine.say(row(0), extra=VALUES)
    [card] = (await machine.reader().read()).cards
    assert (card.memory_temperature_c, card.power_w, card.power_limit_w) == (70, 210.4, 300)
    assert (card.fan_percent, card.ecc_errors) == (38, 3)
    assert (card.slowed_heat, card.slowed_power, card.maker) == (False, False, "nvidia")
    assert (card.name, card.utilization_percent) == (MODEL, 5)


async def test_a_name_with_commas_before_all_the_fields(machine: Machine) -> None:
    machine.say(row(0, model="Card, Max, Q"), extra=VALUES)
    [card] = (await machine.reader().read()).cards
    assert (card.model, card.temperature_c, card.ecc_errors) == ("Card, Max, Q", 45, 3)


@pytest.mark.parametrize("value", ["N/A", "[N/A]", "[Not Supported]", "[Unknown Error]"])
async def test_a_card_that_cannot_say(machine: Machine, value: str) -> None:
    machine.say(row(0), extra=dict.fromkeys(VALUES, value))
    [card] = (await machine.reader().read()).cards
    got = card.model_dump()
    for name in ("memory_temperature_c", "power_w", "power_limit_w", "fan_percent"):
        assert got[name] is None
    assert got["slowed_heat"] is got["slowed_power"] is got["ecc_errors"] is None
    assert card.temperature_c == 45


@pytest.mark.parametrize(
    ("bits", "heat", "power"),
    [
        ("0x0000000000000000", False, False),
        ("0x0000000000000001", False, False),  # idle
        ("0x0000000000000004", False, False),  # its power limit, normal under load
        ("0x0000000000000400", False, False),  # nobody has described this one
        ("0x0000000000000020", True, False),
        ("0x0000000000000040", True, False),
        ("0x0000000000000080", False, True),
        ("0x00000000000004e4", True, True),
    ],
)
async def test_why_the_card_slows_down(
    machine: Machine, bits: str, heat: bool, power: bool
) -> None:
    machine.say(row(0), extra={BITS: bits})
    [card] = (await machine.reader().read()).cards
    assert (card.slowed_heat, card.slowed_power) == (heat, power)


async def test_an_older_driver_has_the_older_name(machine: Machine) -> None:
    machine.say(row(0), extra={"clocks_throttle_reasons.active": "0x20"}, unknown=(BITS,))
    reader = machine.reader()
    state = await reader.read()
    assert state.state == "ok" and state.cards[0].slowed_heat is True
    assert machine.starts() == 2  # in the same reading
    await reader.read()
    assert machine.starts() == 3  # remembered
    assert "clocks_throttle_reasons.active" in machine.queries()[-1]


async def test_a_driver_that_knows_neither_name(machine: Machine) -> None:
    machine.say(row(0), extra=VALUES, unknown=(BITS, "clocks_throttle_reasons.active"))
    reader = machine.reader()
    [card] = (await reader.read()).cards
    assert (card.temperature_c, card.memory_total_mb, card.fan_percent) == (45, 24576, None)
    assert machine.starts() == 3
    await reader.read()
    assert machine.starts() == 4 and "fan.speed" not in machine.queries()[-1]


async def test_another_error_is_not_an_unknown_field(machine: Machine) -> None:
    machine.say("something else", 2)
    state = await machine.reader().read()
    assert state.state == "failed" and machine.starts() == 1


# -- the alerts ------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def every_minute(watch: Watch, clock: Clock, times: int) -> None:
    for _ in range(times):
        clock.now += 60
        await watch.check()


def slow(bits: str, temp: int = 70) -> dict[str, Any]:
    return {"out": row(0, temp), "extra": {BITS: bits}}


async def test_a_card_at_its_limit_is_at_most_one_message(machine: Machine, store: Store) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    # A minute hot and a minute cool is not hot; three hot ones are.
    for temp in [86, 84] * 15 + [86, 86, 86, 84] * 8:
        machine.say(row(0, temp))
        await every_minute(watch, clock, 1)
        watch.sweep(0)
    assert [kind for kind, _ in watch.told()] == [EventKind.OPENED]


async def test_a_hot_card_is_over_5_degrees_below_or_after_10_minutes(
    machine: Machine, store: Store
) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(row(0, 90))
    await every_minute(watch, clock, 3)
    machine.say(row(0, 80))  # 5 degrees below: at once
    await every_minute(watch, clock, 1)
    assert not watch.open()
    machine.say(row(0, 90))
    await every_minute(watch, clock, 3)
    machine.say(row(0, 81))  # below, but not clearly; also after a restart
    again = Watch(machine, store, clock=clock)
    await every_minute(again, clock, 10)
    assert len(again.open()) == 1 and not again.told()
    await every_minute(again, clock, 1)
    assert not again.open()


async def test_slowing_down_for_5_minutes(machine: Machine, store: Store) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(**slow("0x40"))
    await every_minute(watch, clock, 5)
    assert not watch.incidents()  # 4 minutes
    machine.say(**slow("0x4"))
    await every_minute(watch, clock, 1)
    machine.say(**slow("0x40"))
    await every_minute(watch, clock, 5)
    assert not watch.incidents()  # started again
    await every_minute(watch, clock, 1)
    [incident] = watch.open()
    assert incident.severity is Severity.MINOR
    assert "slows itself down because the card or its memory is too hot" in incident.title
    await every_minute(watch, clock, 3)
    assert len(watch.told()) == 1
    machine.say(**slow("0x4"))
    await every_minute(watch, clock, 1)
    assert not watch.open()


async def test_the_power_supply(machine: Machine, store: Store) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(**slow("0x80"))
    await every_minute(watch, clock, 6)
    [incident] = watch.open()
    assert incident.severity is Severity.MINOR and "power cable" in incident.title


@pytest.mark.usefixtures("no_wait")
async def test_no_message_about_slowing_down_when_it_is_switched_off(
    machine: Machine, store: Store
) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock, settings=ResourcesSettings(gpu_slowdown=False))
    machine.say(**slow("0xe0"))
    await every_minute(watch, clock, 10)
    assert not watch.incidents()
    machine.say(**slow("0xe0", 92))
    await every_minute(watch, clock, 1)
    assert "92 °C" in watch.open()[0].title  # the heat is still reported


async def test_one_reading_and_a_long_time_are_not_5_minutes(
    machine: Machine, store: Store
) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(**slow("0x40"))
    await watch.check()
    clock.now += 8 * 3600
    await watch.check()
    assert not watch.incidents()


@pytest.mark.usefixtures("no_wait")
async def test_hot_and_slowed_is_one_message(machine: Machine, store: Store) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(**slow("0x60", 92))
    await watch.check()
    [incident] = watch.open()
    assert "92 °C" in incident.title and "slows itself down" in incident.title
    for temp in (93, 95, 91, 94, 96, 97, 90):
        machine.say(**slow("0x60", temp))
        await every_minute(watch, clock, 1)
    assert len(watch.told()) == 1 and len(watch.incidents()) == 1


async def test_a_restart_does_not_end_the_slow_card(machine: Machine, store: Store) -> None:
    clock = Clock()
    watch = Watch(machine, store, clock=clock)
    machine.say(**slow("0x40"))
    await every_minute(watch, clock, 6)
    again = Watch(machine, store, clock=Clock())
    await again.check(3)
    assert len(again.open()) == 1 and not again.told()
    machine.say(**slow("0x0"))
    again.detector.reader.good_for_s = 0
    await again.check()
    assert not again.open()


async def test_the_fan_stands_still(machine: Machine, store: Store) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, 81), extra={"fan.speed": "0"})
    await watch.check()
    assert not watch.incidents()  # two readings in a row
    await watch.check()
    [incident] = watch.open()
    assert incident.severity is Severity.MAJOR and "fan stands still" in incident.title
    machine.say(row(0, 82), extra={"fan.speed": "[N/A]"})
    await watch.check()
    assert len(watch.open()) == 1  # not known is not over
    machine.say(row(0, 82), extra={"fan.speed": "60"})
    await watch.check()
    assert not watch.open()


@pytest.mark.parametrize(("temp", "fan"), [(60, "0"), (84, "[N/A]")])
async def test_a_fan_that_is_fine(machine: Machine, store: Store, temp: int, fan: str) -> None:
    watch = Watch(machine, store)
    machine.say(row(0, temp), extra={"fan.speed": fan})
    await watch.check(4)
    assert not watch.incidents()


async def test_full_memory_only_when_asked_for(machine: Machine, store: Store) -> None:
    clock = Clock()
    full = f"0, GPU-00000000, 00000000:01:00.0, {MODEL}, 50, 23500, 24576, 5\n"
    machine.say(full)
    watch = Watch(machine, store, clock=clock)
    await every_minute(watch, clock, 10)
    assert not watch.incidents()
    asked = Watch(machine, store, clock=clock, settings=ResourcesSettings(gpu_memory_percent=90))
    await every_minute(asked, clock, 5)
    assert not asked.incidents()
    await every_minute(asked, clock, 1)
    [incident] = asked.open()
    assert incident.severity is Severity.MINOR and "memory" in incident.title
    machine.say(row(0))
    await every_minute(asked, clock, 1)
    assert not asked.open()


# -- AMD and Intel, from /sys ----------------------------------------------------------------


class Card:
    """A card in the made-up /sys."""

    def __init__(
        self, machine: Machine, bus: int, vendor: str, driver: str, status: str = "active"
    ) -> None:
        self.folder = machine.sys / f"0000:{bus:02x}:00.0"
        self.folder.mkdir()
        self.put("vendor", vendor)
        self.put("class", "0x030000")
        (self.folder / "driver").symlink_to(f"../../../bus/pci/drivers/{driver}")
        self.put("power/runtime_status", status)

    def put(self, name: str, value: object) -> None:
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{value}\n")

    def sensors(self, name: str, **files: object) -> None:
        self.put("hwmon/hwmon3/name", name)
        for file, value in files.items():
            self.put(f"hwmon/hwmon3/{file}", value)


MiB = 2**20
AMD_NAME = "AMD Radeon RX 7900 XT/7900 XTX"


def amd(machine: Machine, bus: int = 3, temp: int = 60, **more: object) -> Card:
    card = Card(machine, bus, "0x1002", "amdgpu")
    card.put("gpu_busy_percent", 37)
    card.put("mem_info_vram_used", 1000 * MiB)
    card.put("mem_info_vram_total", 24000 * MiB)
    values: dict[str, object] = {
        "temp1_label": "edge",
        "temp1_input": temp * 1000,
        "temp1_crit": 100000,
        "temp3_label": "mem",
        "temp3_input": 70000,
        "power1_average": 210_000000,
        "power1_cap": 300_000000,
        "fan1_input": 1200,
        "pwm1": 102,
    }
    card.sensors("amdgpu", **(values | more))
    udev(machine, bus, "Navi 31 [Radeon RX 7900 XT/7900 XTX]")
    return card


def udev(machine: Machine, bus: int, model: str) -> None:
    folder = machine.sys.parent / "udev"
    folder.mkdir(exist_ok=True)
    text = f"I:1\nE:ID_MODEL_FROM_DATABASE={model}\nE:OTHER=x\n"
    (folder / f"+pci:0000:{bus:02x}:00.0").write_text(text)


def only_others(machine: Machine) -> None:
    """A computer without an NVIDIA card."""
    machine.unplug(1)
    machine.uninstall()


async def test_a_separate_amd_card(machine: Machine) -> None:
    only_others(machine)
    amd(machine)
    state = await machine.reader().read()
    assert state.state == "none" and state.cards == ()
    [card] = state.others
    assert (card.name, card.maker, card.integrated) == (AMD_NAME, "amd", False)
    assert (card.temperature_c, card.memory_temperature_c) == (60, 70)
    assert (card.memory_used_mb, card.memory_total_mb) == (1000, 24000)
    assert (card.utilization_percent, card.power_w, card.power_limit_w) == (37, 210, 300)
    assert (card.fan_rpm, card.fan_percent, card.temperature_limit_c) == (1200, 40, 100)
    assert card.bus == "0000:03:00.0" and card.asleep is False


async def test_a_newer_chip_has_only_power_input(machine: Machine) -> None:
    card = amd(machine, power1_input=55_000000)
    (card.folder / "hwmon/hwmon3/power1_average").unlink()
    [got] = (await machine.reader().read()).others
    assert got.power_w == 55


async def test_a_chip_in_a_processor(machine: Machine, store: Store) -> None:
    only_others(machine)
    card = Card(machine, 4, "0x1002", "amdgpu")
    card.put("mem_info_vram_used", 100 * MiB)
    card.put("mem_info_vram_total", 512 * MiB)
    card.put("mem_info_gtt_used", 400 * MiB)
    card.put("mem_info_gtt_total", 16000 * MiB)
    card.sensors("amdgpu", temp1_label="edge", temp1_input=95000, in1_label="vddnb")
    udev(machine, 4, "Phoenix1 [Radeon 780M]")
    watch = Watch(machine, store)
    await watch.check(3)
    [got] = (await watch.detector.reader.read()).others
    assert (got.name, got.integrated) == ("AMD Radeon 780M", True)
    assert (got.memory_used_mb, got.memory_total_mb) == (500, 16512)
    assert not watch.incidents()  # 95 °C is what a processor may have


@pytest.mark.parametrize("driver", ["i915", "xe"])
async def test_an_arc_card(machine: Machine, driver: str) -> None:
    only_others(machine)
    card = Card(machine, 3, "0x8086", driver)
    if driver == "xe":
        card.sensors(
            driver,
            temp2_label="pkg",
            temp2_input=55000,
            temp3_label="vram",
            temp3_input=60000,
            fan1_input=900,
            power1_max=190_000000,
            energy1_input=1_000000,
        )
    else:
        card.sensors(driver, temp1_input=55000, energy1_input=1_000000)
    udev(machine, 3, "DG2 [Arc A770]")
    clock = Clock()
    reader = machine.reader(clock=clock)
    [got] = (await reader.read()).others
    assert (got.name, got.maker, got.temperature_c) == ("Intel Arc A770", "intel", 55)
    assert got.power_w is None and got.utilization_percent is None
    card.put("hwmon/hwmon3/energy1_input", 1_000000 + 600_000000)
    clock.now += 30
    [got] = (await reader.read()).others
    assert got.power_w == 20
    if driver == "xe":
        assert (got.memory_temperature_c, got.fan_rpm, got.power_limit_w) == (60, 900, 190)


async def test_an_intel_chip_in_a_processor_is_not_shown(machine: Machine) -> None:
    only_others(machine)
    Card(machine, 2, "0x8086", "i915")
    Card(machine, 3, "0x8086", "i915", status="suspended")
    assert (await machine.reader().read()).others == ()


async def test_a_sleeping_amd_card_is_not_read(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    only_others(machine)
    card = amd(machine)
    card.put("power/runtime_status", "suspended")
    read: list[str] = []
    real = gpu_sysfs._text

    def noted(path: Path, limit: int = 4096) -> str | None:
        if path.is_relative_to(card.folder):
            read.append(str(path.relative_to(card.folder)))
        return real(path, limit)

    monkeypatch.setattr(gpu_sysfs, "_text", noted)
    [got] = (await machine.reader().read()).others
    assert (got.name, got.asleep, got.temperature_c) == (AMD_NAME, True, None)
    assert read == ["power/runtime_status"]


async def test_names_without_udev_and_two_equal_cards(machine: Machine) -> None:
    only_others(machine)
    first = Card(machine, 3, "0x1002", "amdgpu")
    first.put("product_name", "Radeon Pro " + "x" * 200)
    Card(machine, 4, "0x1002", "amdgpu")
    Card(machine, 5, "0x1002", "amdgpu")
    names = [c.name for c in (await machine.reader().read()).others]
    assert names[0].startswith("AMD Radeon Pro") and len(names[0]) <= 80
    assert names[1:] == ["AMD graphics card (04:00.0)", "AMD graphics card (05:00.0)"]


async def test_values_that_cannot_be_read(machine: Machine) -> None:
    card = amd(machine)
    (card.folder / "gpu_busy_percent").unlink()
    (card.folder / "gpu_busy_percent").mkdir()  # reading it is an error, as in a reset
    card.put("hwmon/hwmon3/temp1_input", "")
    [got] = (await machine.reader().read()).others
    assert got.utilization_percent is None and got.temperature_c is None
    assert got.memory_total_mb == 24000


async def test_a_file_that_never_answers(machine: Machine) -> None:
    card = amd(machine)
    reader = machine.reader(sysfs_wait_s=2)
    await reader.read()
    stuck = card.folder / "gpu_busy_percent"
    stuck.unlink()
    os.mkfifo(stuck)
    try:
        for _ in range(3):
            state = await reader.read()
            assert state.cards[0].temperature_c == 45  # NVIDIA is not held back
            [got] = state.others
            assert (got.name, got.temperature_c) == (AMD_NAME, None)
        threads = [t for t in threading.enumerate() if t.name.endswith("amd graphics cards")]
        assert len(threads) == 1
        watch = Watch(machine, Store(":memory:"))
        watch.detector.reader = reader
        await watch.check()
        assert coverage_of(watch)["reason"] == "The AMD graphics card does not answer."
    finally:
        os.close(os.open(stuck, os.O_RDWR | os.O_NONBLOCK))  # lets the thread go
    await reader.aclose()


@pytest.mark.usefixtures("no_wait")
async def test_a_hot_amd_card_and_its_own_limit(machine: Machine, store: Store) -> None:
    only_others(machine)
    card = amd(machine, temp=80, temp1_crit=75000)
    watch = Watch(machine, store)
    await watch.check(3)
    [incident] = watch.open()
    assert incident.title == f"{AMD_NAME}: GPU at 80 °C, over its own limit of 75 °C"
    assert len(watch.told()) == 1
    card.put("hwmon/hwmon3/temp1_input", 70000)
    await watch.check()
    assert not watch.open()


async def test_the_fan_of_an_amd_card(machine: Machine, store: Store) -> None:
    only_others(machine)
    card = amd(machine, temp=82, fan1_input=0)
    watch = Watch(machine, store)
    await watch.check(2)
    [incident] = watch.open()
    assert "fan stands still" in incident.title
    card.put("hwmon/hwmon3/pwm1", 0)  # not asked to turn
    await watch.check()
    assert not watch.open()


@pytest.mark.usefixtures("no_wait")
async def test_a_card_that_is_taken_out_while_it_is_hot(machine: Machine, store: Store) -> None:
    only_others(machine)
    card = amd(machine, temp=95)
    watch = Watch(machine, store)
    await watch.check()
    shutil.rmtree(card.folder)
    again = Watch(machine, store)  # also after a restart
    await again.check(2)
    again.sweep(20)
    assert len(again.open()) == 1
    await again.check()
    again.sweep(20)
    assert not again.open() and not again.told()


@pytest.mark.usefixtures("no_wait")
async def test_a_hot_card_that_falls_asleep(machine: Machine, store: Store) -> None:
    only_others(machine)
    card = amd(machine, temp=95)
    watch = Watch(machine, store)
    await watch.check()
    card.put("power/runtime_status", "suspended")
    await watch.check()
    assert not watch.open()


async def test_coverage_names_all_makers(machine: Machine, store: Store) -> None:
    amd(machine)
    watch = Watch(machine, store)
    await watch.check()
    assert coverage_of(watch)["detail"] == f"temperature of {MODEL}, {AMD_NAME}"
    only_others(machine)
    watch = Watch(machine, Store(":memory:"))
    await watch.check()
    got = coverage_of(watch)
    assert (got["state"], got["detail"]) == ("watching", f"temperature of {AMD_NAME}")


async def test_coverage_without_a_pci_bus(machine: Machine, store: Store) -> None:
    only_others(machine)
    machine.sys.rmdir()  # as on a small ARM board and in some virtual machines
    watch = Watch(machine, store)
    await watch.check()
    got = coverage_of(watch)
    assert (got["state"], got["fix"]) == ("missing", "") and "was found" in got["reason"]


async def test_coverage_when_nvidia_smi_lists_nothing(machine: Machine, store: Store) -> None:
    amd(machine)
    machine.unplug(1)
    machine.say("")
    watch = Watch(machine, store)
    await watch.check()
    assert coverage_of(watch)["detail"] == f"temperature of {AMD_NAME}"


async def test_the_power_of_an_arc_card_after_a_read_that_waited(machine: Machine) -> None:
    """The time counts when the energy is read, not when the thread was asked."""
    only_others(machine)
    card = Card(machine, 3, "0x8086", "xe")
    card.sensors("xe", temp2_label="pkg", temp2_input=55000, energy1_input=0)
    [found] = gpu_sysfs.find(machine.sys) or ()
    _, energy = gpu_sysfs.read(machine.sys, machine.sys, [found], {}, lambda: 60.0)
    assert energy == {"0000:03:00.0": (60.0, 0)}
    card.put("hwmon/hwmon3/energy1_input", 3000_000000)
    [got], _ = gpu_sysfs.read(machine.sys, machine.sys, [found], energy, lambda: 90.0)
    assert got.power_w == 100


async def test_a_thread_that_fails_after_the_wait_is_quiet(
    caplog: pytest.LogCaptureFixture,
) -> None:
    go = threading.Event()

    def work() -> None:
        go.wait(10)
        raise OSError("too late")

    thread: OneThread[None] = OneThread("late")
    with pytest.raises(TimeoutError):
        await thread.run(work, 0.05)
    go.set()
    for _ in range(100):
        if thread._call is not None and thread._call.done():
            break
        await asyncio.sleep(0.01)
    del thread
    gc.collect()  # asyncio complains when it throws the answer away
    await asyncio.sleep(0)
    assert "never retrieved" not in caplog.text


def test_what_the_ai_reads_about_a_card() -> None:
    card = GpuInfo(
        name="Card",
        temperature_c=71.4,
        memory_temperature_c=64,
        memory_used_mb=1000,
        memory_total_mb=24576,
        utilization_percent=98,
        power_w=48.31,
        power_limit_w=170,
        fan_percent=38,
        slowed_heat=True,
        ecc_errors=7,
    )
    assert _format_gpu(card) == (
        "gpu Card: 71.4 C, memory 64 C, 1000/24576 MiB, 98% busy, 48.3 of 170 W, "
        "fan asked to run at 38%, slows itself down: too hot, "
        "7 memory errors it could not correct since it started"
    )
    stuck = GpuInfo(name="Card", fan_percent=38, fan_rpm=0)
    assert _format_gpu(stuck) == "gpu Card: fan 0 rpm (asked to run at 38%)"
    assert _format_gpu(GpuInfo(name="Card", fan_rpm=900)) == "gpu Card: fan 900 rpm"
    assert _format_gpu(GpuInfo(name="Card")) == "gpu Card: no values"


async def test_the_dashboard_gets_the_cards_of_all_makers(machine: Machine) -> None:
    amd(machine)
    vitals = VitalsReader(["/"], gpu=machine.reader())
    got = await vitals.read()
    assert [(g.maker, g.name) for g in got.gpus] == [("nvidia", MODEL), ("amd", AMD_NAME)]


async def test_an_nvidia_problem_is_said_next_to_another_card(
    machine: Machine, store: Store
) -> None:
    amd(machine)
    machine.uninstall()
    watch = Watch(machine, store)
    await watch.check()
    got = coverage_of(watch)
    assert got["state"] == "missing" and "nvidia-smi was not found" in got["reason"]
    machine.install()
    machine.power(1, "active", driver="vfio-pci")
    await watch.check()
    assert coverage_of(watch)["detail"] == f"temperature of {AMD_NAME}"
