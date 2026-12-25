"""The health of drives: what UDisks2 answers, the rules, and a real bus with a made-up
UDisks service."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from dbus_fast import Message, MessageType, Variant
from dbus_fast.aio import MessageBus

from monaitoring import drives
from monaitoring.config import DrivesDetector as Settings
from monaitoring.config import parse_config
from monaitoring.detectors.drives import META, DrivesDetector, Finding, message
from monaitoring.drives import Drive, Reading, UDisks, build, names, pick
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Incident, IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store

from .test_coverage import make_config, watching

SERIAL = "S64ANS0R-A1B2"
OBJ = "/org/freedesktop/UDisks2"
T0 = float(int(time.time()) - 60)


def v(signature: str, value: Any) -> Variant:
    return Variant(signature, value)


def drive_props(model: str, serial: str, rotation: int = 0, bus: str = "", **more: Any) -> dict:
    return {
        "Vendor": v("s", more.get("vendor", "")),
        "Model": v("s", model),
        "Serial": v("s", serial),
        "Size": v("t", more.get("size", 4 * 10**12)),
        "RotationRate": v("i", rotation),
        "Removable": v("b", bus == "usb"),
        "MediaRemovable": v("b", more.get("media_removable", False)),
        "Optical": v("b", more.get("optical", False)),
        "ConnectionBus": v("s", bus),
    }


def ata(updated: float = T0, **more: Any) -> dict:
    return {
        "SmartSupported": v("b", more.get("supported", True)),
        "SmartEnabled": v("b", True),
        "SmartUpdated": v("t", int(updated)),
        "SmartFailing": v("b", more.get("failing", False)),
        "SmartPowerOnSeconds": v("t", more.get("seconds", 3 * 31_557_600)),
        "SmartTemperature": v("d", more.get("kelvin", 308.15)),
        "SmartNumAttributesFailing": v("i", more.get("attrs", 0)),
        "SmartNumBadSectors": v("x", more.get("bad", 0)),
        "SmartSelftestStatus": v("s", more.get("selftest", "success")),
    }


def nvme(updated: float = T0, **more: Any) -> dict:
    return {
        "SmartUpdated": v("t", int(updated)),
        "SmartCriticalWarning": v("as", more.get("warnings", [])),
        "SmartTemperature": v("q", more.get("kelvin", 314)),
        "SmartPowerOnHours": v("t", more.get("hours", 8766)),
        "SmartSelftestStatus": v("s", more.get("selftest", "success")),
    }


def attributes(**more: Any) -> dict:
    return {
        "avail_spare": v("y", more.get("spare", 100)),
        "spare_thresh": v("y", more.get("limit", 10)),
        "percent_used": v("y", more.get("used", 3)),
        "media_errors": v("t", more.get("media", 0)),
        "wctemp": v("q", more.get("wctemp", 353)),
        "cctemp": v("q", more.get("cctemp", 358)),
    }


def answer(*found: tuple[str, str, dict], version: str = "2.11.2") -> dict[str, Any]:
    """(object name, device, interfaces of the drive)"""
    objects: dict[str, Any] = {
        f"{OBJ}/Manager": {drives.MANAGER: {"Version": v("s", version)}},
        f"{OBJ}/block_devices/loop0": {
            drives.BLOCK: {"Drive": v("o", "/"), "Device": v("ay", b"/dev/loop0\0")}
        },
    }
    for name, device, interfaces in found:
        path = f"{OBJ}/drives/{name.replace('-', '_')}"
        objects[path] = interfaces
        objects[f"{OBJ}/block_devices/{device}"] = {
            drives.BLOCK: {
                "Drive": v("o", path),
                "Device": v("ay", f"/dev/{device}\0".encode()),
            }
        }
        objects[f"{OBJ}/block_devices/{device}p1"] = {
            drives.BLOCK: {"Drive": v("o", path), "Device": v("ay", f"/dev/{device}1\0".encode())},
            drives.PARTITION: {},
        }
    return objects


def fake_nvme(
    updated: float = T0, *, serial: str = SERIAL, device: str = "nvme0n1", **more: Any
) -> tuple[str, str, dict]:
    interfaces = {
        drives.DRIVE: drive_props("Samsung SSD 980 1TB", serial),
        drives.NVME: nvme(updated, **more),
    }
    return f"Samsung_{serial}", device, interfaces


def fake_ata(
    updated: float = T0, *, serial: str = "WD-WX12A1B2C3D4", device: str = "sda",
    rotation: int = 5400, model: str = "WDC WD40EFRX-68N32N0", **more: Any,
) -> tuple[str, str, dict]:  # fmt: skip
    interfaces = {
        drives.DRIVE: drive_props(model, serial, rotation),
        drives.ATA: ata(updated, **more),
    }
    return f"WD_{serial}", device, interfaces


def reading(
    *found: tuple[str, str, dict], extra: dict[str, Any] | None = None, **kw: Any
) -> Reading:
    """A recorded answer, parsed as a real one. `extra`: the attributes, by device."""
    given = pick(answer(*found, version=kw.pop("version", "2.11.2")))
    for f in given.found:
        f.attributes = (extra or {}).get(f.devices[0] if f.devices else "")
    return build(given, proc=kw.pop("proc", Path("/nonexistent")), sys=kw.pop("sys", Path("/no")))


# -- the answers of UDisks ----------------------------------------------------------------


def test_a_healthy_nvme() -> None:
    r = reading(fake_nvme(), extra={"nvme0n1": attributes()})
    [d] = r.drives
    assert d.name == "Samsung SSD 980 1TB (…A1B2)"
    assert (d.temperature_c, d.wear_percent, d.media_errors) == (40.9, 3, 0)
    assert d.power_hours == 8766 and d.devices == ("nvme0n1",) and d.updated == T0
    assert SERIAL not in repr(r)


def test_nonsense_values_are_unknown() -> None:
    r = reading(
        fake_nvme(kelvin=0, hours=0),
        extra={"nvme0n1": attributes(limit=100, used=255, wctemp=65535, cctemp=0)},
    )
    [d] = r.drives
    assert (d.temperature_c, d.wear_percent, d.spare_limit) == (None, None, None)
    assert (d.hot_limit_c, d.critical_limit_c, d.power_hours) == (None, None, None)


def test_never_read_means_nothing() -> None:
    [d] = reading(fake_ata(0, failing=True, bad=9)).drives
    assert d.updated is None and not d.failing and d.bad_sectors is None


def test_wear_of_a_sata_ssd() -> None:
    value = lambda i, val: (i, "x", 0, val, val, 0, 0, 0, {})  # noqa: E731
    rows = [value(177, 40), value(233, 0), value(202, 91)]
    [d] = reading(fake_ata(rotation=0), extra={"sda": rows}).drives
    assert d.wear_percent is None  # the first attribute that is there decides: 0 is nonsense
    [d] = reading(fake_ata(rotation=0), extra={"sda": [value(202, 91)]}).drives
    assert (d.wear_percent, d.wear_about) == (9, True)
    [d] = reading(fake_ata(rotation=7200), extra={"sda": [value(202, 91)]}).drives
    assert d.wear_percent is None  # never for a hard disk


def test_who_is_watched() -> None:
    usb = ("usb", "sdb", {drives.DRIVE: drive_props("Elements", "AAAA9999", -1, "usb")})
    dvd = ("dvd", "sr0", {drives.DRIVE: drive_props("DVD", "B1", -1, "usb", optical=True)})
    card = ("sd", "sdc", {drives.DRIVE: drive_props("Reader", "C1", 0, "usb", size=0)})
    stick = (
        "stick",
        "sdd",
        {drives.DRIVE: drive_props("Stick", "D1", 0, "usb", media_removable=True)},
    )
    virtual = ("vm", "sde", {drives.DRIVE: drive_props("QEMU HARDDISK", "E1", 0)})
    r = reading(usb, dvd, card, stick, virtual, fake_ata())
    assert [d.name for d in r.drives] == ["WDC WD40EFRX-68N32N0 (…C3D4)"]
    assert r.silent == ("Elements (…9999)",)


def test_udisks_too_old_for_nvme(tmp_path: Path) -> None:
    (tmp_path / "class/nvme/nvme0").mkdir(parents=True)
    old = ("nvme", "nvme0n1", {drives.DRIVE: drive_props("Samsung", SERIAL)})
    r = reading(old, version="2.9.4", sys=tmp_path)
    assert r.drives == () and r.nvme_unread == "UDisks 2.10 or newer is needed for NVMe drives"
    assert "2.10" not in reading(old, version="2.11.0", sys=tmp_path).nvme_unread


def test_folders_of_btrfs_on_two_drives_by_its_mapper_name(tmp_path: Path) -> None:
    sys, proc = tmp_path / "sys", tmp_path / "proc"
    for name in ("sda", "dm-0", "sdb"):
        path = sys / "devices" / name
        (path / "dm").mkdir(parents=True)
        (sys / "class/block").mkdir(parents=True, exist_ok=True)
        (sys / "class/block" / name).symlink_to(path)
    (sys / "devices/dm-0/dm/name").write_text("crypt\n")
    (sys / "devices/dm-0/slaves").mkdir()
    (sys / "devices/dm-0/slaves/sda").symlink_to(sys / "devices/sda")
    devices = sys / "fs/btrfs/uuid/devices"
    devices.mkdir(parents=True)
    for name in ("dm-0", "sdb"):
        (devices / name).symlink_to(sys / "devices" / name)
    (proc / "1").mkdir(parents=True)
    (proc / "1/mountinfo").write_text("1 1 0:30 / /data rw - btrfs /dev/mapper/crypt rw\n")
    assert drives.folders_by_disk(proc, sys) == {
        "sda": [("/data", True)],
        "sdb": [("/data", True)],
    }


def test_names() -> None:
    def p(model: str, serial: str, vendor: str = "") -> dict:
        return drive_props(model, serial, vendor=vendor)

    same = [(p("WD Red", "1111A1B2"), ["sda"]), (p("WD Red", "2222A1B2"), ["sdb"])]
    assert names(same) == ["WD Red (…1A1B2)", "WD Red (…2A1B2)"]
    twins = [(p("Clone", "XYZ1234"), ["sda"]), (p("Clone", "XYZ1234"), ["sdb"])]
    assert names(twins) == ["Clone (…1234, sda)", "Clone (…1234, sdb)"]
    assert names([(p("Disk Disk 4TB", ""), ["sdc"])]) == ["Disk 4TB (sdc)"]
    assert names([(p("Red", "K7", "ATA"), ["sda"])]) == ["Red (…7)"]  # never the whole number
    assert names([(p("Elements", "AB12", "WD"), ["sda"])]) == ["WD Elements (…B12)"]
    [long] = names([(p("M" * 200 + "\x1b[31m\n", "12345678"), ["sda"])])
    assert len(long) == 60 and long.endswith("(…5678)") and long.isprintable()
    assert names([(p("Case 0123456789", "0123456789"), ["sda"])]) == ["Case (…6789)"]


def test_folders_through_raid_and_encryption(tmp_path: Path) -> None:
    sys, proc = tmp_path / "sys", tmp_path / "proc"
    disks = sys / "devices/disks"

    def block(path: Path, number: str, *, partition: bool = False, below: tuple = ()) -> Path:
        path.mkdir(parents=True)
        if partition:
            (path / "partition").write_text("1\n")
        for i in below:
            (path / "slaves").mkdir(exist_ok=True)
            (path / "slaves" / i.name).symlink_to(i)
        for folder, name in (("dev/block", number), ("class/block", path.name)):
            (sys / folder).mkdir(parents=True, exist_ok=True)
            (sys / folder / name).symlink_to(path)
        return path

    block(disks / "sda", "8:0")
    sda1 = block(disks / "sda/sda1", "8:1", partition=True)
    block(disks / "sdb", "8:16")
    sdb1 = block(disks / "sdb/sdb1", "8:17", partition=True)
    md = block(disks / "md0", "9:0", below=(sda1, sdb1))
    block(disks / "dm-0", "253:0", below=(md,))
    proc.joinpath("1").mkdir(parents=True)
    line = "{n} 1 {dev} {root} {point} rw - {kind} /dev/x rw\n"
    (proc / "1/mountinfo").write_text(
        line.format(n=1, dev="253:0", root="/", point="/srv", kind="ext4")
        + line.format(n=2, dev="253:0", root="/sub", point="/srv/sub", kind="ext4")
        + line.format(n=3, dev="8:1", root="/", point="/boot", kind="vfat")
        + line.format(n=4, dev="8:1", root="/", point="/var/lib/docker/x", kind="ext4")
        + line.format(n=5, dev="0:40", root="/", point="/tank", kind="zfs")
    )
    found = drives.folders_by_disk(proc, sys)
    assert found["sda"] == [("/srv", True), ("/boot", False)]
    assert found["sdb"] == [("/srv", True)]
    r = reading(fake_ata(), proc=proc, sys=sys)
    assert r.drives[0].folders == ("/boot", "/srv") and r.drives[0].shared


# -- the rules and the engine -------------------------------------------------------------


class Fake:
    def __init__(self) -> None:
        self.next = Reading()

    async def read(self) -> Reading:
        return self.next


class Watch:
    """The detector and the engine, as `Monitor` wires them."""

    def __init__(self, store: Store, *, settings: Settings | None = None) -> None:
        self.store = store
        self.engine = Engine(store, parse_config({}).notify_rules)
        self.fake = Fake()
        self.now = datetime.fromtimestamp(T0).astimezone()
        self.detector = DrivesDetector(
            settings or Settings(),
            self.fake,
            store,
            ttl_keys=self.engine.ttl_keys,
            close=self.close,
            clock=lambda: self.now,
        )
        self.events: list[Event] = []
        self.signals: list[Signal] = []

    def close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.events += self.engine.close_without_recovery(incident_id, key, subject, note, self.now)

    async def check(
        self, *found: tuple[str, str, dict], extra: dict[str, Any] | None = None, save: bool = True
    ) -> list[Signal]:
        self.fake.next = reading(*found, extra=extra)
        self.signals = await self.detector.check()
        for signal in self.signals:
            self.events += self.engine.process(signal)
        if save:
            self.detector.handed_over()
        return self.signals

    def told(self) -> list[tuple[EventKind, str]]:
        return [(e.kind, e.incident.title) for e in self.events if e.notify]

    def open(self) -> list[Incident]:
        active = (IncidentState.OPEN, IncidentState.DIAGNOSED)
        return [i for i in self.store.list_incidents() if i.state in active]

    def sweep(self, later: float) -> None:
        self.events += self.engine.sweep(utcnow() + timedelta(seconds=later))


NAME = "WDC WD40EFRX-68N32N0 (…C3D4)"


async def test_a_failing_drive_is_one_critical_message(tmp_path: Path) -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True, bad=8, selftest="error_read"))
    await watch.check(fake_ata(failing=True, bad=8))
    [(kind, title)] = watch.told()
    assert kind is EventKind.OPENED
    assert title.startswith(f"{NAME}: the drive says that it is failing.")
    assert "Copy your data now, then replace the drive." in title
    [incident] = watch.open()
    assert incident.severity is Severity.CRITICAL
    assert "WX12A1B2C3D4" not in watch.store.meta(META) + repr(watch.signals)


async def test_old_bad_sectors_stay_quiet_new_ones_do_not() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(bad=8))
    [(_, title)] = watch.told()
    assert "already has 8 bad sectors" in title
    assert watch.open()[0].severity is Severity.MINOR
    for _ in range(3):  # no "ok" and nothing more
        assert await watch.check(fake_ata(bad=8)) == []
    assert watch.open() and watch.engine.ttl_keys == {f"drive:{NAME}": 7 * 86400}
    watch.sweep(8 * 86400)  # nobody says "repaired"
    assert watch.open() == []
    await watch.check(fake_ata(bad=8))
    assert len(watch.told()) == 1  # no "recovered", and three years of this say nothing
    await watch.check(fake_ata(bad=16))
    assert "new bad sectors: 16 now, 8 before" in watch.told()[-1][1]
    assert watch.open()[0].severity is Severity.MAJOR
    await watch.check(fake_ata(bad=2))  # fell: remembered, not said
    assert len(watch.told()) == 2
    assert json.loads(watch.store.meta(META))[NAME]["bad"] == 2


async def test_resolved_by_hand_stays_resolved() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata())
    await watch.check(fake_ata(bad=3))
    watch.engine.resolve_by_hand(watch.open()[0].id, utcnow())
    await watch.check(fake_ata(bad=3))
    await watch.check(fake_ata(bad=3))
    assert watch.open() == [] and len(watch.told()) == 1
    assert watch.engine.ttl_keys == {}


async def test_a_restart_and_a_kill_say_nothing_twice(tmp_path: Path) -> None:
    store = Store(tmp_path / "db")
    watch = Watch(store)
    await watch.check(fake_ata())
    await watch.check(fake_ata(bad=4), save=False)  # killed before the row was written
    again = Watch(store)
    await again.check(fake_ata(bad=4))  # said again, into the same incident
    assert len(watch.told()) == 1 and again.told() == [] and len(again.open()) == 1
    third = Watch(store)
    assert third.engine.ttl_keys == {f"drive:{NAME}": 7 * 86400}
    assert await third.check(fake_ata(bad=4)) == []


async def test_wear_once_and_again_at_100_percent() -> None:
    watch = Watch(Store(":memory:"))
    for used in (89, 92, 92, 95, 101, 110):
        await watch.check(fake_nvme(), extra={"nvme0n1": attributes(used=used)})
    assert [t.split(": ", 1)[1].split(".")[0] for _, t in watch.told()] == [
        "92% of the planned life of the drive is used up"
    ]
    assert watch.open()[0].severity is Severity.MINOR
    said = [r.message for r in watch.store.signals_for(watch.open()[0].id)]
    assert any("used up its planned life (101%)" in m for m in said)


async def test_too_hot_needs_two_readings() -> None:
    watch = Watch(Store(":memory:"))
    hot = {"warnings": ["temperature"], "kelvin": 355}
    extra = {"nvme0n1": attributes()}
    await watch.check(fake_nvme(T0, **hot), extra=extra)
    await watch.check(fake_nvme(T0, **hot), extra=extra)  # the same reading again
    assert watch.told() == []
    await watch.check(fake_nvme(T0 + 600, **hot), extra=extra)
    [(_, title)] = watch.told()
    assert "too hot, 82 °C (it warns at 80 °C, critical at 85 °C)" in title
    await watch.check(fake_nvme(T0 + 1200), extra=extra)
    assert watch.open() == []


async def test_hot_is_still_known_after_a_restart() -> None:
    store = Store(":memory:")
    watch = Watch(store)
    hot = {"warnings": ["temperature"], "kelvin": 355}
    for n in range(2):
        await watch.check(fake_nvme(T0 + n * 600, **hot))
    again = Watch(store)
    [signal] = await again.check(fake_nvme(T0 + 1200, **hot))
    assert signal.status is SignalStatus.FAILING and again.told() == []


async def test_a_drive_that_is_asleep_keeps_what_is_known() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True))
    watch.now += timedelta(days=7)
    assert await watch.check(fake_ata()) == []
    assert watch.open() and watch.detector.views[0].health == "asleep"
    watch = Watch(Store(":memory:"))
    watch.now += timedelta(days=7)
    assert await watch.check(fake_ata(failing=True)) == []
    assert watch.open() == []
    watch.now -= timedelta(days=7)
    await watch.check(fake_ata(0))
    assert watch.detector.views[0].health == "unknown" and watch.open() == []


async def test_one_drive_one_incident_about_the_worst() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_nvme(), extra={"nvme0n1": attributes(used=95)})
    await watch.check(fake_nvme(), extra={"nvme0n1": attributes(used=95, spare=5)})
    await watch.check(
        fake_nvme(warnings=["degraded", "spare"]), extra={"nvme0n1": attributes(used=95, spare=5)}
    )
    [incident] = watch.open()
    assert incident.severity is Severity.CRITICAL and "says that it is failing" in incident.title
    assert [k for k, _ in watch.told()] == [
        EventKind.OPENED,
        EventKind.ESCALATED,
        EventKind.ESCALATED,
    ]


async def test_the_end_of_a_state_does_not_leave_its_title() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata())
    await watch.check(fake_ata(bad=4, attrs=1))
    await watch.check(fake_ata(bad=4))
    assert "new bad sectors" in watch.open()[0].title


async def test_the_same_drive_under_another_device_name() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True))
    await watch.check(fake_ata(failing=True, device="sdc"))
    assert len(watch.open()) == 1 and len(watch.told()) == 1


async def test_two_failing_drives_are_two_incidents(tmp_path: Path) -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True), fake_ata(failing=True, serial="Q9", device="sdb"))
    assert len(watch.open()) == 2 and len(watch.told()) == 2


async def test_a_gone_drive_closes_quietly_after_a_day() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True))
    for hours in (1, 2, 3, 23):
        watch.now = datetime.fromtimestamp(T0).astimezone() + timedelta(hours=hours)
        await watch.check()
        assert watch.open()
    watch.now += timedelta(hours=3)
    await watch.check()
    assert watch.open() == [] and len(watch.told()) == 1
    watch.now += timedelta(days=400)
    await watch.check()
    assert json.loads(watch.store.meta(META)) == {}


async def test_a_clock_that_jumps_is_not_a_day_without_the_drive() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True))
    await watch.check()
    watch.now += timedelta(days=3)
    await watch.check()
    assert watch.open()


async def test_an_ignored_drive() -> None:
    store = Store(":memory:")
    watch = Watch(store)
    await watch.check(fake_ata(failing=True))
    ignoring = Watch(store, settings=Settings(ignore=["WDC*"]))
    assert await ignoring.check(fake_ata(failing=True)) == []
    assert ignoring.open() == [] and ignoring.detector.views == []


async def test_no_answer_of_udisks_changes_nothing() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(failing=True))
    watch.fake.next = Reading("no answer", "TimeoutError")
    assert await watch.detector.check() == []
    watch.detector.handed_over()
    assert watch.open()


@pytest.mark.parametrize("text", ["not json", "[1]", '{"a": {"b": 1}}'])
async def test_a_damaged_row_is_not_fatal(text: str) -> None:
    store = Store(":memory:")
    store.set_meta(META, text)
    watch = Watch(store)
    await watch.check(fake_ata(bad=1))
    assert len(watch.told()) == 1


def test_the_message_fits_into_a_title() -> None:
    drive = Drive("n" * 60, folders=tuple(f"/very/long/folder/name/number/{i}" for i in range(9)))
    for found in (Finding(Severity.CRITICAL, "x" * 50, "Copy your data now, then replace it."),):
        text = message(drive, found)
        assert len(f"{drive.name}: {text}") <= 200 and text.endswith("replace it.")
    short = Drive("d", folders=("/", "/srv", "/home", "/x"), shared=True)
    assert "It is part of /, /srv, /home and more." in message(short, found)
    two = Drive("d", folders=("/srv", "/home"))
    assert "It holds /srv and /home." in message(two, found)


# -- in the program -----------------------------------------------------------------------


async def test_coverage_evidence_tool_and_metrics(tmp_path: Path) -> None:
    config = make_config(tmp_path, metrics={"enabled": True})
    async with watching(config) as monitor:
        assert monitor.drives is not None
        fake = Fake()
        monitor.drives.reader = fake

        def area(names: bool = True) -> Any:
            return next(a for a in monitor.coverage(names).areas if a.id == "drives")

        assert area().state == "starting"
        for state, expected in (("missing", "udisks2"), ("no bus", "D-Bus"), ("denied", "may not")):
            fake.next = Reading(state)
            await monitor.drives.check()
            assert expected in area().reason
        failing = reading(fake_ata(time.time(), failing=True))
        fake.next = Reading(drives=failing.drives, silent=("Elements (…9999)",))
        for signal in await monitor.drives.check():
            await monitor.emit(signal)
        monitor.drives.handed_over()
        assert (area().state, area().detail) == ("watching", "1 drive")
        assert "Elements" in area().reason and "Elements" not in area(False).reason
        [incident] = monitor.store.list_incidents()
        evidence = await monitor.collector.collect(incident, utcnow())
        assert f"drive {NAME}: failing" in evidence["drives"]
        assert "WX12A1B2C3D4" not in json.dumps(evidence)
        snapshot = await monitor.toolbox.call("resource_snapshot", {})
        assert f"drive {NAME}: failing" in str(snapshot)
        text = monitor.metrics.render(None)[0].decode()
        assert f'monaitoring_drive_temperature_celsius{{drive="{NAME}"}} 35.0' in text
        fake.next = Reading()
        await monitor.drives.check()
        monitor.drives.handed_over()
        assert "monaitoring_drive_temperature" not in monitor.metrics.render(None)[0].decode()


# -- with a disk incident -----------------------------------------------------------------


def disk_read_only(path: str, now: datetime) -> Signal:
    return Signal(
        source="disk",
        subject=path,
        status=SignalStatus.FAILING,
        message=f"disk {path} became read-only",
        severity=Severity.CRITICAL,
        ts=now,
        cause_marker="disk-read-only",
        retitle=True,
        headline=True,
    )


def failing_drive(folders: tuple[str, ...], now: datetime, name: str = "d") -> Signal:
    return Signal(
        source="drive",
        subject=name,
        status=SignalStatus.FAILING,
        message="the drive says that it is failing",
        severity=Severity.CRITICAL,
        ts=now,
        cause_marker="disk-read-only",
        headline=True,
        details={"folders": list(folders)},
    )


@pytest.mark.parametrize("drive_first", [True, False])
def test_a_failing_drive_and_its_read_only_disk_are_one(drive_first: bool) -> None:
    engine = Engine(Store(":memory:"), parse_config({}).notify_rules)
    now = utcnow()
    both = [failing_drive(("/srv",), now), disk_read_only("/srv", now)]
    events = [e for s in (both if drive_first else both[::-1]) for e in engine.process(s)]
    assert [e.kind for e in events if e.notify] == [EventKind.OPENED]
    [incident] = engine.store.list_incidents()
    assert "the drive says" in incident.title


@pytest.mark.parametrize("disk_first", [True, False])
async def test_a_dying_drive_is_told_once_and_keeps_the_title(disk_first: bool) -> None:
    """A disk that is read-only and then turns out to be on a dying drive: "copy your data" is
    news. Later checks tell nothing more, and the disk does not take the title back."""
    watch = Watch(Store(":memory:"))
    [healthy] = reading(fake_ata()).drives
    [failing] = reading(fake_ata(failing=True)).drives
    for n in range(4):
        drive = failing if n or not disk_first else healthy
        watch.fake.next = Reading(drives=[replace(drive, folders=("/srv",))])
        signals = await watch.detector.check()
        if n or disk_first:
            signals.insert(0, disk_read_only("/srv", watch.now))
        for signal in signals:
            watch.events += watch.engine.process(signal)
        watch.detector.handed_over()
        watch.now += timedelta(minutes=1)
    [incident] = watch.store.list_incidents()
    assert incident.title.startswith(f"{NAME}: the drive says that it is failing")
    kinds = [kind for kind, _ in watch.told()]
    assert kinds == [EventKind.OPENED, *([EventKind.ESCALATED] if disk_first else [])]


@pytest.mark.parametrize("drive_first", [True, False])
def test_a_read_only_disk_elsewhere_is_told(drive_first: bool) -> None:
    engine = Engine(Store(":memory:"), parse_config({}).notify_rules)
    now = utcnow()
    both = [failing_drive(("/srv",), now), disk_read_only("/data", now)]
    events = [e for s in (both if drive_first else both[::-1]) for e in engine.process(s)]
    assert [e.kind for e in events if e.notify] == [EventKind.OPENED, EventKind.OPENED]


# -- a real bus ---------------------------------------------------------------------------

needs_bus = pytest.mark.skipif(
    shutil.which("dbus-daemon") is None, reason="dbus-daemon is not installed"
)


@asynccontextmanager
async def udisks_bus(
    monkeypatch: pytest.MonkeyPatch, objects: dict[str, Any] | None, attrs: Any = None
) -> AsyncIterator[list[str]]:
    """A private bus. `objects` None: no service; `attrs` "hang": one that never answers."""
    with tempfile.TemporaryDirectory() as tmp:
        address = f"unix:path={tmp}/bus"
        monkeypatch.setattr(drives, "BUS_ADDRESS", address)
        config = Path(tmp) / "bus.conf"
        config.write_text(
            f"<busconfig><listen>{address}</listen><auth>EXTERNAL</auth>"
            '<policy context="default"><allow user="*"/><allow own="*"/>'
            '<allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/>'
            "</policy></busconfig>"
        )
        daemon = await asyncio.create_subprocess_exec(
            "dbus-daemon",
            f"--config-file={config}",
            "--nofork",
            "--print-address",
            stdout=asyncio.subprocess.PIPE,
        )
        assert daemon.stdout is not None
        await daemon.stdout.readline()
        service = await MessageBus(bus_address=address).connect()
        calls: list[str] = []

        def handle(msg: Message) -> Message | bool | None:
            if msg.message_type is not MessageType.METHOD_CALL or msg.destination not in (
                drives.DEST,
                service.unique_name,
            ):
                return None
            calls.append(f"{msg.member} {msg.body}")
            if msg.member == "GetManagedObjects":
                if objects == {}:
                    return True  # never answered
                return Message.new_method_return(msg, "a{oa{sa{sv}}}", [objects])
            if msg.member == "SmartGetAttributes":
                if attrs == "hang":
                    return True
                if msg.interface == drives.ATA:
                    return Message.new_method_return(msg, "a(ysqiiixia{sv})", [attrs or []])
                return Message.new_method_return(msg, "a{sv}", [attrs or {}])
            return None

        if objects is not None:
            service.add_message_handler(handle)
            await service.request_name(drives.DEST)
        try:
            yield calls
        finally:
            service.disconnect()
            daemon.kill()
            await daemon.wait()


@needs_bus
async def test_a_real_bus(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    objects = answer(fake_nvme(), fake_ata(rotation=0))
    async with udisks_bus(monkeypatch, objects, None) as calls:
        r = await UDisks(proc=tmp_path, sys=tmp_path, container=False).read()
    assert r.state == "ok" and len(r.drives) == 2
    asked = [c for c in calls if c.startswith("Smart")]
    assert len(asked) == 2 and sum("nowakeup" in c for c in asked) == 1  # the SATA one


@needs_bus
async def test_no_udisks(monkeypatch: pytest.MonkeyPatch) -> None:
    async with udisks_bus(monkeypatch, None):
        r = await UDisks(container=False).read()
    assert (r.state, r.error) == ("missing", "ServiceUnknown")


async def test_no_bus() -> None:
    assert (await UDisks(container=False).read()).state == "no bus"


@needs_bus
async def test_a_udisks_that_never_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    async with udisks_bus(monkeypatch, {}):
        r = await UDisks(container=False, first_call_s=0.2, call_s=5).read()
        assert r.state == "no answer"
        # A stop does not wait for it.
        task = asyncio.create_task(UDisks(container=False).read())
        await asyncio.sleep(0.2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 20)


@needs_bus
async def test_attributes_that_never_come(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    objects = answer(fake_nvme(), fake_nvme(serial="OTHER123", device="nvme1n1"))
    async with udisks_bus(monkeypatch, objects, "hang") as calls:
        r = await UDisks(proc=tmp_path, sys=tmp_path, container=False, call_s=1).read()
    assert r.state == "ok" and [d.wear_percent for d in r.drives] == [None, None]
    assert sum(c.startswith("Smart") for c in calls) == 1


def test_a_log_line_only_when_something_changes(caplog: pytest.LogCaptureFixture) -> None:
    watch = Watch(Store(":memory:"))
    caplog.set_level(logging.INFO)

    async def twice() -> None:
        await watch.check(fake_ata())
        await watch.check(fake_ata())

    asyncio.run(twice())
    assert sum("drive health" in r.message for r in caplog.records) == 1


async def test_missing_attributes_do_not_say_recovered() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_nvme(), extra={"nvme0n1": attributes(spare=5)})
    await watch.check(fake_nvme())  # SmartGetAttributes failed
    assert watch.open()
    await watch.check(fake_nvme(), extra={"nvme0n1": attributes()})
    assert watch.open() == []


async def test_a_worse_event_names_the_incident() -> None:
    watch = Watch(Store(":memory:"))
    await watch.check(fake_ata(bad=2))
    await watch.check(fake_ata(bad=9))
    assert "new bad sectors" in watch.open()[0].title
    assert [k for k, _ in watch.told()] == [EventKind.OPENED, EventKind.ESCALATED]
