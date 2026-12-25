"""A fake system bus with units of every kind, for the tests of mounts, sockets and timers.

`DbusUnits` talks to it as to the real one, so ListUnits, Get and GetAll are exercised.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from dbus_fast import Message, Variant

from monaitoring.detectors import systemd as systemd_module
from monaitoring.detectors.systemd import DbusUnits

PREFIX = "org.freedesktop.systemd1."


@dataclass
class Unit:
    active: str = "failed"
    sub: str = "failed"
    load: str = "loaded"
    # by interface: "Unit", "Mount", "Timer" ...
    props: dict[str, dict[str, Any]] = field(default_factory=dict)


def mount(
    where: str, what: str = "/dev/sdb1", kind: str = "ext4", *, automount: str = "", **unit: Any
) -> Unit:
    return Unit(
        props={
            "Unit": {
                "FragmentPath": "/run/systemd/generator/x.mount",
                "TriggeredBy": [automount] if automount else [],
            },
            "Mount": {
                "Where": where,
                "What": what,
                "Type": kind,
                "Result": "exit-code",
                "Options": "username=me,password=hunter2hunter2",
            },
        },
        **unit,
    )


def timer(
    active: str = "active",
    sub: str = "waiting",
    *,
    job: str = "backup.service",
    wanted_by: tuple[str, ...] = ("timers.target",),
    condition: tuple[bool, int] = (True, 1),
    transient: bool = False,
    last: int = 0,
    last_mono: int = 0,
    next_real: int = 0,
    next_mono: int = 0,
    monotonic: tuple[str, ...] = (),
    calendar: tuple[str, ...] = (),
    load: str = "loaded",
) -> Unit:
    return Unit(
        active=active,
        sub=sub,
        load=load,
        props={
            "Unit": {
                "LoadState": load,
                "ActiveState": active,
                "SubState": sub,
                "WantedBy": list(wanted_by),
                "RequiredBy": [],
                "ConditionResult": condition[0],
                "ConditionTimestamp": condition[1],
                "Transient": transient,
            },
            "Timer": {
                "Unit": job,
                "LastTriggerUSec": last,
                "LastTriggerUSecMonotonic": last_mono,
                "NextElapseUSecRealtime": next_real,
                "NextElapseUSecMonotonic": next_mono,
                "TimersMonotonic": [[name, 1000, 0] for name in monotonic],
                "TimersCalendar": [[name, "daily", 0] for name in calendar],
                "OnClockChange": False,
                "OnTimezoneChange": False,
            },
        },
    )


def target() -> Unit:
    return Unit(active="active", sub="active")


def job(state: str = "activating", kind: str = "oneshot", began_mono: int = 0) -> Unit:
    return Unit(
        active=state,
        sub="start",
        props={
            "Unit": {"ActiveState": state, "InactiveExitTimestampMonotonic": began_mono},
            "Service": {"Type": kind},
        },
    )


def object_path(name: str) -> str:
    return "/u/" + "".join(c if c.isascii() and c.isalnum() else f"_{ord(c):02x}" for c in name)


def _name(path: str) -> str:
    return re.sub(r"_([0-9a-f]{2})", lambda m: chr(int(m[1], 16)), path.removeprefix("/u/"))


class Bus:
    def __init__(self, fake: FakeSystemd) -> None:
        self.fake = fake
        self.connected = True

    def disconnect(self) -> None:
        self.connected = False

    async def call(self, msg: Message) -> Message:
        fake = self.fake
        fake.calls.append((msg.member, str(msg.path), list(msg.body)))
        await asyncio.sleep(0)
        msg.serial = 1
        if msg.member == "ListUnits":
            rows = [
                [name, "", u.load, u.active, u.sub, "", object_path(name), 0, "", "/"]
                for name, u in fake.units.items()
            ]
            return Message.new_method_return(msg, "a(ssssssouso)", [rows])
        if msg.member == "LoadUnit":
            return Message.new_method_return(msg, "o", [object_path(str(msg.body[0]))])
        name = _name(str(msg.path))
        if fake.hangs:
            fake.waiting += 1
            await asyncio.Event().wait()
        if fake.lost:
            self.connected = False
            raise OSError(9, "Bad file descriptor")
        unit = fake.units.get(name)
        if unit is None or name in fake.gone:
            return Message.new_error(msg, "org.freedesktop.DBus.Error.UnknownObject", "gone")
        if msg.member == "Get":
            value = Variant("u", 0) if msg.body[1] == "NRestarts" else Variant("s", unit.active)
            return Message.new_method_return(msg, "v", [value])
        interface = str(msg.body[0]).removeprefix(PREFIX)
        props = dict(unit.props.get(interface, {}))
        if interface == "Unit":
            props.setdefault("ActiveState", unit.active)
            props.setdefault("LoadState", unit.load)
        return Message.new_method_return(msg, "a{sv}", [{k: _variant(v) for k, v in props.items()}])


def _variant(value: Any) -> Variant:
    if isinstance(value, bool):
        return Variant("b", value)
    if isinstance(value, int):
        return Variant("t", value)
    if isinstance(value, str):
        return Variant("s", value)
    if value and isinstance(value[0], list):
        return Variant("a(stt)" if isinstance(value[0][1], int) else "a(sst)", value)
    return Variant("as", value)


class FakeSystemd:
    def __init__(self, units: dict[str, Unit] | None = None) -> None:
        self.units = units or {}
        self.calls: list[tuple[str, str, list[Any]]] = []
        self.hangs = False  # every question about a unit is never answered
        self.lost = False  # the connection breaks at every question about a unit
        self.gone: set[str] = set()  # listed, and gone when asked
        self.waiting = 0

    async def connect(self) -> Bus:
        return Bus(self)

    def asked(self, member: str) -> int:
        return sum(m == member for m, _, _ in self.calls)


def dbus_units(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, units: dict[str, Unit] | None = None
) -> tuple[FakeSystemd, DbusUnits]:
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", f"unix:path={tmp_path / 'no-bus'}")
    monkeypatch.setattr(systemd_module, "SYSTEMD_RUNTIME", str(tmp_path / "not-booted"))
    fake = FakeSystemd(units)
    source = DbusUnits()
    monkeypatch.setattr(source, "_new_bus", fake.connect)
    return fake, source
