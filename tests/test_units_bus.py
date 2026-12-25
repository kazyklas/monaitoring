"""Units against a fake systemd on a private D-Bus, never the one of this computer."""

# The annotations of dbus-fast methods are D-Bus signatures, so no
# `from __future__ import annotations` here.

import asyncio
import shutil
import tempfile
from pathlib import Path

import pytest
from dbus_fast import PropertyAccess
from dbus_fast.aio import MessageBus
from dbus_fast.service import ServiceInterface, dbus_property, method

from monaitoring.config import SystemdDetector
from monaitoring.detectors.systemd import DbusUnits, UnitScanDetector
from monaitoring.detectors.timers import TimersDetector
from monaitoring.store import Store

SYSTEMD = "org.freedesktop.systemd1"
ROWS = "a(ssssssouso)"
MOUNT, TIMER = "/org/freedesktop/systemd1/unit/m", "/org/freedesktop/systemd1/unit/t"
SERVICE = "/org/freedesktop/systemd1/unit/s"


class Manager(ServiceInterface):
    def __init__(self) -> None:
        super().__init__(f"{SYSTEMD}.Manager")

    @method()
    def ListUnits(self) -> ROWS:  # type: ignore[valid-type]  # noqa: N802
        return [
            ["srv.mount", "", "loaded", "failed", "failed", "", MOUNT, 0, "", "/"],
            ["b.timer", "", "loaded", "active", "elapsed", "", TIMER, 0, "", "/"],
        ]

    @method()
    def LoadUnit(self, name: "s") -> "o":  # type: ignore[name-defined]  # noqa: F821, N802
        return SERVICE


def _fixed(interface: type[ServiceInterface], name: str, signature: str, value: object) -> None:
    def read(self: ServiceInterface) -> signature:  # type: ignore[valid-type]
        return value

    read.__name__ = name
    read.__annotations__ = {"return": signature}
    setattr(interface, name, dbus_property(access=PropertyAccess.READ)(read))


def _interface(name: str, values: dict[str, tuple[str, object]]) -> ServiceInterface:
    cls = type(name, (ServiceInterface,), {})
    for key, (signature, value) in values.items():
        _fixed(cls, key, signature, value)
    return cls(f"{SYSTEMD}.{name}")  # type: ignore[call-arg]


@pytest.mark.skipif(shutil.which("dbus-daemon") is None, reason="dbus-daemon is not installed")
async def test_the_properties_are_read_over_a_real_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as tmp:  # short path: unix sockets are limited
        address = f"unix:path={tmp}/bus"
        monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", address)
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
        await daemon.stdout.readline()  # listening
        service = await MessageBus(bus_address=address).connect()
        service.export("/org/freedesktop/systemd1", Manager())
        unit = {"FragmentPath": ("s", "/run/x.mount"), "TriggeredBy": ("as", [])}
        service.export(MOUNT, _interface("Unit", unit))
        service.export(
            MOUNT,
            _interface(
                "Mount",
                {"Where": ("s", "/srv"), "What": ("s", "/dev/sdb1"), "Type": ("s", "ext4")},
            ),
        )
        service.export(
            TIMER,
            _interface(
                "Unit",
                {
                    "LoadState": ("s", "loaded"),
                    "ActiveState": ("s", "active"),
                    "SubState": ("s", "elapsed"),
                    "Transient": ("b", False),
                },
            ),
        )
        service.export(
            TIMER,
            _interface(
                "Timer",
                {
                    "Unit": ("s", "b.service"),
                    "LastTriggerUSec": ("t", 0),
                    "TimersMonotonic": ("a(stt)", [["OnUnitActiveUSec", 60_000_000, 0]]),
                    "TimersCalendar": ("a(sst)", []),
                },
            ),
        )
        service.export(SERVICE, _interface("Unit", {"ActiveState": ("s", "failed")}))
        run = ["/bin/backup", ["/bin/backup", "--to", "/srv"], False, 0, 0, 0, 0, 0, 0, 0]
        service.export(SERVICE, _interface("Service", {"ExecStart": ("a(sasbttttuii)", [run])}))
        await service.request_name(SYSTEMD)
        units = DbusUnits()
        try:
            store = Store(":memory:")
            scan = UnitScanDetector(units, store, SystemdDetector())
            [mount] = await scan.check()
            assert mount.message == "the drive could not be mounted on /srv"
            timers = TimersDetector(units, store, SystemdDetector(), lambda *_: None)
            assert await timers.check() == []
            [never] = await timers.check()
            assert never.message.startswith("never starts")
            props = await units.unit_properties("b.service")
            assert props == {"ActiveState": "failed", "ExecStart": ["/bin/backup --to /srv"]}
        finally:
            units.close()
            service.disconnect()
            daemon.kill()
            await daemon.wait()
