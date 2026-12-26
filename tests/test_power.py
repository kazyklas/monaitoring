"""The battery backup (UPS), asked through NUT and apcupsd (issue #95, step 1).

The answers are those of the real `upsd` with its driver `dummy-ups`, and of the real
`apcupsd`, with made-up names and numbers.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring import coverage, ups
from monaitoring.config import Config, ConfigError, NotifyRules, SettleConfig, parse_config
from monaitoring.config import CrashesDetector as CrashesSettings
from monaitoring.config import PowerDetector as Settings
from monaitoring.detectors.crashes import CrashesDetector
from monaitoring.detectors.power import PowerDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus, asks_no_model, utcnow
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


async def test_the_dashboard_the_metrics_and_the_internet_message(tmp_path: Path) -> None:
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

            await monitor.emit(
                Signal(
                    source="network",
                    subject="internet",
                    status=SignalStatus.FAILING,
                    message="no connection",
                    details={"more": "Look at the router."},
                )
            )
            [incident] = monitor.store.list_incidents()
            [record] = monitor.store.signals_for(incident.id)
            assert record.details["more"] == (
                "Look at the router. "
                "The UPS runs on battery, so the router probably has no power either."
            )
