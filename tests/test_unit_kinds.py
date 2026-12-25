"""Failed mounts, sockets, swap, paths and timers (issue #89, step 1)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from monaitoring import coverage
from monaitoring.app import create_app
from monaitoring.config import Config, NotifyRules, ServerConfig, SystemdDetector
from monaitoring.detectors import systemd as systemd_module
from monaitoring.detectors import unitwords
from monaitoring.detectors.systemd import (
    DbusUnits,
    UnitRecoveryDetector,
    UnitScanDetector,
)
from monaitoring.disks import FULL_MARKER
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.mounts import MISSING_MARKER
from monaitoring.notifiers import render
from monaitoring.store import Store
from monaitoring.topology import Topology
from tests.unit_bus import FakeSystemd, Unit, dbus_units, mount

LOGIN_PART = "pw" + "x" * 20
NETWORK = f"https://me:{LOGIN_PART}@nas.test/dav"


class World:
    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        units: dict[str, Unit],
        cfg: SystemdDetector | None = None,
    ) -> None:
        self.fake: FakeSystemd
        self.source: DbusUnits
        self.fake, self.source = dbus_units(monkeypatch, tmp_path, units)
        self.cfg = cfg or SystemdDetector()
        self.store = Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.restart()

    def restart(self) -> None:
        self.scan = UnitScanDetector(self.source, self.store, self.cfg)
        self.scan._first_scan = False
        self.recovery = UnitRecoveryDetector(self.source, self.store, self.cfg)

    async def poll(self) -> list[Event]:
        events = []
        for detector in (self.recovery, self.scan):
            for signal in await detector.check():
                events += self.engine.process(signal)
        return events

    async def told(self) -> list[str]:
        return [e.incident.title for e in await self.poll() if e.notify]

    def signal(self, signal: Signal) -> list[Event]:
        return self.engine.process(signal)


def disk(name: str, status: SignalStatus = SignalStatus.FAILING, after_s: float = 0) -> Signal:
    return Signal(
        source="disk",
        subject=name,
        status=status,
        message=f"disk {name} is in /etc/fstab but not mounted",
        cause_marker=MISSING_MARKER,
        severity=Severity.MAJOR,
        ts=utcnow() + timedelta(seconds=after_s),
    )


def _opened_long_ago(world: World) -> None:
    """All incidents so far."""
    with world.store._tx() as c:
        c.execute(
            "UPDATE incidents SET opened_at=?", ((utcnow() - timedelta(hours=2)).isoformat(),)
        )


async def test_a_failed_mount_is_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The bug: only units whose name ends in .service were looked at."""
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    [signal] = await world.scan.check()
    assert (signal.source, signal.subject) == ("systemd", "srv.mount")
    assert signal.message == "the drive could not be mounted on /srv"
    assert signal.details["what_to_do"] == (
        "Check that the drive is connected. Then run: sudo systemctl restart srv.mount. "
        "The reason: journalctl --unit=srv.mount -b."
    )
    assert signal.cause_marker == MISSING_MARKER
    [event] = world.signal(signal)
    title, body, _ = render(event)
    assert title == "srv.mount: the drive could not be mounted on /srv"
    assert "sudo systemctl restart srv.mount" in body


@pytest.mark.parametrize(
    ("name", "unit", "says", "does"),
    [
        (
            "mnt-media.mount",
            mount("/mnt/media", "nas:/media", "nfs4"),
            "the network drive nas:/media could not be mounted on /mnt/media",
            "Check that the server is on",
        ),
        (
            "mnt-my\\x2ddrive.mount",
            mount("/mnt/my-drive", automount="mnt-my\\x2ddrive.automount"),
            "the drive could not be mounted on /mnt/my-drive",
            "sudo systemctl restart 'mnt-my\\x2ddrive.mount'. The reason: journalctl "
            "--unit='mnt-my\\x2ddrive.mount' -b. It is also tried again when a program "
            "next opens /mnt/my-drive.",
        ),
        (
            "-.mount",
            mount("/"),
            "the drive could not be mounted on /",
            "sudo systemctl restart -- -.mount",
        ),
        (
            "dev-sdb2.swap",
            Unit(props={"Swap": {"What": "/dev/sdb2"}}),
            "the swap space /dev/sdb2 could not be switched on",
            "sudo systemctl restart dev-sdb2.swap",
        ),
        (
            "web.socket",
            Unit(props={"Socket": {"Result": "trigger-limit-hit"}}),
            "its service was started too often in a short time, so systemd closed the socket: "
            "nobody can connect any more",
            "sudo systemctl restart web.socket",
        ),
        (
            "web.socket",
            Unit(props={"Socket": {"Result": "service-start-limit-hit"}}),
            "nobody can connect any more",
            "systemctl status web.socket",
        ),
        (
            "web.socket",
            Unit(props={"Socket": {"Result": "resources"}}),
            "the socket could not be opened; often another program already uses the port",
            "sudo ss -lntup",
        ),
        ("web.socket", Unit(props={"Socket": {"Result": "exit-code"}}), "the socket failed", "run"),
        (
            "in.path",
            Unit(props={"Path": {"Result": "unit-start-limit-hit"}}),
            "changes start nothing any more",
            "sudo systemctl restart in.path",
        ),
        ("in.path", Unit(props={"Path": {"Result": "resources"}}), "watching the path", "run"),
        ("job.timer", Unit(), "does not start its job any more", "restart job.timer"),
        (
            "mnt-nas.automount",
            Unit(props={"Automount": {"Where": "/mnt/nas"}}),
            "opening that folder mounts nothing",
            "restart mnt-nas.automount",
        ),
    ],
)
async def test_each_kind_says_what_it_means(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, unit: Unit, says: str, does: str
) -> None:
    world = World(monkeypatch, tmp_path, {name: unit})
    [signal] = await world.scan.check()
    assert signal.subject == name
    assert says in signal.message
    assert does.lower() in signal.details["what_to_do"].lower()
    marker = MISSING_MARKER if name.endswith(".mount") else f"unit:{name}"
    assert signal.cause_marker == marker


async def test_what_no_person_set_up_is_left_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    kernel = mount("/mnt/kernel")
    kernel.props["Unit"]["FragmentPath"] = ""
    left_out = {
        "dev-hugepages.mount": mount("/dev/hugepages"),
        "sys-kernel-config.mount": mount("/sys/kernel/config"),
        "proc-sys-fs-binfmt_misc.mount": mount("/proc/sys/fs/binfmt_misc"),
        "run-rpc_pipefs.mount": mount("/run/rpc_pipefs"),
        "proc-sys-fs-binfmt_misc.automount": Unit(),
        "systemd-journald-audit.socket": Unit(),
        "mnt-kernel.mount": kernel,
        "a.device": Unit(),
        "a.scope": Unit(),
        "a.slice": Unit(),
        "a.target": Unit(),
        "bad.socket": Unit(active="active", sub="listening"),
    }
    world = World(monkeypatch, tmp_path, left_out | {"devices.mount": mount("/devices")})
    assert [s.subject for s in await world.scan.check()] == ["devices.mount"]
    assert [s.subject for s in await world.scan.check()] == ["devices.mount"]


@pytest.mark.parametrize(
    "name",
    ["a.service", "a.mount", "a.automount", "a.swap", "a.socket", "a.timer", "a.path"],
)
async def test_ignore_units_works_for_every_kind(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    cfg = SystemdDetector(ignore_units=["a.*"])
    world = World(monkeypatch, tmp_path, {name: Unit()}, cfg)
    assert await world.scan.check() == []
    assert world.fake.asked("GetAll") == 0


async def test_1000_mounts_cost_one_call_and_a_failed_one_is_asked_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    units = {
        f"mnt-d{i}.mount": mount(f"/mnt/d{i}", active="active", sub="mounted") for i in range(1000)
    }
    world = World(monkeypatch, tmp_path, units)
    assert await world.scan.check() == []
    assert [m for m, _, _ in world.fake.calls] == ["ListUnits"]
    units["mnt-d7.mount"].active = units["mnt-d7.mount"].sub = "failed"
    for _ in range(5):
        [signal] = await world.scan.check()
        assert signal.message == "the drive could not be mounted on /mnt/d7"
    assert world.fake.asked("GetAll") == 2  # Unit and Mount, once


async def test_words_that_do_not_come_do_not_hold_the_alert(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """50 failed mounts are asked together, and the whole question has one time limit."""
    monkeypatch.setattr(unitwords, "DESCRIBE_S", 0.2)
    units = {f"mnt-d{i}.mount": mount(f"/mnt/d{i}") for i in range(50)}
    world = World(monkeypatch, tmp_path, units)
    world.fake.hangs = True
    signals = await world.scan.check()
    assert len(signals) == 50
    assert {s.message for s in signals} == {"unit entered failed state"}
    assert {s.cause_marker for s in signals} == {MISSING_MARKER}
    assert world.fake.waiting == unitwords.AT_ONCE  # not one after the other
    world.fake.hangs = False  # asked again at the next scan
    monkeypatch.setattr(unitwords, "DESCRIBE_S", 30)
    assert (await world.scan.check())[0].message.startswith("the drive could not")


async def test_a_unit_that_is_gone_when_asked_is_skipped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"a.mount": mount("/a"), "b.mount": mount("/b")})
    world.fake.gone.add("a.mount")
    assert [s.subject for s in await world.scan.check()] == ["b.mount"]


async def test_a_lost_connection_ends_the_check_without_a_word(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    world.fake.lost = True
    assert await world.scan.check() == []
    assert world.scan._missed


async def test_the_first_scan_puts_old_failures_into_the_summary(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Four drives of one server are one incident, and the summary names each."""
    units = {f"mnt-{c}.mount": mount(f"/mnt/{c}", f"nas:/{c}", "nfs") for c in ("a", "b", "c", "d")}
    world = World(monkeypatch, tmp_path, units)
    world.scan._first_scan = True
    assert await world.told() == []
    [summary] = world.engine.sweep(utcnow())
    title, body, _ = render(summary)
    assert title == "4 units were already failed when monaitoring started"
    assert all(f"mnt-{c}.mount" in body for c in "abcd")
    assert len(world.store.list_incidents()) == 1


async def test_a_drive_that_failed_as_a_unit_and_is_then_missing_is_one_incident(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    assert await world.told() == ["srv.mount: the drive could not be mounted on /srv"]
    events = world.signal(disk("/srv", after_s=200))  # three checks of the disks later
    assert not any(e.notify for e in events)
    [incident] = world.store.list_incidents()
    assert sorted(incident.affected) == ["/srv", "srv.mount"]
    # Healthy unit, disk still missing: nothing is recovered.
    world.fake.units["srv.mount"].active = "active"
    await world.poll()
    assert world.store.get_incident(incident.id).state is IncidentState.OPEN
    [recovered] = world.signal(disk("/srv", SignalStatus.OK, after_s=1100))
    assert recovered.kind is EventKind.RECOVERED


async def test_a_missing_disk_takes_its_mount_unit_however_old(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    world.signal(disk("/srv"))
    _opened_long_ago(world)
    assert await world.told() == []
    assert len(world.store.list_incidents()) == 1


@pytest.mark.parametrize("later", ["disk", "mount"])
async def test_a_second_drive_long_after_is_an_incident_of_its_own(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, later: str
) -> None:
    """The first one is still reported every 30 s; it must not swallow the second."""
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    await world.poll()
    _opened_long_ago(world)
    if later == "disk":
        events = world.signal(disk("/data"))
    else:
        world.fake.units["data.mount"] = mount("/data")
        events = await world.poll()
    assert [e.kind for e in events if e.notify] == [EventKind.OPENED]
    assert len(world.store.list_incidents()) == 2


@pytest.mark.parametrize("last", ["disk", "mount"])
async def test_the_other_half_is_found_among_several_drives(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, last: str
) -> None:
    """Three drives failed on three days. Then the first one is also seen from the other side."""
    world = World(monkeypatch, tmp_path, {})
    for name in ("a", "b", "c"):
        if last == "disk":
            world.fake.units[f"{name}.mount"] = mount(f"/{name}")
            await world.poll()
        else:
            world.signal(disk(f"/{name}"))
        _opened_long_ago(world)
    assert len(world.store.list_incidents()) == 3
    if last == "disk":
        events = world.signal(disk("/a"))
    else:
        world.fake.units["a.mount"] = mount("/a")
        events = await world.poll()
    assert not any(e.notify for e in events)
    assert len(world.store.list_incidents()) == 3
    [first] = [i for i in world.store.list_incidents() if "/a" in i.affected]
    assert sorted(first.affected) == ["/a", "a.mount"]


async def test_a_full_disk_does_not_hide_that_it_cannot_be_mounted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {})
    full = disk("/srv")
    full.cause_marker, full.message = FULL_MARKER, "disk /srv is 96 % full"
    world.signal(full)
    _opened_long_ago(world)
    world.fake.units["srv.mount"] = mount("/srv")
    assert await world.told() == ["srv.mount: the drive could not be mounted on /srv"]


async def test_recovery_comes_once_and_a_restart_tells_nothing_twice(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = World(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    assert len(await world.told()) == 1
    world.restart()
    world.scan._first_scan = True
    assert await world.told() == []
    assert world.engine.sweep(utcnow()) == []
    # `systemctl reset-failed` makes it inactive, which counts as healthy.
    world.fake.units["srv.mount"].active = "inactive"
    world.fake.units["srv.mount"].sub = "dead"
    kinds = [e.kind for e in await world.poll()]
    assert kinds == [EventKind.RECOVERED]
    assert await world.poll() == []


async def test_the_log_of_a_mount_joins_its_incident() -> None:
    topology = Topology(lambda: [], lambda: [], "myhost")
    for source in ("systemd", "journal"):
        assert topology.service_of(source, "srv.mount") == "unit:srv.mount"


def test_a_password_in_what_is_cut_out() -> None:
    for what in (NETWORK, f"me:{LOGIN_PART}@host:/dir", f"//me:{LOGIN_PART}@host/share"):
        assert LOGIN_PART not in unitwords.clean_what(what)
    assert unitwords.clean_what("me@host:/dir") == "me@host:/dir"
    # A folder can have an @ in its name (Btrfs, a NAS).
    for what in ("nas:/media", "nas:/volume1/@media", "//nas/@media", "/mnt/pool/@home"):
        assert unitwords.clean_what(what) == what


@pytest.mark.parametrize("kind", ["nfs4", "cifs", "davfs", "sshfs", "fuse.sshfs", "rclone"])
def test_a_drive_in_the_network_is_called_that(kind: str) -> None:
    props = {"Where": "/mnt/media", "What": "nas:/media", "Type": kind}
    words = unitwords.words("mnt-media.mount", props)
    assert words.message == "the network drive nas:/media could not be mounted on /mnt/media"
    assert "server" in words.what_to_do


async def test_a_password_is_nowhere(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Not in the database, the message, the API, the tools or the evidence of the AI."""
    fake, source = dbus_units(
        monkeypatch, tmp_path, {"mnt-dav.mount": mount("/mnt/dav", NETWORK, "davfs")}
    )
    fake.units["mnt-dav.mount"].props["Mount"]["Type"] = "fuse.rclone"
    store = Store(":memory:")
    config = Config(server=ServerConfig(state_dir=tmp_path))
    config.detectors.journal.enabled = config.detectors.containers.enabled = False
    app = create_app(config, store=store, units=source, start_background=False)
    with TestClient(app, base_url="http://localhost") as client:
        monitor = app.state.monitor
        assert monitor.unit_scan is not None
        monitor.unit_scan._first_scan = False
        sent = []
        for signal in await monitor.unit_scan.check():
            sent += monitor.engine.process(signal)
        [event] = sent
        props = await source.unit_properties("mnt-dav.mount")
        assert props is not None and props["What"] == "https://«redacted:login»@nas.test/dav"
        [incident] = store.list_incidents()
        evidence = await monitor.collector.collect(incident, utcnow())
        seen = [
            repr(render(event)),
            "\n".join(store._conn.iterdump()),
            client.get("/api/incidents").text,
            client.get(f"/api/incidents/{incident.id}").text,
            json.dumps(evidence),
            repr(props),
        ]
    assert "nas.test" in seen[0]
    for text in seen:
        assert LOGIN_PART not in text and "hunter2" not in text


async def test_the_hook_says_the_same_and_leaves_the_same_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    kernel = mount("/mnt/kernel")
    kernel.props["Unit"]["FragmentPath"] = ""
    _, source = dbus_units(
        monkeypatch, tmp_path, {"srv.mount": mount("/srv"), "mnt-kernel.mount": kernel}
    )
    store = Store(":memory:")
    config = Config(server=ServerConfig(state_dir=tmp_path))
    app = create_app(config, store=store, units=source, start_background=False)
    with TestClient(app, base_url="http://localhost"):
        monitor = app.state.monitor
        for unit in ("srv.mount", "mnt-kernel.mount"):
            await monitor.unit_failed(unit, "unit entered failed state")
        [incident] = store.list_incidents()
        assert incident.title == "srv.mount: the drive could not be mounted on /srv"


async def test_the_grid_shows_a_mount_only_while_it_has_an_incident(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake, source = dbus_units(monkeypatch, tmp_path, {"srv.mount": mount("/srv")})
    config = Config(server=ServerConfig(state_dir=tmp_path))
    app = create_app(config, store=Store(":memory:"), units=source, start_background=False)
    with TestClient(app, base_url="http://localhost") as client:
        monitor = app.state.monitor
        for signal in await monitor.unit_scan.check():
            monitor.engine.process(signal)
        names = lambda: [s["name"] for s in client.get("/api/services").json()]  # noqa: E731
        assert names() == ["srv.mount"]
        [incident] = monitor.store.list_incidents()
        refused = client.post(f"/api/incidents/{incident.id}/resolve")
        assert refused.status_code in (401, 409)
        fake.units["srv.mount"].active = "active"
        for signal in await UnitRecoveryDetector(
            source, monitor.store, config.detectors.systemd
        ).check():
            monitor.engine.process(signal)
        assert names() == []
        assert client.get("/api/services/srv.mount").status_code == 200


async def test_what_is_watched_names_the_numbers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    ok = {"active": "active", "sub": "running"}
    units = {
        "a.service": Unit(**ok),
        "b.timer": Unit(**ok),
        "c.timer": Unit(**ok),
        "-.mount": mount("/", **ok),
        "mnt-nas.mount": mount("/mnt/nas", **ok),
        "snap-x-1.mount": mount("/snap/x/1", **ok),
        "dev-hugepages.mount": mount("/dev/hugepages", **ok),
    }
    _, source = dbus_units(monkeypatch, tmp_path, units)
    config = Config(server=ServerConfig(state_dir=tmp_path))
    app = create_app(config, store=Store(":memory:"), units=source, start_background=False)
    with TestClient(app, base_url="http://localhost"):
        monitor = app.state.monitor
        await monitor.unit_scan.check()
        found = {a.id: a for a in coverage.collect(monitor).areas}
        assert found["services"].detail == "1 service, 2 timers, 2 drives and shares"
        assert systemd_module.KINDS[0] == ".service"
