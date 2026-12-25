"""A disk that should be mounted and is not (issue #86)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import coverage
from monaitoring.config import NotifierConfig, NotifyRules, ResourcesDetector, parse_config
from monaitoring.detectors import resources as check_module
from monaitoring.detectors.resources import ResourcesDetector as Check
from monaitoring.detectors.resources import mount_unit
from monaitoring.disks import LIST_GOOD_FOR_S, DiskList, DiskReader
from monaitoring.diskusage import DiskWalker
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.evidence import Collector
from monaitoring.expected import Expected
from monaitoring.host import VitalsReader
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.notifiers import Outbox, build_notifiers, render
from monaitoring.store import Store

from .test_disks import fake_computer, fake_statvfs, table

ROOT = "/ 8:2 ext4 /dev/sda2"
PHOTOS = "/srv/photos 8:17 ext4 /dev/sdb1"
WITH = table(ROOT, PHOTOS)
WITHOUT = table(ROOT)
FSTAB = "UUID=abc /srv/photos ext4 defaults 0 2\n"


class Rig:
    """The resources check over a made-up computer, with a real engine and store."""

    def __init__(
        self,
        tmp_path: Path,
        text: str = WITH,
        fstab: str = "",
        *,
        store: Store | None = None,
        disks: Any = "auto",
        ignore: list[str] | None = None,
        time: datetime | None = None,
        containers: Any = None,
        units: Any = None,
    ) -> None:
        self.paths = fake_computer(tmp_path, text)
        self.tmp = tmp_path
        (tmp_path / "etc").mkdir(exist_ok=True)
        self.fstab(fstab)
        self.clock = 0.0
        self.time = time or datetime(2026, 3, 1, tzinfo=UTC)
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        store_ = self.store
        expected = Expected(
            lambda: store_.meta("disks_seen"),
            lambda text: store_.set_meta("disks_seen", text),
            now=lambda: self.time,
        )
        self.list = DiskList(
            disks,
            ignore or [],
            "/var/lib/m",
            expected=expected,
            clock=lambda: self.clock,
            **self.paths,
        )
        self.reader = DiskReader(self.list, clock=lambda: self.clock)
        self.events: list[Event] = []
        self.check = Check(
            ResourcesDetector(oom=False, disk_for_s=0),
            [],
            reader=VitalsReader(disks=self.reader),
            store=self.store,
            state_dir="/var/lib/m",
            close=self.close,
            containers=containers,
            units=units,
        )

    def close(self, *what: Any) -> None:
        self.events += self.engine.close_without_recovery(*what, utcnow())

    def fstab(self, text: str) -> None:
        (self.tmp / "etc/fstab").write_text(text)

    def mount(self, text: str) -> None:
        for who in ("self", "1"):
            (self.paths["proc"] / who / "mountinfo").write_text(text)
        self.clock += LIST_GOOD_FOR_S

    def udev(self, number: str, *links: str, **values: str) -> None:
        folder = self.tmp / "run/udev/data"
        folder.mkdir(parents=True, exist_ok=True)
        lines = [f"S:{link}\n" for link in links] + [f"E:{k}={v}\n" for k, v in values.items()]
        (folder / f"b{number}").write_text("".join(lines))

    def stands_on(self, number: str, below: str) -> None:
        folder = self.tmp / "sys/dev/block" / number / "slaves/below"
        folder.mkdir(parents=True)
        (folder / "dev").write_text(f"{below}\n")

    def pull(self, number: str) -> None:
        (self.tmp / "run/udev/data" / f"b{number}").unlink()

    async def round(self, times: int = 1) -> list[Signal]:
        signals: list[Signal] = []
        for _ in range(times):
            self.clock += LIST_GOOD_FOR_S
            signals = [s for s in await self.check.check() if s.source == "disk"]
            for signal in signals:
                self.events += self.engine.process(signal)
        return signals

    def later(self, hours: float) -> None:
        self.time += timedelta(hours=hours)

    async def seen_for(self, hours: float) -> None:
        await self.round()
        self.later(hours)
        await self.round()

    def open(self) -> list[str]:
        return sorted(subject for _, _, subject in self.store.active_failing_keys("disk:"))

    def told(self) -> list[Event]:
        return [e for e in self.events if e.notify]

    def resolve(self) -> None:
        [incident] = self.store.list_incidents(states=[IncidentState.OPEN])
        self.engine.resolve_by_hand(incident.id, self.time)


@pytest.fixture(autouse=True)
def numbers(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, {})


async def test_a_disk_of_fstab_that_goes_is_reported_after_three_checks(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(2)
    assert rig.open() == []
    [signal] = [s for s in await rig.round() if s.status is SignalStatus.FAILING]
    assert signal.subject == "/srv/photos" and signal.cause_marker == "disk-missing"
    assert rig.open() == ["/srv/photos"]
    await rig.round(5)
    [event] = rig.told()
    assert event.kind is EventKind.OPENED
    _, body, _ = render(event)
    assert "sudo mount /srv/photos" in body
    assert "What is written there now fills the disk / instead." in body
    assert "press Resolve" in body


async def test_two_looks_at_one_list_count_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    await rig.round()
    for _ in range(5):
        await rig.check.check()  # the same list: it is not made again within 15 s
    assert rig.check._missed["/srv/photos"][0] == 1


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("UUID=a /srv/x ext4 defaults 0 2", True),
        ("LABEL=a /srv/x auto defaults 0 2", True),
        ("PARTUUID=a /srv/x xfs rw 0 2", True),
        ("/dev/sdb1 /srv/x btrfs subvol=a 0 0", True),
        ("tank/x /srv/x zfs defaults 0 0", True),
        ("UUID=a /srv/x ntfs-3g defaults 0 0", True),
        ("UUID=a /srv/x ext4 noauto 0 2", False),
        ("UUID=a /srv/x ext4 defaults,nofail 0 2", False),
        ("UUID=a /srv/x ext4 x-systemd.automount 0 2", False),
        ("/data /srv/x none bind 0 0", False),
        ("/data /srv/x none rbind 0 0", False),
        ("server:/x /srv/x nfs defaults 0 0", False),
        ("//server/x /srv/x cifs defaults 0 0", False),
        ("UUID=a none swap sw 0 0", False),
        ("tmpfs /srv/x tmpfs defaults 0 0", False),
        ("/srv/image /srv/x auto loop 0 0", False),
        ("remote /srv/x auto defaults 0 0", False),
        ("UUID=a / ext4 defaults 0 1", False),
        ("UUID=a /var/lib ext4 defaults 0 1", False),  # holds the state folder
        ("UUID=a /var/lib/docker/x ext4 defaults 0 1", False),  # never watched
    ],
)
async def test_what_fstab_makes_expected(tmp_path: Path, line: str, expected: bool) -> None:
    rig = Rig(tmp_path, WITHOUT, line + "\n")
    signals = await rig.round(3)
    assert any(s.status is SignalStatus.FAILING for s in signals) is expected


async def test_an_entry_that_was_never_seen(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    [_, signal] = await rig.round(3)
    assert signal.message == "disk /srv/photos is in /etc/fstab but not mounted"
    assert signal.severity is Severity.MAJOR


@pytest.mark.parametrize(("hours", "reported"), [(23, False), (25, True)])
async def test_a_disk_is_expected_after_a_day(tmp_path: Path, hours: int, reported: bool) -> None:
    rig = Rig(tmp_path, WITH, "UUID=abc /srv/photos ext4 nofail 0 2\n")
    await rig.seen_for(hours)
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == (["/srv/photos"] if reported else [])


async def test_a_stop_of_a_week_is_no_gap(tmp_path: Path) -> None:
    first = Rig(tmp_path, WITH)
    await first.round()
    second = Rig(tmp_path, WITH, store=first.store, time=first.time + timedelta(days=7))
    await second.round()
    second.mount(WITHOUT)
    await second.round(3)
    assert second.open() == ["/srv/photos"]


async def test_a_gap_starts_the_day_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH)
    await rig.seen_for(23)
    rig.mount(WITHOUT)
    await rig.round()
    rig.mount(WITH)
    await rig.seen_for(2)
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == []


async def test_nothing_is_written_at_every_check(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH)
    written: list[str] = []
    save = rig.store.set_meta
    rig.list.expected._save = lambda text: (written.append(text), save("disks_seen", text))
    await rig.round(5)
    rig.later(25)
    await rig.round(5)
    assert len(written) == 2  # first seen, and kept after a day


async def test_fewer_than_three_checks_are_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    for _ in range(4):
        rig.mount(WITHOUT)
        await rig.round(2)
        rig.mount(WITH)
        await rig.round()
    assert rig.events == []


@pytest.mark.parametrize(
    ("udev", "message", "severity"),
    [
        (True, "is not mounted, but the drive is connected", Severity.MAJOR),
        (False, "is missing: the drive is no longer connected", Severity.CRITICAL),
    ],
)
async def test_whether_the_drive_is_there(
    tmp_path: Path, udev: bool, message: str, severity: Severity
) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    rig.udev("8:2", ID_FS_UUID="root")
    rig.udev("8:17", ID_FS_UUID="abc")
    await rig.round()
    rig.mount(WITHOUT)
    if not udev:
        rig.pull("8:17")
    [_, signal] = await rig.round(3)
    assert signal.message == f"disk /srv/photos {message}"
    assert signal.severity is severity


async def test_without_udev_nothing_is_said_about_the_drive(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    [_, signal] = await rig.round(3)
    assert signal.message == "disk /srv/photos is not mounted any more"


async def test_an_fstab_that_leads_nowhere_is_not_an_empty_one(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    (tmp_path / "etc/fstab").unlink()
    (tmp_path / "etc/fstab").symlink_to("/nowhere/fstab")  # NixOS, seen from a container
    rig.mount(WITHOUT)
    await rig.round()
    assert rig.open() == ["/srv/photos"]


async def test_a_disk_that_was_moved(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, "UUID=abc /srv/photos ext4 defaults 0 2\n")
    rig.udev("8:17", ID_FS_UUID="abc")
    await rig.seen_for(25)
    rig.mount(table(ROOT, "/mnt/new 8:17 ext4 /dev/sdb1"))
    await rig.round(4)
    assert rig.open() == []
    rig.fstab("")  # and then it goes: the new place is remembered
    await rig.round()
    rig.later(25)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == ["/mnt/new"]


@pytest.mark.parametrize(
    "source",
    ["/dev/vg/photos", "/dev/disk/by-id/dm-name-vg-photos", "LABEL=My\\040Photos"]
    + ["/dev/disk/by-label/My\\x20Photos"],
)
async def test_a_mount_point_that_is_a_link(tmp_path: Path, source: str) -> None:
    """systemd mounts it where the link leads to, so the table has another folder."""
    rig = Rig(
        tmp_path,
        table(ROOT, "/var/mnt/photos 253:1 ext4 /dev/mapper/vg-photos"),
        f"{source} /mnt/photos ext4 defaults 0 2\n",
    )
    rig.udev(
        "253:1",
        "vg/photos",
        "mapper/vg-photos",
        "disk/by-id/dm-name-vg-photos",
        ID_FS_LABEL="My_Photos",
        ID_FS_LABEL_ENC="My\\x20Photos",
    )
    await rig.round(4)
    assert rig.open() == [] and rig.list.current().missing == []


async def test_a_strange_way_to_write_a_mount_point(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, "/dev/sdx1 //srv//photos/ ext4 defaults 0 2\n")
    await rig.round(4)
    assert rig.open() == [] and rig.list.expected.rows["/srv/photos"].line


async def test_an_encrypted_home_folder_is_no_drive(tmp_path: Path) -> None:
    """systemd-homed: a file that is mounted while somebody is logged in."""
    rig = Rig(tmp_path, table(ROOT, "/home/ada 253:3 ext4 /dev/mapper/home-ada"))
    rig.stands_on("253:3", "7:0")
    await rig.seen_for(25)
    assert rig.list.expected.rows == {}
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == []


async def test_a_container_of_its_own_has_no_drives(tmp_path: Path) -> None:
    """LXC: systemd skips the lines for drives where /sys cannot be written."""
    rig = Rig(tmp_path, table(ROOT, "/sys 0:20 sysfs sysfs / ro,nosuid"), FSTAB)
    await rig.round(3)
    assert rig.open() == []
    rig.mount(table(ROOT, "/sys 0:20 sysfs sysfs / rw,nosuid"))
    await rig.round(3)
    assert rig.open() == ["/srv/photos"]


async def test_the_disks_of_containers_come_and_go(tmp_path: Path) -> None:
    pods = "/data/kubelet/pods/1/volumes/pvc 8:49 ext4 /dev/sdd1"
    one = "/var/lib/incus/storage-pools/fast/containers/web 253:7 ext4 /dev/mapper/fast-web"
    pool = "/var/lib/incus/storage-pools/slow 8:33 btrfs /dev/sdc1"
    rig = Rig(tmp_path, table(ROOT, one, pods, pool))
    await rig.round()
    assert list(rig.list.expected.rows) == ["/var/lib/incus/storage-pools/slow"]


async def test_too_many_devices_say_nothing_about_a_drive(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    rig.udev("8:17", ID_FS_UUID="abc")
    for n in range(2100):
        rig.udev(f"7:{n}", ID_FS_UUID=f"snap{n}")  # these are not counted
    await rig.round()
    rig.mount(WITHOUT)
    [_, signal] = await rig.round(3)
    assert "the drive is connected" in signal.message
    for n in range(2100):
        rig.udev(f"9:{n}", ID_FS_UUID=f"disk{n}")
    [_, signal] = await rig.round()
    assert signal.message == "disk /srv/photos is not mounted any more"


async def test_a_drive_that_was_never_seen_may_be_locked(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    rig.udev("8:2", ID_FS_UUID="root")
    [_, signal] = await rig.round(3)
    assert signal.severity is Severity.MAJOR
    assert "Check that the drive is connected, then run: sudo mount" in signal.details["more"]


async def test_btrfs_finds_its_number_in_sys(tmp_path: Path) -> None:
    rig = Rig(tmp_path, table(ROOT, "/srv/photos 0:31 btrfs /dev/sdb1"))
    (tmp_path / "sys/class/block/sdb1").mkdir(parents=True)
    (tmp_path / "sys/class/block/sdb1/dev").write_text("8:17\n")
    rig.udev("8:17", ID_FS_UUID="abc")
    await rig.seen_for(25)
    assert rig.list.expected.rows["/srv/photos"].uuid == "UUID=abc"
    rig.mount(WITHOUT)
    [_, signal] = await rig.round(3)
    assert "the drive is connected" in signal.message


async def test_a_zfs_pool_that_is_exported(tmp_path: Path) -> None:
    rig = Rig(tmp_path, table(ROOT, "/tank 0:42 zfs tank"))
    await rig.seen_for(25)
    assert rig.list.expected.rows["/tank"].uuid == "pool:tank"
    rig.mount(WITHOUT)
    [_, signal] = await rig.round(3)
    assert signal.message == "disk /tank is not mounted any more"
    assert "zpool" in str(signal.details["what_to_do"])


async def test_a_locked_encrypted_disk_is_still_connected(tmp_path: Path) -> None:
    rig = Rig(tmp_path, table(ROOT, "/srv/photos 253:1 ext4 /dev/mapper/photos"))
    slaves = tmp_path / "sys/dev/block/253:1/slaves/sdb1"
    slaves.mkdir(parents=True)
    (slaves / "dev").write_text("8:17\n")
    rig.udev("8:2", ID_FS_UUID="root")
    rig.udev("253:1", ID_FS_UUID="inside")
    rig.udev("8:17", ID_FS_UUID="outside")
    await rig.seen_for(25)
    rig.mount(WITHOUT)
    rig.pull("253:1")  # closed
    [_, signal] = await rig.round(3)
    assert "the drive is connected" in signal.message
    rig.pull("8:17")  # and then the cable
    [_, signal] = await rig.round()
    assert signal.severity is Severity.CRITICAL


async def test_four_drives_of_one_case_are_one_alert(tmp_path: Path) -> None:
    four = [f"/srv/{n} 8:{n}7 ext4 /dev/sd{n}" for n in (1, 2, 3, 4)]
    rig = Rig(tmp_path, table(ROOT, *four))
    await rig.seen_for(25)
    rig.mount(WITHOUT)
    await rig.round(3)
    assert len(rig.open()) == 4
    [incident] = rig.store.list_incidents()
    assert [e.kind for e in rig.told()] == [EventKind.OPENED] and incident.id


async def test_back_again_recovers_and_alerts_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    rig.mount(WITH)
    await rig.round()
    assert rig.open() == []
    [incident] = rig.store.list_incidents()
    assert incident.state is IncidentState.RECOVERED
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == ["/srv/photos"]


@pytest.mark.parametrize("how", ["fstab", "ignore"])
async def test_nobody_expects_it_any_more(tmp_path: Path, how: str) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.seen_for(25)
    rig.mount(WITHOUT)
    await rig.round(3)
    if how == "fstab":
        rig.fstab("")
    else:
        rig = Rig(tmp_path, WITHOUT, FSTAB, store=rig.store, ignore=["/srv/*"], time=rig.time)
    rig.mount(WITHOUT)
    await rig.round()
    assert rig.open() == []
    [incident] = rig.store.list_incidents()
    assert incident.state is IncidentState.RESOLVED
    rig.engine.sweep(utcnow() + timedelta(hours=1))
    assert EventKind.RECOVERED not in [e.kind for e in rig.told()]


async def test_resolve_means_taken_out_on_purpose(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    rig.later(1)
    rig.resolve()
    await rig.round(6)
    assert rig.open() == [] and len(rig.store.list_incidents()) == 1
    assert rig.reader.list is not None and (await rig.reader.read()).problems == []
    # Also after a restart.
    rig = Rig(tmp_path, WITHOUT, FSTAB, store=rig.store, time=rig.time)
    await rig.round(4)
    assert rig.open() == []
    rig.mount(WITH)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    assert rig.open() == ["/srv/photos"]


async def test_a_resolve_of_an_older_problem_is_not_one_of_the_missing_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {"/srv/photos": 10})
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.resolve()  # "full", dealt with
    rig.later(1)
    rig.mount(WITHOUT)
    await rig.round(4)
    assert rig.open() == ["/srv/photos"]


async def test_an_alert_about_the_same_disk_does_not_hide_it(tmp_path: Path) -> None:
    broken = table(
        ROOT,
        "/srv/photos 8:17 ext4 /dev/sdb1 / rw ro,emergency_ro",
        "/srv/music 8:33 ext4 /dev/sdc1 / rw ro,emergency_ro",
    )
    rig = Rig(tmp_path, broken)
    for number in ("8:2", "8:17", "8:33"):
        rig.udev(number, ID_FS_UUID=number)
    await rig.seen_for(25)
    [opened] = rig.told()
    assert "read-only" in opened.incident.title
    rig.mount(WITHOUT)
    rig.pull("8:17")
    rig.pull("8:33")
    await rig.round(6)
    [_, worse] = rig.told()  # one message for both
    assert worse.kind is EventKind.ESCALATED and worse.incident.id == opened.incident.id
    title, body, _ = render(worse)
    assert "is missing: the drive is no longer connected" in title + body
    assert "Check cable and power" in body


async def test_a_mute_is_not_a_resolve(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITH, FSTAB)
    await rig.round()
    rig.mount(WITHOUT)
    await rig.round(3)
    [incident] = rig.store.list_incidents()
    rig.store.mute_incident(incident.id, utcnow() + timedelta(days=1))
    await rig.round(3)
    assert rig.open() == ["/srv/photos"] and not rig.list.expected.rows["/srv/photos"].dismissed


async def test_a_crash_while_it_is_missing_sends_nothing_twice(tmp_path: Path) -> None:
    first = Rig(tmp_path, WITH, FSTAB)
    await first.round()
    first.mount(WITHOUT)
    await first.round(3)
    second = Rig(tmp_path, WITHOUT, FSTAB, store=first.store, time=first.time)
    await second.round(4)
    assert second.told() == [] and second.open() == ["/srv/photos"]
    assert len(second.store.list_incidents()) == 1


@pytest.mark.parametrize(
    "damaged",
    ["{", "[1]", '{"/x": {}}', '{"/x": {"name": 1}}', '{"/x": {"name": "a", "since": "soon"}}'],
)
async def test_a_damaged_memory_starts_anew(tmp_path: Path, damaged: str) -> None:
    store = Store(":memory:")
    store.set_meta("disks_seen", damaged)
    rig = Rig(tmp_path, WITH, store=store)
    await rig.round()
    assert list(json.loads(store.meta("disks_seen") or "")) == ["/srv/photos"]


async def test_at_most_64_are_remembered(tmp_path: Path) -> None:
    many = [f"/srv/{n:02} 9:{n} ext4 /dev/md{n}" for n in range(80)]
    rig = Rig(tmp_path, table(ROOT, *many))
    await rig.round()
    assert len(rig.list.expected.rows) <= 64


async def test_a_listed_disk_never_shows_the_disk_below_it(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB, disks=["/", "/srv/photos"])
    reading = await rig.reader.read()
    assert [d.path for d in reading.disks] == ["/"]
    [problem] = reading.problems  # from the first look on
    assert (problem.path, problem.kind, problem.reason) == (
        "/srv/photos",
        "missing",
        "is not mounted",
    )
    walker = DiskWalker(rig.list)
    assert "/srv/photos" in walker.paths
    assert await walker.describe("/srv/photos") == [
        "/srv/photos is not mounted: there is nothing to look at."
    ]


async def test_a_listed_disk_with_nofail_is_expected(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, "UUID=abc /srv/photos ext4 nofail\n", disks=["/srv/photos"])
    await rig.round(3)
    assert rig.open() == ["/srv/photos"]


class Containers:
    available = True

    def __init__(self, *mounted: tuple[str, list[str]], hang: bool = False) -> None:
        self.mounted, self.hang, self.asked = list(mounted), hang, 0

    async def mount_sources(self) -> list[tuple[str, list[str]]]:
        self.asked += 1
        if self.hang:
            await asyncio.Event().wait()
        return self.mounted


async def test_what_lives_on_the_disk_is_named(tmp_path: Path) -> None:
    containers = Containers(
        ("jellyfin", ["/srv/photos/albums"]), ("other", ["/srv/photos-old", "/srv"])
    )
    asked = []

    async def units(unit: str) -> dict[str, object]:
        asked.append(unit)
        return {
            "RequiredBy": ["local-fs.target", "a.service", "b.service"],
            "WantedBy": ["c.service", "d.service"],
            "BoundBy": ["e.service", "f.service", "a.service"],
        }

    rig = Rig(tmp_path, WITH, FSTAB, containers=containers, units=units)
    await rig.round()
    rig.mount(WITHOUT)
    [_, signal] = await rig.round(3)
    await rig.round(3)
    assert asked == ["srv-photos.mount"] and containers.asked == 1  # once
    assert signal.details["used_by"] == ["jellyfin", "a.service", "b.service"] + [
        "c.service",
        "d.service",
    ]
    assert (
        "Used by jellyfin, a.service, b.service, c.service, d.service and 2 more. What is "
        "written there now fills the disk / instead." in str(signal.details["more"])
    )


async def test_an_answer_that_never_comes_does_not_hold_the_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(check_module, "USERS_S", 0.05)

    async def units(unit: str) -> dict[str, object]:
        await asyncio.Event().wait()
        return {}

    rig = Rig(tmp_path, WITHOUT, FSTAB, containers=Containers(hang=True), units=units)
    await asyncio.wait_for(rig.round(3), 10)
    assert rig.open() == ["/srv/photos"]


def test_the_name_of_a_mount_unit() -> None:
    assert mount_unit("/srv/photos") == "srv-photos.mount"
    assert mount_unit("/mnt/my disk-1") == "mnt-my\\x20disk\\x2d1.mount"
    assert mount_unit("/.snap") == "\\x2esnap.mount"
    assert mount_unit("/mnt/é") == "mnt-\\xc3\\xa9.mount"


async def test_the_message_keeps_what_to_do_when_it_is_written_again(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    await rig.round(3)
    [event] = rig.told()
    box = Outbox(
        rig.store,
        build_notifiers([NotifierConfig(type="webhook", url="http://ntfy.test/x")], client()),
        NotifyRules(),
    )
    box.enqueue(event, not_before=utcnow() + timedelta(hours=1))
    box.rewrite_held(event.incident.id, send=True)
    [row] = rig.store.notifications_for(event.incident.id)
    [body] = [r["body"] for r in rig.store._all("SELECT body FROM notifications")]
    assert "sudo mount /srv/photos" in body and row is not None


async def test_coverage_counts_it_as_not_working(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    await rig.round()
    monkeypatch.setattr(coverage, "_resources", lambda m: (None, rig.check))
    found = coverage._disks(None)  # type: ignore[arg-type]
    assert found["state"] == "failing"
    assert found["reason"] == "Disk /srv/photos is not mounted."


class Log:
    available = True

    def __init__(self) -> None:
        self.asked: list[dict[str, Any]] = []

    async def read(self, **query: Any) -> list[str]:
        self.asked.append(query)
        if query.get("priority") == 4:
            return ["myhost kernel: EXT4-fs warning (device sdb1): I/O error"]
        return []


async def test_the_evidence_holds_what_the_kernel_said(tmp_path: Path) -> None:
    rig = Rig(tmp_path, WITHOUT, FSTAB)
    await rig.round(3)
    [incident] = rig.store.list_incidents()
    log = Log()
    collector = Collector(parse_config({}), rig.store, journal=log)  # type: ignore[arg-type]
    parts = await collector.collect(incident, utcnow())
    assert "device sdb1" in parts["host_errors"]
    [kernel] = [q for q in log.asked if q.get("priority") == 4]
    assert kernel["lines"] == 20 and kernel["matches"] == ("_TRANSPORT=kernel",)


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
