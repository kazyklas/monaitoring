"""All that one dying drive does is one incident with two messages (issue #218)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from monaitoring import mounts, volumes
from monaitoring.config import CrashesDetector as CrashesSettings
from monaitoring.config import DrivesDetector as DrivesSettings
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import NotifyRules
from monaitoring.config import StorageDetector as StorageSettings
from monaitoring.crashrules import is_reported_line
from monaitoring.detectors import resources
from monaitoring.detectors.crashes import CrashesDetector
from monaitoring.detectors.drives import DrivesDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.storage import EVENT_PREFIX, EVENT_TTL_S, StorageDetector
from monaitoring.drives import Drive, Reading
from monaitoring.engine import Engine
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.mounts import MISSING_MARKER, Mount
from monaitoring.store import Store

from .test_crashes import FakeJournal
from .test_disks import fake_statvfs, table
from .test_drives import Fake
from .test_missing_disks import ROOT, Rig
from .test_storage import kernel_line, write

SRV = "/srv 8:33 ext4 /dev/sdc1"
FSTAB = "UUID=abc /srv ext4 defaults 0 2\n"
NAME = "Disk (…1234)"


def add_drive(sys: Path, name: str, port: str, number: str) -> None:
    """A drive on a SATA port with one partition, as /sys shows it."""
    disk = sys / f"devices/pci/{port}/host/target/block/{name}"
    write(disk / "size", "1000")
    write(disk / "removable", "0")
    write(disk / f"{name}1/partition", "1")
    major, minor = number.split(":")
    for block, device in ((disk, f"{major}:{int(minor) - 1}"), (disk / f"{name}1", number)):
        write(block / "dev", device)
        for link in (sys / "class/block" / block.name, sys / "dev/block" / device):
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(block)


class Computer:
    """Every check that sees a drive, over a made-up computer where sdc holds /srv."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        store: Store | None = None,
        window_s: int = 0,
        disk: str = SRV,
    ) -> None:
        fake_statvfs(monkeypatch, {})
        self.rig = Rig(tmp_path, table(ROOT, disk), FSTAB, store=store)
        self.store = self.rig.store
        sys, proc = self.rig.paths["sys"], self.rig.paths["proc"]
        if not (sys / "class/block/sdc").exists():
            add_drive(sys, "sdc", "ata3", "8:33")
            add_drive(sys, "sdd", "ata4", "8:49")
        monkeypatch.setattr(volumes, "SYS", sys)
        monkeypatch.setattr(volumes, "PROC", proc)
        self.rig.udev("8:33", ID_FS_UUID="abc")
        self.engine = self.rig.engine = Engine(self.store, NotifyRules(cause_window_s=window_s))
        self.engine.ttl[EVENT_PREFIX] = EVENT_TTL_S
        self.journal = FakeJournal()
        self.crashes = CrashesDetector(
            CrashesSettings(),
            self.journal,  # type: ignore[arg-type]
            self.store,
            self.rig.close,
            boot=None,
            booted=None,
            edac=tmp_path / "none",
        )
        self.health = Fake()
        self.drives = DrivesDetector(DrivesSettings(), self.health, self.store)
        self.storage = StorageDetector(
            StorageSettings(), volumes.Reader(), self.store, self.rig.close
        )
        self.drive = Drive(NAME, devices=("sdc",), folders=("/srv",), bad_sectors=0)

    async def _take(self, detector: CrashesDetector | DrivesDetector | StorageDetector) -> None:
        for signal in await detector.check():
            self.rig.events += self.engine.process(signal)
        detector.handed_over()

    async def start(self) -> None:
        """Everything healthy, seen once."""
        sys = self.rig.paths["sys"]
        write(sys / "fs/ext4/sdc1/errors_count", "0")
        await self.look()
        await self.rig.round()

    async def look(self) -> None:
        self.health.next = Reading(
            drives=(Drive(**{**self.drive.__dict__, "updated": datetime.now(UTC).timestamp()}),)
        )
        await self._take(self.drives)
        await self._take(self.storage)

    async def kernel(self, *lines: str) -> None:
        self.journal.kernel = [kernel_line(line) for line in lines]
        await self._take(self.crashes)
        self.journal.kernel = []

    async def lines(self) -> None:
        await self.kernel(
            "ata3.00: failed command: READ FPDMA QUEUED",
            "I/O error, dev sdc, sector 2048 op 0x0:(READ)",
        )

    async def sectors(self) -> None:
        self.drive = Drive(**{**self.drive.__dict__, "bad_sectors": 24})
        await self.look()

    async def failing(self) -> None:
        self.drive = Drive(**{**self.drive.__dict__, "failing": True})
        await self.look()

    async def ext4(self) -> None:
        write(self.rig.paths["sys"] / "fs/ext4/sdc1/errors_count", "5")
        await self.look()

    async def read_only(self) -> None:
        self.rig.mount(table(ROOT, f"{SRV} / rw ro"))
        await self.rig.round()

    async def gone(self) -> None:
        self.rig.mount(table(ROOT))
        await self.rig.round(3)

    def steps(self) -> list[Callable[[], object]]:
        return [self.lines, self.sectors, self.failing, self.ext4, self.read_only, self.gone]

    def told(self) -> list[tuple[str, str]]:
        return [(e.kind.value, e.incident.title) for e in self.rig.told()]

    def incidents(self) -> int:
        return len(self.store.list_incidents(info=False))


@pytest.mark.parametrize("backwards", [False, True], ids=["forwards", "backwards"])
async def test_one_dying_drive_is_one_incident_and_two_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backwards: bool
) -> None:
    computer = Computer(tmp_path, monkeypatch)
    await computer.start()
    steps = computer.steps()
    for step in steps[::-1] if backwards else steps:
        await step()  # type: ignore[misc]
    assert computer.incidents() == 1, computer.told()
    first, second = computer.told()
    assert first[0] == "opened" and second[0] == "escalated", computer.told()
    if not backwards:
        assert first[1].startswith("drive sdc: could not read or write a sector. It holds /srv.")
        assert second[1].startswith(f"{NAME}: the drive says that it is failing")


async def test_a_restart_of_monaitoring_in_the_middle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "m.db")
    before = Computer(tmp_path, monkeypatch, store=store)
    await before.start()
    await before.lines()
    store.close()
    after = Computer(tmp_path, monkeypatch, store=Store(tmp_path / "m.db"))
    await after.rig.round()
    await after.failing()
    await after.gone()
    assert after.incidents() == 1
    assert [kind for kind, _ in after.told()] == ["escalated"]


async def test_resolve_in_the_middle_starts_anew(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    computer = Computer(tmp_path, monkeypatch)
    await computer.start()
    await computer.lines()
    computer.engine.resolve_by_hand(computer.store.list_incidents()[0].id, datetime.now(UTC))
    await computer.ext4()
    assert computer.incidents() == 2
    assert [kind for kind, _ in computer.told()] == ["opened", "opened"]


async def test_a_disk_that_is_unmounted_while_it_is_measured_keeps_its_drive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its place is already empty when the mount table is read: a folder on the disk above."""
    computer = Computer(tmp_path, monkeypatch)
    await computer.start()
    await computer.lines()
    with monkeypatch.context() as patch:
        root = {m.point: m for m in mounts.parse_mounts(table(ROOT))}
        patch.setattr(resources, "mount_table", lambda **_: root)
        await computer.rig.round()
    await computer.gone()
    assert computer.incidents() == 1, computer.told()


@pytest.mark.parametrize("full_first", [True, False])
async def test_a_full_disk_on_a_failing_drive_is_its_own_incident(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, full_first: bool
) -> None:
    computer = Computer(tmp_path, monkeypatch)
    await computer.start()

    async def full() -> None:
        fake_statvfs(monkeypatch, {"/srv": 1})
        computer.rig.mount(table(ROOT, SRV))
        await computer.rig.round()

    for step in [full, computer.failing] if full_first else [computer.failing, full]:
        await step()
    assert computer.incidents() == 2


def disk(
    subject: str, *marks: str, marker: str = "read-only", at: float = 0, source: str = "disk"
) -> Signal:
    return Signal(
        source=source,
        subject=subject,
        status=SignalStatus.FAILING,
        message="broke",
        severity=Severity.MAJOR,
        cause_marker=marker,
        ts=datetime(2026, 3, 1, tzinfo=UTC) + timedelta(seconds=at),
        drive=marks,
    )


@pytest.mark.parametrize(("marker", "incidents"), [("read-only", 2), (MISSING_MARKER, 1)])
def test_two_drives_in_one_minute(marker: str, incidents: int) -> None:
    """Two that die are two problems; two that disappear at once (one cable) are one."""
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(disk("/a", "boot/sdc", marker=marker))
    engine.process(disk("/b", "boot/sdd", marker=marker, at=30))
    assert len(store.list_incidents()) == incidents


def test_after_a_restart_of_the_computer_a_name_is_another_drive() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(disk("/a", "one/sdc", "id/aaaa"))
    engine.process(disk("/b", "two/sdc", "id/bbbb", at=9000))  # another drive is sdc now
    assert len(store.list_incidents()) == 2
    engine.process(disk("/c", "two/sdd", "id/aaaa", at=9001))  # the first one again
    assert len(store.list_incidents()) == 2


async def test_the_second_drive_of_a_raid_is_a_message_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    computer = Computer(tmp_path, monkeypatch)
    sys = computer.rig.paths["sys"]

    def raid(degraded: int, *failed: str) -> None:
        md = sys / "block/md0/md"
        for name, value in (
            ("level", "raid1"),
            ("raid_disks", "2"),
            ("array_state", "clean"),
            ("degraded", str(degraded)),
        ):
            write(md / name, value)
        for member in ("sdc1", "sdd1"):
            write(md / f"dev-{member}/state", "faulty" if member in failed else "in_sync")

    raid(0)
    await computer.look()
    computer.drive = Drive(NAME, devices=("sdc",), folders=("/srv",), shared=True, failing=True)
    await computer.look()
    raid(1, "sdc1")
    await computer.look()
    await computer.look()
    assert computer.incidents() == 1
    told = len(computer.told())
    await computer.kernel("I/O error, dev sdd, sector 1")
    assert computer.incidents() == 2
    assert len(computer.told()) == told + 1


@pytest.mark.parametrize(
    "line",
    [
        "I/O error, dev sr0, sector 64 op 0x0:(READ)",
        "Buffer I/O error on dev loop3, logical block 0, async page read",
        "I/O error, dev sdz, sector 0",  # a stick that was pulled out
        "nvme0: Admin Cmd(0x6), I/O Error (sct 0x0 / sc 0x2) DNR ",  # a command it does not know
    ],
)
async def test_what_is_no_dying_drive_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: str
) -> None:
    computer = Computer(tmp_path, monkeypatch)
    await computer.kernel(line)
    assert computer.incidents() == 0  # at most an `info` entry, which no channel gets
    assert is_reported_line(kernel_line(line))  # and the log check leaves it out


async def test_the_log_check_leaves_every_line_about_a_failing_drive_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its port, its file systems and its array write dozens of lines."""
    add_drive(tmp_path, "sdc", "ata3", "8:33")
    add_drive(tmp_path, "sdd", "ata4", "8:49")
    monkeypatch.setattr(volumes, "SYS", tmp_path)
    dying = [
        "ata3.00: exception Emask 0x0 SAct 0x8000 SErr 0x0 action 0x0",
        "ata3.00: irq_stat 0x40000008",
        "ata3.00: failed command: READ FPDMA QUEUED",
        "I/O error, dev sdc, sector 2048 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2",
        "md/raid1:md0: sdc1: rescheduling sector 8",
        "EXT4-fs (sdc1): ext4_writepages: jbd2_start: 1024 pages, ino 12; err -30",
        "EXT4-fs (sdc1): I/O error while writing superblock",
        "JBD2: previous I/O error detected for journal superblock update for sdc1-8.",
        "bcache: bch_count_io_errors() sdc1: I/O error on reading, recovering.",
    ]
    journal = FakeJournal()
    detector = JournalDetector(
        JournalSettings(errors_to_open=1),
        journal,  # type: ignore[arg-type]
        Store(":memory:"),
        crashes_reported_elsewhere=True,
    )
    monkeypatch.setattr(detector, "_learning", lambda now: False)
    journal.kernel = [kernel_line(line) for line in dying]
    assert await detector.check() == []
    journal.kernel = [kernel_line(line) for line in dying[:2]]  # an hour of them, read by read
    assert await detector.check() == []
    other = kernel_line("ata4.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x0")
    other["ts"] = str(int(other["ts"]) + 3_000_000)  # no longer the end of the report before
    journal.kernel = [other]
    [signal] = await detector.check()
    assert "ata4.00" in signal.message


def test_marks_are_of_one_certain_drive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    add_drive(tmp_path, "sdc", "ata3", "8:33")
    add_drive(tmp_path, "sdd", "ata30", "8:49")
    udev = tmp_path / "udev"
    write(udev / "b8:32", "E:ID_SERIAL_SHORT=ABC123")
    monkeypatch.setattr(volumes, "UDEV", udev)
    write(tmp_path / "class/block/dm-0/slaves/sdc1/x", "")
    write(tmp_path / "class/block/md0/slaves/sdc1/x", "")
    write(tmp_path / "class/block/md0/slaves/sdd1/x", "")
    marks = volumes.drive_marks(["dm-0"], tmp_path)
    assert marks == ("/ata3", "/sdc", volumes.serial_mark("ABC123"))
    assert volumes.drive_marks(["ata3"], tmp_path) == marks  # not ata30 too
    assert volumes.drive_marks(["md0"], tmp_path) == ()
    assert volumes.drive_marks(["nvme0n10p1"], tmp_path) == ("/nvme0", "/nvme0n10")
    # A ZFS dataset is no path: it must end, and it says nothing about a drive.
    assert volumes.mounted_devices("tank/data", {}) == []
    write(tmp_path / "fs/btrfs/x/devices/sdc1/x", "")
    write(tmp_path / "fs/btrfs/x/devices/sdd1/x", "")
    btrfs = Mount("/pool", "0:40", "/", "btrfs", "/dev/sdc1")
    monkeypatch.setattr(volumes, "SYS", tmp_path)
    both = volumes.mounted_devices("/pool", {"/pool": btrfs})
    assert sorted(both) == ["sdc1", "sdd1"] and volumes.drive_marks(both, tmp_path) == ()
