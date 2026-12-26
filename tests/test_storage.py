"""RAID, ZFS, Btrfs and file system errors, from made-up `/sys` and `/proc` folders."""

import asyncio
import re
import shutil
import threading
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import coverage, volumes
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.config import NotifyRules, parse_config
from monaitoring.config import StorageDetector as StorageSettings
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.resources import _state_of_disk
from monaitoring.detectors.storage import EVENT_PREFIX, EVENT_TTL_S, StorageDetector
from monaitoring.disks import DiskUsage, judge
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.evidence import Collector
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store

UUID = "0f0f0f0f-1111-2222-3333-444444444444"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"{text}\n")


class Box:
    """A made-up computer."""

    def __init__(self, root: Path) -> None:
        self.sys, self.proc = root / "sys", root / "proc"
        self.sys.mkdir(exist_ok=True)
        self.proc.mkdir(exist_ok=True)
        self.mounts: list[str] = []
        self.mount("/", "8:1", "ext4", "/dev/sda1")

    def mount(self, point: str, device: str, kind: str, source: str) -> None:
        number = len(self.mounts) + 20
        self.mounts.append(f"{number} 1 {device} / {point} rw - {kind} {source} rw")
        write(self.proc / "1/mountinfo", "\n".join(self.mounts))

    def md(
        self,
        name: str = "md0",
        level: str = "raid1",
        drives: int = 2,
        degraded: int | None = 0,
        state: str = "clean",
        members: dict[str, str] | None = None,
        action: str = "idle",
        completed: str = "none",
        mismatch: int = 0,
        metadata: str = "1.2",
        device: str = "9:0",
    ) -> None:
        block = self.sys / "block" / name
        shutil.rmtree(block / "md", ignore_errors=True)
        md = block / "md"
        write(block / "dev", device)
        write(md / "level", level)
        write(md / "raid_disks", str(drives))
        write(md / "array_state", state)
        write(md / "metadata_version", metadata)
        write(md / "sync_action", action)
        write(md / "sync_completed", completed)
        write(md / "mismatch_cnt", str(mismatch))
        if degraded is not None:
            write(md / "degraded", str(degraded))
        for drive, said in (members or {"sda2": "in_sync", "sdb2": "in_sync"}).items():
            write(md / f"dev-{drive}" / "state", said)

    def zfs(self, pool: str, state: str) -> None:
        write(self.proc / "spl/kstat/zfs" / pool / "state", state)

    def btrfs(
        self, missing: tuple[int, ...] = (), errors: int = 0, label: str = "", uuid: str = UUID
    ) -> None:
        folder = self.sys / "fs/btrfs" / uuid
        write(folder / "label", label)
        for drive in ("sdc", "sdd"):
            write(folder / "devices" / drive / "x", "")
        for i in (1, 2):
            write(folder / "devinfo" / str(i) / "missing", "1" if i in missing else "0")
            counters = (
                f"write_errs {errors if i == 1 else 0}\nread_errs 0\nflush_errs 0\n"
                "corruption_errs 0\ngeneration_errs 0"
            )
            write(folder / "devinfo" / str(i) / "error_stats", counters)

    def ext4(self, device: str = "sda1", errors: int = 0, when: int = 0) -> None:
        folder = self.sys / "fs/ext4" / device
        write(folder / "errors_count", str(errors))
        write(folder / "last_error_time", str(when))
        write(folder / "last_error_func", "ext4_lookup")


def kernel_line(message: str, unit: str = "", transport: str = "kernel") -> dict[str, str]:
    ts = str(int(utcnow().timestamp() * 1e6))
    return {
        "ts": ts,
        "message": message,
        "unit": unit,
        "transport": transport,
        "identifier": "kernel",
        "container": "",
        "user_unit": "",
        "owner_uid": "",
        "uid": "",
    }


class FakeJournal:
    available = True

    def __init__(self) -> None:
        self.lines: list[dict[str, str]] = []
        self.asked: list[dict[str, Any]] = []

    async def entries(self, **query: Any) -> list[dict[str, str]]:
        self.asked.append(query)
        grep = query.get("grep") or ""
        if "statechange" in grep:
            return [e for e in self.lines if "statechange" in e["message"]]
        return [e for e in self.lines if "statechange" not in e["message"]]

    async def read(self, **query: Any) -> list[str]:
        self.asked.append(query)
        return [e["message"] for e in self.lines]


class Host:
    """The detector and a real engine, as `Monitor` wires them."""

    def __init__(self, box: Box, store: Store | None = None) -> None:
        self.box = box
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.engine.ttl[EVENT_PREFIX] = EVENT_TTL_S
        self.journal = FakeJournal()
        self.closed: list[str] = []

        def close(incident_id: int, key: str, subject: str, note: str) -> None:
            self.closed.append(subject)
            self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())

        self.detector = StorageDetector(
            StorageSettings(),
            volumes.Reader(),
            self.store,
            close,
            journal=self.journal,  # type: ignore[arg-type]
        )
        self.signals: list[Signal] = []

    async def check(self, *, saved: bool = True) -> list[Event]:
        self.signals = await self.detector.check()
        events: list[Event] = []
        for signal in self.signals:
            events += self.engine.process(signal)
        if saved:
            self.detector.handed_over()
        return events

    def failing(self) -> list[Signal]:
        return [s for s in self.signals if s.status is SignalStatus.FAILING]

    def titles(self) -> list[str]:
        return [i.title for i in self.store.list_incidents()]


def told(events: list[Event]) -> list[EventKind]:
    return [e.kind for e in events if e.notify]


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Box:
    made = Box(tmp_path)
    monkeypatch.setattr(volumes, "SYS", made.sys)
    monkeypatch.setattr(volumes, "PROC", made.proc)
    return made


async def test_nothing_to_watch_says_nothing(box: Box) -> None:
    host = Host(box)
    assert await host.check() == []
    assert host.signals == []
    assert host.detector.found is not None and host.detector.found.empty
    assert host.store.meta("storage") is None  # no write on a computer with nothing of this
    assert host.journal.asked == []


async def test_healthy_systems(box: Box) -> None:
    box.md()
    box.zfs("tank", "ONLINE")
    box.btrfs()
    box.ext4()
    host = Host(box)
    assert await host.check() == []
    assert host.signals and not host.failing()


async def test_a_degraded_mirror_is_told_at_once_and_recovers(box: Box) -> None:
    box.md()
    box.mount("/srv", "9:0", "ext4", "/dev/md0")
    host = Host(box)
    await host.check()
    box.md(degraded=1, members={"sda2": "in_sync", "sdb2": "faulty"})
    events = await host.check()
    assert told(events) == [EventKind.OPENED]
    (signal,) = host.failing()
    assert signal.severity is Severity.CRITICAL
    assert signal.cause_marker == "drive-lost"
    assert host.titles()[0].startswith(
        "RAID md0: drive sdb2 failed, runs with 1 of 2 drives: /srv has no protection now"
    )
    assert told(await host.check()) == []  # once
    box.md()
    assert [e.kind for e in await host.check()] == [EventKind.RECOVERED]


async def test_a_bad_array_at_the_first_look_needs_two_checks(box: Box) -> None:
    box.md(degraded=1, members={"sda2": "in_sync"})
    host = Host(box)
    assert await host.check() == []
    assert told(await host.check()) == [EventKind.OPENED]


@pytest.mark.parametrize(
    ("level", "drives", "degraded", "severity", "words"),
    [
        ("raid5", 3, 1, Severity.CRITICAL, "no protection now"),
        ("raid6", 4, 1, Severity.MAJOR, "less protection now"),
        ("raid6", 4, 2, Severity.CRITICAL, "no protection now"),
        ("raid1", 3, 1, Severity.MAJOR, "less protection now"),
        ("raid10", 4, 1, Severity.CRITICAL, "parts of its data have no protection now"),
    ],
)
async def test_what_is_left_of_the_protection(
    box: Box, level: str, drives: int, degraded: int, severity: Severity, words: str
) -> None:
    box.md(level=level, drives=drives, degraded=degraded)
    host = Host(box)
    await host.check()
    await host.check()
    (signal,) = host.failing()
    assert signal.severity is severity
    assert words in signal.message


async def test_a_second_drive_is_a_new_message(box: Box) -> None:
    box.md(level="raid6", drives=4)
    host = Host(box)
    await host.check()
    box.md(level="raid6", drives=4, degraded=1)
    assert told(await host.check()) == [EventKind.OPENED]
    box.md(level="raid6", drives=4, degraded=2)
    assert told(await host.check()) == [EventKind.ESCALATED]
    assert "2 of 4 drives" in host.titles()[0]


@pytest.mark.parametrize(
    ("level", "drives", "alone"), [("raid5", 3, 1), ("raid4", 3, 1), ("raid6", 5, 2)]
)
async def test_too_many_missing_drives_stop_an_array(
    box: Box, level: str, drives: int, alone: int
) -> None:
    """The kernel says "broken" only while nothing waits to be written, and kernels before
    5.18 never do for these levels: the number of missing drives has to say it."""
    box.md(level=level, drives=drives)
    host = Host(box)
    await host.check()
    box.md(level=level, drives=drives, degraded=alone, state="active")
    assert told(await host.check()) == [EventKind.OPENED]
    assert host.failing()[0].severity is Severity.CRITICAL
    assert "no protection now" in host.titles()[0]
    # The same severity, but the worst news of all: told again, once.
    gone = {"sda2": "faulty", "sdb2": "faulty", "sdc2": "in_sync"}
    box.md(level=level, drives=drives, degraded=alone + 1, state="active", members=gone)
    (event,) = await host.check()
    assert event.kind is EventKind.ESCALATED and event.notify
    left = drives - alone - 1
    assert event.incident.title.startswith(
        f"RAID md0: drives sda2, sdb2 failed, does not work (only {left} drive"
    )
    assert "Put a working drive" not in event.incident.title
    assert told(await host.check()) == []
    again = Host(box, host.store)  # nor after a restart
    assert told(await again.check()) + told(await again.check()) == []
    assert len(host.store.list_incidents()) == 1
    # Works again without protection, then stops again: that is news.
    box.md(level=level, drives=drives, degraded=alone)
    assert told(await again.check()) == []
    box.md(level=level, drives=drives, degraded=alone, state="broken")
    assert told(await again.check()) == [EventKind.ESCALATED]


async def test_a_pool_that_stops_is_told_again(box: Box) -> None:
    box.zfs("tank", "DEGRADED")
    host = Host(box)
    assert told(await host.check()) == [EventKind.OPENED]
    box.zfs("tank", "SUSPENDED")
    (event,) = await host.check()
    assert event.notify and "does not work (state SUSPENDED)" in event.incident.title
    assert told(await host.check()) == []


async def test_a_dead_controller_is_one_message(box: Box) -> None:
    """Every array stops in the same moment. One that is only degraded hides none of them."""
    for i, level in enumerate(("raid1", "raid0", "raid5", "raid0")):
        box.md(f"md{i}", level=level, drives=3, device=f"9:{i}")
    host = Host(box)
    await host.check()
    box.md("md0", drives=3, degraded=1, device="9:0")
    box.md("md1", level="raid0", drives=3, degraded=None, state="broken", device="9:1")
    box.md("md2", level="raid5", drives=3, degraded=3, device="9:2")
    box.md("md3", level="raid0", drives=3, degraded=None, state="broken", device="9:3")
    events = [e for e in await host.check() if e.notify]
    assert [e.kind for e in events] == [EventKind.OPENED, EventKind.ESCALATED]
    assert events[1].incident.title.startswith("RAID md1: does not work (state broken)")
    assert len(events[1].incident.affected) == 2
    assert told(await host.check()) == []
    (incident,) = host.store.list_incidents()
    assert len(incident.affected) == 4


async def test_a_later_failure_of_another_array_is_a_new_message(box: Box) -> None:
    box.md()
    box.md("md1", device="9:1")
    host = Host(box)
    await host.check()
    box.md(degraded=1)
    assert told(await host.check()) == [EventKind.OPENED]
    later = utcnow() + timedelta(days=1)
    box.md("md1", degraded=1, device="9:1")
    await host.check()  # the first array still reports, so its incident looks fresh
    (first,) = [s for s in host.failing() if s.subject == "RAID md0"]
    host.engine.process(first.model_copy(update={"ts": later}))
    second = first.model_copy(update={"subject": "RAID md2", "ts": later})
    assert told(host.engine.process(second)) == [EventKind.OPENED]


async def test_a_rebuild_changes_the_title_for_each_ten_percent(box: Box) -> None:
    box.md()
    host = Host(box)
    await host.check()
    box.md(degraded=1)
    await host.check()
    titles = []
    for done in ("1 / 100", "5 / 100", "delayed", "43 / 100", "47 / 100", "52 / 100"):
        box.md(degraded=1, action="recover", completed=done)
        events = await host.check()
        assert told(events) == []
        titles.append(host.titles()[0])
    assert "rebuild 1 %" in titles[0] and titles[1] == titles[0] == titles[2]
    assert "rebuild 43 %" in titles[3] and titles[4] == titles[3]
    assert "rebuild 52 %" in titles[5]
    assert len(host.store.list_incidents()) == 1
    box.md()
    assert [e.kind for e in await host.check()] == [EventKind.RECOVERED]


async def test_checking_and_reshaping_are_no_problem(box: Box) -> None:
    for action in ("check", "reshape", "resync"):
        box.md(action=action, completed="1 / 2")
        host = Host(box)
        await host.check()
        await host.check()
        assert not host.failing(), action


@pytest.mark.parametrize(
    ("level", "state"), [("raid0", "broken"), ("linear", "broken"), ("raid1", "inactive")]
)
async def test_an_array_that_does_not_work(box: Box, level: str, state: str) -> None:
    box.md(level=level, state=state, degraded=None)
    host = Host(box)
    await host.check()
    await host.check()
    (signal,) = host.failing()
    assert signal.severity is Severity.CRITICAL
    assert signal.message.startswith(f"does not work (state {state})")


async def test_the_container_of_a_firmware_raid_is_never_started(box: Box) -> None:
    box.md("md127", state="inactive", degraded=None, metadata="external:imsm")
    host = Host(box)
    await host.check()
    await host.check()
    assert host.signals == []


async def test_nas_places_that_are_always_empty(box: Box) -> None:
    box.md(drives=12, degraded=10)
    host = Host(box)
    await host.check()
    await host.check()
    assert not host.failing()
    box.md(drives=12, degraded=11)
    assert told(await host.check()) == [EventKind.OPENED]
    assert "lost 1 drive" in host.titles()[0]
    # A restart does not forget what was usual.
    again = Host(box, host.store)
    await again.check()
    await again.check()
    assert again.failing()
    box.md(drives=12, degraded=10)
    assert [e.kind for e in await again.check()] == [EventKind.RECOVERED]
    box.md(drives=12, degraded=9)  # a drive was added: that is the new usual
    await again.check()
    box.md(drives=12, degraded=10)
    await again.check()
    assert again.failing()


async def test_mismatches_after_a_check(box: Box) -> None:
    box.md(level="raid1", mismatch=128)
    host = Host(box)
    await host.check()
    await host.check()
    assert not host.failing()  # normal for a mirror
    box.md(level="raid5", drives=3, mismatch=8)
    await host.check()
    (signal,) = host.failing()
    assert signal.severity is Severity.MINOR and signal.cause_marker is None
    box.md(level="raid5", drives=3, action="check")  # the count starts again
    assert await host.check() == [] and host.signals == []
    box.md(level="raid5", drives=3)
    assert [e.kind for e in await host.check()] == [EventKind.RECOVERED]


async def test_a_stopped_array_closes_without_a_word(box: Box) -> None:
    box.md()
    host = Host(box)
    await host.check()
    box.md(degraded=1)
    await host.check()
    shutil.rmtree(box.sys / "block/md0")
    assert told(await host.check()) == []
    assert host.closed == []  # looked at once more first
    await host.check()
    assert host.closed == ["RAID md0"]
    assert host.store.list_incidents()[0].state == "resolved"


@pytest.mark.parametrize(
    ("state", "words"),
    [
        ("DEGRADED", "works, but a drive is missing or has errors"),
        ("FAULTED", "does not work (state FAULTED)"),
        ("SUSPENDED", "does not work (state SUSPENDED)"),
        ("UNAVAIL", "does not work (state UNAVAIL)"),
    ],
)
async def test_a_zfs_pool(box: Box, state: str, words: str) -> None:
    box.zfs("tank", "ONLINE")
    host = Host(box)
    await host.check()
    box.zfs("tank", state)
    assert told(await host.check()) == [EventKind.OPENED]
    (signal,) = host.failing()
    assert signal.severity is Severity.CRITICAL and words in signal.message
    assert "Run zpool status tank" in signal.message


async def test_the_event_daemon_names_the_drive(box: Box) -> None:
    box.zfs("tank", "DEGRADED")
    host = Host(box)
    line = "eid=7 class=statechange pool='tank' vdev=sdb1 vdev_state=FAULTED"
    host.journal.lines = [kernel_line(line, unit="evil.service", transport="syslog")]
    await host.check()
    assert "sdb1" not in host.failing()[0].message  # anybody can log these words
    host.journal.lines = [kernel_line(line, unit="zfs-zed.service", transport="syslog")]
    await host.check()
    assert "drive sdb1 is faulted" in host.failing()[0].message
    host.journal.lines = []
    again = Host(box, host.store)
    await again.check()
    assert "drive sdb1 is faulted" in again.failing()[0].message
    box.zfs("tank", "ONLINE")
    await again.check()
    box.zfs("tank", "DEGRADED")
    await again.check()
    assert "sdb1" not in again.failing()[0].message


async def test_a_line_that_journald_knows_no_unit_of_must_be_from_root(box: Box) -> None:
    # The daemon starts a new `logger` for every event, which is often gone too early.
    box.zfs("tank", "DEGRADED")
    host = Host(box)

    async def message(uid: str, identifier: str = "zed") -> str:
        line = kernel_line("class=statechange pool='tank' vdev=sdb1 vdev_state=REMOVED")
        who = {"transport": "syslog", "uid": uid, "identifier": identifier}
        host.journal.lines = [line | who]
        await host.check()
        return host.failing()[0].message

    for uid, identifier in (("1000", "zed"), ("", "zed"), ("0", "backup")):
        assert "sdb1" not in await message(uid, identifier)
    assert "drive sdb1 is removed" in await message("0")


async def test_an_old_line_of_the_event_daemon_names_nothing(box: Box) -> None:
    box.zfs("tank", "DEGRADED")
    host = Host(box)
    line = kernel_line(
        "class=statechange pool='tank' vdev=sdb1 vdev_state=FAULTED", unit="zfs-zed.service"
    )
    line["ts"] = str(int((utcnow() - timedelta(hours=2)).timestamp() * 1e6))
    host.journal.lines = [line]
    await host.check()
    assert "sdb1" not in host.failing()[0].message


async def test_an_exported_pool_closes(box: Box) -> None:
    box.zfs("tank", "DEGRADED")
    host = Host(box)
    await host.check()
    shutil.rmtree(box.proc / "spl/kstat/zfs/tank")
    await host.check()
    await host.check()
    assert host.closed == ["ZFS pool tank"]


async def test_btrfs_with_a_missing_drive_is_named_by_its_mount(box: Box) -> None:
    box.mount("/data", "0:44", "btrfs", "/dev/sdd")
    box.btrfs()
    host = Host(box)
    await host.check()
    box.btrfs(missing=(2,))
    assert told(await host.check()) == [EventKind.OPENED]
    assert host.titles()[0].startswith("Btrfs /data: runs with 1 of 2 drives: /data has no")


async def test_btrfs_without_a_mount_point(box: Box) -> None:
    box.btrfs(missing=(2,), label="backup")
    host = Host(box)
    await host.check()
    assert host.failing()[0].subject == "Btrfs backup"
    box.btrfs(missing=(2,))
    await host.check()
    assert host.failing()[0].subject == f"Btrfs {UUID[:8]}"


async def test_an_old_error_count_is_told_once(box: Box) -> None:
    box.ext4(errors=5, when=1_700_000_000)
    host = Host(box)
    events = await host.check()
    assert told(events) == [EventKind.OPENED]
    (signal,) = host.failing()
    assert signal.severity is Severity.MINOR
    assert signal.subject == "file system of /"
    assert signal.cause_marker == "disk-read-only"
    assert "has 5 old errors, the last on" in signal.message and "Nov 2023" in signal.message
    assert await host.check() == [] and not host.failing()
    again = Host(box, host.store)
    await again.check()
    assert not again.failing()


async def test_new_errors_fallen_counts_and_their_end(box: Box) -> None:
    box.ext4()
    host = Host(box)
    await host.check()
    box.ext4(errors=3)
    assert told(await host.check()) == [EventKind.OPENED]
    assert host.failing()[0].severity is Severity.MAJOR
    assert "3 new errors" in host.titles()[0]
    assert len(host.store.list_incidents()) == 1
    box.ext4(errors=4)
    assert told(await host.check()) == []  # the same incident
    box.ext4(errors=0)  # somebody ran e2fsck
    assert await host.check() == [] and not host.failing()
    # Nobody says "fixed": 24 h without new errors closes it quietly.
    later = utcnow() + timedelta(seconds=EVENT_TTL_S + 60)
    assert [e.notify for e in host.engine.sweep(later)] == [False]
    assert host.store.list_incidents()[0].state == "resolved"
    box.ext4(errors=1)
    assert told(await host.check()) == [EventKind.OPENED]


async def test_a_disk_that_turns_read_only_gives_the_title(box: Box) -> None:
    """ext4 counts an error, then the disk can only be read: one incident, and "Worse" says
    that nothing can be saved, not how many errors there are."""
    box.ext4()
    host = Host(box)
    await host.check()
    box.ext4(errors=3)
    assert told(await host.check()) == [EventKind.OPENED]
    disk = DiskUsage(path="/", total_bytes=9, used_bytes=1, free_bytes=8, percent=11, failed=True)
    now = utcnow()
    found = judge(disk, percent=90, free_gb=100)
    (event,) = host.engine.process(_state_of_disk(disk, found, now))
    assert event.kind is EventKind.ESCALATED and event.notify
    assert event.incident.title.startswith("/: disk / became read-only")


async def test_new_errors_while_the_old_ones_are_open(box: Box) -> None:
    """The message must name the new errors, not the old ones that opened the incident."""
    box.ext4(errors=5, when=1_700_000_000)
    host = Host(box)
    await host.check()
    box.ext4(errors=7)
    (event,) = await host.check()
    assert event.kind is EventKind.ESCALATED and event.notify
    assert event.incident.title.startswith("file system of /: has 2 new errors")


async def test_a_crash_before_saving_sends_no_second_message(box: Box) -> None:
    box.ext4()
    host = Host(box)
    await host.check()
    box.ext4(errors=2)
    assert told(await host.check(saved=False)) == [EventKind.OPENED]  # then kill -9
    again = Host(box, host.store)
    assert told(await again.check()) == []
    assert again.failing()  # sent again, into the same incident
    assert len(host.store.list_incidents()) == 1


def test_single_files_of_a_container_name_no_disk(box: Box) -> None:
    box.ext4("sdb1")
    box.mount("/etc/hosts", "8:17", "ext4", "/dev/sdb1")
    (found,) = volumes.read(box.proc, box.sys, container=True).ext4
    assert found.name == "sdb1"


async def test_new_errors_of_btrfs(box: Box) -> None:
    box.mount("/data", "0:44", "btrfs", "/dev/sdc")
    box.btrfs()
    host = Host(box)
    await host.check()
    box.btrfs(errors=7)
    await host.check()
    (signal,) = host.failing()
    assert signal.subject == "file system of /data" and signal.cause_marker == "drive-lost"
    assert "7 new errors" in signal.message


async def test_the_kernel_lines_of_other_file_systems(box: Box) -> None:
    (box.sys / "fs/xfs").mkdir(parents=True)
    box.mount("/srv", "8:17", "xfs", "/dev/sdb1")
    host = Host(box)
    host.journal.lines = [
        kernel_line("XFS (sdb1): Metadata corruption detected at xfs_x+0x1, block 0x10"),
        kernel_line("XFS (sdb1): Unmount and run xfs_repair"),
        kernel_line("XFS (sdc1): metadata I/O error in xfs_y", transport="syslog"),
        kernel_line("audit: XFS (sdd1): Metadata corruption"),
    ]
    await host.check()
    (signal,) = host.failing()
    assert signal.subject == "file system of /srv"
    assert signal.message.startswith("XFS reports damage: Metadata corruption detected")
    assert signal.severity is Severity.MAJOR and signal.cause_marker == "disk-read-only"


@pytest.mark.parametrize(
    "line",
    [
        "XFS (dm-0): Corruption of in-memory data (0x8) detected at xfs_a.  Shutting down "
        "filesystem.",
        "XFS (sda1): log I/O error -5",
        "XFS (sda1): Metadata CRC error detected at xfs_agf_read_verify+0xd5/0xe0 [xfs], "
        "xfs_agf block 0x1 ",
        "XFS (sda1): Internal error i != 1 at line 209 of file xfs_alloc.c.  Caller xfs_x",
        "XFS (sda1): Corruption detected. Unmount and run xfs_repair",
        "BTRFS critical (device sda1): corrupt leaf: root=2 block=30408704 slot=1, bad key",
        "BTRFS error (device sda1 state EA): parent transid verify failed on logical 30408704 "
        "mirror 1 wanted 7 found 5",
        'XFS (sda1): metadata I/O error in "xfs_imap_to_bp+0x1" at daddr 0x1 len 32 error 5',
        "bcachefs (sda1): read error on extent",
        "F2FS-fs (sda1): inconsistent node block, data corruption",
    ],
)
def test_lines_about_damage(line: str) -> None:
    assert volumes.parse_damage(kernel_line(line))
    assert volumes.is_reported_line(kernel_line(line))
    assert not volumes.is_reported_line(kernel_line(line, transport="journal"))


@pytest.mark.parametrize(
    "line",
    [
        "md/raid1:md0: Disk failure on sdb1, disabling device.",
        "md/raid:md0: Operation continuing on 2 devices.",
        "md/raid10:md127: Disk failure on nvme1n1p2, disabling device.",
        "md/raid:md0: Cannot continue operation (2/3 failed).",
        "md/raid0md3: Disk failure on sdb1 detected, failing array.",
        "md/linearmd_home: Disk failure on sdb1 detected, failing array.",
    ],
)
def test_lines_about_failed_drives_are_left_to_the_detector(line: str) -> None:
    assert volumes.is_reported_line(kernel_line(line))


@pytest.mark.parametrize(
    "line",
    [
        "EXT4-fs error (device sda1): ext4_lookup:1855: inode #2: comm ls: deleted inode "
        "referenced: 12",
        "EXT4-fs error (device dm-0) in ext4_reserve_inode_write:5764: Journal has aborted",
        "BTRFS error (device sdc): bdev /dev/sdd errs: wr 5, rd 0, flush 0, corrupt 0, gen 0",
        "XFS (sda1): Unmount and run xfs_repair",
        "XFS (sda1): First 128 bytes of corrupted metadata buffer:",
        "XFS (sda1): Please unmount the filesystem and rectify the problem(s)",
        "00000000: 58 41 47 46 00 00 00 01 00 00 00 00 00 0f ff ff  XAGF............",
    ],
)
def test_lines_that_go_with_a_reported_error_are_no_second_problem(line: str) -> None:
    assert volumes.is_reported_line(kernel_line(line))
    assert not volumes.is_reported_line(kernel_line(line, transport="journal"))
    assert volumes.parse_damage(kernel_line(line)) is None  # no message of its own


async def test_one_dead_drive_is_one_incident(box: Box) -> None:
    """Two arrays and a Btrfs that used the drive, and the kernel's I/O errors."""
    box.md("md0")
    box.md("md1", device="9:1")
    box.btrfs()
    host = Host(box)
    await host.check()
    journal = JournalDetector(
        JournalSettings(),
        host.journal,  # type: ignore[arg-type]
        host.store,
        storage_reported_elsewhere=True,
    )
    host.journal.lines = [
        kernel_line("md/raid1:md0: Disk failure on sdb1, disabling device."),
        kernel_line("blk_update_request: I/O error, dev sdb, sector 1234"),
    ]
    box.md("md0", degraded=1)
    box.md("md1", degraded=1, device="9:1")
    box.btrfs(missing=(2,), errors=4)
    notified = []
    for signal in await journal.check():
        assert "Disk failure" not in str(signal.details)
        notified += told(host.engine.process(signal))
    notified += told(await host.check())
    assert len(host.store.list_incidents()) == 1
    assert notified.count(EventKind.OPENED) == 1


@pytest.mark.parametrize(
    ("level", "drives", "kinds"),
    [
        # Critical is worse than the lines: one incident, and its title is the array.
        ("raid1", 2, [EventKind.OPENED, EventKind.ESCALATED]),
        # As severe as they are: nobody would hear of the array in their incident.
        ("raid6", 6, [EventKind.OPENED, EventKind.OPENED]),
    ],
)
async def test_an_array_never_hides_behind_the_lines_of_the_kernel(
    box: Box, level: str, drives: int, kinds: list[EventKind]
) -> None:
    box.md(level=level, drives=drives)
    host = Host(box)
    await host.check()
    journal = JournalDetector(
        JournalSettings(),
        host.journal,  # type: ignore[arg-type]
        host.store,
        storage_reported_elsewhere=True,
    )
    host.journal.lines = [kernel_line("blk_update_request: I/O error, dev sdb, sector 1234")]
    events = [e for s in await journal.check() for e in host.engine.process(s)]
    box.md(level=level, drives=drives, degraded=1)
    events += await host.check()
    said = [e for e in events if e.notify]
    assert [e.kind for e in said] == kinds
    assert said[1].incident.title.startswith(f"RAID md0: runs with {drives - 1} of")
    # The other way round the lines say nothing new.
    lines = [e for s in await journal.check() for e in host.engine.process(s)]
    assert told(lines) == []


async def test_a_program_that_says_io_error_is_no_drive(box: Box) -> None:
    store = Store(":memory:")
    fake = FakeJournal()
    journal = JournalDetector(JournalSettings(), fake, store)  # type: ignore[arg-type]
    fake.lines = [kernel_line("I/O error on socket", unit="app.service", transport="journal")]
    (signal,) = [s for s in await journal.check() if s.status is SignalStatus.FAILING]
    assert signal.cause_marker is None


async def test_names_from_outside_are_cleaned(box: Box) -> None:
    box.btrfs(missing=(2,), label="a\x1b[31mb\tc")
    (box.sys / "fs/xfs").mkdir(parents=True)
    host = Host(box)
    host.detector.redact = lambda text: text.replace("hunter" * 4, "[redacted]")
    host.journal.lines = [kernel_line("XFS (sda1): Metadata corruption " + "hunter" * 4)]
    await host.check()
    for signal in host.failing():
        assert signal.subject.isprintable() and signal.message.isprintable()
        assert "hunterhunter" not in str(signal.message) + str(signal.details)


async def test_the_damaged_memory_starts_anew(box: Box) -> None:
    store = Store(":memory:")
    store.set_meta("storage", '{"counters": 3}')
    box.ext4(errors=1)
    host = Host(box, store)
    assert told(await host.check()) == [EventKind.OPENED]


async def test_a_read_that_never_answers(box: Box, monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()
    started: list[int] = []

    def hang(**_: Any) -> volumes.Found:
        started.append(1)
        release.wait(30)
        return volumes.Found()

    monkeypatch.setattr(volumes, "read", hang)
    reader = volumes.Reader(wait_s=0.05)
    try:
        for _ in range(2):
            with pytest.raises(TimeoutError, match="did not answer"):
                await reader.read()
        assert len(started) == 1  # never a second thread while one hangs
    finally:
        release.set()
    for _ in range(100):
        if reader._thread._call is not None and reader._thread._call.done():
            break
        await asyncio.sleep(0.01)
    monkeypatch.setattr(volumes, "read", lambda **_: volumes.Found())
    assert (await reader.read()).empty


def test_the_drives_behind_the_members(tmp_path: Path) -> None:
    disk = tmp_path / "sys/devices/pci0/ata5/host4/block/sdb"
    write(disk / "sdb1" / "partition", "1")
    (tmp_path / "sys/class/block").mkdir(parents=True)
    (tmp_path / "sys/class/block/sdb1").symlink_to(disk / "sdb1")
    assert volumes.drive_names(["sdb1", "../x", "sdz"], tmp_path / "sys") == ["sdb", "ata5", "sdz"]
    gone = volumes.drive_names(["sdc3", "nvme1n1p2", "md0"], tmp_path / "sys")
    assert gone == ["sdc", "nvme1n1", "md0"]


async def test_the_evidence_of_a_drive_incident(box: Box) -> None:
    box.md()
    host = Host(box)
    await host.check()
    box.md(degraded=1, members={"sda2": "in_sync", "sdb2": "faulty"})
    await host.check()
    host.journal.lines = [kernel_line("2026 ata5: SError")]
    collector = Collector(
        parse_config({}),
        host.store,
        journal=host.journal,  # type: ignore[arg-type]
        storage=volumes.Reader(),
    )
    incident = host.store.list_incidents()[0]
    parts = await collector.collect(incident, utcnow())
    text = parts["storage"]
    assert "RAID md0: raid1, state clean, 2 places, 1 missing" in text
    assert "sdb2(faulty)" in text and "ata5: SError" in text
    (about,) = [a["grep"] for a in host.journal.asked if "sdb" in str(a.get("grep"))]
    assert "sdb|" in about or "|sdb)" in about or "(sdb)" in about
    re.compile(about)
    other = await collector._storage(incident, [], utcnow())
    assert other  # the incident is marked as a lost drive


def test_the_largest_computer_is_read_quickly(box: Box) -> None:
    for i in range(volumes.MOST + 5):
        box.md(f"md{i}", members={f"sd{j}": "in_sync" for j in range(8)}, device=f"9:{i}")
    for i in range(volumes.MOST_EXT4 + 5):
        box.ext4(f"dm-{i}")
    for i in range(2000):
        box.mount(f"/m/{i}", f"0:{i + 100}", "tmpfs", "tmpfs")
    found = volumes.read(box.proc, box.sys)
    assert len(found.arrays) == volumes.MOST and len(found.ext4) <= volumes.MOST_EXT4


async def test_a_folder_that_cannot_be_read_is_said(box: Box) -> None:
    host = Host(box)
    monitor = SimpleNamespace(
        config=SimpleNamespace(detectors=SimpleNamespace(storage=StorageSettings())),
        detectors=[host.detector],
        selfwatch=SimpleNamespace(failing=lambda check: False),
    )
    await host.check()
    said = coverage._storage(monitor)  # type: ignore[arg-type]
    assert said["state"] == "missing" and "no RAID" in said["reason"]
    write(box.proc / "spl/kstat/zfs", "")  # a file, no folder: it cannot be listed
    await host.check()
    said = coverage._storage(monitor)  # type: ignore[arg-type]
    assert said["state"] == "no_access" and "/proc/spl/kstat/zfs" in said["reason"]
