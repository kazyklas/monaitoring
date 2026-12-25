"""Which disks are watched, under which names, and when one is a problem (issues #86, #49)."""

from __future__ import annotations

import asyncio
import os
import threading
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from monaitoring import coverage
from monaitoring.app import READ_ONLY_DISKS, Monitor
from monaitoring.config import Config, NotifyRules, ResourcesDetector, ServerConfig
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.resources import ResourcesDetector as Check
from monaitoring.disks import (
    LIST_GOOD_FOR_S,
    DiskList,
    DiskReader,
    DiskUsage,
    Stat,
    combine,
    judge,
    merge_overlay,
    removable,
)
from monaitoring.diskusage import Walk, describe_walk
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.host import VitalsReader
from monaitoring.models import IncidentState, Severity, Signal, SignalStatus, utcnow
from monaitoring.mounts import (
    MOST,
    NETWORK_DRIVE,
    REMOVABLE_DRIVE,
    Disks,
    Entry,
    Part,
    fstab_points,
    list_disks,
    parse_mounts,
)
from monaitoring.store import Store

GIB = 2**30


def table(*lines: str) -> str:
    """`point device kind source [root [options [options of the file system]]]`"""
    out = []
    for number, line in enumerate(lines, 30):
        point, device, kind, source, *rest = line.split()
        root, options, file_system = (rest + ["/", "rw", "rw"][len(rest) :])[:3]
        out.append(
            f"{number} 1 {device} {root} {point} {options},relatime shared:1 - "
            f"{kind} {source} {file_system}"
        )
    return "\n".join(out) + "\n"


def disks(text: str, own: str | None = None, **kwargs: Any) -> Disks:
    kwargs.setdefault("state_dir", "/var/lib/monaitoring")
    mine = parse_mounts(text if own is None else own)
    return list_disks(mine, parse_mounts(text), **kwargs)


def names(found: Disks) -> list[str]:
    return [e.name for e in found.entries]


ONE_EXT4 = table(
    "/proc 0:20 proc proc",
    "/sys 0:21 sysfs sysfs",
    "/dev 0:5 devtmpfs udev",
    "/ 8:2 ext4 /dev/sda2",
    "/run 0:22 tmpfs tmpfs",
    "/tmp 0:23 tmpfs tmpfs",
)


def test_one_disk_is_listed_once_and_holds_the_state_folder() -> None:
    [entry] = disks(ONE_EXT4).entries
    assert entry.name == "/" and entry.parts[0].state


def test_a_hardened_service_sees_the_disks_of_the_computer() -> None:
    host = table(
        "/ 8:2 ext4 /dev/sda2",
        "/srv/photos 8:17 ext4 /dev/sdb1",
        "/home 8:33 ext4 /dev/sdc1",
    )
    # ProtectSystem=strict: everything "ro", the state folder looks like a mount; ProtectHome=yes.
    own = table(
        "/ 8:2 ext4 /dev/sda2 / ro",
        "/srv/photos 8:17 ext4 /dev/sdb1 / ro",
        "/home 8:33 ext4 /dev/sdc1 / ro",
        "/var/lib/monaitoring 8:2 ext4 /dev/sda2 /var/lib/monaitoring rw",
        "/home 0:40 tmpfs tmpfs / ro",
    )
    found = disks(host, own)
    assert names(found) == ["/", "/srv/photos"] and found.hidden == ["/home"]
    assert not any(p.read_only or p.failed for e in found.entries for p in e.parts)


def test_a_hidden_mount_is_asked_at_another_place_of_the_disk() -> None:
    host = table("/ 8:2 ext4 /dev/sda2", "/srv 8:17 ext4 /dev/sdb1", "/mnt 8:17 ext4 /dev/sdb1")
    own = table("/ 8:2 ext4 /dev/sda2", "/srv 0:40 tmpfs tmpfs", "/mnt 8:17 ext4 /dev/sdb1")
    [_, entry] = disks(host, own).entries
    assert (entry.name, entry.path) == ("/srv", "/mnt")


def test_debian_with_lvm_a_separate_var_and_boot() -> None:
    text = table(
        "/ 253:0 ext4 /dev/mapper/vg-root",
        "/boot 8:1 ext4 /dev/sda1",
        "/var 253:1 ext4 /dev/mapper/vg-var",
        "/var/lib/lxc 253:1 ext4 /dev/mapper/vg-var /lxc",
    )
    found = disks(text)
    assert names(found) == ["/", "/boot", "/var"]
    assert [e.name for e in found.entries if e.parts[0].state] == ["/var"]


def test_fedora_btrfs_subvolumes_are_one_disk() -> None:
    text = table(
        "/ 0:31 btrfs /dev/nvme0n1p3 /root",
        "/home 0:31 btrfs /dev/nvme0n1p3 /home",
        "/boot 259:2 ext4 /dev/nvme0n1p2",
        "/boot/efi 259:1 vfat /dev/nvme0n1p1",
    )
    assert names(disks(text)) == ["/", "/boot", "/boot/efi"]


ZFS = table(
    "/ 0:30 zfs rpool/ROOT/pve-1",
    "/rpool 0:40 zfs rpool",
    "/rpool/data 0:41 zfs rpool/data",
    "/tank 0:42 zfs tank",
    "/tank/media 0:43 zfs tank/media",
)


def stat(used: int, free: int) -> Stat:
    return Stat((used + free) * GIB, used * GIB, free * GIB, None)


def test_zfs_one_disk_for_each_pool_and_one_for_a_quota() -> None:
    found = disks(ZFS)
    assert names(found) == ["/", "/tank"]
    assert [p.path for p in found.entries[0].parts] == ["/", "/rpool", "/rpool/data"]
    rpool, tank = found.entries
    [whole] = combine(
        rpool, {"/": stat(10, 100), "/rpool": stat(1, 100), "/rpool/data": stat(5, 99)}
    )
    assert (whole.used_bytes, whole.free_bytes) == (16 * GIB, 100 * GIB)
    assert whole.total_bytes == 116 * GIB
    out = combine(tank, {"/tank": stat(400, 500), "/tank/media": stat(95, 5)})
    assert [(d.path, d.used_bytes // GIB, d.free_bytes // GIB) for d in out] == [
        ("/tank", 495, 500),
        ("/tank/media", 95, 5),
    ]


@pytest.mark.parametrize(("free", "count"), [(95, 1), (94, 2)])
def test_a_dataset_has_a_quota_below_95_percent_of_the_free_space(free: int, count: int) -> None:
    entry = disks(ZFS).entries[1]
    assert len(combine(entry, {"/tank": stat(1, 100), "/tank/media": stat(1, free)})) == count


def test_snaps_containers_and_a_volume_on_its_own_disk() -> None:
    text = table(
        "/ 8:2 ext4 /dev/sda2",
        "/snap/core/1 7:0 squashfs /dev/loop0",
        "/snap/tool/2 7:1 ext4 /dev/loop1",
        "/media/image 7:2 ext4 /dev/loop2",
        "/var/lib/docker/overlay2/a/merged 0:50 overlay overlay",
        "/var/lib/docker 8:17 xfs /dev/sdb1",
        "/var/lib/docker/volumes/x/_data 8:33 ext4 /dev/sdc1",
        "/var/lib/kubelet/pods/y/volumes/z 8:49 ext4 /dev/sdd1",
        "/run/user/1000/doc 0:51 fuse.portal portal",
        "/mnt/nas 0:52 nfs4 nas:/data",
        "/mnt/remote 0:53 fuse.sshfs host:",
    )
    # The disk mounted at /var/lib/docker itself is one: only what is below it is not.
    assert names(disks(text)) == ["/", "/var/lib/docker"]


PI = table(
    "/ 179:2 ext4 /dev/mmcblk0p2",
    "/boot/firmware 179:1 vfat /dev/mmcblk0p1",
    "/srv/films 8:1 ext4 /dev/sda1",
    "/media/pi/STICK 8:17 vfat /dev/sdb1",
)


def test_a_usb_disk_in_fstab_is_watched_and_a_stick_is_not() -> None:
    fstab = fstab_points(
        "# comment\nUUID=a /srv/films ext4 defaults 0 2\nUUID=b none swap sw 0 0\n"
    )
    found = disks(PI, fstab=fstab, removable=lambda m: m.device.startswith("8:"))
    assert names(found) == ["/", "/boot/firmware", "/srv/films"]
    assert list(found.left_out) == ["/media/pi/STICK"]


def test_an_automount_is_left_alone() -> None:
    text = table("/ 8:2 ext4 /dev/sda2", "/efi 0:45 autofs systemd-1", "/efi 8:1 vfat /dev/sda1")
    assert names(disks(text)) == ["/"]


def test_nixos_with_a_tmpfs_as_root() -> None:
    text = table(
        "/ 0:25 tmpfs none",
        "/persist 8:2 ext4 /dev/sda2",
        "/nix 8:2 ext4 /dev/sda2 /nix",
        "/nix/store 8:2 ext4 /dev/sda2 /nix/store ro",
        "/boot 8:1 vfat /dev/sda1",
    )
    found = disks(text, state_dir="/persist/monaitoring")
    assert names(found) == ["/", "/persist", "/boot"]
    assert found.entries[1].parts[0].state
    assert not found.entries[1].parts[0].read_only


def test_a_network_drive_with_the_state_folder_is_watched() -> None:
    text = table("/ 8:2 ext4 /dev/sda2", "/mnt/nas 0:52 nfs4 nas:/data")
    assert names(disks(text, state_dir="/mnt/nas/state")) == ["/", "/mnt/nas"]


def test_a_bind_of_a_part_never_names_a_disk_that_is_mounted_whole() -> None:
    text = table("/ 8:2 ext4 /dev/sda2", "/a 8:17 ext4 /dev/sdb1 /sub", "/mnt/whole 8:17 ext4 x")
    assert names(disks(text)) == ["/", "/mnt/whole"]


def test_ignored_and_more_than_64() -> None:
    lines = ["/ 8:2 ext4 a"] + [f"/mnt/d{n} 9:{n} ext4 b" for n in range(80)]
    found = disks(table(*lines), ignore=["/mnt/d1*"], state_dir="/x")
    assert names(found)[:3] == ["/", "/mnt/d0", "/mnt/d2"]
    assert len(found.entries) == MOST == 64
    assert found.left_out["/mnt/d79"] == "only 64 disks are watched"
    late = disks(table(*lines), state_dir="/mnt/d79/state")
    assert len(late.entries) == MOST and names(late)[-1] == "/mnt/d79"


def test_names_from_outside_have_no_control_characters() -> None:
    text = table("/ 8:2 ext4 a", "/mnt/a\\012b\\040c 8:17 ext4 b")
    assert names(disks(text)) == ["/", "/mnt/a?b c"]


def test_a_list_names_a_disk_once_after_its_first_path() -> None:
    text = table("/ 8:2 ext4 a", "/srv 8:17 ext4 b", "/mnt/data 8:33 ext4 c")
    real = {p: p for p in ("/srv/a", "/srv/b", "/var/lib/monaitoring")}
    found = disks(text, disks=["/srv/a", "/srv/b"], real=real)
    # And the disk of the state folder, under its own name.
    assert names(found) == ["/srv/a", "/"]
    assert found.entries[1].parts[0].state


HOME = table(
    "/ 8:2 ext4 a",
    "/srv 8:17 ext4 b",
    "/mnt/nas 0:52 nfs4 nas:/data",
    "/mnt/films 0:53 cifs //nas/films",
    "/media/me/STICK 8:33 vfat c",
    "/run/user/1000/doc 0:54 fuse.sshfs x",
)


def test_auto_and_more_paths_in_one_list() -> None:
    stick = {"removable": lambda m: m.device == "8:33"}
    alone = disks(HOME, **stick)
    assert names(alone) == ["/", "/srv"]
    assert alone.left_out == {
        "/mnt/nas": NETWORK_DRIVE,
        "/mnt/films": NETWORK_DRIVE,
        "/media/me/STICK": REMOVABLE_DRIVE,
    }
    real = {p: p for p in ("/mnt/nas", "/media/me/STICK", "/srv/photos")}
    more = disks(HOME, disks=["auto", *real], real=real, **stick)
    # /srv/photos is on a disk that "auto" has already, under its own name.
    assert names(more) == ["/", "/srv", "/mnt/nas", "/media/me/STICK"]
    assert more.left_out == {"/mnt/films": NETWORK_DRIVE}
    assert more.entries[0].parts[0].state
    # What somebody does not want is not named as left out.
    assert disks(HOME, ignore=["/mnt/*", "/media/*"], **stick).left_out == {}
    assert names(disks(HOME, disks=["auto", "/gone"], **stick)) == ["/", "/srv", "/gone"]
    assert disks(HOME, disks=["auto"], **stick) == alone


def test_an_image_based_system_does_not_name_its_disk_etc() -> None:
    text = table(
        "/ 0:33 overlay composefs / ro ro",
        "/etc 0:31 btrfs /dev/vda3 /root/ostree/deploy/x/etc",
        "/sysroot 0:31 btrfs /dev/vda3 /root ro",
        "/var 0:31 btrfs /dev/vda3 /root/ostree/deploy/var",
        "/var/home 0:31 btrfs /dev/vda3 /home",
    )
    found = disks(text)
    assert names(found) == ["/", "/var"]
    assert found.entries[0].parts[0].read_only  # so it is never "full"


def test_a_path_of_the_list_that_is_not_there_is_not_hidden_in_another() -> None:
    text = table("/ 8:2 ext4 a")
    found = disks(text, disks=["/", "/gone"], real={"/": "/"})
    assert names(found) == ["/", "/gone"]


def test_a_link_in_the_list_shows_the_disk_it_leads_to() -> None:
    text = table("/ 8:2 ext4 a", "/mnt/big 8:17 ext4 b")
    real = {"/": "/", "/srv/photos": "/mnt/big/photos"}
    assert names(disks(text, disks=["/", "/srv/photos"], real=real)) == ["/", "/srv/photos"]


# -- in a container ------------------------------------------------------------------------

CONTAINER = [
    "/ 0:50 overlay overlay",
    "/proc 0:51 proc proc",
    "/data 8:2 ext4 /dev/sda2 /var/lib/docker/volumes/m/_data",
    "/config 8:2 ext4 /dev/sda2 /opt/m/config ro",
    "/var/log 8:2 ext4 /dev/sda2 /var/log ro",
    "/etc/hosts 8:2 ext4 /dev/sda2 /var/lib/docker/containers/a/hosts",
    "/etc/hostname 8:2 ext4 /dev/sda2 /var/lib/docker/containers/a/hostname",
    "/run/dbus 0:22 tmpfs tmpfs /dbus ro",
]


def inside(*more: str) -> Disks:
    return disks(table(*CONTAINER, *more), container=True, state_dir="/data")


def test_our_container_without_mounts() -> None:
    assert names(inside()) == ["/", "/data"]  # one disk once the numbers are read: below


def test_our_container_with_a_folder_of_the_computer() -> None:
    assert names(inside("/mnt/data 8:17 ext4 /dev/sdb1 / ro")) == ["/", "/data", "/mnt/data"]


def test_our_container_that_sees_the_computer() -> None:
    found = inside(
        "/host 8:2 ext4 /dev/sda2 / ro",
        "/host/mnt/data 8:17 ext4 /dev/sdb1 / ro",
        "/host/proc 0:20 proc proc",
        "/host/run/media/x 8:33 vfat /dev/sdc1",
    )
    assert names(found) == ["/", "/mnt/data"]
    assert [e.path for e in found.entries] == ["/host", "/host/mnt/data"]
    assert found.entries[0].parts[0].state


def test_our_container_with_one_disk_below_host() -> None:
    found = inside("/host/mnt/data 8:17 ext4 /dev/sdb1 / ro")
    assert names(found) == ["/", "/data", "/mnt/data"]


def usage(path: str, total: int = 100, free: int = 50, **more: Any) -> DiskUsage:
    used = total - free
    return DiskUsage(
        path=path,
        total_bytes=total * GIB,
        used_bytes=used * GIB,
        free_bytes=free * GIB,
        percent=round(100 * used / total, 1),
        **more,
    )


def test_the_overlay_and_a_volume_of_the_same_disk_are_one() -> None:
    top, other = usage("/"), usage("/data", state=True)
    [one] = merge_overlay([top, other])
    assert one.path == "/" and one.state
    assert len(merge_overlay([usage("/"), usage("/mnt", free=49)])) == 2


async def test_a_container_shows_one_disk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    computer = fake_computer(tmp_path, table(*CONTAINER))
    listed = DiskList("auto", [], "/data", container=True, **computer)
    fake_statvfs(monkeypatch, {"/": 50, "/data": 50, "/config": 50, "/var/log": 50})
    reading = await DiskReader(listed).read()
    assert [(d.path, d.state) for d in reading.disks] == [("/", True)]
    assert reading.watched == ["/"] and listed.container_only


# -- when it is a problem ------------------------------------------------------------------


def found_on(disk: DiskUsage, free_gb: float = 100, **more: Any) -> list[tuple[str, Severity]]:
    return [(f.text, f.severity) for f in judge(disk, percent=90, free_gb=free_gb, **more)]


def test_full_means_over_the_share_and_little_left() -> None:
    assert found_on(usage("/", 100, 10)) == []  # 90 % is not over 90 %
    assert found_on(usage("/", 100, 9)) == [("is 91% full", Severity.MAJOR)]
    assert found_on(usage("/", 4000, 100)) == []  # 97.5 %, but 100 GiB free
    assert found_on(usage("/", 4000, 99)) == [("is 98% full", Severity.MAJOR)]  # 10 GiB or more
    assert found_on(usage("/", 4000, 9)) == [("is 100% full", Severity.CRITICAL)]
    assert found_on(usage("/", 100, 3)) == [("is 97% full", Severity.MAJOR)]
    assert found_on(usage("/", 100, 2)) == [("is 98% full", Severity.CRITICAL)]
    assert found_on(usage("/", 4000, 200), free_gb=0) == [("is 95% full", Severity.MAJOR)]
    assert found_on(usage("/", 100, 19), margin=10) == [("is 81% full", Severity.MAJOR)]


@pytest.mark.parametrize("path", ["/boot", "/boot/efi", "/efi"])
def test_a_full_boot_partition_is_minor(path: str) -> None:
    [(text, severity)] = found_on(usage(path, 1, 0))
    assert severity is Severity.MINOR and "next update of the system may fail" in text


def test_file_entries() -> None:
    assert found_on(usage("/", inodes_percent=90)) == []
    assert found_on(usage("/", inodes_percent=91)) == [
        ("has room, but 91% of its file entries (inodes) are in use", Severity.MAJOR)
    ]
    both = found_on(usage("/", 100, 1, inodes_percent=95))
    assert both[1][0] == "has 95% of its file entries (inodes) in use"


def test_read_only_on_purpose_is_never_full_and_after_an_error_critical() -> None:
    assert found_on(usage("/", 100, 0, read_only=True, inodes_percent=100)) == []
    broken = found_on(usage("/", 100, 0, read_only=True, failed=True))
    assert broken[0][1] is Severity.CRITICAL and "became read-only" in broken[0][0]


@pytest.mark.parametrize(
    ("mount", "file_system", "read_only", "failed"),
    [
        ("rw", "rw", False, False),
        ("ro", "rw", False, False),  # a view that is "ro", such as in a hardened service
        ("ro", "ro", True, False),  # mount -o ro
        ("rw", "ro,errors=remount-ro", True, True),
        ("rw", "rw,emergency_ro", True, True),
        ("ro", "rw,shutdown", True, True),
    ],
)
def test_who_made_it_read_only(mount: str, file_system: str, read_only: bool, failed: bool) -> None:
    [entry] = disks(table(f"/ 8:2 ext4 a / {mount} {file_system}")).entries
    assert (entry.parts[0].read_only, entry.parts[0].failed) == (read_only, failed)


async def test_a_container_remembers_that_a_disk_could_be_written(tmp_path: Path) -> None:
    line = "/host 8:2 ext4 a / ro"
    computer = fake_computer(tmp_path, table(f"{line} rw"))
    clock = [0.0]
    kept: list[set[str]] = []
    listed = DiskList(
        "auto", [], "/x", container=True, remember=kept.append, clock=lambda: clock[0], **computer
    )
    assert not listed.current().entries[0].parts[0].failed
    (computer["proc"] / "self/mountinfo").write_text(table(f"{line} ro"))
    clock[0] += LIST_GOOD_FOR_S
    assert listed.current().entries[0].parts[0].failed and kept == [{"/"}]
    # After a restart it is still known, else "recovered" would be said.
    again = DiskList("auto", [], "/x", container=True, failed=kept[-1], **computer)
    assert again.current().entries[0].parts[0].failed
    new = DiskList("auto", [], "/x", container=True, **computer)
    assert not new.current().entries[0].parts[0].failed


def test_removable_and_usb_drives(tmp_path: Path) -> None:
    sys = tmp_path / "sys"
    devices = sys / "devices"

    def drive(path: str, gone: str = "0", number: str = "", name: str = "") -> Path:
        disk = devices / path
        (disk / "part").mkdir(parents=True)
        (disk / "removable").write_text(gone)
        (disk / "part/partition").write_text("1")
        for link, where in ((number, "dev/block"), (name, "class/block")):
            if link:
                (sys / where).mkdir(parents=True, exist_ok=True)
                (sys / where / link).symlink_to(disk / "part")
        return disk

    drive("pci0/ata1/sda", number="8:1")
    drive("pci0/usb1/sdb", number="8:17")
    stick = drive("pci0/mmc0/mmcblk1", "1", number="179:1", name="mmcblk1p1")
    luks = devices / "virtual/dm-0"
    (luks / "slaves").mkdir(parents=True)
    (luks / "slaves/sdb1").symlink_to(devices / "pci0/usb1/sdb/part")
    (sys / "dev/block/253:0").symlink_to(luks)
    assert stick.exists()

    def mount(number: str, source: str = "x") -> Any:
        [found] = parse_mounts(table(f"/m {number} ext4 {source}"))
        return found

    assert not removable(mount("8:1"), sys)
    assert removable(mount("8:17"), sys)
    assert removable(mount("179:1"), sys)
    assert removable(mount("253:0"), sys)
    assert removable(mount("0:31", "/dev/mmcblk1p1"), sys)  # btrfs has no number of a drive
    assert not removable(mount("0:31", "nas:/x"), sys)


# -- the living list -----------------------------------------------------------------------


def fake_computer(tmp_path: Path, text: str) -> dict[str, Path]:
    proc = tmp_path / "proc"
    for who in ("self", "1"):
        (proc / who).mkdir(parents=True, exist_ok=True)
        (proc / who / "mountinfo").write_text(text)
    return {"proc": proc, "sys": tmp_path / "sys", "root": tmp_path}


def fake_statvfs(monkeypatch: pytest.MonkeyPatch, free: dict[str, int]) -> None:
    """Free blocks (of 1000 GiB) by path; a path that is not there has 500."""

    def statvfs(path: str) -> SimpleNamespace:
        left = free.get(path, 500)
        return SimpleNamespace(
            f_blocks=1000, f_frsize=GIB, f_bavail=left, f_bfree=left, f_files=100, f_ffree=50
        )

    monkeypatch.setattr(os, "statvfs", statvfs)


class Computer:
    """The resources check over a made-up computer, with a real engine and store."""

    def __init__(
        self, tmp_path: Path, text: str, store: Store | None = None, state: str = "/var/lib/m"
    ) -> None:
        self.paths = fake_computer(tmp_path, text)
        self.clock = 0.0
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        listed = DiskList("auto", [], state, clock=lambda: self.clock, **self.paths)
        self.reader = DiskReader(listed, clock=lambda: self.clock)
        self.events: list[Event] = []
        self.check = Check(
            ResourcesDetector(oom=False, disk_for_s=0),
            [],
            reader=VitalsReader(disks=self.reader),
            store=self.store,
            state_dir=state,
            close=self.close,
        )

    def close(self, *what: Any) -> None:
        self.events += self.engine.close_without_recovery(*what, utcnow())

    def mount(self, text: str) -> None:
        for who in ("self", "1"):
            (self.paths["proc"] / who / "mountinfo").write_text(text)
        self.clock += LIST_GOOD_FOR_S

    async def round(self) -> list[Signal]:
        signals = [s for s in await self.check.check() if s.source == "disk"]
        for signal in signals:
            self.events += self.engine.process(signal)
        return signals

    def open(self) -> list[str]:
        return [subject for _, _, subject in self.store.active_failing_keys("disk:")]


TWO = table("/ 8:2 ext4 a", "/srv 8:17 ext4 b")
ONLY = table("/ 8:2 ext4 a")


async def test_a_disk_appears_and_goes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_statvfs(monkeypatch, {"/srv": 50})
    computer = Computer(tmp_path, ONLY)
    assert [s.subject for s in await computer.round()] == ["/"]
    computer.mount(TWO)  # without a restart
    by_subject = {s.subject: s for s in await computer.round()}
    assert by_subject["/srv"].message == "disk /srv is 95% full"
    assert computer.open() == ["/srv"]
    computer.mount(ONLY)
    assert [s.subject for s in await computer.round()] == ["/"]
    assert computer.open() == []
    [incident] = computer.store.list_incidents()
    assert incident.state is IncidentState.RESOLVED
    [*_, last] = computer.store.signals_for(incident.id)
    assert last.message == "disk /srv is not watched any more"
    computer.mount(TWO)  # and alerts again at once
    await computer.round()
    assert computer.open() == ["/srv"]
    computer.engine.sweep(utcnow() + timedelta(hours=1))
    # A drive that was taken out has not "recovered".
    assert [e.kind for e in computer.events if e.notify] == [EventKind.OPENED] * 2


async def test_a_second_full_disk_is_an_alert_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    free = {"/srv": 50}
    fake_statvfs(monkeypatch, free)
    computer = Computer(tmp_path, TWO)
    await computer.round()
    free["/"] = 5  # minutes later, while the first one is still full
    await computer.round()
    told = [e.incident.title for e in computer.events if e.notify]
    assert told == ["/srv: disk /srv is 95% full", "/: disk / is 100% full"]
    assert len(computer.store.list_incidents()) == 2


async def test_disks_that_fail_in_one_moment_are_one_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {})
    good = ["/ 8:2 ext4 a", "/a 8:17 ext4 b", "/b 8:33 ext4 c", "/c 8:49 ext4 d"]
    computer = Computer(tmp_path, table(*good))
    await computer.round()
    computer.mount(table(good[0], f"{good[1]} / rw ro", f"{good[2]} / rw ro", good[3]))
    await computer.round()
    [incident] = computer.store.list_incidents()
    assert incident.affected == ["/a", "/b"]
    # The next one, an hour later, is news.
    earlier = utcnow() - timedelta(hours=1)
    computer.store._conn.execute("UPDATE incidents SET opened_at=?", (earlier.isoformat(),))
    computer.mount(table(good[0], *(f"{line} / rw ro" for line in good[1:])))
    await computer.round()
    assert [i.affected for i in computer.store.list_incidents()] == [["/c"], ["/a", "/b"]]


async def test_the_state_disk_says_that_the_data_is_there(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {"/": 50})
    [signal] = await Computer(tmp_path, ONLY).round()
    assert signal.details["note"] == "monaitoring keeps its data here"
    assert signal.cause_marker == "disk-full"


async def test_the_mute_and_the_open_problem_of_the_old_name_move(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {"/": 50})
    store = Store(":memory:")
    # An older version had listed the state folder as a disk.
    Engine(store, NotifyRules()).process(
        Signal(source="disk", subject="/var/lib/m", status=SignalStatus.FAILING, message="full")
    )
    until = utcnow() + timedelta(days=1)
    store.set_mute("disk:/var/lib/m", until, "somebody")
    computer = Computer(tmp_path, ONLY, store)  # after a restart
    await computer.round()
    assert list(store.muted_keys(utcnow())) == ["disk:/"]
    assert computer.open() == ["/"]
    [new] = [i for i in store.list_incidents() if "disk /" in i.title and i.muted]
    assert new.title.startswith("/:")
    store.clear_mute("disk:/")
    await computer.round()
    assert store.muted_keys(utcnow()) == {}  # the old one does not come back


async def test_a_mute_of_the_new_name_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {})
    store = Store(":memory:")
    short, long = utcnow() + timedelta(hours=1), utcnow() + timedelta(days=9)
    store.set_mute("disk:/var/lib/m", long)
    store.set_mute("disk:/", short)
    await Computer(tmp_path, ONLY, store).round()
    assert store.muted_keys(utcnow()) == {"disk:/": short}


async def test_a_disk_that_hangs_is_forgotten_only_after_its_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release = threading.Event()
    calls: list[str] = []
    fake_statvfs(monkeypatch, {})
    healthy = os.statvfs

    def statvfs(path: str) -> Any:
        calls.append(path)
        if path == "/srv":
            release.wait(30)
        return healthy(path)

    monkeypatch.setattr(os, "statvfs", statvfs)
    computer = Computer(tmp_path, TWO)
    await computer.reader.read(wait_s=0.05)
    computer.mount(ONLY)
    reading = await computer.reader.read(wait_s=0.05)
    assert [d.path for d in reading.disks] == ["/"] and reading.problems == []
    computer.mount(TWO)  # back while the call still runs: no second thread for it
    await computer.reader.read(wait_s=0.05)
    assert calls.count("/srv") == 1
    computer.mount(ONLY)
    release.set()
    calls_of = computer.reader._disks["/srv"].call
    if calls_of is not None:
        await asyncio.wait_for(calls_of, 10)
    await computer.reader.read(wait_s=1)
    assert list(computer.reader._disks) == ["/"]


async def test_without_a_table_nothing_is_called_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {"/srv": 50})
    computer = Computer(tmp_path, TWO)
    await computer.round()
    computer.mount("")
    said = await computer.round()
    assert all(s.status is SignalStatus.OK for s in said)
    assert computer.open() == ["/srv"]


async def test_the_state_folder_is_no_disk_of_its_own(tmp_path: Path) -> None:
    async with httpx.AsyncClient() as client:
        config = Config(server=ServerConfig(state_dir=tmp_path))
        monitor = Monitor(config, Store(":memory:"), client)
        v = await monitor.vitals_reader.read()
    assert str(tmp_path) not in [d.path for d in v.disks]
    assert [d.path for d in v.disks].count("/") == 1


async def test_settings_name_what_is_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_statvfs(monkeypatch, {})
    text = table("/ 8:2 ext4 a", "/mnt/nas 0:52 nfs4 nas:/data", "/mnt/films 0:53 cifs //nas/f")
    async with httpx.AsyncClient() as client:
        config = Config(server=ServerConfig(state_dir=tmp_path))
        monitor = Monitor(config, Store(":memory:"), client)
        [check] = [d for d in monitor.detectors if isinstance(d, Check)]
        for ignore, said in (([], True), (["/mnt/*"], False)):
            listed = DiskList("auto", ignore, "/var/lib/m", **fake_computer(tmp_path, text))
            check.reader = VitalsReader(disks=DiskReader(listed))
            await check.check()
            found = coverage._disks(monitor)
            assert (found["state"], found["detail"]) == ("watching", "/")
            assert ("/mnt/nas, /mnt/films" in found["reason"]) is said
            assert ('disks: [auto, "/mnt/nas"]' in found["fix"]) is said
        # Names are for the settings page, not for the API that everybody may read.
        assert "nas" not in (await check.reader.read()).model_dump_json()


@pytest.mark.parametrize("damaged", ["", "{", "5", "null", '{"a": 1}', "[[1], 2]"])
async def test_a_damaged_list_of_read_only_disks(tmp_path: Path, damaged: str) -> None:
    store = Store(":memory:")
    store.set_meta(READ_ONLY_DISKS, damaged)
    async with httpx.AsyncClient() as client:
        Monitor(Config(server=ServerConfig(state_dir=tmp_path)), store, client)


def test_the_parts_of_an_entry_are_what_is_asked() -> None:
    entry = Entry((Part("/", "/host"),))
    assert (entry.name, entry.path) == ("/", "/host")


@pytest.mark.parametrize(
    ("pattern", "line", "text"),
    [
        ("read-only file system", "write failed: Read-only file system", "/ 8:2 ext4 a / rw ro"),
        ("no space left on device", "write failed: No space left on device", "/ 8:2 ext4 a"),
    ],
)
async def test_a_service_that_logs_it_joins_the_incident_of_the_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, line: str, text: str
) -> None:
    fake_statvfs(monkeypatch, {"/": 50})
    computer = Computer(tmp_path, table(text))
    await computer.round()
    now = utcnow()

    class Log:
        available = True

        async def entries(self, **query: Any) -> list[dict[str, str]]:
            ts = str(int((now - timedelta(seconds=1)).timestamp() * 1_000_000))
            said = {"unit": "nginx.service", "identifier": "nginx", "transport": "stdout"}
            return [said | {"container": "", "message": line, "ts": ts}]

    cfg = JournalSettings(patterns=[pattern])
    journal = JournalDetector(cfg, Log(), computer.store)  # type: ignore[arg-type]
    for signal in await journal.check():
        computer.engine.process(signal)
    [incident] = computer.store.list_incidents()
    assert len(computer.store.subjects_of(incident.id)) == 2
    assert incident.title.startswith("/:")


def test_a_mount_that_only_the_service_has_is_read_where_it_is() -> None:
    host = table("/ 8:2 ext4 a", "/hid 8:33 ext4 c")
    own = table(
        "/ 8:2 ext4 a", "/data 8:17 ext4 b", "/scratch 0:60 tmpfs t", "/hid 0:61 tmpfs t / ro"
    )
    real = {p: p for p in ("/", "/data", "/scratch", "/hid")}
    found = disks(host, own, disks=["/", "/data", "/scratch", "/hid"], real=real)
    assert names(found) == ["/", "/data", "/scratch"] and found.hidden == ["/hid"]


async def test_two_readers_at_once_see_the_same_list(tmp_path: Path) -> None:
    (tmp_path / "data").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "data")
    computer = fake_computer(tmp_path, table("/ 8:2 ext4 a"))
    listed = DiskList(["/", str(tmp_path / "link")], [], str(tmp_path), **computer)
    listed.current()  # somebody asks before the links were looked at
    one, two = await asyncio.gather(listed.get(), listed.get())
    assert names(one) == names(two) == ["/"]


def test_a_walk_of_a_disk_below_host_never_shows_that() -> None:
    state = Walk("/host/srv", strip="/host", done=True, used=GIB, total=GIB)
    state.sizes = {("films",): GIB}
    state.elsewhere = ["/host/srv/other"]
    text = "\n".join(describe_walk(state, []))
    assert "/host" not in text and "disk /srv:" in text and "/srv/films" in text
    assert "/srv/other" in text
