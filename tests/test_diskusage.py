"""What takes the space on a disk (issue #69)."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from monaitoring.containers import ContainerClient
from monaitoring.diskusage import (
    TURN,
    DiskWalker,
    Walk,
    describe_df,
    describe_walk,
    disk_root,
    holds_containers,
    walk_folders,
)

GIB = 2**30
MIB = 2**20


def fill(path: Path, size: int) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    return path


def walked(path: Path, seconds: float = 30) -> Walk:
    state = Walk(str(path), deadline=time.monotonic() + seconds)
    walk_folders(state)
    return state


def test_folders_two_levels_with_what_is_in_them(tmp_path: Path) -> None:
    fill(tmp_path / "var/lib/deep/er/big", 3 * MIB)
    fill(tmp_path / "var/log/small", MIB)
    state = walked(tmp_path)
    assert state.done and not state.stopped
    assert state.sizes[("var",)] >= 4 * MIB
    assert state.sizes[("var", "lib")] >= 3 * MIB
    assert all(len(key) <= 2 for key in state.sizes)
    state.used = 0  # a folder of a big disk: not what this is about
    lines = describe_walk(state, ["system log: 1G"])
    assert lines[1] == "system log: 1G"
    assert f"  {tmp_path}/var: " in lines[3]


def test_links_twice_named_and_sparse_files(tmp_path: Path) -> None:
    disk, outside = tmp_path / "disk", tmp_path / "outside"
    fill(outside / "huge", 8 * MIB)
    one = fill(disk / "a/file", 2 * MIB)
    (disk / "b").mkdir()
    os.link(one, disk / "b/again")
    (disk / "link").symlink_to("/")
    (disk / "other").symlink_to(outside)
    with (disk / "sparse").open("wb") as f:
        f.truncate(500 * MIB)
    state = walked(disk)
    assert 2 * MIB <= state.total < 3 * MIB
    assert not any(key[0] in ("link", "other") and len(key) > 1 for key in state.sizes)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_folder_that_may_not_be_read(tmp_path: Path) -> None:
    for i in range(7):
        folder = tmp_path / f"closed{i}"
        folder.mkdir()
        folder.chmod(0)
    try:
        state = walked(tmp_path)
    finally:
        for i in range(7):
            (tmp_path / f"closed{i}").chmod(0o700)
    assert state.unreadable == 7 and len(state.unreadable_names) == 5
    text = "\n".join(describe_walk(state, []))
    assert "7 folders could not be read" in text and "sudo du -xh --max-depth=2" in text


def test_when_the_time_is_over_every_folder_has_had_its_share(tmp_path: Path) -> None:
    for top in "abc":  # more folders than one turn, and a big file at the start of each
        fill(tmp_path / top / "big", MIB)
        for i in range(3 * TURN):
            (tmp_path / top / f"d{i}").mkdir()
    fill(tmp_path / "small/f", MIB // 2)
    ticks = iter(range(100_000))
    state = Walk(str(tmp_path), deadline=4 * TURN)
    walk_folders(state, clock=lambda: next(ticks))
    assert state.stopped and all(state.sizes[(top,)] >= MIB for top in "abc")
    assert state.unfinished == ["a", "b", "c"]
    lines = describe_walk(state, [])
    assert "at least" in lines[0] and "stopped after 10 s" in lines[0]
    assert lines[1] == f"not finished: {tmp_path}/a, {tmp_path}/b, {tmp_path}/c"
    assert sum("at least" in line for line in lines[3:6]) == 3
    [small] = [line for line in lines if line.startswith(f"  {tmp_path}/small: ")]
    assert "at least" not in small  # this one was finished


def in_namespace(script: str, disk: Path, *more: str) -> str:
    """What `script` prints as root of a namespace where it may mount things."""
    unshare = shutil.which("unshare")
    if unshare is None:
        pytest.skip("no unshare")
    walk = (
        "import sys, time\n"
        "from monaitoring.diskusage import Walk, walk_folders\n"
        "state = Walk(sys.argv[1], deadline=time.monotonic() + 30)\n"
        "walk_folders(state, mountinfo=sys.argv[2])\n"
        "print(state.total, *state.elsewhere)\n"
    )
    out = subprocess.run(
        [unshare, "-rm", "sh", "-c", script, sys.executable, str(disk), walk, *more],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if out.returncode != 0:
        pytest.skip("a user namespace with mounts is not allowed here")
    return out.stdout


def test_another_disk_below_it_is_not_counted(tmp_path: Path) -> None:
    disk = tmp_path / "disk"
    for name in ("mnt", "run"):
        (disk / name).mkdir(parents=True)
    out = in_namespace(
        'mount -t tmpfs /dev/other "$1/mnt" && mount -t tmpfs none "$1/run"'
        ' && head -c 5000000 /dev/urandom > "$1/mnt/big" && cp "$1/mnt/big" "$1/run"'
        ' && exec "$0" -c "$2" "$1" /proc/self/mountinfo',
        disk,
    )
    total, *elsewhere = out.split()
    # Memory that looks like a folder takes nothing of a disk: no word about it.
    assert int(total) < MIB and elsewhere == [str(disk / "mnt")]


def test_a_folder_that_is_shown_twice_is_counted_once(tmp_path: Path) -> None:
    disk = tmp_path / "disk"
    fill(disk / "data/big", 3 * MIB)
    (disk / "srv").mkdir()
    out = in_namespace(
        'mount --bind "$1/data" "$1/srv" && mount --bind "$1/data" "$1/data"'
        ' && exec "$0" -c "$2" "$1" /proc/self/mountinfo',
        disk,
    )
    total, *elsewhere = out.split()
    assert 3 * MIB <= int(total) < 4 * MIB and not elsewhere


def test_subvolumes_of_the_same_disk_are_counted(tmp_path: Path) -> None:
    # Fedora and openSUSE: /home and others are parts of one Btrfs disk, each mounted and each
    # with a device number of its own. A tmpfs has one too; the list says it is the same disk.
    disk, mounts = tmp_path / "disk", tmp_path / "mountinfo"
    (disk / "home").mkdir(parents=True)
    mounts.write_text(
        "20 1 0:30 /root / rw - btrfs /dev/sda2 rw\n"
        f"21 20 0:30 /root{disk} {disk} rw - btrfs /dev/sda2 rw\n"
        f"22 21 0:30 /home {disk}/home rw - btrfs /dev/sda2 rw\n"
    )
    out = in_namespace(
        'mount -t tmpfs none "$1/home" && head -c 3000000 /dev/urandom > "$1/home/big"'
        ' && exec "$0" -c "$2" "$1" "$3"',
        disk,
        str(mounts),
    )
    total, *elsewhere = out.split()
    assert 3_000_000 <= int(total) < 4 * MIB and not elsewhere


def test_what_was_not_found_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MONAITORING_IMAGE_CONFIG", raising=False)
    state = Walk("/", {("var",): 5 * GIB}, total=5 * GIB, used=400 * GIB, done=True)
    lines = describe_walk(state, [])
    assert lines[0] == "disk /: 5.0 GiB counted, 400.0 GiB in use"
    assert "deleted files" in lines[1] and "lsof +L1" in lines[1]
    # Small differences are normal, and with folders that cannot be read the reason is known.
    assert "deleted" not in str(describe_walk(Walk("/", {}, 95 * GIB, 100 * GIB, done=True), []))
    state.unreadable, state.unreadable_names = 1, ["/root"]
    assert "deleted" not in str(describe_walk(state, []))
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    assert "runs in a container" in describe_walk(state, [])[1]
    snapshots = Walk("/", {}, MIB, snapshots=9, snapshot_names=["/.snapshots/1/snapshot"])
    snapshots.done = True
    assert "Btrfs: /.snapshots/1/snapshot and 8 more" in describe_walk(snapshots, [])[-1]


async def test_only_a_watched_disk_and_one_walk_for_five_minutes(tmp_path: Path) -> None:
    fill(tmp_path / "a/b", MIB)
    link = tmp_path / "link"
    link.symlink_to(tmp_path)
    walks: list[str] = []

    def walk(state: Walk) -> None:
        walks.append(state.path)
        walk_folders(state)

    now = [time.monotonic()]
    walker = DiskWalker(
        [str(tmp_path)], journalctl="/bin/false", walk=walk, clock=lambda: now[0], root=str
    )
    for wrong in (f"{tmp_path}/a", f"{tmp_path}/..", str(link), "/", f"{tmp_path}/"):
        with pytest.raises(ValueError):
            await walker.describe(wrong)
    first = await walker.describe(str(tmp_path))
    now[0] += 299
    assert await walker.describe(str(tmp_path)) == first and len(walks) == 1
    now[0] += 2
    await walker.describe(str(tmp_path))
    assert len(walks) == 2


async def test_a_disk_that_never_answers_holds_nothing_up(tmp_path: Path) -> None:
    hang = threading.Event()
    other = tmp_path / "other"
    other.mkdir()

    def walk(state: Walk) -> None:
        if state.path == str(tmp_path):
            hang.wait(20)
        walk_folders(state)

    skew = [0.0]
    walker = DiskWalker(
        [str(tmp_path), str(other)],
        journalctl="/bin/false",
        walk=walk,
        clock=lambda: time.monotonic() + skew[0],
        root=str,
    )
    asked = asyncio.create_task(walker.describe(str(tmp_path)))
    await asyncio.sleep(0.05)
    [busy] = await walker.describe(str(other))
    assert "is being looked at" in busy
    skew[0] = 100  # long past its time: it hangs, another disk may be walked
    assert "disk " in (await asyncio.wait_for(walker.describe(str(other)), 20))[0]
    lines = await asyncio.wait_for(walker.describe(str(tmp_path)), 20)
    assert "no answer yet" in lines[0]
    hang.set()
    await asked


def test_a_watched_folder_means_its_whole_disk(tmp_path: Path) -> None:
    mounts = tmp_path / "mountinfo"
    mounts.write_text(
        "1 0 8:1 / / rw - ext4 a rw\n"
        "2 1 8:1 /state /var/lib/x rw - ext4 a rw\n"  # a service's own mount of a part
        "3 1 8:2 / /mnt/my\\040data rw - ext4 b rw\n"
    )
    assert disk_root("/var/lib/x", str(mounts)) == "/"
    assert disk_root("/mnt/my data/sub", str(mounts)) == "/mnt/my data"
    assert disk_root("/nowhere", str(tmp_path / "missing")) == "/nowhere"


def test_inside_a_container_the_volumes_say_where_the_engine_keeps_its_files(
    tmp_path: Path,
) -> None:
    mounts = tmp_path / "mountinfo"
    mounts.write_text(
        "1 0 0:50 / / ro - overlay overlay rw\n"
        "2 1 8:1 /var/lib/docker/volumes/x_monaitoring-data/_data /data rw - ext4 /dev/sda1 rw\n"
        "3 1 8:2 / /mnt/films ro - ext4 /dev/sdb1 rw\n"
    )
    assert holds_containers("/", str(mounts)) and holds_containers("/data", str(mounts))
    assert not holds_containers("/mnt/films", str(mounts))
    assert not holds_containers("/", str(tmp_path / "missing"))


async def test_the_engine_is_named_from_inside_a_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Engine(ContainerClient):
        def __init__(self) -> None:
            self.engine = "Docker"
            self.endpoint = "/run/proxy/api.sock"

        @property
        def available(self) -> bool:
            return True

        async def ps(self) -> list[object]:  # type: ignore[override]
            return []

        async def system_df(self) -> dict[str, object]:
            return {"LayersSize": 48 * GIB}

    monkeypatch.setattr("monaitoring.diskusage.ENGINE_DIRS", {"Docker": str(tmp_path / "none")})
    monkeypatch.setattr("monaitoring.diskusage.holds_containers", lambda path: True)
    walker = DiskWalker([str(tmp_path)], Engine(), journalctl="/bin/false", root=str)
    assert "Docker: images" not in str(await walker.describe(str(tmp_path)))
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    walker = DiskWalker([str(tmp_path)], Engine(), journalctl="/bin/false", root=str)
    assert "Docker: images 48.0 GiB" in str(await walker.describe(str(tmp_path)))


def test_the_answers_of_docker_and_of_an_empty_engine() -> None:
    lists = {
        "LayersSize": 2 * GIB,
        "Containers": [{"SizeRw": MIB * 200}],
        "Volumes": [{"UsageData": {"Size": GIB}}, {"UsageData": None}],
        "BuildCache": None,
    }
    [line] = describe_df("Docker", lists)
    assert line.startswith("Docker: images 2.0 GiB, containers 0.2 GiB, volumes 1.0 GiB; ")
    # Docker 29 (API 1.52) sends sums too, and is going to leave the lists out.
    sums = {
        "ImageUsage": {"TotalCount": 9, "TotalSize": 3 * GIB, "Reclaimable": GIB},
        "ContainerUsage": {"TotalSize": 0},
        "VolumeUsage": {"TotalSize": 4 * GIB, "Reclaimable": 0},
        "BuildCacheUsage": {"TotalSize": 5 * GIB, "Reclaimable": 5 * GIB},
    }
    said = (
        "images 3.0 GiB (1.0 GiB not in use), containers 0 MiB, volumes 4.0 GiB, "
        "build cache 5.0 GiB (5.0 GiB not in use)"
    )
    for answer in (sums, lists | sums):
        assert said in describe_df("Docker", answer)[0]
    assert "images 0 MiB" in describe_df("Podman", {})[0]
