"""Who uses the memory, the processor and the disk (issue #69), on a made-up cgroup tree."""

from __future__ import annotations

import asyncio
import shutil
import threading
import time
import tracemalloc
from pathlib import Path

from monaitoring.containers import ContainerClient, ContainerInfo
from monaitoring.usage import (
    MAX_GROUPS,
    NO_CGROUP2,
    NOTHING,
    OWN_GROUP,
    UsageReader,
    owner_of,
    read_usage,
)

GIB = 2**30
MIB = 2**20
ID = "a" * 64


class Tree:
    def __init__(self, root: Path) -> None:
        self.root = root / "cgroup"
        self.sys = root / "block"
        self.root.mkdir()
        self.sys.mkdir()
        (self.root / "cgroup.controllers").write_text("cpu io memory pids\n")

    def group(self, path: str, **files: object) -> Path:
        folder = self.root / path
        folder.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (folder / name.replace("__", ".")).write_text(f"{content}\n")
        return folder

    def unit(
        self,
        path: str,
        memory: int,
        *,
        file: int = 0,
        shmem: int = 0,
        slab: int = 0,
        **files: object,
    ) -> Path:
        files.setdefault("cgroup__procs", "1\n2")
        stat = f"file {file}\nshmem {shmem}\nslab_reclaimable {slab}"
        return self.group(path, memory__current=memory, memory__stat=stat, **files)

    def device(self, number: str, name: str, *, below: tuple[str, str, bool] | None = None) -> None:
        """A block device; `below` is (name, number of the whole disk, is a partition)."""
        real = self.sys.parent / "devices" / name
        (real / "slaves").mkdir(parents=True)
        (self.sys / number).symlink_to(real)
        if below is not None:
            disk_name, disk_number, partition = below
            disk = self.sys.parent / "devices" / disk_name
            disk.mkdir(exist_ok=True)
            (disk / "dev").write_text(disk_number + "\n")
            slave = disk
            if partition:
                slave = disk / f"{disk_name}p2"
                slave.mkdir()
                (slave / "partition").write_text("2\n")
                (slave / "dev").write_text("259:7\n")
            (real / "slaves" / slave.name).symlink_to(slave)


def by_name(tree: Tree, **kw: object) -> dict:
    return {e.name: e for e in read_usage(tree.root, tree.sys, **kw).entries}  # type: ignore[arg-type]


def test_memory_without_the_file_cache_decides_the_order(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    # A file server: mostly cache, which the kernel can give back.
    tree.unit("system.slice/files.service", 9 * GIB, file=8 * GIB, slab=GIB // 2)
    tree.unit("system.slice/wiki.service", 3 * GIB, file=2 * GIB, shmem=2 * GIB)
    usage = read_usage(tree.root, tree.sys, between_s=0)
    first, second = usage.top("memory", 10)
    assert (first.name, first.memory, first.cache) == ("wiki.service", 3 * GIB, 0)
    assert (second.name, second.memory, second.cache) == ("files.service", GIB // 2, 8 * GIB)


def test_names_and_what_counts_as_one(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    other = "b" * 64
    tree.unit(f"machine.slice/libpod-{ID}.scope", 5 * MIB)
    tree.unit(f"system.slice/docker-{other}.scope", 4 * MIB)
    # A service in a container that runs systemd belongs to the container.
    tree.unit(f"machine.slice/libpod-{ID}.scope/system.slice/inner.service", MIB)
    tree.unit("user.slice/user-1000.slice/user@1000.service/app.slice/sync.service", 3 * MIB)
    tree.unit("user.slice/user-1000.slice/user@1000.service/init.scope", MIB)
    tree.unit("user.slice/user-1000.slice/app-x\\x2dy.scope", MIB)
    names = by_name(tree, between_s=0)
    assert set(names) == {
        f"container {ID[:12]}",
        f"container {other[:12]}",
        "sync.service (user 1000)",
        "init.scope (user 1000)",
        "app-x-y.scope",
    }
    assert names["sync.service (user 1000)"].subject == "sync.service (user 1000)"
    assert names[f"container {ID[:12]}"].kind == "container"
    # processes of the groups below are counted
    assert names[f"container {ID[:12]}"].processes == 4


def test_a_path_in_the_tree_names_its_owner() -> None:
    assert owner_of(("system.slice", "wiki.service", "worker")).unit == "wiki.service"  # type: ignore[union-attr]
    assert owner_of(("docker", ID)).kind == "container"  # type: ignore[union-attr]
    assert owner_of(("user.slice",)) is None


class Engine(ContainerClient):
    def __init__(self) -> None:  # no socket
        pass

    @property
    def available(self) -> bool:
        return True

    async def ps(self) -> list[ContainerInfo]:
        return [ContainerInfo(ID, "db", "img", "running", "Up", None)]


async def test_a_container_has_its_name(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.unit(f"machine.slice/libpod-{ID}.scope", MIB)
    reader = UsageReader(Engine(), tree.root, tree.sys)
    [entry] = (await reader.read()).entries
    assert (entry.name, entry.subject) == ("container db", "db")


def test_the_lowest_limit_on_the_way_down_and_the_other_numbers(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.group("app.slice", memory__max=2 * GIB)
    tree.unit(
        "app.slice/wiki.service",
        GIB,
        memory__max=4 * GIB,
        memory__peak=3 * GIB,
        memory__swap__current=200 * MIB,
        memory__events="low 0\noom_kill 3",
    )
    tree.unit("app.slice/free.service", GIB, memory__max="max")
    tree.unit("other.slice/free2.service", GIB)
    names = by_name(tree, between_s=0)
    wiki = names["wiki.service"]
    assert (wiki.limit, wiki.peak, wiki.swap, wiki.oom_kills) == (2 * GIB, 3 * GIB, 200 * MIB, 3)
    assert names["free.service"].limit == 2 * GIB
    assert names["free2.service"].limit is None


def test_empty_groups_are_left_out_unless_they_were_killed(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.unit("system.slice/done.service", MIB, cgroup__events="populated 0")
    tree.unit(
        "system.slice/killed.service",
        MIB,
        cgroup__events="populated 0",
        memory__events="oom_kill 1",
    )
    assert set(by_name(tree, between_s=0)) == {"killed.service"}


def test_what_is_missing_is_not_known_and_never_zero(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.group("system.slice/bare.service")
    [entry] = read_usage(tree.root, tree.sys, between_s=0).entries
    for name in ("memory", "cache", "swap", "limit", "peak", "processes", "oom_kills", "cpu"):
        assert getattr(entry, name) is None, name
    assert entry.read_bps is None and entry.write_bps is None


def test_processor_and_disk_over_one_interval(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    busy = tree.unit(
        "system.slice/busy.service",
        MIB,
        cpu__stat="usage_usec 1000000",
        io__stat="259:0 rbytes=100 wbytes=200 rios=1 wios=1",
    )
    gone = tree.unit("system.slice/gone.service", 2 * MIB, cpu__stat="usage_usec 5", io__stat="")
    again = tree.unit("system.slice/again.service", 3 * MIB, cpu__stat="usage_usec 900000")

    def between(_: float) -> None:
        time.sleep(0.05)
        (busy / "cpu.stat").write_text("usage_usec 1100000\n")
        (busy / "io.stat").write_text("259:0 rbytes=100100 wbytes=200 rios=1 wios=1\n")
        shutil.rmtree(gone)
        (again / "cpu.stat").write_text("usage_usec 10\n")  # a new group under the old name

    usage = read_usage(tree.root, tree.sys, between_s=1, sleep=between)
    names = {e.name: e for e in usage.entries}
    assert names["busy.service"].cpu is not None and names["busy.service"].cpu > 0
    assert names["busy.service"].read_bps > 0 and names["busy.service"].write_bps == 0  # type: ignore[operator]
    assert names["gone.service"].cpu is None and names["gone.service"].read_bps is None
    assert names["again.service"].cpu is None


def test_an_encrypted_disk_and_the_disk_below_count_once(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    tree.device("259:5", "nvme0n1")
    tree.device("254:0", "dm-0", below=("nvme0n1", "259:5", True))
    tree.device("253:0", "zram0")
    rows = "254:0 rbytes={0} wbytes=0\n259:5 rbytes={0} wbytes=0\n253:0 rbytes={0} wbytes=0"
    unit = tree.unit("system.slice/a.service", MIB, io__stat=rows.format(0))
    # Only the upper device has writes attributed: it counts, as there is nothing below it.
    only = tree.unit("system.slice/b.service", MIB, io__stat="254:0 rbytes=0 wbytes=0")

    def between(_: float) -> None:
        time.sleep(0.5)  # long against the time between the reads of two groups
        (unit / "io.stat").write_text(rows.format(1000) + "\n")
        (only / "io.stat").write_text("254:0 rbytes=500 wbytes=0\n")

    usage = read_usage(tree.root, tree.sys, between_s=1, sleep=between)
    a, b = sorted(usage.entries, key=lambda e: e.name)
    # once, not three times: the same elapsed time, so twice as much as `b` with 500
    assert 1.5 < a.read_bps / b.read_bps < 2.5  # type: ignore[operator]


def test_why_there_is_nothing(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    assert read_usage(tree.root, tree.sys, between_s=0).reason == NOTHING
    (tree.root / "cgroup.type").write_text("domain\n")  # the view of a container
    assert read_usage(tree.root, tree.sys, between_s=0).reason == OWN_GROUP
    (tree.root / "cgroup.controllers").unlink()  # cgroup v1
    assert read_usage(tree.root, tree.sys, between_s=0).reason == NO_CGROUP2


def test_many_groups_are_read_in_time_and_memory(tmp_path: Path) -> None:
    tree = Tree(tmp_path)
    for i in range(MAX_GROUPS + 100):
        tree.unit(f"system.slice/s{i}.service", MIB, cpu__stat="usage_usec 1")
    tracemalloc.start()
    usage = read_usage(tree.root, tree.sys, between_s=0.0001, sleep=lambda _: None)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert usage.cut and 0 < len(usage.entries) < MAX_GROUPS
    assert peak < 50 * MIB


async def test_two_who_ask_get_one_reading_and_the_loop_stays_free(tmp_path: Path) -> None:
    calls = []
    release = threading.Event()

    def slow():  # type: ignore[no-untyped-def]
        calls.append(1)
        release.wait(10)
        tree = Tree(tmp_path)
        return read_usage(tree.root, tree.sys, between_s=0)

    now = [0.0]
    reader = UsageReader(read=slow, clock=lambda: now[0])
    both = asyncio.gather(reader.read(), reader.read())
    await asyncio.sleep(0.05)  # the loop runs while the thread waits
    release.set()
    first, second = await both
    assert first is second and len(calls) == 1
    now[0] = 9.0
    assert await reader.read() is first
    await reader.aclose()
