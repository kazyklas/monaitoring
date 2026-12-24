"""What the AI is told about who uses memory, processor and disk (issue #69)."""

# ruff: noqa: E501  (the lines of the kernel tables are as long as they are)

from __future__ import annotations

from pathlib import Path

import pytest

from monaitoring.config import parse_config
from monaitoring.detectors.resources import ResourcesDetector
from monaitoring.diskusage import DiskWalker
from monaitoring.engine import Engine
from monaitoring.evidence import Collector, bundle_text, fit
from monaitoring.host import Vitals
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.oomkills import (
    KERNEL_GREP,
    describe_table,
    parse_context,
    parse_tables,
)
from monaitoring.store import Store
from monaitoring.tools import SPECS, ToolError
from monaitoring.usage import UsageReader, gpu_processes, program_name

from .test_diskusage import fill
from .test_m3_tools import toolbox
from .test_usage import GIB, MIB, Tree

# The two layouts of `dump_tasks()` (mm/oom_kill.c): up to Linux 6.7 without the parts of rss.
NEW_TABLE = """Tasks state (memory values in pages):
[  pid  ]   uid  tgid total_vm      rss rss_anon rss_file rss_shmem pgtables_bytes swapents oom_score_adj name
[    101]     0   101    90000    25600    25000      600         0   409600        0             0 python3
[    102]  1000   102    90000    25600    25000      600         0   409600        0             0 python3
[    103]     0   103    12000      256      200       56         0    40960        0         -1000 tmux: server
[    104]     0   104    12000      512      500       12         0    40960        0             0 (sd-pam) [x]"""
OLD_TABLE = """[ pid ]   uid  tgid total_vm      rss nr_ptes nr_pmds swapents oom_score_adj name
[  201]     0   201    90000    51200      10       3        0             0 java"""
KILL = "Out of memory: Killed process 101 (python3) total-vm:360000kB, anon-rss:1kB"


def context(constraint: str, full: str, task: str, name: str = "python3", pid: int = 101) -> str:
    memcg = f",oom_memcg={full}" if full else ",global_oom"
    return (
        f"oom-kill:constraint={constraint},nodemask=(null),cpuset=/,mems_allowed=0{memcg},"
        f"task_memcg={task},task={name},pid={pid},uid=0"
    )


def test_the_line_before_a_kill() -> None:
    found = parse_context(context("CONSTRAINT_MEMCG", "/a.slice", "/a.slice/w.service"))
    assert found is not None
    assert (found.full, found.task, found.pid) == ("/a.slice", "/a.slice/w.service", 101)
    found = parse_context(context("CONSTRAINT_NONE", "", "/system.slice/w.service"))
    assert found is not None and found.full == "" and found.constraint == "CONSTRAINT_NONE"
    odd = parse_context(context("CONSTRAINT_CPUSET", "", "/", name="a (b), c d", pid=7))
    assert odd is not None and odd.pid == 7
    assert parse_context("oom-kill: nothing like it") is None


def test_the_table_of_two_kernels_and_a_cut_one() -> None:
    [new] = parse_tables([*NEW_TABLE.split("\n"), KILL])
    assert new.killed == "python3" and not new.cut
    assert describe_table(new, 4096)[:2] == [
        "python3 (2 processes): 200 MiB",
        "(sd-pam) [x] (1 process): 2 MiB",
    ]
    assert "tmux: server (1 process): 1 MiB" in describe_table(new, 4096)
    [old] = parse_tables(OLD_TABLE.split("\n"))
    assert describe_table(old, 4096) == ["java (1 process): 200 MiB"]
    # The start of a long table is gone: its columns come from elsewhere.
    rows = NEW_TABLE.split("\n")[2:]
    assert parse_tables([*rows, KILL]) == []
    [cut] = parse_tables([*rows, KILL], NEW_TABLE.split("\n")[1])
    assert cut.cut and len(cut.rows) == 4
    # A table cut at its end still says something.
    assert parse_tables(NEW_TABLE.split("\n")[:3])[0].rows == [("python3", 25600)]


class Kernel:
    """journalctl with fixed kernel lines."""

    available = True

    def __init__(self, *messages: str) -> None:
        self.messages = list(messages)
        self.greps: list[str] = []
        self.ts = utcnow().timestamp()

    async def entries(self, **kw: object) -> list[dict[str, str]]:
        self.greps.append(str(kw.get("grep")))
        if not kw.get("matches"):
            return []
        self.ts += 0.001
        return [
            {"unit": "", "message": m, "container": "", "transport": "kernel",
             "identifier": "kernel", "ts": str(int(self.ts * 1e6))}
            for m in self.messages
        ]  # fmt: skip

    async def read(self, **kw: object) -> list[str]:
        return []


def detector(journal: Kernel, proc: Path) -> ResourcesDetector:
    class Reader:
        async def read(self) -> Vitals:
            return Vitals(
                ts=utcnow(), cpu_percent=None, load=None, cpu_count=1,
                memory_total_bytes=None, memory_used_bytes=None, memory_percent=None,
                disks=[], gpus=[], uptime_s=None, last_switch=None,
            )  # fmt: skip

    cfg = parse_config({}).detectors.resources
    return ResourcesDetector(cfg, ["/"], reader=Reader(), journal=journal, proc=proc)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("line", "said"),
    [
        (
            context("CONSTRAINT_MEMCG", "/system.slice/wiki.service", "/system.slice/wiki.service"),
            "killed python3 of wiki.service, which had reached its own limit",
        ),
        (
            context("CONSTRAINT_MEMCG", "/system.slice", "/system.slice/wiki.service"),
            "killed python3 of wiki.service, because system.slice had reached its limit",
        ),
        (
            context("CONSTRAINT_NONE", "", "/system.slice/wiki.service/sub"),
            "killed python3 of wiki.service, the computer had no memory left",
        ),
        (
            context("CONSTRAINT_NONE", "", f"/system.slice/docker-{'c' * 64}.scope"),
            "killed python3 of container cccccccccccc, the computer had no memory left",
        ),
        (context("CONSTRAINT_NONE", "", "/"), "killed python3, the computer had no memory left"),
    ],
)
async def test_a_kill_says_whose_program_it_was_and_why(
    line: str, said: str, tmp_path: Path
) -> None:
    journal = Kernel(line, KILL)
    [signal] = await detector(journal, tmp_path).check()
    assert signal.subject == "python3"  # as before: open incidents and mutes still fit
    assert signal.message == f"out of memory: the kernel {said}"
    assert journal.greps[0] == KERNEL_GREP


async def test_the_line_and_the_kill_in_two_reads(tmp_path: Path) -> None:
    journal = Kernel(context("CONSTRAINT_NONE", "", "/system.slice/wiki.service"))
    det = detector(journal, tmp_path)
    assert await det.check() == []
    journal.messages = [KILL]
    [signal] = await det.check()
    assert "of wiki.service" in signal.message


class Units:
    def __init__(self) -> None:
        self.asked: list[str] = []

    async def unit_properties(self, unit: str) -> dict[str, object]:
        self.asked.append(unit)
        return {"ActiveState": "active"}


def big_tree(tmp_path: Path) -> Tree:
    tree = Tree(tmp_path)
    for i in range(20):
        tree.unit(f"system.slice/s{i:02}.service", (30 - i) * GIB, cpu__stat="usage_usec 1")
    tree.unit("system.slice/wiki.service", MIB, memory__swap__current=200 * MIB)
    return tree


def collector(store: Store, tmp_path: Path, **kw: object) -> Collector:
    tree = big_tree(tmp_path)
    usage = UsageReader(root=tree.root, sys_block=tree.sys)
    return Collector(parse_config({}), store, usage=usage, **kw)  # type: ignore[arg-type]


def opened(store: Store, signal: Signal):  # type: ignore[no-untyped-def]
    [event] = Engine(store, parse_config({}).notify_rules).process(signal)
    return event.incident


async def test_a_memory_incident_says_who_uses_the_memory(tmp_path: Path) -> None:
    store = Store(":memory:")
    incident = opened(
        store,
        Signal(source="memory", subject="ram", status=SignalStatus.FAILING,
               message="memory 97% used", severity=Severity.MAJOR, ts=utcnow()),
    )  # fmt: skip

    async def gpu() -> list[str]:
        return ["python3 (llm.service): 8,192 MiB"]

    parts = await collector(store, tmp_path, gpu=gpu).collect(incident, utcnow())
    lines = parts["resources"].split("\n")
    at = lines.index("what uses the memory (without file cache):")
    assert lines[at + 1].startswith("  s00.service: 30.0 GiB")
    assert lines[at + 8].startswith("  s07.service") and "s08" not in "\n".join(lines[: at + 9])
    assert "most swap:" in lines
    assert "most disk traffic (over 1 second):" not in lines


async def test_a_kill_brings_the_service_and_the_table(tmp_path: Path) -> None:
    store = Store(":memory:")
    journal = Kernel(
        context("CONSTRAINT_MEMCG", "/system.slice/wiki.service", "/system.slice/wiki.service"),
        KILL,
    )
    [signal] = await detector(journal, tmp_path).check()
    incident = opened(store, signal)
    journal.messages = [*NEW_TABLE.split("\n"), *journal.messages]
    units = Units()
    parts = await collector(store, tmp_path, journal=journal, units=units).collect(
        incident, utcnow()
    )
    assert "wiki.service" in units.asked
    assert "python3 (2 processes)" in parts["resources"]
    # Its own line is there, though it is small.
    assert "of this incident:\n  wiki.service: 1 MiB" in parts["resources"]
    assert "programs when the kernel killed" in parts["resources"]

    # A small model, a noisy computer: who uses the memory wins over the log of the computer.
    noise = "\n".join(f"2026-01-01T10:00:00+0000 myhost a: error number {i}" for i in range(400))
    big = parts | {"host_errors": noise, "unit_logs": f"## wiki.service\n{noise}"}
    fitted = fit(big, 4096 * 3)
    assert len(bundle_text(fitted.parts)) <= 4096 * 3
    assert "python3 (2 processes)" in fitted.parts["resources"]
    assert "s00.service" in fitted.parts["resources"]


async def test_a_full_disk_says_what_takes_the_space(tmp_path: Path) -> None:
    disk = tmp_path / "disk"
    for i in range(30):
        fill(disk / f"d{i}/f", 4096 * (i + 1))
    store = Store(":memory:")
    incident = opened(
        store,
        Signal(source="disk", subject=str(disk), status=SignalStatus.FAILING,
               message="disk is 97% full", severity=Severity.MAJOR, ts=utcnow(),
               details={"percent": 97}),
    )  # fmt: skip
    walker = DiskWalker([str(disk)], journalctl="/bin/false", root=str)
    parts = await collector(store, tmp_path, disks=walker).collect(incident, utcnow())
    text = parts["resources"]
    assert f"what takes the space on {disk}:" in text and f"{disk}/d29: " in text
    assert f"{disk}/d5: " not in text  # the first 15 lines only


async def test_the_two_tools(tmp_path: Path) -> None:
    assert len(SPECS) == 10
    tree = big_tree(tmp_path)
    fill(tmp_path / "disk/a/b", MIB)
    box = toolbox()
    box.usage = UsageReader(root=tree.root, sys_block=tree.sys)
    box.disks = DiskWalker([str(tmp_path / "disk")], journalctl="/bin/false", root=str)
    lines = (await box.call("top_usage", {})).split("\n")
    assert len(lines) == 15 and lines[0].startswith("s00.service: 30.0 GiB")
    assert (await box.call("top_usage", {"by": "swap"})) == "wiki.service: 0.2 GiB in swap"
    with pytest.raises(ToolError):
        await box.call("top_usage", {"by": "network"})
    assert f"{tmp_path}/disk/a: " in await box.call("disk_usage", {"path": f"{tmp_path}/disk"})
    for wrong in ("/", f"{tmp_path}/disk/a", f"{tmp_path}/disk/..", ""):
        with pytest.raises(ToolError, match=f"watched disks: {tmp_path}/disk$"):
            await box.call("disk_usage", {"path": wrong})


async def test_the_graphics_card(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    smi = tmp_path / "nvidia-smi"
    smi.write_text(
        "#!/bin/sh\necho '42, /opt/x/bin/python3 --api-key abc, 8192'\n"
        "echo '43, [Insufficient Permissions], [N/A]'\n"
    )
    smi.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    proc = tmp_path / "proc"
    (proc / "42").mkdir(parents=True)
    (proc / "42/comm").write_text("python3\n")
    (proc / "42/cgroup").write_text("0::/system.slice/llm.service\n")
    assert await gpu_processes(proc=proc) == [
        "python3 (llm.service): 8,192 MiB",
        "unknown program: memory not known",
    ]
    assert program_name("/a/b c") == "b"
