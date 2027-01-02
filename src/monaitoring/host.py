"""Read-only views of the host: resource vitals, the journal, recorded NixOS switches.

Vitals come from /proc and statvfs, so they work unprivileged and in a container with the
host's /proc. The journal is read with `journalctl` (fixed arguments, no shell, validated
unit names), which works with the `systemd-journal` group and needs no native bindings.
"""

from __future__ import annotations

import asyncio
import errno
import gzip
import ipaddress
import json
import logging
import lzma
import os
import re
import shutil
import stat
import time
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, cast

from pydantic import BaseModel, Field

from .disks import WAIT_S, DiskProblem, DiskReader, DiskUsage
from .gpu import GpuReader
from .journaloutput import (
    KILL_WAIT_S,
    LEFT_OUT,
    MAX_JSON_LINE,
    MAX_MESSAGE_BYTES,
    MAX_TEXT_LINE,
    LongLine,
    Output,
    clean,
    kill,
    run_bounded,
)
from .memstat import Pressure, SwapRate, read_pressure, read_swap, read_swap_devices
from .models import FanInfo, GpuInfo, SensorInfo
from .mounts import Missing, read_mounts

log = logging.getLogger(__name__)

_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.\\@-]{1,256}$")
_MATCH_RE = re.compile(r"_[A-Z_]+=[a-z-]+|_UID=\d{1,10}")
_RECORD_MATCH_RE = re.compile(
    r"\+|_PID=1|MESSAGE_ID=[0-9a-f]{32}|UNIT=(?:shutdown|multi-user)\.target|JOB_TYPE=stop"
    r"|_SYSTEMD_UNIT=systemd-logind\.service|SYSLOG_IDENTIFIER=sshd(?:-session)?"
    r"|_UID=\d{1,10}|_COMM=systemd|USER_UNIT=[A-Za-z0-9:_.\\@-]{1,256}"
    r"|PODMAN_TYPE=container|PODMAN_EVENT=[a-z_]{1,30}"
)
_BOOT_RE = re.compile(r"-1|[0-9a-f]{32}")
MATCH_FIELDS = frozenset(
    {"_TRANSPORT", "_SYSTEMD_USER_UNIT", "_SYSTEMD_OWNER_UID", "SYSLOG_IDENTIFIER"}
    | {"CONTAINER_NAME", "USER_UNIT", "_UID", "_COMM"}
)
NIX_PROFILES = Path("/nix/var/nix/profiles")
MAX_TEXT_OUTPUT_LINES = 20_000  # journalctl counts entries, one entry can have many lines
OLDER_OMITTED = "[older lines omitted: the read reached its size limit]"
# Where journalctl reads: kept on disk, or only in memory (/run).
JOURNAL_DIRS = (Path("/var/log/journal"), Path("/run/log/journal"))
MACHINE_ID = Path("/etc/machine-id")
DENIED = "insufficient permissions"  # in journalctl's "No journal files were opened due to ..."
OVERFLOW_GID = 65534  # a group of the host that a container without root cannot see
UID_MAP = Path("/proc/self/uid_map")
START_WITH_ROOT = "The container seems to run without root: start it with sudo."


class NetTraffic(BaseModel):
    """Traffic of the interface with the default route, over the last interval."""

    interface: str
    rx_mbit: float  # Mbit/s received
    tx_mbit: float


class Vitals(BaseModel):
    ts: datetime
    cpu_percent: float | None
    load: tuple[float, float, float] | None
    cpu_count: int
    memory_total_bytes: int | None
    memory_used_bytes: int | None
    memory_percent: float | None
    disks: list[DiskUsage]
    gpus: list[GpuInfo]
    uptime_s: float | None
    last_switch: datetime | None  # last NixOS generation switch, if this is NixOS
    # None = unknown. Without swap, swap_total_bytes is 0.
    swap_total_bytes: int | None = None
    swap_used_bytes: int | None = None
    swap_in_per_s: float | None = None  # bytes per second, needs two readings
    swap_out_per_s: float | None = None
    swap_devices: list[str] = []  # "zram" or the device or file
    pressure: Pressure | None = None  # None: the kernel reports none (no PSI)
    sensors: list[SensorInfo] = []  # of the last check of the temperatures (sensors.py)
    fans: list[FanInfo] = []
    disk_problems: list[DiskProblem] = []  # watched paths that are not in `disks`
    net: NetTraffic | None = None  # None: no default route, or no two readings yet
    # Where the memory alarm is, for the colour of the meter. None: nothing alerts for memory.
    memory_limit_percent: float | None = None
    # For the check and the coverage page, not for the API: every name that is watched (None:
    # the list of disks could not be made), the disks that the service cannot see, and those
    # that are left out, with the reason.
    disks_watched: list[str] | None = Field(default=None, exclude=True)
    disks_hidden: list[str] = Field(default_factory=list, exclude=True)
    disks_left_out: dict[str, str] = Field(default_factory=dict, exclude=True)
    disks_missing: list[Missing] = Field(default_factory=list, exclude=True)
    disks_serial: int = Field(default=0, exclude=True)


def cpu_times(proc: Path) -> tuple[float, float] | None:
    """(idle, total) time of all processors since the computer started, from /proc/stat."""
    try:
        fields = (proc / "stat").read_text().splitlines()[0].split()[1:]
        values = [float(v) for v in fields]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
    except (OSError, IndexError, ValueError):
        return None
    return idle, sum(values[:8])


class NetRate:
    """Traffic in Mbit/s between two readings of the byte counters of the interface with the
    default route. As `SwapRate`: a call soon after the last one gets the last result."""

    MIN_S, MAX_AGE_S = 5.0, 120.0

    def __init__(
        self,
        sys_net: Path = Path("/sys/class/net"),
        clock: Callable[[], float] = lambda: time.clock_gettime(time.CLOCK_BOOTTIME),
    ) -> None:
        # The time since the boot: a computer that slept did not read for that long.
        self.sys_net, self.clock = sys_net, clock
        self._prev: tuple[float, str, int, int] | None = None
        self._last: NetTraffic | None = None

    def _counters(self, proc: Path) -> tuple[str, int, int] | None:
        routes = default_routes(proc)
        if not routes:
            return None
        name = routes[0].interface
        if "/" in name or name in (".", "..") or not name.isprintable():
            return None
        folder = self.sys_net / name
        try:
            # In a container with a network of its own the interface is the container's.
            if in_image() and (folder / "iflink").read_text() != (folder / "ifindex").read_text():
                return None
            rx, tx = (
                int((folder / "statistics" / f"{way}_bytes").read_text()) for way in ("rx", "tx")
            )
        except (OSError, ValueError):
            return None
        return name, rx, tx

    def read(self, proc: Path) -> NetTraffic | None:
        found = self._counters(proc)
        now = self.clock()
        if found is None:
            self._prev = self._last = None
            return None
        prev = self._prev
        if prev is not None and prev[1] == found[0] and now - prev[0] < self.MIN_S:
            return self._last
        self._prev, self._last = (now, *found), None
        if prev is None or prev[1] != found[0]:
            return None
        seconds = now - prev[0]
        rx, tx = found[1] - prev[2], found[2] - prev[3]
        if 0 < seconds <= self.MAX_AGE_S and rx >= 0 and tx >= 0:
            self._last = NetTraffic(
                interface=found[0],
                rx_mbit=round(rx * 8 / 1e6 / seconds, 2),
                tx_mbit=round(tx * 8 / 1e6 / seconds, 2),
            )
        return self._last


class VitalsReader:
    """Keeps the previous /proc/stat sample so CPU percent is over the last interval."""

    def __init__(
        self,
        disk_paths: list[str] | None = None,
        proc: Path = Path("/proc"),
        disks: DiskReader | None = None,
        gpu: GpuReader | None = None,
        gpu_wait_s: float | None = None,
    ) -> None:
        # Set by the program when temperatures are watched: (sensors, fans).
        self.temperatures: Callable[[], tuple[list[SensorInfo], list[FanInfo]]] | None = None
        self.proc = proc
        # Shared between readers, so that a hung path has one thread and not one per reader.
        self.disks = disks or DiskReader(disk_paths or ["/"])
        self._last_cpu: tuple[float, float] | None = None
        # Shared between readers, so that there is never a second `nvidia-smi`.
        self.gpu = gpu or GpuReader()
        self.gpu_wait_s = gpu_wait_s  # how long `read` waits for the card; None: until done
        self._swap_rate = SwapRate(min_s=5, max_age_s=120)
        self.net = NetRate()

    def _cpu_percent(self) -> float | None:
        if (times := cpu_times(self.proc)) is None:
            return None
        idle, total = times
        prev, self._last_cpu = self._last_cpu, (idle, total)
        if prev is None or total <= prev[1]:
            return None
        return round(100 * (1 - (idle - prev[0]) / (total - prev[1])), 1)

    def _memory(self) -> tuple[int | None, int | None]:
        info: dict[str, int] = {}
        try:
            for line in (self.proc / "meminfo").read_text().splitlines():
                key, _, rest = line.partition(":")
                info[key] = int(rest.split()[0]) * 1024
        except (OSError, ValueError, IndexError):
            return None, None
        total = info.get("MemTotal")
        avail = info.get("MemAvailable")
        if total is None or avail is None:
            return total, None
        return total, max(0, total - avail - self._arc_given_back())

    def _arc_given_back(self) -> int:
        """The part of the ZFS cache (ARC) that is freed when programs need it. Linux counts
        it as used. 0 when there is none or it is not known."""
        stats: dict[str, int] = {}
        try:
            for line in (self.proc / "spl/kstat/zfs/arcstats").read_text().splitlines():
                fields = line.split()
                if len(fields) == 3 and fields[0] in ("size", "c_min"):
                    stats[fields[0]] = int(fields[2])
            spare = stats["size"] - stats["c_min"]
        except (OSError, ValueError, KeyError):
            return 0
        # In a system container (LXC) a meminfo of its own lies over the real one, but
        # arcstats is still the one of the whole computer: the two do not go together.
        table = read_mounts(str(self.proc / "self/mountinfo"))
        return max(0, spare) if table and "/proc/meminfo" not in table else 0

    async def read(self, disk_wait_s: float = WAIT_S, gpu_wait_s: float | None = None) -> Vitals:
        reading = await self.disks.read(disk_wait_s)
        total, used = self._memory()
        try:
            load = os.getloadavg()
        except OSError:
            load = None
        try:
            uptime = float((self.proc / "uptime").read_text().split()[0])
        except (OSError, ValueError, IndexError):
            uptime = None
        swap = read_swap(self.proc)
        rate = self._swap_rate.read(self.proc)
        sensors, fans = self.temperatures() if self.temperatures else ([], [])
        # In a thread: a router's table of routes can be large.
        net = await asyncio.to_thread(self.net.read, self.proc)
        return Vitals(
            net=net,
            sensors=sensors,
            fans=fans,
            swap_total_bytes=swap[0] if swap else None,
            swap_used_bytes=swap[1] if swap else None,
            swap_in_per_s=rate[0] if rate else None,
            swap_out_per_s=rate[1] if rate else None,
            swap_devices=read_swap_devices(self.proc),
            pressure=read_pressure(self.proc),
            ts=datetime.now(UTC),
            cpu_percent=self._cpu_percent(),
            load=load,
            cpu_count=os.cpu_count() or 1,
            memory_total_bytes=total,
            memory_used_bytes=used,
            memory_percent=round(100 * used / total, 1) if total and used is not None else None,
            disks=reading.disks,
            disk_problems=reading.problems,
            disks_watched=reading.watched,
            disks_hidden=reading.hidden,
            disks_left_out=reading.left_out,
            disks_missing=reading.missing,
            disks_serial=reading.serial,
            gpus=list(
                (await self.gpu.read(self.gpu_wait_s if gpu_wait_s is None else gpu_wait_s)).every
            ),
            uptime_s=uptime,
            last_switch=last_nixos_switch(),
        )


def nixos_generations(profiles: Path = NIX_PROFILES) -> list[tuple[int, datetime, str]]:
    """(generation, switched at, store path) for each system generation, oldest first."""
    out: list[tuple[int, datetime, str]] = []
    try:
        entries = list(profiles.glob("system-*-link"))
    except OSError:
        return []
    for link in entries:
        match = re.fullmatch(r"system-(\d+)-link", link.name)
        if not match:
            continue
        try:
            when = datetime.fromtimestamp(link.lstat().st_mtime, UTC)
            target = os.readlink(link)
        except OSError:
            continue
        out.append((int(match.group(1)), when, target))
    return sorted(out)


def last_nixos_switch(profiles: Path = NIX_PROFILES) -> datetime | None:
    gens = nixos_generations(profiles)
    return gens[-1][1] if gens else None


async def _run(argv: list[str], timeout_s: float) -> str | None:
    """Run a fixed read-only command (never through a shell). None on any failure."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            stdin=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return None
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout_s)
    except TimeoutError:
        return None
    finally:  # also when the caller is cancelled
        if proc.returncode is None:
            kill(proc)
            with suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), KILL_WAIT_S)
    if proc.returncode not in (0, 1):
        return None
    return out.decode(errors="replace")


def group_lines(lines: list[str]) -> list[str]:
    """Physical lines of `journalctl` output as whole entries: the further lines of a message
    with several lines are indented and belong to the line before them."""
    entries: list[list[str]] = []
    for line in lines:
        if entries and line.startswith(" "):
            entries[-1].append(line)
        else:
            entries.append([line])
    return ["\n".join(e) for e in entries]


class JournalError(Exception):
    """The journal could not be read. Not the same as: there is nothing in it.

    `advice` is one sentence on what to do about it, or empty."""

    def __init__(self, message: str, advice: str = "") -> None:
        super().__init__(message)
        self.advice = advice


def in_image() -> bool:
    """Whether this runs in the container image, which sets the variable."""
    return bool(os.environ.get("MONAITORING_IMAGE_CONFIG"))


def without_root() -> bool:
    """Whether the container has user numbers of its own, as when a normal user started it."""
    try:
        inside, outside = UID_MAP.read_text().split()[:2]
    except (OSError, ValueError):
        return False
    return inside != outside


def journal_advice() -> str:
    """What to do when journalctl may not open the files: which group is missing, taken from
    the folder that holds them. Empty when that cannot be told."""
    try:
        machine = MACHINE_ID.read_text().strip()
    except (OSError, UnicodeError):
        machine = ""
    for folder in [*(d / machine for d in JOURNAL_DIRS if machine), *JOURNAL_DIRS]:
        try:
            gid = folder.stat().st_gid
        except OSError:
            continue
        break
    else:
        return ""
    if in_image() and gid == OVERFLOW_GID:
        return START_WITH_ROOT
    if gid in (0, os.getegid(), *os.getgroups()):
        return ""  # not a missing group: nothing that we could name
    if in_image():
        return (
            f"Give the container the group {gid}: with compose.yaml, write JOURNAL_GID={gid} "
            "into the file .env next to it, then run sudo docker compose up -d --force-recreate "
            "(with Podman: sudo podman compose up -d --force-recreate)."
        )
    return (
        f"Add the user that runs monaitoring to the group with the id {gid} (usually "
        "systemd-journal), then restart monaitoring."
    )


class Journal:
    """Reads the journal through journalctl. All arguments are validated here. A read that
    fails raises `JournalError`."""

    def __init__(self, exe: str | None = None, timeout_s: float = 15) -> None:
        self.exe = exe or shutil.which("journalctl")
        self.timeout_s = timeout_s
        self._said: set[str] = set()

    @property
    def available(self) -> bool:
        return self.exe is not None

    async def read(
        self,
        *,
        unit: str | None = None,
        since: datetime,
        until: datetime | None = None,
        priority: int | None = None,
        lines: int = 300,
        grep: str | None = None,
        matches: tuple[str, ...] = (),
        boot: str | None = None,
    ) -> list[str]:
        if self.exe is None:
            raise JournalError("journalctl not found")
        argv = [
            self.exe,
            "--no-pager",
            "--quiet",
            "--output=short-iso",
            "--reverse",  # --grep with --lines implies it in some versions only: always ask
            "--all",  # or a coloured line is "[123B blob data]"
            f"--since=@{int(since.timestamp())}",
            f"--lines={max(1, min(lines, 2000))}",
        ]
        if until is not None:
            # The second that has begun too: "until now" is often just after the failure.
            argv.append(f"--until=@{int(until.timestamp()) + 1}")
        if boot is not None:
            if not _BOOT_RE.fullmatch(boot):
                raise ValueError("invalid boot")
            argv.append(f"--boot={boot}")
        if unit is not None:
            if not _UNIT_RE.fullmatch(unit):
                raise ValueError("invalid unit name")
            argv.append(f"--unit={unit}")
        if priority is not None:
            argv.append(f"--priority={max(0, min(priority, 7))}")
        if grep is not None:
            if not 0 < len(grep) <= 200 or "\n" in grep:
                raise ValueError("invalid pattern")
            argv += ["--case-sensitive=false", f"--grep={grep}"]
        for match in matches:
            if match == "+":  # "or" between two groups of matches
                argv.append(match)
                continue
            # The values are names from the log itself: one argument each, never a shell.
            field, equals, value = match.partition("=")
            if field not in MATCH_FIELDS or not equals or not 0 < len(value) <= 256:
                raise ValueError("invalid match")
            if not value.isprintable():
                raise ValueError("invalid match")
            argv.append(match)
        out = await self._output(argv, MAX_TEXT_LINE, MAX_TEXT_OUTPUT_LINES)
        text = await asyncio.to_thread(_text_lines, out.lines)
        return [OLDER_OMITTED, *text] if out.truncated else text

    async def entries(
        self,
        *,
        since: datetime,
        until: datetime | None = None,
        priority: int | None = None,
        grep: str | None = None,
        lines: int = 2000,
        matches: tuple[str, ...] = (),
    ) -> list[dict[str, str]]:
        """Journal entries as dicts (unit, user_unit, owner_uid, uid, identifier, transport,
        container, message, realtime usec). `matches` are fixed field matches such as
        `_TRANSPORT=kernel`. `container` is
        set for lines a container log driver wrote (Podman's and Docker's journald drivers add
        CONTAINER_NAME)."""
        if self.exe is None:
            raise JournalError("journalctl not found")
        argv = [
            self.exe,
            "--no-pager",
            "--quiet",
            "--output=json",
            "--reverse",
            "--all",  # or a field over 4096 bytes is null
            "--output-fields=_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_SYSTEMD_OWNER_UID,_UID,"
            "SYSLOG_IDENTIFIER,MESSAGE,PRIORITY,_TRANSPORT,CONTAINER_NAME,MESSAGE_ID",
            f"--since=@{int(since.timestamp())}",
            f"--lines={max(1, min(lines, 5000))}",
        ]
        if until is not None:
            argv.append(f"--until=@{int(until.timestamp()) + 1}")
        if priority is not None:
            argv.append(f"--priority={max(0, min(priority, 7))}")
        if grep is not None:
            if not 0 < len(grep) <= 2000 or "\n" in grep:
                raise ValueError("invalid pattern")
            argv += ["--case-sensitive=false", f"--grep={grep}"]
        for match in matches:
            if not _MATCH_RE.fullmatch(match):
                raise ValueError("invalid match")
            argv.append(match)
        most = max(1, min(lines, 5000))
        out = await self._output(argv, MAX_JSON_LINE, most)
        if len(out.lines) >= most:  # journalctl stops there without saying so
            self._say_once("count", f"a journal read found {most} entries, older ones are left out")
        entries, long = await asyncio.to_thread(_json_entries, out.lines)
        if long:
            self._say_once("long", "a journal line was longer than 64 KiB, its text is left out")
        return entries

    async def records(
        self,
        *,
        fields: tuple[str, ...],
        since: datetime | None = None,
        until: datetime | None = None,
        matches: tuple[str, ...] = (),
        boot: str | None = None,
        lines: int = 2000,
        grep: str | None = None,
        long: tuple[str, ...] = (),
    ) -> list[dict[str, str]]:
        """Only these fields of the entries, oldest first, with `ts` and `_BOOT_ID`. The
        other fields are never read: a core dump entry holds passwords. A value is cut at 1024
        characters, one of a field in `long` at `MAX_MESSAGE_BYTES`."""
        if self.exe is None:
            raise JournalError("journalctl not found")
        most = max(1, min(lines, 5000))
        argv = [
            self.exe,
            "--no-pager",
            "--quiet",
            "--output=json",
            "--reverse",
            "--all",
            f"--output-fields={','.join(fields)}",
            f"--lines={most}",
        ]
        if since is not None:
            argv.append(f"--since=@{int(since.timestamp())}")
        if until is not None:
            argv.append(f"--until=@{int(until.timestamp()) + 1}")
        if boot is not None:
            if not _BOOT_RE.fullmatch(boot):
                raise ValueError("invalid boot")
            argv.append(f"--boot={boot}")
        if grep is not None:
            if not 0 < len(grep) <= 2000 or "\n" in grep:
                raise ValueError("invalid pattern")
            argv += ["--case-sensitive=true", f"--grep={grep}"]
        for match in matches:
            if not _RECORD_MATCH_RE.fullmatch(match):
                raise ValueError("invalid match")
            argv.append(match)
        out = await self._output(argv, MAX_JSON_LINE, most)
        records = await asyncio.to_thread(_json_records, out.lines, fields, long)
        if out.lines and not records:  # no answer is not the same as no entries
            raise JournalError("journalctl gave an answer that cannot be read")
        return records

    async def _output(self, argv: list[str], max_line: int, max_lines: int) -> Output:
        try:
            out = await run_bounded(
                argv, timeout_s=self.timeout_s, max_line=max_line, max_lines=max_lines
            )
        except TimeoutError:
            raise JournalError(f"journalctl gave no answer in {self.timeout_s:g} s") from None
        except OSError as exc:
            raise JournalError(f"cannot run journalctl ({type(exc).__name__})") from None
        if out.truncated:
            if out.truncated == "size":
                self._say_once(
                    "size", "a journal read was more than 16 MiB, older lines are left out"
                )
            return out
        # journalctl returns 1 for "no entries" with --grep, but also for errors, which it
        # prints. A damaged file that it skips ("..., ignoring") is no failure.
        errors = [ln for ln in out.errors.splitlines() if ln.strip() and "ignoring" not in ln]
        if out.returncode not in (0, 1) or (out.returncode == 1 and errors):
            said = errors[0] if errors else f"journalctl returned {out.returncode}"
            raise JournalError(said, journal_advice() if DENIED in said else "")
        return out

    def _say_once(self, kind: str, text: str) -> None:
        if kind not in self._said:
            self._said.add(kind)
            log.warning("%s (said once)", text)


def _text_lines(raw: list[bytes | LongLine]) -> list[str]:
    """The physical lines of a newest-first read, oldest entry first."""
    kept: list[str] = []
    for item in raw:
        if isinstance(item, LongLine):
            text = item.head.decode(errors="replace")
            if text.startswith(" "):  # a further line of a message
                line = " " * (len(text) - len(text.lstrip(" "))) + LEFT_OUT
            else:  # no part of the message: half a secret no longer looks like one
                before, colon, _ = text.partition(": ")
                line = clean(before) + colon + LEFT_OUT if colon else LEFT_OUT
        else:
            # journalctl shows a tab as 8 spaces unless --all, which is needed to get
            # coloured lines at all.
            line = clean(item.decode(errors="replace").replace("\t", " " * 8))
        if line and not line.startswith("-- "):
            kept.append(line)
    return [ln for entry in reversed(group_lines(kept)) for ln in entry.split("\n")]


def _json_entries(raw_lines: list[bytes | LongLine]) -> tuple[list[dict[str, str]], bool]:
    """(entries oldest first, whether one was too long to keep its text)."""
    entries: list[dict[str, str]] = []
    long = False
    for line in raw_lines:
        message: Any = ""
        if isinstance(line, LongLine):
            raw: Any = line.fields
            long = True
        else:
            try:
                raw = json.loads(line)
            except ValueError:
                continue
            if not isinstance(raw, dict):
                continue
            message = raw.get("MESSAGE") or ""  # null: journalctl left it out
        if isinstance(message, list):  # binary message: a list of byte values
            message = bytes(v for v in message if isinstance(v, int) and 0 <= v < 256).decode(
                errors="replace"
            )
        message = clean(str(message))
        if len(message) > MAX_MESSAGE_BYTES // 4 and len(message.encode()) > MAX_MESSAGE_BYTES:
            message, long = "", True
        entries.append(
            {
                "unit": str(raw.get("_SYSTEMD_UNIT") or ""),
                "user_unit": str(raw.get("_SYSTEMD_USER_UNIT") or ""),
                "owner_uid": str(raw.get("_SYSTEMD_OWNER_UID") or ""),
                "uid": str(raw.get("_UID") or ""),
                "identifier": str(raw.get("SYSLOG_IDENTIFIER") or ""),
                "transport": str(raw.get("_TRANSPORT") or ""),
                "container": str(raw.get("CONTAINER_NAME") or ""),
                "message_id": str(raw.get("MESSAGE_ID") or ""),
                "message": message,
                "ts": str(raw.get("__REALTIME_TIMESTAMP") or "0"),
            }
        )
    return entries[::-1], long


def _json_records(
    raw_lines: list[bytes | LongLine], fields: tuple[str, ...], long: tuple[str, ...] = ()
) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for line in raw_lines:
        if isinstance(line, LongLine):
            continue  # none of the few fields that are asked for is long
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        if not isinstance(raw, dict):
            continue
        entry = {
            name: clean(value)[: MAX_MESSAGE_BYTES if name in long else 1024]
            if isinstance(value := raw.get(name), str)
            else ""
            for name in (*fields, "_BOOT_ID")
        }
        entry["ts"] = str(raw.get("__REALTIME_TIMESTAMP") or "0")
        records.append(entry)
    return records[::-1]


def describe(obj: Any) -> str:
    """Compact `key=value` lines for a mapping (used for unit properties)."""
    if isinstance(obj, dict):
        return "\n".join(f"{k}={v}" for k, v in obj.items())
    return str(obj)


# -- recorded system changes ------------------------------------------------------------

PACKAGE_LOGS = {
    "apt": Path("/var/log/apt/history.log"),
    "dnf": Path("/var/log/dnf.rpm.log"),
    "dnf5": Path("/var/log/dnf5.log"),
    "pacman": Path("/var/log/pacman.log"),
    "zypp": Path("/var/log/zypp/history"),
}
OSTREE_BOOTED = Path("/run/ostree-booted")
OS_RELEASE = (Path("/usr/lib/os-release"), Path("/etc/os-release"))
SYSTEM_IMAGE = "system image"  # the name in the evidence and in `Changes.looked`
_IMAGE_KEY = "OSTREE_VERSION"  # the build date is in it, so every build has its own
_IMAGE_CHARS = 100  # of the version from the file: text from outside
_SOURCE_NAMES = {"dnf": "dnf 4", "dnf5": "dnf 5"}
_RPM_LOGS = ("dnf", "dnf5", "zypp")
_RPM_DATABASE = "RPM database"
_RPM_TIMEOUT_S = 10.0
_READ_BYTES = 16 * 1024 * 1024  # of one file, unpacked
_STEP_BYTES = 512 * 1024
_PEEK_BYTES = 64 * 1024
_LONGEST_LINE = 4 * 1024 * 1024  # apt writes a whole upgrade as one line
_ROTATED_FILES = 3  # of one source
_GROUP_GAP = timedelta(minutes=10)  # longer between two lines: another transaction
_RPM_GAP = timedelta(seconds=60)
_FULL_ITEMS = 40  # of one transaction, named with versions
_LINE_CHARS = 3000
_FIELD_CHARS = 200
# The time at the start of a line: apt's "Start-Date:", pacman's "[...]", or bare.
_TS = re.compile(
    r"^(?:Start-Date:\s*|\[)?(\d{4}-\d{2}-\d{2})(?:T|\s+)(\d{2}:\d{2}(?::\d{2})?)"
    r"([+-]\d{2}:?\d{2}|Z)?"
)
# Only from the start of a word, or a long word without "(" takes quadratic time.
_APT_PACKAGE = re.compile(r"(?<![^\s,()])([^\s,()]+) \(([^()]*)\)")
_APT_ACTIONS = {
    "Install": "installed",
    "Upgrade": "updated",
    "Downgrade": "downgraded",
    "Reinstall": "reinstalled",
    "Remove": "removed",
    "Purge": "removed",
}
# name-[epoch:]version-release.arch
_NEVRA = re.compile(
    r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<version>[^-:]+-[^-]+)\.(?P<arch>[^.-]+)$"
)
_DNF4_LINE = re.compile(r" SUBDEBUG (\w+): (\S+)\s*$")
_DNF4_ACTIONS = {  # word in the log: (role, verb)
    "Install": ("new", "installed"),
    "Installed": ("new", "installed"),
    "Upgrade": ("new", "updated"),
    "Upgraded": ("old", ""),
    "Downgrade": ("new", "downgraded"),
    "Downgraded": ("old", ""),
    "Reinstall": ("new", "reinstalled"),
    "Reinstalled": ("old", ""),
    "Erase": ("removed", "removed"),
    "Obsoleting": ("new", "installed"),
    "Obsoleted": ("removed", "removed"),
}
_DNF5_LINE = re.compile(
    r'\[(\d+)\] \w+ RPM callback (?:(verify start)|(u?n?install) stop "([^"]+)")'
)
_PACMAN_LINE = re.compile(
    r"\[ALPM\] (installed|upgraded|downgraded|removed|reinstalled) (\S+) \((.*)\)"
)


@dataclass(frozen=True)
class _Change:
    verb: str  # installed, updated, downgraded, reinstalled, removed, installed or updated
    name: str
    old: str = ""
    new: str = ""


@dataclass(frozen=True)
class _Event:
    """One side of a change, before the old and the new version are put together."""

    role: str  # new, old, removed
    verb: str
    name: str
    arch: str
    version: str


_Transaction = tuple[datetime, list[_Change]]


@dataclass
class Changes:
    """What was changed on the host, and what was looked at to find that out."""

    lines: list[str] = field(default_factory=list)  # oldest first
    looked: list[str] = field(default_factory=list)  # sources that were read
    unreadable: list[str] = field(default_factory=list)  # "what (why)"
    image_based: bool = False  # updated as a whole image (rpm-ostree)
    image_unknown: bool = False  # image based, and the version of the image is not readable

    def text(self, hours: int, most: int) -> str:
        """For the evidence and the tool. An empty list alone would read as "nothing was
        changed", so the case is always named."""
        lines = self.lines[-most:]
        if len(self.lines) > most:
            lines = [f"[{len(self.lines) - most} older lines omitted]", *lines]
        system = [s for s in self.looked if s not in ("snap", "flatpak")]
        if self.unreadable:
            part = "part of " if lines or self.looked else ""
            found = ""
            if not lines and self.looked:
                found = f" Nothing was found in: {', '.join(self.looked)}."
            lines.append(
                f"{part}the history of updates cannot be read: {'; '.join(self.unreadable)}. "
                f"Look at the history on the host.{found}"
            )
        elif not lines and self.looked:
            lines.append(
                f"no updates in the last {hours} hours (looked at: {', '.join(self.looked)})"
            )
        elif not lines:
            lines.append(
                "this system keeps no history of updates that monaitoring can read; "
                "an update is still possible"
            )
        if _RPM_DATABASE in self.looked:
            lines.append("(the RPM database does not show removed packages or old versions)")
        if "snap" in self.looked:
            lines.append("(snap does not show removed programs or old versions)")
        if self.image_unknown:
            lines.append(
                "the version of the system image could not be read, so a change of the system "
                "image is not known. Look at /usr/lib/os-release on the host."
            )
        if self.image_based and (self.lines or self.looked or self.unreadable):
            lines.append(
                "(packages added with rpm-ostree install are not read; they do not change the "
                "version of the system image)"
            )
        elif not system and self.looked and not self.unreadable:
            lines.append("(the history of the system's own updates cannot be read here)")
        return "\n".join(lines)


def system_image_version(
    ostree: Path = OSTREE_BOOTED, files: tuple[Path, ...] = OS_RELEASE
) -> str | None:
    """The version of the image that this system booted, from the booted system's own
    os-release file. Nothing is read without the ostree marker. None: not an image-based
    system, or the version cannot be read. Blocking: run it in a thread."""
    if not os.path.exists(ostree):
        return None
    for path in files:
        try:
            with path.open(errors="replace") as f:
                text = f.read(64 * 1024)
        except OSError:
            continue
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and key == _IMAGE_KEY:
                value = value.strip().strip("\"'").strip()[:_IMAGE_CHARS]
                return value or None
        return None  # the first file that can be read is the one that counts
    return None


def _parse_ts(line: str) -> datetime | None:
    m = _TS.match(line)
    if not m:
        return None
    day, clock, zone = m.groups()
    zone = (zone or "").replace("Z", "+00:00")
    if len(zone) == 5:
        zone = zone[:3] + ":" + zone[3:]
    try:
        value = datetime.fromisoformat(f"{day}T{clock}{zone}")
        return value if value.tzinfo else value.astimezone()  # naive = host local time
    except (ValueError, OverflowError):
        return None


class _TooLarge(Exception):
    pass


def _open(path: Path) -> IO[bytes]:
    """A regular file only: a named pipe in this place would block for ever."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, "not a file")
    return os.fdopen(fd, "rb")


def _pieces(stream: IO[bytes], limit: int) -> Iterator[bytes]:
    """The lines of at most `limit` bytes. Raises _TooLarge when there is more."""
    rest = b""
    skipping = False  # inside a line that is too long
    while chunk := stream.read(min(1024 * 1024, limit + 1)):
        limit -= len(chunk)
        if limit < 0:
            raise _TooLarge
        lines = (rest + chunk).split(b"\n")
        rest = lines.pop()
        if skipping and lines:
            del lines[0]  # the end of that line
            skipping = False
        if skipping or len(rest) > _LONGEST_LINE:
            rest, skipping = b"", True
        yield from lines
    if rest:
        yield rest


def _window_start(f: IO[bytes], size: int, since: datetime) -> tuple[int, bool]:
    """Where to start reading so that everything since `since` is included, going back from
    the end in steps. True: the limit was reached before that time."""
    floor = max(0, size - _READ_BYTES)
    pos = size
    while pos > floor:
        pos = max(floor, pos - _STEP_BYTES)
        f.seek(pos)
        head = f.read(_PEEK_BYTES).split(b"\n")[1 if pos else 0 :]
        times = (_parse_ts(ln[:64].decode(errors="replace")) for ln in head)
        first = next((t for t in times if t is not None), None)
        if first is not None and first < since:
            return pos, False
    return pos, pos > 0


def _read_current(path: Path, since: datetime | None, keep: str) -> tuple[list[str], bool]:
    """(the lines that match `keep`, whether older ones in the window were left out).
    `since` None: the whole file, as far as the limit allows."""
    with _open(path) as f:
        size = os.fstat(f.fileno()).st_size
        if since is None:
            pos, cut = max(0, size - _READ_BYTES), size > _READ_BYTES
        else:
            pos, cut = _window_start(f, size, since)
        f.seek(pos)
        lines = _pieces(f, _READ_BYTES + _STEP_BYTES)  # a little more: the file may grow
        if pos:
            next(lines, None)  # half a line
        return _matching(lines, keep), cut


def _read_rotated(path: Path, keep: str) -> list[str]:
    opener: Callable[[IO[bytes]], IO[bytes]] | None = {
        ".gz": lambda f: cast(IO[bytes], gzip.GzipFile(fileobj=f)),
        ".xz": lambda f: cast(IO[bytes], lzma.LZMAFile(f)),
    }.get(path.suffix)
    with _open(path) as f:
        if opener is None:
            return _matching(_pieces(f, _READ_BYTES), keep)
        with opener(f) as unpacked:
            return _matching(_pieces(unpacked, _READ_BYTES), keep)


def _matching(lines: Iterator[bytes], keep: str) -> list[str]:
    wanted = re.compile(keep.encode())
    return [ln.decode(errors="replace").rstrip("\r") for ln in lines if wanted.search(ln)]


def _rotated(path: Path, since: datetime) -> list[Path]:
    """Rotated files of this log that were written to inside the window, oldest first."""
    name = re.compile(re.escape(path.name) + r"[.-]\d+(\.gz|\.xz)?")
    found: list[tuple[float, Path]] = []
    try:
        with os.scandir(path.parent) as entries:
            for entry in entries:
                if name.fullmatch(entry.name):
                    with suppress(OSError):
                        mtime = entry.stat().st_mtime
                        if mtime >= since.timestamp():
                            found.append((mtime, Path(entry.path)))
    except OSError:  # the read of the log itself says why
        return []
    return [p for _, p in sorted(found)]


def _why(exc: OSError) -> str:
    if isinstance(exc, PermissionError):
        return "no permission"
    return exc.strerror or type(exc).__name__


def _denied(path: Path, exc: OSError) -> str:
    # A folder that may not be entered: name the folder, as nothing is known about the file.
    if isinstance(exc, PermissionError) and not os.access(path.parent, os.X_OK):
        path = path.parent
    return f"{path} ({_why(exc)})"


_KEEP = {
    "apt": "",
    "dnf": r" SUBDEBUG |logging initialized",
    "dnf5": r'RPM callback (verify start|u?n?install stop ")',
    "pacman": r"\[ALPM\] |\] \[PACMAN\]",
    "zypp": r"^[^#|]+\|",
}


def _read_source(kind: str, path: Path, since: datetime, out: Changes) -> list[str] | None:
    """The lines of one history, rotated files first. None: nothing could be read."""
    lines: list[str] = []
    read = False
    rotated = _rotated(path, since)
    if len(rotated) > _ROTATED_FILES:
        out.unreadable.append(f"older rotated files of {path} (only {_ROTATED_FILES} are read)")
    for old in rotated[-_ROTATED_FILES:]:
        try:
            lines += _read_rotated(old, _KEEP[kind])
            read = True
        except _TooLarge:
            out.unreadable.append(f"{old} (more than {_READ_BYTES >> 20} MB unpacked)")
        except PermissionError as exc:
            out.unreadable.append(_denied(old, exc))
        except (OSError, EOFError, lzma.LZMAError, zlib.error) as exc:
            log.debug("skipped %s (%s)", old, type(exc).__name__)  # broken or half written
    try:
        # zypp names no old version: earlier lines of the file say what was there before.
        current, cut = _read_current(path, None if kind == "zypp" else since, _KEEP[kind])
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        out.unreadable.append(_denied(path, exc))
    else:
        lines += current
        read = True
        # zypp's file is read whole for the old versions: missing only if the window is cut.
        first = next(filter(None, map(_parse_ts, current)), None) if kind == "zypp" else None
        if cut and (kind != "zypp" or (first is not None and first >= since)):
            out.unreadable.append(f"{path} before its last {_READ_BYTES >> 20} MB (too large)")
    return lines if read else None


def _order(version: str) -> list[tuple[int, int, str]]:
    """A sort key that is right for the versions seen in practice (not all of rpmvercmp)."""
    return [
        (1, int(part), "") if part.isdigit() and len(part) < 100 else (0, 0, part[:100])
        for part in re.findall(r"\d+|[A-Za-z]+|~", version)
    ]


def _pair(events: list[_Event]) -> list[_Change]:
    """Put the old and the new version of one package together."""
    before: dict[tuple[str, str], list[_Event]] = {}
    for e in events:
        if e.role != "new":
            before.setdefault((e.name, e.arch), []).append(e)
    paired: set[int] = set()
    changes: list[_Change] = []
    seen: set[_Event] = set()
    for e in events:
        if e.role != "new" or e in seen:
            continue
        seen.add(e)
        others = before.get((e.name, e.arch))
        if not others:
            changes.append(_Change(e.verb, e.name, new=e.version))
            continue
        old = others.pop(0)
        paired.add(id(old))
        verb = e.verb
        if verb == "installed":  # this log does not say which kind of change it was
            a, b = old.version, e.version
            epoch_a, _, rest_a = a.rpartition(":")
            epoch_b, _, rest_b = b.rpartition(":")
            key_a = (_order(epoch_a or "0"), _order(rest_a))
            key_b = (_order(epoch_b or "0"), _order(rest_b))
            verb = "reinstalled" if a == b else "downgraded" if key_b < key_a else "updated"
        changes.append(_Change(verb, e.name, old=old.version, new=e.version))
    changes += [
        _Change("removed", e.name, old=e.version)
        for e in events
        if e.role == "removed" and id(e) not in paired
    ]
    return changes


def _nevra(role: str, verb: str, text: str) -> _Event:
    m = _NEVRA.match(text) if len(text) < 500 else None
    if not m:
        return _Event(role, verb, text, "", "")
    epoch = m["epoch"]
    version = f"{epoch}:{m['version']}" if epoch and int(epoch) else m["version"]
    return _Event(role, verb, m["name"], m["arch"], version)


def _apt_transactions(lines: list[str]) -> list[_Transaction]:
    out: list[_Transaction] = []
    fields: dict[str, str] = {}
    for line in [*lines, ""]:
        if line.strip() and not (line.startswith("Start-Date: ") and fields):
            key, sep, value = line.partition(": ")
            if sep:
                fields[key] = value
            continue
        when = _parse_ts("Start-Date: " + fields.get("End-Date", fields.get("Start-Date", "")))
        changes: list[_Change] = []
        for action, verb in _APT_ACTIONS.items():
            for name, versions in _APT_PACKAGE.findall(fields.get(action, "")):
                parts = [p.strip() for p in versions.split(",")]
                name = name.partition(":")[0]
                if verb in ("updated", "downgraded") and len(parts) > 1:
                    changes.append(_Change(verb, name, parts[0], parts[1]))
                elif verb == "removed":
                    changes.append(_Change(verb, name, old=parts[0]))
                else:
                    changes.append(_Change(verb, name, new=parts[0]))
        if when is not None and changes:
            out.append((when, changes))
        fields = {line.partition(": ")[0]: line.partition(": ")[2]} if line.strip() else {}
    return out


def _dnf4_transactions(lines: list[str]) -> list[_Transaction]:
    groups: list[tuple[datetime, list[_Event]]] = []
    fresh = True
    for line in lines:
        m = _DNF4_LINE.search(line)
        if not m or m[1] not in _DNF4_ACTIONS:
            fresh = fresh or "logging initialized" in line
            continue
        when = _parse_ts(line)
        if when is None:
            continue
        events = [] if fresh or not groups or when - groups[-1][0] > _GROUP_GAP else groups.pop()[1]
        groups.append((when, [*events, _nevra(*_DNF4_ACTIONS[m[1]], m[2])]))
        fresh = False
    return [(when, _pair(events)) for when, events in groups]


def _dnf5_transactions(lines: list[str]) -> list[_Transaction]:
    groups: list[tuple[datetime, list[_Event]]] = []
    process = ""
    verified = False  # packages are checked before a transaction: the next one begins
    for line in lines:
        m = _DNF5_LINE.search(line)
        if not m:
            continue
        number, verify, action, package = m.groups()
        if verify:
            verified = True
            continue
        when = _parse_ts(line)
        if when is None:
            continue
        if verified or number != process or not groups or when - groups[-1][0] > _GROUP_GAP:
            groups.append((when, []))
        process, verified = number, False
        role, verb = ("new", "installed") if action == "install" else ("removed", "removed")
        groups[-1] = (when, groups[-1][1])
        groups[-1][1].append(_nevra(role, verb, package))
    return [(when, _pair(events)) for when, events in groups]


def _pacman_transactions(lines: list[str]) -> list[_Transaction]:
    out: list[_Transaction] = []
    fresh = True
    for line in lines:
        m = _PACMAN_LINE.search(line)
        if not m:
            fresh = fresh or "transaction started" in line or "[PACMAN]" in line
            continue
        when = _parse_ts(line)
        if when is None:
            continue
        verb, name, versions = m.groups()
        old, arrow, new = versions.partition(" -> ")
        if verb == "removed":
            change = _Change(verb, name, old=old)
        elif arrow:
            change = _Change("updated" if verb == "upgraded" else verb, name, old, new)
        else:
            change = _Change(verb, name, new=old)
        changes = [] if fresh or not out or when - out[-1][0] > _GROUP_GAP else out.pop()[1]
        out.append((when, [*changes, change]))
        fresh = False
    return out


def _zypp_transactions(lines: list[str]) -> list[_Transaction]:
    out: list[_Transaction] = []
    known: dict[tuple[str, str], str] = {}
    fresh = True
    for line in lines:
        fields = line.split("|")
        action = fields[1].strip() if len(fields) > 1 else ""
        if action == "command":
            fresh = True
        if action not in ("install", "remove") or len(fields) < 5:
            continue
        when = _parse_ts(line)
        if when is None:
            continue
        name, version, key = fields[2], fields[3], (fields[2], fields[4])
        if action == "remove":
            known.pop(key, None)
            change = _Change("removed", name, old=version)
        else:
            old = known.get(key)
            known[key] = version
            if old is None:
                change = _Change("installed", name, new=version)
            else:
                pair = [
                    _Event("removed", "", name, "", old),
                    _Event("new", "installed", name, "", version),
                ]
                change = _pair(pair)[0]
        if fresh or not out or when - out[-1][0] > _GROUP_GAP:
            out.append((when, [change]))
        else:
            out[-1] = (when, [*out[-1][1], change])
        fresh = False
    return out


_PARSERS = {
    "apt": _apt_transactions,
    "dnf": _dnf4_transactions,
    "dnf5": _dnf5_transactions,
    "pacman": _pacman_transactions,
    "zypp": _zypp_transactions,
}


def _item(change: _Change, versions: bool) -> str:
    name = change.name[:_FIELD_CHARS]
    old, new = change.old[:_FIELD_CHARS], change.new[:_FIELD_CHARS]
    text = f"{change.verb} {name}"
    if not versions:
        return text
    if old and new and old != new:
        return f"{text} {old} -> {new}"
    return f"{text} {new or old}".rstrip()


def _render(when: datetime, source: str, changes: list[_Change]) -> str:
    line = f"{when.astimezone().isoformat(timespec='seconds')} {source}: "
    items: list[str] = []
    length = len(line)
    for i, change in enumerate(changes):
        item = _item(change, i < _FULL_ITEMS)
        if items and length + len(item) + 2 > _LINE_CHARS:
            items.append(f"and {len(changes) - i} more")
            break
        items.append(item)
        length += len(item) + 2
    return line + "; ".join(items)


def _logged_changes(
    since: datetime, profiles: Path, logs: dict[str, Path], out: Changes
) -> list[tuple[datetime, str]]:
    """NixOS switches and the package logs, as (time, line)."""
    found: list[tuple[datetime, str]] = []
    generations = nixos_generations(profiles)
    if generations:
        out.looked.append("NixOS generations")
    for number, when, target in generations:
        if when >= since:
            shown = when.astimezone().isoformat(timespec="seconds")
            found.append((when, f"{shown} NixOS generation {number} switched -> {target}"))
    for kind, when, changes in logged_transactions(since, logs, out):
        source = "dnf" if kind == "dnf5" else kind
        if changes and when >= since:
            found.append((when, _render(when, source, changes)))
    return found


def logged_transactions(
    since: datetime, logs: dict[str, Path], out: Changes
) -> list[tuple[str, datetime, list[_Change]]]:
    """(kind of log, time, changes) of every transaction of the package logs that may be
    since `since`; notes in `out` what was read and what could not be. Blocks: in a thread."""
    found: list[tuple[str, datetime, list[_Change]]] = []
    for kind, path in logs.items():
        lines = _read_source(kind, path, since, out)
        if lines is None:
            continue
        out.looked.append(_SOURCE_NAMES.get(kind, kind))
        found += [(kind, when, changes) for when, changes in _PARSERS[kind](lines)]
    return found


async def rpm_transactions(exe: str, since: datetime, out: Changes) -> list[_Transaction] | None:
    """The time of installation of every package, for systems whose log cannot be read.
    None: the database has no package at all, as where `rpm` is only a tool (Debian). What
    could not be asked is noted in `out.unreadable`."""
    argv = [exe, "-qa", "--qf", r"%{INSTALLTIME}|%{NAME}|%{VERSION}-%{RELEASE}\n"]
    try:
        got = await run_bounded(
            argv, timeout_s=_RPM_TIMEOUT_S, max_line=4096, max_lines=200_000, env={"LC_ALL": "C"}
        )
    except TimeoutError:
        out.unreadable.append(f"the RPM database (no answer in {_RPM_TIMEOUT_S:g} s)")
        return []
    except OSError as exc:
        out.unreadable.append(f"the RPM database (cannot run rpm: {_why(exc)})")
        return []
    if got.returncode != 0 or got.truncated:
        said = "too much output" if got.truncated else f"rpm returned {got.returncode}"
        out.unreadable.append(f"the RPM database ({said})")
        return []
    if not got.lines:
        return None
    return await asyncio.to_thread(_rpm_groups, got.lines, since)


def _rpm_groups(raw: list[bytes | LongLine], since: datetime) -> list[_Transaction]:
    installed: list[tuple[float, str, str]] = []
    for line in raw:
        if isinstance(line, LongLine):
            continue
        fields = line.decode(errors="replace").split("|")
        if len(fields) != 3 or fields[1] == "gpg-pubkey" or not fields[0].isdigit():
            continue
        if since.timestamp() <= int(fields[0]) < 2**33:
            installed.append((int(fields[0]), fields[1], fields[2]))
    groups: list[tuple[datetime, list[_Change]]] = []
    for seconds, name, version in sorted(installed):
        when = datetime.fromtimestamp(seconds, UTC)
        changes = [] if not groups or when - groups[-1][0] > _RPM_GAP else groups.pop()[1]
        changes.append(_Change("installed or updated", name, new=version))
        groups.append((when, changes))
    return groups


def _render_image(when: datetime, old: str, new: str) -> str:
    return f"{when.astimezone().isoformat(timespec='seconds')} {SYSTEM_IMAGE}: {old} -> {new}"


def rpm_reads_logs(read: list[str]) -> bool:
    """Whether one of the logs of the systems with rpm was read (`Changes.looked`)."""
    return bool({_SOURCE_NAMES.get(kind, kind) for kind in _RPM_LOGS} & set(read))


async def recent_changes(
    since: datetime,
    profiles: Path = NIX_PROFILES,
    logs: dict[str, Path] | None = None,
    ostree: Path = OSTREE_BOOTED,
    journal: Journal | None = None,
    images: Iterable[tuple[datetime, str, str]] = (),  # recorded: (boot time, old, new)
    files: tuple[Path, ...] = OS_RELEASE,
) -> Changes:
    """NixOS switches, package manager history, Snap and Flatpak since `since`, oldest first,
    and what was looked at. Files are read in a thread."""
    from .appchanges import app_changes  # it builds on this module

    out = Changes(image_based=await asyncio.to_thread(os.path.exists, ostree))
    found: list[tuple[datetime, str]] = []
    if out.image_based:
        if await asyncio.to_thread(system_image_version, ostree, files):
            out.looked.append(SYSTEM_IMAGE)
        else:
            out.image_unknown = True
        # Only what the boot changed: an update that waits for a restart is not in this list.
        found += [
            (when, _render_image(when, old, new)) for when, old, new in images if when >= since
        ]
    logs = PACKAGE_LOGS if logs is None else logs
    found += await asyncio.to_thread(_logged_changes, since, profiles, logs, out)
    # On a system made from an image the times in the database are those of the build.
    if not out.image_based and not rpm_reads_logs(out.looked) and (exe := shutil.which("rpm")):
        unread = len(out.unreadable)
        installed = await rpm_transactions(exe, since, out)
        found += [(when, _render(when, "rpm", changes)) for when, changes in installed or []]
        if installed is not None and len(out.unreadable) == unread:
            out.looked.append(_RPM_DATABASE)
            # The database stands in for the logs of these systems that may not be read.
            covered = {str(p) for k, p in logs.items() if k in _RPM_LOGS}
            covered |= {str(Path(p).parent) for p in covered}
            out.unreadable = [u for u in out.unreadable if u.split(" (")[0] not in covered]
    # Last: a log of the system is what decides above whether rpm is asked.
    for source in await app_changes(since, journal or Journal()):
        if source.why_not:
            out.unreadable.append(f"{source.name} ({source.why_not})")
        else:
            out.looked.append(source.name)
        found += [(when, _render(when, label, items)) for when, label, items in source.groups]
    out.lines = [line for _, line in sorted(found, key=lambda item: item[0])]
    return out


# -- default routes ---------------------------------------------------------------------

_RTF_UP = 0x0001
_RTF_REJECT = 0x0200


@dataclass(frozen=True)
class Route:
    family: int  # 4 or 6
    gateway: str | None
    interface: str
    metric: int


def _usable(flags: str, interface: str) -> bool:
    value = int(flags, 16)
    return interface != "lo" and bool(value & _RTF_UP) and not value & _RTF_REJECT


def _ipv4_route(f: list[str]) -> tuple[bool, Route] | None:
    """(whether the mask is empty too, route) for a row that leads to 0.0.0.0."""
    if len(f) < 3 or f[1] != "00000000" or not _usable(f[3] if len(f) > 3 else "1", f[0]):
        return None
    gateway = None
    if f[2] != "00000000":
        gateway = ".".join(str(int(f[2][i : i + 2], 16)) for i in (6, 4, 2, 0))
    metric = int(f[6]) if len(f) > 6 else 0
    return (len(f) <= 7 or f[7] == "00000000"), Route(4, gateway, f[0], metric)


def _ipv6_route(f: list[str]) -> Route | None:
    if len(f) < 10 or f[0] != "0" * 32 or f[1] != "00" or not _usable(f[8], f[9]):
        return None
    gateway = None
    if f[4] != "0" * 32:
        gateway = str(ipaddress.IPv6Address(bytes.fromhex(f[4])))
    return Route(6, gateway, f[9], int(f[5], 16))


def default_routes(proc: Path = Path("/proc")) -> list[Route] | None:
    """The default routes of both families, lowest metric first. None: no table can be read."""
    whole: list[Route] = []
    halves: list[Route] = []  # 0.0.0.0/1 of a VPN: counts only when there is no other
    six: list[Route] = []
    readable = False
    try:
        with (proc / "net" / "route").open(errors="replace") as f:
            next(f, None)
            for row in f:
                with suppress(ValueError):
                    if found := _ipv4_route(row.split()):
                        (whole if found[0] else halves).append(found[1])
        readable = True
    except OSError:
        pass
    try:
        with (proc / "net" / "ipv6_route").open(errors="replace") as f:
            for row in f:
                with suppress(ValueError):
                    if route := _ipv6_route(row.split()):
                        six.append(route)
        readable = True
    except OSError:
        pass
    if not readable:
        return None
    return sorted(dict.fromkeys([*(whole or halves), *six]), key=lambda r: (r.family, r.metric))
