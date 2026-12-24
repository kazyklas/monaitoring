"""Read-only views of the host: resource vitals, the journal, recorded NixOS switches.

Vitals come from /proc and statvfs, so they work unprivileged and in a container with the
host's /proc. The journal is read with `journalctl` (fixed arguments, no shell, validated
unit names), which works with the `systemd-journal` group and needs no native bindings.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import time
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from .disks import WAIT_S, DiskProblem, DiskReader, DiskUsage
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

log = logging.getLogger(__name__)

_UNIT_RE = re.compile(r"^[A-Za-z0-9:_.\\@-]{1,256}$")
_MATCH_RE = re.compile(r"_[A-Z_]+=[a-z-]+")
MATCH_FIELDS = frozenset(
    {"_TRANSPORT", "_SYSTEMD_USER_UNIT", "_SYSTEMD_OWNER_UID", "SYSLOG_IDENTIFIER"}
    | {"CONTAINER_NAME"}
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


class GpuInfo(BaseModel):
    name: str
    temperature_c: float | None
    memory_used_mb: float | None
    memory_total_mb: float | None
    utilization_percent: float | None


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
    disk_problems: list[DiskProblem] = []  # watched paths that are not in `disks`


class VitalsReader:
    """Keeps the previous /proc/stat sample so CPU percent is over the last interval."""

    def __init__(
        self,
        disk_paths: list[str] | None = None,
        proc: Path = Path("/proc"),
        disks: DiskReader | None = None,
    ) -> None:
        self.proc = proc
        # Shared between readers, so that a hung path has one thread and not one per reader.
        self.disks = disks or DiskReader(disk_paths or ["/"])
        self._last_cpu: tuple[float, float] | None = None
        self._gpu_cache: tuple[float, list[GpuInfo]] | None = None
        self.gpu_failed = False  # nvidia-smi is there and gave no answer the last time
        self._swap_rate = SwapRate(min_s=5, max_age_s=120)

    def _cpu_percent(self) -> float | None:
        try:
            fields = (self.proc / "stat").read_text().splitlines()[0].split()[1:]
        except (OSError, IndexError):
            return None
        values = [float(v) for v in fields]
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values[:8])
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
        return total, total - avail

    async def _gpus(self) -> list[GpuInfo]:
        now = time.monotonic()
        if self._gpu_cache and now - self._gpu_cache[0] < 30:
            return self._gpu_cache[1]
        found = await read_nvidia_smi()
        self.gpu_failed = found is None
        gpus = found or []
        self._gpu_cache = (now, gpus)
        return gpus

    async def read(self, disk_wait_s: float = WAIT_S) -> Vitals:
        disks, disk_problems = await self.disks.read(disk_wait_s)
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
        return Vitals(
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
            disks=disks,
            disk_problems=disk_problems,
            gpus=await self._gpus(),
            uptime_s=uptime,
            last_switch=last_nixos_switch(),
        )


async def read_nvidia_smi(timeout_s: float = 5) -> list[GpuInfo] | None:
    """The cards: none without nvidia-smi, None when it is there and fails."""
    exe = shutil.which("nvidia-smi")
    if exe is None:
        return []
    out = await _run(
        [
            exe,
            "--query-gpu=name,temperature.gpu,memory.used,memory.total,utilization.gpu",
            "--format=csv,noheader,nounits",
        ],
        timeout_s,
    )
    if out is None:
        return None
    gpus: list[GpuInfo] = []
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 5:
            continue
        gpus.append(
            GpuInfo(
                name=parts[0],
                temperature_c=_num(parts[1]),
                memory_used_mb=_num(parts[2]),
                memory_total_mb=_num(parts[3]),
                utilization_percent=_num(parts[4]),
            )
        )
    return gpus


def _num(text: str) -> float | None:
    try:
        return float(text)
    except ValueError:
        return None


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
            argv.append(f"--until=@{int(until.timestamp())}")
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
        """Journal entries as dicts (unit, user_unit, owner_uid, identifier, transport,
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
            "--output-fields=_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,_SYSTEMD_OWNER_UID,SYSLOG_IDENTIFIER,"
            "MESSAGE,PRIORITY,_TRANSPORT,CONTAINER_NAME",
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
                "identifier": str(raw.get("SYSLOG_IDENTIFIER") or ""),
                "transport": str(raw.get("_TRANSPORT") or ""),
                "container": str(raw.get("CONTAINER_NAME") or ""),
                "message": message,
                "ts": str(raw.get("__REALTIME_TIMESTAMP") or "0"),
            }
        )
    return entries[::-1], long


def describe(obj: Any) -> str:
    """Compact `key=value` lines for a mapping (used for unit properties)."""
    if isinstance(obj, dict):
        return "\n".join(f"{k}={v}" for k, v in obj.items())
    return str(obj)


# -- recorded system changes ------------------------------------------------------------

PACKAGE_LOGS = {
    "apt": Path("/var/log/apt/history.log"),
    "dnf": Path("/var/log/dnf.rpm.log"),
    "pacman": Path("/var/log/pacman.log"),
}
_LOG_TAIL_BYTES = 512 * 1024
_PACMAN_TS = re.compile(r"^\[(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:[+-]\d{4}|Z)?)\]")
_DNF_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)\s")


def _tail(path: Path) -> str:
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _LOG_TAIL_BYTES))
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def _parse_ts(text: str) -> datetime | None:
    text = text.replace(" ", "T", 1)
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    try:
        value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return value if value.tzinfo else value.astimezone()  # naive = host local time


def package_changes(since: datetime, logs: dict[str, Path] | None = None) -> list[str]:
    """Package manager history since `since`: one line per transaction or package action."""
    out: list[str] = []
    for kind, path in (logs or PACKAGE_LOGS).items():
        text = _tail(path)
        if not text:
            continue
        if kind == "apt":
            for block in text.split("\n\n"):
                fields = dict(ln.split(": ", 1) for ln in block.strip().splitlines() if ": " in ln)
                when = _parse_ts(re.sub(r"\s+", " ", fields.get("Start-Date", "")).strip())
                if when is None or when < since:
                    continue
                for action in ("Install", "Upgrade", "Remove", "Purge"):
                    if action in fields:
                        pkgs = fields[action]
                        out.append(f"apt {when.isoformat(timespec='seconds')} {action}: {pkgs}")
            continue
        pattern = _PACMAN_TS if kind == "pacman" else _DNF_TS
        for line in text.splitlines():
            m = pattern.match(line)
            if not m:
                continue
            when = _parse_ts(m.group("ts"))
            if when is None or when < since:
                continue
            rest = line[m.end() :].strip()
            if kind == "pacman" and not rest.startswith("[ALPM]"):
                continue
            if kind == "dnf" and not re.search(
                r"\b(Upgrade|Upgraded|Install|Erase|Reinstall|Downgrade)\b", rest
            ):
                continue
            out.append(f"{kind} {when.isoformat(timespec='seconds')} {rest}")
    return out


def recent_changes(
    since: datetime, profiles: Path = NIX_PROFILES, logs: dict[str, Path] | None = None
) -> list[str]:
    """NixOS switches and package manager history since `since`, oldest first per source."""
    lines = [
        f"NixOS generation {n} switched at {t.isoformat(timespec='seconds')} -> {p}"
        for n, t, p in nixos_generations(profiles)
        if t >= since
    ]
    return lines + package_changes(since, logs)
