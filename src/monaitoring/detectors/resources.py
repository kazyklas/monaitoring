"""Resources: disk, memory, GPU temperature, and OOM kills.

Kills are read from the journal (kernel, systemd-oomd, earlyoom). The kernel's own counter
catches the kernel kills the journal does not show.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path

from ..config import ResourcesDetector as ResourcesSettings
from ..disks import DiskProblem
from ..host import Journal, VitalsReader
from ..memstat import read_vmstat
from ..models import Severity, Signal, SignalStatus, utcnow
from ..oomkills import GREP, parse_kill
from .pressure import MEMORY_MARKER

OOM_SOURCE = "oom"
OOM_TTL_S = 1800  # an OOM kill is an event: its incident closes quietly after 30 min
_KILLED = re.compile(r"Killed process (\d+) \(([^)]{1,64})\)")


def _disk_problems(problems: list[DiskProblem], now: datetime) -> list[Signal]:
    """A path that hangs or cannot be read, under the same key as a full disk. One that has
    not answered yet says nothing: not fine, and not broken."""
    return [
        Signal(
            source="disk",
            subject=p.path,
            status=SignalStatus.FAILING,
            message=f"disk {p.path} {p.reason}",
            severity=Severity.MAJOR,
            ts=now,
            retitle=True,
        )
        for p in problems
        if p.kind != "waiting"
    ]


class ResourcesDetector:
    name = "resources"

    def __init__(
        self,
        cfg: ResourcesSettings,
        disk_paths: list[str],
        *,
        reader: VitalsReader | None = None,
        journal: Journal | None = None,
        redact: Callable[[str], str] = str,
        memory_users: Callable[[], Awaitable[str]] | None = None,
        proc: Path = Path("/proc"),
    ) -> None:
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader or VitalsReader(disk_paths)
        self.journal = journal if cfg.oom else None
        self._oom_since: datetime | None = None
        self.memory_users = memory_users
        self._users: str | None = None  # named once per problem, kept while memory is high
        self.proc = proc
        self._kill_count: int | None = None
        self._unnamed = 0  # kernel kills waiting one check for their journal line

    async def check(self) -> list[Signal]:
        now = utcnow()
        v = await self.reader.read()
        out: list[Signal] = []
        for d in v.disks:
            full = d.percent > self.cfg.disk_percent
            out.append(
                Signal(
                    source="disk",
                    subject=d.path,
                    status=SignalStatus.FAILING if full else SignalStatus.OK,
                    message=f"disk {d.path} is {d.percent:.0f}% full"
                    if full
                    else f"{d.percent:.0f}% used",
                    severity=Severity.CRITICAL if d.percent >= 98 else Severity.MAJOR,
                    ts=now,
                    cause_marker="disk-full" if full else None,
                    details={"percent": d.percent, "total_bytes": d.total_bytes},
                    retitle=True,
                )
            )
        out += _disk_problems(v.disk_problems, now)
        if v.memory_percent is not None:
            high = v.memory_percent > self.cfg.memory_percent
            if not high:
                self._users = None
            elif self._users is None and self.memory_users is not None:
                self._users = await self.memory_users()
            users = f". Most memory: {self._users}" if high and self._users else ""
            out.append(
                Signal(
                    source="memory",
                    subject="ram",
                    status=SignalStatus.FAILING if high else SignalStatus.OK,
                    message=f"memory {v.memory_percent:.0f}% used{users}",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker=MEMORY_MARKER if high else None,
                    details={"percent": v.memory_percent},
                )
            )
        for g in v.gpus:
            if g.temperature_c is None:
                continue
            hot = g.temperature_c > self.cfg.gpu_temp_c
            out.append(
                Signal(
                    source="gpu",
                    subject=g.name,
                    status=SignalStatus.FAILING if hot else SignalStatus.OK,
                    message=f"GPU at {g.temperature_c:.0f} °C" if hot else "temperature ok",
                    severity=Severity.MAJOR,
                    ts=now,
                    details={"temperature_c": g.temperature_c},
                )
            )
        out += await self._oom(now)
        return out

    async def _oom(self, now: datetime) -> list[Signal]:
        if not self.cfg.oom:
            return []
        # Read the counter before the journal: a kill in between shows up in the next check.
        counted = read_vmstat(self.proc, "oom_kill")
        rose = 0
        if counted is not None:
            if self._kill_count is not None:
                rose = max(0, counted[0] - self._kill_count)
            self._kill_count = counted[0]
        kills: dict[str, tuple[str, str]] = {}  # subject -> (message, journal line)
        named = False
        if self.journal is not None and self.journal.available:
            since = self._oom_since or now - timedelta(seconds=self.interval_s)
            self._oom_since = now
            lines = await self.journal.read(
                since=since, until=now, grep="Killed process [0-9]+ \\(", lines=200
            )
            for line in lines or []:
                m = _KILLED.search(line)
                if m:
                    named = True
                    message = f"out of memory: kernel killed {m.group(2)}"
                    kills.setdefault(m.group(2), (message, line))
            for entry in await self.journal.entries(since=since, until=now, grep=GREP) or []:
                kill = parse_kill(entry)
                if kill:
                    kills.setdefault(kill[0], (kill[1], entry["message"]))
        unnamed, self._unnamed = self._unnamed, 0
        if not named:
            self._unnamed = rose
            if unnamed:
                processes = "1 process" if unnamed == 1 else f"{unnamed} processes"
                message = f"out of memory: the kernel killed {processes} (not named in the journal)"
                kills.setdefault("unknown process", (message, ""))
        return [
            Signal(
                source=OOM_SOURCE,
                subject=subject,
                status=SignalStatus.FAILING,
                message=message,
                severity=Severity.MAJOR,
                ts=now,
                cause_marker="oom",
                # Redact before cutting: half a secret no longer looks like one.
                details={"line": self.redact(line)[-300:]} if line else {},
            )
            for subject, (message, line) in kills.items()
        ]
