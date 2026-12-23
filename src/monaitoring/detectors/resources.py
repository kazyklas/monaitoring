"""Resources: disk, memory, GPU temperature, and OOM kills from the kernel journal."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timedelta

from ..config import ResourcesDetector as ResourcesSettings
from ..host import Journal, VitalsReader
from ..models import Severity, Signal, SignalStatus, utcnow

OOM_SOURCE = "oom"
OOM_TTL_S = 1800  # an OOM kill is an event: its incident closes quietly after 30 min
_KILLED = re.compile(r"Killed process (\d+) \(([^)]{1,64})\)")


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
    ) -> None:
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader or VitalsReader(disk_paths)
        self.journal = journal if cfg.oom else None
        self._oom_since: datetime | None = None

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
                )
            )
        if v.memory_percent is not None:
            high = v.memory_percent > self.cfg.memory_percent
            out.append(
                Signal(
                    source="memory",
                    subject="ram",
                    status=SignalStatus.FAILING if high else SignalStatus.OK,
                    message=f"memory {v.memory_percent:.0f}% used",
                    severity=Severity.MAJOR,
                    ts=now,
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
        if self.journal is None or not self.journal.available:
            return []
        since, self._oom_since = self._oom_since or now - timedelta(seconds=self.interval_s), now
        lines = await self.journal.read(
            since=since, until=now, grep="Killed process [0-9]+ \\(", lines=200
        )
        out: list[Signal] = []
        seen: set[str] = set()
        for line in lines or []:
            m = _KILLED.search(line)
            if not m or m.group(2) in seen:
                continue
            seen.add(m.group(2))
            out.append(
                Signal(
                    source=OOM_SOURCE,
                    subject=m.group(2),
                    status=SignalStatus.FAILING,
                    message=f"out of memory: kernel killed {m.group(2)}",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker="oom",
                    # Redact before cutting: half a secret no longer looks like one.
                    details={"line": self.redact(line)[-300:]},
                )
            )
        return out
