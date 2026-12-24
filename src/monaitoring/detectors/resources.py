"""Resources: disk, memory, GPU temperature, and OOM kills.

Kills are read from the journal (kernel, systemd-oomd, earlyoom). The kernel's own counter
catches the kernel kills the journal does not show. It says so only after the journal could be
read, or when the time of the kill is too old to be read at all.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime
from functools import partial
from pathlib import Path

from ..config import ResourcesDetector as ResourcesSettings
from ..containers import ContainerClient
from ..disks import DiskProblem
from ..host import Journal, Vitals, VitalsReader
from ..memstat import read_vmstat
from ..models import Severity, Signal, SignalStatus, utcnow
from ..oomkills import (
    GREP,
    KERNEL_GREP,
    Context,
    find_kill,
    killed_pid,
    parse_context,
    why,
)
from ..usage import container_names, label, owner_of
from .journalwatch import LogPosition, LogRead, logged_at
from .pressure import MEMORY_MARKER

OOM_SOURCE = "oom"
OOM_TTL_S = 1800  # an OOM kill is an event: its incident closes quietly after 30 min
CONTEXTS = 200  # lines about kills that wait for their "Killed process" line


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
        health: list[LogRead] | None = None,
        position: LogPosition | None = None,
        containers: ContainerClient | None = None,
    ) -> None:
        self.containers = containers
        self._contexts: dict[int, Context] = {}  # pid -> what the kernel said before its kill
        self.redact = redact
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.reader = reader or VitalsReader(disk_paths)
        self.journal = journal if cfg.oom else None
        self._kernel_read = LogRead("kernel kills", cfg.interval_s)
        self._daemon_read = LogRead("systemd-oomd and earlyoom kills", cfg.interval_s)
        self._health = [] if health is None else health  # the reads made, for the watch
        self.position = position
        if position is not None and self.journal is not None and self.journal.available:
            for log_read in (self._kernel_read, self._daemon_read):
                position.follow(log_read, utcnow())
        self.memory_users = memory_users
        self._users: str | None = None  # named once per problem, kept while memory is high
        self.proc = proc
        self._kill_count: int | None = None
        self.last: Vitals | None = None  # what the last check read
        # Kernel kills waiting for their journal line: (when counted, how many).
        self._unnamed: list[tuple[datetime, int]] = []

    async def check(self) -> list[Signal]:
        now = utcnow()
        v = self.last = await self.reader.read()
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

    @property
    def names_kills(self) -> bool:
        """Kernel kills are read from the journal, so they have names."""
        journal = self.journal
        return journal is not None and journal.available and not self._kernel_read.failures

    @property
    def counts_kills(self) -> bool:
        return self._kill_count is not None

    def handed_over(self) -> None:
        """The engine has the signals of the last check: how far it read can be saved."""
        self._kernel_read.confirm()
        self._daemon_read.confirm()
        if self.position is not None:
            self.position.save(utcnow())

    def _earlier(self, logged: datetime, now: datetime) -> tuple[str, dict[str, str]]:
        return self.position.earlier(logged, now) if self.position is not None else ("", {})

    async def _read(
        self, log_read: LogRead, now: datetime, **query: object
    ) -> list[dict[str, str]]:
        assert self.journal is not None
        if log_read not in self._health:
            self._health.append(log_read)
        fetch = partial(self.journal.entries, **query)  # type: ignore[arg-type]
        return await log_read.read(now, lambda since, until: fetch(since=since, until=until)) or []

    def _count_unnamed(self, now: datetime, rose: int, named: bool, complete: bool) -> int:
        """How many counted kills to report as unnamed now."""
        new = [(now, rose)] if rose else []
        if named:
            self._unnamed = [] if complete else new
            return 0
        if complete:
            due, self._unnamed = self._unnamed, new  # one check for the line to arrive
        else:
            # Its line may still be read, unless the time of the kill is out of reach.
            waiting = self._unnamed + new
            due = [k for k in waiting if now - k[0] > self._kernel_read.limit]
            self._unnamed = waiting[len(due) :]
        return sum(n for _, n in due)

    async def _names(self, contexts: Iterable[Context]) -> dict[str, str]:
        """Of the containers, if one of them was hit. Asked once for all kills: an engine on a
        computer without memory can take its time."""
        owners = [owner_of(_folders(path)) for c in contexts for path in (c.task, c.full)]
        if any(o is not None and o.kind == "container" for o in owners):
            return await container_names(self.containers)
        return {}

    def _blame(
        self, name: str, context: Context, names: dict[str, str]
    ) -> tuple[str, dict[str, str]]:
        """(the message, details) of a kernel kill about which the kernel said more."""
        task = owner_of(_folders(context.task))
        full = owner_of(_folders(context.full))
        of, subject = label(task, names) if task else ("", "")
        details: dict[str, str] = {}
        if task and task.kind != "other":
            details = {"of": subject, "of_kind": task.kind}
        above = label(full, names)[0] if full else _last(context.full)
        own = full == task if full else context.full == context.task
        message = f"out of memory: the kernel killed {name}{why(context, of, above, own)}"
        return self.redact(message), {k: self.redact(v) for k, v in details.items()}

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
        blamed: dict[str, dict[str, str]] = {}  # subject -> what else is known
        contexts: dict[str, Context] = {}  # subject -> what the kernel said before its kill
        by_name: set[str] = set()  # the subjects that are what was killed
        named = False
        written: dict[str, datetime] = {}  # when the newest line about a kill was written

        def seen(subject: str, entry: dict[str, str]) -> None:
            logged = logged_at(entry, now)
            written[subject] = max(logged, written.get(subject, logged))

        complete = True  # the journal has said all it can about the kills counted so far
        if self.journal is not None and self.journal.available:
            lines = await self._read(
                self._kernel_read,
                now,
                grep=KERNEL_GREP,
                lines=400,
                matches=("_TRANSPORT=kernel",),  # anybody can log the words
            )
            complete = self._kernel_read.complete
            for entry in lines:
                if entry["transport"] == "kernel" and (said := parse_context(entry["message"])):
                    self._contexts[said.pid] = said
                    while len(self._contexts) > CONTEXTS:
                        del self._contexts[next(iter(self._contexts))]
                    continue
                kill = find_kill(entry)
                if kill:
                    named = True
                    by_name.add(kill[0])
                    seen(kill[0], entry)
                    pid = killed_pid(entry["message"])
                    context = self._contexts.pop(pid, None) if pid is not None else None
                    if kill[0] in kills:
                        continue
                    kills[kill[0]] = kill[1], entry["message"]
                    blamed[kill[0]] = {"killed_at": logged_at(entry, now).isoformat()}
                    if context is not None:
                        contexts[kill[0]] = context
            names = await self._names(contexts.values())
            for subject, context in contexts.items():
                message, more = self._blame(subject, context, names)
                kills[subject] = message, kills[subject][1]
                blamed[subject] |= more
            for entry in await self._read(self._daemon_read, now, grep=GREP):
                kill = find_kill(entry)
                if kill:
                    by_name.add(kill[0])
                    seen(kill[0], entry)
                    kills.setdefault(kill[0], (kill[1], entry["message"]))
        found: dict[str, tuple[str, dict[str, str]]] = {}  # subject -> (message, details)
        for subject, (message, line) in kills.items():
            earlier, more = self._earlier(written[subject], now)
            # Redact before cutting: half a secret no longer looks like one.
            details = {"line": self.redact(line)[-300:]} | blamed.get(subject, {}) | more
            found[subject] = (message + earlier, details)
        unnamed = self._count_unnamed(now, rose, named, complete)
        if unnamed:
            processes = "1 process" if unnamed == 1 else f"{unnamed} processes"
            lost = not complete or self._kernel_read.lost
            why = "the system log could not be read" if lost else "not named in the journal"
            message = f"out of memory: the kernel killed {processes} ({why})"
            found.setdefault("unknown process", (message, {}))
        if complete:
            self._kernel_read.lost = False
        return [
            Signal(
                source=OOM_SOURCE,
                subject=subject,
                status=SignalStatus.FAILING,
                message=message,
                severity=Severity.MAJOR,
                ts=now,
                cause_marker="oom",
                headline=subject in by_name,
                details=details,
            )
            for subject, (message, details) in found.items()
        ]


def _folders(path: str) -> tuple[str, ...]:
    return tuple(p for p in path.split("/") if p not in ("", ".."))


def _last(path: str) -> str:
    folders = _folders(path)
    return folders[-1] if folders else ""
