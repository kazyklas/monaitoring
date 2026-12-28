"""Kills for lack of memory, read from the journal: by the kernel, systemd-oomd and earlyoom.

The resources detector reports them by name, and the journal detector leaves the same lines
out. Both ask here, so they cannot disagree. systemd-oomd and earlyoom kill before the kernel
would, so the kernel writes no "Killed process" line for them. Their formats are those of
systemd (src/oom/oomd-manager.c, src/core/cgroup.c) and earlyoom (kill.c).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# For `journalctl --grep`: narrows the lines down, `parse_kill` decides.
GREP = r"due to memory|systemd-oomd killed|sending SIG(TERM|KILL) to process"

# Up to systemd 259 "Killed <cgroup> due to", newer "Marked <cgroup> for killing due to".
_OOMD = re.compile(r"(?:Killed (/\S+)|Marked (/\S+) for killing) due to memory (?:pressure|used)")
# Written by the service manager itself, also for kills by a systemd-oomd rule.
_MANAGER = re.compile(r"(\S+): systemd-oomd killed (?:\d+|some) process")
_EARLYOOM = re.compile(r'sending (SIGTERM|SIGKILL) to process \d+ uid \d+ "(.{1,64}?)": ')

_KILLED = re.compile(r"Killed process \d+ \(([^)]{1,64})\)")
# Kernels before 5.1 announce the kill in a line of its own, before the "Killed process" one.
_ANNOUNCED = re.compile(
    r"[Oo]ut of memory.{0,40}: Kill process \d+ \(.{1,64}?\) score \d+ or sacrifice child"
)


def find_kill(entry: dict[str, str]) -> tuple[str, str] | None:
    """(what was killed, message), or None. Of the kernel only its own lines are believed:
    anybody can log these words."""
    if entry["transport"] == "kernel":
        m = _KILLED.search(entry["message"])
        return (m[1], f"out of memory: kernel killed {m[1]}") if m else None
    return parse_kill(entry)


def is_reported_kill(entry: dict[str, str]) -> bool:
    """Whether this line belongs to a kill that is reported by the name of what was killed."""
    if entry["transport"] == "kernel" and _ANNOUNCED.search(entry["message"]):
        return True
    return find_kill(entry) is not None


def parse_kill(entry: dict[str, str]) -> tuple[str, str] | None:
    """(what was killed, message), or None. Only the daemons themselves are believed: the
    unit is set by journald, so another program cannot raise an incident by printing one of
    these lines. That is why the user managers' lines are not read: every program of a user
    carries the same `user@N.service`."""
    unit, message = entry["unit"], entry["message"]
    if unit == "systemd-oomd.service" and (m := _OOMD.match(message)):
        name = (m[1] or m[2]).rstrip("/").rsplit("/", 1)[-1]
        return name, f"out of memory: systemd-oomd is killing {name}"
    if unit == "init.scope" and (m := _MANAGER.match(message)):
        return m[1], f"out of memory: systemd-oomd killed processes of {m[1]}"
    if unit == "earlyoom.service" and (m := _EARLYOOM.match(message)):
        return m[2], f"out of memory: earlyoom sent {m[1]} to {m[2]}"
    return None


# -- what else the kernel says about its kills (Linux 4.19 and newer) ------------------------

# For `journalctl --grep`: the kill and the line just before it.
KERNEL_GREP = r"Killed process [0-9]+ \(|oom-kill:constraint="
# The kernel's table of processes before a kill, its header and the kill.
TABLE_GREP = r"^\[ *[0-9]+\] |^\[ *pid *\] |Killed process [0-9]+ \("
TABLE_HEADER_GREP = r"^\[ *pid *\] "
TABLE_PROGRAMS = 12

_PID = re.compile(r"Killed process (\d+) \(")
_CONTEXT = re.compile(
    r"^oom-kill:constraint=(\w+),.*?(?:,oom_memcg=(.*?))?,task_memcg=(.*),task=(.*),pid=(\d+),"
    r"uid=\d+$",
    re.DOTALL,
)
_HEADER = re.compile(r"^\[\s*pid\s*\]\s+(uid\s.*\sname)\s*$")
_ROW = re.compile(r"^\[\s*\d+\]\s+(.*)$", re.DOTALL)


@dataclass(frozen=True)
class Context:
    constraint: str  # CONSTRAINT_NONE, _MEMCG, _CPUSET or _MEMORY_POLICY
    full: str  # the group whose limit was reached, "" without one
    task: str  # the group of the killed program
    pid: int


def parse_context(message: str) -> Context | None:
    found = _CONTEXT.match(message)
    if not found:
        return None
    return Context(found[1], found[2] or "", found[3], int(found[5]))


def killed_pid(message: str) -> int | None:
    found = _PID.search(message)
    return int(found[1]) if found else None


@dataclass
class Table:
    """The processes the kernel listed before one kill."""

    rows: list[tuple[str, int]]  # (program name, resident pages)
    killed: str = ""  # the name in the "Killed process" line that ended it
    cut: bool = False  # its header is not there: rows may be missing


def parse_tables(messages: list[str], header: str = "") -> list[Table]:
    """The tables in kernel messages in the order of time. The columns differ between kernels
    and are found by the header line; `header` stands in when a table lost its own."""
    out: list[Table] = []
    columns = _columns(header)
    table: Table | None = None
    for message in messages:
        if found := _columns(message):
            columns = found
            table = Table([])
            out.append(table)
        elif (row := _ROW.match(message)) and columns and "rss" in columns:
            parts = row[1].split(None, len(columns) - 1)
            if len(parts) < len(columns):
                continue  # a cut line
            try:
                pages = int(parts[columns.index("rss")])
            except ValueError:
                continue
            if table is None:
                table = Table([], cut=True)
                out.append(table)
            table.rows.append((parts[-1], pages))
        elif kill := _KILLED.search(message):
            if table is not None:
                table.killed = kill[1]
            table = None
    return [t for t in out if t.rows]


def _columns(message: str) -> list[str]:
    found = _HEADER.match(message)
    return found[1].split() if found else []


def describe_table(table: Table, page_size: int, limit: int = TABLE_PROGRAMS) -> list[str]:
    """The biggest programs, their processes added up. Memory that processes share is counted
    for each of them."""
    used: dict[str, list[int]] = {}
    for name, pages in table.rows:
        entry = used.setdefault(name, [0, 0])
        entry[0] += 1
        entry[1] += pages
    lines = []
    for name, (count, pages) in sorted(used.items(), key=lambda i: (-i[1][1], i[0]))[:limit]:
        processes = f"{count} process{'' if count == 1 else 'es'}"
        lines.append(f"{name} ({processes}): {pages * page_size / 2**20:,.0f} MiB")
    return lines


NO_MEMORY_LEFT = "the computer had no memory left"


def why(context: Context, of: str, full: str, own: bool) -> str:
    """What follows "the kernel killed NAME". `of` names the service or container of the
    program, `full` the group that was full, `own` says that they are the same."""
    text = f" of {of}" if of else ""
    if context.constraint == "CONSTRAINT_MEMCG":
        if own:
            return f"{text}, which had reached its own limit"
        return f"{text}, because {full or 'a group above it'} had reached its limit"
    if context.constraint == "CONSTRAINT_NONE":
        return f"{text}, {NO_MEMORY_LEFT}"
    return f"{text}, the memory it was allowed to use was full"
