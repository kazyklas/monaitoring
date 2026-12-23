"""Kills for lack of memory, read from the journal: by the kernel, systemd-oomd and earlyoom.

The resources detector reports them by name, and the journal detector leaves the same lines
out. Both ask here, so they cannot disagree. systemd-oomd and earlyoom kill before the kernel
would, so the kernel writes no "Killed process" line for them. Their formats are those of
systemd (src/oom/oomd-manager.c, src/core/cgroup.c) and earlyoom (kill.c).
"""

from __future__ import annotations

import re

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
