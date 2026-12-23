"""Kills by systemd-oomd and earlyoom, read from the journal.

Both kill before the kernel would, so the kernel writes no "Killed process" line. The formats
are those of systemd (src/oom/oomd-manager.c, src/core/cgroup.c) and earlyoom (kill.c).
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
