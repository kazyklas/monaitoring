"""Who uses the memory, as a few words for a message. The numbers come from `usage.py`.

Inside a container the cgroup tree usually shows only that container, so nothing is found
and the callers leave the sentence out.
"""

from __future__ import annotations

from pathlib import Path

from .containers import ContainerClient
from .usage import CGROUP_ROOT, UsageReader, read_usage, size


async def describe_memory_users(
    root: Path = CGROUP_ROOT, containers: ContainerClient | None = None, limit: int = 3
) -> str:
    """ "jellyfin 6.1 GiB, postgres 3.0 GiB", or "" when nothing is found."""
    reader = UsageReader(containers, read=lambda: read_usage(root, between_s=0))
    out = []
    for e in (await reader.read()).top("memory", limit):
        if e.memory is None or e.memory < 2**20:
            continue
        name = e.name.split(" (user ")[0].removesuffix(".service")
        out.append(f"{name if len(name) <= 30 else name[:27] + '...'} {size(e.memory)}")
    return ", ".join(out)
