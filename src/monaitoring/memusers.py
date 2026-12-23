"""Who uses the memory: services and containers, from cgroup v2.

Inside a container the cgroup tree usually shows only that container, so nothing is found
and the callers leave the sentence out.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from pathlib import Path

import httpx

from .containers import ContainerClient

log = logging.getLogger(__name__)

CGROUP_ROOT = Path("/sys/fs/cgroup")
MAX_CGROUPS = 5000
_CONTAINER_SCOPE = re.compile(r"(?:libpod|docker|crio|cri-containerd)-([0-9a-f]{64})\.scope")
_USER_MANAGER = re.compile(r"user@\d+\.service")


def memory_by_unit(root: Path = CGROUP_ROOT) -> list[tuple[str, int]]:
    """(unit or scope name, bytes), biggest first. Reads memory.current, less the file cache
    the kernel can drop at any time (inactive_file), like `docker stats` does."""
    used: dict[str, int] = {}
    todo, seen = [str(root)], 0
    while todo and seen < MAX_CGROUPS:
        try:
            with os.scandir(todo.pop()) as entries:
                children = [e for e in entries if e.is_dir(follow_symlinks=False)]
        except OSError:
            continue
        for child in children:
            seen += 1
            name = child.name
            # A user manager is a service that holds the user's own units.
            if name.endswith((".service", ".scope")) and not _USER_MANAGER.fullmatch(name):
                size = _working_set(Path(child.path))
                if size is not None:
                    used[name] = used.get(name, 0) + size
            else:
                todo.append(child.path)
    return sorted(used.items(), key=lambda item: -item[1])


def _working_set(cgroup: Path) -> int | None:
    try:
        current = int((cgroup / "memory.current").read_text())
    except (OSError, ValueError):
        return None
    try:
        for line in (cgroup / "memory.stat").read_text().splitlines():
            key, _, value = line.partition(" ")
            if key == "inactive_file":
                return max(0, current - int(value))
    except (OSError, ValueError):
        pass
    return current


async def _container_names(containers: ContainerClient | None) -> dict[str, str]:
    if containers is None or not containers.available:
        return {}
    try:
        return {c.id: c.name for c in await asyncio.wait_for(containers.ps(), 3)}
    except (httpx.HTTPError, ValueError, TimeoutError) as exc:
        log.info("memory users: no container names (%s)", type(exc).__name__)
        return {}


async def describe_memory_users(
    root: Path = CGROUP_ROOT, containers: ContainerClient | None = None, limit: int = 3
) -> str:
    """ "jellyfin 6.1 GiB, postgres 3.0 GiB", or "" when nothing is found."""
    try:
        found = await asyncio.wait_for(asyncio.to_thread(memory_by_unit, root), 5)
    except TimeoutError:
        log.warning("memory users: reading %s took too long", root)
        return ""
    top = [(name, size) for name, size in found[:limit] if size >= 2**20]
    names: dict[str, str] = {}
    if any(_CONTAINER_SCOPE.fullmatch(name) for name, _ in top):
        names = await _container_names(containers)
    out = []
    for name, size in top:
        scope = _CONTAINER_SCOPE.fullmatch(name)
        if scope:
            name = names.get(scope[1], f"container {scope[1][:12]}")
        shown = f"{size / 2**30:.1f} GiB" if size >= 2**30 / 10 else f"{size / 2**20:.0f} MiB"
        name = name.removesuffix(".service")
        out.append(f"{name if len(name) <= 30 else name[:27] + '...'} {shown}")
    return ", ".join(out)
