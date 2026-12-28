"""Who uses the memory, as a few words for a message. The numbers come from `usage.py`.

Inside a container the cgroup tree usually shows only that container, so nothing is found
and the callers leave the sentence out.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from pathlib import Path

from .containers import Engines
from .history import DAY, HOUR, KEEP_BIGGEST, MIB, Grown, amount, memory_key
from .usage import CGROUP_ROOT, Entry, UsageReader, read_usage, size

log = logging.getLogger(__name__)

# `History.who_grew` with the time of now.
Grew = Callable[[Mapping[str, float]], list[Grown]]
_AGO = {HOUR: "an hour ago", DAY: "a day ago", 7 * DAY: "a week ago"}
HISTORY_S = 2.0  # waited for the database


async def describe_memory_users(
    root: Path = CGROUP_ROOT,
    containers: Engines | None = None,
    limit: int = 3,
    grew: Grew | None = None,
) -> str:
    """ "postgres 8.0 GiB, immich 6.3 GiB (1.2 GiB a day ago)", or "" when nothing is found.
    The biggest; the one that grew most takes the last place when it is not among them."""
    reader = UsageReader(containers, read=lambda: read_usage(root, between_s=0))
    found = [e for e in (await reader.read()).top("memory", 10_000) if e.memory is not None]
    shown = found[:limit]
    keys = {e: memory_key(e.kind, e.subject) for e in found}
    before: dict[str, Grown] = {}
    if grew is not None and found:
        current: dict[str, float] = {}
        for e in found:  # the biggest first: of one name the bigger one stays
            if key := keys[e]:
                current.setdefault(key, (e.memory or 0) / MIB)
        try:
            async with asyncio.timeout(HISTORY_S):
                before = {g.key: g for g in await asyncio.to_thread(grew, current) if g.ago}
        except TimeoutError:
            log.warning("memory: the history did not answer, so the message says no growth")
        except Exception:  # costs only the brackets, not the alarm
            log.exception("memory: looking up what grew failed")
    if before:
        most = next(iter(before))  # the order of `who_grew`
        if not any(keys[e] == most for e in shown):
            shown[limit - 1 :] = [next(e for e in found if keys[e] == most)]
    out = []
    said: set[str] = set()
    for e in shown:
        out.append(_said(e))
        key = keys[e]
        if key and key not in said and (g := before.get(key)):
            said.add(key)
            then = f"not among the {KEEP_BIGGEST} biggest" if g.before is None else amount(g.before)
            out[-1] += f" ({then} {_AGO[g.ago]})"
    return ", ".join(out)


def _said(e: Entry) -> str:
    name = e.name.split(" (user ")[0].removesuffix(".service")
    return f"{name if len(name) <= 30 else name[:27] + '...'} {size(e.memory or 0)}"
