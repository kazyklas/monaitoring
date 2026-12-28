"""Containers near their own memory limit: read from the control groups, once a minute.

Only the limit of the container's own group counts, and of its memory only what cannot be
given back (no file cache: every database and every backup would be an alarm).
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from .. import usage
from ..containers import ContainerInfo

log = logging.getLogger(__name__)

LOOK_EVERY_S = 55.0  # a check every 60 s looks each time
WAIT_S = 6.0  # for one look; a reading that hangs is taken later, never started twice
FOR_S = 300.0  # it must be over at every look for this long
GAP_S = 200.0  # looks further apart than this say nothing about the time between them
BELOW = 5  # over when this many points below the limit of the config
LOW_LOOKS = 2  # so that a kill, which frees memory, is read before the all-clear
MAX_REPORTED = 100
SAID = "uses "  # how the message begins
OUT_OF_MEMORY = "(out of memory)"  # in the message of a container that was killed for it


@dataclass
class _State:
    used: int
    limit: int | None  # None: it has no limit of its own
    seen: float
    since: float | None = None  # over at every look since then
    low: int = 0


class MemoryLimits:
    def __init__(self, percent: int) -> None:
        self.percent = percent
        self.reason = ""  # why the limits cannot be read, for "What is watched"
        self._states: dict[str, _State] = {}  # by container id
        # Ids that were told and have not been below the limit since: after Resolve they are
        # known to be full, and are not told again. Saved with what ran.
        self.reported: dict[str, None] = {}
        self._reading: asyncio.Future[usage.Usage] | None = None
        self._looked: float | None = None

    async def look(self, found: list[ContainerInfo]) -> None:
        """One reading of the control groups, when one is due. `found`: the running ones."""
        now = time.monotonic()
        if not self.percent or not found:
            return
        if self._reading is None:
            if self._looked is not None and now - self._looked < LOOK_EVERY_S:
                return
            self._looked = now
            root = usage.CGROUP_ROOT
            self._reading = usage.in_thread(
                lambda: usage.read_usage(root, between_s=0), "container-memory"
            )
        done, _ = await asyncio.wait({self._reading}, timeout=WAIT_S)
        if not done:
            self.reason = usage.TOO_LONG
            return
        reading, self._reading = self._reading, None
        read = reading.result()
        self.reason = read.reason
        entries = {
            owner.unit: e
            for e in read.entries
            if (owner := usage.owner_of(e.path)) is not None and owner.kind == "container"
        }
        states: dict[str, _State] = {}
        now = time.monotonic()
        for c in found:
            entry = entries.get(c.id)
            if entry is None or entry.memory is None:
                continue  # not known: nothing is said
            state = _State(entry.memory, entry.own_limit, now)
            old = self._states.get(c.id)
            if state.limit is None:
                state.low = LOW_LOOKS
            elif state.used * 100 >= self.percent * state.limit:
                recent = old is not None and now - old.seen <= GAP_S
                state.since = old.since if old and recent and old.since is not None else now
            elif state.used * 100 < max(self.percent - BELOW, self.percent / 2) * state.limit:
                state.low = (old.low if old else 0) + 1
            states[c.id] = state
            if state.low >= LOW_LOOKS:
                self.reported.pop(c.id, None)
        self._states = states

    def _report(self, ident: str) -> None:
        self.reported[ident] = None
        while len(self.reported) > MAX_REPORTED:
            del self.reported[next(iter(self.reported))]

    def problem(self, c: ContainerInfo, told: str, is_open: bool) -> str:
        """The message while it is near its limit, else "". `told` is the message of the
        incident that is open about this: it stays the same until the problem is over, so
        that neither the title nor the history changes at each look. `is_open`: it has an
        incident, of whatever kind."""
        state = self._states.get(c.id)
        if told:
            if state is not None and state.low >= LOW_LOOKS:
                return ""
            self._report(c.id)
            return told
        if state is None or state.since is None or state.limit is None:
            return ""
        if c.id in self.reported and not is_open:
            return ""  # Resolve: somebody knows
        if state.seen - state.since < FOR_S:
            return ""
        self._report(c.id)
        mib = 2**20
        return (
            f"{SAID}{state.used * 100 // state.limit} % of its memory limit "
            f"({state.used // mib} of {state.limit // mib} MiB)"
        )


def advice(kind: str, name: str) -> str:
    command = "podman" if kind == "Podman" else "docker"
    return (
        "At the limit Linux ends one of its programs, or it gets very slow. To give it more, "
        "raise `mem_limit` (or `deploy.resources.limits.memory`) in compose.yaml, or run "
        f"`{command} update --memory 2g --memory-swap 2g {name}`."
    )
