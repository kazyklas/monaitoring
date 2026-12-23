"""Free space of the watched disks, without ever waiting for a disk that hangs.

`statvfs()` on a network drive whose server is gone blocks in the kernel, for hours with the
usual `hard` NFS mount, and nothing can interrupt it. So every call runs in a daemon thread
of its own, never in the thread pool (hung threads would fill it, and a stop would wait for
them). There is at most one call per path at a time.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

log = logging.getLogger(__name__)

# How long a reader waits for a call, counted from the start of the call.
WAIT_S = 5.0
# A sleeping NAS needs 10 to 20 s to spin up; only a longer silence is a problem.
NO_ANSWER_S = 60.0


class DiskUsage(BaseModel):
    path: str
    total_bytes: int
    used_bytes: int
    percent: float


class DiskProblem(BaseModel):
    """A watched path without a usable reading."""

    path: str
    # "waiting": never answered yet, but not for long enough to call it a problem.
    kind: Literal["waiting", "no-answer", "error"]
    reason: str  # completes "disk <path> ..."


@dataclass
class _Disk:
    usage: DiskUsage | None = None  # the last answer
    error: str | None = None  # or why the last answer was none
    call: asyncio.Future[None] | None = None  # set while a thread is in statvfs
    started: float = 0.0


def _usage(path: str) -> DiskUsage:
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    used = total - st.f_bfree * st.f_frsize
    denom = used + free
    return DiskUsage(
        path=path,
        total_bytes=total,
        used_bytes=used,
        percent=round(100 * used / denom, 1) if denom else 0.0,
    )


class DiskReader:
    """Keeps the last answer of every path, and the call that is still running."""

    def __init__(self, paths: list[str], clock: Callable[[], float] = time.monotonic) -> None:
        self.paths = list(dict.fromkeys(paths))
        self.clock = clock
        self._disks = {path: _Disk() for path in self.paths}

    async def read(self, wait_s: float = WAIT_S) -> tuple[list[DiskUsage], list[DiskProblem]]:
        """Ask every path again. A call that is older than `wait_s` is not waited for; the
        last answer stands in until it has been silent for NO_ANSWER_S."""
        waiting: dict[asyncio.Future[None], float] = {}  # call -> seconds left to wait
        for path, disk in self._disks.items():
            if disk.call is None:
                self._start(path, disk)
            if disk.call is not None:
                left = disk.started + wait_s - self.clock()
                if left > 0:
                    waiting[disk.call] = left
        if waiting:
            # asyncio.wait never cancels the calls, also not when the reader is cancelled.
            await asyncio.wait(waiting, timeout=max(waiting.values()))

        usable: list[DiskUsage] = []
        problems: list[DiskProblem] = []
        for path, disk in self._disks.items():
            if disk.call is not None and self.clock() - disk.started >= NO_ANSWER_S:
                problems.append(DiskProblem(path=path, kind="no-answer", reason="does not answer"))
            elif disk.error is not None:
                problems.append(DiskProblem(path=path, kind="error", reason=disk.error))
            elif disk.usage is not None:
                usable.append(disk.usage)
            else:
                problems.append(DiskProblem(path=path, kind="waiting", reason="no answer yet"))
        return usable, problems

    def _start(self, path: str, disk: _Disk) -> None:
        loop = asyncio.get_running_loop()
        call: asyncio.Future[None] = loop.create_future()

        def work() -> None:
            usage: DiskUsage | None = None
            failure: Exception | None = None
            try:
                usage = _usage(path)
            except Exception as exc:  # handed to the loop, which tells a bug from a bad path
                failure = exc
            # At a stop the loop may be closed by the time a hung call returns.
            with suppress(RuntimeError):
                loop.call_soon_threadsafe(self._finish, path, disk, call, usage, failure)

        thread = threading.Thread(target=work, name=f"statvfs {path}", daemon=True)
        try:
            thread.start()
        except RuntimeError as exc:  # the system has no thread left; try again next time
            log.warning("cannot check disk %s: %s", path, exc)
            return
        disk.call, disk.started = call, self.clock()

    def _finish(
        self,
        path: str,
        disk: _Disk,
        call: asyncio.Future[None],
        usage: DiskUsage | None,
        failure: Exception | None,
    ) -> None:
        disk.call = None
        if not call.done():
            call.set_result(None)
        if failure is None:
            disk.usage, disk.error = usage, None
        elif isinstance(failure, OSError | ValueError):  # ValueError: a NUL in the path
            reason = failure.strerror if isinstance(failure, OSError) else str(failure)
            disk.usage, disk.error = None, f"cannot be read: {reason or type(failure).__name__}"
        else:
            log.error("reading disk %s failed", path, exc_info=failure)
