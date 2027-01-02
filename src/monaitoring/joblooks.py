"""Starts the looks at the files of the jobs with `files:` and hands the answers to jobs.py.

Each job has a thread of its own (onethread.py): a network disk whose server is gone can
block for hours, and a blocked look must not hold up the others. A look that has not
answered after `LOOK_HANG_S` is "does not answer"; no second thread is started for it. A
check waits at most `WAIT_S` for all looks together; an answer that comes later is taken at
the next check.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from functools import partial

from .jobfiles import Newest, newest
from .jobs import Jobs
from .onethread import OneThread

log = logging.getLogger(__name__)

LOOK_HANG_S = 60.0
WAIT_S = 2.0


class FileLooks:
    def __init__(self, jobs: Jobs) -> None:
        self.jobs = jobs
        self._threads: dict[str, OneThread[Newest]] = {}
        self._calls: dict[str, asyncio.Task[Newest]] = {}  # the looks that have not ended

    async def run_due(self, now: datetime) -> None:
        for name in self.jobs.file_jobs():
            if name in self._calls or not self.jobs.file_due(name, now):
                continue
            pattern = self.jobs.configured[name].files
            assert pattern is not None
            thread = self._threads.setdefault(name, OneThread(f"jobfiles-{name}"))
            self.jobs.file_started(name, now)
            call = thread.run(partial(newest, pattern, now), LOOK_HANG_S)
            self._calls[name] = asyncio.ensure_future(call)
        if self._calls:
            await asyncio.wait(list(self._calls.values()), timeout=WAIT_S)
        for name, task in list(self._calls.items()):
            if task.done():
                del self._calls[name]
                self._hand_over(name, task, now)

    def _hand_over(self, name: str, task: asyncio.Task[Newest], now: datetime) -> None:
        if task.cancelled():
            return
        failure = task.exception()
        if failure is None:
            self.jobs.file_answer(name, task.result(), now)
        elif isinstance(failure, TimeoutError):
            self.jobs.file_answer(name, Newest("hang"), now)
        else:  # a bug of ours: say so in the log, and look again in a few minutes
            log.error("job %r: its files could not be looked at", name, exc_info=failure)
            self.jobs.file_answer(name, None, now)

    async def close(self) -> None:
        """For a stop: the looks that have not ended are cancelled and awaited."""
        calls = list(self._calls.values())
        self._calls.clear()
        for call in calls:
            call.cancel()
        await asyncio.gather(*calls, return_exceptions=True)
