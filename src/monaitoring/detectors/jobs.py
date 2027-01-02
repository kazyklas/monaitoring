"""The detector for jobs that are expected to report (jobs.py): late, stuck or failed.

It also starts the looks at the files of jobs that have `files:` (joblooks.py)."""

from __future__ import annotations

from collections.abc import Callable

from ..joblooks import FileLooks
from ..jobs import INTERVAL_S, Jobs
from ..models import Signal, utcnow


class JobsDetector:
    name = "jobs"
    sources: tuple[str, ...] = ()  # "job:" is closed by the check itself
    interval_s = INTERVAL_S

    def __init__(self, jobs: Jobs, forget_gone: Callable[[], None]) -> None:
        self.jobs = jobs
        self.forget_gone = forget_gone  # ends the problems of jobs that are not there
        self.looks = FileLooks(jobs)

    async def check(self) -> list[Signal]:
        now = utcnow()
        self.jobs.look(now)
        await self.looks.run_due(now)
        self.forget_gone()
        # No wait between judging and handing over: a report cannot come in between.
        return self.jobs.signals(now)

    async def close(self) -> None:
        await self.looks.close()
