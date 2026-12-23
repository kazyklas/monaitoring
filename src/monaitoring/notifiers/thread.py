"""Blocking senders (SMTP, Apprise) in a thread of their own, at most one per channel.

Cancelling the wait does not stop a thread. So it is not taken from the shared pool (hung
threads would fill it, and a stop of the program waits for them), and no second one is
started while the first still runs: the retry of the same message waits for it instead of
sending the message twice.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Hashable
from concurrent.futures import Future
from dataclasses import dataclass

from .base import NotifierError


@dataclass
class _Job:
    key: Hashable
    done: Future[None]
    hang_up: Callable[[], None]


class OneThread:
    def __init__(self, name: str) -> None:
        self.name = name
        self._lock = asyncio.Lock()
        self._job: _Job | None = None  # running, or finished without anyone seeing it
        self._late: set[Hashable] = set()  # sent after their wait was given up

    async def run(
        self,
        key: Hashable,
        work: Callable[[], None],
        hang_up: Callable[[], None] = lambda: None,
    ) -> None:
        """Run `work` in a thread and wait for it. `key` names the message. `hang_up` is
        called when the wait is given up, to make the thread end if that is possible."""
        async with self._lock:
            job = self._job
            if job is not None and job.done.done():
                if job.done.exception() is None:
                    self._late.add(job.key)  # it went out after all
                job = self._job = None
            if key in self._late:
                self._late.discard(key)
                return
            if job is None:
                job = self._job = self._start(key, work, hang_up)
            elif job.key != key:
                raise NotifierError("an earlier message is still hanging", channel=True)
            done = asyncio.wrap_future(job.done)
            # Looked at, or asyncio reports the error of a given-up wait as never seen.
            done.add_done_callback(lambda f: f.cancelled() or f.exception())
            try:
                await asyncio.shield(done)
            except asyncio.CancelledError:
                job.hang_up()
                raise
            except BaseException:
                self._job = None
                raise
            self._job = None

    def _start(self, key: Hashable, work: Callable[[], None], hang_up: Callable[[], None]) -> _Job:
        done: Future[None] = Future()
        done.set_running_or_notify_cancel()

        def body() -> None:
            try:
                work()
            except BaseException as exc:  # handed to whoever waits
                done.set_exception(exc)
            else:
                done.set_result(None)

        # A daemon thread: a stop of the program does not wait for it.
        threading.Thread(target=body, name=self.name, daemon=True).start()
        return _Job(key, done, hang_up)
