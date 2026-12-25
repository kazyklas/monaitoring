"""Reads of files that can block for ever, such as those of a driver that crashed.

Each runs in a thread of its own that is waited for a few seconds only. While one hangs, no
second one is started: the threads cannot be stopped, and would only pile up.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from contextlib import suppress


class OneThread[T]:
    def __init__(self, name: str) -> None:
        self.name = name  # of the thread
        self._call: asyncio.Future[T] | None = None

    async def run(self, work: Callable[[], T], wait_s: float) -> T:
        """What `work` returns or raises. Raises `TimeoutError` when it has not ended within
        `wait_s`; the next call then waits for the same thread and not for a new one."""
        call = self._call
        if call is None or call.done():
            loop = asyncio.get_running_loop()
            call = self._call = loop.create_future()

            def target(call: asyncio.Future[T] = call) -> None:
                try:
                    found = work()
                except Exception as exc:  # handed to the loop
                    with suppress(RuntimeError):  # the loop is closed: we have stopped
                        loop.call_soon_threadsafe(_fail, call, exc)
                    return
                with suppress(RuntimeError):
                    loop.call_soon_threadsafe(_finish, call, found)

            thread = threading.Thread(target=target, name=self.name, daemon=True)
            try:
                thread.start()
            except RuntimeError:  # no thread left: try again with the next call
                self._call = None
                raise
        done, _ = await asyncio.wait([call], timeout=wait_s)
        if not done:
            raise TimeoutError
        return call.result()


def _finish[T](call: asyncio.Future[T], found: T) -> None:
    if not call.done():
        call.set_result(found)


def _fail[T](call: asyncio.Future[T], failure: Exception) -> None:
    if not call.done():
        call.set_exception(failure)
        call.exception()  # not "never retrieved" when nobody waits any more
