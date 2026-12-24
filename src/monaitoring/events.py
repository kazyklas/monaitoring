"""In-process event bus behind `GET /api/stream` (Server-Sent Events).

Events are small hints ("incident 7 changed"); clients refetch what they show. A slow
client never blocks the monitor: its queue is bounded, and on overflow it gets a `resync`
event telling it to reload everything.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from typing import Any

QUEUE_SIZE = 200
HEARTBEAT_S = 15
_END = "end"  # not sent to anybody


class EventBus:
    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[tuple[str, dict[str, Any]]]] = set()
        self._closed = False

    @property
    def subscribers(self) -> int:
        return len(self._subscribers)

    def close(self) -> None:
        """End every stream, so that a stop of the server does not have to cut them off."""
        self._closed = True
        for queue in list(self._subscribers):
            while not queue.empty():
                queue.get_nowait()
            queue.put_nowait((_END, {}))

    def publish(self, kind: str, data: dict[str, Any]) -> None:
        if self._closed:
            return
        for queue in list(self._subscribers):
            try:
                queue.put_nowait((kind, data))
            except asyncio.QueueFull:
                # Drop the backlog and tell the client to reload: better than stale state.
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait(("resync", {}))

    async def stream(self, heartbeat_s: float = HEARTBEAT_S) -> AsyncGenerator[str]:
        queue: asyncio.Queue[tuple[str, dict[str, Any]]] = asyncio.Queue(QUEUE_SIZE)
        self._subscribers.add(queue)
        try:
            yield "retry: 3000\n\n"
            while not self._closed:
                try:
                    kind, data = await asyncio.wait_for(queue.get(), heartbeat_s)
                except TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if kind == _END:
                    break
                yield f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"
        finally:
            self._subscribers.discard(queue)
