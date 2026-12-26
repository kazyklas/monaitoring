"""Small things that several test files use. Fixtures and the live server are in conftest.py."""

from __future__ import annotations

import asyncio
import shutil
import socket
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from monaitoring.models import Signal, SignalStatus

OPENSSL = shutil.which("openssl")
T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)


def openssl(folder: Path, *args: str) -> None:
    assert OPENSSL is not None
    subprocess.run([OPENSSL, *args], cwd=folder, check=True, capture_output=True, timeout=60)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def until(condition: Callable[[], bool]) -> None:
    async with asyncio.timeout(30):  # only so that a broken test ends
        while not condition():  # noqa: ASYNC110 (what is waited for has no event)
            await asyncio.sleep(0.01)


class Clock:
    """A clock that stands still until the test moves it."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def signal_at(  # type: ignore[no-untyped-def]
    subject="x",
    status=SignalStatus.FAILING,
    t=0.0,
    message="HTTP 503",
    source="probe",
    marker=None,
):
    """A signal `t` seconds after `T0`."""
    return Signal(
        source=source,
        subject=subject,
        status=status,
        message=message,
        ts=T0 + timedelta(seconds=t),
        cause_marker=marker,
    )
