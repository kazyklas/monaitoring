"""Small things that several test files use. Fixtures and the live server are in conftest.py."""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from monaitoring.app import Monitor
from monaitoring.detectors.systemd import UnitInfo
from monaitoring.host import VitalsReader
from monaitoring.models import Signal, SignalStatus
from monaitoring.redact import Redactor
from monaitoring.tools import ToolBox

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


class FailedUnits:
    """Mutable stand-in for D-Bus: `failed` is the set of units currently in `failed`."""

    def __init__(self, *failed: str) -> None:
        self.failed: set[str] = set(failed)
        self.looping: dict[str, int] = {}  # unit -> NRestarts

    async def unit_state(self, unit: str) -> str | None:
        return "failed" if unit in self.failed else "active"

    async def list_units(self) -> list[UnitInfo]:
        units = [UnitInfo(n, "failed", "failed", 0) for n in sorted(self.failed)]
        units += [UnitInfo(n, "active", "running", r) for n, r in self.looping.items()]
        return units


def baseline_signal(
    unit: str, t: float = 0.0, status: SignalStatus = SignalStatus.FAILING
) -> Signal:
    return Signal(
        source="systemd",
        subject=unit,
        status=status,
        message="unit was already failed when monaitoring started",
        ts=T0 + timedelta(seconds=t),
        baseline=status is SignalStatus.FAILING,
    )


def unit_signal(unit: str, t: float, status: SignalStatus = SignalStatus.FAILING) -> Signal:
    return Signal(source="systemd", subject=unit, status=status, ts=T0 + timedelta(seconds=t))


def systemd_detectors(m: Monitor) -> list[Any]:
    """Only the systemd ones: the others (journal, disks, network) read this real host."""
    return [d for d in m.detectors if d.name.startswith("systemd")]


class FakeJournal:
    available = True

    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.calls: list[dict[str, Any]] = []

    async def read(self, **kw: Any) -> list[str]:
        self.calls.append(kw)
        return self.lines


class FakeUnitProperties:
    async def unit_properties(self, unit: str) -> dict[str, object]:
        return {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": 1}


def toolbox(
    handler: Any = None,
    *,
    journal: Any = None,
    probe_urls: list[str] | None = None,
    secret: str = "hunter2-very-secret",
    http_mode: str = "probes",
    known_names: list[str] | None = None,
) -> ToolBox:
    async def names() -> list[str]:
        return ["finance.service", "nginx.service"]

    http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler or (lambda r: httpx.Response(200)))
    )
    return ToolBox(
        journal=journal
        or FakeJournal([f"2026-12-22T11:42:00+0100 myhost finance[1]: token={secret}"]),
        units=FakeUnitProperties(),
        unit_names=names,
        containers=None,
        probe_urls=lambda: (
            probe_urls or ["http://127.0.0.1:8096/health", "https://jf.example.org/"]
        ),
        http=http,
        vitals=VitalsReader(["/"]),
        redact=lambda: Redactor([("SECRET", secret)]),
        public_resolvers=["1.1.1.1"],
        http_mode=http_mode,
        known_names=lambda: known_names or [],
    )


def tool_reply(name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ],
                }
            }
        ],
        "usage": {"total_tokens": 10},
    }
