"""Ask `tailscaled` on this computer how it is. Only reads.

One GET of its status over its unix socket, and nothing else: the same interface can also
change things. The answer holds names of the network, of devices and of people, and
addresses. Only `BackendState` and four fields of `Self` are read; the rest is thrown away,
and no part of an answer is ever in a log line or an error.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime

SOCKET = "/run/tailscale/tailscaled.sock"
HOST = "local-tailscaled.sock"  # tailscaled answers to no other name
STATUS = "/localapi/v0/status?peers=false"
TIMEOUT_S = 5.0
MAX_BYTES = 1024 * 1024
STATES = frozenset({"NoState", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "Running"})

# Why there is no status.
GONE = "gone"  # no socket, or nobody behind it
SILENT = "silent"  # it does not answer, or not like tailscaled


@dataclass(frozen=True)
class Status:
    state: str  # one of STATES
    online: bool = False  # connected to the control server
    expiry: datetime | None = None  # when the key of this computer ends
    ends: bool = True  # False: the key has no end
    expired: bool = False


@dataclass(frozen=True)
class Answer:
    status: Status | None = None
    failure: str = ""  # GONE or SILENT


def _expiry(value: object) -> datetime | None:
    """None: cannot be read. Go writes the year 1 for "no time"."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        found = datetime.fromisoformat(value)
    except ValueError:
        return None
    return found if found.tzinfo and found.year >= 2000 else None


def parse(body: bytes) -> Status | None:
    """None: not a status."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    state = data.get("BackendState")
    if not isinstance(state, str) or state not in STATES:
        return None
    own = data.get("Self")
    if not isinstance(own, dict):
        if state == "Running":
            return None
        own = {}
    written = own.get("KeyExpiry")
    return Status(
        state=state,
        online=own.get("Online") is True,
        expiry=_expiry(written),
        ends=written is not None,
        expired=own.get("Expired") is True,
    )


async def ask(path: str) -> Answer:
    """What tailscaled says. Never raises for anything it can do."""
    writer = None
    try:
        async with asyncio.timeout(TIMEOUT_S):
            reader, writer = await asyncio.open_unix_connection(path)
            # HTTP/1.0: the answer comes in one piece, and the connection ends after it.
            writer.write(f"GET {STATUS} HTTP/1.0\r\nHost: {HOST}\r\n\r\n".encode())
            data = bytearray()
            while piece := await reader.read(65536):
                data += piece
                if len(data) > MAX_BYTES:
                    return Answer(failure=SILENT)
    except (FileNotFoundError, NotADirectoryError, ConnectionRefusedError):
        return Answer(failure=GONE)
    except (OSError, TimeoutError, ValueError):
        return Answer(failure=SILENT)
    finally:
        if writer is not None:
            writer.close()
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    words = head.split(None, 2)
    if len(words) < 2 or words[1] != b"200":
        return Answer(failure=SILENT)
    status = parse(body)
    return Answer(status) if status else Answer(failure=SILENT)
