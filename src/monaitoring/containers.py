"""Podman and Docker, read-only, through their Docker-compatible HTTP API.

monaitoring only ever sends GET requests. Mount the socket read-only, or better, put a
read-only socket proxy (e.g. tecnativa/docker-socket-proxy with only CONTAINERS=1, and
IMAGES=1 for the Images page) in front and point `detectors.containers.sockets` at its
http:// URL: a writable Docker socket is root on the host.
"""

from __future__ import annotations

import logging
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

log = logging.getLogger(__name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_EXIT_RE = re.compile(r"Exited \((-?\d+)\)")


@dataclass(frozen=True)
class ContainerInfo:
    id: str
    name: str
    image: str
    state: str  # running, exited, dead, restarting, paused, created
    status: str  # "Up 2 hours (unhealthy)", "Exited (1) 3 minutes ago"
    exit_code: int | None
    image_id: str = ""  # the image the container runs, whatever its tag points to now

    @property
    def unhealthy(self) -> bool:
        return "(unhealthy)" in self.status


def usable_socket(path: str) -> bool:
    """A unix socket this user can connect to. A directory it cannot traverse (rootful
    /run/podman for a non-root user) makes stat raise instead of returning False."""
    try:
        return Path(path).is_socket() and os.access(path, os.R_OK | os.W_OK)
    except OSError:
        return False


def valid_name(name: str) -> bool:
    return bool(_NAME_RE.fullmatch(name))


class ContainerClient:
    """Talks to the first socket (or http URL) from the list that exists."""

    def __init__(self, sockets: list[str], timeout_s: float = 10) -> None:
        self.endpoint: str | None = None
        self._client: httpx.AsyncClient | None = None
        for candidate in sockets:
            if candidate.startswith(("http://", "https://")):
                self.endpoint = candidate
                self._client = httpx.AsyncClient(base_url=candidate.rstrip("/"), timeout=timeout_s)
                break
            if usable_socket(candidate):
                self.endpoint = candidate
                self._client = httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(uds=candidate),
                    base_url="http://container-api",
                    timeout=timeout_s,
                )
                break

    @property
    def available(self) -> bool:
        return self._client is not None

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()

    async def _get(self, path: str, **params: Any) -> httpx.Response:
        assert self._client is not None
        resp = await self._client.get(path, params=params)
        resp.raise_for_status()
        return resp

    async def ps(self) -> list[ContainerInfo]:
        if self._client is None:
            return []
        data = (await self._get("/containers/json", all="true")).json()
        out: list[ContainerInfo] = []
        for c in data if isinstance(data, list) else []:
            names = c.get("Names") or []
            name = str(names[0]).lstrip("/") if names else str(c.get("Id", ""))[:12]
            status = str(c.get("Status", ""))
            match = _EXIT_RE.search(status)
            code = c.get("ExitCode")  # podman sets it; docker only in the status text
            if code is None and match:
                code = int(match.group(1))
            out.append(
                ContainerInfo(
                    id=str(c.get("Id", "")),
                    name=name,
                    image=str(c.get("Image", "")),
                    state=str(c.get("State", "")).lower(),
                    status=status,
                    exit_code=int(code) if code is not None else None,
                    image_id=str(c.get("ImageID", "")),
                )
            )
        return out

    async def images(self) -> list[dict[str, Any]]:
        """The raw image list (`Id`, `RepoTags`, `RepoDigests`, `Created`, `Size`)."""
        if self._client is None:
            return []
        data = (await self._get("/images/json")).json()
        return [i for i in data if isinstance(i, dict)] if isinstance(data, list) else []

    async def inspect(self, name: str) -> dict[str, Any]:
        if not valid_name(name):
            raise ValueError("invalid container name")
        data = (await self._get(f"/containers/{quote(name, safe='')}/json")).json()
        return data if isinstance(data, dict) else {}

    async def logs(self, name: str, tail: int = 100) -> list[str]:
        if not valid_name(name):
            raise ValueError("invalid container name")
        resp = await self._get(
            f"/containers/{quote(name, safe='')}/logs",
            stdout="true",
            stderr="true",
            timestamps="true",
            tail=str(max(1, min(tail, 500))),
        )
        return demux(resp.content).splitlines()


def demux(raw: bytes) -> str:
    """Docker multiplexes stdout/stderr in frames (8-byte header) unless the container has
    a TTY. Strip the headers when they are there; pass plain text through."""
    out = bytearray()
    i = 0
    while i + 8 <= len(raw) and raw[i] in (0, 1, 2) and raw[i + 1 : i + 4] == b"\0\0\0":
        (size,) = struct.unpack(">I", raw[i + 4 : i + 8])
        out += raw[i + 8 : i + 8 + size]
        i += 8 + size
    if i == 0:
        return raw.decode(errors="replace")
    out += raw[i:]
    return out.decode(errors="replace")


def describe_container(info: dict[str, Any]) -> str:
    """The parts of `inspect` that explain a failure, as key=value lines."""
    state = info.get("State") or {}
    config = info.get("Config") or {}
    host = info.get("HostConfig") or {}
    health = state.get("Health") or {}
    lines = [
        f"Name={str(info.get('Name', '')).lstrip('/')}",
        f"Image={config.get('Image', info.get('Image', ''))}",
        f"Status={state.get('Status')}",
        f"ExitCode={state.get('ExitCode')}",
        f"OOMKilled={state.get('OOMKilled')}",
        f"Error={state.get('Error') or ''}",
        f"StartedAt={state.get('StartedAt')}",
        f"FinishedAt={state.get('FinishedAt')}",
        f"RestartCount={info.get('RestartCount')}",
        f"RestartPolicy={(host.get('RestartPolicy') or {}).get('Name')}",
    ]
    if health:
        lines.append(f"Health={health.get('Status')}")
        for entry in (health.get("Log") or [])[-3:]:
            output = str(entry.get("Output", "")).strip().replace("\n", " ")[:300]
            lines.append(f"HealthCheck exit={entry.get('ExitCode')} {output}")
    return "\n".join(lines)
