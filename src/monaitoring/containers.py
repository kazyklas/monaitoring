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
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

log = logging.getLogger(__name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_EXIT_RE = re.compile(r"Exited \((-?\d+)\)")
# While there is no engine socket, look for one at most this often.
LOOK_AGAIN_S = 30.0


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


def socket_state(path: str) -> str:
    """ "usable", "missing" (nothing there, or not a socket) or "denied" (this user may not
    use it). A directory it cannot traverse (rootful /run/podman for a non-root user) makes
    stat raise instead of returning False."""
    try:
        if not stat.S_ISSOCK(Path(path).stat().st_mode):
            return "missing"
    except PermissionError:
        return "denied"
    except OSError:
        return "missing"
    return "usable" if os.access(path, os.R_OK | os.W_OK) else "denied"


def usable_socket(path: str) -> bool:
    """A unix socket this user can connect to."""
    return socket_state(path) == "usable"


def valid_name(name: str) -> bool:
    return bool(_NAME_RE.fullmatch(name))


def _is_url(candidate: str) -> bool:
    return candidate.startswith(("http://", "https://"))


def _without_userinfo(url: str) -> str:
    """A proxy URL as it may be shown and logged: a user and password in it are secrets."""
    parts = urlsplit(url)
    return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1]))


class ContainerClient:
    """Talks to the first socket (or http URL) from the list that exists.

    The engine may start after monaitoring, so the choice is made when the client is used:
    while there is none, it looks again every `LOOK_AGAIN_S`. A choice is kept, also while
    the engine is down, so two engines do not take turns. Only one that never answered can
    be given up (`try_next`), because a socket file may be left over with nobody behind it.
    """

    def __init__(self, sockets: list[str], timeout_s: float = 10) -> None:
        self.sockets = sockets
        self.timeout_s = timeout_s
        self.endpoint: str | None = None
        self.answered = False  # the container list was read from this endpoint at least once
        self.problem: str | None = None  # why the last read of the container list failed
        self.engine = "Container engine"  # "Docker" or "Podman", once it has said so
        self._clients: dict[str, httpx.AsyncClient] = {}
        self._looked_at: float | None = None
        self._closed = False
        self._look()
        if self.endpoint is None:
            log.info("containers: no usable engine socket yet; looking again while running")

    @property
    def available(self) -> bool:
        """Whether there is something to talk to (not whether it answers)."""
        self._look()
        return self.endpoint is not None

    @property
    def label(self) -> str:
        """The endpoint without secrets: the incident subject, and safe to show."""
        endpoint = self.endpoint or ""
        return _without_userinfo(endpoint) if _is_url(endpoint) else endpoint

    def describe(self) -> str:
        """One line for Settings: what is used, or why nothing is."""
        if not self.available:
            if not self.sockets:
                return "no socket configured (detectors.containers.sockets)"
            looked = ", ".join(_without_userinfo(c) if _is_url(c) else c for c in self.sockets)
            denied = [c for c in self.sockets if not _is_url(c) and socket_state(c) == "denied"]
            if denied:
                return (
                    f"no usable socket: no permission for {', '.join(denied)} (looked at {looked})"
                )
            return f"no socket found, looked at {looked}"
        if self.problem is not None:
            who = f"{self.engine} at " if self.answered else ""
            return f"{who}{self.label} does not answer ({self.problem})"
        if not self.answered:
            return f"{self.label} (not asked yet)"
        return f"{self.engine} at {self.label}"

    def _look(self) -> None:
        if self.endpoint is not None or self._closed:
            return
        now = time.monotonic()
        if self._looked_at is not None and now - self._looked_at < LOOK_AGAIN_S:
            return
        self._looked_at = now
        for candidate in self.sockets:
            if _is_url(candidate) or usable_socket(candidate):
                self._use(candidate)
                return

    def _use(self, candidate: str) -> None:
        self.endpoint = candidate
        self.problem = None
        self.engine = "Container engine"
        log.info("containers: using %s", self.label)

    def try_next(self) -> None:
        """Give up an endpoint that never answered for the next usable one, if any."""
        if self.answered or self.endpoint is None or self.endpoint not in self.sockets:
            return
        i = self.sockets.index(self.endpoint)
        for candidate in self.sockets[i + 1 :] + self.sockets[:i]:
            if candidate != self.endpoint and (_is_url(candidate) or usable_socket(candidate)):
                self._use(candidate)
                return

    @property
    def _client(self) -> httpx.AsyncClient | None:
        endpoint = self.endpoint
        if endpoint is None:
            return None
        client = self._clients.get(endpoint)
        if client is None:
            if _is_url(endpoint):
                client = httpx.AsyncClient(base_url=endpoint.rstrip("/"), timeout=self.timeout_s)
            else:
                client = httpx.AsyncClient(
                    transport=httpx.AsyncHTTPTransport(uds=endpoint),
                    base_url="http://container-api",
                    timeout=self.timeout_s,
                )
            self._clients[endpoint] = client
        return client

    async def aclose(self) -> None:
        self._closed = True
        for client in list(self._clients.values()):
            await client.aclose()

    async def _get(self, path: str, **params: Any) -> httpx.Response:
        assert self._client is not None
        resp = await self._client.get(path, params=params)
        resp.raise_for_status()
        return resp

    def _why(self, exc: Exception) -> str:
        if isinstance(exc, httpx.HTTPStatusError):
            return f"HTTP {exc.response.status_code}"
        if isinstance(exc, httpx.TimeoutException):
            return f"no answer in {self.timeout_s:g} s"
        if isinstance(exc, ValueError):
            return "answer not understood"
        if self.endpoint and not _is_url(self.endpoint):
            if socket_state(self.endpoint) == "denied":
                return "no permission"
        return "cannot connect" if isinstance(exc, httpx.ConnectError) else "connection failed"

    async def _list(self) -> list[Any]:
        """The container list. Remembers whether the engine answered, for Settings and the
        `container engine does not answer` incident."""
        endpoint = self.endpoint
        try:
            resp = await self._get("/containers/json", all="true")
            data = resp.json()
            if not isinstance(data, list):
                raise ValueError("the container list is not a list")
        except (httpx.HTTPError, ValueError) as exc:
            if endpoint == self.endpoint:
                self.problem = self._why(exc)
            raise
        if endpoint == self.endpoint:
            self.answered, self.problem = True, None
            server = resp.headers.get("server", "")
            if server.startswith("Docker/"):
                self.engine = "Docker"
            elif server.startswith("Libpod/"):
                self.engine = "Podman"
        return data

    async def ps(self) -> list[ContainerInfo]:
        if not self.available:
            return []
        out: list[ContainerInfo] = []
        for c in await self._list():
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
        if not self.available:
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
