"""Podman and Docker, read-only, through their Docker-compatible HTTP API.

monaitoring only ever sends GET requests. Mount the socket read-only, or better, put a
read-only socket proxy in front and point `detectors.containers.sockets` at it: a writable
Docker socket is root on the host. The compose file's proxy (packaging/container/
socket-proxy.cfg) answers on a socket file and lets through only the four GETs used here.
A proxy on a TCP port must not be reachable from the network; `check_container_api` checks.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import socket
import stat
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .clients import new_client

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
    # What says which service it is (topology.py). Only these values of the labels are
    # kept: the others can hold passwords.
    unit: str = ""  # the label PODMAN_SYSTEMD_UNIT
    compose: str = ""  # "project/service"
    ports: tuple[tuple[str, int], ...] = ()  # published TCP ports: (address, port)
    addresses: tuple[str, ...] = ()  # its own addresses in the engine's networks

    @property
    def unhealthy(self) -> bool:
        return "(unhealthy)" in self.status


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def parse_container(c: dict[str, Any]) -> ContainerInfo:
    """One entry of `/containers/json`. Docker and Podman leave out, or set to null, what a
    container does not have."""
    names = c.get("Names") or []
    name = str(names[0]).lstrip("/") if names else str(c.get("Id", ""))[:12]
    status = str(c.get("Status", ""))
    match = _EXIT_RE.search(status)
    code = c.get("ExitCode")  # podman sets it; docker only in the status text
    if code is None and match:
        code = int(match.group(1))
    labels = _dict(c.get("Labels"))
    project = str(labels.get("com.docker.compose.project") or "")
    service = str(labels.get("com.docker.compose.service") or "")
    ports = c.get("Ports")
    published = [
        (str(p.get("IP") or ""), p["PublicPort"])
        for p in (map(_dict, ports) if isinstance(ports, list) else ())
        if isinstance(p.get("PublicPort"), int) and p.get("Type", "tcp") == "tcp"
    ]
    networks = _dict(_dict(c.get("NetworkSettings")).get("Networks"))
    addresses = [str(_dict(n).get("IPAddress") or "") for n in networks.values()]
    return ContainerInfo(
        id=str(c.get("Id", "")),
        name=name,
        image=str(c.get("Image", "")),
        state=str(c.get("State", "")).lower(),
        status=status,
        exit_code=int(code) if code is not None else None,
        image_id=str(c.get("ImageID", "")),
        unit=str(labels.get("PODMAN_SYSTEMD_UNIT") or ""),
        compose=f"{project}/{service}" if project and service else "",
        ports=tuple(published),
        addresses=tuple(a for a in addresses if a),
    )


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


def own_addresses(proc: Path = Path("/proc")) -> list[str]:
    """This machine's addresses without loopback and link-local ones. With host networking,
    as in the compose file, a container sees the host's. A line it cannot read is skipped."""

    def lines(name: str) -> list[str]:
        try:
            return (proc / "net" / name).read_text(errors="replace").splitlines()
        except OSError:
            return []

    found: list[str] = []
    last = ""
    for line in lines("fib_trie"):
        words = line.split()
        if words[:1] == ["|--"]:
            try:
                last = str(ipaddress.IPv4Address(words[1]))
            except (IndexError, ValueError):
                last = ""
        elif words == ["/32", "host", "LOCAL"] and last and not last.startswith("127."):
            found.append(last)
    for line in lines("if_inet6"):
        words = line.split()
        try:
            if words[3] == "00":  # global scope (unique local addresses too)
                found.append(str(ipaddress.IPv6Address(int(words[0], 16))))
        except (IndexError, ValueError):
            continue
    return list(dict.fromkeys(found))


async def _resolve(host: str) -> list[str]:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return [str(info[4][0]) for info in infos]


def _is_loopback(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return address.is_loopback or address.is_unspecified  # 0.0.0.0 connects to this machine


async def check_container_api(
    sockets: list[str],
    addresses: list[str] | None = None,
    attempts: int = 6,
    wait_s: float = 10,
) -> None:
    """The start check of the `http://` entries. It only warns, and it never raises: the app
    awaits its tasks at shutdown."""
    try:
        await _check_container_api(sockets, addresses, attempts, wait_s)
    except Exception:
        log.warning("the start check of the container API failed", exc_info=True)


async def _check_container_api(
    sockets: list[str], addresses: list[str] | None, attempts: int, wait_s: float
) -> None:
    """Two warnings. A container API on this machine that also answers on a network address:
    the details of a container hold its environment variables, so passwords. And only
    loopback addresses that do not answer: nothing is watched then, silently. https:// is
    left out (such an API asks for a client certificate)."""
    addresses = own_addresses() if addresses is None else addresses
    silent: list[str] = []
    # trust_env=False: an HTTP_PROXY must not answer in place of the address.
    async with new_client(timeout=3, trust_env=False) as client:

        async def status(url: httpx.URL) -> int:
            async with client.stream("GET", url) as resp:  # the status is all we need
                return resp.status_code

        for configured in sockets:
            if not configured.startswith("http://"):
                continue
            try:
                url = httpx.URL(configured.rstrip("/") + "/containers/json")
            except httpx.InvalidURL:
                continue
            ips = await _resolve(url.host)
            loopback = bool(ips) and all(_is_loopback(ip) for ip in ips)
            if not loopback and not any(ip in addresses for ip in ips):
                continue  # another machine
            # The proxy may start after monaitoring: wait until it answers where configured.
            answered = False
            for attempt in range(attempts):
                try:
                    await status(url)
                    answered = True
                    break
                except httpx.HTTPError:
                    if attempt + 1 < attempts:
                        await asyncio.sleep(wait_s)
            if loopback and not answered:
                silent.append(f"{url.host}:{url.port or 80}")  # no URL: it may hold a password
            results = await asyncio.gather(
                *(status(url.copy_with(host=a)) for a in addresses), return_exceptions=True
            )
            open_on = [a for a, code in zip(addresses, results, strict=True) if code == 200]
            if open_on:
                log.warning(
                    "the container API on port %s also answers on %s: others on the network "
                    "can read the settings and passwords of your containers, unless a firewall "
                    "stops them. Let it listen on 127.0.0.1 only, or on a socket file (see "
                    "packaging/container/compose.yaml)",
                    url.port or 80,
                    ", ".join(open_on),
                )
    if sockets and len(silent) == len(sockets):
        log.warning(
            "containers are not watched: no container API answers on %s. The current "
            "compose.yaml uses a socket file: remove detectors.containers.sockets from "
            'config.yaml, or set it to ["/run/proxy/api.sock"]',
            ", ".join(silent),
        )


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
                client = new_client(base_url=endpoint.rstrip("/"), timeout=self.timeout_s)
            else:
                client = new_client(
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
        try:
            # For the whole answer: the client's timeout restarts with every byte.
            async with asyncio.timeout(self.timeout_s):
                resp = await self._client.get(path, params=params)
        except TimeoutError:
            raise httpx.ReadTimeout(f"no complete answer in {self.timeout_s:g} s") from None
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
        return [parse_container(c) for c in await self._list()]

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
