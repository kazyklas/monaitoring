"""Podman and Docker, read-only, through their Docker-compatible HTTP API.

monaitoring only ever sends GET requests. Mount the socket read-only, or better, put a
read-only socket proxy in front and point `detectors.containers.sockets` at it: a writable
Docker socket is root on the host. The compose file's proxy (packaging/container/
socket-proxy.cfg) answers on a socket file and lets through only the GETs used here.
A proxy on a TCP port must not be reachable from the network; `check_container_api` checks.

One `ContainerClient` talks to one entry of the list. `Engines` holds them all, asks them at
the same time, sees when two entries are one engine, and gives containers of the same name
in two engines different names.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import stat
import struct
import time
from contextlib import suppress
from dataclasses import dataclass, replace
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from .clients import new_client
from .host import in_image
from .journaloutput import clean

log = logging.getLogger(__name__)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_EXIT_RE = re.compile(r"Exited \((-?\d+)\)")
# While there is no engine socket, look for one at most this often.
LOOK_AGAIN_S = 30.0
DF_TIMEOUT_S = 60  # an engine adds up its disk use slowly
# The details of stopped containers, for their ports (Docker): at most this many calls at
# once and in one round, none started after LOOKUP_ROUND_S, and a failed one is asked again
# only after ASK_AGAIN_S. A round is so never held up for more than the two times together.
LOOKUPS_AT_ONCE = 4
LOOKUPS_PER_ROUND = 50
LOOKUP_ROUND_S = 1.0
LOOKUP_TIMEOUT_S = 1.0
ASK_AGAIN_S = 300.0
_RUNS = ("running", "paused")  # these have their ports in the list
# Once one engine has answered, the others are not waited for longer than this, so that a
# slow one delays nobody. Its answer is used at the next check.
PATIENCE_S = 2.0
# The folders of the containers are asked for once, when a disk is missing, so an answer that
# comes late is lost. A slow engine on a small computer needs 3 s for its list. Shorter than
# the 5 s the caller waits: an engine that hangs must not take the other answers with it.
MOUNTS_S = 4.0
# Names with the engine in them ("web (podman)") are remembered, but not for ever.
MAX_CLAIMS = 2000

# Who ended a stopped container.
PURPOSE = "purpose"  # somebody stopped it through the engine
SELF = "self"  # it ended by itself
UNKNOWN = "unknown"
# `UNKNOWN`, and Docker has nothing at all of this end: it may have been restarted since.
NO_TRACE = "no trace"
ENDED_SAID = {PURPOSE: "stopped on purpose through the engine", SELF: "by itself"}
# For the events of one container, or Podman's own details of it.
EVENTS_TIMEOUT_S = 2.0
EVENTS_BYTES = 1_000_000
EVENTS_LINES = 2000  # Docker keeps 256; parsing is done on the event loop
# Podman says `StoppedByUser` from this version on.
PODMAN_SAYS_FROM = (4, 7)
# Docker's time to end a container before it kills it, and what `die` may come after that.
STOP_TIMEOUT_S = 10
KILL_SLACK_S = 5
DEADLY = {signal.SIGKILL, signal.SIGTERM, signal.SIGINT, signal.SIGQUIT}
# Podman names no signal: after a `kill`, only these exit codes are those of a stop.
STOPPED_EXIT = {0, 130, 137, 143}
MAX_ENDS = 1000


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
    engine: str = ""  # "Docker" or "Podman", once the engine has said so
    created: int = 0  # when it was made, in seconds since 1970; 0: not said
    swarm: bool = False  # a task of Docker Swarm, which looks after it

    @property
    def unhealthy(self) -> bool:
        return "(unhealthy)" in self.status


def as_dict(value: object) -> dict[str, Any]:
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
    labels = as_dict(c.get("Labels"))
    project = str(labels.get("com.docker.compose.project") or "")
    service = str(labels.get("com.docker.compose.service") or "")
    ports = c.get("Ports")
    published = [
        (str(p.get("IP") or ""), p["PublicPort"])
        for p in (map(as_dict, ports) if isinstance(ports, list) else ())
        if isinstance(p.get("PublicPort"), int) and p.get("Type", "tcp") == "tcp"
    ]
    networks = as_dict(as_dict(c.get("NetworkSettings")).get("Networks"))
    addresses = [str(as_dict(n).get("IPAddress") or "") for n in networks.values()]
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
        created=_made(c.get("Created")),
        swarm="com.docker.swarm.task.id" in labels,
    )


def _made(value: object) -> int:
    """`Created` of the list: seconds since 1970 (Docker, Podman)."""
    return int(value) if isinstance(value, int | float) and 0 < value < 2**40 else 0


def _bound_ports(details: dict[str, Any]) -> tuple[tuple[str, int], ...]:
    """The fixed TCP ports of the host in `inspect`, as `ports` of `ContainerInfo`. A port
    that is chosen at each start (no number, or a range) says nothing while it is stopped."""
    host = details.get("HostConfig")
    if not isinstance(host, dict):
        raise ValueError("the container details have no HostConfig")
    found: list[tuple[str, int]] = []
    for key, bindings in as_dict(host.get("PortBindings")).items():
        if not str(key).endswith("/tcp") or not isinstance(bindings, list):
            continue
        for binding in map(as_dict, bindings):
            port = str(binding.get("HostPort") or "")
            if port.isascii() and port.isdigit() and 0 < int(port) <= 65535:
                found.append((str(binding.get("HostIp") or ""), int(port)))
    return tuple(found)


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
    """One entry of `detectors.containers.sockets`: a unix socket or an http(s) URL.

    The engine may start after monaitoring, so the socket is looked for when the client is
    used: while there is none, again every `LOOK_AGAIN_S`. Once found it is kept, also while
    the engine is down, until `forget` says that it is gone for good.
    """

    def __init__(self, entry: str, timeout_s: float = 10) -> None:
        self.entry = entry
        self.timeout_s = timeout_s
        self.found = False  # there is something to talk to
        self.answered = False  # the container list was read from it at least once
        self.denied = False  # the socket is there, and this user may not use it
        self.problem: str | None = None  # why the last read of the container list failed
        self.engine = "Container engine"  # "Docker" or "Podman", once it has said so
        self.version: tuple[int, ...] = ()  # of Podman, as far as it has said so
        self._skew = 0.0  # seconds that the engine's clock is ahead of ours
        self._refused = False  # the question who ended a container was refused, and logged
        self._http: httpx.AsyncClient | None = None
        self._looked_at: float | None = None
        self._closed = False
        self._listing: asyncio.Task[list[ContainerInfo]] | None = None
        self._given_up: asyncio.Task[list[ContainerInfo]] | None = None  # nobody waited
        # The answer of a read that came too late, until the detector has used it.
        self.late: asyncio.Task[list[ContainerInfo]] | None = None
        # By container id, forgotten when it leaves the list: its ports, and when to ask
        # again for those that could not be read.
        self._published: dict[str, tuple[tuple[str, int], ...]] = {}
        self._ask_after: dict[str, float] = {}
        self._lookup_logged = False

    @property
    def label(self) -> str:
        """The entry without secrets: the incident subject, and safe to show."""
        return _without_userinfo(self.entry) if _is_url(self.entry) else self.entry

    @property
    def identity(self) -> str:
        """The same for two entries that are one socket (a link to it)."""
        return self.entry if _is_url(self.entry) else os.path.realpath(self.entry)

    @property
    def missing(self) -> bool:
        """Whether there is no socket (any more). A URL is never missing."""
        return not _is_url(self.entry) and socket_state(self.entry) == "missing"

    def look(self) -> bool:
        if self.found or self._closed:
            return self.found
        now = time.monotonic()
        if self._looked_at is not None and now - self._looked_at < LOOK_AGAIN_S:
            return False
        self._looked_at = now
        state = "usable" if _is_url(self.entry) else socket_state(self.entry)
        self.denied = state == "denied"
        if state == "usable":
            self.found = True
            self.problem = None
            self.engine = "Container engine"
            log.info("containers: using %s", self.label)
        return self.found

    def forget(self) -> None:
        """The engine is gone for good: start again, as before it was ever found."""
        self.found = self.answered = False
        self.problem = None
        self.late = self._given_up = None
        self._looked_at = None

    def give_up(self, task: asyncio.Task[list[ContainerInfo]]) -> None:
        self._given_up = task

    def listing(self) -> asyncio.Task[list[ContainerInfo]]:
        """The read of the container list that runs now, or a new one. Two callers share
        it, and a slow one is not asked again while it still runs."""
        if self._listing is None or self._listing.done():
            self._listing = asyncio.create_task(self.ps())
            self._listing.add_done_callback(self._listed)
        return self._listing

    def _listed(self, task: asyncio.Task[list[ContainerInfo]]) -> None:
        # Nobody may be waiting any more: a bug of ours must not vanish without a line.
        if task.cancelled():
            return
        if task is self._given_up:
            self.late = task
        if (exc := task.exception()) is None:
            return
        if not isinstance(exc, (httpx.HTTPError, ValueError)):
            log.error("containers: reading the list of %s failed", self.label, exc_info=exc)

    @property
    def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            if _is_url(self.entry):
                self._http = new_client(base_url=self.entry.rstrip("/"), timeout=self.timeout_s)
            else:
                self._http = new_client(
                    transport=httpx.AsyncHTTPTransport(uds=self.entry),
                    base_url="http://container-api",
                    timeout=self.timeout_s,
                )
        return self._http

    async def aclose(self) -> None:
        self._closed = True
        if self._listing is not None:
            self._listing.cancel()
            await asyncio.gather(self._listing, return_exceptions=True)
        if self._http is not None:
            await self._http.aclose()

    async def _get(self, path: str, **params: Any) -> httpx.Response:
        return await self._get_within(self.timeout_s, path, params)

    async def _get_within(
        self, limit_s: float, path: str, params: dict[str, Any]
    ) -> httpx.Response:
        try:
            # For the whole answer: the client's timeout restarts with every byte.
            async with asyncio.timeout(limit_s):
                resp = await self._client.get(path, params=params, timeout=limit_s)
        except TimeoutError:
            raise httpx.ReadTimeout(f"no complete answer in {limit_s:g} s") from None
        resp.raise_for_status()
        return resp

    def _why(self, exc: Exception) -> str:
        if isinstance(exc, httpx.HTTPStatusError):
            return f"HTTP {exc.response.status_code}"
        if isinstance(exc, httpx.TimeoutException):
            return f"no answer in {self.timeout_s:g} s"
        if isinstance(exc, ValueError):
            return "answer not understood"
        if not _is_url(self.entry):
            if socket_state(self.entry) == "denied":
                return "no permission"
        return "cannot connect" if isinstance(exc, httpx.ConnectError) else "connection failed"

    async def _list(self) -> list[Any]:
        """The container list. Remembers whether the engine answered, for Settings and the
        `does not answer` incident."""
        try:
            resp = await self._get("/containers/json", all="true")
            data = resp.json()
            if not isinstance(data, list):
                raise ValueError("the container list is not a list")
        except (httpx.HTTPError, ValueError) as exc:
            self.problem = self._why(exc)
            raise
        self.answered, self.problem = True, None
        server = resp.headers.get("server", "")
        if server.startswith("Docker/"):
            self.engine = "Docker"
        elif server.startswith("Libpod/"):
            self.engine = "Podman"
            said = re.match(r"Libpod/(\d{1,6})\.(\d{1,6})", server)
            self.version = (int(said[1]), int(said[2])) if said else ()
        with suppress(ValueError, TypeError):  # no `Date`, or one we cannot read
            skew = parsedate_to_datetime(resp.headers.get("date", "")).timestamp() - time.time()
            self._skew = skew if abs(skew) > 2 else 0.0  # it has whole seconds only
        return data

    async def mount_sources(self) -> list[tuple[str, list[str]]]:
        """Every container with the folders of the computer that are mounted into it."""
        out = []
        for c in map(as_dict, await self._list()):
            mounted = c.get("Mounts")
            sources = [
                str(as_dict(m).get("Source") or "")
                for m in (mounted if isinstance(mounted, list) else [])
            ]
            out.append((parse_container(c).name, [s for s in sources if s]))
        return out

    async def ps(self) -> list[ContainerInfo]:
        data = await self._list()
        kind = self.engine if self.engine in ("Docker", "Podman") else ""
        return [replace(parse_container(c), engine=kind) for c in data]

    async def with_published_ports(self, found: list[ContainerInfo]) -> list[ContainerInfo]:
        """`found`, the whole list, with the ports of stopped containers. Docker lists them
        only while a container runs (Podman always): the ones seen then are kept, else the
        details are asked once. What fails or does not fit in this round comes later."""
        if self.engine == "Podman":
            return found
        ids = {c.id for c in found}
        self._published = {i: p for i, p in self._published.items() if i in ids}
        self._ask_after = {i: t for i, t in self._ask_after.items() if i in ids}
        now = time.monotonic()
        due: list[ContainerInfo] = []
        for c in found:
            if c.ports:
                self._published[c.id] = c.ports
                self._ask_after.pop(c.id, None)
            elif c.state not in _RUNS and c.id not in self._published and valid_name(c.id):
                if self._ask_after.get(c.id, now) <= now:
                    due.append(c)
        # First those never asked, then those that failed; among them the crashed ones,
        # which may have an incident, before the cleanly stopped.
        due.sort(key=lambda c: (c.id in self._ask_after, c.exit_code in (0, None)))
        queue = iter(due[:LOOKUPS_PER_ROUND])
        deadline = now + LOOKUP_ROUND_S

        async def worker() -> None:
            for c in queue:  # shared: each container is taken by one worker
                await self._look_up(c.id)
                if time.monotonic() >= deadline:
                    break

        await asyncio.gather(*(worker() for _ in range(LOOKUPS_AT_ONCE)))
        return [
            replace(c, ports=self._published[c.id])
            if not c.ports and c.state not in _RUNS and c.id in self._published
            else c
            for c in found
        ]

    async def _look_up(self, container_id: str) -> None:
        try:
            async with asyncio.timeout(LOOKUP_TIMEOUT_S):
                ports = _bound_ports(await self.inspect(container_id))
        except (httpx.HTTPError, ValueError, TimeoutError) as exc:
            self._ask_after[container_id] = time.monotonic() + ASK_AGAIN_S
            gone = isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 404
            if not gone and not self._lookup_logged:  # once: it is asked again and again
                self._lookup_logged = True
                why = "no answer in time" if isinstance(exc, TimeoutError) else self._why(exc)
                log.info(
                    "containers: cannot read the ports of a stopped container (%s); "
                    "trying again later",
                    why,
                )
            return
        self._published[container_id] = ports
        self._ask_after.pop(container_id, None)

    async def images(self) -> list[dict[str, Any]]:
        """The raw image list (`Id`, `RepoTags`, `RepoDigests`, `Created`, `Size`)."""
        data = (await self._get("/images/json")).json()
        return [i for i in data if isinstance(i, dict)] if isinstance(data, list) else []

    async def image_disk_use(self) -> dict[str, Any]:
        """`/system/df` for images and the build cache only: without `type` Docker also walks
        through every volume, which can take minutes. Podman ignores it."""
        only = {"type": ["image", "build-cache"]}
        resp = await self._get_within(DF_TIMEOUT_S, "/system/df", only)
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("unexpected answer to /system/df")
        return data

    async def volume_disk_use(self) -> dict[str, Any]:
        """`/system/df` for containers and volumes: the engine walks through all their files,
        which can take many minutes. It stops when we give up. Podman ignores `type`.
        Without `verbose`, Docker's version after 1.52 sends only the sums."""
        only = {"type": ["container", "volume"], "verbose": "1"}
        data = (await self._get_within(DF_TIMEOUT_S, "/system/df", only)).json()
        if not isinstance(data, dict):
            raise ValueError("unexpected answer to /system/df")
        return data

    async def libpod_inspect(self, container_id: str) -> dict[str, Any]:
        """Podman's own details of a container."""
        if not valid_name(container_id):
            raise ValueError("invalid container name")
        path = f"/v4.0.0/libpod/containers/{quote(container_id, safe='')}/json"
        return as_dict((await self._get(path)).json())

    async def inspect(self, name: str) -> dict[str, Any]:
        if not valid_name(name):
            raise ValueError("invalid container name")
        data = (await self._get(f"/containers/{quote(name, safe='')}/json")).json()
        return data if isinstance(data, dict) else {}

    async def stopped_by_user(self, container_id: str) -> bool:
        """Podman's own details: whether it was stopped or killed through Podman. The field
        is left out when it is false."""
        state = as_dict((await self.libpod_inspect(container_id)).get("State"))
        if not state:
            raise ValueError("the container details have no State")
        return state.get("StoppedByUser") is True

    async def events(self, container_id: str, since: int = 1) -> list[dict[str, Any]]:
        """What the engine still has of the starts, signals, ends and stops of one container.
        Docker keeps the last 256 events of all containers."""
        filters = {"container": [container_id], "event": ["start", "kill", "die", "stop"]}
        # With `until` in the past the answer ends at once; without it, never. An engine
        # whose clock is off says the time in whole seconds only: add the one that is lost.
        until = time.time() + self._skew + (1 if self._skew else 0)
        # The compose file's proxy lets through only this shape (socket-proxy.cfg).
        params = {
            "since": str(since),
            "until": f"{until:.3f}",
            "filters": json.dumps(filters, separators=(",", ":")),
        }
        body = bytearray()
        async with self._client.stream("GET", "/events", params=params) as resp:
            resp.raise_for_status()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > EVENTS_BYTES or body.count(b"\n") > EVENTS_LINES:
                    raise ValueError("too many events")
        found = [json.loads(line) for line in body.splitlines() if line.strip()]
        return [e for e in found if isinstance(e, dict)]

    def refused(self, exc: Exception) -> None:
        """One line when the engine or its proxy will not say who ended a container."""
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 404:
            return  # the container is gone
        if not self._refused:
            self._refused = True
            log.warning(
                "containers: %s does not say who stopped a container (%s); a socket proxy must "
                "allow GET /events, or for Podman GET /v4.0.0/libpod/containers/<id>/json",
                self.label,
                self._why(exc),
            )

    async def logs(self, name: str, tail: int = 100, since: datetime | None = None) -> list[str]:
        if not valid_name(name):
            raise ValueError("invalid container name")
        window = {} if since is None else {"since": str(int(since.timestamp()))}
        resp = await self._get(
            f"/containers/{quote(name, safe='')}/logs",
            stdout="true",
            stderr="true",
            timestamps="true",
            tail=str(max(1, min(tail, 500 if since is None else 2000))),
            **window,
        )
        return [clean(line) for line in demux(resp.content).splitlines()]


@dataclass(frozen=True)
class Listing:
    """What one engine said this time."""

    key: str  # the label of its first entry
    labels: tuple[str, ...]  # of every entry that leads to it
    client: ContainerClient  # the one that answered, else the first entry
    kind: str  # "Docker", "Podman" or ""
    containers: list[ContainerInfo] | None  # None: it did not answer
    error: BaseException | None = None
    reason: str = ""  # why it did not answer, in a few words
    answered: bool = False  # one of its entries answered at least once
    missing: bool = False  # it has no socket any more
    waiting: bool = False  # no answer yet, and its time limit is not over


def _number(name: object) -> int:
    """A signal as Docker writes it: `15`, `SIGQUIT`, `QUIT` or `RTMIN+3`."""
    text = str(name or "").upper().removeprefix("SIG")
    if text.isascii() and text.isdigit() and len(text) < 4:
        return int(text)
    base, plus, offset = text.partition("+")
    found = getattr(signal, f"SIG{base}", None)
    if not isinstance(found, int):
        return 0
    return found + (int(offset) if plus and offset.isascii() and offset.isdigit() else 0)


def _ns(event: dict[str, Any]) -> int:
    try:
        return int(event.get("timeNano") or int(event.get("time") or 0) * 1_000_000_000)
    except (TypeError, ValueError, OverflowError):
        return 0


def _from_events(events: list[dict[str, Any]], info: dict[str, Any], kind: str) -> str:
    """What follows the last `start` of a container. `docker stop` logs `kill`, `die` and
    `stop` (only `stop` while it is being restarted), `docker kill` logs `kill` and `die`, a
    crash only `die`. A `kill` that did not end it (HUP to reload) says nothing. Docker has
    none of these, nor a deadly `kill`, for an end that it does not remember."""
    config = as_dict(info.get("Config"))
    found = [(str(e.get("Action") or e.get("status") or ""), e) for e in sorted(events, key=_ns)]
    starts = [i for i, (action, _e) in enumerate(found) if action == "start"]
    after = found[starts[-1] + 1 :] if starts else found
    if any(action == "stop" for action, _e in after):
        return PURPOSE
    deadly = DEADLY | {_number(config.get("StopSignal"))}
    kills = [
        e
        for action, e in after
        if action == "kill"
        and _number(as_dict(as_dict(e.get("Actor")).get("Attributes")).get("signal"))
        in deadly - {0}
    ]
    ends = [e for action, e in after if action == "die"]
    if not ends:
        # No longer kept, or the daemon was started again.
        return NO_TRACE if kind == "Docker" and not kills else UNKNOWN
    try:
        timeout = config.get("StopTimeout")
        window = (STOP_TIMEOUT_S if timeout is None else max(0, int(timeout))) + KILL_SLACK_S
    except (TypeError, ValueError, OverflowError):
        window = STOP_TIMEOUT_S + KILL_SLACK_S
    for event in kills:
        # The `kill` of a `docker kill` can be logged a moment after its `die`.
        if -1 <= (_ns(ends[-1]) - _ns(event)) / 1e9 <= window:
            return PURPOSE
    # Where the engine did not say what it is, a lone `die` proves nothing: Podman has one
    # also for `podman stop`.
    return SELF if kind == "Docker" else UNKNOWN


def ended_without_asking(client: ContainerClient, info: dict[str, Any]) -> str | None:
    """What `inspect` alone says about who ended a container; None: the engine knows more."""
    state = as_dict(info.get("State"))
    if state.get("OOMKilled") or str(state.get("Error") or "").strip():
        return SELF  # the kernel ended it, or it could not be started
    finished = str(state.get("FinishedAt") or "")
    if not finished or finished.startswith("0001-"):
        return UNKNOWN
    if client.engine == "Podman" and client.version < PODMAN_SAYS_FROM:
        return UNKNOWN  # its events say `die` whoever ended it
    return None


def _started(info: dict[str, Any]) -> float:
    """When the run that ended began, in seconds; 0 when the engine does not say."""
    try:
        moment = datetime.fromisoformat(str(as_dict(info.get("State")).get("StartedAt")))
        return max(0.0, moment.timestamp())
    except (ValueError, OverflowError):
        return 0.0


async def _podman_flagged(client: ContainerClient, container_id: str, info: dict[str, Any]) -> str:
    """Podman's `StoppedByUser` stays set after any `podman kill`, also one that only asks a
    program to reload: without a `kill` in this run it was a stop, with one the exit code
    says whether that ended it."""
    started = _started(info)
    try:
        events = await client.events(container_id, since=max(1, int(started) - 1))
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code >= 500:
            raise
        client.refused(exc)
        return PURPOSE
    except (ValueError, RecursionError) as exc:
        client.refused(ValueError(str(exc)))
        return PURPOSE
    found = [(str(e.get("Action") or e.get("status") or ""), e) for e in sorted(events, key=_ns)]
    starts = [i for i, (action, _e) in enumerate(found) if action == "start"]
    if starts:
        run = found[starts[-1] + 1 :]
    else:
        run = [(action, e) for action, e in found if _ns(e) >= started * 1e9]
    if not any(action == "kill" for action, _e in run):
        return PURPOSE
    code = as_dict(info.get("State")).get("ExitCode")
    return PURPOSE if code in STOPPED_EXIT else SELF


async def who_ended(client: ContainerClient, container_id: str, info: dict[str, Any]) -> str:
    """Who ended a stopped container: `PURPOSE`, `SELF`, `UNKNOWN` or `NO_TRACE`. `info` is
    its `inspect`. Raises `TimeoutError` or `httpx.HTTPError` when the engine did not answer and
    may answer later."""
    if (known := ended_without_asking(client, info)) is not None:
        return known
    try:
        async with asyncio.timeout(EVENTS_TIMEOUT_S):
            if client.engine == "Podman":
                if not await client.stopped_by_user(container_id):
                    return SELF
                return await _podman_flagged(client, container_id, info)
            if not valid_name(container_id):
                return UNKNOWN
            return _from_events(await client.events(container_id), info, client.engine)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code >= 500:
            raise
        client.refused(exc)
    except (ValueError, RecursionError) as exc:  # not the answer of a container API
        client.refused(ValueError(str(exc)))
    return UNKNOWN


async def _wait_patiently(tasks: list[asyncio.Task[Any]], patience: float) -> None:
    """Wait until one has succeeded, and then only a little for the others. When none
    succeeds, each is waited for until its own time limit."""
    pending = set(tasks)
    while pending:
        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        if any(not t.cancelled() and t.exception() is None for t in done):
            break
    if pending:
        await asyncio.wait(pending, timeout=patience)


class Engines:
    """All the container engines of the list, in its order.

    Two entries are one engine when they are the same socket file (a link), or when their
    lists share a container (a proxy and the socket behind it): the later one is then only
    used while the earlier one does not answer. A container keeps its name. Only when another
    engine has one with the same name, the later one is called `web (podman)`, and keeps that
    name while the program runs.
    """

    def __init__(self, sockets: list[str], timeout_s: float = 10) -> None:
        self.sockets = sockets
        self.clients = [ContainerClient(s, timeout_s) for s in dict.fromkeys(sockets)]
        self._twins: dict[ContainerClient, ContainerClient] = {}  # later: earlier
        self._claims: dict[tuple[str, str], str] = {}  # (engine, real name): shown name
        self._reals: dict[tuple[str, str], str] = {}  # (engine, shown name): real name
        self._known: dict[str, set[str]] = {}  # engine: the real names it had last
        self._kinds: dict[str, str] = {}
        self._routes: dict[str, tuple[ContainerClient, str]] = {}  # id: (client, engine)
        self._answering: dict[str, ContainerClient] = {}
        self._ends: dict[str, tuple[str, str]] = {}  # id: (FinishedAt, who ended it)
        if not self._found():
            log.info("containers: no usable engine socket yet; looking again while running")

    def _found(self) -> list[ContainerClient]:
        """The entries with something to talk to, without links to an earlier one."""
        out: dict[str, ContainerClient] = {}
        for c in self.clients:
            if c.look():
                out.setdefault(c.identity, c)
        return list(out.values())

    def _groups(self) -> list[list[ContainerClient]]:
        found = self._found()
        groups: dict[ContainerClient, list[ContainerClient]] = {}
        for c in found:
            first = self._twins.get(c)
            if first is not None and first in groups:
                groups[first].append(c)
            else:
                groups[c] = [c]
        return list(groups.values())

    @property
    def available(self) -> bool:
        """Whether there is something to talk to (not whether it answers)."""
        return bool(self._found())

    def kind(self, key: str) -> str:
        return self._kinds.get(key, "")

    def used(self) -> list[ContainerClient]:
        """The client of each engine: the one that answered last."""
        return [self._answering.get(g[0].label, g[0]) for g in self._groups()]

    async def listings(self, *, wait_all: bool = False, consume: bool = False) -> list[Listing]:
        """What each engine says. `wait_all` waits for every engine; the detector passes
        `consume`: it has then used the answers that came late."""
        groups = self._groups()
        if not groups:
            return []
        current = {c: c.listing() for g in groups for c in g}
        if wait_all:
            await asyncio.wait(current.values())
        else:
            await _wait_patiently(list(current.values()), PATIENCE_S)
        tasks = {}
        for c, task in current.items():
            if task.done():
                tasks[c] = task
            else:
                c.give_up(task)
                tasks[c] = c.late or task
            if consume:
                c.late = None
        await self._same_by_images(groups, tasks)
        found: list[Listing] = []
        ids: dict[str, int] = {}  # container id: index in `found`
        for group in groups:
            listing = self._listing(group, tasks)
            if listing.containers is None:
                found.append(listing)
                continue
            same = next((ids[c.id] for c in listing.containers if c.id in ids), None)
            if same is None:
                ids.update({c.id: len(found) for c in listing.containers})
                found.append(listing)
                continue
            # The same engine twice: from now on it counts once.
            first = found[same]
            for c in group:
                self._twins[c] = next(g[0] for g in groups if g[0].label == first.key)
            found[same] = replace(first, labels=first.labels + listing.labels)
        for listing in found:
            for label in listing.labels[1:]:
                self._adopt(label, listing.key)
        return [self._named(listing) for listing in found]

    async def _same_by_images(
        self,
        groups: list[list[ContainerClient]],
        tasks: dict[ContainerClient, asyncio.Task[Any]],
    ) -> None:
        """Without containers nothing shows that two entries are one engine. The same kind
        of engine with exactly the same images is. `groups` is changed in place."""
        empty: dict[str, list[list[ContainerClient]]] = {}
        for group in groups:
            task = tasks[group[0]]
            if task.done() and task.exception() is None and not task.result():
                if (kind := group[0].engine) in ("Docker", "Podman"):
                    empty.setdefault(kind, []).append(group)
        for same_kind in empty.values():
            if len(same_kind) < 2:
                continue
            asked = [asyncio.create_task(g[0].images()) for g in same_kind]
            _done, late = await asyncio.wait(asked, timeout=PATIENCE_S)
            for task in late:
                task.cancel()
            await asyncio.gather(*asked, return_exceptions=True)
            firsts: dict[frozenset[str], list[ContainerClient]] = {}
            for group, images in zip(same_kind, asked, strict=True):
                if images.cancelled():
                    continue
                if (exc := images.exception()) is not None:
                    if not isinstance(exc, (httpx.HTTPError, ValueError)):
                        raise exc  # a bug of ours
                    continue
                ids = frozenset(str(i.get("Id", "")) for i in images.result())
                if not ids:
                    continue
                first = firsts.setdefault(ids, group)
                if first is not group:
                    for c in group:
                        self._twins[c] = first[0]
                    first += group
                    groups.remove(group)

    def _adopt(self, old: str, new: str) -> None:
        """`old` turned out to be another way to the engine `new`: its names go there."""
        if old not in self._known:
            return
        for claim, shown in [(c, s) for c, s in self._claims.items() if c[0] == old]:
            self._unclaim(claim)
            self._claim((new, claim[1]), shown)
        self._known[new] = self._known.get(new, set()) | self._known.pop(old)
        self._kinds.pop(old, None)
        self._answering.pop(old, None)

    def _listing(
        self,
        group: list[ContainerClient],
        tasks: dict[ContainerClient, asyncio.Task[Any]],
    ) -> Listing:
        first = group[0]
        results: dict[ContainerClient, list[ContainerInfo]] = {}
        error: BaseException | None = None
        waiting = False
        for c in group:
            task = tasks[c]
            if not task.done():
                waiting = True
            elif (exc := task.exception()) is None:
                results[c] = task.result()
            elif isinstance(exc, (httpx.HTTPError, ValueError)):
                error = error or exc
            else:
                raise exc  # a bug of ours
        # A twin that no longer shares a single container is an engine of its own.
        if first in results:
            mine = {c.id for c in results[first]}
            for c, other in results.items():
                if c is not first and mine and other and not mine & {x.id for x in other}:
                    self._twins.pop(c, None)
        client = next(iter(results), first)
        containers = results.get(client)
        kind = next((c.engine for c in group if c.engine in ("Docker", "Podman")), "")
        key = first.label
        if kind:
            self._kinds[key] = kind
        if containers is not None:
            self._answering[key] = client
        same = {c.identity for c in group}
        links = [c for c in self.clients if c.found and c not in group and c.identity in same]
        return Listing(
            key=key,
            labels=tuple(c.label for c in (*group, *links)),
            client=client,
            kind=kind or self.kind(key),
            containers=containers,
            error=None if containers is not None else error,
            reason="" if containers is not None else first.problem or "no answer yet",
            waiting=containers is None and error is None and waiting,
            answered=any(c.answered for c in group),
            missing=all(c.missing for c in group),
        )

    # -- names ---------------------------------------------------------------------------

    def _taken(self, key: str) -> set[str]:
        return {
            shown
            for (other, real), shown in self._claims.items()
            if other != key and real in self._known.get(other, ())
        }

    def _named(self, listing: Listing) -> Listing:
        if listing.containers is None:
            return listing
        key = listing.key
        taken = self._taken(key)
        reals = {c.name for c in listing.containers}
        # A plain name is free again when its container is gone from its engine.
        for claim, shown in list(self._claims.items()):
            if claim[0] == key and claim[1] not in reals and claim[1] == shown:
                if claim[1] not in self._known.get(key, ()):
                    self._unclaim(claim)
        self._known[key] = reals
        out: list[ContainerInfo] = []
        for c in listing.containers:
            claim = (key, c.name)
            name = self._claims.get(claim)
            if name is None or name in taken:
                name = c.name
                word = listing.kind.lower() or "engine"
                number = 1
                while name in taken:
                    name = f"{c.name} ({word}{'' if number == 1 else f' {number}'})"
                    number += 1
                self._claim(claim, name)
            self._routes[c.id] = (listing.client, key)
            out.append(replace(c, name=name))
        while len(self._claims) > MAX_CLAIMS:
            self._unclaim(next(iter(self._claims)))
        if len(self._routes) > 4 * MAX_CLAIMS:
            self._routes = {c.id: (listing.client, key) for c in listing.containers}
        return replace(listing, containers=out)

    def _claim(self, claim: tuple[str, str], shown: str) -> None:
        self._unclaim(claim)
        self._claims[claim] = shown
        self._reals[(claim[0], shown)] = claim[1]

    def _unclaim(self, claim: tuple[str, str]) -> None:
        shown = self._claims.pop(claim, None)
        if shown is not None and self._reals.get((claim[0], shown)) == claim[1]:
            del self._reals[(claim[0], shown)]

    def real_name(self, key: str, shown: str) -> str:
        return self._reals.get((key, shown), shown)

    def renamed(self, key: str) -> dict[str, str]:
        """Shown name to the engine's own, for the containers that have another one."""
        here = self._known.get(key, set())
        return {s: r for (k, r), s in self._claims.items() if k == key and s != r and r in here}

    def may_be_of(self, key: str, name: str) -> bool:
        """Whether a name that no list has may belong to this engine: only to the first
        one, and only when no other engine has it."""
        groups = self._groups()
        return bool(groups) and groups[0][0].label == key and name not in self._taken(key)

    def missing(self, key: str) -> bool:
        """Whether no socket is there for this engine."""
        return all(c.missing for c in self.clients if c.label == key)

    def labels(self) -> set[str]:
        return {c.label for c in self.clients}

    def restore(self, key: str, kind: str, names: dict[str, str]) -> None:
        """What was known before a restart of monaitoring: shown name to the engine's own."""
        if kind:
            self._kinds[key] = kind
        for shown, real in names.items():
            self._claim((key, real), shown)
        self._known[key] = set(names.values())

    def forget(self, key: str) -> None:
        for c in self.clients:
            if c.label == key:
                c.forget()
        self._twins = {
            later: first
            for later, first in self._twins.items()
            if later.label != key and first.label != key
        }
        for claim in [c for c in self._claims if c[0] == key]:
            self._unclaim(claim)
        self._known.pop(key, None)
        self._kinds.pop(key, None)
        self._answering.pop(key, None)

    # -- what callers ask ------------------------------------------------------------------

    async def ps(self) -> list[ContainerInfo]:
        """The containers of the engines that answer in time. Raises only when none
        does."""
        listings = await self.listings()
        answers = [x.containers for x in listings if x.containers is not None]
        if not answers:
            if error := next((x.error for x in listings if x.error), None):
                raise error
        return [c for found in answers for c in found]

    def _route(self, name: str) -> tuple[ContainerClient, str] | None:
        """The client and the engine's own name (or id) for a shown name or an id."""
        if route := self._routes.get(name):
            return route[0], name
        claims = [(k, r) for (k, r), shown in self._claims.items() if shown == name]
        claims.sort(key=lambda c: c[1] not in self._known.get(c[0], ()))
        for key, real in claims:
            if client := self._answering.get(key):
                return client, real
        return None

    async def _target(self, name: str) -> tuple[ContainerClient, str]:
        route = self._route(name)
        if route is None and self.available:
            with suppress(httpx.HTTPError, ValueError):
                await self.ps()  # a name with the engine in it is known only after this
            route = self._route(name)
        if route is not None:
            return route
        if not valid_name(name) or not (used := self.used()):
            raise ValueError("invalid container name")
        return used[0], name  # removed, say: the engine answers that it is not there

    async def mount_sources(self) -> list[tuple[str, list[str]]]:
        """The mounted folders of the containers of every engine that answers in time, by
        shown name. An engine that hangs or fails leaves out only its own."""
        keys = [(g[0].label, self._answering.get(g[0].label, g[0])) for g in self._groups()]
        if not keys:
            return []
        tasks = {asyncio.create_task(c.mount_sources()): key for key, c in keys}
        try:
            done, _late = await asyncio.wait(tasks, timeout=MOUNTS_S)
        finally:
            for task in tasks:
                task.cancel()
        out = []
        for task, key in tasks.items():
            if task not in done:
                continue
            if (exc := task.exception()) is not None:
                if not isinstance(exc, (httpx.HTTPError, ValueError)):
                    raise exc  # a bug of ours
                continue
            out += [(self._claims.get((key, name), name), s) for name, s in task.result()]
        return out

    async def inspect(self, name: str) -> dict[str, Any]:
        client, real = await self._target(name)
        return await client.inspect(real)

    def keep_end(self, container_id: str, finished: str, answer: str) -> None:
        self._ends.pop(container_id, None)
        self._ends[container_id] = (finished, answer)
        while len(self._ends) > MAX_ENDS:
            del self._ends[next(iter(self._ends))]

    def drop_end(self, container_id: str) -> None:
        self._ends.pop(container_id, None)

    async def ended(self, name: str, info: dict[str, Any]) -> str:
        """How a stopped container ended, in words for the evidence; "" when nobody knows.
        The engine is asked only when the answer is not known yet."""
        state = as_dict(info.get("State"))
        if state.get("Status") not in ("exited", "dead"):
            return ""
        container_id, finished = str(info.get("Id") or ""), str(state.get("FinishedAt") or "")
        known = self._ends.get(container_id)
        if known and known[0] == finished:
            return ENDED_SAID.get(known[1], "")
        try:
            client, _real = await self._target(name)
            answer = await who_ended(client, container_id, info)
        except (TimeoutError, httpx.HTTPError, ValueError):
            return ""
        if answer not in (UNKNOWN, NO_TRACE):
            self.keep_end(container_id, finished, answer)
        return ENDED_SAID.get(answer, "")

    async def logs(self, name: str, tail: int = 100, since: datetime | None = None) -> list[str]:
        client, real = await self._target(name)
        return await client.logs(real, tail, since)

    def describe(self) -> str:
        """One line for Settings: what is used, or why nothing is."""
        groups = self._groups()
        denied = [c for c in self.clients if not c.found and c.denied]
        if not groups:
            if not self.sockets:
                return "no socket configured (detectors.containers.sockets)"
            looked = ", ".join(c.label for c in self.clients)
            if denied:
                paths = ", ".join(c.label for c in denied)
                advice = denied_advice(denied[0].entry)
                return f"no usable socket: no permission for {paths} (looked at {looked}): {advice}"
            return f"no socket found, looked at {looked}"
        parts = []
        for g in groups:
            key = g[0].label
            client = self._answering.get(key, g[0])
            kind = self.kind(key) or client.engine
            if client.problem is not None:
                who = f"{kind} at " if client.answered else ""
                parts.append(f"{who}{client.label} does not answer ({client.problem})")
            elif not client.answered:
                parts.append(f"{client.label} (not asked yet)")
            else:
                count = len(self._known.get(key, ()))
                said = "1 container" if count == 1 else f"{count} containers"
                if len(groups) == 1:
                    parts.append(f"{kind} at {client.label}")
                else:
                    parts.append(f"{kind} at {client.label} ({said})")
        for c in denied:
            parts.append(f"no permission for {c.label}: {denied_advice(c.entry)}")
        return "; ".join(parts)

    def denied(self) -> list[ContainerClient]:
        return [c for c in self.clients if not c.found and c.denied]

    def status(self) -> list[tuple[ContainerClient, str, int]]:
        """(client, kind, containers) of each engine, from what is known already."""
        out = []
        for g in self._groups():
            key = g[0].label
            client = self._answering.get(key, g[0])
            out.append((client, self.kind(key), len(self._known.get(key, ()))))
        return out

    async def aclose(self) -> None:
        for c in self.clients:
            await c.aclose()


def denied_advice(path: str) -> str:
    """What to do about a socket that may not be used."""
    if in_image():
        return "use the socket proxy of compose.yaml"
    if path.endswith("docker.sock"):
        return (
            "add the user monaitoring to the group docker, or better use a read-only socket proxy"
        )
    return (
        "give the user monaitoring the group of this socket, or better use a read-only socket proxy"
    )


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


def describe_container(info: dict[str, Any], ended: str = "") -> str:
    """The parts of `inspect` that explain a failure, as key=value lines. `ended` is what
    `Engines.ended` says."""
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
    if ended:
        lines.append(f"Ended={ended}")
    if health:
        lines.append(f"Health={health.get('Status')}")
        for entry in (health.get("Log") or [])[-3:]:
            output = str(entry.get("Output", "")).strip().replace("\n", " ")[:300]
            lines.append(f"HealthCheck exit={entry.get('ExitCode')} {output}")
    return "\n".join(lines)
