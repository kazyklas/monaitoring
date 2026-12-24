"""Which systemd service listens on which TCP port.

The kernel is asked through `NETLINK_SOCK_DIAG` for the listening sockets. Each answer holds
the id of the socket's control group, which with cgroup v2 is the inode number of a folder
below `/sys/fs/cgroup`, and the folder's path names the service. That works without root and
without another program, and it only reads: changing anything through netlink needs a
capability that monaitoring does not have.

A service that is down does not listen any more, so what was seen is remembered (`Memory`),
also over a restart. Nothing here raises: an old kernel, cgroup v1, a refusal or an answer
that makes no sense all mean "nothing found".
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import struct
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .logsources import SHARED_UNITS, made_up
from .store import Store, is_storage_error
from .usage import CGROUP_ROOT, USER_MANAGER

log = logging.getLogger(__name__)

META_NAME = "listeners"  # in `meta`
KEPT_ENTRIES = 500
KEPT_FOR = timedelta(days=30)
# How often the time of an unchanged memory is written down.
SAVE_EVERY = timedelta(hours=1)
UNIT_CHARS = 200
MAX_FOLDERS = 50_000  # of the cgroup tree
MAX_SOCKETS = 10_000
ASK_TIMEOUT_S = 2.0  # for the whole answer about one address family

_NETLINK_SOCK_DIAG = 4
_SOCK_DIAG_BY_FAMILY = 20
_NLM_F_REQUEST_DUMP = 0x301
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
_TCP_LISTEN = 10
_INET_DIAG_SKV6ONLY = 11
_INET_DIAG_CGROUP_ID = 21
_HEADER = struct.Struct("=IHHII")  # nlmsghdr
_MESSAGE = 72  # inet_diag_msg
_UNIT = re.compile(r"[A-Za-z0-9:_.\\@-]+\.service")


@dataclass(frozen=True)
class Socket:
    """A listening TCP socket as the kernel describes it."""

    address: str
    port: int
    cgroup: int  # 0: the kernel did not say
    v6only: bool = False
    uid: int = field(default=-1, compare=False)  # who opened it; -1: not known


@dataclass(frozen=True)
class Listener:
    address: str
    port: int
    unit: str  # "" when it is not a service: the port is someone else's now
    v6only: bool = False
    seen: datetime = datetime.min.replace(tzinfo=UTC)


def parse_answer(data: bytes) -> tuple[list[Socket], bool]:
    """The sockets in one datagram, and whether this was the end of the answer.

    Raises OSError for an error message of the kernel, ValueError for a broken one."""
    found: list[Socket] = []
    at = 0
    while at + _HEADER.size <= len(data):
        length, kind, _flags, _seq, _pid = _HEADER.unpack_from(data, at)
        if length < _HEADER.size or at + length > len(data):
            raise ValueError("a cut answer")
        body = data[at + _HEADER.size : at + length]
        if kind in (_NLMSG_DONE, _NLMSG_ERROR):
            # The end can carry an error too: then the answer is not whole.
            code = -struct.unpack_from("=i", body)[0] if len(body) >= 4 else 0
            if kind == _NLMSG_ERROR or code:
                raise OSError(code, os.strerror(code))
            return found, True
        if kind == _SOCK_DIAG_BY_FAMILY:
            found.append(_socket(body))
        at += (length + 3) & ~3
    if at < len(data):
        raise ValueError("a cut answer")
    return found, False


def _socket(body: bytes) -> Socket:
    if len(body) < _MESSAGE:
        raise ValueError("a short answer")
    family = body[0]
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise ValueError("an unknown address family")
    port = struct.unpack_from(">H", body, 4)[0]
    raw = body[8:12] if family == socket.AF_INET else body[8:24]
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    uid = struct.unpack_from("=I", body, 64)[0]  # idiag_uid: who opened the socket
    cgroup, v6only, at = 0, False, _MESSAGE
    while at + 4 <= len(body):
        length, kind = struct.unpack_from("=HH", body, at)
        if length < 4 or at + length > len(body):
            raise ValueError("a broken attribute")
        value = body[at + 4 : at + length]
        if kind == _INET_DIAG_CGROUP_ID and len(value) == 8:
            cgroup = struct.unpack("=Q", value)[0]
        elif kind == _INET_DIAG_SKV6ONLY and value:
            v6only = bool(value[0])
        at += (length + 3) & ~3
    return Socket(str(address), port, cgroup, v6only, uid)


def ask_kernel() -> list[Socket]:
    """Every listening TCP socket. Raises OSError or ValueError when it cannot be told."""
    found: list[Socket] = []
    failed: Exception | None = None
    answered = False
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, _NETLINK_SOCK_DIAG) as netlink:
        netlink.settimeout(ASK_TIMEOUT_S)
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                found += _dump(netlink, family)
                answered = True
            except (OSError, ValueError) as exc:  # a host without IPv6 still has IPv4
                failed = exc
    if not answered and failed is not None:
        raise failed
    return found


def _dump(netlink: socket.socket, family: int) -> list[Socket]:
    # inet_diag_req_v2: family, protocol, extensions, pad, states, and an empty socket id
    request = struct.pack("=BBBxI48x", family, socket.IPPROTO_TCP, 0, 1 << _TCP_LISTEN)
    header = _HEADER.pack(
        _HEADER.size + len(request), _SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST_DUMP, family, 0
    )
    netlink.sendto(header + request, (0, 0))
    found: list[Socket] = []
    until = time.monotonic() + ASK_TIMEOUT_S
    while time.monotonic() < until and len(found) < MAX_SOCKETS:
        data = netlink.recv(1 << 16)
        if _HEADER.size <= len(data) and _HEADER.unpack_from(data)[3] != family:
            continue  # what is left of an answer that was given up
        more, done = parse_answer(data)
        found += more
        if done:
            return found
    raise OSError("the answer did not end")


def unit_of(folders: tuple[str, ...]) -> str:
    """The service behind a control group, "" for none. `folders` is its path below the
    root of the tree."""
    for name in folders:
        # Socket activation holds the port in init.scope; containers have their own names.
        if name == "init.scope" or (
            name.startswith(("docker-", "libpod-")) and name.endswith(".scope")
        ):
            return ""
    for i in range(len(folders) - 1, -1, -1):
        name = folders[i]
        if not name.endswith(".service"):
            continue
        if len(name) > UNIT_CHARS or not _UNIT.fullmatch(name):
            return ""
        if name in SHARED_UNITS or USER_MANAGER.fullmatch(name):
            return ""
        for outer in folders[:i]:
            if owner := USER_MANAGER.fullmatch(outer):
                # A user's unit, named as `logsources.py` names its log.
                return "" if made_up(name) else f"{name} (user {owner[1]})"
        return name
    return ""


def cgroup_units(root: Path, wanted: set[int]) -> dict[int, str]:
    """The unit of each wanted cgroup id: one walk over the folders of the tree."""
    found: dict[int, str] = {}
    todo: list[tuple[str, tuple[str, ...]]] = [(str(root), ())]
    visited = 0
    while todo and len(found) < len(wanted) and visited < MAX_FOLDERS:
        path, folders = todo.pop()
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    visited += 1
                    here = (*folders, entry.name)
                    if entry.inode() in wanted:
                        found[entry.inode()] = unit_of(here)
                    todo.append((entry.path, here))
        except OSError:  # gone since it was listed
            continue
    return found


def read_listeners(
    root: Path = CGROUP_ROOT, ask: Callable[[], list[Socket]] = ask_kernel
) -> list[Listener]:
    """What listens now, with the service of each (or ""). Empty when it cannot be told.
    Slow parts are bounded, but it reads files: call it in a thread."""
    try:
        sockets = ask()
        wanted = {s.cgroup for s in sockets if s.cgroup}
        # cgroup v1 (no such file) has ids that are not the numbers of these folders.
        if not wanted or not (root / "cgroup.controllers").exists():
            log.debug("listening ports: the kernel gives no cgroup of them here")
            return []
        units = cgroup_units(root, wanted)
    except (OSError, ValueError, struct.error) as exc:
        log.debug("listening ports: cannot be read (%s)", type(exc).__name__)
        return []
    # A group that is not in our tree (our own view in a container) says nothing.
    return [
        Listener(s.address, s.port, units[s.cgroup], s.v6only) for s in sockets if s.cgroup in units
    ]


class Memory:
    """Which service was seen on an address and port: at most 500, for 30 days."""

    def __init__(self, store: Store, now: datetime | None = None) -> None:
        self.store = store
        self._kept: dict[tuple[str, int], Listener] = {}
        self._saved: list[tuple[str, int, str]] = []
        self._saved_at: datetime | None = None
        try:
            self._load(now or datetime.now(UTC))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which services listened on which port")

    def _load(self, now: datetime) -> None:
        text = self.store.meta(META_NAME)
        if text is None:
            return
        try:
            for address, port, unit, v6only, seen in json.loads(text)[:KEPT_ENTRIES]:
                when = datetime.fromisoformat(seen)
                ipaddress.ip_address(address)
                self._kept[(address, int(port))] = Listener(
                    address, int(port), str(unit), bool(v6only), when
                )
            self._drop_old(now)
        except (ValueError, TypeError, KeyError):
            self._kept = {}
            log.warning("what listened on which port could not be understood; starting anew")

    def entries(self) -> list[Listener]:
        return list(self._kept.values())

    def update(self, found: Iterable[Listener], now: datetime) -> None:
        # Those without a service first: when one address has both, the service wins.
        for listener in sorted(found, key=lambda f: bool(f.unit)):
            key = (listener.address, listener.port)
            if listener.unit:
                self._kept[key] = replace(listener, seen=now)
            else:
                self._kept.pop(key, None)
        self._drop_old(now)
        self._save(now)

    def _drop_old(self, now: datetime) -> None:
        kept = sorted(
            (e for e in self._kept.values() if now - e.seen < KEPT_FOR),
            key=lambda e: e.seen,
            reverse=True,
        )[:KEPT_ENTRIES]
        self._kept = {(e.address, e.port): e for e in kept}

    def _save(self, now: datetime) -> None:
        names = sorted((e.address, e.port, e.unit) for e in self._kept.values())
        if (
            names == self._saved
            and self._saved_at is not None
            and timedelta(0) <= now - self._saved_at < SAVE_EVERY
        ):
            return
        rows = [
            (e.address, e.port, e.unit, e.v6only, e.seen.isoformat(timespec="seconds"))
            for e in self._kept.values()
        ]
        try:
            self.store.set_meta(META_NAME, json.dumps(rows))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # said by the store; tried again with the next read
        self._saved, self._saved_at = names, now


class Watcher:
    """Reads in a thread and feeds the memory. One read at a time."""

    def __init__(self, memory: Memory, read: Callable[[], list[Listener]] | None = None) -> None:
        self.memory = memory
        self.read = read
        self._reading: asyncio.Future[list[Listener]] | None = None

    async def refresh(self) -> None:
        if self._reading is None or self._reading.done():
            self._reading = asyncio.ensure_future(asyncio.to_thread(self.read or read_listeners))
        found = await asyncio.shield(self._reading)
        self.memory.update(found, datetime.now(UTC))
