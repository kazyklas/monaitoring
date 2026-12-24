"""The sockets the dashboard and API listen on (`server.listen`, `server.port`).

monaitoring opens them itself, before the monitor starts, and hands them to uvicorn. So a
port that is taken ends the start with one sentence, an address the computer does not have
(yet) does not end it at all, and 127.0.0.1 answers as well when `listen` is another
address: the OnFailure hook, `monaitoring health` and the tools use it.
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import socket
from dataclasses import dataclass

from .config import ServerAddress, is_loopback

log = logging.getLogger(__name__)

# Linux socket options that Python has no names for (linux/in.h, linux/in6.h). "Free bind":
# the socket may bind an address the computer does not have, and works once it has it.
IP_FREEBIND = 15
IPV6_FREEBIND = 78
BACKLOG = 2048  # uvicorn's default
LOCAL = "127.0.0.1"


class ListenError(Exception):
    """monaitoring cannot listen where the config says; the text is for a person."""


@dataclass
class _Address:
    family: int
    sockaddr: tuple[str, int] | tuple[str, int, int, int] | tuple[int, bytes]

    @property
    def host(self) -> str:
        return str(self.sockaddr[0])


def _resolve(server: ServerAddress, port: int) -> list[_Address]:
    try:
        found = socket.getaddrinfo(
            server.listen or None, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
        )
    except (OSError, UnicodeError) as exc:  # UnicodeError: a label over 63 characters
        why = getattr(exc, "strerror", None) or "it is not a valid name"
        raise ListenError(
            f'cannot find an address for server.listen "{server.listen}": {why}. Write an '
            "IP address, or a name that this computer knows."
        ) from exc
    unique = {info[4]: _Address(info[0], info[4]) for info in found}
    return list(unique.values())


def _new_socket(address: _Address) -> socket.socket:
    sock = socket.socket(address.family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as asyncio does
    if address.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    return sock


def _free_bind(sock: socket.socket, address: _Address) -> None:
    if address.family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, IPV6_FREEBIND, 1)
    else:
        sock.setsockopt(socket.IPPROTO_IP, IP_FREEBIND, 1)
    sock.bind(address.sockaddr)


def _bind(address: _Address) -> tuple[socket.socket, bool]:
    """A bound socket, and whether the computer lacks the address just now."""
    sock = _new_socket(address)
    try:
        try:
            sock.bind(address.sockaddr)
        except OSError as exc:
            if exc.errno != errno.EADDRNOTAVAIL:
                raise
            _free_bind(sock, address)
            return sock, True
    except BaseException:
        sock.close()
        raise
    return sock, False


def _why_not(exc: OSError, host: str, port: int) -> str:
    if exc.errno == errno.EADDRINUSE:
        return (
            f"port {port} on {host} is already in use; stop the other program or change "
            "`server.port`"
        )
    if exc.errno == errno.EACCES and port < 1024:
        return f"no right to use port {port} on {host}; change `server.port` to 1024 or higher"
    return (
        f"cannot listen on {host}, port {port}: {exc.strerror or type(exc).__name__}; check "
        "`server.listen` and `server.port`"
    )


def missing_address(host: str, meanwhile: str | None) -> str:
    text = (
        f"server.listen: this computer does not have the address {host} now. The dashboard "
        "answers there as soon as it has"
    )
    return f"{text}; until then only on {meanwhile}." if meanwhile else f"{text}."


def open_sockets(server: ServerAddress, port: int | None = None) -> list[socket.socket]:
    """Bound sockets, not listening yet (`start_listening`). Raises `ListenError`."""
    port = server.port if port is None else port
    addresses = _resolve(server, port)
    sockets: list[socket.socket] = []
    bound: list[str] = []
    missing: list[str] = []
    failure: tuple[str, OSError] | None = None
    try:
        for address in addresses:
            if port == 0 and sockets:  # tests: one free port for all
                port = sockets[0].getsockname()[1]
                address.sockaddr = (address.host, port, *address.sockaddr[2:])  # type: ignore[assignment]
            try:
                sock, absent = _bind(address)
            except OSError as exc:
                # A kind of address this system cannot use (IPv6 switched off) is left
                # out, as asyncio does. A port that is taken is never left out.
                if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.ENOPROTOOPT):
                    raise ListenError(_why_not(exc, address.host, port)) from exc
                failure = (address.host, exc)
                continue
            sockets.append(sock)
            (missing if absent else bound).append(address.host)
        if not sockets:
            assert failure is not None  # getaddrinfo never answers with an empty list
            raise ListenError(_why_not(failure[1], failure[0], port))
        port = sockets[0].getsockname()[1]
        meanwhile = _add_local(server, port, sockets, bound, missing)
    except BaseException:
        close(sockets)
        raise
    for host in missing:
        # `localhost` is also ::1, where IPv6 may be switched off: 127.0.0.1 is enough.
        if not (bound and is_loopback(host)):
            log.warning("%s", missing_address(host, meanwhile))
    return sockets


def _add_local(
    server: ServerAddress,
    port: int,
    sockets: list[socket.socket],
    bound: list[str],
    missing: list[str],
) -> str | None:
    """Listen on 127.0.0.1 too where monaitoring's own calls go there and `listen` does not
    cover it. Returns the URL that works while an address is missing, if there is one."""
    url = f"http://{LOCAL}:{port}"
    if LOCAL in bound or "0.0.0.0" in bound:
        return url
    if LOCAL in missing or (server.local_host() != LOCAL and not missing):
        return None  # a loopback address in `listen`: the own calls use that one
    try:
        sock, absent = _bind(_Address(socket.AF_INET, (LOCAL, port)))
    except OSError as exc:
        log.warning(
            "%s. monaitoring goes on without it, but the OnFailure hook, `monaitoring "
            "health` and the claude-code tools use %s and will not work until then.",
            _why_not(exc, LOCAL, port),
            url,
        )
        return None
    sockets.append(sock)
    return None if absent else url


def start_listening(sockets: list[socket.socket]) -> None:
    """Listen before the monitor starts: two programs can both bind a port while neither
    listens, and the loser must hear of it before any detector runs."""
    for sock in sockets:
        try:
            sock.listen(BACKLOG)
        except OSError as exc:
            host, port = sock.getsockname()[:2]
            raise ListenError(_why_not(exc, host, port)) from exc


def urls(sockets: list[socket.socket]) -> list[str]:
    """What a person can open on this computer or in the network, for the log."""
    out = []
    for sock in sockets:
        host, port = sock.getsockname()[:2]
        if not _is_here(host):
            continue
        if host in ("0.0.0.0", "::"):
            if host == "0.0.0.0":
                out.append(f"http://{LOCAL}:{port}")
            out.append(f"http://<address of this computer>:{port}")
        else:
            out.append(f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}")
    return list(dict.fromkeys(out))


def _is_here(host: str) -> bool:
    """Whether the computer has this address: only then it can be opened."""
    ip = ipaddress.ip_address(host)
    if ip.is_unspecified or ip.is_loopback:
        return True
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, 0))
        except OSError:
            return False
    return True


def problems(server: ServerAddress) -> list[str]:
    """For `check-config`, which may run on another computer: warnings only."""
    try:
        addresses = _resolve(server, 0)
    except ListenError as exc:
        return [str(exc)]
    out = []
    for address in addresses:
        try:
            with _new_socket(address) as sock:
                sock.bind(address.sockaddr)
        except OSError as exc:
            if exc.errno == errno.EADDRNOTAVAIL and not is_loopback(address.host):
                out.append(missing_address(address.host, f"http://{LOCAL}:{server.port}"))
    return out


def close(sockets: list[socket.socket]) -> None:
    for sock in sockets:
        sock.close()
