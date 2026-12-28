"""Checks that are not websites: a TCP port that takes a connection, and a ping.

Nothing is sent over TCP, and no program is started for the ping: one ICMP echo goes over a
datagram socket, which needs no right. The kernel setting `net.ipv4.ping_group_range` says
which groups may open one, for IPv4 and IPv6.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import socket
import struct
import time
from dataclasses import dataclass

PINGS = 3  # one echo that gets lost is normal
# family -> (protocol, type of the echo request, type of its answer)
_ICMP = {
    socket.AF_INET: (socket.IPPROTO_ICMP, 8, 0),
    socket.AF_INET6: (socket.IPPROTO_ICMPV6, 128, 129),
}


# No connection came about for these. Anything else (refused, reset, an answer) says that
# somebody is there.
SILENT_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ETIMEDOUT, errno.EHOSTDOWN})


class PingNotAllowed(Exception):
    """The kernel gives this user no ping socket. Not the fault of the device."""


@dataclass(frozen=True)
class Answer:
    error: str | None = None  # None: it answered
    peer: str | None = None  # the address that answered
    seconds: float | None = None  # the round trip of the ping that was answered
    unresolved: bool = False  # the name could not be resolved
    reached: bool | None = None  # False: no connection came about. None: cannot be told


def _icmp_socket(family: int) -> socket.socket:
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM, _ICMP[socket.AddressFamily(family)][0])
    except PermissionError:
        raise PingNotAllowed from None
    sock.setblocking(False)
    return sock


def ping_allowed() -> bool:
    try:
        _icmp_socket(socket.AF_INET).close()
    except PingNotAllowed:
        return False
    except OSError:  # no IPv4 or no free file: not a question of rights
        pass
    return True


def _why(exc: OSError) -> str:
    return os.strerror(exc.errno) if exc.errno else type(exc).__name__


def _unresolved(host: str) -> Answer:
    return Answer(f"the name {host} cannot be resolved", unresolved=True)


def _silent(exc: OSError) -> bool | None:
    """`reached` for an error that is no refusal."""
    return False if exc.errno in SILENT_ERRNOS else None


async def tcp(host: str, port: int, timeout_s: float) -> Answer:
    """Whether the port takes a connection. It is closed at once, and nothing is sent."""
    try:
        async with asyncio.timeout(timeout_s):
            # All addresses of a name, the next one soon when one does not answer.
            _, writer = await asyncio.open_connection(
                host, port, happy_eyeballs_delay=0.25, all_errors=True
            )
    except TimeoutError:
        return Answer(f"no answer within {timeout_s:g} s", reached=False)
    except (socket.gaierror, UnicodeError):
        return _unresolved(host)
    except ExceptionGroup as group:
        errors = [e for e in group.exceptions if isinstance(e, OSError)]
        if len(errors) != len(group.exceptions):
            raise
        if any(isinstance(e, ConnectionRefusedError) for e in errors):
            return Answer(f"nothing answers at port {port}", reached=True)
        silent = False if all(_silent(e) is False for e in errors) else None
        return Answer(f"no connection to port {port}: {_why(errors[0])}", reached=silent)
    except OSError as exc:
        return Answer(f"no connection to port {port}: {_why(exc)}", reached=_silent(exc))
    peer = writer.get_extra_info("peername")
    writer.close()
    return Answer(peer=str(peer[0]) if peer else None, reached=True)


async def _addresses(host: str) -> list[tuple[int, str]]:
    """One address of each family, in the order of the system."""
    try:
        version = ipaddress.ip_address(host).version
    except ValueError:
        loop = asyncio.get_running_loop()
        found = await loop.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
    else:  # no thread for it: a resolver that hangs must not hold up a ping to an address
        return [(socket.AF_INET if version == 4 else socket.AF_INET6, host)]
    first: dict[int, str] = {}
    for family, *_, address in found:
        if family in _ICMP:
            first.setdefault(family, str(address[0]))
    return list(first.items())


async def _reply(sock: socket.socket, kind: int, data: bytes, sent: dict[int, float]) -> float:
    """Waits for the answer to one of our echoes and says how long it took. The kernel gives
    a ping socket only the answers to its own number; type, sequence and data are checked."""
    loop = asyncio.get_running_loop()
    while True:
        packet = await loop.sock_recv(sock, 2048)
        if len(packet) < 8 or packet[0] != kind or packet[8:] != data:
            continue
        sequence = int.from_bytes(packet[6:8], "big")
        if sequence in sent:
            return time.perf_counter() - sent[sequence]


async def ping(host: str, timeout_s: float) -> Answer:
    """Up to `PINGS` echoes within `timeout_s`, one answer is enough. Raises
    `PingNotAllowed`."""
    loop = asyncio.get_running_loop()
    data = os.urandom(16)
    socks: dict[str, socket.socket] = {}
    sent: dict[str, dict[int, float]] = {}
    waiting: dict[asyncio.Task[float], str] = {}
    problem = ""
    reached: bool | None = False  # of a ping that could not be sent or was not answered
    asked = False  # the name is resolved
    try:
        async with asyncio.timeout(timeout_s):
            try:
                addresses = await _addresses(host)
            except (socket.gaierror, UnicodeError):
                return _unresolved(host)
            if not addresses:
                return _unresolved(host)
            asked = True
            number = 0
            while number < PINGS or waiting:
                if number < PINGS:
                    family, address = addresses[number % len(addresses)]
                    _, request, answer = _ICMP[socket.AddressFamily(family)]
                    try:
                        if address not in socks:
                            socks[address] = _icmp_socket(family)
                            socks[address].connect((address, 0))
                        sock = socks[address]
                        times = sent.setdefault(address, {})
                        times[number] = time.perf_counter()
                        header = struct.pack("!BBHHH", request, 0, 0, 0, number)
                        await loop.sock_sendall(sock, header + data)
                        if address not in waiting.values():
                            waiting[loop.create_task(_reply(sock, answer, data, times))] = address
                    except OSError as exc:
                        problem, reached = _why(exc), _silent(exc)
                    number += 1
                if not waiting:
                    continue
                done, _ = await asyncio.wait(
                    waiting,
                    timeout=timeout_s / PINGS if number < PINGS else None,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    address = waiting.pop(task)
                    try:
                        return Answer(peer=address, seconds=task.result(), reached=True)
                    except OSError as exc:  # the network said that it cannot be reached
                        problem, reached = _why(exc), _silent(exc)
    except TimeoutError:  # a resolver that hangs says nothing about the device
        return Answer(f"no answer within {timeout_s:g} s", reached=False if asked else None)
    finally:
        for task in waiting:
            task.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)
        for sock in socks.values():
            sock.close()
    return Answer(f"the ping cannot reach it: {problem}", reached=reached)
