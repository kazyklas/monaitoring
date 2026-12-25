"""Run by tests/test_connection.py inside `unshare -rnm`: this computer and a router in a
second network namespace, joined by a veth cable. Prints one line for each situation."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

from monaitoring import connection
from monaitoring.connection import Connection, Memory


def run(*args: str) -> None:
    subprocess.run(args, check=True)


def main() -> None:
    connection.CONNECT_LIMIT_S = 4.0
    run("mount", "-t", "sysfs", "sysfs", "/sys")  # the interfaces of this network only
    run("ip", "link", "set", "lo", "up")
    router = subprocess.Popen(["unshare", "-n", "sleep", "120"])
    serve = None
    try:
        mine = Path("/proc/self/ns/net").readlink()
        until = time.monotonic() + 10
        while Path(f"/proc/{router.pid}/ns/net").readlink() == mine:
            if time.monotonic() > until:
                raise RuntimeError("the router did not get its network")
            time.sleep(0.02)

        def r(*args: str) -> None:
            run("nsenter", "-t", str(router.pid), "-n", *args)

        run("ip", "link", "add", "eth0", "type", "veth", "peer", "name", "wan0")
        run("ip", "link", "set", "wan0", "netns", str(router.pid))
        run("ip", "addr", "add", "10.9.0.2/24", "dev", "eth0")
        run("ip", "link", "set", "eth0", "up")
        r("ip", "link", "set", "lo", "up")
        r("ip", "addr", "add", "10.9.0.1/24", "dev", "wan0")
        r("ip", "link", "set", "wan0", "up")
        run("ip", "route", "add", "default", "via", "10.9.0.1")
        r("ip", "addr", "add", "1.1.1.1/32", "dev", "lo")
        r("ip", "addr", "add", "9.9.9.9/32", "dev", "lo")
        serve = subprocess.Popen(
            ["nsenter", "-t", str(router.pid), "-n", sys.executable, "-c", SERVE],
            stdout=subprocess.PIPE,
        )
        assert serve.stdout is not None
        serve.stdout.readline()  # it listens

        def look(name: str) -> None:
            c = Connection(Memory(worked=True, interface="eth0"))
            asyncio.run(c.look())
            finding = c.finding.step if c.finding else "ok"
            print(f"{name}: {finding}", flush=True)

        look("all works")
        serve.kill()
        r("ip", "addr", "del", "1.1.1.1/32", "dev", "lo")
        r("ip", "addr", "del", "9.9.9.9/32", "dev", "lo")
        look("provider silent")
        r("sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
        look("provider answers")
        r("ip", "addr", "flush", "dev", "wan0")
        r("sh", "-c", "echo 8 > /proc/sys/net/ipv4/conf/wan0/arp_ignore")
        run("ip", "neigh", "flush", "dev", "eth0")
        look("router dead")
        r("ip", "link", "set", "wan0", "down")
        look("cable out, the route stays")
        run("ip", "route", "flush", "default")
        look("cable out, the route is gone")
        r("ip", "link", "set", "wan0", "up")
        look("no route")
        run("ip", "link", "set", "eth0", "down")
        look("switched off")
    finally:
        router.kill()
        if serve is not None:
            serve.kill()


SERVE = """
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 443))
s.listen(16)
print("ready", flush=True)
time.sleep(100)
"""

main()
