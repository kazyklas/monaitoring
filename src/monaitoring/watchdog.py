"""The systemd watchdog: a monaitoring that hangs is restarted (`WatchdogSec=`).

A small thread sends `WATCHDOG=1` to systemd. While monaitoring starts it always sends:
opening a large database, a migration or waiting for a full disk can take hours, and a kill
would only start that again. Once the server runs, the event loop writes down the time every
few seconds and the thread sends only while that is fresh. The loop has to be alive, not
successful. Without `NOTIFY_SOCKET` and `WATCHDOG_USEC` (a container, a start by hand)
nothing happens.
"""

from __future__ import annotations

import asyncio
import faulthandler
import logging
import os
import socket
import sys
import threading
import time

log = logging.getLogger(__name__)

BEAT_S = 5.0  # how often the event loop says that it is alive


class Watchdog:
    def __init__(self, address: str, watchdog_s: float) -> None:
        # A name that starts with "@" is in the abstract namespace.
        self.address = "\0" + address[1:] if address.startswith("@") else address
        self.every_s = watchdog_s / 4
        self.stale_s = watchdog_s / 2
        self.beat_s = min(BEAT_S, watchdog_s / 8)
        self._beat: float | None = None  # None: starting or stopping, always send
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @classmethod
    def from_environment(cls) -> Watchdog | None:
        """The watchdog systemd asks for, or None. The variables are taken out of the
        environment: they are not for the programs monaitoring starts."""
        address = os.environ.pop("NOTIFY_SOCKET", "")
        usec = os.environ.pop("WATCHDOG_USEC", "")
        pid = os.environ.pop("WATCHDOG_PID", "")
        if not address or not usec.isdigit() or int(usec) == 0:
            return None
        if pid and pid != str(os.getpid()):
            return None
        return cls(address, int(usec) / 1_000_000)

    def start(self) -> None:
        # A daemon: a stop never waits for it.
        self._thread = threading.Thread(target=self._run, name="watchdog", daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()

    def beat(self) -> None:
        self._beat = time.monotonic()

    def disarm(self) -> None:
        """The event loop ends: send without asking it (systemd has its own stop timeout)."""
        self._beat = None

    async def run_beat(self) -> None:
        """Runs on the event loop for as long as the server does."""
        while True:
            self.beat()
            await asyncio.sleep(self.beat_s)

    def _send(self) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(b"WATCHDOG=1", self.address)

    def _run(self) -> None:
        stuck = failed = False
        while True:
            beat = self._beat
            if beat is None or time.monotonic() - beat <= self.stale_s:
                stuck = False
                try:
                    self._send()
                    failed = False
                except OSError as exc:
                    if not failed:
                        log.warning("cannot tell the systemd watchdog that we run: %s", exc)
                    failed = True
            elif not stuck:
                stuck = True
                # Not through `logging`: the stuck thread may hold its lock.
                os.write(
                    sys.stderr.fileno(),
                    b"monaitoring hangs: the event loop does not run. systemd will restart "
                    b"it. This is a bug; please report it with the lines below.\n",
                )
                faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
            if self._stop.wait(self.every_s):
                return
