"""The one alert that does not need the database: "monaitoring cannot save anything".

Every normal push is stored before it is sent, so a full or broken state disk would stop all
of them. This sends straight through the notifiers and remembers in memory whom it told. It
also covers the start: `open_store` waits, and warns, until the database can be opened.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import shutil
import signal
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

import httpx

from .config import Config
from .models import Severity, utcnow
from .notifiers import Message, Notifier, build_notifiers, describe_error, is_refusal
from .redact import Redactor
from .scrub import scrub_live
from .store import Store, is_storage_error

log = logging.getLogger(__name__)

REPEAT_AFTER = timedelta(hours=6)  # for one problem that goes on
# The all-clear waits this long: until it is sent the user still thinks saving is broken, so
# a failure in between needs no new alert, and one after it alerts at once.
CLEAR_AFTER = timedelta(minutes=5)
BUSY_GRACE = timedelta(seconds=15)  # a lock must last this long to be worth an alert
# After a refusal (wrong key, a 404 from a proxy): not every 15 s, each may be a failed login.
REFUSED_RETRY = timedelta(minutes=5)
SEND_TIMEOUT_S = 30
OPEN_RETRY_S = 15.0
# OSErrors that mean the state directory cannot be written, not that the config is wrong.
_DISK_ERRNOS = {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO, errno.EACCES, errno.EPERM}


class SaveState(Protocol):
    """What the alarm reads; a `Store`, or the stand-in while there is none yet."""

    write_error: str | None
    write_error_since: datetime | None
    write_error_busy: bool
    recovered_at: datetime | None


@dataclass
class _NotOpen:
    write_error: str | None = None
    write_error_since: datetime | None = None
    write_error_busy: bool = False
    recovered_at: datetime | None = None


@dataclass(frozen=True)
class Told:
    """A notifier that got the alert and not yet the all-clear."""

    at: datetime  # when it last got the alert
    since: datetime  # when that problem began; keeps trigger and resolve on one on-call key


class StorageAlarm:
    def __init__(
        self,
        state: SaveState,
        notifiers: dict[str, Notifier],
        state_dir: Path,
        *,
        told: dict[str, Told] | None = None,
        consequence: str = "Until this is fixed, new problems are not recorded or alerted.",
    ) -> None:
        self.state = state
        self.notifiers = notifiers
        self.state_dir = state_dir
        self.told = {} if told is None else told
        self.consequence = consequence
        self._lock = asyncio.Lock()
        self._refused_until: dict[str, datetime] = {}

    async def update(self, now: datetime | None = None) -> None:
        """Send what is due, given whether writes work. Safe to call at any time; a send that
        fails is tried again on the next call."""
        async with self._lock:
            now = now or utcnow()
            await asyncio.gather(*(self._update_one(n, now) for n in self.notifiers.values()))

    async def _update_one(self, notifier: Notifier, now: datetime) -> None:
        state = self.state
        reason = state.write_error
        told = self.told.get(notifier.name)
        if reason is None and told is None:
            self._refused_until.pop(notifier.name, None)
        elif (until := self._refused_until.get(notifier.name)) is not None and now < until:
            return
        if reason is not None:
            began = state.write_error_since or now
            if state.write_error_busy and now - began < BUSY_GRACE:
                return
            if told is not None and now - told.at < REPEAT_AFTER:
                return
            since = told.since if told else began
            message = self._message(
                "opened", "monaitoring cannot save anything", self._text(reason), since, "urgent"
            )
        elif told is not None and state.recovered_at and now - state.recovered_at >= CLEAR_AFTER:
            since = told.since
            message = self._message(
                "recovered",
                "monaitoring can save again",
                "Writing to the database works again. New problems are recorded and alerted "
                "as usual.",
                since,
                "default",
            )
        else:
            return
        try:
            await asyncio.wait_for(notifier.send(message), SEND_TIMEOUT_S)
        except Exception as exc:
            log.error("could not send via %s: %s", notifier.name, describe_error(exc))
            if is_refusal(exc):
                self._refused_until[notifier.name] = now + REFUSED_RETRY
            return  # try again on a later call
        self._refused_until.pop(notifier.name, None)
        if reason is not None:
            self.told[notifier.name] = Told(now, since)
        else:
            self.told.pop(notifier.name, None)

    def _text(self, reason: str) -> str:
        text = f"The database cannot be written: {reason}."
        try:
            usage = shutil.disk_usage(self.state_dir)
            full = 100 * usage.used / ((usage.used + usage.free) or 1)
            text += f" The disk that holds {self.state_dir} is {full:.0f} % full."
        except OSError:
            text += f" The state directory is {self.state_dir}."
        return f"{text} {self.consequence}"

    def _message(self, kind: str, title: str, body: str, since: datetime, priority: str) -> Message:
        return Message(
            kind=kind,
            title=title,
            body=body,
            priority=priority,
            incident_id=0,
            payload={
                "title": title,
                "severity": Severity.CRITICAL.value,
                "opened_at": since.isoformat(),
                "affected": [str(self.state_dir)],
            },
        )


def _open(path: Path, redact: Redactor) -> Store:
    """Also cleans the titles and waiting pushes of an older version. The app does that too
    before it sends anything, but only here can a full disk be waited for."""
    store = Store(path)
    try:
        scrub_live(store, redact)
    except BaseException:
        store.close()
        raise
    return store


async def open_store(
    config: Config, client: httpx.AsyncClient | None = None
) -> tuple[Store, dict[str, Told]]:
    """Open the database, before the server starts. While the disk does not allow that, say so
    through the notifiers and keep trying; exiting would only restart us, silently, for ever.

    SIGTERM and SIGINT cancel the wait. Returns the store, and whom we warned, so that the
    running monitor sends them the all-clear.
    """
    path = config.server.state_dir / "monaitoring.db"
    redact = Redactor.from_files(config.redact.files)
    state = _NotOpen()
    alarm: StorageAlarm | None = None
    own: httpx.AsyncClient | None = None
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    assert task is not None
    handled: list[signal.Signals] = []
    try:
        while True:
            try:
                store = _open(path, redact)
            except (sqlite3.DatabaseError, OSError) as exc:
                if isinstance(exc, OSError):
                    if exc.errno not in _DISK_ERRNOS:
                        raise
                    reason, busy = exc.strerror or type(exc).__name__, False
                elif is_storage_error(exc):
                    reason = str(exc)
                    code = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF
                    busy = code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
                else:
                    raise
            else:
                if state.write_error is not None:
                    log.warning("the database could be opened; starting")
                    store.recovered_at = utcnow()
                return store, alarm.told if alarm else {}
            if not handled:
                # First of all: a stop must work as soon as the log says that we wait, also as
                # process 1 in a container, where a signal without a handler is ignored.
                for sig in (signal.SIGTERM, signal.SIGINT):
                    loop.add_signal_handler(sig, task.cancel)
                    handled.append(sig)
            if reason != state.write_error:
                log.error(
                    "cannot open %s: %s; trying again every %.0f s", path, reason, OPEN_RETRY_S
                )
            state.write_error, state.write_error_busy = reason, busy
            state.write_error_since = state.write_error_since or utcnow()
            if alarm is None:
                if client is None:
                    client = own = httpx.AsyncClient(timeout=SEND_TIMEOUT_S)
                alarm = StorageAlarm(
                    state,
                    {n.name: n for n in build_notifiers(config.notify, client)},
                    config.server.state_dir,
                    consequence="monaitoring is not watching anything yet; it starts as soon as "
                    "this is fixed.",
                )
            await alarm.update()
            await asyncio.sleep(OPEN_RETRY_S)
    finally:
        for sig in handled:
            loop.remove_signal_handler(sig)
        if own is not None:
            await own.aclose()
