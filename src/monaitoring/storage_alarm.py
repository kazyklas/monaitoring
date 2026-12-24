"""The one alert that does not need the database: "monaitoring cannot save anything".

Every normal push is stored before it is sent, so a full or broken state disk would stop all
of them. This sends straight through the notifiers and remembers in memory whom it told. It
also covers the start: `open_store` waits, and warns, until the database can be opened.
"""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import pwd
import shutil
import signal
import sqlite3
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Protocol

import httpx

from .backup import FolderBusy, claim
from .clients import new_client
from .config import Config
from .models import Severity, utcnow
from .notifiers import Message, Notifier, build_notifiers, describe_error, is_refusal
from .redact import Redactor
from .scrub import scrub_live
from .store import DatabaseVersionError, Store, is_storage_error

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
_FULL_ERRNOS = {errno.ENOSPC, errno.EDQUOT}
_DAMAGED = {sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB}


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
    title = "monaitoring cannot save anything"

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
        # The running monitor sets this. While the start waits nothing serves the dashboard,
        # so no link to it is made up then.
        self.public_url: Callable[[], str | None] = lambda: None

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
            message = self._message("opened", self.title, self._text(reason), since, "urgent")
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
        return f"{text} {self._disk()} {self.consequence}"

    def _disk(self) -> str:
        try:
            usage = shutil.disk_usage(self.state_dir)
        except OSError:
            return f"The state directory is {self.state_dir}."
        full = 100 * usage.used / ((usage.used + usage.free) or 1)
        return f"The disk that holds {self.state_dir} is {full:.0f} % full."

    def _message(self, kind: str, title: str, body: str, since: datetime, priority: str) -> Message:
        return Message(
            kind=kind,
            title=title,
            body=body,
            priority=priority,
            incident_id=0,
            public_url=self.public_url(),
            payload={
                "title": title,
                "severity": Severity.CRITICAL.value,
                "opened_at": since.isoformat(),
                "affected": [str(self.state_dir)],
            },
        )


class _StartAlarm(StorageAlarm):
    """While the start waits. `reason` is a whole text: what is wrong and what to do."""

    title = "monaitoring cannot start"
    disk_full = False

    def _text(self, reason: str) -> str:
        disk = f" {self._disk()}" if self.disk_full else ""
        return f"{reason}{disk} {self.consequence}"


def _user(uid: int) -> str:
    try:
        return f"the user {pwd.getpwuid(uid).pw_name}"
    except KeyError:
        return f"user id {uid}"


def _no_right(what: Path, folder: Path) -> str | None:
    """Who owns `what` and who we are, if we may not use it."""
    need = os.R_OK | os.W_OK | (os.X_OK if what.is_dir() else 0)
    if os.access(what, need):
        return None
    owner, we = what.stat().st_uid, os.geteuid()
    if owner == we:
        why = f"{_user(we)} owns it, but its rights do not allow to read and write it. Change them"
    else:
        why = (
            f"it belongs to {_user(owner)}, and monaitoring runs as {_user(we)}, which may not "
            "read and write it. Change its owner or rights"
        )
    return (
        f"cannot use {what}: {why}, or choose another folder than {folder} with "
        "server.state_dir or --state-dir."
    )


def _folder_in_the_way(folder: Path) -> str | None:
    """Why `folder` is not there and cannot be made, looking from / downwards."""
    last = Path(folder.anchor or ".")
    for part in [*reversed(folder.parents), folder]:
        try:
            part.stat()  # raises for what is not there, or closed to us
            if not part.is_dir():
                return (
                    f"cannot use {folder} for the data: {part} is a file, not a folder. Move it "
                    "away, or choose another folder with server.state_dir or --state-dir."
                )
        except FileNotFoundError:
            if part.is_symlink():
                return (
                    f"cannot use {folder} for the data: {part} is a link to something that is "
                    "not there. Correct the link, or choose another folder with "
                    "server.state_dir or --state-dir."
                )
            if os.access(last, os.W_OK | os.X_OK):
                return None
            return (
                f"cannot create {folder}: {last} belongs to {_user(last.stat().st_uid)}, and "
                f"monaitoring runs as {_user(os.geteuid())}, which may not write there. Create "
                "the folder for that user, or choose another one with server.state_dir or "
                "--state-dir."
            )
        except PermissionError:
            return _no_right(last, folder)
        last = part
    return None


def _why_not_open(path: Path, exc: Exception) -> tuple[str, bool]:
    """One text for a person, what is wrong and what to do, and whether the disk is full."""
    if isinstance(exc, DatabaseVersionError):
        return f"{path} {exc}", False
    number = exc.errno if isinstance(exc, OSError) else None
    code = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF
    reason = (exc.strerror if isinstance(exc, OSError) else None) or str(exc)
    folder = path.parent
    if code in _DAMAGED:
        return (
            f"{path} is damaged ({reason}). Put back a copy, or move the file away: then "
            "monaitoring starts with an empty one."
        ), False
    if number in _FULL_ERRNOS or code == sqlite3.SQLITE_FULL:
        return f"cannot save in {folder}: {reason}. Free space on that disk.", True
    if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
        return f"cannot open {path}: {reason}. Stop the other program that uses it.", False
    if number == errno.EIO or code == sqlite3.SQLITE_IOERR:
        return f"cannot open {path}: {reason}. Check the disk and the system log.", False
    try:
        if why := _folder_in_the_way(folder):
            return why, False
        if folder.is_dir():
            if os.statvfs(folder).f_flag & os.ST_RDONLY:
                return (
                    f"cannot write in {folder}: the file system is read-only. Find out why it "
                    "was mounted like that, and mount it writable."
                ), False
            # The folder first: in one that is closed to us nothing else can be looked at.
            if why := _no_right(folder, folder):
                return why, False
            if path.is_dir():
                return f"cannot open {path}: it is a folder, not a file. Move it away.", False
            for what in (path, Path(f"{path}-wal"), Path(f"{path}-shm")):
                if what.exists() and (why := _no_right(what, folder)):
                    return why, False
    except OSError:
        pass  # looking for the reason failed: say what the first error said
    return (
        f"cannot open {path}: {reason}. Check that monaitoring may read and write the files in "
        f"{folder}."
    ), False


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


@dataclass(frozen=True)
class _Problem:
    """Why the database is not open, in the words for a person."""

    text: str
    full: bool = False  # the disk is full
    busy: bool = False  # another program's lock, gone in a moment


def _try_open(path: Path, redact: Redactor) -> Store | _Problem:
    """Anything that is not about the folder, the disk or the database is a bug, and raised."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:  # whatever it is, it is about the folder
        return _Problem(*_why_not_open(path, exc))
    try:
        lock = claim(path.parent)  # before the database: it may finish a restore
    except FolderBusy:
        return _Problem(
            f"{path.parent} is being restored. monaitoring starts when that is done.", busy=True
        )
    except OSError as exc:
        return _Problem(*_why_not_open(path, exc))
    try:
        store = _open(path, redact)
        store.folder_lock, lock = lock, None
        return store
    except DatabaseVersionError as exc:
        return _Problem(*_why_not_open(path, exc))
    except OSError as exc:
        if exc.errno not in _DISK_ERRNOS:
            raise
        return _Problem(*_why_not_open(path, exc))
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        code = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF
        busy = code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
        return _Problem(*_why_not_open(path, exc), busy=busy)
    finally:
        if lock is not None:
            os.close(lock)


async def open_store(
    config: Config,
    client: httpx.AsyncClient | None = None,
    *,
    stopped_by: list[signal.Signals] | None = None,
) -> tuple[Store, dict[str, Told]]:
    """Open the database, before the server starts. While the disk, the data folder or the
    database does not allow that, say so through the notifiers and keep trying; exiting would
    only restart us, silently, for ever.

    SIGTERM and SIGINT cancel the wait, and the signal is added to `stopped_by`. Returns the
    store, and whom we warned, so that the running monitor sends them the all-clear.
    """
    path = config.server.state_dir / "monaitoring.db"
    redact = Redactor.from_config(config)
    state = _NotOpen()
    alarm: _StartAlarm | None = None
    own: httpx.AsyncClient | None = None
    loop = asyncio.get_running_loop()
    task = asyncio.current_task()
    assert task is not None
    handled: list[signal.Signals] = []
    # Somebody who started it by hand should know how to get out of the wait.
    hint = " Press Ctrl+C to stop." if sys.stderr.isatty() else ""

    def stop(sig: signal.Signals) -> None:
        if stopped_by is not None:
            stopped_by.append(sig)
        task.cancel()

    try:
        while True:
            found = _try_open(path, redact)
            if isinstance(found, Store):
                if state.write_error is not None:
                    log.warning("the database could be opened; starting")
                    found.recovered_at = utcnow()
                return found, alarm.told if alarm else {}
            if not handled:
                # First of all: a stop must work as soon as the log says that we wait, also as
                # process 1 in a container, where a signal without a handler is ignored.
                for sig in (signal.SIGTERM, signal.SIGINT):
                    loop.add_signal_handler(sig, stop, sig)
                    handled.append(sig)
            if found.text != state.write_error:
                log.error(
                    "%s monaitoring is trying again every %.0f s.%s", found.text, OPEN_RETRY_S, hint
                )
            state.write_error, state.write_error_busy = found.text, found.busy
            state.write_error_since = state.write_error_since or utcnow()
            if alarm is None:
                if client is None:
                    client = own = new_client()
                alarm = _StartAlarm(
                    state,
                    {n.name: n for n in build_notifiers(config.notify, client)},
                    config.server.state_dir,
                    consequence="monaitoring is not watching anything yet; it starts as soon as "
                    "this is fixed.",
                )
            alarm.disk_full = found.full
            await alarm.update()
            await asyncio.sleep(OPEN_RETRY_S)
    finally:
        for sig in handled:
            loop.remove_signal_handler(sig)
        if own is not None:
            await own.aclose()
