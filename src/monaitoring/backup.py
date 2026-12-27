"""`monaitoring backup` and `restore`: the database and the key files of the data folder in
one `.tar.gz`.

A database that is in use cannot be copied with `cp`: the newest rows are in a second file.
SQLite's own backup function gives a whole copy while the service runs. A restore is the
other way round and only works while nothing uses the folder.

The config file is not part of it: every kind of install keeps it elsewhere, with other rights.
"""

from __future__ import annotations

import contextlib
import fcntl
import gzip
import io
import json
import os
import pwd
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile
import time
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from . import __version__
from .models import utcnow
from .notifier_ids import KEY_FILE
from .store import MIGRATIONS

DATABASE = "monaitoring.db"
# `notifier-key`: without it a restored monaitoring takes every notifier for a new one.
KEY_FILES = ("admin-token", "hook-token", "proxy-secret", KEY_FILE)
ABOUT = "about.json"
BEFORE = ".before-restore"
PENDING = "restore.pending"  # a checked restore that is being put in place
STAGING = "restore.staging-"  # one that is not checked yet
SCRATCH = ".backup-"
SCRATCH_AGE_S = 24 * 3600  # older leftovers are from a backup that was killed
# Reasons to refuse a file that no monaitoring made.
MAX_DATABASE = 64 * 1024**3
MAX_SMALL = 64 * 1024
MAX_PADDING = 1024 * 1024  # a tar ends with a few KiB of zeros
PAGES_PER_STEP = 256  # 1 MiB with the usual page size, then Ctrl+C gets its turn
CHUNK = 1024 * 1024
BUSY_TIMEOUT_S = 5
DISK_TROUBLE = (sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR)  # a quota is an "I/O error"


class BackupError(Exception):
    """One sentence for a person: what is wrong and what to do."""


class _BadFile(BackupError):
    """What is wrong with a file that should be a backup; `restore` makes the sentence."""


class FolderBusy(Exception):
    """Another process uses the data folder in a way that does not allow this."""


# -- who may use the data folder -------------------------------------------------------------


def _flock(fd: int, how: int) -> bool:
    """False where the file system has no such locks (some network shares)."""
    try:
        fcntl.flock(fd, how | fcntl.LOCK_NB)
    except BlockingIOError:
        raise FolderBusy from None
    except OSError:
        return False
    return True


def claim(folder: Path) -> int | None:
    """A shared lock on the data folder for as long as the returned descriptor is open:
    `restore` needs it alone. Finishes a restore that was interrupted. None where the folder
    cannot be locked; opening the database then says what is wrong with it."""
    try:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None
    try:
        _flock(fd, fcntl.LOCK_SH)
        if os.path.lexists(folder / PENDING):
            _flock(fd, fcntl.LOCK_EX)
            _finish(folder)
            _flock(fd, fcntl.LOCK_SH)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"number {uid}"


@contextlib.contextmanager
def _as_owner(what: Path, st: os.stat_result) -> Iterator[None]:
    """Work as the owner of `what`. SQLite makes files beside a database, and files that
    belong to root would lock the service out. Only root can change who it is, and it
    changes back afterwards."""
    me = os.geteuid()
    if st.st_uid == me:
        yield
        return
    if me != 0:
        raise BackupError(
            f"{what} belongs to the user {_name(st.st_uid)}; run this command with sudo "
            "or as that user."
        )
    groups, gid = os.getgroups(), os.getegid()
    try:
        os.setgroups([st.st_gid])
        os.setegid(st.st_gid)
        os.seteuid(st.st_uid)
        yield
    finally:
        os.seteuid(me)
        os.setegid(gid)
        os.setgroups(groups)


def _connect(path: Path) -> sqlite3.Connection:
    """Open a database that is there; never make one."""
    return sqlite3.connect(
        f"{path.absolute().as_uri()}?mode=rw",
        uri=True,
        timeout=BUSY_TIMEOUT_S,
        isolation_level=None,
    )


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _count(keys: list[str]) -> str:
    return f"{len(keys)} key file{'' if len(keys) == 1 else 's'}"


# -- backup ----------------------------------------------------------------------------------


def _copy_database(source: Path, target: Path) -> int:
    """A whole copy of a database that may be in use; returns its format."""
    with contextlib.closing(_connect(source)) as src:
        if src.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
            # One view for the whole copy. Writers are not held up by a reader here, and
            # without it every write of the service would start the copy again.
            src.execute("BEGIN")
            src.execute("SELECT count(*) FROM sqlite_master").fetchone()
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with contextlib.closing(_connect(target)) as dst:
            dst.execute("PRAGMA synchronous=OFF")  # a scratch file: no flush that stalls others
            src.backup(dst, pages=PAGES_PER_STEP, sleep=0.01)
            dst.execute("PRAGMA journal_mode=DELETE")  # one file, nothing beside it
            found = dst.execute("PRAGMA quick_check").fetchone()[0]
            if found != "ok":
                raise BackupError(
                    f"{source} is damaged, so there is no backup; put back an older one with "
                    "`monaitoring restore`."
                )
            return int(dst.execute("PRAGMA user_version").fetchone()[0])


def _add(tar: tarfile.TarFile, name: str, size: int, data: IO[bytes]) -> None:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o600
    info.mtime = int(time.time())
    tar.addfile(info, data)


def _read_key(path: Path) -> bytes | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    # Reading a pipe would wait for ever.
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SMALL:
        raise BackupError(f"{path} is not a key file; move it away and try again.")
    return path.read_bytes()


def _remove_old_scratch(folder: Path) -> None:
    for old in folder.glob(f"{SCRATCH}*"):
        with contextlib.suppress(OSError):
            if time.time() - old.stat().st_mtime > SCRATCH_AGE_S:
                shutil.rmtree(old)


def _write_archive(folder: Path, out: IO[bytes]) -> list[str]:
    _remove_old_scratch(folder)
    # In the data folder, not in /tmp: it is private, big enough, and there also where the
    # rest of the file system is read-only (the container).
    with tempfile.TemporaryDirectory(prefix=SCRATCH, dir=folder) as scratch:
        copy = Path(scratch) / DATABASE
        version = _copy_database(folder / DATABASE, copy)
        keys = {name: data for name in KEY_FILES if (data := _read_key(folder / name)) is not None}
        about = json.dumps(
            {"version": __version__, "database_format": version, "made_at": utcnow().isoformat()}
        ).encode()
        with (
            gzip.GzipFile(filename="", mode="wb", compresslevel=6, fileobj=out) as packed,
            tarfile.open(fileobj=packed, mode="w|", format=tarfile.GNU_FORMAT) as tar,
        ):
            _add(tar, ABOUT, len(about), io.BytesIO(about))
            for name, data in keys.items():
                _add(tar, name, len(data), io.BytesIO(data))
            with copy.open("rb") as database:
                _add(tar, DATABASE, copy.stat().st_size, database)
    return list(keys)


def backup(folder: Path, file: str) -> str:
    """Write a backup of `folder` to `file` (`-`: standard output). Returns what was done."""
    folder = folder.absolute()
    database = folder / DATABASE
    try:
        st = database.stat()
    except FileNotFoundError:
        raise BackupError(
            f"there is no database in {folder}; give the data folder of your install with "
            "--state-dir or its config with --config."
        ) from None
    except PermissionError:
        raise BackupError(f"you may not look into {folder}; run this command with sudo.") from None
    to_stdout = file == "-"
    if to_stdout and sys.stdout.isatty():
        raise BackupError("a backup is not text; send it into a file: monaitoring backup - > FILE")
    if not to_stdout:
        # Opened before we stop being root: the service's user may not write there.
        try:
            fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise BackupError(
                f"{file} is there already and is not overwritten; choose another name."
            ) from None
        except OSError as exc:
            raise BackupError(
                f"cannot create {file}: {exc.strerror}; choose another one."
            ) from None
        with contextlib.suppress(OSError):  # a USB stick may not know such rights
            os.fchmod(fd, 0o600)
        out: IO[bytes] = os.fdopen(fd, "wb")
    else:
        out = sys.stdout.buffer
    try:
        with _as_owner(database, st):
            try:
                lock = claim(folder)
            except FolderBusy:
                raise BackupError(
                    f"a restore is running in {folder}; try again when it is done."
                ) from None
            try:
                keys = _write_archive(folder, out)
            finally:
                if lock is not None:
                    os.close(lock)
        out.flush()
        if not to_stdout:
            os.fsync(out.fileno())
            out.close()
    except BaseException as exc:
        if not to_stdout:
            with contextlib.suppress(OSError):
                out.close()
            with contextlib.suppress(OSError):
                os.unlink(file)
        if isinstance(exc, OSError):
            where = f" ({exc.filename})" if exc.filename else ""
            raise BackupError(
                f"the backup failed: {exc.strerror}{where}; fix that and try again."
            ) from None
        if isinstance(exc, sqlite3.DatabaseError):
            advice = "stop other programs that use it, then try again"
            if (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF in DISK_TROUBLE:
                advice = (
                    f"while it is made, a backup needs as much free room in {folder} as this file"
                )
            raise BackupError(f"cannot copy {database}: {exc}; {advice}.") from None
        raise
    name = "standard output" if to_stdout else file
    return (
        f"Saved the database and {_count(keys)} to {name}. It holds secrets, and your config "
        "file is not in it: copy that too."
    )


# -- restore ---------------------------------------------------------------------------------


class _Plain(tarfile.TarInfo):
    """Only plain files with a short name. Refused right after the header, before anything
    more of the member is read: an extended header could be gigabytes long."""

    # Not `frombuf`: newer patch releases of Python do not call it when reading a file.
    def _proc_member(self, archive: tarfile.TarFile) -> Any:
        if self.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
            raise _BadFile("it holds a link, a folder or another thing that is not a file")
        return super()._proc_member(archive)  # type: ignore[misc]


def _unpack(source: IO[bytes], into: Path) -> list[str]:
    """Every member of the backup into `into`, each checked before it is written."""
    found: list[str] = []
    with gzip.GzipFile(fileobj=source, mode="rb") as packed:
        with tarfile.open(fileobj=packed, mode="r|", tarinfo=_Plain) as tar:
            for member in tar:
                if member.name not in (DATABASE, ABOUT, *KEY_FILES):
                    raise _BadFile("it holds a file that does not belong into a backup")
                if member.name in found:
                    raise _BadFile("it holds the same file twice")
                limit = MAX_DATABASE if member.name == DATABASE else MAX_SMALL
                if not 0 <= member.size <= limit:
                    raise _BadFile(f"{member.name} in it is too large")
                if member.size >= shutil.disk_usage(into).free:
                    raise _BadFile(f"there is not enough room on the disk for {member.name}")
                data = tar.extractfile(member)
                assert data is not None  # a plain file, see _Plain
                fd = os.open(into / member.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as target:
                    shutil.copyfileobj(data, target, CHUNK)
                    if target.tell() != member.size:
                        raise _BadFile("it is cut off")
                    target.flush()
                    os.fsync(target.fileno())
                found.append(member.name)
        # tarfile stops without a word at a damaged header; reading to the end checks the
        # checksum of the whole file.
        rest = 0
        while chunk := packed.read(CHUNK):
            rest += len(chunk)
            if rest > MAX_PADDING or chunk.strip(b"\0"):
                raise _BadFile("there is something after its end")
    if DATABASE not in found or ABOUT not in found:
        raise _BadFile("the database is not in it")
    return found


# What is remembered in `meta` about the hardware. On another computer all of it would be
# missed ("the drive is gone"); on the same one it is learned again.
HARDWARE = (
    "disks_seen",
    "disks_read_only",
    "drives",
    "gpu_cards",
    "storage",
    "power_ups",
    "power_failed",
    "power_battery",
)


def _check_database(path: Path) -> None:
    try:
        with contextlib.closing(_connect(path)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise _BadFile("the database in it is damaged")
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            ours = db.execute("SELECT 1 FROM sqlite_master WHERE name='incidents'").fetchone()
            if version > len(MIGRATIONS):
                raise _BadFile(
                    f"it comes from a newer monaitoring (database format {version}, this one "
                    f"knows {len(MIGRATIONS)}); install that version first"
                )
            if version < 1 or ours is None:
                raise _BadFile("the database in it is not one of monaitoring")
            db.execute("PRAGMA journal_mode=DELETE")
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
                db.executemany("DELETE FROM meta WHERE name=?", [(name,) for name in HARDWARE])
    except sqlite3.DatabaseError:
        raise _BadFile("the database in it is damaged") from None


def _refuse_if_open(database: Path) -> None:
    """SQLite cannot leave WAL mode while anyone else has the database open, also from
    another container or user. A clean way to leave it also empties the second file."""
    if not database.exists():
        return
    running = f"monaitoring is running on {database.parent}; stop it, then run this again."
    try:
        with contextlib.closing(_connect(database)) as db:
            if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                raise BackupError(running)
    except sqlite3.DatabaseError as exc:
        code = (getattr(exc, "sqlite_errorcode", None) or 0) & 0xFF
        if code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise BackupError(running) from None
        if code not in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            raise
        # A damaged database is a reason to restore; it is kept like any other.


def _finish(folder: Path) -> None:
    """Put a checked restore in place. Safe to run again after it was cut off at any point,
    and nothing opens the database before it is done (see `claim`)."""
    pending = folder / PENDING
    for name in (DATABASE, *KEY_FILES):
        new, current = pending / name, folder / name
        if not new.exists():
            continue  # not in the backup, or done before the interruption
        if name == DATABASE:
            # The second files belong to the old database: left here, SQLite would apply
            # them to the new one.
            for suffix in ("-wal", "-journal"):
                if (second := folder / f"{name}{suffix}").exists():
                    os.replace(second, folder / f"{name}{BEFORE}{suffix}")
            (folder / f"{name}-shm").unlink(missing_ok=True)
        if current.exists():
            os.replace(current, folder / f"{name}{BEFORE}")
        os.replace(new, current)
    _sync(folder)
    shutil.rmtree(pending)


def _replace(folder: Path, st: os.stat_result, source: IO[bytes]) -> tuple[list[str], Any]:
    for left in folder.glob(f"{STAGING}*"):  # from a restore that was killed
        shutil.rmtree(left)
    staging = Path(tempfile.mkdtemp(prefix=STAGING, dir=folder))
    try:
        found = _unpack(source, staging)
        _check_database(staging / DATABASE)
        try:
            about = json.loads((staging / ABOUT).read_bytes())
            when = str(about["made_at"])[:16].replace("T", " ")
            made = f"made {when} UTC by version {str(about['version'])[:40]}"
        except (ValueError, KeyError, TypeError, RecursionError):
            raise _BadFile(f"{ABOUT} in it cannot be read") from None
        (staging / ABOUT).unlink()
        # The folder's rights without the x bits; key files stay for the owner alone.
        os.chmod(staging / DATABASE, stat.S_IMODE(st.st_mode) & 0o660 | 0o600)
        _sync(staging)
        _refuse_if_open(folder / DATABASE)
        for suffix in ("-wal", "-journal"):  # of an earlier restore
            (folder / f"{DATABASE}{BEFORE}{suffix}").unlink(missing_ok=True)
        os.rename(staging, folder / PENDING)  # from here on the restore happens
        _sync(folder)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    _finish(folder)
    return [name for name in found if name in KEY_FILES], made


def restore(folder: Path, file: str) -> str:
    """Replace the database and keys in `folder` with those of the backup in `file` (`-`:
    standard input). Returns what was done."""
    folder = folder.absolute()
    try:
        st = folder.stat()
    except FileNotFoundError:
        raise BackupError(
            f"there is no folder {folder}; start monaitoring once, so that it is made with the "
            "right owner, stop it and run this again."
        ) from None
    except PermissionError:
        raise BackupError(f"you may not look into {folder}; run this command with sudo.") from None
    name = "standard input" if file == "-" else file
    if file == "-":
        if sys.stdin.isatty():
            raise BackupError("send the backup in: monaitoring restore - < FILE")
        source: IO[bytes] = sys.stdin.buffer
    else:
        try:
            if not stat.S_ISREG(os.stat(file).st_mode):
                raise BackupError(f"{file} is not a file; give the file that `backup` wrote.")
            source = open(file, "rb")  # before we stop being root: it may be root's alone
        except OSError as exc:
            raise BackupError(f"cannot read {file}: {exc.strerror}; check the name.") from None
    try:
        with _as_owner(folder, st):
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                try:
                    _flock(fd, fcntl.LOCK_EX)
                except FolderBusy:
                    raise BackupError(
                        f"monaitoring is running on {folder} (or a backup of it); stop it, then "
                        "run this again."
                    ) from None
                if os.path.lexists(folder / PENDING):
                    _finish(folder)
                try:
                    keys, made = _replace(folder, st, source)
                except (_BadFile, tarfile.TarError, gzip.BadGzipFile, EOFError, zlib.error) as e:
                    why = str(e) if isinstance(e, _BadFile) else "it is not a whole backup"
                    raise BackupError(
                        f"{name} cannot be restored: {why}. Nothing was changed; use another file."
                    ) from None
            finally:
                os.close(fd)
    except OSError as exc:
        where = f" ({exc.filename})" if exc.filename else ""
        raise BackupError(
            f"the restore failed: {exc.strerror}{where}; fix that and run it again."
        ) from None
    except sqlite3.DatabaseError as exc:
        raise BackupError(
            f"the restore failed: {exc}; check the database in {folder} and run it again."
        ) from None
    finally:
        if file != "-":
            source.close()
    return (
        f"Restored the database and {_count(keys)} from {name} ({made}). What was there "
        f"before is kept as *{BEFORE} in {folder}. Start monaitoring now."
    )
