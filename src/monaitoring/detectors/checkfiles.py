"""Reads the result files of your own checks from their folder (checks.py), one look at a time.

A look runs in a thread (onethread.py, as joblooks.py does): a folder on a disk whose server
is gone can block for hours. Files are opened without following a link and are read only
when they are regular files of this service's user, root or the folder's owner, that others
cannot write. At most 200 files and 64 KiB each. A file that is not allowed, or is not
valid, is reported as broken with a fixed sentence: its content is never in the answer.
A file that cannot be opened at all (a permission, a race with its deletion) is not in the
answer: a look that could not look says nothing.
"""

from __future__ import annotations

import errno
import json
import os
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..config import CHECK_VALID_FOR_S, check_seconds, one_line_name
from ..models import Severity

MAX_FILES = 200
# The names that the detector gives its own problems (checks.py): no check may use them.
OWN_PREFIXES = ("file ", "exporter ")
MAX_BYTES = 64 * 1024
MESSAGE_MAX = 1000  # characters, after redaction
DEFAULT_VALID_FOR_S = 25 * 3600
NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True)
class Answer:
    """A file that was read and is valid."""

    file: str
    name: str
    failing: bool
    message: str
    severity: Severity
    valid_for_s: int
    age_s: float  # from the modification time; a time in the future is 0


# What a person does about each reason a file cannot be read. The reasons are the fixed
# sentences above; a reason missing here gets no advice rather than the wrong one.
ADVICE = {
    "it is a link, and links are not followed": "write a real file in its place, not a link",
    "it is not a regular file": "remove it; only files belong in the folder",
    "its owner is not root, this service or the folder's owner": (
        "let the script's user own it, or this service's user, or the folder's owner"
    ),
    "others can write it": "remove the write permission for others (chmod o-w)",
    "it is larger than 64 KiB": "shorten the message; one result is a few lines",
    "it is not valid JSON": "write it to a new name, then move it into the folder",
    "the top level is not an object": "write one JSON object with name, status and message",
    "name is missing or longer than 80 characters": "give it a name of 1 to 80 characters",
    'name starts with "file " or "exporter ", which are taken': "give it another name",
    "name has spaces at the ends or control characters": (
        "remove the spaces at the ends and any control characters from the name"
    ),
    "status is not ok or failing": 'write status as "ok" or "failing"',
    "message is not text": "write message as a text",
    "severity is not info, minor, major or critical": (
        "write severity as info, minor, major or critical"
    ),
    "valid_for is not a time from 1 minute to 366 days": (
        "write valid_for as a time from 1 minute to 366 days, for example 2h"
    ),
    "its name is the name of another check": "give it another name",
}


def advice_for(reasons: Iterable[str]) -> str:
    """The advice for the reasons of broken files, each once, in the order given."""
    seen: list[str] = []
    for reason in reasons:
        text = ADVICE.get(reason)
        if text and text not in seen:
            seen.append(text)
    return "; ".join(seen)


@dataclass(frozen=True)
class Broken:
    file: str
    reason: str  # a fixed sentence for a person, never a part of the file


@dataclass
class Look:
    # "missing": no folder (silence); "ok"; "unreadable": the folder could not be looked at.
    state: str
    listed: list[str] = field(default_factory=list)  # every *.json name in the folder
    answers: list[Answer] = field(default_factory=list)
    broken: list[Broken] = field(default_factory=list)
    unread: bool = False  # a listed file could not be opened: its name is not known
    reason: str = ""  # for "unreadable": why, in words


# Why a folder cannot be looked at: a sentence for people (the area of "What is watched").
NOT_A_FOLDER = "it is not a folder"
FOLDER_LINK = "it is a link, and links are not followed"
OTHERS_WRITE = "others can write it, so nothing in it can be trusted"
DENIED = "this service is not allowed to read it"


def look(folder: Path, now: float, redact: Callable[[str], str]) -> Look:
    try:
        info = os.stat(folder, follow_symlinks=False)
    except FileNotFoundError:
        return Look("missing")
    except OSError:
        return Look("unreadable", reason=DENIED)
    if stat.S_ISLNK(info.st_mode):
        return Look("unreadable", reason=FOLDER_LINK)
    if not stat.S_ISDIR(info.st_mode):
        return Look("unreadable", reason=NOT_A_FOLDER)
    if info.st_mode & 0o002:
        return Look("unreadable", reason=OTHERS_WRITE)
    try:
        dirfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        return Look("unreadable", reason=FOLDER_LINK if exc.errno == errno.ELOOP else DENIED)
    result = Look("ok")
    try:
        listed = sorted(
            name
            for name in os.listdir(dirfd)
            if name.endswith(".json") and not name.startswith(".")
        )
        result.listed = listed[:MAX_FILES]
        for file in result.listed:
            one = _one(dirfd, file, info.st_uid, now, redact)
            if one is None:
                result.unread = True
            elif isinstance(one, Answer):
                result.answers.append(one)
            else:
                result.broken.append(one)
    except OSError:
        return Look("unreadable", reason=DENIED)
    finally:
        os.close(dirfd)
    return result


def _one(
    dirfd: int, file: str, folder_owner: int, now: float, redact: Callable[[str], str]
) -> Answer | Broken | None:
    try:
        fd = os.open(file, NOFOLLOW, dir_fd=dirfd)
    except FileNotFoundError:
        return None  # gone since the folder was listed
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return Broken(file, "it is a link, and links are not followed")
        return None  # a permission or another fault: this look cannot look at it
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return Broken(file, "it is not a regular file")
        if info.st_uid not in (0, os.geteuid(), folder_owner):
            return Broken(file, "its owner is not root, this service or the folder's owner")
        if info.st_mode & 0o002:
            return Broken(file, "others can write it")
        if info.st_size > MAX_BYTES:
            return Broken(file, "it is larger than 64 KiB")
        data = _read(fd)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        return Broken(file, "it is larger than 64 KiB")
    return _parse(file, data, max(0.0, now - info.st_mtime), redact)


def _read(fd: int) -> bytes:
    """The content, at most one block more than MAX_BYTES: enough to see that it is too big."""
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_BYTES:
        chunk = os.read(fd, 16384)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _parse(file: str, data: bytes, age_s: float, redact: Callable[[str], str]) -> Answer | Broken:
    try:
        doc = json.loads(data)
    except ValueError:  # includes a text that is not UTF-8
        return Broken(file, "it is not valid JSON")
    if not isinstance(doc, dict):
        return Broken(file, "the top level is not an object")
    name = doc.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= 80:
        return Broken(file, "name is missing or longer than 80 characters")
    if name.startswith(OWN_PREFIXES):
        return Broken(file, 'name starts with "file " or "exporter ", which are taken')
    try:
        one_line_name(name)
    except ValueError:
        return Broken(file, "name has spaces at the ends or control characters")
    status = doc.get("status")
    if status not in ("ok", "failing"):
        return Broken(file, "status is not ok or failing")
    message = doc.get("message", "")
    if not isinstance(message, str):
        return Broken(file, "message is not text")
    try:
        severity = Severity(doc.get("severity", "major"))
    except ValueError:
        return Broken(file, "severity is not info, minor, major or critical")
    try:
        valid_for = check_seconds(doc.get("valid_for", DEFAULT_VALID_FOR_S), *CHECK_VALID_FOR_S)
    except ValueError:
        return Broken(file, "valid_for is not a time from 1 minute to 366 days")
    return Answer(
        file=file,
        name=name,
        failing=status == "failing",
        message=redact(message)[:MESSAGE_MAX],  # redacted before it is cut
        severity=severity,
        valid_for_s=valid_for,
        age_s=age_s,
    )
