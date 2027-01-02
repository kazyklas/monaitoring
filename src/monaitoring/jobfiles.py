"""Looks at the files of a backup folder or pattern (`files:` of a job): the newest one.

This module only looks and answers. It has no clock of its own (the caller gives `now`), no
database and no asyncio: jobs.py runs it in a thread, because a network disk can block for
hours. A pattern is split at `/`; only a part with a wildcard lists its folder, and every
entry that is listed counts, so that a huge folder stops at `MAX_ENTRIES`.
"""

from __future__ import annotations

import errno
import fnmatch
import glob
import os
import stat
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

MAX_ENTRIES = 50_000
# Names of copies that are not finished yet: they never count as a run.
UNFINISHED = (".part", ".partial", ".filepart", ".tmp", ".crdownload")
# A time this far ahead is a clock that jumped, not a file: it is left out.
FUTURE_SLACK_S = 60
# Folders that every ext4 disk has, root only, and never a backup: they are not read.
SKIPPED_NAMES = ("lost+found",)

# "hang" is not said here: joblooks.py gives it when a look does not end in time.
Kind = Literal["found", "none", "missing", "unreadable", "too_many", "hang"]


@dataclass(frozen=True)
class Newest:
    kind: Kind
    # The folder that could not be looked at (missing, unreadable); else empty.
    where: str = ""
    mtime_ns: int = 0  # of the newest match, as `ls -l` shows it
    size: int | None = None  # in bytes; None for a folder


class _Stop(Exception):
    def __init__(self, answer: Newest) -> None:
        self.answer = answer


def newest(pattern: str, now: datetime) -> Newest:
    """The newest match of `pattern` (an absolute path, `*`, `?` and `[...]` allowed)."""
    budget = [MAX_ENTRIES]
    try:
        return _newest(pattern, now.timestamp(), budget)
    except _Stop as stop:
        return stop.answer


def _gone(exc: OSError) -> bool:
    """Not there: missing, a file where a folder should be, or a loop of links."""
    return isinstance(exc, FileNotFoundError | NotADirectoryError) or exc.errno == errno.ELOOP


def _newest(pattern: str, now_s: float, budget: list[int]) -> Newest:
    parts = [part for part in pattern.split("/") if part]
    bases = ["/"]
    wildcard_seen = False
    for part in parts:
        if glob.has_magic(part):
            # Only a folder before the first wildcard can be "missing": after it, a folder
            # that is gone is just one that has no match.
            bases = _expand(bases, part, budget, strict=not wildcard_seen)
            wildcard_seen = True
        else:
            bases = [os.path.join(base, part) for base in bases]
    if not wildcard_seen:
        # No wildcard: a folder means everything directly in it, a file means that file.
        return _plain(bases[0], now_s, budget)
    return _best(bases, now_s, budget)


def _plain(path: str, now_s: float, budget: list[int]) -> Newest:
    try:
        info = os.stat(path)
    except OSError as exc:
        return Newest("missing" if _gone(exc) else "unreadable", where=path)
    if not stat.S_ISDIR(info.st_mode):
        return _answer([info], now_s)
    names = [
        name
        for name in _list(path, budget, strict=True)
        if not name.startswith(".") and not name.lower().endswith(UNFINISHED)
    ]
    return _best([os.path.join(path, name) for name in names], now_s, budget)


def _expand(bases: list[str], part: str, budget: list[int], *, strict: bool) -> list[str]:
    """Every entry of each folder in `bases` whose name matches `part`."""
    found: list[str] = []
    for base in bases:
        for name in _list(base, budget, strict=strict):
            # A wildcard never matches a name that begins with a dot, as in a shell; a part
            # that begins with a dot may.
            if name.startswith(".") and not part.startswith("."):
                continue
            if fnmatch.fnmatchcase(name, part):
                found.append(os.path.join(base, name))
    return found


def _list(folder: str, budget: list[int], *, strict: bool) -> list[str]:
    """The names directly in `folder`. `strict`: a folder that is gone is "missing"; else it
    simply has no match."""
    try:
        with os.scandir(folder) as entries:
            names = []
            for entry in entries:
                budget[0] -= 1
                if budget[0] < 0:
                    raise _Stop(Newest("too_many"))
                if entry.name not in SKIPPED_NAMES:
                    names.append(entry.name)
    except OSError as exc:
        if not _gone(exc):
            raise _Stop(Newest("unreadable", where=folder)) from None
        if strict:
            raise _Stop(Newest("missing", where=folder)) from None
        return []
    return names


def _best(paths: list[str], now_s: float, budget: list[int]) -> Newest:
    infos = []
    for path in paths:
        if path.rsplit("/", 1)[-1].lower().endswith(UNFINISHED):
            continue
        try:
            infos.append(os.stat(path))  # follows a link: it counts as what it points to
        except OSError as exc:
            if _gone(exc):
                continue  # a dangling link, or a path through a file: not there
            raise _Stop(Newest("unreadable", where=os.path.dirname(path))) from None
    return _answer(infos, now_s)


def _answer(infos: list[os.stat_result], now_s: float) -> Newest:
    """The newest of the stats that are not in the future."""
    usable = [info for info in infos if info.st_mtime <= now_s + FUTURE_SLACK_S]
    if not usable:
        return Newest("none")
    newest_info = max(usable, key=lambda info: info.st_mtime_ns)
    size = None if stat.S_ISDIR(newest_info.st_mode) else newest_info.st_size
    return Newest("found", mtime_ns=newest_info.st_mtime_ns, size=size)


def root(pattern: str) -> str:
    """The part of `pattern` before its first wildcard: the folder the messages name."""
    kept = []
    for part in pattern.split("/")[1:]:
        if glob.has_magic(part):
            break
        kept.append(part)
    return "/" + "/".join(kept)
