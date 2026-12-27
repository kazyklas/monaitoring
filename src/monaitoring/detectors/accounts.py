"""New users and new administrator rights, read from /etc/passwd and /etc/group.

Not from the log: NixOS, `vipw`, Ansible and ready-made images write nothing there. Both
files are public. Each look is compared with what is known, and what is new is told at the
second look that sees the same, so that a user and the groups that come a moment later make
one message. No answer is never "all are gone": a file that cannot be read, is empty, too
big or has no `root` changes nothing.

What is known is one row of `meta`, saved only after the engine has the signals of a check,
so a kill between the two sends the same signal again, which joins its incident.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from ..config import AccountsDetector as AccountsSettings
from ..models import ACCOUNT_SOURCE, Severity, Signal, SignalStatus, one_line, utcnow
from ..onethread import OneThread
from ..store import Store, is_storage_error

log = logging.getLogger(__name__)

SOURCE = ACCOUNT_SOURCE
META = "accounts"
TTL_S = 24 * 3600
READ_WAIT_S = 10.0
MOST_BYTES = 4 * 1024 * 1024  # of one file
MOST_SINGLE = 5  # more at once make one message
NAME_CHARS = 64
# The time of the last look is only for "after ...": not worth a write every minute.
SAVE_AT = timedelta(minutes=10)

# A member of one of these is an administrator. Not `root`: RHEL has `operator` in it.
ADMIN_GROUPS = ("sudo", "wheel", "admin", "docker", "lxd", "incus-admin", "disk")
AS_GOOD_AS = ("docker", "lxd", "incus-admin", "disk")  # people do not know that of these
UID_ZERO = "0"  # not a group: the user number of root
NO_LOGIN = frozenset({"nologin", "false", "true", "sync", "shutdown", "halt", "git-shell"})
# A name that may stand in a command that somebody copies into a shell.
_SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\$?")


@dataclass
class Accounts:
    """What the two files say now."""

    users: set[str] = field(default_factory=set)  # every name of passwd
    people: set[str] = field(default_factory=set)  # those who can log in and are no program
    rights: dict[str, set[str]] = field(default_factory=dict)  # admin groups and UID_ZERO


@dataclass(frozen=True)
class News:
    new: bool  # a new user
    rights: frozenset[str]  # the administrator rights that are new


def _read(path: Path) -> str:
    # O_NONBLOCK: a pipe in this place must not be waited for.
    handle = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with open(handle, "rb") as file:
        if not stat.S_ISREG(os.fstat(handle).st_mode):
            raise ValueError(f"{path.name} is not a file")
        data = file.read(MOST_BYTES + 1)
    if len(data) > MOST_BYTES:
        raise ValueError(f"{path.name} is larger than 4 MB")
    return data.decode("utf-8", "replace")


def _entries(text: str, least: int, fields: int) -> list[list[str]]:
    """The lines that name somebody. As for the C library, so that no user is hidden from this
    check only: the last fields may be missing, and what is too much belongs to the last one.
    A line that starts with + or - is one of NIS."""
    found = []
    for line in text.split("\n"):
        line = line.lstrip()
        parts = line.split(":", fields - 1)
        if line[:1] not in ("#", "+", "-") and len(parts) >= least and parts[0]:
            found.append(parts + [""] * (fields - len(parts)))
    return found


def _number(text: str) -> int | None:
    try:
        return int(text)
    except ValueError:
        return None


def _uid_range(root: Path) -> tuple[int, int]:
    found = {"UID_MIN": 1000, "UID_MAX": 60000}
    try:
        text = _read(root / "etc/login.defs")
    except (OSError, ValueError):
        text = ""
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 2 and words[0] in found:
            value = _number(words[1])
            if value is not None:
                found[words[0]] = value
    return found["UID_MIN"], found["UID_MAX"]


def read_accounts(root: Path) -> Accounts:
    """Raises `OSError` or `ValueError` when the files do not give a whole answer."""
    passwd = _entries(_read(root / "etc/passwd"), 4, 7)
    groups = _entries(_read(root / "etc/group"), 3, 4)
    if not any(entry[0] == "root" for entry in passwd):
        raise ValueError("passwd has no user root")
    if not any(entry[0] == "root" for entry in groups):
        raise ValueError("group has no group root")
    lowest, highest = _uid_range(root)
    found = Accounts()

    def give(name: str, right: str) -> None:
        if name != "root":  # it is the administrator already
            found.rights.setdefault(name, set()).add(right)

    by_number: dict[int, set[str]] = {}
    for name, _, number, members in groups:
        if name not in ADMIN_GROUPS:
            continue
        if (gid := _number(number)) is not None:
            by_number.setdefault(gid, set()).add(name)
        for member in members.split(","):
            if member := member.strip():
                give(member, name)
    for name, _, number, primary, _, _, shell in passwd:
        found.users.add(name)
        uid, gid = _number(number), _number(primary)
        if uid == 0:
            give(name, UID_ZERO)
        for right in by_number.get(gid if gid is not None else -1, ()):
            give(name, right)
        # An empty shell means /bin/sh.
        shell = shell.strip().rsplit("/", 1)[-1] or "sh"
        if uid is not None and lowest <= uid <= highest and shell not in NO_LOGIN:
            found.people.add(name)
    return found


@dataclass
class Memory:
    at: datetime  # the last look that found nothing that is still to be told
    users: set[str]
    rights: dict[str, set[str]]


def _words(things: list[str]) -> str:
    return things[0] if len(things) == 1 else f"{', '.join(things[:-1])} and {things[-1]}"


def _groups(rights: frozenset[str]) -> list[str]:
    return [g for g in ADMIN_GROUPS if g in rights]


def _strong(rights: frozenset[str]) -> str:
    strong = [g for g in AS_GOOD_AS if g in rights]
    if not strong:
        return ""
    if len(strong) == 1:
        return f" The group {strong[0]} is as good as administrator."
    return f" The groups {_words(strong)} are as good as administrator."


def _since(then: datetime) -> str:
    local = then.astimezone()
    return f"{local.day} {local:%B} {local:%H:%M}"


class AccountsDetector:
    name = "accounts"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: AccountsSettings,
        store: Store,
        *,
        redact: Callable[[str], str] = str,
        root: Path = Path("/"),
    ) -> None:
        self.interval_s = cfg.interval_s
        self.store = store
        self.redact = redact
        self.root = root
        self.checked = False  # for the coverage page
        self.error = ""  # why the files could not be read
        self._reader: OneThread[Accounts] = OneThread("accounts")
        self._memory: Memory | None = None  # None: the first look learns
        self._loaded = False
        self._saved: Memory | None = None  # what the row holds
        # Seen once: told, or forgotten, when the next look sees the same.
        self._pending: dict[str, News] = {}
        self._gone: set[tuple[str, str]] = set()  # (name, "") a user, (name, right) a right
        self._next: tuple[Memory | None, dict[str, News], set[tuple[str, str]]] = (None, {}, set())

    # -- what is remembered ---------------------------------------------------------------

    def _load(self) -> bool:
        """False when the database does not answer: then nothing is learned over what it
        holds, and the next check tries again."""
        try:
            text = self.store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("could not read which users are known")
            return False
        self._loaded = True
        if text is None:
            return True
        try:
            data = json.loads(text)
            if data.get("off") is True:  # what changed while it was off is not news
                return True
            self._memory = Memory(
                datetime.fromisoformat(data["at"]),
                {str(name) for name in data["users"]},
                {str(n): {str(r) for r in rights} for n, rights in data["rights"].items()},
            )
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            log.warning("which users are known is damaged; learning anew")
        return True

    def handed_over(self) -> None:
        self._memory, self._pending, self._gone = self._next
        self._save()

    def _save(self) -> None:
        memory = self._memory
        if memory is None:
            return
        if self._saved is not None:
            saved = self._saved
            # Compared before it is written out: that is slow for a very long list.
            same = saved.users == memory.users and saved.rights == memory.rights
            if same and abs(memory.at - saved.at) < SAVE_AT:
                return
        text = json.dumps(
            {
                "at": memory.at.isoformat(),
                "users": list(memory.users),
                "rights": {name: sorted(rights) for name, rights in memory.rights.items()},
            }
        )
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # the store has logged why; tried again with the next check
        self._saved = memory

    # -- a check ----------------------------------------------------------------------------

    async def check(self) -> list[Signal]:
        self._next = self._memory, self._pending, self._gone
        if not self._loaded:
            if not self._load():
                return []
            self._next = self._memory, self._pending, self._gone
        try:
            found = await self._reader.run(lambda: read_accounts(self.root), READ_WAIT_S)
        except (OSError, ValueError) as exc:
            why = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
            if not self.error:
                log.warning("cannot read the users of this computer: %s", why)
            self.error, self.checked = why, True
            return []
        self.error, self.checked = "", True
        # In a thread: the files may name a hundred thousand users.
        signals, self._next = await asyncio.to_thread(self._compare, found, utcnow())
        return signals

    def _compare(
        self, found: Accounts, now: datetime
    ) -> tuple[list[Signal], tuple[Memory, dict[str, News], set[tuple[str, str]]]]:
        known = self._memory
        if known is None:
            return [], (Memory(now, found.users, found.rights), {}, set())
        news: dict[str, News] = {}
        for name in (found.people - known.users) | found.rights.keys():
            new = name in found.people and name not in known.users
            rights = found.rights.get(name, set()) - known.rights.get(name, set())
            if new or rights:
                news[name] = News(new, frozenset(rights))
        ready = {name: n for name, n in news.items() if self._pending.get(name) == n}
        waiting = {name: n for name, n in news.items() if name not in ready}

        # Forgotten only when two looks miss it: a file that is being written is not whole.
        gone = {(name, "") for name in known.users - found.users}
        for name, rights in known.rights.items():
            gone |= {(name, right) for right in rights - found.rights.get(name, set())}
        forgotten = gone & self._gone

        users = known.users | (found.users - {n for n, what in waiting.items() if what.new})
        users -= {name for name, right in forgotten if not right}
        kept = {name: set(rights) for name, rights in known.rights.items()}
        for name, what in ready.items():
            if what.rights:
                kept.setdefault(name, set()).update(what.rights)
        for name, right in forgotten:
            if right and name in kept:
                kept[name].discard(right)
                if not kept[name]:
                    del kept[name]

        since = min(known.at, now)
        memory = Memory(since if waiting else now, users, kept)
        return self._tell(ready, since, found), (memory, waiting, gone - forgotten)

    # -- what is said -----------------------------------------------------------------------

    def _name(self, name: str) -> str:
        return one_line(self.redact(name), NAME_CHARS)

    def _tell(self, ready: dict[str, News], since: datetime, found: Accounts) -> list[Signal]:
        if len(ready) > MOST_SINGLE:
            return [self._many(ready, since)]
        return [self._one(name, what, since, found) for name, what in sorted(ready.items())]

    def _one(self, name: str, what: News, since: datetime, found: Accounts) -> Signal:
        shown = self._name(name)
        groups = _groups(what.rights)
        said = []
        if UID_ZERO in what.rights:
            said.append("has the user number 0, which makes it root")
        if groups:
            said.append(f"is in the group{'s' if len(groups) > 1 else ''} {_words(groups)}")
        rights = " and ".join(said)
        # "After", not "since": it can have happened at any time up to now.
        if what.new:
            text = f"The user {shown} was added to this computer after {_since(since)}."
            if rights:
                text += f" It {rights}."
        else:
            text = f"{shown} got administrator rights after {_since(since)}: it {rights}."
        text += _strong(what.rights)
        text += " If you or a program that you installed did this, there is nothing to do."
        safe = shown == name and _SAFE_NAME.fullmatch(name) is not None
        if name not in found.users and safe and groups:  # not a user of this computer's files
            command = f"sudo gpasswd --delete {name} {groups[0]}"
            text += f" If not, take it out of the group with: {command}"
        elif safe:
            text += f" If not, lock the user with: sudo usermod --lock --expiredate 1 {name}"
        else:
            text += " If not, lock this user"
        text += (
            " (then see who logged in and what was run: "
            "sudo journalctl -t sshd -t sshd-session -t sudo)."
        )
        subject = f"{shown} ({', '.join(groups or ['user number 0'])})" if what.rights else shown
        kind = "administrator" if what.rights else "user"
        return self._signal(
            subject,
            f"New {kind}: {shown}",
            text,
            Severity.MAJOR if what.rights else Severity.MINOR,
            since,
        )

    def _many(self, ready: dict[str, News], since: datetime) -> Signal:
        # Those with rights first: only the first names are said.
        names = [self._name(n) for n in sorted(ready, key=lambda n: (not ready[n].rights, n))]
        admins = sum(bool(what.rights) for what in ready.values())
        new = sum(what.new for what in ready.values())
        if not admins:
            title = f"New users: {len(ready)}"
        elif not new:
            title = f"New administrators: {len(ready)}"
        else:
            title = f"New users and administrators: {len(ready)}"
        text = (
            f"Added after {_since(since)}: {', '.join(names[:MOST_SINGLE])} and "
            f"{len(names) - MOST_SINGLE} more. If you or a program that you installed did this, "
            "there is nothing to do. If not, look who is there with: getent passwd, and "
            f"getent group {' '.join(ADMIN_GROUPS)} (then lock each user that you do not know)."
        )
        subject = f"{len(ready)} users: {', '.join(names[:3])}"
        severity = Severity.MAJOR if admins else Severity.MINOR
        return self._signal(subject, title, text, severity, since)

    def _signal(
        self, subject: str, title: str, text: str, severity: Severity, since: datetime
    ) -> Signal:
        text = one_line(text, 800)
        return Signal(
            source=SOURCE,
            subject=one_line(subject, 160),
            status=SignalStatus.FAILING,
            title=one_line(title, 200),
            message=text,
            severity=severity,
            details={"since": since.isoformat(), "more": text},
        )
