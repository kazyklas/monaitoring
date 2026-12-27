"""Who wrote a line of the journal, as the name of a watched thing, and how to read that
thing's lines again.

Everything a user runs is logged under `user@1000.service`, and programs make up unit names
while they run (`run-p3335-i8544.scope`). Neither says who wrote a line, so the name comes
from the user unit, the program or the container instead:

    kernel
    nginx.service                  a unit of the system
    pipewire.service (user 1000)   a unit of a user
    myprogram (user 1000)          a program, when the unit name says nothing
    web (container)                a container that shares its unit, or has a made-up one
    web (container, user 1000)     the same, run by a user
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Container

from .models import one_line

# Unit names that a program makes up while it runs.
MADE_UP = (
    "*.scope",
    "run-*.service",
    "app-*.service",
    "dbus-:*.service",
    "systemd-coredump@*.service",
)
# Units that carry the logs of many programs: never one service.
SHARED_UNITS = ("docker.service", "podman.service", "containerd.service")
NAME_CHARS = 100  # a program chooses its own name in the log
_UNIT_NAME = re.compile(
    r"[A-Za-z0-9:_.\\@-]+\.(?:service|socket|mount|automount|swap|timer|path|target|slice|scope|device)"
)
_CONTAINER = re.compile(r"(?s)(.+) \(container(?:, user (\d{1,10}))?\)")
_USER = re.compile(r"(?s)(.+) \(user (\d{1,10})\)")
_OF_USER = re.compile(r"(?s)journal:.+(?: \(user |\(container, user )(\d{1,10})\)")


def is_unit_name(name: str) -> bool:
    return _UNIT_NAME.fullmatch(name) is not None


def user_subject(unit: str, number: int | str) -> str:
    """The name of a unit of a user, as `source_name` writes it."""
    return f"{unit} (user {number})"


def user_unit_of(subject: str) -> tuple[int, str] | None:
    """(number of the user, unit) behind the name of a unit of a user, or None."""
    found = _USER.fullmatch(subject)
    return (int(found[2]), found[1]) if found and is_unit_name(found[1]) else None


def made_up(unit: str) -> bool:
    return any(fnmatch.fnmatchcase(unit, p) for p in MADE_UP)


def source_name(entry: dict[str, str], redact: Callable[[str], str] = str) -> str:
    """The name of what wrote this entry (`Journal.entries`)."""
    unit, user_unit = entry.get("unit", ""), entry.get("user_unit", "")
    name = user_unit or unit
    if not name and entry.get("transport") == "kernel":
        return "kernel"
    uid = entry.get("owner_uid", "")
    of_user = uid.isdigit() and (
        bool(user_unit) or (unit.startswith("session-") and unit.endswith(".scope"))
    )
    container = entry.get("container", "")
    shared = unit in SHARED_UNITS or user_unit in SHARED_UNITS
    if container and (not name or made_up(name) or shared):
        owner = f", user {uid}" if of_user else ""
        return f"{one_line(container, NAME_CHARS)} (container{owner})"
    if not name or made_up(name):
        program = entry.get("identifier", "")
        name = one_line(redact(program), NAME_CHARS) if program else "unknown"
    return f"{name} (user {uid})" if of_user else name


def container_of(subject: str) -> str | None:
    """The container of the system behind a log source, or None. A user's container has no
    container of the system behind it."""
    found = _CONTAINER.fullmatch(subject)
    return found[1] if found and found[2] is None else None


def is_user_container(subject: str) -> bool:
    """Whether a subject is a container of a user: "web (container, user 1000)"."""
    found = _CONTAINER.fullmatch(subject)
    return found is not None and found[2] is not None


def journal_matches(subject: str) -> tuple[str, ...] | None:
    """The `journalctl` field matches that select the lines of a source, or None for a unit of
    the system, which `--unit=` reads better (it also has what systemd says about it)."""
    if subject == "kernel":
        return ("_TRANSPORT=kernel",)
    if found := _CONTAINER.fullmatch(subject):
        owner = (f"_SYSTEMD_OWNER_UID={found[2]}",) if found[2] else ()
        return (f"CONTAINER_NAME={found[1]}", *owner)
    if found := _USER.fullmatch(subject):
        if not _UNIT_NAME.fullmatch(found[1]):
            return (f"SYSLOG_IDENTIFIER={found[1]}", f"_SYSTEMD_OWNER_UID={found[2]}")
        # "+" is "or": what the unit wrote, and what the user's systemd said about it,
        # which is often the only place with the reason of a failure.
        return (
            f"_SYSTEMD_USER_UNIT={found[1]}",
            f"_SYSTEMD_OWNER_UID={found[2]}",
            "+",
            f"USER_UNIT={found[1]}",
            f"_UID={found[2]}",
            "_COMM=systemd",
        )
    if _UNIT_NAME.fullmatch(subject):
        return None
    return (f"SYSLOG_IDENTIFIER={subject}",)


def covering_mutes(key: str) -> tuple[str, ...]:
    """Other keys whose mute also covers `key`, because its lines were counted there before:
    everything a user runs under `user@N.service`, and the containers of the system under
    the unit of their engine. Muting that was the way to silence them."""
    if found := _OF_USER.fullmatch(key):
        return (f"journal:user@{found[1]}.service",)
    if key.startswith("journal:") and container_of(key.removeprefix("journal:")):
        return tuple(f"journal:{unit}" for unit in SHARED_UNITS)
    return ()


def is_covered(key: str, muted: Container[str]) -> bool:
    """Whether a mute in `muted` silences `key`."""
    return key in muted or any(other in muted for other in covering_mutes(key))
