"""What a failed unit that is not a service means, in easy words.

A drive that cannot be mounted shows up as `srv.mount` in `failed`. The message says what
that is, from a few properties of the unit, and what to do about it. The properties are
asked once, for a unit that has just failed, all units at the same time and not for longer
than `DESCRIBE_S`: an alert never waits for its words.

`Options` of a mount is never read: cifs keeps `password=` there.
"""

from __future__ import annotations

import asyncio
import re
import shlex
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..models import one_line
from ..mounts import on_network, printable

DESCRIBE_S = 2.0  # for all units together
AT_ONCE = 16  # D-Bus limits the calls that wait for an answer
PATH_CHARS = 100

# What the message needs of each kind, as D-Bus interfaces below org.freedesktop.systemd1.
WANTED: dict[str, dict[str, tuple[str, ...]]] = {
    "mount": {
        "Unit": ("FragmentPath", "TriggeredBy"),
        "Mount": ("Where", "What", "Type"),
    },
    "automount": {"Automount": ("Where",)},
    "swap": {"Swap": ("What",)},
    "socket": {"Socket": ("Result",)},
    "path": {"Path": ("Result",)},
    "timer": {},
}
_TOO_OFTEN = ("trigger-limit-hit", "service-start-limit-hit", "unit-start-limit-hit")
_URL_USER = re.compile(r"(://)\S*@")
# Not `nas:/volume1/@media`: after the name of a server comes a path, not a password.
_USER = re.compile(r"^(/*)[^/\s@]*:(?!/)\S*@")


@dataclass(frozen=True)
class Words:
    message: str = ""  # empty: nothing is known, the usual message
    what_to_do: str = ""
    outside: bool = False  # a mount of a folder of another computer


def clean_what(what: str) -> str:
    """`What` of a mount without a user and password: `https://me:pw@host/dav`."""
    if "://" in what:
        return _URL_USER.sub(r"\1«redacted:login»@", what)
    return _USER.sub(r"\1«redacted:login»@", what)


def command_name(unit: str) -> str:
    """The unit as an argument of a command: `\\x2d` needs quotes, `-.mount` needs `--`."""
    quoted = shlex.quote(unit)
    return f"-- {quoted}" if unit.startswith("-") else quoted


def _restart(unit: str) -> str:
    return f"sudo systemctl restart {command_name(unit)}"


def _log_of(unit: str) -> str:
    return f"journalctl --unit={shlex.quote(unit)} -b"


def words(unit: str, props: Mapping[str, object], redact: Callable[[str], str] = str) -> Words:
    kind = unit.rpartition(".")[2]

    def shown(key: str) -> str:
        value = str(props.get(key) or "")
        if key == "What":
            value = clean_what(value)
        return one_line(printable(redact(value)), PATH_CHARS)

    where, what = shown("Where"), shown("What")
    then = f"Then run: {_restart(unit)}. The reason: {_log_of(unit)}"
    if kind == "mount" and where:
        network = on_network(str(props.get("Type")))
        if network and what:
            message = f"the network drive {what} could not be mounted on {where}"
            do = f"Check that the server is on and can be reached. {then}"
        else:
            message = f"the drive could not be mounted on {where}"
            do = f"Check that the drive is connected. {then}"
        triggered = props.get("TriggeredBy")
        if isinstance(triggered, list) and any(str(t).endswith(".automount") for t in triggered):
            do += f". It is also tried again when a program next opens {where}"
        return Words(message, f"{do}.", outside=network)
    if kind == "automount" and where:
        return Words(
            f"the automatic mount on {where} failed, so opening that folder mounts nothing",
            f"Run: {_restart(unit)}. The reason: {_log_of(unit)}.",
        )
    if kind == "swap" and what:
        return Words(
            f"the swap space {what} could not be switched on",
            f"Check that {what} exists and is set up as swap. {then}.",
        )
    result = props.get("Result")
    if kind in ("socket", "path") and result:
        if result in _TOO_OFTEN:
            lost = (
                "systemd closed the socket: nobody can connect any more"
                if kind == "socket"
                else "systemd stopped watching the path: changes start nothing any more"
            )
            return Words(
                f"its service was started too often in a short time, so {lost}",
                f"Find out why the service fails (systemctl status {command_name(unit)} names "
                f"it). {then}.",
            )
        if kind == "socket" and result == "resources":
            return Words(
                "the socket could not be opened; often another program already uses the port",
                f"Find the other program with: sudo ss -lntup. {then}.",
            )
        thing = "the socket failed" if kind == "socket" else "watching the path failed"
        return Words(thing, f"Run: {_restart(unit)}. The reason: {_log_of(unit)}.")
    if kind == "timer":
        return Words(
            "does not start its job any more",
            f"Run: {_restart(unit)}. The reason: {_log_of(unit)}.",
        )
    return Words()


async def describe_all(
    source: Any,
    units: Iterable[tuple[str, str]],
    redact: Callable[[str], str] = str,
) -> tuple[dict[str, Words | None], set[str]]:
    """(words of each unit, units whose properties took too long). `units` are (name, D-Bus
    path or ""). `None` as words: a mount that no person set up, so it is not reported. A
    unit that disappeared meanwhile is in neither. Raises SystemdUnavailable."""
    from .systemd import SystemdError  # systemd.py imports this module

    ask = getattr(source, "properties", None)
    slots = asyncio.Semaphore(AT_ONCE)

    async def one(name: str, path: str) -> Words | None:
        wanted: Mapping[str, Sequence[str]] = WANTED.get(name.rpartition(".")[2], {})
        props: dict[str, object] = {}
        if wanted and ask is not None:
            async with slots:
                props = await ask(name, wanted, path)
        # A mount without a unit file comes from the mount table of the kernel.
        if props.get("FragmentPath") == "":
            return None
        return words(name, props, redact)

    tasks = {name: asyncio.ensure_future(one(name, path)) for name, path in units}
    found: dict[str, Words | None] = {}
    slow: set[str] = set()
    if not tasks:
        return found, slow
    try:
        done, _ = await asyncio.wait(tasks.values(), timeout=DESCRIBE_S)
    finally:
        for task in tasks.values():
            task.cancel()  # does nothing to one that is done
        await asyncio.gather(*tasks.values(), return_exceptions=True)
    for name, task in tasks.items():
        if task not in done:
            slow.add(name)
        elif not isinstance(task.exception(), SystemdError):
            found[name] = task.result()
    return found, slow
