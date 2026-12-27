"""Updates of programs that the package manager of the system does not know about: Snap and
Flatpak. Ubuntu refreshes snaps by itself, often at night, so nobody else hears of it.

Both are only asked when the evidence is collected or the tool is used. Snap has one fixed
`GET /v2/snaps` on the socket of snapd, open for every user (`GET /v2/changes` would know
removals too, but snapd forgets it after about a day). Flatpak writes its changes into the
system log. What comes back is text from outside: names are checked against a strict pattern.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from .clients import new_client
from .host import _GROUP_GAP, Journal, JournalError, _Change

SNAPD_SOCKET = Path("/run/snapd.socket")
FLATPAK_DIR = Path("/var/lib/flatpak")  # its package makes it
BUDGET_S = 3.0  # for everything one source does
_SNAP_BYTES = 4 * 1024 * 1024  # a snap is a few KB in the answer
_SNAP_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}(_[a-z0-9]{1,10})?")
_SNAP_VERSION = re.compile(r"[A-Za-z0-9.:+~_-]+")
_VERSION_CHARS = 64
_FLATPAK_MESSAGE = "MESSAGE_ID=c7b39b1e006b464599465e105b361485"
_FLATPAK_FIELDS = ("_UID", "INSTALLATION", "OPERATION", "REF")
_FLATPAK_VERBS = {"deploy install": "installed", "deploy update": "updated", "uninstall": "removed"}
_FLATPAK_REF = re.compile(
    r"(app|runtime)/([A-Za-z_][A-Za-z0-9_.-]{0,254})/[A-Za-z0-9_-]{1,20}/[A-Za-z0-9._-]{1,255}"
)
_UID = re.compile(r"\d{1,10}")
# Any user can write such entries about their own installation, as many as they like.
_USER_GROUPS = 10

# (when, who says it, changes) of what belongs together
Group = tuple[datetime, str, list[_Change]]


@dataclass
class Source:
    name: str
    groups: list[Group] = field(default_factory=list)
    why_not: str = ""  # why it could not be read


class _Unusable(Exception):
    """snapd answered something that is not the list of snaps."""


def _grouped(found: list[tuple[datetime, _Change]], label: str) -> list[Group]:
    """One line for what was changed in one go, as for the packages."""
    groups: list[tuple[datetime, dict[_Change, None]]] = []  # a dict: each one once, in order
    for when, change in sorted(found, key=lambda item: item[0]):
        changes = {} if not groups or when - groups[-1][0] > _GROUP_GAP else groups.pop()[1]
        changes[change] = None
        groups.append((when, changes))
    # Programs first: a long line is cut at its end.
    return [
        (when, label, sorted(changes, key=lambda c: c.name.startswith("runtime ")))
        for when, changes in groups
    ]


def _why(exc: BaseException) -> str:
    seen: BaseException | None = exc
    while seen is not None:  # httpx wraps the error of the socket
        if isinstance(seen, PermissionError):
            return "no permission"
        if isinstance(seen, OSError) and seen.strerror:
            return seen.strerror[:100]
        seen = seen.__cause__ or seen.__context__
    return type(exc).__name__


async def _ask_snapd(path: Path) -> bytes:
    body = bytearray()
    transport = httpx.AsyncHTTPTransport(uds=str(path))
    async with (
        new_client(transport=transport, base_url="http://snapd", trust_env=False) as client,
        client.stream("GET", "/v2/snaps", headers={"Accept-Encoding": "identity"}) as response,
    ):
        if response.status_code != 200:
            raise _Unusable(f"snapd answered {response.status_code}")
        async for chunk in response.aiter_raw():
            body += chunk
            if len(body) > _SNAP_BYTES:
                raise _Unusable(f"an answer of more than {_SNAP_BYTES // (1024 * 1024)} MB")
    return bytes(body)


def _parse_snaps(body: bytes, since: datetime) -> list[Group]:
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        answer = None
    result = answer.get("result") if isinstance(answer, dict) else None
    if not isinstance(result, list):
        raise _Unusable("an answer that cannot be read")
    found: list[tuple[datetime, _Change]] = []
    named = False
    latest = datetime.now(UTC) + timedelta(days=1)
    for snap in result:
        if not isinstance(snap, dict):
            continue
        name, installed = snap.get("name"), snap.get("install-date")
        if not isinstance(name, str) or not _SNAP_NAME.fullmatch(name):
            continue
        named = True
        if not isinstance(installed, str):  # a disabled snap has none
            continue
        try:
            when = datetime.fromisoformat(installed)
        except ValueError:
            continue
        if when.tzinfo is None or not since <= when <= latest:
            continue
        version = snap.get("version")
        if not isinstance(version, str) or not _SNAP_VERSION.fullmatch(version):
            version = ""
        change = _Change("installed or updated", name, new=version[:_VERSION_CHARS])
        found.append((when, change))
    if result and not named:
        raise _Unusable("an answer that cannot be read")
    return _grouped(found, "snap")


async def snaps(since: datetime) -> Source | None:
    """None: there is no snapd here."""
    if not await asyncio.to_thread(os.path.exists, SNAPD_SOCKET):
        return None
    out = Source("snap")
    try:
        async with asyncio.timeout(BUDGET_S):
            body = await _ask_snapd(SNAPD_SOCKET)
            out.groups = await asyncio.to_thread(_parse_snaps, body, since)
    except TimeoutError:
        out.why_not = f"no answer in {BUDGET_S:g} s"
    except _Unusable as exc:
        out.why_not = str(exc)
    except (httpx.HTTPError, OSError) as exc:
        out.why_not = _why(exc)
    return out


def _flatpak_groups(
    system: list[dict[str, str]], everyone: list[dict[str, str]], since: datetime
) -> list[Group]:
    """An entry of the system installation counts only when root wrote it: any user can
    write every field but those that begin with "_". `system` holds root's entries only, so
    that nobody can push them out of the read with entries of their own."""
    owners: dict[str, list[tuple[datetime, _Change]]] = {}
    for entries, of_users in ((system, False), (everyone, True)):
        for entry in entries:
            verb = _FLATPAK_VERBS.get(entry["OPERATION"])
            ref = _FLATPAK_REF.fullmatch(entry["REF"])
            stamp, uid, where = entry["ts"], entry["_UID"], entry["INSTALLATION"]
            if verb is None or ref is None or not stamp.isdigit() or len(stamp) > 18:
                continue
            if of_users and where == "user" and _UID.fullmatch(uid):
                label = f"flatpak of user {uid}"
            elif not of_users and uid == "0" and (where == "system" or where[:8] == "system ("):
                label = "flatpak"
            else:
                continue
            when = datetime.fromtimestamp(int(stamp) / 1e6, UTC)
            if when >= since:
                name = ref[2] if ref[1] == "app" else f"runtime {ref[2]}"
                owners.setdefault(label, []).append((when, _Change(verb, name)))
    groups: list[Group] = []
    users: list[Group] = []
    for label, found in owners.items():
        (groups if label == "flatpak" else users).extend(_grouped(found, label))
    return groups + sorted(users, key=lambda g: g[0])[-_USER_GROUPS:]


async def flatpaks(since: datetime, journal: Journal) -> Source | None:
    """None: there is no Flatpak here."""
    if not await asyncio.to_thread(os.path.isdir, FLATPAK_DIR):
        return None
    out = Source("flatpak")
    try:
        async with asyncio.timeout(BUDGET_S):
            system, everyone = await asyncio.gather(
                *(
                    journal.records(
                        fields=_FLATPAK_FIELDS, since=since, matches=matches, lines=5000
                    )
                    for matches in ((_FLATPAK_MESSAGE, "_UID=0"), (_FLATPAK_MESSAGE,))
                )
            )
            out.groups = await asyncio.to_thread(_flatpak_groups, system, everyone, since)
    except TimeoutError:
        out.why_not = f"no answer in {BUDGET_S:g} s"
    except JournalError as exc:
        out.why_not = str(exc)[:200]
    return out


async def app_changes(since: datetime, journal: Journal) -> list[Source]:
    """Every source that is here, all asked at the same time."""
    found = await asyncio.gather(snaps(since), flatpaks(since, journal))
    return [source for source in found if source is not None]
