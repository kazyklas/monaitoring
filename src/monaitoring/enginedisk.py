"""What containers do to a disk, besides their images: volumes that no container uses, files
written inside containers, and logs without a limit. Read-only, from one engine at a time.

Docker and Podman answer `/system/df` with the same rows: as lists, and since Docker's API
1.52 also as `Items` of a `...Usage` object; the lists go in the version after. How a
container logs is in its details. Podman's Docker form calls its `k8s-file` "json-file" and
leaves the limit out, so its own form is asked too.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import httpx

from .containers import ContainerClient, ContainerInfo, as_dict

log = logging.getLogger(__name__)

MOST_LOOKED_AT = 300  # containers whose log settings are read
AT_ONCE = 4
_ANONYMOUS = re.compile(r"[0-9a-f]{64}")
# Where an engine keeps a container: Docker's `containers/<id>`, Podman's
# `overlay-containers/<id>/userdata`.
_DOCKER_FOLDER = re.compile(r"(/.*?)/containers/[0-9a-f]{64}/")
_PODMAN_FOLDER = re.compile(r"(/.*)/[a-z0-9]+-containers/[0-9a-f]{64}/userdata")


def _rows(data: dict[str, Any], summed: str, plain: str) -> list[dict[str, Any]] | None:
    found = as_dict(data.get(summed)).get("Items")
    if not isinstance(found, list):
        found = data.get(plain)
    return [r for r in found if isinstance(r, dict)] if isinstance(found, list) else None


def _size(value: object) -> int:
    """-1 says "not calculated"."""
    return value if isinstance(value, int) and value > 0 else 0


def short_name(name: str) -> str:
    """A volume without a name is called by 64 letters and digits."""
    return name[:12] if _ANONYMOUS.fullmatch(name) else name


def volumes(data: dict[str, Any]) -> list[tuple[str, int, str, bool]] | None:
    """(name, bytes, Compose project, whether no container has it, also no stopped one) of
    each volume, the biggest first. None when the engine does not say."""
    rows = _rows(data, "VolumeUsage", "Volumes")
    if rows is None:
        return None
    out = []
    for row in rows:
        used = as_dict(row.get("UsageData"))
        project = str(as_dict(row.get("Labels")).get("com.docker.compose.project") or "")
        name = short_name(str(row.get("Name") or ""))
        out.append((name, _size(used.get("Size")), project, used.get("RefCount") == 0))
    return sorted(out, key=lambda v: (-v[1], v[0]))


def unused_volumes(data: dict[str, Any]) -> list[tuple[str, int, str]] | None:
    """Those of `volumes` that no container has."""
    found = volumes(data)
    return None if found is None else [(n, size, p) for n, size, p, unused in found if unused]


def written(data: dict[str, Any]) -> list[tuple[str, int, bool]] | None:
    """(name, bytes written inside it, whether it runs) of each container, the biggest
    first."""
    rows = _rows(data, "ContainerUsage", "Containers")
    if rows is None:
        return None
    out = []
    for row in rows:
        names = row.get("Names")
        name = names[0] if isinstance(names, list) and names else str(row.get("Id") or "")[:12]
        out.append((str(name).lstrip("/"), _size(row.get("SizeRw")), row.get("State") == "running"))
    return sorted(out, key=lambda c: (-c[1], c[0]))


def _log_config(details: dict[str, Any]) -> dict[str, Any]:
    return as_dict(as_dict(details.get("HostConfig")).get("LogConfig"))


async def _unlimited(client: ContainerClient, ident: str) -> bool:
    said = _log_config(await client.inspect(ident))
    if said.get("Type") != "json-file":
        return False
    if client.engine != "Podman":
        return not as_dict(said.get("Config")).get("max-size")
    own = _log_config(await client.libpod_inspect(ident))
    return own.get("Type") in ("k8s-file", "json-file") and str(own.get("Size") or "") in (
        "",
        "0B",
        "-1B",
    )


async def unlimited_logs(
    client: ContainerClient, containers: list[ContainerInfo], limit_s: float
) -> list[str]:
    """The names of the containers whose log file grows without an end. What is not read in
    `limit_s` is left out."""
    queue = iter(containers[:MOST_LOOKED_AT])
    found: list[str] = []

    async def worker() -> None:
        for c in queue:  # shared: each container is taken by one worker
            try:
                if await _unlimited(client, c.id):
                    found.append(c.name)
            except (httpx.HTTPError, ValueError) as exc:
                log.debug("no log settings of a container (%s)", type(exc).__name__)

    try:
        async with asyncio.timeout(limit_s):
            await asyncio.gather(*(worker() for _ in range(AT_ONCE)))
    except TimeoutError:
        pass
    return sorted(found)


async def data_folder(client: ContainerClient, containers: list[ContainerInfo]) -> str:
    """Where this engine keeps its containers, as one of them says it; "" when it does not."""
    if not containers:
        return ""
    try:
        if client.engine == "Podman":
            details = await client.libpod_inspect(containers[0].id)
            found = _PODMAN_FOLDER.match(str(details.get("StaticDir") or ""))
            return found[1] if found else ""
        details = await client.inspect(containers[0].id)
    except (httpx.HTTPError, ValueError) as exc:
        log.debug("no folder of the engine (%s)", type(exc).__name__)
        return ""
    for key in ("LogPath", "ResolvConfPath", "HostnamePath"):
        if found := _DOCKER_FOLDER.match(str(details.get(key) or "")):
            return found[1]
    return ""
