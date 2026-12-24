"""Which service does a watched thing belong to?

A crashed container shows up as a container, a systemd unit, a log and a failed probe. The
engine puts them into one incident when this module gives them the same service. It works
with what the detectors read anyway (the container list, the unit names, the probes), does
no I/O of its own and stores nothing: the answer is computed when it is asked for.

When a match is not certain there is none: two problems in one incident are worse than two
messages.
"""

from __future__ import annotations

import ipaddress
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from .config import ProbeConfig
from .containers import ContainerInfo
from .logsources import SHARED_UNITS, container_of

# Containers that are gone are remembered: `--rm` removes a container that crashed, and its
# probe fails only after that. At most this many, the longest gone are forgotten first.
GONE_LIMIT = 500
UNIT_SOURCES = ("systemd", "systemd-restart", "journal", "oom")
CONTAINER_PREFIXES = ("podman-", "docker-", "container-")
_UP = ("running", "restarting", "paused")
_ANY_ADDRESS = ("", "0.0.0.0", "::")


@dataclass(frozen=True)
class _Container:
    info: ContainerInfo  # for ports and addresses: from the last time it ran
    listed: bool  # in the last container list
    ran: int  # the number of the last list in which it ran, 0: never seen running

    @property
    def service(self) -> str:
        if self.info.compose:
            return f"compose:{self.info.compose}"
        return f"container:{self.info.name}"


def _ran_last(found: list[_Container]) -> list[_Container]:
    """For ports and addresses: the one that ran last has them. Several that ran at the
    same time all stay."""
    last = max((c.ran for c in found), default=0)
    return [c for c in found if c.ran == last]


def _listed_first(found: list[_Container]) -> list[_Container]:
    """For names and labels, which a stopped container keeps."""
    return [c for c in found if c.listed] or found


def _stem(unit: str) -> str:
    name = unit.removesuffix(".service")
    for prefix in CONTAINER_PREFIXES:
        if name.startswith(prefix) and name != prefix:
            return name.removeprefix(prefix)
    return name


def _ip(text: str) -> str:
    """One way to write an address, or "" if `text` is none."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


class Topology:
    def __init__(
        self,
        probes: Callable[[], list[ProbeConfig]],
        addresses: Callable[[], list[str]],
        hostname: str,
    ) -> None:
        self.probes = probes
        self.addresses = addresses  # this machine's, without loopback
        self.hostname = hostname.lower()
        self._containers: OrderedDict[str, _Container] = OrderedDict()
        self._units: frozenset[str] = frozenset()
        self._lists = 0  # how many container lists were seen
        self._reindex()

    # -- what the detectors saw ------------------------------------------------------------

    def saw_containers(self, found: list[ContainerInfo]) -> None:
        """The whole container list, after every good answer of the engine."""
        self._lists += 1
        listed = {info.name for info in found}
        for name, old in self._containers.items():
            if name not in listed:
                self._containers[name] = replace(old, listed=False)
        for info in found:
            up = info.state in _UP
            before = self._containers.pop(info.name, None)
            if before is not None and not up:
                # A stopped container can be listed without its ports and addresses.
                info = replace(
                    info,
                    ports=info.ports or before.info.ports,
                    addresses=info.addresses or before.info.addresses,
                )
            ran = self._lists if up else before.ran if before is not None else 0
            self._containers[info.name] = _Container(info, listed=True, ran=ran)
        gone = [name for name, c in self._containers.items() if not c.listed]
        for name in gone[: max(0, len(gone) - GONE_LIMIT)]:
            del self._containers[name]
        self._reindex()

    def saw_units(self, names: Iterable[str]) -> None:
        units = frozenset(names)
        if units != self._units:
            self._units = units
            self._reindex()

    def _reindex(self) -> None:
        self._labelled: dict[str, list[_Container]] = {}
        self._publishing: dict[int, list[tuple[str, _Container]]] = {}
        self._at: dict[str, list[_Container]] = {}
        self._named: dict[str, list[_Container]] = {}
        for c in self._containers.values():
            if c.info.unit:
                self._labelled.setdefault(c.info.unit, []).append(c)
            for address, port in c.info.ports:
                self._publishing.setdefault(port, []).append((_ip(address) or address, c))
            for address in c.info.addresses:
                self._at.setdefault(_ip(address), []).append(c)
            names = {c.info.name.lower(), c.info.compose.partition("/")[2].lower()}
            for name in names - {""}:
                self._named.setdefault(name, []).append(c)
        self._unit_stems: dict[str, list[str]] = {}
        for unit in self._units:
            self._unit_stems.setdefault(_stem(unit).lower(), []).append(unit)

    # -- the question ----------------------------------------------------------------------

    def service_of(self, source: str, subject: str) -> str | None:
        """An id that is the same for all watched things of one service, or None."""
        if source == "container":
            return self._container(subject)
        if source == "journal" and (name := container_of(subject)):
            return self._container(name)
        if source in UNIT_SOURCES:
            return self._unit(subject)
        if source == "probe":
            return self._probe(subject)
        return None

    def published(self, services: set[str]) -> list[tuple[str, int]]:
        """(address, port) where the containers of these services publish. A port that
        another service's container had since is not theirs any more."""
        out: list[tuple[str, int]] = []
        for port, found in self._publishing.items():
            for address in {on for on, c in found if c.service in services}:
                there = [
                    c
                    for on, c in found
                    if on == address or on in _ANY_ADDRESS or address in _ANY_ADDRESS
                ]
                if all(c.service in services for c in _ran_last(there)):
                    out.append((address, port))
        return sorted(out, key=lambda p: (p[1], p[0]))

    def _container(self, name: str) -> str:
        known = self._containers.get(name)
        return known.service if known is not None else f"container:{name}"

    def _unit(self, unit: str) -> str | None:
        if not unit.endswith(".service") or unit in SHARED_UNITS or unit.startswith("user@"):
            return None
        labelled = _listed_first(self._labelled.get(unit, []))
        if labelled:
            return labelled[0].service if len(labelled) == 1 else f"unit:{unit}"
        name = unit.removesuffix(".service")
        stem = _stem(unit)
        if stem != name:
            return self._container(stem)
        known = self._containers.get(name)
        if (
            known is not None
            and not known.info.compose
            and known.info.unit in ("", unit)
            # With a podman-NAME.service next to it, NAME.service is a program of the host.
            and not any(f"{p}{name}.service" in self._units for p in CONTAINER_PREFIXES)
        ):
            return known.service
        return f"unit:{unit}"

    def _probe(self, subject: str) -> str | None:
        probe = next((p for p in self.probes() if p.name == subject), None)
        if probe is None:
            return None
        if probe.container:
            return self._container(probe.container)
        if probe.unit:
            return self._unit(probe.unit)
        found = self._by_address(str(probe.url))
        named = self._by_name(probe.name.lower())
        # One that was never seen running may be an old container that nobody removed: then
        # a name that leads somewhere is the better hint.
        if found and (named is None or any(c.ran for c in found)):
            services = {c.service for c in found}
            return services.pop() if len(services) == 1 else None
        return named

    def _by_address(self, url: str) -> list[_Container]:
        """The containers that answer at the address of a probe."""
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        ip = _ip(host)
        by_name = host == "localhost" or host == self.hostname
        local = by_name or (
            ip != "" and (ipaddress.ip_address(ip).is_loopback or ip in map(_ip, self.addresses()))
        )
        if not local:
            return _ran_last(self._at.get(ip, [])) if ip else []
        if host == "localhost":
            reaches: tuple[str, ...] | None = (*_ANY_ADDRESS, "127.0.0.1", "::1")
        elif ip:
            reaches = (*_ANY_ADDRESS, ip)
        else:
            reaches = None  # the host name: which of the addresses it is, we do not ask
        return _ran_last(
            [c for on, c in self._publishing.get(port, []) if reaches is None or on in reaches]
        )

    def _by_name(self, name: str) -> str | None:
        """A container, compose service or unit of this name, if all lead to one service."""
        services = {c.service for c in _listed_first(self._named.get(name, []))}
        services |= {s for u in self._unit_stems.get(name, []) if (s := self._unit(u))}
        return services.pop() if len(services) == 1 else None
