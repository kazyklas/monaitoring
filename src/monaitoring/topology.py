"""Which service does a watched thing belong to?

A crashed container shows up as a container, a systemd unit, a log and a failed probe. The
engine puts them into one incident when this module gives them the same service. It works
with what the others read anyway (the container list, the unit names, the probes, the
listening ports of `listeners.py`, the proxy's routes), does no I/O of its own and stores
nothing: the answer is computed when it is asked for.

When a match is not certain there is none: two problems in one incident are worse than two
messages.
"""

from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from .config import ProbeConfig
from .containers import ContainerInfo
from .listeners import Listener
from .logsources import SHARED_UNITS, container_of, is_user_container
from .models import OTHER_UNITS, ServiceLink

# Containers that are gone are remembered: `--rm` removes a container that crashed, and its
# probe fails only after that. At most this many, the longest gone are forgotten first.
GONE_LIMIT = 500
UNIT_SOURCES = ("systemd", "systemd-restart", "systemd-user", "journal", "oom", "crashes")
CONTAINER_PREFIXES = ("podman-", "docker-", "container-")
_UP = ("running", "restarting", "paused")
_ANY_ADDRESS = ("", "0.0.0.0", "::")
_USER_UNIT = re.compile(r".+\.(?:service|socket|mount|automount|swap|timer|path) \(user \d{1,10}\)")
_PROXY_PORTS = (80, 443)
# How a proxy in a container calls the computer it runs on.
_HOST_OF_CONTAINERS = ("host.docker.internal", "host.containers.internal")
MAX_PROXIES = 2


@dataclass(frozen=True)
class Served:
    """What answers a website, and how that is known."""

    service: str | None
    how: str = ""  # "published on 8080", "listens on ...; last seen ..."
    via: tuple[str, str] | None = None  # (public address, upstream) of the proxy route
    url: str = ""  # the address that was looked for: the upstream when there is a route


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


def _latest(found: list[Listener]) -> list[Listener]:
    """Those seen last: a port that another service had before is not its any more."""
    last = max((e.seen for e in found), default=None)
    return [e for e in found if e.seen == last]


def _port(url: str) -> int:
    parts = urlsplit(url)
    return parts.port or (443 if parts.scheme == "https" else 80)


def _dialled(upstream: str) -> str:
    """The upstream of a route as an address to look for. ":8096" and "0.0.0.0:8096" in a
    proxy's configuration mean this computer."""
    host, _, port = upstream.rpartition(":")
    host = host.strip("[]")
    if host in ("", "None", "0.0.0.0", "::"):
        host = "127.0.0.1"
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class Topology:
    def __init__(
        self,
        probes: Callable[[], list[ProbeConfig]],
        addresses: Callable[[], list[str]],
        hostname: str,
        links: Callable[[], dict[str, list[ServiceLink]]] = dict,
        job_units: Callable[[], dict[str, str]] = dict,
        container_units: Callable[[], dict[str, str]] = dict,
    ) -> None:
        self.probes = probes
        self.addresses = addresses  # this machine's, without loopback
        self.hostname = hostname.lower()
        self.links = links  # of the proxy: upstream "host:port" -> public addresses
        self.job_units = job_units  # job -> the service that runs it (`Jobs.units`)
        self.container_units = container_units  # container of a user -> its unit, "" for none
        self._listeners: dict[int, list[Listener]] = {}
        self._loadable: frozenset[str] = frozenset()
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

    def saw_listeners(self, found: Iterable[Listener], loadable: Iterable[str] = ()) -> None:
        """What listens, or did not long ago. `loadable`: units that are not in the unit
        list (systemd drops a stopped one that nothing needs) but still exist."""
        ports: dict[int, list[Listener]] = {}
        for listener in found:
            ports.setdefault(listener.port, []).append(listener)
        self._listeners = ports
        self._loadable = frozenset(loadable)

    def missing_units(self, names: Iterable[str]) -> list[str]:
        """Which of these units of the system are not in the unit list."""
        if not self._units:
            return []
        return [n for n in names if n not in self._units and not _USER_UNIT.fullmatch(n)]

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
        if source in ("user-container", "journal", "crashes") and is_user_container(subject):
            known = self.container_units()
            if unit := known.get(subject):
                return self._unit(unit)
            # One that Podman never wrote about (Docker without root) joins nothing.
            ours = source == "user-container" or subject in known
            return f"user-container:{subject}" if ours else None
        if source in ("journal", "crashes") and (name := container_of(subject)):
            # Two engines have a container of this name, and the log does not say whose line
            # it was: it joins neither. A crash is named by the id of its container.
            if source == "journal" and any(o.startswith(f"{name} (") for o in self._containers):
                return None
            return self._container(name)
        if source in UNIT_SOURCES:
            return self._unit(subject)
        if source == "probe":
            return self._probe(subject)
        if source == "job":
            return self._unit(self.job_units().get(subject, ""))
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
        # A unit of a user, named like its log: its failure, its log, its crashes and the
        # website that it serves are one service.
        if _USER_UNIT.fullmatch(unit):
            return f"unit:{unit}"
        if unit.endswith(OTHER_UNITS):  # what the log says about a mount is about that mount
            return f"unit:{unit}"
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
        url = str(probe.url)
        if probe.url.scheme == "ping":  # it asks no port: no service is behind it
            return None
        # Behind port 80 or 443 is the proxy. When the route is known, the service is
        # another one, and the incident of a website does not join the proxy's.
        proxied = self.is_proxy_port(url) and bool(self.behind(url))
        return self._find(url, probe.name.lower(), listeners=not proxied).service

    def _find(self, url: str, name: str, *, listeners: bool = True) -> Served:
        """The service at an address: containers first, then listening units, then the name."""
        found = self._by_address(url)
        named = self._by_name(name) if name else None
        # One that was never seen running may be an old container that nobody removed: then
        # a name that leads somewhere is the better hint.
        if found and (named is None or any(c.ran for c in found)):
            services = {c.service for c in found}
            if len(services) != 1:
                return Served(None, url=url)
            return Served(services.pop(), f"published on {_port(url)}", url=url)
        if listeners and (listening := self._listening(url)):
            if len({e.unit for e in listening}) > 1:
                return Served(None, url=url)
            entry = listening[0]
            if service := self._unit(entry.unit):
                seen = entry.seen.astimezone().strftime("%Y-%m-%d %H:%M")
                at = f"[{entry.address}]" if ":" in entry.address else entry.address
                return Served(service, f"listens on {at}:{entry.port}; last seen {seen}", url=url)
        return Served(named, "same name as the website" if named else "", url=url)

    def served_by(self, url: str, name: str = "", container: str = "", unit: str = "") -> Served:
        """What answers a website. Unlike `service_of` this follows the proxy's route to
        the upstream: it says what to look at, not which incidents belong together."""
        if container or unit:
            service = self._container(container) if container else self._unit(unit)
            return Served(service, "named in the config", url=url)
        if url.startswith("ping://"):  # it asks no port: no service is behind it
            return Served(None, url=url)
        routes = self.behind(url)
        # A public address with a route, or port 80/443 here, leads to the proxy.
        if routes and (not self.is_local(url) or self.is_proxy_port(url)):
            results = []
            for public, upstream in routes:
                host = urlsplit(f"http://{upstream}").hostname or ""
                # Another name is that of a container in the proxy's network.
                by_name = "" if _ip(host) or host == "localhost" else host
                found = self._find(f"http://{upstream}", by_name)
                results.append(replace(found, via=(public, upstream)))
            return next((r for r in results if r.service), results[0])
        return self._find(url, name.lower())

    def behind(self, url: str) -> list[tuple[str, str]]:
        """(public address, upstream) of the proxy routes that serve this address: scheme,
        host and port alike and the route's path at its start. The longest path wins."""
        asked = urlsplit(url)
        path = asked.path or "/"
        best, out = -1, list[tuple[str, str]]()
        for upstream, links in self.links().items():
            for link in links:
                parts = urlsplit(link.url)
                prefix = parts.path.rstrip("/")
                if (
                    parts.scheme != asked.scheme
                    or (parts.hostname or "").lower() != (asked.hostname or "").lower()
                    or _port(link.url) != _port(url)
                    or not (path == prefix or path.startswith(f"{prefix}/"))
                ):
                    continue
                if len(prefix) > best:
                    best, out = len(prefix), []
                if len(prefix) == best and _dialled(upstream) not in [u for _, u in out]:
                    out.append((link.url, _dialled(upstream)))
        return out[:MAX_PROXIES]

    def proxies(self) -> list[str]:
        """The services that listen on port 80 or 443 of this computer, at most two."""
        found: list[str] = []
        for port in _PROXY_PORTS:
            published = [c for _, c in self._publishing.get(port, []) if c.ran]
            found += [c.service for c in _ran_last(published)]
            listening = _latest(self._usable(port))
            found += [s for e in listening if (s := self._unit(e.unit)) is not None]
        return list(dict.fromkeys(found))[:MAX_PROXIES]

    def parts_of(self, service: str) -> tuple[list[str], list[str]]:
        """(units, containers) of a service id."""
        kind, _, name = service.partition(":")
        if kind == "unit":
            containers = [c.info.name for c in _listed_first(self._labelled.get(name, []))]
            stem = _stem(name)
            if (
                not containers
                and stem != name.removesuffix(".service")
                and stem in self._containers
            ):
                containers = [stem]
            return [name], containers
        if kind == "container":
            known = [self._containers[name]] if name in self._containers else []
            guessed = [u for p in CONTAINER_PREFIXES if (u := f"{p}{name}.service") in self._units]
            names = [name]
        else:
            known = _listed_first([c for c in self._containers.values() if c.info.compose == name])
            guessed, names = [], [c.info.name for c in known]
        labelled = list(dict.fromkeys(c.info.unit for c in known if c.info.unit))
        return labelled or guessed, names

    def neighbours(self, containers: Iterable[str]) -> list[tuple[str, str, str, str]]:
        """(project, name, state, status) of the other containers of the Compose projects
        of these containers, from the last list."""
        asked = set(containers)
        projects = {
            c.info.compose.partition("/")[0]
            for name in asked
            if (c := self._containers.get(name)) is not None and c.info.compose
        }
        return sorted(
            (project, c.info.name, c.info.state, c.info.status)
            for c in self._containers.values()
            if c.listed
            and c.info.name not in asked
            and (project := c.info.compose.partition("/")[0]) in projects
        )

    @property
    def units(self) -> frozenset[str]:
        """The units of the system, from the last scan."""
        return self._units

    def is_local(self, url: str) -> bool:
        """Whether an address is one of this computer."""
        host = (urlsplit(url).hostname or "").lower()
        if host in ("localhost", self.hostname, *_HOST_OF_CONTAINERS):
            return True
        ip = _ip(host)
        return ip != "" and (
            ipaddress.ip_address(ip).is_loopback or ip in map(_ip, self.addresses())
        )

    def is_proxy_port(self, url: str) -> bool:
        """Port 80 or 443 of this computer: what answers there is the proxy."""
        return self.is_local(url) and _port(url) in _PROXY_PORTS

    def _usable(self, port: int) -> list[Listener]:
        """What listens on a port, without the units that do not exist any more."""
        return [
            e
            for e in self._listeners.get(port, [])
            if not self._units
            or e.unit in self._units
            or e.unit in self._loadable
            or _USER_UNIT.fullmatch(e.unit)
        ]

    def _listening(self, url: str) -> list[Listener]:
        """The listeners that a request to this address of this computer reaches."""
        if not self.is_local(url):
            return []
        host = (urlsplit(url).hostname or "").lower()
        ip = _ip(host)

        def reaches(entry: Listener) -> bool:
            if host == "localhost":
                on = ipaddress.ip_address(entry.address)
                return on.is_loopback or on.is_unspecified
            if not ip:
                return True  # the host name: which of the addresses it is, we do not ask
            if entry.address == ip or (entry.address == "0.0.0.0" and ":" not in ip):
                return True
            # "::" takes IPv4 too unless the socket says that it does not.
            return entry.address == "::" and (":" in ip or not entry.v6only)

        return _latest([e for e in self._usable(_port(url)) if reaches(e)])

    def _by_address(self, url: str) -> list[_Container]:
        """The containers that answer at the address of a probe."""
        host = (urlsplit(url).hostname or "").lower()
        port = _port(url)
        ip = _ip(host)
        if not self.is_local(url):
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
