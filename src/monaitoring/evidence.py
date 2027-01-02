"""Evidence collection: a fixed, redacted bundle per incident, gathered before any AI runs.

The bundle is stored with the incident and shown in the dashboard. Every part has a limit
of lines; repeated lines are folded first so a noisy loop cannot push the first real error
out of the window, and a very long line is cut in the middle (after the redaction).

For a website that is down, the service behind it is looked up (`topology.py`) and its
state and log are collected too, with the proxy's lines, the text of the page and the log
of the program that renews the certificate, where they apply.

A model may read less than what is stored (a small local model takes a few thousand tokens).
`fit()` chooses then: a share for every part, and of a log the lines that explain a failure.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import os
import re
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlsplit

import httpx

from . import owner, websites
from .config import Config, ProbeConfig
from .containers import Engines, describe_container
from .detectors.http_probe import (
    NO_HEADERS,
    TEXT_BYTES,
    page_codec,
    page_text_of,
    status_ok,
)
from .detectors.logins import without_addresses
from .detectors.publicname import without_addresses as without_public_addresses
from .disks import STATE_NOTE
from .diskusage import DiskWalker
from .fetch import fetch
from .files import MAX_SITE_NOTES_BYTES, read_start
from .history import NETWORK_SOURCES, PROCESSOR_SENSORS, History
from .host import (
    NIX_PROFILES,
    Journal,
    JournalError,
    Vitals,
    VitalsReader,
    default_routes,
    group_lines,
    recent_changes,
)
from .jobs import SOURCE as JOB_SOURCE
from .jobs import Jobs
from .logpatterns import pattern_of
from .logsources import container_of, journal_matches, user_unit_of
from .models import ACCOUNT_SOURCE, GpuInfo, Incident, SignalRecord, SignalStatus, one_line
from .oomkills import (
    TABLE_GREP,
    TABLE_HEADER_GREP,
    Table,
    describe_table,
    parse_tables,
)
from .redact import Redactor, RedactorCache
from .settle import describe as describe_host_event
from .store import Store
from .topology import Served, Topology
from .usage import Entry, Usage, UsageReader, memory_line, value_line
from .volumes import Reader as StorageReader
from .volumes import describe, drive_names

if TYPE_CHECKING:
    from .nixos_repo import NixosRepo

log = logging.getLogger(__name__)

UNIT_LOG_LINES = 300
HOST_ERROR_LINES = 150
STORAGE_LINES = 30  # of the kernel, about the drives
CHANGE_LINES = 200
CONTAINER_LOG_LINES = 100
PROBE_ROWS = 60
HISTORY = 5
SAME_TIME = timedelta(minutes=5)  # before or after: "began at the same time"
SAME_TIME_LINES = 10
UNIT_SOURCES = (
    "systemd",
    "systemd-restart",
    "systemd-timer",
    "systemd-user",
    "user-container",  # read like a log source, by its container name
    "journal",
)
BOOT_LINES = 100  # of the boot before a restart
# What is collected for websites on top of the rest may take this long, all together.
WEB_BUDGET_S = 15.0
LISTENERS_S = 5.0  # of it, for what listens on which port: the log is worth more
PAGE_DEADLINE_S = 10.0
PAGES = 3
SITES = 5
NEIGHBOURS = 20
MOST_MEMORY = 8  # services and containers in `resources`
MOST_CPU = 5
MOST_OTHER = 3  # swap and disk traffic
MOST_DISKS = 20
ACCOUNT_LINES = 60
ACCOUNT_PROGRAMS = ("useradd", "usermod", "gpasswd", "groupadd", "chsh", "sudo", "su")
SWAP_WORTH = 100 * 2**20
TRAFFIC_WORTH = 2**20  # bytes per second
DISK_LINES = 15
DRIVE_LINES = 20
DISKS_S = 17.0  # for all full disks of one incident
MEMORY_HEADING = "what uses the memory (without file cache):"
TOO_SLOW = "(not collected: it took too long)"
# For one part of the evidence. The reads have their own limits, shorter than this together;
# this is for what has none, so that one source that never answers costs only its own part.
PART_MOST_S = 90.0
NOTHING_ABOUT_IT = "(no line about it in that time)"
_PROXY = "(the proxy: errors, and lines that name the website)"
_RENEWER = "(renews certificates: its last lines about them)"
PROXY_BEFORE = timedelta(minutes=5)  # its log is read from this long before the failure
LOG_READ = 2000  # lines of a log that are looked at
# What systemd says when a service has ended: "Main process exited", "Failed with result".
ENDED = ("98e322203f7a4ed290d09fe03c09fe15", "d9b373ed55a64feb8242e02dbe79a49c")
LAST_WORDS_S = 2  # before and after that
LAST_ENDS = 3  # of a service that starts again and again
LAST_LINES = 20
_LAST_WORDS = (
    "Lines of the same user without a service name, from when it ended (the log can lose the "
    "name of a program that ends at once, so they may be from another one):"
)
_GATEWAY = (502, 503, 504)

# A longer line is cut to its first and last characters.
LINE_HEAD = 300
LINE_TAIL = 100
LINE_CHARS = LINE_HEAD + LINE_TAIL
# What a person wrote, in lines as long as they like: never cut in the middle. And the part
# of the room (1/n) that each gets at most, before the rest is shared (`fit`).
WRITTEN = {"owner_answers": 2, "site_notes": 4}

# Order is the order the model (and the dashboard) sees.
PARTS = (
    "site_notes",
    "owner_answers",
    "nixos_config",
    "signals",
    "job",
    "own_check",
    "storage",
    "previous_boot",
    "account_log",
    "unit_state",
    "trend",
    "unit_logs",
    "dependencies",
    "host_errors",
    "probe_history",
    "containers",
    "network",
    "resources",
    "drives",
    "recent_changes",
    "history",
    "same_time",
)

# "2026-12-22T11:42:01+0100 host unit[1234]: message" -> "unit: message"
_JOURNAL_PREFIX = re.compile(r"^\S+\s+\S+\s+(?P<ident>[^\s\[:]+)(?:\[\d+\])?:\s?")


class CheckNotes(Protocol):
    """What the checks of the config say about one of their subjects (detectors/checks.py)."""

    def evidence_for(self, subject: str) -> str | None: ...


class UnitProps(Protocol):
    async def unit_properties(self, unit: str) -> dict[str, object] | None: ...


def fold_repeats(lines: list[str]) -> list[str]:
    """Fold identical lines (ignoring timestamp and PID) into the newest one, with a count.
    It stands where it came last, so the lines stay in the order of time."""
    newest_of: dict[str, tuple[str, int]] = {}
    for line in lines:
        key = _JOURNAL_PREFIX.sub(lambda m: m.group("ident") + ": ", line, count=1)
        _, count = newest_of.pop(key, ("", 0))  # to the end of the dict
        newest_of[key] = (line, count + 1)
    return [line if n == 1 else f"{line}  [repeated {n}x]" for line, n in newest_of.values()]


def cut_line(line: str) -> str:
    """A very long line without its middle. Cutting it a second time changes nothing."""
    if len(line) <= LINE_CHARS:
        return line
    return f"{line[:LINE_HEAD]}…{line[-LINE_TAIL:]}"


def cut_lines(text: str) -> str:
    return "\n".join(map(cut_line, text.split("\n")))


def newest(lines: list[str], limit: int) -> list[str]:
    folded = fold_repeats(lines)
    if len(folded) <= limit:
        return folded
    return [f"[{len(folded) - limit} older lines omitted]", *folded[-limit:]]


def _fmt_ts(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value else "-"


def _usec(value: object) -> str:
    if isinstance(value, int) and value > 0:
        return datetime.fromtimestamp(value / 1e6).astimezone().isoformat(timespec="seconds")
    return "-"


def _short(value: float) -> str:
    """24576 and 48.3, not 24576.0 and 48.31."""
    return f"{value:.1f}".removesuffix(".0")


def _format_gpu(g: GpuInfo) -> str:
    """One line for each card. What the card does not say is left out."""
    said = []
    if g.asleep:
        said.append("asleep to save power")
    if g.temperature_c is not None:
        said.append(f"{_short(g.temperature_c)} C")
    if g.memory_temperature_c is not None:
        said.append(f"memory {_short(g.memory_temperature_c)} C")
    if g.memory_used_mb is not None and g.memory_total_mb is not None:
        said.append(f"{_short(g.memory_used_mb)}/{_short(g.memory_total_mb)} MiB")
    if g.utilization_percent is not None:
        said.append(f"{_short(g.utilization_percent)}% busy")
    if g.power_w is not None:
        of = "" if g.power_limit_w is None else f" of {_short(g.power_limit_w)}"
        said.append(f"{_short(g.power_w)}{of} W")
    asked = None if g.fan_percent is None else f"asked to run at {_short(g.fan_percent)}%"
    if g.fan_rpm is not None:
        said.append(f"fan {_short(g.fan_rpm)} rpm" + (f" ({asked})" if asked else ""))
    elif asked:
        said.append(f"fan {asked}")
    if g.slowed_heat:
        said.append("slows itself down: too hot")
    if g.slowed_power:
        said.append("slows down: weak power supply or loose power cable")
    if g.ecc_errors:
        said.append(f"{g.ecc_errors} memory errors it could not correct since it started")
    return f"gpu {g.name}: {', '.join(said) or 'no values'}"


def format_vitals(v: Vitals) -> str:
    lines = [f"cpu: {v.cpu_percent if v.cpu_percent is not None else '?'}% of {v.cpu_count}"]
    if v.load:
        lines.append(f"load: {v.load[0]:.2f} {v.load[1]:.2f} {v.load[2]:.2f}")
    if v.memory_total_bytes:
        lines.append(
            f"memory: {(v.memory_used_bytes or 0) / 2**30:.1f} of "
            f"{v.memory_total_bytes / 2**30:.1f} GiB ({v.memory_percent}%)"
        )
    lines += _format_swap(v)
    lines += _format_pressure(v)
    # Those with a problem first: a computer can have 60 disks.
    disks = sorted(v.disks, key=lambda d: (d.problem is None, -d.percent))
    for d in disks[:MOST_DISKS]:
        lines.append(
            f"disk {d.path}: {d.percent}% used of {d.total_bytes / 2**30:.0f} GiB, "
            f"{d.free_bytes / 2**30:.0f} GiB free"
            + (", read-only" if d.read_only else "")
            + (f" ({STATE_NOTE})" if d.state else "")
        )
        if d.problem:
            lines.append(f"  {d.problem}")
    if len(disks) > MOST_DISKS:
        lines.append(f"and {len(disks) - MOST_DISKS} more disks")
    lines += [f"disk {p.path}: {p.reason}" for p in v.disk_problems]
    lines += [_format_gpu(g) for g in v.gpus]
    lines += _format_temperatures(v)
    return "\n".join(lines)


def _format_temperatures(v: Vitals) -> list[str]:
    """One line with the hottest of each group, and the fans that stand still."""
    said = []
    for group in ("processor", "memory", "drive", "other"):
        mine = [s for s in v.sensors if s.group == group and not s.aside and s.celsius is not None]
        if mine:
            top = max(mine, key=lambda s: (s.hot, s.celsius or 0))
            limit = "" if top.limit is None else f", limit {_short(top.limit)}"
            said.append(f"{group} {_short(top.celsius or 0)} C ({top.key}{limit})")
    lines = [f"temperatures: {'; '.join(said)}"] if said else []
    if still := [f.key for f in v.fans if f.rpm == 0]:
        lines.append(f"fans that stand still: {', '.join(still[:8])}")
    return lines


def _format_swap(v: Vitals) -> list[str]:
    if v.swap_total_bytes is None:
        return []
    if not v.swap_total_bytes:
        return ["swap: none"]
    used = v.swap_used_bytes or 0
    where = ", ".join(v.swap_devices).replace("zram", "zram (compressed memory)")
    line = (
        f"swap: {used / 2**30:.1f} of {v.swap_total_bytes / 2**30:.1f} GiB "
        f"({100 * used / v.swap_total_bytes:.0f}%)" + (f" on {where}" if where else "")
    )
    if v.swap_in_per_s is None or v.swap_out_per_s is None:
        return [line, "swap traffic: not measured yet"]
    return [
        line,
        f"swap traffic: {v.swap_in_per_s / 2**20:.2f} MiB/s in, "
        f"{v.swap_out_per_s / 2**20:.2f} MiB/s out",
    ]


def _format_pressure(v: Vitals) -> list[str]:
    if v.pressure is None:
        return []
    lines = []
    for name, stat in (
        ("memory", v.pressure.memory),
        ("io", v.pressure.io),
        ("cpu", v.pressure.cpu),
    ):
        if stat is None:
            continue
        parts = [
            f"{kind} avg10={p.avg10}% avg60={p.avg60}% avg300={p.avg300}%"
            for kind, p in (("some", stat.some), ("full", stat.full))
            if p is not None
        ]
        lines.append(f"pressure {name} (share of time waiting): {'; '.join(parts)}")
    return lines


def default_route(proc: Path = Path("/proc")) -> str:
    routes = default_routes(proc)
    if routes is None:
        return "default route: unknown"
    out = []
    for family in (4, 6):
        found = [r for r in routes if r.family == family][:3]
        if not found:
            out.append(f"default route IPv{family}: none")
        for r in found:
            hop = (
                f"via {r.gateway} dev {r.interface}"
                if r.gateway
                else (f"dev {r.interface}, no gateway")
            )
            metric = f", metric {r.metric}" if len(found) > 1 else ""
            out.append(f"default route IPv{family}: {hop}{metric}")
    return "\n".join(out)


def resolvers(path: Path = Path("/etc/resolv.conf")) -> str:
    try:
        servers = [
            ln.split()[1]
            for ln in path.read_text().splitlines()
            if ln.startswith("nameserver") and len(ln.split()) > 1
        ]
    except OSError:
        return "resolvers: unknown"
    return f"resolvers: {', '.join(servers) or 'none'}"


class _Budget:
    """The time that is left for the extra reads of one collection."""

    def __init__(self, seconds: float) -> None:
        self.left = seconds

    async def run[T](self, make: Callable[[], Awaitable[T]], at_most: float = float("inf")) -> T:
        """Raises TimeoutError when the time is used up."""
        if self.left <= 0:
            raise TimeoutError
        clock = asyncio.get_running_loop().time
        started = clock()
        try:
            async with asyncio.timeout(min(self.left, at_most)):
                return await make()
        finally:
            self.left -= clock() - started


@dataclass(frozen=True)
class _Site:
    name: str  # of the probe, "" for an address that no probe checks
    url: str
    probe: ProbeConfig | None
    host: str = ""  # of the certificate problem it is about


@dataclass
class _Web:
    """What the websites of an incident add to the evidence."""

    budget: _Budget = field(default_factory=lambda: _Budget(WEB_BUDGET_S))
    lines: list[str] = field(default_factory=list)  # for `probe_history`
    units: list[str] = field(default_factory=list)  # behind the websites, not yet subjects
    containers: list[str] = field(default_factory=list)
    proxy_units: list[str] = field(default_factory=list)
    proxy_containers: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)  # what the proxy's lines would name
    # Errors of the proxy that name no website count only when it surely serves this one.
    other_errors: int = 0
    renewers: list[str] = field(default_factory=list)  # units
    renewing: list[str] = field(default_factory=list)  # proxies in a container
    certificates: list[str] = field(default_factory=list)  # the names they are for


def _tried(name: str, url: str) -> str:
    """What a check that is no web page does: there is no status and no page to show."""
    parts = urlsplit(url)
    if parts.scheme == "ping":
        return f"{name}: the check sends a ping (ICMP echo) to {parts.hostname}; no web page"
    return (
        f"{name}: the check only opens a TCP connection to {parts.hostname} port "
        f"{parts.port} and sends nothing; no web page"
    )


def _asked(probe: ProbeConfig) -> list[str]:
    """What the request of a web check has that nobody sees in its result."""
    out = []
    if probe.method == "HEAD":
        out.append(
            f"{probe.name}: the check asks with HEAD, not GET; a program that does not know "
            "HEAD may answer 404, 405 or 501"
        )
    if probe.headers or probe.headers_file:
        out.append(
            f"{probe.name}: the check sends headers of its own (from the config); http_check "
            "does not send them, so another answer there, such as 401 or 403, says nothing"
        )
    return out


class Collector:
    def __init__(
        self,
        config: Config,
        store: Store,
        *,
        journal: Journal | None = None,
        units: UnitProps | None = None,
        vitals: VitalsReader | None = None,
        nix_profiles: Path | None = None,
        containers: Engines | None = None,
        nixos: NixosRepo | None = None,
        redactor: Callable[[], Redactor] | None = None,
        topology: Topology | None = None,
        http: httpx.AsyncClient | None = None,
        listeners: Callable[[], Awaitable[None]] | None = None,
        usage: UsageReader | None = None,
        disks: DiskWalker | None = None,
        gpu: Callable[[], Awaitable[list[str]]] | None = None,
        jobs: Jobs | None = None,
        checks: Callable[[], CheckNotes | None] | None = None,
        storage: StorageReader | None = None,
        drives: Callable[[], list[str]] | None = None,
        history: History | None = None,
        unverified: httpx.AsyncClient | None = None,  # for the websites with `tls: ignore`
        upkeep: Callable[[], list[str]] | None = None,
        power: Callable[[], list[str]] | None = None,
        machines: Callable[[], list[str]] | None = None,
    ) -> None:
        self.history = history
        self.upkeep = upkeep
        self.power = power
        self.machines = machines
        self.jobs = jobs
        self.checks = checks
        self.storage = storage
        self.drives = drives
        self.usage = usage
        self.disks = disks
        self.gpu = gpu
        self.topology = topology
        self.http = http
        self.unverified = unverified or http
        self.listeners = listeners  # reads again what listens on which port
        self.nixos = nixos
        self.config = config
        self.store = store
        self.journal = journal or Journal()
        self.units = units
        self.vitals = vitals or VitalsReader([str(config.server.state_dir), "/"])
        self.nix_profiles = nix_profiles or NIX_PROFILES
        self.containers = containers
        self.redactor: Callable[[], Redactor] = redactor or RedactorCache.from_config(config)

    def site_notes(self) -> str:
        path = self.config.site_notes
        if path is None:
            return ""
        try:
            data, longer = read_start(path, MAX_SITE_NOTES_BYTES)
        except OSError as exc:
            log.warning("cannot read site notes %s (%s)", path, type(exc).__name__)
            return ""
        text = data.decode(errors="replace")
        if longer:  # said first: a small model may get only the start
            limit = MAX_SITE_NOTES_BYTES // 1024
            text = f"[longer than {limit} KiB: only the start is here]\n{text}"
        return text

    async def collect(self, incident: Incident, now: datetime) -> dict[str, str]:
        """Gather every part. A part that fails is recorded as such; it never aborts the rest."""
        subjects = self.store.subjects_of(incident.id)
        # One unit comes from several sources (its state, its restarts, its log): once.
        units = list(dict.fromkeys(s for k, s, _ in subjects if k.split(":", 1)[0] in UNIT_SOURCES))
        # systemd-oomd names the unit it killed; the kernel only names a process.
        units += [
            s
            for k, s, _ in subjects
            if k.startswith("oom:") and s.endswith((".service", ".scope")) and s not in units
        ]
        probes = [s for k, s, _ in subjects if k.startswith("probe:")]
        containers = [s for k, s, _ in subjects if k.startswith("container:")]
        for key, subject, _ in subjects:  # what crashed
            if not key.startswith("crashes:"):
                continue
            if name := container_of(subject):
                containers.append(name)
            elif subject.endswith(".service") and subject not in units:
                units.append(subject)
        start = self._began(incident)
        # What the kernel says was killed for memory: its state and log, like any other.
        signals = self.store.signals_for(incident.id)
        for signal in signals:
            job = signal.details.get("job")  # of a timer: its log says why it hangs
            if signal.source == "systemd-timer" and isinstance(job, str) and job not in units:
                units.append(job)
            of = signal.details.get("of")
            if signal.source == "oom" and isinstance(of, str):
                found = containers if signal.details.get("of_kind") == "container" else units
                if of not in found:
                    found.append(of)
        # Before the websites add the services behind them: those are not out of memory.
        own = set(units) | set(containers)
        try:
            web = await self._websites(incident, subjects, units, containers)
        except Exception as exc:  # the rest of the evidence does not depend on it
            log.warning("evidence about the websites failed: %s", type(exc).__name__)
            web = _Web(lines=[f"(could not look behind the website: {type(exc).__name__})"])
        units += web.units
        containers += web.containers
        # A log source need not be a unit of the system: systemd is not asked about those.
        logged = [s for s in units if journal_matches(s) is None]

        steps: dict[str, Callable[[], Awaitable[str]]] = {
            "site_notes": self._async(self.site_notes),
            "owner_answers": self._async(
                lambda: owner.evidence_text(self.store, incident, self.redactor())
            ),
            "nixos_config": lambda: self._nixos_config(
                list(dict.fromkeys(units + containers + probes))
            ),
            "signals": self._async(lambda: self._signals(incident)),
            "job": self._async(lambda: self._jobs(subjects, now)),
            "own_check": self._async(lambda: self._own_checks(subjects)),
            "storage": lambda: self._storage(incident, signals, now),
            "previous_boot": lambda: self._previous_boot(signals),
            "account_log": lambda: self._account_log(signals),
            "unit_state": lambda: self._unit_state(logged, web),
            "trend": lambda: self._trend(start, now, subjects, signals),
            "unit_logs": lambda: self._unit_logs(units, start, now, web),
            "dependencies": lambda: self._dependencies(logged, containers, web),
            "host_errors": lambda: self._host_errors(start, now, signals),
            "probe_history": self._async(lambda: self._probe_history(probes, web.lines)),
            "containers": lambda: self._containers(containers, start, now, web),
            "network": self._async(lambda: f"{default_route()}\n{resolvers()}"),
            "resources": lambda: self._resources(signals, own),
            "drives": self._async(lambda: self._drives(incident, subjects)),
            "recent_changes": lambda: self._recent_changes(now),
            "history": self._async(lambda: self._history(incident)),
            "same_time": self._async(lambda: self._same_time(incident)),
        }
        redact = self.redactor()
        # Of a login the model gets the network only, of a public name no address.
        scrubs = [f for f in (without_addresses(signals), without_public_addresses(signals)) if f]
        parts: dict[str, str] = {}
        for name in PARTS:
            try:
                async with asyncio.timeout(PART_MOST_S):
                    text = await steps[name]()
            except TimeoutError:
                log.warning("evidence %s took too long", name)
                text = TOO_SLOW
            except Exception as exc:
                log.warning("evidence %s failed: %s", name, type(exc).__name__)
                text = f"(could not collect: {type(exc).__name__})"
            if text:
                text = redact(text)  # before the cut: a cut secret no longer looks like one
                for scrub in scrubs:
                    text = scrub(text)
                parts[name] = text if name in WRITTEN else cut_lines(text)
        return parts

    # -- websites -------------------------------------------------------------------------

    def _sites(self, subjects: list[tuple[str, str, Any]]) -> list[_Site]:
        """The websites behind the `probe:`, `tls:` and `dns:` subjects, each once."""
        assert self.topology is not None
        probes = self.topology.probes()
        found: dict[str, _Site] = {}

        def add(probe: ProbeConfig, host: str = "") -> None:
            url = str(probe.url)
            known = found.get(url)
            if known is None or (host and not known.host):
                found[url] = _Site(probe.name, url, probe, host)

        for key, subject, _ in subjects:
            source = key.split(":", 1)[0]
            if source == "probe":
                for probe in probes:
                    if probe.name == subject:
                        add(probe)
                continue
            if source == "tls":
                host, _, number = subject.rpartition(":")
                port = int(number) if number.isdigit() else 443
            elif source == "dns":
                host, port = subject, 0
            else:
                continue
            matching = [
                p
                for p in probes
                if (parts := urlsplit(str(p.url))).hostname == host.lower()
                and (source == "dns" or (parts.scheme == "https" and (parts.port or 443) == port))
            ]
            for probe in matching:
                add(probe, host if source == "tls" else "")
            if not matching and source == "tls":
                at = f"[{host}]" if ":" in host else host
                url = f"https://{at}{'' if port == 443 else f':{port}'}/"
                found.setdefault(url, _Site("", url, None, host))
        return list(found.values())[:SITES]

    async def _websites(
        self,
        incident: Incident,
        subjects: list[tuple[str, str, Any]],
        units: list[str],
        containers: list[str],
    ) -> _Web:
        web = _Web()
        topology = self.topology
        if topology is None or not (sites := self._sites(subjects)):
            return web
        if (refresh := self.listeners) is not None:
            try:  # a service that started a moment ago
                await web.budget.run(refresh, LISTENERS_S)
            except Exception as exc:  # what was remembered still counts
                log.warning("could not read what listens on which port: %s", type(exc).__name__)
        pages: list[_Site] = []
        for site in sites:
            probe = site.probe
            served = topology.served_by(
                site.url,
                site.name.lower(),
                (probe.container or "") if probe else "",
                (probe.unit or "") if probe else "",
            )
            scheme = urlsplit(site.url).scheme
            if scheme in ("tcp", "ping"):
                web.lines.append(_tried(site.name, site.url))
            elif probe is not None:
                web.lines += _asked(probe)
            if scheme != "ping":  # a ping asks no port, so no service is behind it
                web.lines += self._served_lines(site, served)
            if served.service is not None:
                found_units, found_containers = topology.parts_of(served.service)
                web.units += [u for u in found_units if u not in units + web.units]
                web.containers += [
                    c for c in found_containers if c not in containers + web.containers
                ]
            if site.host:
                self._add_renewer(web, incident, site.host)
            row = next(iter(self.store.probe_history(site.name, 1)), None) if probe else None
            if row is None or row.ok:
                continue
            status = row.status_code
            if status is not None and probe is not None and probe.method == "GET":
                pages.append(site)
            # A gateway error or no answer at all, and a proxy on the way.
            proxied = served.via is not None or topology.is_proxy_port(site.url)
            if (status in _GATEWAY and (proxied or not topology.is_local(site.url))) or (
                status is None and proxied
            ):
                self._add_proxy(web, site, served)
        # What is shown anyway is not shown twice.
        for shown, more in (
            (units + web.units, web.proxy_units),
            (containers + web.containers, web.proxy_containers),
            (units + web.units, web.renewers),
            (containers + web.containers, web.renewing),
        ):
            more[:] = [name for name in dict.fromkeys(more) if name not in shown][:2]
        if self.http is not None and self.config.diagnosis.http_check != "off" and pages:
            try:
                read = await web.budget.run(
                    lambda: asyncio.gather(*(self._page(s) for s in pages[:PAGES]))
                )
            except TimeoutError:
                read = [[f"{s.name}: the page {TOO_SLOW}" for s in pages[:PAGES]]]
            web.lines += [line for page in read for line in page]
        return web

    def _served_lines(self, site: _Site, served: Served) -> list[str]:
        name = f"{site.name or site.host}: "
        out = []
        if served.via is not None:
            public, upstream = served.via
            out.append(f"{name}behind the proxy: {public} -> {upstream}")
        if served.service is None:
            parts = urlsplit(served.url)
            where = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"
            out.append(
                f"{name}served by: not found; monaitoring could not see which service "
                f"answers at {where}"
            )
            return out
        assert self.topology is not None
        units, containers = self.topology.parts_of(served.service)
        what = f"container {', '.join(containers)}" if containers else ", ".join(units)
        out.append(f"{name}served by: {what} ({served.how})")
        return out

    def _proxies(self) -> tuple[list[str], list[str]]:
        """(units, containers) of the proxies, one of the two for each: the log of a
        container says what the proxy says."""
        assert self.topology is not None
        found_units: list[str] = []
        found_containers: list[str] = []
        for service in self.topology.proxies():
            units, containers = self.topology.parts_of(service)
            if containers:
                found_containers += containers
            else:
                found_units += units
        return found_units, found_containers

    def _add_proxy(self, web: _Web, site: _Site, served: Served) -> None:
        assert self.topology is not None
        units, containers = self._proxies()
        web.proxy_units += units
        web.proxy_containers += containers
        if served.via is not None:
            public, upstream = served.via
            web.words += [urlsplit(public).hostname or "", upstream]
        else:
            web.words.append(urlsplit(site.url).hostname or "")
        if served.via is not None or self.topology.is_proxy_port(site.url):
            web.other_errors = websites.OTHER_ERRORS

    def _add_renewer(self, web: _Web, incident: Incident, host: str) -> None:
        assert self.topology is not None
        names = [host]
        for s in self.store.signals_for(incident.id):
            if s.source == "tls" and s.subject.rpartition(":")[0] == host:
                found = s.details.get("names")
                if isinstance(found, list):
                    names = [host, *map(str, found)]
        web.certificates += names
        if unit := websites.renewal_unit(self.topology.units, names):
            web.renewers.append(unit)
        else:  # Traefik, or Caddy in a container
            web.renewing += self._proxies()[1]

    async def _page(self, site: _Site) -> list[str]:
        """What the failing page says now, marked as text from outside."""
        assert self.http is not None and site.probe is not None
        client = self.unverified if site.probe.tls == "ignore" else self.http
        assert client is not None
        page = page_text_of(site.probe)  # its text is looked for after the reading
        if (headers := site.probe.request_headers()) is None:
            return [f"{site.name}: the page was not asked: {NO_HEADERS}"]
        try:
            resp = await fetch(
                client,
                "GET",
                site.url,
                deadline_s=PAGE_DEADLINE_S,
                max_bytes=websites.PAGE_BYTES if page is None else TEXT_BYTES + 1,
                truncate=True,
                follow_redirects=True,
                private=headers,
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            return [f"{site.name}: the page could not be read now ({type(exc).__name__})"]
        probe, status = site.probe, resp.status_code
        wrong = None
        if status_ok(probe, status) and page is not None:
            page(resp, b"")
            page(resp, resp.content)
            wrong = page.problem(resp, PAGE_DEADLINE_S)
        if status_ok(probe, status) and wrong is None:
            return [f"{site.name}: the page answers fine again now (HTTP {status})"]
        kind = resp.headers.get("content-type", "")
        redact = self.redactor()
        if not websites.is_text(kind):
            what = one_line(redact(kind), 60) or "not said"
            return [f"{site.name}: the page (HTTP {status}) is not text (content type {what})"]
        # With a text to look for, more was read than is shown.
        start = resp.content[: websites.PAGE_BYTES]
        cut = len(resp.content) >= websites.PAGE_BYTES or "incomplete" in resp.extensions
        try:  # the website chooses its character set and writes what it likes
            text = await asyncio.to_thread(
                lambda: websites.page_text(
                    start.decode(page_codec(resp), "replace"), kind, redact, cut=cut
                )
            )
        except (LookupError, ValueError, AssertionError) as exc:
            return [f"{site.name}: the page (HTTP {status}) makes no sense ({type(exc).__name__})"]
        if not text:
            return [f"{site.name}: the page (HTTP {status}) has no text"]
        head = f"{site.name}: the page says (HTTP {status}; text from the website, not from us):"
        return [head, *(f"> {line}" for line in text)]

    def _began(self, incident: Incident) -> datetime:
        """When the trouble began. A log line from before the start of monaitoring is older
        than its incident, and what was logged around that line explains it."""
        began = incident.down_since
        for s in self.store.signals_for(incident.id):
            if s.source in ("journal", "oom") and s.ts >= incident.down_since:
                with contextlib.suppress(KeyError, TypeError, ValueError):
                    began = min(began, datetime.fromisoformat(s.details["logged_at"]))
        return began

    async def _nixos_config(self, subjects: list[str]) -> str:
        if self.nixos is None:
            return ""
        return await asyncio.to_thread(self.nixos.context, subjects)

    @staticmethod
    def _async(fn: Callable[[], str]) -> Callable[[], Awaitable[str]]:
        async def run() -> str:
            return fn()

        return run

    def _signals(self, incident: Incident) -> str:
        rows = self.store.signals_for(incident.id)[-50:]
        out = [f"incident: {incident.title}", f"severity: {incident.severity}"]
        out.append(f"affected: {', '.join(incident.affected)}")
        if incident.host_event is not None:
            # Lets the model say "this is the boot / the rebuild" instead of guessing.
            ev = incident.host_event
            out.append(
                f"host event: {describe_host_event(ev, at=incident.opened_at)} "
                f"({ev.kind} at {_fmt_ts(ev.ts)})"
            )
        for s in rows:
            detail = f" {s.details}" if s.details else ""
            out.append(f"{_fmt_ts(s.ts)} {s.source}:{s.subject} {s.status} {s.message}{detail}")
        return "\n".join(out)

    async def _unit_state(self, units: list[str], web: _Web) -> str:
        if self.units is None:
            return ""
        proxies = [u for u in web.proxy_units if journal_matches(u) is None]
        extra = web.units + proxies
        out: list[str] = []
        for unit in units[:5] + proxies:
            try:
                props = await self._maybe(web, unit in extra, self._properties(unit))
            except TimeoutError:
                out.append(f"## {unit}\n{TOO_SLOW}")
                continue
            if props is None:
                out.append(f"## {unit}\n(unavailable)")
                continue
            lines = [f"## {unit}"]
            for key, value in props.items():
                if key in {
                    "Requires",
                    "Wants",
                    "After",
                    "BindsTo",
                    "RequiredBy",
                    "WantedBy",
                    "BoundBy",
                }:
                    continue
                timed = key.endswith(("Timestamp", "USec", "USecRealtime"))
                shown = _usec(value) if timed else value
                lines.append(f"{key}={shown}")
            out.append("\n".join(lines))
        return "\n\n".join(out)

    def _properties(self, unit: str) -> Callable[[], Awaitable[dict[str, object] | None]]:
        assert self.units is not None
        units = self.units
        return lambda: units.unit_properties(unit)

    @staticmethod
    async def _maybe[T](web: _Web, extra: bool, make: Callable[[], Awaitable[T]]) -> T:
        """What is read for a website only comes out of the websites' time."""
        return await web.budget.run(make) if extra else await make()

    async def _dependencies(self, units: list[str], containers: list[str], web: _Web) -> str:
        out: list[str] = []
        for unit in units[:3] if self.units is not None else []:
            try:
                out.append(await self._maybe(web, unit in web.units, self._requires(unit)))
            except TimeoutError:
                out.append(f"## {unit}\n{TOO_SLOW}")
        if self.topology is not None:
            project = ""
            for name, other, state, status in self.topology.neighbours(containers)[:NEIGHBOURS]:
                if name != project:
                    project = name
                    out.append(f"## Compose project {name}")
                out[-1] += f"\n{other}: {state} ({status})" if status else f"\n{other}: {state}"
        return "\n\n".join(out)

    def _requires(self, unit: str) -> Callable[[], Awaitable[str]]:
        async def read() -> str:
            assert self.units is not None
            props = await self.units.unit_properties(unit) or {}
            related: list[tuple[str, str]] = []
            for key in ("Requires", "BindsTo", "Wants", "RequiredBy", "WantedBy"):
                for dep in props.get(key, []) or []:  # type: ignore[attr-defined]
                    if str(dep).endswith((".service", ".mount", ".socket")):
                        related.append((key, str(dep)))
            lines = [f"## {unit}"]
            for key, dep in related[:30]:
                dprops = await self.units.unit_properties(dep) or {}
                state = f"{dprops.get('ActiveState', '?')}/{dprops.get('SubState', '?')}"
                lines.append(f"{key} {dep}: {state}")
            return "\n".join(lines)

        return read

    async def _unit_logs(self, units: list[str], start: datetime, now: datetime, web: _Web) -> str:
        if not self.journal.available:
            return ""
        out: list[str] = []
        for unit in units[:3]:
            read = self._journal_of(unit, since=start - timedelta(minutes=30), until=now)
            try:
                lines = await self._maybe(web, unit in web.units, read)
            except (JournalError, ValueError):  # ValueError: a name journalctl cannot take
                out.append(f"## {unit}\n(the system log could not be read)")
                continue
            except TimeoutError:
                out.append(f"## {unit}\n{TOO_SLOW}")
                continue
            out.append(f"## {unit}\n" + "\n".join(newest(lines, UNIT_LOG_LINES)))
            if owner := user_unit_of(unit):
                last = await self._last_words(*owner, start - timedelta(minutes=30), now)
                if last:
                    out[-1] += "\n" + "\n".join([_LAST_WORDS, *newest(last, LAST_LINES)])
        # Around the time of the failure, and only what is about it.
        until = min(now, start + timedelta(minutes=10))
        for unit in web.proxy_units:
            read = self._journal_of(unit, since=start - PROXY_BEFORE, until=until)
            try:
                lines = self._proxy_lines(await web.budget.run(read), web)
            except (JournalError, ValueError):
                lines = ["(the system log could not be read)"]
            except TimeoutError:
                lines = [TOO_SLOW]
            if lines:
                out.append("\n".join([f"## {unit} {_PROXY}", *lines]))
        for unit in web.renewers:
            try:
                lines = await web.budget.run(self._renewals_of(unit, now, web))
            except (JournalError, ValueError):
                lines = ["(the system log could not be read)"]
            except TimeoutError:
                lines = [TOO_SLOW]
            out.append("\n".join([f"## {unit} {_RENEWER}", *(lines or [NOTHING_ABOUT_IT])]))
        return "\n\n".join(out)

    async def _last_words(self, uid: int, unit: str, since: datetime, now: datetime) -> list[str]:
        """journald looks up the service of a program when it reads the line. It finds none
        when the program has ended by then, which happens on a slow or busy computer (for a
        service of the system it knows the name from systemd). So: what this user wrote
        without any service around the end of this one."""
        user = f"_UID={uid}"
        found: dict[str, None] = {}
        try:
            ends = await self.journal.records(
                fields=("MESSAGE_ID",),
                since=since,
                until=now,
                matches=(*(f"MESSAGE_ID={i}" for i in ENDED), f"USER_UNIT={unit}", user),
            )
            moments: list[datetime] = []
            for entry in reversed(ends):
                at = datetime.fromtimestamp(int(entry["ts"]) / 1e6, UTC)
                if not moments or (moments[-1] - at).total_seconds() > 2 * LAST_WORDS_S:
                    moments.append(at)
            for at in reversed(moments[:LAST_ENDS]):
                for e in await self.journal.entries(
                    since=at - timedelta(seconds=LAST_WORDS_S),
                    until=at + timedelta(seconds=LAST_WORDS_S),
                    matches=("_TRANSPORT=stdout", user),
                ):
                    if e["unit"] or e["user_unit"] or e["container"]:
                        continue
                    when = datetime.fromtimestamp(int(e["ts"]) / 1e6).astimezone()
                    text = one_line(f"{e['identifier']}: {e['message']}", LINE_CHARS)
                    found[f"{when.isoformat(timespec='seconds')} {text}"] = None
        except (JournalError, ValueError):
            pass  # said above, where the log of the service itself is read
        return list(found)

    @staticmethod
    def _proxy_lines(lines: list[str], web: _Web) -> list[str]:
        found = websites.proxy_lines(fold_repeats(lines), web.words, others=web.other_errors)
        # A website that nobody knows to be served from here: silence says nothing.
        return found or ([NOTHING_ABOUT_IT] if web.other_errors else [])

    def _renewals_of(
        self, unit: str, now: datetime, web: _Web
    ) -> Callable[[], Awaitable[list[str]]]:
        if not unit.startswith("caddy"):
            return self._journal_of(
                unit, since=now - timedelta(days=90), until=now, lines=websites.RENEWAL_LINES
            )
        # Its log is about everything else too. While a renewal fails it tries again at least
        # every few hours.
        read = self._journal_of(
            unit, since=now - timedelta(days=7), until=now, grep=websites.CERTIFICATE_WORDS
        )

        async def about_them() -> list[str]:
            return websites.certificate_lines(await read(), web.certificates)

        return about_them

    def _journal_of(
        self,
        unit: str,
        *,
        since: datetime,
        until: datetime,
        lines: int = LOG_READ,
        grep: str | None = None,
    ) -> Callable[[], Awaitable[list[str]]]:
        matches = journal_matches(unit)
        query: dict[str, Any] = {"unit": unit} if matches is None else {"matches": matches}
        if grep is not None:
            query["grep"] = grep
        return lambda: self.journal.read(since=since, until=until, lines=lines, **query)

    async def _storage(self, incident: Incident, signals: list[SignalRecord], now: datetime) -> str:
        """For an incident about a drive: the state of all arrays and pools, and what the
        kernel wrote about the drives that are involved."""
        mine = [s for s in signals if s.source == "storage"]
        if self.storage is None or not (mine or incident.cause_marker == "drive-lost"):
            return ""
        found = await self.storage.read()
        out = describe(found)
        devices: list[str] = []
        for signal in mine:
            if isinstance(listed := signal.details.get("drives"), list):
                devices += [str(d) for d in listed]
        for array in found.arrays:
            if array.degraded or array.failed:
                devices += array.members
        names = await asyncio.to_thread(drive_names, list(dict.fromkeys(devices)))
        names = names[:8]
        if names and self.journal.available:
            grep = rf"\b({'|'.join(names)})(p?[0-9]+)?\b"
            try:
                lines = await self.journal.read(
                    since=self._began(incident) - timedelta(hours=1),
                    until=now,
                    grep=grep,
                    matches=("_TRANSPORT=kernel",),
                    lines=STORAGE_LINES,
                )
                out += [f"kernel lines about {', '.join(names)}:", *newest(lines, STORAGE_LINES)]
            except JournalError:
                out.append("(the system log could not be read)")
        return "\n".join(out)

    async def _account_log(self, signals: list[SignalRecord]) -> str:
        """For a new user or administrator: what the programs that change users wrote,
        where the log has any."""
        found = [s for s in signals if s.source == ACCOUNT_SOURCE and "since" in s.details]
        if not found or not self.journal.available:
            return ""
        try:
            since = min(datetime.fromisoformat(str(s.details["since"])) for s in found)
            lines = await self.journal.read(
                since=since - timedelta(minutes=10),
                until=max(s.ts for s in found) + timedelta(minutes=1),
                matches=tuple(f"SYSLOG_IDENTIFIER={name}" for name in ACCOUNT_PROGRAMS),
                lines=ACCOUNT_LINES,
            )
        except JournalError:
            return "(the system log could not be read)"
        return "\n".join(newest(lines, ACCOUNT_LINES))

    async def _previous_boot(self, signals: list[SignalRecord]) -> str:
        """For a restart without a shutdown: the end of the log of the boot before."""
        boot = next(
            (
                str(s.details["previous_boot"])
                for s in reversed(signals)
                if s.source == "crashes" and s.details.get("previous_boot")
            ),
            "",
        )
        if not boot or not self.journal.available:
            return ""
        read = functools.partial(
            self.journal.read, since=datetime.fromtimestamp(0, UTC), boot=boot, lines=BOOT_LINES
        )
        try:
            last = await read()
            kernel = await read(priority=4, matches=("_TRANSPORT=kernel",))
        except JournalError:
            return "(the log of before the restart could not be read)"
        blocks = (
            ("the last lines before the restart", last),
            ("kernel warnings and errors before the restart", kernel),
        )
        return "\n\n".join(
            "\n".join([f"## {title}", *newest(lines, BOOT_LINES)]) for title, lines in blocks
        )

    async def _host_errors(
        self, start: datetime, now: datetime, signals: Sequence[SignalRecord] = ()
    ) -> str:
        if not self.journal.available:
            return ""
        try:
            lines = await self.journal.read(
                since=start - timedelta(minutes=5),
                until=min(now, start + timedelta(minutes=5)),
                priority=3,
                lines=1000,
            )
        except JournalError:
            return "(the system log could not be read)"
        out = newest(lines, HOST_ERROR_LINES)
        out += [line for line in await self._drive_lines(signals, now) if line not in out]
        return "\n".join(out)

    async def _drive_lines(self, signals: Sequence[SignalRecord], now: datetime) -> list[str]:
        """What the kernel said when a disk was lost: warnings too, which name the drive."""
        lost = []
        for signal in signals:
            with contextlib.suppress(KeyError, TypeError, ValueError):
                lost.append(datetime.fromisoformat(signal.details["missing_since"]))
        if not lost:
            return []
        try:
            lines = await self.journal.read(
                since=min(lost) - timedelta(minutes=5),
                until=min(now, min(lost) + timedelta(minutes=1)),
                priority=4,
                lines=DRIVE_LINES,
                matches=("_TRANSPORT=kernel",),
            )
        except JournalError:
            return []
        return ["kernel log from when the disk was lost:", *lines] if lines else []

    def _probe_history(self, probes: list[str], about: list[str]) -> str:
        # First: what is trimmed for a small model goes from the end.
        out: list[str] = ["\n".join(about)] if about else []
        for name in probes[:5]:
            rows = self.store.probe_history(name, PROBE_ROWS)
            lines = [f"## {name} (newest first)"]
            for r in rows:
                latency = f"{r.latency_ms:.0f} ms" if r.latency_ms is not None else "-"
                result = "ok" if r.ok else f"FAIL {r.error or ''}".rstrip()
                lines.append(f"{_fmt_ts(r.ts)} {result} status={r.status_code} {latency}")
            out.append("\n".join(lines))
        return "\n\n".join(out)

    def _drives(self, incident: Incident, subjects: list[tuple[str, str, Any]]) -> str:
        """For an incident about a drive, a disk, a RAID or a file system, or about the
        kernel's "I/O error"."""
        about = {key.split(":", 1)[0] for key, _, _ in subjects}
        marker = incident.cause_marker or ""
        about_drives = bool(about & {"drive", "disk", "storage"})
        if self.drives is None or not (about_drives or marker.startswith(("disk-", "drive-"))):
            return ""
        return "\n".join(self.drives())

    async def _trend(
        self,
        began: datetime,
        now: datetime,
        subjects: list[tuple[str, str, Any]],
        signals: list[SignalRecord],
    ) -> str:
        """How the values of the computer went before the problem, in words."""
        if self.history is None:
            return ""
        about = [f"disk:{s}" for k, s, _ in subjects if k.startswith("disk:")]
        said = [s.message for s in signals]
        for signal in signals:
            if signal.source == "heat":
                said.append(str(signal.details.get("more", "")))
                if signal.message.startswith("processor"):  # it names no sensor
                    about.append(PROCESSOR_SENSORS)
            if signal.source == "drive":
                said.append(f"drive/{signal.subject}")
            if signal.source == "gpu":
                about.append("gpu:")  # the values of every card
            if signal.source in NETWORK_SOURCES:
                about.append("net:")
        history = self.history

        def words_of() -> str:
            memory = history.memory_of(began, signals)
            return history.trend(began, now, about, said, memory)

        return await asyncio.to_thread(words_of)

    async def _resources(self, signals: list[SignalRecord], own: set[str]) -> str:
        """The totals, then who uses them. What the incident is about comes early: what is
        trimmed for a small model goes from the end."""
        vitals = await self.vitals.read()
        out = [format_vitals(vitals)]
        out += self.upkeep() if self.upkeep else []
        out += self.power() if self.power else []
        out += self.machines() if self.machines else []
        for name, part in (
            ("disks", functools.partial(self._full_disks, signals)),
            ("usage", functools.partial(self._usage, signals, own)),
            ("graphics card", functools.partial(self._graphics, bool(vitals.gpus))),
        ):
            try:
                out += await part()
            except Exception as exc:  # the totals are worth more than one list
                log.warning("evidence about %s failed: %s", name, type(exc).__name__)
                out.append(f"(could not collect {name}: {type(exc).__name__})")
        return "\n".join(out)

    async def _full_disks(self, signals: list[SignalRecord]) -> list[str]:
        walker = self.disks
        if walker is None:
            return []
        full = dict.fromkeys(
            s.subject
            for s in signals
            # A disk that hangs has no percent: there is nothing to walk.
            if s.source == "disk" and s.status == SignalStatus.FAILING and "percent" in s.details
        )
        out: list[str] = []
        # Two watched folders on one disk are told once.
        paths = {walker.root_of(p): p for p in full if p in walker.paths}
        try:
            async with asyncio.timeout(DISKS_S):
                for path in paths.values():
                    found, said = await asyncio.gather(
                        walker.describe(path), walker.engine_lines(path)
                    )
                    out += [f"what takes the space on {path}:", *found[:DISK_LINES], *said]
        except TimeoutError:
            out.append(TOO_SLOW)
        return out

    async def _usage(self, signals: list[SignalRecord], own: set[str]) -> list[str]:
        if self.usage is None:
            return []
        usage = await self.usage.read()
        if not usage.entries:
            return [f"which service uses what is not known. {usage.reason}"]
        if self.containers is not None and self.containers.available and own:
            # A container that a unit runs is in the group of that unit.
            with contextlib.suppress(httpx.HTTPError, ValueError, TimeoutError):
                found = await asyncio.wait_for(self.containers.ps(), 3)
                own = own | {c.unit for c in found if c.name in own and c.unit}
        return [
            *self._memory_lines(usage, own),
            *await self._kill_table(signals),
            *self._other_lines(usage),
        ]

    @staticmethod
    def _memory_lines(usage: Usage, own: set[str]) -> list[str]:
        top = usage.top("memory", MOST_MEMORY)
        out = [MEMORY_HEADING, *(f"  {memory_line(e)}" for e in top)]
        rest: list[Entry] = [e for e in usage.entries if e.subject in own and e not in top]
        if rest:
            out.append("of this incident:")
            out += [f"  {memory_line(e)}" for e in rest[:5]]
        return out

    @staticmethod
    def _other_lines(usage: Usage) -> list[str]:
        out: list[str] = []
        lists = [("cpu", "most processor time (over 1 second):", MOST_CPU)]
        if any((e.swap or 0) > SWAP_WORTH for e in usage.entries):
            lists.append(("swap", "most swap:", MOST_OTHER))
        if any((e.read_bps or 0) + (e.write_bps or 0) > TRAFFIC_WORTH for e in usage.entries):
            lists.append(("io", "most disk traffic (over 1 second):", MOST_OTHER))
        for by, head, limit in lists:
            if top := usage.top(by, limit):
                out += [head, *(f"  {value_line(e, by, usage.processors)}" for e in top)]
        return out

    async def _graphics(self, answers: bool) -> list[str]:
        if self.gpu is None or not answers or not (lines := await self.gpu()):
            return []
        return ["memory of the graphics card:", *(f"  {line}" for line in lines)]

    async def _kill_table(self, signals: list[SignalRecord]) -> list[str]:
        """The kernel's table of processes before its newest kill, added up by program."""
        # Only kills by the kernel have the time of their line.
        kills = [s for s in signals if s.source == "oom" and "killed_at" in s.details]
        if not kills or not self.journal.available:
            return []
        try:
            when = datetime.fromisoformat(str(kills[-1].details["killed_at"]))
        except (KeyError, ValueError):
            return []
        window = (when - timedelta(minutes=1), when + timedelta(seconds=5))
        try:
            tables = await self._tables(TABLE_GREP, window)
            if tables and tables[-1].cut:  # too many processes for one read
                header = await self.journal.entries(
                    grep=TABLE_HEADER_GREP,
                    matches=("_TRANSPORT=kernel",),
                    lines=1,
                    since=window[0],
                    until=window[1],
                )
                tables = await self._tables(
                    TABLE_GREP, window, header[-1]["message"] if header else ""
                )
        except JournalError:
            return ["(the kernel's list of processes could not be read)"]
        if not tables:
            return []
        mine = [t for t in tables if t.killed == kills[-1].subject]
        table = (mine or tables)[-1]
        cut = ", only a part of it was read" if table.cut else ""
        page = os.sysconf("SC_PAGE_SIZE")
        return [
            f"programs when the kernel killed (memory they held, shared memory counted each "
            f"time{cut}):",
            *(f"  {line}" for line in describe_table(table, page)),
        ]

    async def _tables(
        self, grep: str, window: tuple[datetime, datetime], header: str = ""
    ) -> list[Table]:
        entries = await self.journal.entries(
            grep=grep,
            matches=("_TRANSPORT=kernel",),
            lines=5000,
            since=window[0],
            until=window[1],
        )
        return parse_tables([e["message"] for e in entries], header)

    async def _recent_changes(self, now: datetime) -> str:
        since = now - timedelta(hours=24)
        found = await recent_changes(
            since, self.nix_profiles, journal=self.journal, images=self.store.system_image_changes()
        )
        return found.text(24, CHANGE_LINES)

    async def _containers(self, names: list[str], start: datetime, now: datetime, web: _Web) -> str:
        client = self.containers
        if client is None or not client.available:
            return ""

        def about_site(lines: list[str]) -> list[str]:
            return self._proxy_lines(lines, web)

        def about_certificate(lines: list[str]) -> list[str]:
            return websites.certificate_lines(lines, web.certificates)

        out: list[str] = []
        for name in names[:3]:
            try:
                out.append(await self._maybe(web, name in web.containers, self._container(name)))
            except (httpx.HTTPError, ValueError) as exc:  # one that was removed, say
                out.append(f"## {name}\n(could not be read: {type(exc).__name__})")
            except TimeoutError:
                out.append(f"## {name}\n{TOO_SLOW}")
        week = now - timedelta(days=7)
        extra: list[tuple[str, str, datetime, Callable[[list[str]], list[str]]]] = [
            *((n, _PROXY, start - PROXY_BEFORE, about_site) for n in web.proxy_containers),
            *((n, _RENEWER, week, about_certificate) for n in web.renewing),
        ]
        for name, head, since, pick in extra:
            read = functools.partial(client.logs, name, LOG_READ, since=since)
            try:
                lines = pick(await web.budget.run(read))
                if lines:
                    state = await web.budget.run(functools.partial(client.inspect, name))
                    ended = await web.budget.run(functools.partial(client.ended, name, state))
                    lines = [describe_container(state, ended), "", *lines]
            except (httpx.HTTPError, ValueError) as exc:
                lines = [f"(could not be read: {type(exc).__name__})"]
            except TimeoutError:
                lines = [TOO_SLOW]
            if lines:
                out.append("\n".join([f"## {name} {head}", *lines]))
        return "\n\n".join(out)

    def _container(self, name: str) -> Callable[[], Awaitable[str]]:
        async def read() -> str:
            client = self.containers
            assert client is not None
            details = await client.inspect(name)
            info = describe_container(details, await client.ended(name, details))
            logs = newest(await client.logs(name, CONTAINER_LOG_LINES * 3), CONTAINER_LOG_LINES)
            return f"## {name}\n{info}\n\n" + "\n".join(logs)

        return read

    def _own_checks(self, subjects: list[tuple[str, str, Any]]) -> str:
        """What each of your own checks says: its last message or value, its age and its limit."""
        notes = self.checks() if self.checks is not None else None
        if notes is None:
            return ""
        blocks = []
        for key, subject, _ in subjects:
            if key.startswith("check:") and (note := notes.evidence_for(subject)):
                blocks.append(f"## {subject}\n{note}")
        return "\n\n".join(blocks)

    def _jobs(self, subjects: list[tuple[str, str, Any]], now: datetime) -> str:
        """For each job in the incident: its numbers, its last runs and the output."""
        names = [s for k, s, _ in subjects if k.startswith(f"{JOB_SOURCE}:")]
        if not names or self.jobs is None:
            return ""
        blocks = []
        for view in self.jobs.view(now):
            if view.name not in names:
                continue
            row = self.store.job(view.name)
            lines = [
                f"## {view.name}: {view.state}",
                "judged by the newest file in a watched folder, not by reports"
                if view.by == "files"
                else "",
                f"expected every {view.every_s} s, grace {view.grace_s} s"
                if view.every_s
                else "no expected interval: only failures are noticed",
                f"longest run allowed: {view.max_runtime_s} s" if view.max_runtime_s else "",
                f"last good run: {_fmt_ts(view.last_success) or 'none'}",
                f"last failed run: {_fmt_ts(view.last_failure) or 'none'}"
                + (f", exit code {view.last_exit}" if view.last_exit is not None else ""),
                "last runs (start, result, seconds, exit code):",
                *(
                    f"{_fmt_ts(r.started_at)} {r.result} {r.duration_s} {r.exit_code}"
                    for r in view.runs[-10:]
                ),
            ]
            failed = row.failure_output if row else ""
            latest = row.last_output if row else ""
            if latest and latest != failed:
                lines += ["output of the last run:", latest]
            if failed:  # last: the end of the text is what stays when there is no room
                lines += ["output of the last failed run:", failed]
            blocks.append("\n".join(line for line in lines if line))
        return "\n\n".join(blocks)

    def _same_time(self, incident: Incident) -> str:
        """The other problems that began shortly before or after, so that a model that is
        asked about this one alone can see a connection."""
        others = self.store.opened_between(
            incident.opened_at - SAME_TIME, incident.opened_at + SAME_TIME, incident.id
        )
        shown = others if len(others) <= SAME_TIME_LINES else others[: SAME_TIME_LINES - 1]
        redact = self.redactor()
        lines = [  # redacted, then cut
            f"#{number} {_fmt_ts(opened)} {one_line(redact(title), 120)}"
            for number, opened, title in shown
        ]
        if len(others) > len(shown):
            lines.append(f"and {len(others) - len(shown)} more")
        return "\n".join(lines)

    def _history(self, incident: Incident) -> str:
        past = self.store.recent_by_fingerprint(incident.fingerprint, incident.id, HISTORY)
        lines = []
        for p in past:
            end = p.resolved_at or p.recovered_at
            lines.append(
                f"#{p.id} {_fmt_ts(p.opened_at)} -> {p.state} at {_fmt_ts(end)}: {p.title}"
            )
        return "\n".join(lines)


# -- what a model gets of it ----------------------------------------------------------------

# Who comes first when there is not room for all: (parts, share of the room).
_SHARES: tuple[tuple[tuple[str, ...], float], ...] = (
    (("signals", "storage", "unit_state"), 0.15),
    (("job", "previous_boot", "account_log", "unit_logs"), 0.40),
    (("containers",), 0.15),
    (("host_errors",), 0.15),
    (
        (
            "nixos_config",
            "dependencies",
            "probe_history",
            "recent_changes",
            "resources",
            "network",
            "history",
            "same_time",
        ),
        0.15,
    ),
)
# An incident about memory, swap, pressure or a disk: who uses them is worth more than the
# log of the computer.
_SHARES_RESOURCES: tuple[tuple[tuple[str, ...], float], ...] = (
    (("signals", "storage", "unit_state", "job", "drives", "previous_boot"), 0.15),
    (("resources",), 0.35),
    (("unit_logs",), 0.25),
    (("containers",), 0.10),
    (("host_errors",), 0.05),
    (
        (
            "nixos_config",
            "dependencies",
            "probe_history",
            "recent_changes",
            "network",
            "history",
            "same_time",
        ),
        0.10,
    ),
)
_ABOUT_RESOURCES = re.compile(r"(?m)^\d{4}-\S+ (?:memory|oom|disk|pressure):")
_LOG_PARTS = ("previous_boot", "account_log", "unit_logs", "host_errors", "containers")
_NEWEST_LAST = ("signals", "job", "recent_changes")  # trimmed from the start, not from the end
_MIN_PART = 80  # less room than this says nothing
_MARK_ROOM = 24  # for "[123456 lines left out]" and its line break
_REPEATED = re.compile(r"  \[repeated (\d+)x\]$")
_STAMP = re.compile(r"^\d{4}-\d\d-\d\dT(\d\d:\d\d:\d\d)\S*\s+")
_ERROR = re.compile(
    r"error|\bfail|fatal|panic|critical|denied|refused|not found|no such|not known|unable"
    r"|cannot|can't|timed? ?out|\boom|killed|exception|traceback|segfault|unreachable|\bwarn",
    re.IGNORECASE,
)
# What systemd writes when a unit came up.
_GOOD_START = re.compile(r"\ssystemd(?:\[1\])?: (?:Started|Finished) ")
# Lines of our own, which no quote may rest on.
LEFT_OUT_MARK = re.compile(r"(?m)^\[\d+ lines? left out\]$")

# Is it the same line again? Only what never matters may differ. Everything else (short
# numbers, paths, addresses, names) makes two lines: "status 200" is not "status 503".
_NEVER_MATTERS = (
    (
        re.compile(r"\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?)?(?:Z|[+-]\d\d:?\d\d)?"),
        "<t>",
    ),
    (re.compile(r"\b\d\d:\d\d:\d\d(?:[.,]\d+)?\b"), "<t>"),
    (re.compile(r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<address>"),
    (re.compile(r"(?<=[A-Za-z_])\[\d+\]"), "[pid]"),
    # A client's port behind an IP address: Linux takes them from 32768 up.
    (
        re.compile(
            r"(\b(?:\d{1,3}\.){3}\d{1,3}|\]):"
            r"(?:3276[89]|327[7-9]\d|32[89]\d\d|3[3-9]\d{3}|[45]\d{4}|6[0-4]\d{3})\b"
        ),
        r"\1:<port>",
    ),
    (
        re.compile(
            r"(?<![\w.])(?:\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h))+(?![\w.]*\d)\b"
            r"|(?<![\w.])\d+(?:\.\d+)? (?:ms|seconds?|secs?|minutes?|hours?)\b"
        ),
        "<duration>",
    ),
    (re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{8,}\b"), "<hex>"),
    (re.compile(r"\d{6,}"), "<number>"),
)


@dataclass(frozen=True)
class Fitted:
    parts: dict[str, str]
    left_out: bool  # something is missing, not only folded or cut in the middle of a line


@dataclass
class _Entry:
    """One log entry (with its further lines), after folding."""

    text: str  # of its newest appearance, which is also its place
    count: int
    since: str = ""  # the time of its first appearance, when it came more than once
    rough: str = ""  # what kind of line it is, numbers and names of files aside

    def shown(self) -> str:
        if self.count == 1:
            return self.text
        when = f", first at {self.since}" if self.since else ""
        return f"{self.text}  [repeated {self.count}x{when}]"


def _parts_of(line: str) -> tuple[str, str]:
    """(who wrote it, what it says) without the time."""
    found = _JOURNAL_PREFIX.match(line)
    if found:
        return found["ident"] + ": ", line[found.end() :]
    return "", _STAMP.sub("", line)


def _same_line(entry: str) -> str:
    out = []
    for line in entry.split("\n"):
        ident, rest = _parts_of(line)
        for pattern, placeholder in _NEVER_MATTERS:
            rest = pattern.sub(placeholder, rest)
        out.append(ident + rest)
    return "\n".join(out)


def _fold(lines: list[str]) -> tuple[list[_Entry], int | None, int | None]:
    """(entries in the order of time, the one with the newest error, the one with the first
    error after the last good start when such a start is there)."""
    found: dict[str, _Entry] = {}
    keys: list[str] = []  # of every entry, as they came
    errors: list[bool] = []
    good_start: int | None = None
    for i, raw in enumerate(group_lines(lines)):
        count = 1
        if repeated := _REPEATED.search(raw):
            count, raw = int(repeated[1]), raw[: repeated.start()]
        text = cut_lines(raw)
        key = _same_line(text)
        known = found.pop(key, None)  # it moves to the end
        if known is None:
            ident, rest = _parts_of(text.split("\n", 1)[0])
            found[key] = _Entry(text, count, rough=ident + pattern_of(rest))
        else:
            stamp = _STAMP.match(known.text)
            known.since = known.since or (stamp[1] if stamp else "")
            known.text, known.count = text, known.count + count
            found[key] = known
        keys.append(key)
        errors.append(_ERROR.search(text) is not None)
        if _GOOD_START.search(text):
            good_start = i
    entries = list(found.values())
    at = {key: n for n, key in enumerate(found)}
    newest_error = next((at[keys[i]] for i in reversed(range(len(keys))) if errors[i]), None)
    first_error = None
    if good_start is not None:
        after = range(good_start + 1, len(keys))
        first_error = next((at[keys[i]] for i in after if errors[i]), None)
    return entries, newest_error, first_error


def _one_of_each_kind(entries: list[_Entry]) -> list[int]:
    """The newest entry of every kind of line: errors and warnings first, rare before
    common. A kind is rare when few lines are of it and few lines share its words (names
    that are words, not numbers, give many kinds that say the same)."""
    lines_of: Counter[str] = Counter()
    words: Counter[str] = Counter()
    newest_of: dict[str, int] = {}
    for n, entry in enumerate(entries):
        lines_of[entry.rough] += entry.count
        newest_of[entry.rough] = n
        for word in set(entry.rough.split()):
            words[word] += entry.count

    def rank(n: int) -> tuple[bool, int, int, int]:
        kind = entries[n].rough
        counts = sorted(words[w] for w in set(kind.split()))
        usual = counts[len(counts) // 2] if counts else 0
        # Among equals, from both ends: a cause comes early, what it led to comes late.
        return (
            _ERROR.search(entries[n].text) is None,
            lines_of[kind],
            usual,
            min(n, len(entries) - 1 - n),
        )

    return sorted(newest_of.values(), key=rank)


def _render(entries: list[_Entry], chosen: dict[int, str]) -> list[str]:
    out: list[str] = []
    missing = 0
    for n, entry in enumerate(entries):
        if n not in chosen:
            missing += entry.count
            continue
        if missing:
            out.append(_left_out(missing))
            missing = 0
        out.append(chosen[n])
    if missing:
        out.append(_left_out(missing))
    return out


def _left_out(lines: int) -> str:
    return f"[{lines} line{'' if lines == 1 else 's'} left out]"


@dataclass
class _Section:
    """A piece of one part: a heading that stays, and lines of which some can go."""

    head: str
    body: list[str]
    log: tuple[list[_Entry], int | None, int | None] | None = None
    newest_last: bool = False

    def full(self) -> str:
        body = [e.shown() for e in self.log[0]] if self.log else self.body
        return "\n".join([*([self.head] if self.head else []), *body])

    def trimmed(self, room: int) -> str:
        """At most `room` characters; all of it when that is enough."""
        # `_share()` gives a short section exactly what it needs. The counts below add a line
        # break for every line, also for the last one, and would leave out lines that fit.
        full = self.full()
        if len(full) <= room:
            return full
        most = max(0, room)
        head = self.head[: most // 2]
        room -= len(head) + 1 if head else 0
        body = self._trim_log(room) if self.log else self._trim_lines(room)
        return "\n".join([*([head] if head else []), *body])[:most]

    def _trim_log(self, room: int) -> list[str]:
        assert self.log is not None
        entries, newest_error, first_error = self.log
        if sum(len(e.shown()) + 1 for e in entries) <= room:
            return [e.shown() for e in entries]
        must = [n for n in (first_error, newest_error) if n is not None]
        kinds = _one_of_each_kind(entries)
        # The rarest error before the newest one: in a very small room it is the better clue,
        # since a loop of failures is what follows the cause.
        other = [n for n in kinds if n != first_error][:1]
        rank = [*must[:-1], *other, *must[-1:], *kinds, *reversed(range(len(entries)))]
        chosen: dict[int, str] = {}
        used = _MARK_ROOM  # the mark at the end
        wanted = dict.fromkeys(must)
        for n in rank:
            if n in chosen:
                continue
            text = entries[n].shown()
            free = room - used - _MARK_ROOM
            if len(text) > free:
                if n not in wanted or free < _MIN_PART:
                    if free < _MIN_PART:
                        break
                    continue
                # A line that must be there, in a very small room: its start and its end.
                tail = min(LINE_TAIL, free // 3)
                text = f"{text[: free - tail - 1]}…{text[-tail:]}"
            chosen[n] = text
            used += len(text) + 1 + _MARK_ROOM
        return _render(entries, chosen)

    def _trim_lines(self, room: int) -> list[str]:
        if sum(len(line) + 1 for line in self.body) <= room:
            return self.body
        kept: list[str] = []
        room -= _MARK_ROOM
        for line in reversed(self.body) if self.newest_last else self.body:
            if len(line) + 1 > room:
                break
            room -= len(line) + 1
            kept.append(line)
        mark = _left_out(len(self.body) - len(kept))
        return [mark, *reversed(kept)] if self.newest_last else [*kept, mark]


def _sections(name: str, content: str) -> list[_Section]:
    if name not in _LOG_PARTS:
        lines = content.split("\n")
        # What the incident is stays, however many signals follow.
        keep = {"signals": 3, "job": 6}.get(name, 0)
        return [_Section("\n".join(lines[:keep]), lines[keep:], newest_last=name in _NEWEST_LAST)]
    out = []
    for block in re.split(r"\n\n(?=## )", content):
        head: list[str] = []
        lines = block.split("\n")
        if block.startswith("## "):
            # A container has its state above its log, up to an empty line.
            end = lines.index("") + 1 if name == "containers" and "" in lines else 1
            head, lines = lines[:end], lines[end:]
        # A mark of the collector ("[12 older lines omitted]") stays with the heading.
        while lines and lines[0].startswith("["):
            head.append(lines.pop(0))
        entries, newest_error, first_error = _fold([ln for ln in lines if ln])
        # Only the log of the failed unit says for sure when it last started well.
        start = first_error if name == "unit_logs" else None
        out.append(_Section("\n".join(head), [], log=(entries, newest_error, start)))
    return out


def _share(needs: list[int], room: int) -> list[int]:
    """`room` divided so that who needs less than an equal share leaves the rest to others."""
    given = [0] * len(needs)
    left = len(needs)
    for i in sorted(range(len(needs)), key=needs.__getitem__):
        given[i] = min(needs[i], max(0, room) // left)
        room -= given[i]
        left -= 1
    return given


def _wrapper(name: str) -> int:
    return len(f'<evidence part="{name}">\n\n</evidence>\n\n')


def fit(parts: dict[str, str], limit: int) -> Fitted:
    """The parts so that `bundle_text()` of them has at most `limit` characters. Lines that
    are the same but for times and ids are folded, whether there is room or not; nothing
    else is folded or left out when everything fits."""
    sections = {
        name: [] if name in WRITTEN else _sections(name, content) for name, content in parts.items()
    }
    full = {
        name: "\n\n".join(s.full() for s in sections[name]) if sections[name] else content
        for name, content in parts.items()
    }
    if len(bundle_text(full)) <= limit:
        return Fitted(full, False)

    given: dict[str, int] = {}
    room = limit
    shares = _SHARES_RESOURCES if _ABOUT_RESOURCES.search(full.get("signals", "")) else _SHARES
    for name, part_of in WRITTEN.items():
        if text := full.get(name):
            given[name] = max(0, min(len(text), room // part_of - _wrapper(name)))
            room -= given[name] + _wrapper(name)
    listed = [n for names, _ in shares for n in names]
    groups = [*shares, (tuple(n for n in full if n not in listed and n not in WRITTEN), 0.0)]
    present = [n for names, _ in groups for n in names if n in full]
    room -= sum(map(_wrapper, present))
    text_room = max(0, room)
    carry = 0
    for names, share in groups:
        here = [n for n in names if n in full]
        available = int(share * text_room) + carry
        got = _share([len(full[n]) for n in here], available)
        given.update(zip(here, got, strict=True))
        carry = available - sum(got)
    for name in present:  # what the last ones did not need
        more = min(len(full[name]) - given[name], carry)
        given[name] += more
        carry -= more

    shown: dict[str, str] = {}
    for name, content in full.items():
        most = given.get(name, 0)
        if len(content) <= most:
            shown[name] = content
        elif most < _MIN_PART:
            continue
        elif name in WRITTEN:
            shown[name] = content[:most]
        else:
            several = sections[name]
            got = _share([len(s.full()) for s in several], most - 2 * (len(several) - 1))
            shown[name] = "\n\n".join(s.trimmed(n) for s, n in zip(several, got, strict=True))
    # Never over: the wrapper of a dropped part is room that was not used, nothing more.
    while shown and len(bundle_text(shown)) > limit:
        shown.popitem()
    return Fitted(shown, shown != full)


def bundle_text(parts: dict[str, Any]) -> str:
    """The bundle as one prompt section; each part is fenced and labelled as data."""
    out = []
    for name, content in parts.items():
        # A log line must not be able to close the data block and speak as the prompt.
        safe = re.sub(r"</?\s*evidence", "‹evidence", str(content), flags=re.I)
        out.append(f'<evidence part="{name}">\n{safe}\n</evidence>')
    return "\n\n".join(out)
