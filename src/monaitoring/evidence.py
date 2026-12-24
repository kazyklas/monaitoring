"""Evidence collection: a fixed, redacted bundle per incident, gathered before any AI runs.

The bundle is stored with the incident and shown in the dashboard exactly as the model saw
it. Every part has a size limit; repeated lines are folded first so a noisy loop cannot push
the first real error out of the window.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from .config import Config
from .containers import ContainerClient, describe_container
from .host import (
    NIX_PROFILES,
    Journal,
    JournalError,
    Vitals,
    VitalsReader,
    default_routes,
    recent_changes,
)
from .logsources import journal_matches
from .models import Incident
from .redact import Redactor, RedactorCache
from .settle import describe as describe_host_event
from .store import Store

if TYPE_CHECKING:
    from .nixos_repo import NixosRepo

log = logging.getLogger(__name__)

SITE_NOTES_BYTES = 4 * 1024
UNIT_LOG_LINES = 300
HOST_ERROR_LINES = 150
CHANGE_LINES = 200
CONTAINER_LOG_LINES = 100
PROBE_ROWS = 60
HISTORY = 5
UNIT_SOURCES = ("systemd", "systemd-restart", "journal")

# Order is the order the model (and the dashboard) sees.
PARTS = (
    "site_notes",
    "nixos_config",
    "signals",
    "unit_state",
    "unit_logs",
    "dependencies",
    "host_errors",
    "probe_history",
    "containers",
    "network",
    "resources",
    "recent_changes",
    "history",
)

# "2026-12-22T11:42:01+0100 host unit[1234]: message" -> "unit: message"
_JOURNAL_PREFIX = re.compile(r"^\S+\s+\S+\s+(?P<ident>[^\s\[:]+)(?:\[\d+\])?:\s?")


class UnitProps(Protocol):
    async def unit_properties(self, unit: str) -> dict[str, object] | None: ...


def fold_repeats(lines: list[str]) -> list[str]:
    """Fold identical lines (ignoring timestamp and PID) into the first one, with a count."""
    order: list[str] = []
    first: dict[str, str] = {}
    counts: dict[str, int] = {}
    for line in lines:
        key = _JOURNAL_PREFIX.sub(lambda m: m.group("ident") + ": ", line, count=1)
        if key not in counts:
            order.append(key)
            first[key] = line
            counts[key] = 0
        counts[key] += 1
    out: list[str] = []
    for key in order:
        n = counts[key]
        out.append(first[key] if n == 1 else f"{first[key]}  [repeated {n}x]")
    return out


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
    for d in v.disks:
        lines.append(f"disk {d.path}: {d.percent}% used of {d.total_bytes / 2**30:.0f} GiB")
    lines += [f"disk {p.path}: {p.reason}" for p in v.disk_problems]
    for g in v.gpus:
        lines.append(
            f"gpu {g.name}: {g.temperature_c} C, {g.memory_used_mb}/{g.memory_total_mb} MiB, "
            f"{g.utilization_percent}% busy"
        )
    return "\n".join(lines)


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
        containers: ContainerClient | None = None,
        nixos: NixosRepo | None = None,
        redactor: Callable[[], Redactor] | None = None,
    ) -> None:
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
            data = path.read_bytes()[:SITE_NOTES_BYTES]
        except OSError as exc:
            log.warning("cannot read site notes %s (%s)", path, type(exc).__name__)
            return ""
        return data.decode(errors="replace")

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
        start = self._began(incident)
        # A log source need not be a unit of the system: systemd is not asked about those.
        logged = [s for s in units if journal_matches(s) is None]

        steps: dict[str, Callable[[], Awaitable[str]]] = {
            "site_notes": self._async(self.site_notes),
            "nixos_config": lambda: self._nixos_config(
                list(dict.fromkeys(units + containers + probes))
            ),
            "signals": self._async(lambda: self._signals(incident)),
            "unit_state": lambda: self._unit_state(logged),
            "unit_logs": lambda: self._unit_logs(units, start, now),
            "dependencies": lambda: self._dependencies(logged),
            "host_errors": lambda: self._host_errors(start, now),
            "probe_history": self._async(lambda: self._probe_history(probes)),
            "containers": lambda: self._containers(containers),
            "network": self._async(lambda: f"{default_route()}\n{resolvers()}"),
            "resources": self._resources,
            "recent_changes": lambda: self._recent_changes(now),
            "history": self._async(lambda: self._history(incident)),
        }
        redact = self.redactor()
        parts: dict[str, str] = {}
        for name in PARTS:
            try:
                text = await steps[name]()
            except Exception as exc:
                log.warning("evidence %s failed: %s", name, type(exc).__name__)
                text = f"(could not collect: {type(exc).__name__})"
            if text:
                parts[name] = redact(text)
        return parts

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

    async def _unit_state(self, units: list[str]) -> str:
        if not units or self.units is None:
            return ""
        out: list[str] = []
        for unit in units[:5]:
            props = await self.units.unit_properties(unit)
            if props is None:
                out.append(f"## {unit}\n(unavailable)")
                continue
            lines = [f"## {unit}"]
            for key, value in props.items():
                if key in {"Requires", "Wants", "After", "BindsTo", "RequiredBy", "WantedBy"}:
                    continue
                shown = _usec(value) if key.endswith("Timestamp") else value
                lines.append(f"{key}={shown}")
            out.append("\n".join(lines))
        return "\n\n".join(out)

    async def _dependencies(self, units: list[str]) -> str:
        if not units or self.units is None:
            return ""
        out: list[str] = []
        for unit in units[:3]:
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
            out.append("\n".join(lines))
        return "\n\n".join(out)

    async def _unit_logs(self, units: list[str], start: datetime, now: datetime) -> str:
        if not units or not self.journal.available:
            return ""
        out: list[str] = []
        for unit in units[:3]:
            matches = journal_matches(unit)
            query: dict[str, Any] = {"unit": unit} if matches is None else {"matches": matches}
            try:
                lines = await self.journal.read(
                    since=start - timedelta(minutes=30), until=now, lines=2000, **query
                )
            except (JournalError, ValueError):  # ValueError: a name journalctl cannot take
                out.append(f"## {unit}\n(the system log could not be read)")
                continue
            out.append(f"## {unit}\n" + "\n".join(newest(lines, UNIT_LOG_LINES)))
        return "\n\n".join(out)

    async def _host_errors(self, start: datetime, now: datetime) -> str:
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
        return "\n".join(newest(lines, HOST_ERROR_LINES))

    def _probe_history(self, probes: list[str]) -> str:
        out: list[str] = []
        for name in probes[:5]:
            rows = self.store.probe_history(name, PROBE_ROWS)
            lines = [f"## {name} (newest first)"]
            for r in rows:
                latency = f"{r.latency_ms:.0f} ms" if r.latency_ms is not None else "-"
                result = "ok" if r.ok else f"FAIL {r.error or ''}".rstrip()
                lines.append(f"{_fmt_ts(r.ts)} {result} status={r.status_code} {latency}")
            out.append("\n".join(lines))
        return "\n\n".join(out)

    async def _resources(self) -> str:
        return format_vitals(await self.vitals.read())

    async def _recent_changes(self, now: datetime) -> str:
        found = await recent_changes(now - timedelta(hours=24), self.nix_profiles)
        return found.text(24, CHANGE_LINES)

    async def _containers(self, names: list[str]) -> str:
        client = self.containers
        if not names or client is None or not client.available:
            return ""
        out: list[str] = []
        for name in names[:3]:
            info = describe_container(await client.inspect(name))
            logs = newest(await client.logs(name, CONTAINER_LOG_LINES * 3), CONTAINER_LOG_LINES)
            out.append(f"## {name}\n{info}\n\n" + "\n".join(logs))
        return "\n\n".join(out)

    def _history(self, incident: Incident) -> str:
        past = self.store.recent_by_fingerprint(incident.fingerprint, incident.id, HISTORY)
        lines = []
        for p in past:
            end = p.resolved_at or p.recovered_at
            lines.append(
                f"#{p.id} {_fmt_ts(p.opened_at)} -> {p.state} at {_fmt_ts(end)}: {p.title}"
            )
        return "\n".join(lines)


def bundle_text(parts: dict[str, Any]) -> str:
    """The bundle as one prompt section; each part is fenced and labelled as data."""
    out = []
    for name, content in parts.items():
        # A log line must not be able to close the data block and speak as the prompt.
        safe = re.sub(r"</?\s*evidence", "‹evidence", str(content), flags=re.I)
        out.append(f'<evidence part="{name}">\n{safe}\n</evidence>')
    return "\n\n".join(out)
