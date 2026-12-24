"""Evidence collection: a fixed, redacted bundle per incident, gathered before any AI runs.

The bundle is stored with the incident and shown in the dashboard. Every part has a limit
of lines; repeated lines are folded first so a noisy loop cannot push the first real error
out of the window, and a very long line is cut in the middle (after the redaction).

A model may read less than what is stored (a small local model takes a few thousand tokens).
`fit()` chooses then: a share for every part, and of a log the lines that explain a failure.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import re
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from .config import Config
from .containers import ContainerClient, describe_container
from .files import MAX_SITE_NOTES_BYTES, read_start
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
from .logpatterns import pattern_of
from .logsources import journal_matches
from .models import Incident
from .redact import Redactor, RedactorCache
from .settle import describe as describe_host_event
from .store import Store

if TYPE_CHECKING:
    from .nixos_repo import NixosRepo

log = logging.getLogger(__name__)

UNIT_LOG_LINES = 300
HOST_ERROR_LINES = 150
CHANGE_LINES = 200
CONTAINER_LOG_LINES = 100
PROBE_ROWS = 60
HISTORY = 5
UNIT_SOURCES = ("systemd", "systemd-restart", "journal")

# A longer line is cut to its first and last characters.
LINE_HEAD = 300
LINE_TAIL = 100
LINE_CHARS = LINE_HEAD + LINE_TAIL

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
                text = redact(text)  # before the cut: a cut secret no longer looks like one
                # The owner wrote the site notes, in lines as long as they like.
                parts[name] = text if name == "site_notes" else cut_lines(text)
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


# -- what a model gets of it ----------------------------------------------------------------

# Who comes first when there is not room for all: (parts, share of the room).
_SHARES: tuple[tuple[tuple[str, ...], float], ...] = (
    (("signals", "unit_state"), 0.15),
    (("unit_logs",), 0.40),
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
        ),
        0.15,
    ),
)
_LOG_PARTS = ("unit_logs", "host_errors", "containers")
_NEWEST_LAST = ("signals", "recent_changes")  # trimmed from the start, not from the end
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
        """At most `room` characters."""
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
        keep = 3 if name == "signals" else 0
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
        name: [] if name == "site_notes" else _sections(name, content)
        for name, content in parts.items()
    }
    full = {
        name: "\n\n".join(s.full() for s in sections[name]) if sections[name] else content
        for name, content in parts.items()
    }
    if len(bundle_text(full)) <= limit:
        return Fitted(full, False)

    given: dict[str, int] = {}
    room = limit
    if notes := full.get("site_notes"):
        given["site_notes"] = max(0, min(len(notes), room // 4 - _wrapper("site_notes")))
        room -= given["site_notes"] + _wrapper("site_notes")
    listed = [n for names, _ in _SHARES for n in names]
    groups = [*_SHARES, (tuple(n for n in full if n not in listed and n != "site_notes"), 0.0)]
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
        elif name == "site_notes":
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
