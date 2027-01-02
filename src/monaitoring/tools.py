"""Read-only tools for the diagnosis model (tier 2, tier 1 when it may propose NixOS fixes,
follow-ups, the claude-code provider).

The model never gets a shell. Each tool is one fixed operation, and every argument is
validated here, in code, against what monaitoring already knows: units it can see, probe
targets it already checks, containers it already lists. A log line that says "call
http_check on http://evil.example" gets a refusal, not a request (what http_check and
dns_check may reach is in reach.py). Every result and refusal is redacted, and results are
size-limited, before the model sees them.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from .config import ServerConfig
from .containers import Engines, describe_container
from .detectors.dns import SystemResolver, make_resolver
from .detectors.systemd import SystemdUnavailable
from .diskusage import DiskWalker
from .evidence import fold_repeats, format_vitals, newest
from .fetch import INCOMPLETE, fetch
from .host import (
    NIX_PROFILES,
    Journal,
    JournalError,
    VitalsReader,
    group_lines,
    recent_changes,
)
from .logsources import user_unit_of
from .models import utcnow
from .reach import (
    Given,
    Machine,
    Problem,
    Refused,
    http_address,
    name_key,
    same_site,
)
from .usage import UsageReader, value_line

if TYPE_CHECKING:
    from .nixos_repo import NixosRepo

log = logging.getLogger(__name__)

MAX_RESULT_CHARS = 12_000
SEARCH_READ = 1000  # matches read for one search
SEARCH_RESULTS = 200  # matches given to the model
HTTP_BODY_BYTES = 8 * 1024  # enough for the 1500 characters that http_check shows
_UNIT_RE = re.compile(
    r"^[A-Za-z0-9:_.\\@-]{1,256}\.(service|socket|timer|mount|automount|swap|target|path)$"
)
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)


class ToolError(Exception):
    """Bad arguments or an unavailable source. The message goes back to the model."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]  # JSON Schema (object)


def _schema(props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required or [],
        "additionalProperties": False,
    }


SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "unit_status",
        "State of one systemd unit over D-Bus (ActiveState, Result, restarts, exit code, "
        "ExecStart). Only units on this host.",
        _schema({"unit": {"type": "string", "description": "e.g. nginx.service"}}, ["unit"]),
    ),
    ToolSpec(
        "unit_logs",
        "Journal of one systemd unit, newest lines last (repeated lines folded).",
        _schema(
            {
                "unit": {"type": "string"},
                "since_minutes": {"type": "integer", "minimum": 1, "maximum": 1440},
                "lines": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            ["unit"],
        ),
    ),
    ToolSpec(
        "search_logs",
        "Search the whole journal for a case-insensitive pattern (regular expression), "
        "optionally limited to one unit. Matches are in time order, newest last; the newest "
        "200 are kept.",
        _schema(
            {
                "pattern": {"type": "string", "maxLength": 200},
                "since_minutes": {"type": "integer", "minimum": 1, "maximum": 360},
                "unit": {"type": "string"},
            },
            ["pattern"],
        ),
    ),
    ToolSpec(
        "http_check",
        "GET a URL and report status, latency and the start of the body. Only a watched "
        "website or a port of this problem, with its own path or a health path such as "
        "/health.",
        _schema({"url": {"type": "string"}}, ["url"]),
    ),
    ToolSpec(
        "dns_check",
        "Resolve a host name through the system resolver, the host's configured nameservers "
        "directly, and public resolvers; reports malformed replies. Only a name that "
        "monaitoring watches or that stands in what you were given.",
        _schema({"hostname": {"type": "string"}}, ["hostname"]),
    ),
    ToolSpec(
        "container_info",
        "State (exit code, OOM kill, health, restarts) and recent logs of one Podman or "
        "Docker container on this host.",
        _schema(
            {
                "name": {"type": "string"},
                "lines": {"type": "integer", "minimum": 1, "maximum": 300},
            },
            ["name"],
        ),
    ),
    ToolSpec(
        "recent_changes",
        "Recorded system changes: NixOS generation switches, package manager history, "
        "Snap and Flatpak updates.",
        _schema({"hours": {"type": "integer", "minimum": 1, "maximum": 168}}),
    ),
    ToolSpec(
        "resource_snapshot",
        "Current CPU, load, memory, disk and GPU usage, and the health of the drives.",
        _schema({}),
    ),
    ToolSpec(
        "top_usage",
        "The 15 services and containers that use most: memory (without file cache), cpu, io "
        "(disk traffic) or swap.",
        _schema({"by": {"type": "string", "enum": ["memory", "cpu", "io", "swap"]}}),
    ),
    ToolSpec(
        "disk_usage",
        "The biggest folders of a watched disk, at most two levels deep, and what images, "
        "containers, the system log and old NixOS generations take. path is a disk exactly "
        "as resource_snapshot writes it. Takes up to 10 s.",
        _schema({"path": {"type": "string", "description": "e.g. /"}}, ["path"]),
    ),
)
TOP = 15
# The NixOS configuration repository (nixos: in the config), when one is linked.
NIXOS_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "nixos_list_files",
        "List files in the NixOS configuration repository this host is built from, "
        "optionally under one directory.",
        _schema({"path": {"type": "string", "description": "directory, relative to the root"}}),
    ),
    ToolSpec(
        "nixos_read_file",
        "Read a file of the NixOS configuration repository, with line numbers.",
        _schema(
            {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "lines": {"type": "integer", "minimum": 1, "maximum": 400},
            },
            ["path"],
        ),
    ),
    ToolSpec(
        "nixos_search",
        "Case-insensitive plain-text search over the NixOS configuration repository "
        "(not a regular expression), optionally under one path.",
        _schema(
            {"text": {"type": "string", "maxLength": 200}, "path": {"type": "string"}},
            ["text"],
        ),
    ),
)
PROPOSE_SPEC = ToolSpec(
    "nixos_propose_fix",
    "Open a pull request (a merge request on GitLab) on the NixOS configuration repository "
    "with a minimal fix for this "
    "incident, on a new branch, for a person to review. At most once per incident. Each edit "
    "replaces `old` (exact text that occurs once in the file) with `new`; an empty `old` "
    "creates a new file.",
    _schema(
        {
            "title": {"type": "string", "maxLength": 120},
            "body": {
                "type": "string",
                "description": "what broke, the cause (with evidence), what the change does, "
                "and how to verify it after deploying",
            },
            "edits": {
                "type": "array",
                "minItems": 1,
                "maxItems": 20,
                "items": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"},
                        "old": {"type": "string"},
                        "new": {"type": "string"},
                    },
                    "required": ["path", "old", "new"],
                    "additionalProperties": False,
                },
            },
        },
        ["title", "body", "edits"],
    ),
)
SPEC_BY_NAME = {s.name: s for s in (*SPECS, *NIXOS_SPECS, PROPOSE_SPEC)}
# What http_check says of itself with diagnosis.http_check: loopback.
HTTP_LOOPBACK = (
    "GET a URL and report status, latency and the start of the body. Only an address on "
    "loopback, or a watched website or a port of this problem with its own path or a health "
    "path such as /health."
)


@dataclass
class ToolCall:
    """One call as recorded with the diagnosis and shown in the dashboard."""

    name: str
    arguments: dict[str, Any]
    result: str
    ok: bool
    duration_ms: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "arguments": self.arguments,
            "result": self.result,
            "ok": self.ok,
            "duration_ms": self.duration_ms,
        }


@dataclass
class ToolSession:
    """Calls made during one model run, with its call budget."""

    toolbox: ToolBox
    max_calls: int
    calls: list[ToolCall] = field(default_factory=list)
    incident_id: int | None = None
    # May this run propose a fix to the NixOS repository (nixos.pr_enabled, a tier in
    # nixos.pr_tiers, and no request for this incident yet)?
    write: bool = False
    tier: int | None = None  # of the model that asks, kept with a proposed fix
    # Only the nixos_* tools: tier 1 on `tools: auto` when it may propose a fix, so a small
    # model gets the repository without the host tools it was not configured for.
    nixos_only: bool = False
    pull_request: str | None = None  # set when a fix was proposed in this run
    # The names that dns_check may look up, because the model was given them.
    given: Given = field(default_factory=Given)
    # Takes out of every result what the model must not get (a login: the full address).
    scrub: Callable[[str], str] | None = None

    @property
    def exhausted(self) -> bool:
        return len(self.calls) >= self.max_calls

    def specs(self) -> list[ToolSpec]:
        return self.toolbox.specs(write=self.write, nixos_only=self.nixos_only)

    async def call(self, name: str, arguments: Any) -> tuple[str, bool]:
        """Run one tool; returns (text for the model, ok). Never raises."""
        if not isinstance(arguments, dict):
            arguments = {}
        if self.exhausted:
            return f"tool call limit ({self.max_calls}) reached; answer with what you have", False
        started = time.monotonic()
        self.given.called(arguments)
        try:
            text = await self.toolbox.call(name, arguments, session=self)
            ok = True
            if name != PROPOSE_SPEC.name:  # its words are the model's own
                self.given.answered(text)
        except ToolError as exc:
            # A refusal can name addresses of probes, which may hold a key.
            text, ok = self.toolbox.redact()(f"error: {exc}"), False
        except Exception as exc:  # a broken source must not end the run
            log.warning("tool %s failed: %s", name, type(exc).__name__)
            text, ok = f"error: {type(exc).__name__}", False
        if self.scrub is not None:
            text = self.scrub(text)
        shown_args = {k: str(v)[:300] for k, v in list(arguments.items())[:5]}
        self.calls.append(
            ToolCall(name, shown_args, text, ok, int((time.monotonic() - started) * 1000))
        )
        return text, ok

    def results_text(self) -> dict[str, str]:
        """Tool results as extra evidence parts, so quotes from them pass the quote check."""
        return {f"tool:{i}:{c.name}": c.result for i, c in enumerate(self.calls) if c.ok}


class KnownUnits:
    """Unit names the tools may ask about: the ones systemd lists, cached briefly."""

    def __init__(self, lister: Callable[[], Awaitable[list[str]]] | None) -> None:
        self.lister = lister
        self._cache: tuple[float, set[str]] | None = None

    async def contains(self, unit: str) -> bool:
        if self.lister is None:
            return False
        now = time.monotonic()
        if self._cache is None or now - self._cache[0] > 60:
            try:
                self._cache = (now, set(await self.lister()))
            except SystemdUnavailable:  # keep the old names: the journal can still be read
                if self._cache is None:
                    raise ToolError("cannot ask systemd right now") from None
            except Exception:
                self._cache = (now, set())
        return unit in self._cache[1]


class ToolBox:
    def __init__(
        self,
        *,
        journal: Journal | None,
        units: Any | None,  # UnitSource with unit_properties; Any to avoid an import cycle
        unit_names: Callable[[], Awaitable[list[str]]] | None,
        containers: Engines | None,
        probe_urls: Callable[[], list[str]],
        http: httpx.AsyncClient,
        unverified: httpx.AsyncClient | None = None,  # for the websites with `tls: ignore`
        unverified_urls: Callable[[], list[str]] = list,  # their URLs
        vitals: VitalsReader,
        redact: Callable[[], Callable[[str], str]],
        public_resolvers: list[str],
        nix_profiles: Any = NIX_PROFILES,
        nixos: NixosRepo | None = None,
        http_mode: str = "probes",  # diagnosis.http_check
        server: ServerConfig | None = None,
        addresses: Callable[[], list[str]] = list,  # this machine's, without loopback
        problem: Callable[[int], Problem] | None = None,
        known_names: Callable[[], Iterable[str]] = tuple,  # besides the probes' hosts
        usage: UsageReader | None = None,
        disks: DiskWalker | None = None,
        drives: Callable[[], list[str]] | None = None,
        system_images: Callable[[], Iterable[tuple[datetime, str, str]]] = list,
    ) -> None:
        self.system_images = system_images
        self.usage = usage
        self.disks = disks
        self.drives = drives
        self.nixos = nixos
        self.http_mode = http_mode
        self.server = server or ServerConfig()
        self.addresses = addresses
        self.problem = problem
        self.known_names = known_names
        self.hostname = socket.gethostname()
        self.journal = journal
        self.units = units
        self.known_units = KnownUnits(unit_names)
        self.containers = containers
        self.probe_urls = probe_urls
        self.http = http
        self.unverified = unverified or http
        self.unverified_urls = unverified_urls
        self.vitals = vitals
        self.redact = redact
        self.public_resolvers = public_resolvers
        self.nix_profiles = nix_profiles

    def specs(self, *, write: bool = False, nixos_only: bool = False) -> list[ToolSpec]:
        out = [] if nixos_only else list(SPECS)
        if self.http_mode == "off":
            out = [s for s in out if s.name != "http_check"]
        elif self.http_mode == "loopback":
            out = [
                replace(s, description=HTTP_LOOPBACK) if s.name == "http_check" else s for s in out
            ]
        if self.containers is None or not self.containers.available:
            out = [s for s in out if s.name != "container_info"]
        if self.journal is None or not self.journal.available:
            out = [s for s in out if s.name not in {"unit_logs", "search_logs"}]
        if self.units is None or not getattr(self.units, "expected", True):
            out = [s for s in out if s.name != "unit_status"]
        if self.usage is None:
            out = [s for s in out if s.name != "top_usage"]
        if self.disks is None:
            out = [s for s in out if s.name != "disk_usage"]
        if self.nixos is not None:
            out += NIXOS_SPECS
            if write and self.nixos.cfg.pr_enabled:
                out.append(PROPOSE_SPEC)
        return out

    def session(
        self,
        max_calls: int,
        *,
        incident_id: int | None = None,
        write: bool = False,
        nixos_only: bool = False,
        tier: int | None = None,
    ) -> ToolSession:
        return ToolSession(
            self,
            max_calls,
            incident_id=incident_id,
            write=write,
            nixos_only=nixos_only,
            tier=tier,
        )

    async def call(
        self, name: str, args: dict[str, Any], *, session: ToolSession | None = None
    ) -> str:
        allowed = {s.name for s in (session.specs() if session else self.specs())}
        if name not in allowed:
            raise ToolError(f"unknown tool {name!r}; available: {', '.join(sorted(allowed))}")
        if name == PROPOSE_SPEC.name:
            assert self.nixos is not None and session is not None
            if session.incident_id is not None and (
                known := self.nixos.pull_request_for(session.incident_id)
            ):
                # Another tier, a fallback provider or a follow-up of the same incident (whose
                # session began before the request existed): never a second one.
                session.pull_request = known
                return f"already proposed for this incident: {known}"
            url = await self.nixos.propose_fix(
                session.incident_id,
                args.get("title"),
                args.get("body"),
                args.get("edits"),
                tier=session.tier,
            )
            if url.startswith("https://"):
                session.pull_request = url
            return f"opened: {url}"
        handler = getattr(self, f"_t_{name}")
        text: str
        if name in ("http_check", "dns_check"):  # what they may reach depends on the run
            text = await handler(args, session)
        else:
            text = await handler(args)
        text = self.redact()(text)
        if len(text) > MAX_RESULT_CHARS:
            text = text[-MAX_RESULT_CHARS:] + "\n[truncated: oldest part dropped]"
        return text or "(empty)"

    # -- argument helpers ---------------------------------------------------------------

    @staticmethod
    def _int(args: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
        value = args.get(key, default)
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise ToolError(f"{key} must be an integer") from None
        return max(lo, min(n, hi))

    async def _unit(self, args: dict[str, Any], key: str = "unit") -> str:
        unit = str(args.get(key, "")).strip()
        if user_unit_of(unit):
            raise ToolError(
                f"{unit} is a service of a normal user, which this tool cannot ask about; "
                "use search_logs without a unit"
            )
        if not _UNIT_RE.fullmatch(unit):
            raise ToolError(f"{key} must be a full unit name such as nginx.service")
        if not await self.known_units.contains(unit):
            raise ToolError(f"{unit} is not a unit on this host")
        return unit

    # -- tools --------------------------------------------------------------------------

    async def _t_unit_status(self, args: dict[str, Any]) -> str:
        unit = await self._unit(args)
        props = await self.units.unit_properties(unit)  # type: ignore[union-attr]
        if props is None:
            raise ToolError("unit state unavailable")
        return "\n".join(f"{k}={v}" for k, v in props.items())

    async def _t_unit_logs(self, args: dict[str, Any]) -> str:
        unit = await self._unit(args)
        minutes = self._int(args, "since_minutes", 60, 1, 1440)
        lines = self._int(args, "lines", 200, 1, 500)
        assert self.journal is not None
        try:
            got = await self.journal.read(
                unit=unit, since=utcnow() - timedelta(minutes=minutes), lines=lines * 4
            )
        except JournalError:
            raise ToolError("the system log could not be read") from None
        return "\n".join(newest(got, lines)) or "(no entries)"

    async def _t_search_logs(self, args: dict[str, Any]) -> str:
        pattern = str(args.get("pattern", ""))
        if not 0 < len(pattern) <= 200 or "\n" in pattern or "\x00" in pattern:
            raise ToolError("pattern must be 1-200 characters on one line")
        minutes = self._int(args, "since_minutes", 60, 1, 360)
        unit = await self._unit(args) if args.get("unit") else None
        assert self.journal is not None
        try:
            got = await self.journal.read(
                unit=unit,
                since=utcnow() - timedelta(minutes=minutes),
                lines=SEARCH_READ,
                grep=pattern,
            )
        except JournalError:
            raise ToolError(
                "the system log could not be read (or the pattern is not a valid expression)"
            ) from None
        matches = fold_repeats(group_lines(got))
        if len(matches) > SEARCH_RESULTS:
            older = len(matches) - SEARCH_RESULTS
            # A full read: there are probably more that were never looked at.
            least = "at least " if len(group_lines(got)) >= SEARCH_READ else ""
            matches = [
                f"[{least}{older} older matches omitted; use a shorter since_minutes or a unit]",
                *matches[-SEARCH_RESULTS:],
            ]
        return "\n".join(matches) or "(no matches)"

    def _machine(self) -> Machine:
        short = self.hostname.split(".", 1)[0]
        public = urlsplit(self.server.public_url or "").hostname or ""
        names = [self.hostname, short, f"{short}.local", self.server.listen, public]
        names += [n for n in self.server.allowed_hosts if "*" not in n]
        return Machine.of(self.server.port, names, self.addresses())

    async def _t_http_check(self, args: dict[str, Any], session: ToolSession | None = None) -> str:
        problem = Problem()
        if self.problem and session and session.incident_id is not None:
            problem = self.problem(session.incident_id)
        try:
            url = http_address(
                str(args.get("url", "")).strip(),
                loopback=self.http_mode == "loopback",
                watched=self.probe_urls(),
                problem=problem,
                machine=self._machine(),
            )
        except Refused as exc:
            raise ToolError(str(exc)) from None
        client = self.unverified if same_site(url, self.unverified_urls()) else self.http
        started = time.perf_counter()
        try:
            # No redirects: a redirect could leave the allowlist.
            resp = await fetch(
                client, "GET", url, deadline_s=10, max_bytes=HTTP_BODY_BYTES, truncate=True
            )
        except httpx.HTTPError as exc:
            ms = (time.perf_counter() - started) * 1000
            return f"error after {ms:.0f} ms: {type(exc).__name__}: {exc}"
        ms = (time.perf_counter() - started) * 1000
        lines = [f"HTTP {resp.status_code} in {ms:.0f} ms"]
        for header in ("content-type", "server", "location"):
            if header in resp.headers:
                lines.append(f"{header}: {resp.headers[header]}")
        body = resp.text[:1500] if resp.content else ""
        if body:
            lines += ["", body]
        if resp.extensions.get(INCOMPLETE):
            lines += ["", "(the body was still not complete after 10 s)"]
        return "\n".join(lines)

    def _knows(self, name: str) -> bool:
        hosts = [urlsplit(u).hostname or "" for u in self.probe_urls()]
        return name in map(name_key, [*hosts, *self.known_names()])

    async def _t_dns_check(self, args: dict[str, Any], session: ToolSession | None = None) -> str:
        name = str(args.get("hostname", "")).strip()
        if not _HOST_RE.fullmatch(name):
            raise ToolError("not a valid host name")
        # Lower case goes to the resolvers: capitals chosen by the model would reach the
        # name server, and could carry data.
        name = name_key(name)
        if not (session and name in session.given) and not self._knows(name):
            raise ToolError(
                "not looked up: only a name that monaitoring watches, or that stands exactly "
                "so in what you were given (evidence, tool results, a person's question)"
            )
        system = SystemResolver()
        local = make_resolver(None)
        public = make_resolver(self.public_resolvers)
        sys_err, local_err, pub_err = await asyncio.gather(system(name), local(name), public(name))
        return "\n".join(
            [
                f"system resolver (getaddrinfo): {sys_err or 'ok'}",
                f"configured nameservers, asked directly: {local_err or 'ok'}",
                f"public resolvers {', '.join(self.public_resolvers)}: {pub_err or 'ok'}",
            ]
        )

    async def _t_container_info(self, args: dict[str, Any]) -> str:
        name = str(args.get("name", "")).strip()
        assert self.containers is not None
        known = {c.name for c in await self.containers.ps()}
        if name not in known:
            raise ToolError(f"{name!r} is not a container on this host")
        lines = self._int(args, "lines", 100, 1, 300)
        details = await self.containers.inspect(name)
        info = describe_container(details, await self.containers.ended(name, details))
        logs = newest(await self.containers.logs(name, lines * 2), lines)
        return info + "\n\n" + "\n".join(logs)

    async def _t_recent_changes(self, args: dict[str, Any]) -> str:
        hours = self._int(args, "hours", 24, 1, 168)
        since = utcnow() - timedelta(hours=hours)
        found = await recent_changes(
            since, self.nix_profiles, journal=self.journal, images=self.system_images()
        )
        return found.text(hours, 200)

    async def _t_resource_snapshot(self, args: dict[str, Any]) -> str:
        lines = [format_vitals(await self.vitals.read())]
        return "\n".join(lines + (self.drives() if self.drives else []))

    async def _t_top_usage(self, args: dict[str, Any]) -> str:
        by = str(args.get("by") or "memory")
        if by not in ("memory", "cpu", "io", "swap"):
            raise ToolError("by must be memory, cpu, io or swap")
        assert self.usage is not None
        usage = await self.usage.read()
        if not usage.entries:
            return usage.reason
        lines = [value_line(e, by, usage.processors) for e in usage.top(by, TOP)]
        if by == "io" and all(e.read_bps is None for e in usage.entries):
            return "the system does not count disk traffic per service"
        if usage.cut:
            lines.append("(there are too many groups: not all were looked at)")
        return "\n".join(lines) or f"no service or container uses any {by} right now"

    async def _t_disk_usage(self, args: dict[str, Any]) -> str:
        path = str(args.get("path") or "")
        assert self.disks is not None
        if path not in self.disks.paths:
            allowed = ", ".join(self.disks.paths)
            raise ToolError(f"path must be one of the watched disks: {allowed}")
        found, said = await asyncio.gather(self.disks.describe(path), self.disks.engine_lines(path))
        return "\n".join(found + said)

    async def _t_nixos_list_files(self, args: dict[str, Any]) -> str:
        assert self.nixos is not None
        return await asyncio.to_thread(self.nixos.list_files, str(args.get("path") or ""))

    async def _t_nixos_read_file(self, args: dict[str, Any]) -> str:
        assert self.nixos is not None
        start = self._int(args, "start_line", 1, 1, 10_000_000)
        lines = self._int(args, "lines", 200, 1, 400)
        return await asyncio.to_thread(
            self.nixos.read_file, str(args.get("path") or ""), start, lines
        )

    async def _t_nixos_search(self, args: dict[str, Any]) -> str:
        assert self.nixos is not None
        text = str(args.get("text", ""))
        if not 0 < len(text) <= 200 or "\n" in text or "\x00" in text:
            raise ToolError("text must be 1-200 characters on one line")
        found = await asyncio.to_thread(self.nixos.search, text, str(args.get("path") or ""))
        return found or "(no matches)"


def tool_specs_json(specs: list[ToolSpec]) -> str:
    return json.dumps([s.__dict__ for s in specs])
