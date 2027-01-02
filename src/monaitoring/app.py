"""FastAPI app and the monitor that wires detectors, engine, store and notifiers together."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import hmac
import json
import logging
import math
import re
import socket
import sqlite3
import time
from collections import deque
from collections.abc import (
    AsyncGenerator,
    AsyncIterator,
    Awaitable,
    Callable,
    Coroutine,
    Iterator,
    Mapping,
)
from contextlib import (
    AbstractAsyncContextManager,
    aclosing,
    asynccontextmanager,
    contextmanager,
    nullcontext,
)
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    StreamingResponse,
)
from pydantic import BaseModel, Field, field_validator
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp

from . import __version__, aiuse, clock, coverage, dashboard, listeners, message_links, together
from . import digest as digest_mod
from .auth import SESSION_S, Auth, bearer, check_same_origin, counted_as
from .casefile import case_text
from .clients import Clients, app_clients, ignore_late_answers
from .config import (
    JOB_LIMITS,
    JOB_NAME,
    MAX_JOBS,
    AppConfig,
    Config,
    NotifierConfig,
    NotifyRules,
    ProbeConfig,
    ServerConfig,
)
from .connection import Connection, Memory, Outside
from .containers import Engines, check_container_api, own_addresses
from .dashboard import ACTIVE, IncidentDetail, IncidentRow, Overview, ServiceDetail, ServiceSummary
from .dashboard_checks import CheckError, DashboardChecks
from .detectors import (
    APP_GONE,
    CHECK_OFF,
    HOST_IGNORED,
    NOT_IN_CONFIG,
    ROUTE_GONE,
    TLS_IGNORED,
    Detector,
    publicname,
    run_periodic,
    user_units,
)
from .detectors.accounts import META as ACCOUNTS_META
from .detectors.accounts import TTL_S as ACCOUNTS_TTL_S
from .detectors.accounts import AccountsDetector
from .detectors.checks import ChecksDetector
from .detectors.containers import ContainerDetector
from .detectors.crashes import SOURCE as CRASHES_SOURCE
from .detectors.crashes import TTL_S as CRASHES_TTL_S
from .detectors.crashes import CrashesDetector
from .detectors.devices import Devices
from .detectors.dns import DnsDetector
from .detectors.domains import DomainsDetector
from .detectors.drives import DrivesDetector, DriveView
from .detectors.gpu import GpuDetector
from .detectors.http_probe import HttpProbeDetector, is_web
from .detectors.jobs import JobsDetector
from .detectors.journal import JournalDetector
from .detectors.journalwatch import JournalWatchDetector, LogPosition, LogRead
from .detectors.logins import TTL_S as LOGINS_TTL_S
from .detectors.logins import LoginsDetector, switched_off
from .detectors.machines import MachineDetector
from .detectors.network import META_NAME as CONNECTION_META
from .detectors.network import NetworkDetector
from .detectors.power import PowerDetector, UpsView
from .detectors.pressure import PressureDetector
from .detectors.publicname import INTERVAL_S as ADDRESS_EVERY_S
from .detectors.publicname import PublicNameDetector
from .detectors.resources import OOM_SOURCE, OOM_TTL_S, ResourcesDetector
from .detectors.sensors import SensorsDetector
from .detectors.storage import EVENT_PREFIX, EVENT_TTL_S, StorageDetector
from .detectors.systemd import (
    DbusUnits,
    SystemdUnavailable,
    SystemdWatchDetector,
    UnitRecoveryDetector,
    UnitScanDetector,
    UnitSource,
    is_ignored,
    unit_signal,
)
from .detectors.timers import SOURCE as TIMER_SOURCE
from .detectors.timers import TimersDetector
from .detectors.tls import TlsDetector, https_targets
from .detectors.unitwords import describe_all
from .detectors.upkeep import UpdatesDetector, UpkeepDetector
from .detectors.user_containers import UserContainersDetector
from .detectors.user_units import UserUnitsDetector
from .detectors.vpn import VpnDetector
from .diagnosis import UNSURE_AT_MOST, Diagnoser, DiagnosisResult, GroupAnswer
from .discovery import AddressSource, Discovery, dashboard_address
from .disks import DiskList, DiskReader
from .diskusage import DiskWalker
from .drives import UDisks
from .engine import Engine, Event, EventKind
from .events import EventBus
from .evidence import Collector
from .expected import Expected
from .fetch import fetch
from .files import read_secret_file
from .gpu import GpuReader
from .history import Grown, History, HostHistory, ServiceMemory, memory_key
from .host import (
    IMAGE_CHARS,
    Journal,
    JournalError,
    Vitals,
    VitalsReader,
    in_image,
    system_image_version,
)
from .hosts import HostMiddleware
from .hostzone import HostZone
from .images import Images, ImagesReport, disabled_report
from .joboutput import MAX_OUTPUT_BYTES, MAX_OUTPUT_LINES, WINDOW_BYTES, clean_output
from .jobs import SOURCE as JOB_SOURCE
from .jobs import Jobs, JobView, TooManyJobs
from .limits import (
    LINK_TOKEN_KEY,
    MAX_WRONG,
    PING_TOKEN_KEY,
    BodyLimitMiddleware,
    PingPaths,
    WrongGuesses,
)
from .logsources import journal_matches
from .memstat import read_pressure
from .memusers import describe_memory_users
from .metrics import Metrics
from .models import (
    ACCOUNT_SOURCE,
    CHECKS_MARKER,
    FOREVER,
    INTERNET_KEY,
    LOGIN_SOURCE,
    OTHER_UNITS,
    FanInfo,
    HostEvent,
    Incident,
    IncidentState,
    LinkPress,
    MuteRecord,
    SensorInfo,
    Severity,
    Signal,
    SignalStatus,
    UserState,
    asks_no_model,
    is_outage,
    is_power_failure,
    one_line,
    same_cause,
    utcnow,
)
from .newversion import NewVersion
from .nixos_repo import NixosRepo
from .notifier_ids import known_notifiers, notifier_names
from .notifiers import DEFAULT_APIS, Outbox, build_notifiers
from .owner import NOTE_CHARS, LastTime, last_time
from .powerhold import resolver_elsewhere
from .providers import (
    ClaudeCodeProvider,
    McpSessions,
    OpenAIProvider,
    Provider,
    ProviderError,
    build_provider,
    credential_source,
    word_error,
)
from .reach import Problem, name_key
from .redact import RedactorCache
from .references import References
from .restart import RestartReader
from .scrub import scrub_history, scrub_live
from .security import HeadLikeGet, ReadGate, SecurityHeaders
from .selfwatch import BrokenCheck, Selfwatch, check_limit, supervise, title_of
from .sensors import SensorReader
from .settle import Settle, SettleStatus, boot_id, boot_time
from .storage_alarm import StorageAlarm, Told
from .store import PAUSE_MAX, Store, is_storage_error
from .tools import ToolBox
from .topology import Topology
from .unit_hook import UNKNOWN_REASON, UnitReports, exit_info, reason
from .updates import UpdatesReader
from .usage import UsageReader, gpu_processes
from .volumes import Reader as StorageReader
from .watchdog import Watchdog

log = logging.getLogger(__name__)

SWEEP_INTERVAL_S = 15
DISCOVERY_AFTER_CHANGE_S = 15  # a dashboard check changed: the proxies are looked at again
ASK_AGAIN_AFTER_S = 60  # after a start: the checks need a round to see what works again
ASK_AGAIN_FOR = timedelta(hours=24)  # a problem older than this is not asked about again
ASKED_AGAIN = "asked_again"  # in `meta`: the open problems that had their second question
INTERRUPTED = "interrupted by restart"  # the error of a run that a stop cut off
DIGEST_FIRST_S = 60.0  # before the first look for a summary that is due
DIGEST_LOOK_S = 60.0  # how often the wall clock is looked at
DIGEST_AHEAD = timedelta(days=1)  # more than any clock set back by hand
PRUNE_INTERVAL_S = 3600
TIDY_FIRST_S = 120.0  # before the first clean-up: just after a boot the clock may be wrong
TIDY_PAUSE_S = 0.05  # at least, between two steps of a long clean-up
HISTORY_TIDY_S = 600.0
# No list of open problems for a new notifier this soon after a start: the checks must first
# find what is over by now.
LIST_AFTER_S = 60
MAX_DETAILS_BYTES = 8 * 1024
FALLBACK_SYSTEMD_TTL_S = 3600
FALLBACK_JOURNAL_TTL_S = 3600  # the same for "cannot read the system log"
READ_ONLY_DISKS = "disks_read_only"  # in `meta`: disks made read-only after errors
SEEN_DISKS = "disks_seen"  # in `meta`: which disks are expected (expected.py)
ADDRESSES_S = 60  # this machine's addresses are read again after this long
LISTENERS_EVERY_S = 300  # which service listens on which port
EVIDENCE_AT_ONCE = 4  # so many incidents have their evidence collected at the same time
OTHERS_EVIDENCE_WAIT_S = 30  # for the oldest ones of a common question
# Without an AI: for so many problems within the window the evidence is collected by itself.
# When a disk or the network is gone, dozens open at once; the others have a button.
EVIDENCE_ALONE = 10
EVIDENCE_ALONE_WINDOW_S = 300
SELFCHECK_INTERVAL_S = 15
CERTIFICATE_LOOK_S = 60  # between two looks that a failing website asks for
STOP_WAIT_S = 5  # for background tasks to end after they were cancelled
# For a message that is on its way at the stop. Part of STOP_WAIT_S, not on top of it: the
# whole stop must stay below the 10 s after which `docker stop` kills.
OUTBOX_WAIT_S = 3
# The test of the models from the dashboard. A reverse proxy often ends a request after 60 s.
MODEL_TEST_S = 50.0
OUTBOX_TASK = "outbox"
# The answer to a question that a restart left without one.
LOST_ANSWER = "(no answer: monaitoring was restarted while the AI was working; please ask again)"
# The subject of an incident about monaitoring itself is "check <name>": it must not start
# like "journal" or "systemd", whose incidents expire (engine.ttl).
CHECK_SUBJECT = "check "
CHECKS_TITLE = "monaitoring cannot run several of its checks"
# Every check there is, also those that do not run: what they report closes when nothing
# looks after it any more (`Monitor.close_unwatched`). The test of it fails for one not here.
DETECTOR_CLASSES: tuple[type, ...] = (
    HttpProbeDetector,
    TlsDetector,
    DnsDetector,
    ResourcesDetector,
    GpuDetector,
    StorageDetector,
    DrivesDetector,
    SensorsDetector,
    CrashesDetector,
    PressureDetector,
    NetworkDetector,
    PublicNameDetector,
    DomainsDetector,
    JournalDetector,
    JournalWatchDetector,
    ContainerDetector,
    SystemdWatchDetector,
    UnitRecoveryDetector,
    UnitScanDetector,
    UserUnitsDetector,
    UserContainersDetector,
    TimersDetector,
    PowerDetector,
    VpnDetector,
    MachineDetector,
    UpkeepDetector,
    UpdatesDetector,
    LoginsDetector,
    AccountsDetector,
    JobsDetector,
    ChecksDetector,
)
CONFIGURED = "configured"  # in the details of a report
ROUTE_KEPT_S = 24 * 3600  # a website that a proxy no longer lists is kept this long
# And the route must have been missing this long while monaitoring ran: right after a sleep
# or a boot the last report is old although the containers are only not there yet.
ROUTE_MISSING_S = 600


@contextmanager
def _storage_may_fail(what: str) -> Iterator[None]:
    """Around the database work of a start: a damaged or full database must not end it, or
    the service manager restarts us for ever. The storage alarm tells the user."""
    try:
        yield
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        log.error("could not %s: %s", what, exc)


def _names_in(text: str | None) -> set[str]:
    """A list of names from `meta`. A damaged one counts as empty: we must start."""
    try:
        return {str(name) for name in json.loads(text or "[]")}
    except (ValueError, TypeError, RecursionError):
        return set()


def _cached_addresses() -> Callable[[], list[str]]:
    """This machine's addresses (two reads under /proc/net), kept for a minute."""
    found: list[str] = []
    read_at = float("-inf")

    def get() -> list[str]:
        nonlocal found, read_at
        if time.monotonic() - read_at >= ADDRESSES_S:
            found, read_at = own_addresses(), time.monotonic()
        return found

    return get


def _site(url: str) -> tuple[str, int]:
    """The website of an address: its host and port."""
    try:
        parts = urlsplit(url)
        return name_key(parts.hostname or ""), parts.port or (
            443 if parts.scheme == "https" else 80
        )
    except ValueError:
        return url, 0


PINGS_PER_MIN = 60  # for each job
PING_MAX_BYTES = 1_000_000
PING_BODY_S = 30.0


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Monitor:
    def __init__(
        self,
        config: Config,
        store: Store,
        client: httpx.AsyncClient,
        units: UnitSource | None = None,
        told: dict[str, Told] | None = None,
        *,
        missing_config: Path | None = None,
        send_client: httpx.AsyncClient | None = None,
        ai_client: httpx.AsyncClient | None = None,
        unverified_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.missing_config = missing_config  # the image runs with the defaults
        self.store = store
        self.client = client  # for checks
        # Their own pools in the app (`clients.py`); one client does it all in most tests.
        self.send_client = send_client or client
        self.ai_client = ai_client or client
        self.unverified_client = unverified_client or client  # for `tls: ignore`
        self.units = units
        self.auth = Auth(config.auth, config.server.state_dir, config.server.port)
        # Always counted (it is cheap); exposed on /metrics only when metrics.enabled.
        self.metrics = Metrics(config)
        # Has every check and loop done its work lately? Fed through the metrics calls.
        self.selfwatch = Selfwatch(
            redact=self.redact,
            excused=lambda exc: self.store.write_error is not None and is_storage_error(exc),
        )
        self.metrics.selfwatch = self.selfwatch
        self._heartbeat_checks = ""  # the checks the last skipped heartbeat was about
        # Push-style sources never send "ok": they recover after a silence.
        ttl = {f"app:{a.name}:": a.expire_after_s for a in config.apps if a.expire_after_s}
        # Boots, NixOS rebuilds and pauses: hold notifications meanwhile. Polled once
        # here, before any detector runs, so the first scan already counts as settling.
        self.settle = Settle(config.settle, store, quiet_hours=config.notify_rules.quiet_hours)
        # Which container, unit and probe are one service: they share an incident.
        self.addresses = _cached_addresses()
        self.topology = Topology(
            self.all_probes,
            self.addresses,
            socket.gethostname(),
            lambda: self.discovery.links,
            lambda: self.jobs.units,
            self._user_container_units,
        )
        # Which service listens on which port; remembered, for one that is down.
        self.listeners = listeners.Watcher(listeners.Memory(store))
        self.topology.saw_listeners(self.listeners.memory.entries())
        self.engine = Engine(
            store,
            config.notify_rules,
            ttl,
            self.settle,
            self.topology.service_of,
        )
        self.outbox = Outbox(
            store,
            build_notifiers(config.notify, self.send_client),
            config.notify_rules,
            known_notifiers(config.notify, config.server.state_dir),
        )
        self.outbox.metrics = self.metrics
        # Quiet about files it cannot read: the check of the config says that at the start.
        self.redaction = RedactorCache.from_config(config, told_at_start=True)
        with _storage_may_fail("remember the version of the system image"):
            self._remember_system_image(store)
        self.outbox.redact = self.redact
        self.settle.pauses = [
            p.model_copy(update={"reason": _pause_reason(self.redact, p.reason)})
            for p in config.notify_rules.pauses
        ]
        self.outbox.gate = self.still_down
        self.outbox.offline = self.offline
        self.outbox.looking = lambda incident_id: incident_id in self._looking
        self.outbox.hush = lambda now: self.settle.night(now) is not None
        self.outbox.public_url = self.public_url
        self.outbox.sign_link = self.auth.sign_link
        # `told`: whom the start already warned that the database cannot be written.
        self.storage = StorageAlarm(
            store, self.outbox.notifiers, config.server.state_dir, told=told
        )
        self.storage.public_url = self.public_url
        # Events whose push could not be stored; queued again once saving works.
        self._unqueued: list[Event] = []
        self._heartbeat_broken = ""  # the notifiers the last skipped heartbeat was about
        self._heartbeat_file_read = False  # `heartbeat.url_file` could be read last time
        self._lists_from = time.monotonic() + LIST_AFTER_S
        self._app_tokens = {_hash(a.token): a for a in config.apps}
        self._app_hits: dict[str, deque[float]] = {}
        self.bus = EventBus()
        self._settle_shown: tuple[bool, str] = (False, "")
        with _storage_may_fail("look for a boot or rebuild"):
            self.poll_settle(utcnow())
        self.journal = Journal()
        # How far the system log was read: the detectors go on there after a stop.
        self.log_position = LogPosition(store, boot=boot_id(), booted=boot_time(), now=utcnow())
        booted = boot_time()
        self.jobs = Jobs(store, config, lambda: booted)
        with _storage_may_fail("set up the jobs"):
            self.jobs.sync(utcnow())
        self.ping_guesses = WrongGuesses()  # its own count: a bad cron line is not a login
        self.link_guesses = WrongGuesses()
        resources = config.detectors.resources
        failed: set[str] = set()
        with _storage_may_fail("read which disks are read-only"):
            failed = _names_in(store.meta(READ_ONLY_DISKS))

        def remember(names: set[str]) -> None:
            with _storage_may_fail("remember which disks are read-only"):
                store.set_meta(READ_ONLY_DISKS, json.dumps(sorted(names)))

        self.disk_list = DiskList(
            resources.disks,
            resources.disks_ignore,
            str(config.server.state_dir),
            container=in_image(),
            failed=failed,
            remember=remember,
            expected=Expected(
                lambda: store.meta(SEEN_DISKS), lambda text: store.set_meta(SEEN_DISKS, text)
            ),
        )
        self.gpu_reader = GpuReader(redact=self.redact)  # one for the whole program
        self.storage_reader = StorageReader(container=in_image())
        self.vitals_reader = VitalsReader(
            disks=DiskReader(
                self.disk_list, percent=resources.disk_percent, free_gb=resources.disk_free_gb
            ),
            gpu=self.gpu_reader,
        )
        self.vitals: Vitals | None = None
        self.history = History(config.history, store)
        cont = config.detectors.containers
        self.containers: Engines | None = Engines(cont.sockets) if cont.enabled else None
        self.service_memory = ServiceMemory(self.history, self.containers)
        # The Images page reads the same sockets; clients of its own when the containers detector
        # is off, so the detector, the evidence and the tools stay off with it.
        self.images: Images | None = None
        self._images_client: Engines | None = None
        if config.images.enabled:
            images_client = self.containers or Engines(cont.sockets)
            if images_client is not self.containers:
                self._images_client = images_client
            self.images = Images(
                config.images,
                images_client,
                client,
                store,
                on_change=lambda: self.bus.publish("images", {}),
            )
        self.discovery = Discovery(config.discovery, client)
        self.detectors: list[Detector] = []
        self._discovery_again: asyncio.Task[None] | None = None
        self.checks_detector: ChecksDetector | None = None  # built below; for the evidence
        self.log_reads: list[LogRead] = []  # filled by the detectors that read the journal
        self.unit_scan: UnitScanDetector | None = None
        self.container_check: ContainerDetector | None = None
        self.user_containers: UserContainersDetector | None = None
        self.timers: TimersDetector | None = None
        self.drives: DrivesDetector | None = None
        self.sensors: SensorsDetector | None = None
        self.upkeep: UpkeepDetector | None = None
        self.updates: UpdatesDetector | None = None
        self.newversion: NewVersion | None = None  # the notice of a newer release, if asked
        self.logins: LoginsDetector | None = None
        self.power: PowerDetector | None = None
        self.machines: MachineDetector | None = None
        self.probe_detector: HttpProbeDetector | None = None
        self.tls: TlsDetector | None = None
        # Checks that a person added in the dashboard join the config before the detectors
        # are built, so that the first one needs no restart.
        self.dashboard_checks = DashboardChecks(config, store)
        self.dashboard_checks.load()
        self._certificate_look = asyncio.Lock()
        self._certificate_looked = -math.inf  # monotonic: the last look for a website check
        self._build_detectors()
        unit_props = units if hasattr(units, "unit_properties") else None
        self.nixos: NixosRepo | None = (
            NixosRepo(
                config.nixos,
                config.server.state_dir,
                self.send_client,
                self.redaction,
                store=store,
            )
            if config.nixos.enabled
            else None
        )
        self.usage = UsageReader(self.containers)
        self.disk_walker = DiskWalker(self.disk_list, self.containers)
        self.collector = Collector(
            config,
            store,
            usage=self.usage,
            disks=self.disk_walker,
            gpu=self._graphics_users,
            storage=self.storage_reader,
            drives=self.drive_lines,
            journal=self.journal,
            units=unit_props,  # type: ignore[arg-type]
            vitals=self.vitals_reader,
            containers=self.containers,
            nixos=self.nixos,
            redactor=self.redaction,
            topology=self.topology,
            http=client,
            unverified=self.unverified_client,
            listeners=self.refresh_listeners,
            jobs=self.jobs,
            checks=lambda: self.checks_detector,
            history=self.history,
            upkeep=self.upkeep_lines,
            power=self.power_lines,
            machines=self.machine_lines,
        )
        self.mcp = McpSessions()
        self.toolbox = ToolBox(
            journal=self.journal,
            units=unit_props,
            unit_names=self._unit_names if units is not None else None,
            containers=self.containers,
            probe_urls=lambda: [str(p.url) for p in self.all_probes()],
            http=client,
            unverified=self.unverified_client,
            unverified_urls=lambda: [str(p.url) for p in self.all_probes() if p.tls == "ignore"],
            vitals=self.vitals_reader,  # one reader, so that it knows the swap traffic
            usage=self.usage,
            disks=self.disk_walker,
            drives=self.drive_lines,
            system_images=self.store.system_image_changes,
            redact=self.collector.redactor,
            public_resolvers=config.detectors.dns.public_resolvers,
            nixos=self.nixos,
            http_mode=config.diagnosis.http_check,
            server=config.server,
            addresses=self.addresses,
            problem=self.problem_reach,
            known_names=self.known_names,
        )
        models = config.models

        def provider(cfg: Any) -> Any:
            return build_provider(
                cfg, self.ai_client, server=config.server, mcp=self.mcp, redact=self.redact
            )

        self.diagnoser = Diagnoser(
            config,
            store,
            provider(models.default) if models.default else None,
            provider(models.escalation) if models.escalation else None,
            toolbox=self.toolbox,
            fallbacks={
                tier: [provider(fb) for fb in m.fallbacks]
                for tier, m in ((1, models.default), (2, models.escalation))
                if m is not None and m.fallbacks
            },
        )
        self.diagnoser.metrics = self.metrics
        self.diagnoser.redactor = self.redaction
        self.claude_problem = ""  # what a claude-code provider was missing at the start
        self.model_test: asyncio.Task[list[ModelTest]] | None = None  # the one that runs
        # The last heartbeat: (why it did not go out, what to do), both empty when it did.
        self.heartbeat_last: tuple[str, str] | None = None
        # key -> since when (monotonic) its failing website has no route
        self._route_missing: dict[str, float] = {}
        # Websites and certificates from the config. Their reports say so (`CONFIGURED`): one
        # that you remove closes at the next start, one that a proxy listed waits for its route.
        self._configured = self._configured_keys()
        self._clock = time.monotonic
        self._running: set[int] = set()  # incidents with an investigation in progress
        self._looking: set[int] = set()  # of those: their explanation is still to come
        self.answering: dict[int, datetime] = {}  # incident: since when its question runs
        # A hundred problems at once must not start a hundred readers of the system log.
        self._collecting = asyncio.Semaphore(EVIDENCE_AT_ONCE)
        self._gathering: set[int] = set()  # incidents whose evidence is collected just now
        self._gathered: deque[float] = deque()  # monotonic: the collections started by itself
        self._tasks: set[asyncio.Task[Any]] = set()
        # Looks at a unit the hook reports before believing it is down. Only with the scan,
        # which counts the restarts; without it every report is an incident.
        self.unit_reports: UnitReports | None = None
        if self.unit_scan is not None and unit_props is not None:
            self.unit_reports = UnitReports(
                unit_props.unit_properties,
                self.unit_scan,
                self.unit_failed,
                self._spawn,
            )
        self.metrics.watch(self)

    def dashboard_address(self) -> tuple[str | None, AddressSource | None]:
        """The address for the links in messages, and where it comes from."""
        return dashboard_address(self.config.server, self.discovery, self.addresses)

    def public_url(self) -> str | None:
        return self.dashboard_address()[0]

    async def unit_failed(self, unit: str, message: str) -> None:
        words = None
        if unit.endswith(OTHER_UNITS):
            try:
                found, _ = await describe_all(self.units, [(unit, "")], self.redact)
            except SystemdUnavailable:
                found = {}
            if unit in found and found[unit] is None:
                return  # a mount that no person set up
            words = found.get(unit)
        await self.emit(unit_signal(unit, message, words, ts=utcnow()))

    # What the routes ask about time and about this computer. The demo (demo.py) answers
    # them with made-up values, so that nothing real shows up in it.
    def now(self) -> datetime:
        return utcnow()

    def host_name(self) -> str:
        return socket.gethostname()

    def pressure_available(self) -> bool:
        return read_pressure(self.vitals_reader.proc) is not None

    def _remember_system_image(self, store: Store) -> None:
        """At every start: an image-based system records a new version after a new boot.
        Other systems read nothing here (`system_image_version` checks the marker first)."""
        version = system_image_version()
        boot = boot_id()
        if version is None or boot is None:
            return  # unreadable: nothing is forgotten, and nothing is said
        version = self.redaction()(version)[:IMAGE_CHARS]  # cut after the redaction
        if store.note_system_image(version, boot, boot_time(), utcnow()):
            log.info("the system image changed at this boot: now %s", version)

    def poll_settle(self, now: datetime) -> None:
        """Look for a new boot or rebuild; tell the dashboard when the banner changes, also
        at the end of a pause."""
        new = self.settle.poll(now)
        status = self.settle.status(now)
        shown = (status.active, status.cause.kind if status.cause else "")
        if new or shown != self._settle_shown:
            self.bus.publish("settle", {"active": status.active})
        self._settle_shown = shown

    async def _unit_names(self) -> list[str]:
        assert self.units is not None
        return [u.name for u in await self.units.list_units()]

    def problem_reach(self, incident_id: int) -> Problem:
        """The websites, container ports and proxied addresses of an incident, for the
        tools of its diagnosis."""
        subjects = self.store.subjects_of(incident_id)
        # A key is "source:subject".
        found = [(key[: len(key) - len(s) - 1], s) for key, s, _ in subjects]
        services = {
            service
            for source, subject in found
            if (service := self.topology.service_of(source, subject))
        }
        named = {subject for source, subject in found if source == "probe"}
        probes = [
            p
            for p in self.all_probes()
            if p.name in named or self.topology.service_of("probe", p.name) in services
        ]
        sites = {_site(str(p.url)) for p in probes if is_web(p)}
        upstreams = [
            upstream
            for upstream, links in self.discovery.links.items()
            if any(_site(link.url) in sites for link in links)
        ]
        return Problem(
            probe_urls=tuple(str(p.url) for p in probes),
            ports=tuple(self.topology.published(services)),
            upstreams=tuple(upstreams),
        )

    def known_names(self) -> list[str]:
        """Names that dns_check may look up besides the hosts of the probes: those that
        monaitoring is set up to ask for anyway."""
        config = self.config
        urls = [config.server.public_url or ""]
        names = [*config.detectors.dns.names, *self.discovery.hosts]  # hosts: certificates
        for tier in (config.models.default, config.models.escalation):
            for model in tier.chain() if tier else []:
                hosted = "https://api.anthropic.com" if model.provider != "openai" else ""
                urls.append(str(model.url or hosted))
        for notifier in config.notify:
            if notifier.type == "apprise":
                continue  # its "URLs" hold tokens where a host would be
            names.append(notifier.smtp_host or "")
            urls.append(notifier.secret_url() or DEFAULT_APIS.get(notifier.type, ""))
        for url in urls:
            try:
                names.append(urlsplit(url).hostname or "")
            except ValueError:
                continue
        return [name for name in names if name]

    def all_probes(self) -> list[ProbeConfig]:
        """Probes from the config, then those discovered from a reverse proxy."""
        return [*self.config.probes, *self.discovery.probes]

    def _configured_keys(self) -> set[str]:
        probes = self.config.probes
        return {f"probe:{p.name}" for p in probes} | {
            f"tls:{host}:{port}" for host, port in https_targets(str(p.url) for p in probes)
        }

    def dashboard_checks_changed(self) -> None:
        """After a check was added, changed, removed or undone in the dashboard: the monitor
        uses the new list at once and closes the problems of what is not watched any more.
        A check whose address changed starts judging the new address from the start, and its
        open problem ends as "not watched any more", not as "Recovered". The discovery of the
        proxies looks again in the background: the answer does not wait for it."""
        merged = self.dashboard_checks.refresh()
        if self.probe_detector is not None:
            self.probe_detector.probes = self.all_probes()
            for name in merged.moved:
                self.probe_detector.judge_from_the_start(name)
        self._configured = self._configured_keys()
        self.metrics.forget_probes(merged.gone)
        for name in merged.moved:
            for incident_id, key, subject in self.store.active_failing_keys("probe:"):
                if key == f"probe:{name}":
                    self._close_gone(
                        incident_id, key, subject, "not watched any more: its address changed"
                    )
        self.close_unwatched()
        self.bus.publish("services", {})
        if self._discovery_again is not None:
            self._discovery_again.cancel()  # the newest list counts
        self._discovery_again = asyncio.create_task(self._refresh_discovery_later())

    async def _refresh_discovery_later(self) -> None:
        with contextlib.suppress(Exception):  # the proxies are looked at again at the next round
            await asyncio.wait_for(self.refresh_discovery(), DISCOVERY_AFTER_CHANGE_S)

    async def refresh_discovery(self) -> None:
        if not self.discovery.enabled:
            return
        before = {p.name for p in self.discovery.probes}
        await self.discovery.refresh(self.config.probes)
        if self.probe_detector is not None:
            self.probe_detector.probes = self.all_probes()
        after = {p.name for p in self.discovery.probes}
        configured = {p.name for p in self.config.probes}
        self.metrics.forget_probes(before - after - configured)
        if after != before:
            log.info("discovery: %d probe targets from the proxy", len(after))
            self.bus.publish("services", {})

    async def refresh_listeners(self) -> None:
        await self.listeners.refresh()
        entries = self.listeners.memory.entries()
        # systemd drops a stopped unit from its list when nothing needs it: ask before one
        # is taken for gone.
        loadable = []
        for unit in self.topology.missing_units({e.unit for e in entries})[:50]:
            get = getattr(self.units, "unit_properties", None)
            props = await get(unit) if get is not None else None
            if props is None or props.get("LoadState") != "not-found":
                loadable.append(unit)
        self.topology.saw_listeners(entries, loadable)

    async def listeners_forever(self) -> None:
        while True:
            await self.refresh_listeners()
            await asyncio.sleep(LISTENERS_EVERY_S)

    async def discovery_forever(self) -> None:
        while True:
            await asyncio.sleep(self.config.discovery.interval_s)
            try:
                await self.refresh_discovery()
                self.close_unwatched()
                self.metrics.loop_done("discovery")
            except Exception:
                log.exception("discovery failed")

    def drive_views(self) -> list[DriveView]:
        return [] if self.drives is None else self.drives.views

    def sensor_views(self) -> tuple[list[SensorInfo], list[FanInfo]]:
        """The temperatures and fans of the last check, for the dashboard and the model."""
        if self.sensors is None:
            return [], []
        # SATA drives are not read from /sys: what their health says about heat is shown.
        drives = [
            SensorInfo(key=f"drive/{v.name}", group="drive", celsius=v.temperature_c)
            for v in self.drive_views()
            if v.temperature_c is not None
            and v.health not in ("asleep", "unknown")
            and not v.device.startswith("nvme")  # read from /sys already
            and not self.sensors.ignored(f"drive/{v.name}")
        ]
        return [*self.sensors.sensors, *drives], self.sensors.fans

    def _watched_drives(self) -> set[str] | None:
        """The devices of the drives whose health (and heat) the drive check reports. None:
        it has not looked yet."""
        if self.drives is None:
            return set()
        reading = self.drives.reading
        if reading is None:
            return None
        if reading.state != "ok":
            return set()
        return {device for drive in reading.drives for device in drive.devices}

    def drive_lines(self) -> list[str]:
        """For the evidence and the tools."""
        return [] if self.drives is None else self.drives.lines()

    async def _graphics_users(self) -> list[str]:
        """For the evidence. Only while the card answers: when its driver hangs, every question
        would leave one more process behind, and a card that sleeps is not woken."""
        state = await self.gpu_reader.read(wait_s=0)
        return await gpu_processes(self.containers) if state.state == "ok" else []

    def offline(self) -> bool:
        """Whether nothing outside answers just now."""
        return self.connection is not None and self.connection.state in ("doubt", "down")

    async def still_down(self, incident_id: int) -> str:
        """Whether a message that says "down" is still true when it can go out.

        Not for a problem that somebody closed by hand while its message waited for a broken
        channel: they know of it, and no "Recovered" follows. Nor for an internet outage that
        could not be told during it. Once it is over it must not wake anyone: the message
        about the end says all of it."""
        connection = self.connection
        try:
            incident = self.store.get_incident(incident_id)
        except KeyError:
            return "send"
        if incident.state is IncidentState.RESOLVED and self.store.failing_keys(incident_id):
            return "drop"  # what closes by itself has nothing left that fails
        if connection is None or not is_outage(incident):
            return "send"
        if INTERNET_KEY not in self.store.failing_keys(incident_id):
            return "drop"
        await connection.current(max_age_s=1)
        return "send" if connection.answered is False else "wait"

    def _connection(self) -> Outside | None:
        """The one look outside, shared by the checks that need its answer."""
        cfg = self.config.detectors.network
        self.connection: Connection | None = None
        self.connection_memory = Memory()
        if not cfg.enabled:
            return None
        with _storage_may_fail("read what is known about the connection"):
            self.connection_memory = Memory.load(self.store.meta(CONNECTION_META))
        if not cfg.internet:
            return None
        self.connection = Connection(self.connection_memory, cfg.internet_addresses)
        return Outside(self.connection)

    async def _freeable_on(self, disk: str) -> tuple[int, str]:
        return await self.disk_walker.freeable(disk)

    def _build_detectors(self) -> None:
        det = self.config.detectors
        outside = self._connection()
        editable = self.dashboard_checks.editable  # the detectors wait for the first check
        if det.probes.enabled and (self.config.probes or self.discovery.enabled or editable):
            self.probe_detector = HttpProbeDetector(
                self.all_probes(),
                self.client,
                self.store,
                interval_s=det.probes.interval_s,
                failures_to_open=det.probes.failures_to_open,
                timeout_s=det.probes.timeout_s,
                observe=self.metrics.probe_result,
                redact=self.redact,
                outside=outside,
                certificate=self._certificate,
                unverified=self.unverified_client,
                devices=Devices(self.store, det.vpn if det.vpn.enabled else None, outside),
            )
            self.detectors.append(self.probe_detector)
        if det.tls.enabled and (self.config.probes or self.discovery.enabled or editable):
            self.tls = TlsDetector(
                det.tls,
                lambda: [url for url, _ in self._website_severities()],
                severities=self._website_severities,
            )
            self.detectors.append(self.tls)
        if det.dns.enabled and (det.dns.names or editable):
            self.detectors.append(DnsDetector(det.dns, outside=outside))
        if det.resources.enabled:
            self.detectors.append(
                ResourcesDetector(
                    det.resources,
                    [],
                    marker_of=(
                        self.probe_detector.devices.marker_of
                        if self.probe_detector and self.probe_detector.devices
                        else None
                    ),
                    store=self.store,
                    close=self._close_quietly,
                    units=getattr(self.units, "unit_properties", None),
                    # The sentence names the Images page.
                    freeable=self._freeable_on if self.images is not None else None,
                    state_dir=str(self.config.server.state_dir),
                    # Its own CPU samples, but the dashboard's disks.
                    reader=VitalsReader(
                        disks=self.vitals_reader.disks, gpu=self.gpu_reader, gpu_wait_s=0
                    ),
                    journal=self.journal,
                    memory_users=lambda: describe_memory_users(
                        containers=self.containers, grew=self._memory_grew
                    ),
                    containers=self.containers,
                    redact=self.redact,
                    health=self.log_reads,
                    position=self.log_position,
                )
            )
            self.engine.ttl[f"{OOM_SOURCE}:"] = OOM_TTL_S
            self.detectors.append(
                GpuDetector(
                    det.resources,
                    self.gpu_reader,
                    self.store,
                    ttl_keys=self.engine.ttl_keys,
                    journal=self.journal,
                    redact=self.redact,
                    boot=boot_id(),
                    health=self.log_reads,
                    position=self.log_position,
                )
            )
        if det.storage.enabled:
            # Errors of file systems are events: nobody says when they are fixed.
            self.engine.ttl[EVENT_PREFIX] = EVENT_TTL_S
            self.detectors.append(
                StorageDetector(
                    det.storage,
                    self.storage_reader,
                    self.store,
                    self._close_quietly,
                    journal=self.journal,
                    redact=self.redact,
                    health=self.log_reads,
                    position=self.log_position,
                )
            )
        if det.drives.enabled:
            self.drives = DrivesDetector(
                det.drives,
                UDisks(redact=self.redact),
                self.store,
                ttl_keys=self.engine.ttl_keys,
                close=self._close_quietly,
            )
            self.detectors.append(self.drives)
        if det.sensors.enabled:
            self.sensors = SensorsDetector(
                det.sensors,
                SensorReader(),
                self.store,
                watched_drives=self._watched_drives,
                close=self._close_quietly,
            )
            self.detectors.append(self.sensors)
            self.vitals_reader.temperatures = self.sensor_views
        if det.crashes.enabled:
            self.engine.ttl[f"{CRASHES_SOURCE}:"] = CRASHES_TTL_S
            self.detectors.append(
                CrashesDetector(
                    det.crashes,
                    self.journal,
                    self.store,
                    self._close_quietly,
                    boot=boot_id(),
                    booted=boot_time(),
                    containers=self.containers,
                    redact=self.redact,
                    health=self.log_reads,
                    position=self.log_position,
                )
            )
        # The files of a container are those of its image, not of this computer.
        if det.accounts.enabled and not in_image():
            self.engine.ttl[f"{ACCOUNT_SOURCE}:"] = ACCOUNTS_TTL_S
            self.detectors.append(AccountsDetector(det.accounts, self.store, redact=self.redact))
        elif self.missing_config is None:
            switched_off(self.store, ACCOUNTS_META)
        if det.logins.enabled:
            self.engine.ttl[f"{LOGIN_SOURCE}:"] = LOGINS_TTL_S
            self.logins = LoginsDetector(
                det.logins,
                self.journal,
                self.store,
                redact=self.redact,
                health=self.log_reads,
                position=self.log_position,
            )
            self.detectors.append(self.logins)
        elif self.missing_config is None:  # defaults for a lost folder switch nothing off
            switched_off(self.store)
        if det.pressure.enabled:
            self.detectors.append(
                PressureDetector(
                    det.pressure,
                    self.store,
                    containers=self.containers,
                    grew=self._memory_grew,
                )
            )
        if det.network.enabled:
            self.detectors.append(
                NetworkDetector(
                    det.network,
                    connection=self.connection,
                    store=self.store,
                    close=self._close_quietly,
                    memory=self.connection_memory,
                )
            )
        if det.network.enabled and det.network.public_names:
            self.detectors.append(
                PublicNameDetector(
                    det.network, det.dns.public_resolvers, self.store, outside=outside
                )
            )
        if det.domains.enabled and det.domains.names:  # nothing is asked without a name
            self.detectors.append(DomainsDetector(det.domains, self.store))
        elif self.missing_config is None:  # defaults for a lost folder forget nothing
            publicname.forget(self.store)
        if det.journal.enabled and self.journal.available:
            self.detectors.append(
                JournalDetector(
                    det.journal,
                    self.journal,
                    self.store,
                    redact=self.redact,
                    health=self.log_reads,
                    kills_reported_elsewhere=det.resources.enabled and det.resources.oom,
                    xids_reported_elsewhere=det.resources.enabled,
                    storage_reported_elsewhere=det.storage.enabled,
                    crashes_reported_elsewhere=det.crashes.enabled,
                    position=self.log_position,
                )
            )
        # "Cannot read the system log" is reported again on every check while true. If nothing
        # reads any more (journalctl gone, the detectors switched off), it closes quietly.
        self.engine.ttl["monaitoring:journal"] = FALLBACK_JOURNAL_TTL_S
        reads_log = any(
            d.enabled for d in (det.journal, det.resources, det.storage, det.crashes, det.logins)
        ) or (det.systemd.enabled and det.systemd.user_units is not False)
        if reads_log and self.journal.available:
            self.detectors.append(JournalWatchDetector(self.log_reads))
        if self.containers is not None:
            # Also without a socket: the engine may start after monaitoring.
            self.container_check = ContainerDetector(
                det.containers,
                self.containers,
                self.store,
                self.topology.saw_containers,
                redact=self.redact,
                close=self._close_containers,
            )
            self.detectors.append(self.container_check)
        # "Cannot see systemd" is reported again on every check while true. If nothing checks
        # any more (detector switched off, the bus socket taken away), it closes quietly.
        self.engine.ttl[f"{SystemdWatchDetector.SOURCE}:systemd"] = FALLBACK_SYSTEMD_TTL_S
        if det.systemd.enabled and self.units is not None:
            if hasattr(self.units, "ping"):  # a source that connects, and can lose systemd
                # Until systemd answers we cannot see a unit come back: let reports expire.
                self.engine.ttl["systemd:"] = FALLBACK_SYSTEMD_TTL_S
                self.detectors.append(SystemdWatchDetector(self.units, self.engine.ttl))  # type: ignore[arg-type]
            self.detectors.append(UnitRecoveryDetector(self.units, self.store, det.systemd))
            self.unit_scan = UnitScanDetector(
                self.units, self.store, det.systemd, self.topology.saw_units, self.redact
            )
            self.detectors.append(self.unit_scan)
            self._build_user_units(self.unit_scan)
            if hasattr(self.units, "properties"):
                self.timers = TimersDetector(
                    self.units,  # type: ignore[arg-type]
                    self.store,
                    det.systemd,
                    self._close_quietly,
                )
                self.detectors.append(self.timers)
        else:
            # Nothing sees a unit come back, and the `OnFailure=` hook still reports: let
            # the reports expire. Without D-Bus this happens only without tasks (tests).
            if det.systemd.enabled:
                log.warning("systemd detectors off; failed-unit incidents expire after 1 h")
            self.engine.ttl["systemd:"] = FALLBACK_SYSTEMD_TTL_S

        power = det.power
        if power.enabled and (power.nut or power.apcupsd or power.battery is not False):
            self.power = PowerDetector(det.power, self.store, boot=boot_id(), redact=self.redact)
            self.detectors.append(self.power)
        if det.machines.libvirt:
            self.machines = MachineDetector(det.machines, self.store, redact=self.redact)
            self.detectors.append(self.machines)
        if det.vpn.enabled:
            network = det.network
            self.detectors.append(
                VpnDetector(
                    det.vpn,
                    self.store,
                    self._close_quietly,
                    elsewhere=network.vpn_interfaces if network.enabled else [],
                    outside=outside,
                    redact=self.redact,
                )
            )
        if det.upkeep.enabled:
            self.upkeep = UpkeepDetector(
                det.upkeep,
                self.store,
                close=self._close_quietly,
                clock=clock.MEASUREMENTS,
                timedate=clock.read_timedate,
                restart=RestartReader(image=in_image()),
                booted=boot_time,
                connection=lambda: self.connection.state if self.connection else "unknown",
                image=in_image(),
            )
            self.detectors.append(self.upkeep)
            upkeep = self.upkeep
            self.updates = UpdatesDetector(
                det.upkeep,
                self.store,
                close=self._close_quietly,
                reader=UpdatesReader(self.config.server.state_dir.resolve() / "updates"),
                offset=lambda: upkeep.offset,
                redact=self.redact,
                image=in_image(),
            )
            self.detectors.append(self.updates)
            if det.upkeep.new_version:
                self.newversion = NewVersion(self.store, image=in_image())
        # Your own checks: a folder that is not there is silence, so it is cheap to add.
        self.checks_detector = ChecksDetector(
            self.config.checks,
            self.config.server.state_dir,
            client=self.client,
            redact=self.redact,
            store=self.store,
            close=self._close_quietly,
        )
        self.detectors.append(self.checks_detector)
        # Last: it needs no source that could be missing.
        self.detectors.append(JobsDetector(self.jobs, self.close_gone_jobs))

    def _build_user_units(self, scan: UnitScanDetector) -> None:
        """Services of normal users. Only with the real systemd: logind is asked over the
        same bus."""
        cfg = self.config.detectors.systemd
        if cfg.user_units is False or not isinstance(self.units, DbusUnits):
            return
        units = UserUnitsDetector(
            cfg,
            self.journal,
            self.store,
            self._close_quietly,
            managers=lambda: scan.user_managers,
            logind=user_units.read_lingering,
            boot=boot_id(),
            booted=boot_time(),
            health=self.log_reads,
        )
        self.detectors.append(units)
        self._build_user_containers(units)

    def _build_user_containers(self, units: UserUnitsDetector) -> None:
        """Containers of normal users: the same users and the same switch as their services."""
        engines = self.container_check
        if engines is None:
            return
        self.user_containers = UserContainersDetector(
            self.config.detectors.containers,
            units,
            self.journal,
            self.store,
            self._close_quietly,
            engine_ids=engines.ids,
            redact=self.redact,
            boot=boot_id(),
            booted=boot_time(),
            health=self.log_reads,
        )
        self.detectors.append(self.user_containers)

    def _user_container_units(self) -> dict[str, str]:
        found = self.user_containers
        return found.units_of if found else {}

    def ups_views(self) -> list[UpsView]:
        return [] if self.power is None else self.power.views()

    def power_lines(self) -> list[str]:
        """For the AI: how the UPS and the battery are."""
        return [] if self.power is None else self.power.lines()

    def machine_lines(self) -> list[str]:
        """For the AI: the virtual machines that are not running, from libvirt."""
        return [] if self.machines is None else self.machines.lines()

    def upkeep_lines(self) -> list[str]:
        """For the AI: a wrong clock and a needed restart."""
        if self.upkeep is None:
            return []
        lines = [self.upkeep.clock_line(), self.upkeep.restart_line(utcnow())]
        return [line for line in lines if line]

    def hints(self) -> list[str]:
        """What is left to set up, for the overview page."""
        hints = []
        if self.missing_config is not None:
            hints.append(
                f"There is no config file {self.missing_config}, so monaitoring runs with its "
                "defaults: it watches this host but sends no messages. Put a file config.yaml "
                f"into the folder that is mounted at {self.missing_config.parent} (with "
                "compose.yaml: the folder config next to it), then restart the container."
            )
        advice = next((r.advice for r in self.log_reads if r.advice), "")
        if advice:
            hints.append(f"monaitoring cannot read the system log. {advice}")
        if advice := getattr(self.units, "advice", ""):
            blind = (
                "monaitoring cannot ask systemd, so it sees no failed services, mounts or timers."
            )
            hints.append(f"{blind} {advice}")
        return hints

    def coverage(self, names: bool = True) -> coverage.Coverage:
        return coverage.collect(self, names=names)

    def log_learning_until(self) -> datetime | None:
        """While the journal detector learns what is usual here, when that ends."""
        found = next((d for d in self.detectors if isinstance(d, JournalDetector)), None)
        return found.learning_until(utcnow()) if found else None

    def claude_code_providers(self) -> list[tuple[str, ClaudeCodeProvider]]:
        """Every claude-code provider in use, labelled like Settings shows it."""
        found = []
        for tier in (1, 2):
            for i, (_, p) in enumerate(self.diagnoser.chain(tier)):
                if isinstance(p, ClaudeCodeProvider):
                    found.append((f"tier {tier}" + (f" fallback {i}" if i else ""), p))
        return found

    async def check_claude_code(self) -> None:
        """At startup: say plainly what a claude-code provider is missing (the CLI, the seed,
        a login), once, instead of leaving it to a silent failover at the first incident."""
        for label, p in self.claude_code_providers():
            await p.probe()
            st = p.status()
            if st["problems"]:
                self.claude_problem = st["hint"] or "; ".join(st["problems"])
                log.warning(
                    "claude-code (%s): %s. %s", label, "; ".join(st["problems"]), st["hint"] or ""
                )
            else:
                log.info("claude-code (%s): %s %s", label, st["cli"], st["version"] or "")

    def end_waiting_requests(self) -> None:
        """For a stop, before the server waits for its requests: the live streams and the
        test of the models would hold it up, and be cut off with a trace."""
        self.bus.close()
        if self.model_test is not None:
            self.model_test.cancel()

    async def test_models(self) -> list[ModelTest]:
        """Ask every model one tiny question, all at once and past the line of the
        explanations. Nothing is stored or counted. An answer ends what an earlier failure
        left on the dashboard."""

        async def one(tier: int, fallback: int, provider: Provider) -> ModelTest:
            started = time.monotonic()
            try:
                async with asyncio.timeout(MODEL_TEST_S):
                    error = await word_error(lambda: provider, self.redact)
            except TimeoutError:
                error = (
                    f"no answer within {MODEL_TEST_S:g} s. A model at home may still be "
                    "loading: press Test again."
                )
            return ModelTest(
                tier=tier,
                fallback=fallback,
                provider=provider.name,
                model=provider.model,
                ok=error is None,
                error=error,
                seconds=round(time.monotonic() - started, 1),
            )

        results = await asyncio.gather(
            *(
                one(tier, i, provider)
                for tier in (1, 2)
                for i, (_, provider) in enumerate(self.diagnoser.chain(tier))
            )
        )
        self.diagnoser.failed -= {r.tier for r in results if r.ok}
        claude = [r.ok for r in results if r.provider == "claude-code"]
        if claude and all(claude):
            self.claude_problem = ""
        return results

    async def units_still_broken(self, incident_id: int) -> list[str]:
        """Units of an incident that the next systemd scan would report again: still in
        `failed`, or still crash-looping. Resolving such an incident by hand would only open
        a new one, with a new push, 30 seconds later."""
        scan = self.unit_scan
        if scan is None or self.units is None:
            return []  # no scan, nothing reopens it
        broken: list[str] = []
        for key in self.store.failing_keys(incident_id):
            source, _, unit = key.partition(":")
            if is_ignored(unit, self.config.detectors.systemd.ignore_units):
                continue
            if source == "systemd" and await self.units.unit_state(unit) == "failed":
                broken.append(unit)
            elif source == scan.RESTART_SOURCE and unit in scan.looping:
                broken.append(unit)
        return broken

    def timers_still_broken(self, incident_id: int) -> list[str]:
        """Timers of an incident that the next look would report again."""
        broken = self.timers.broken if self.timers is not None else set()
        keys = self.store.failing_keys(incident_id)
        return [
            unit
            for source, _, unit in (key.partition(":") for key in keys)
            if source == TIMER_SOURCE and unit in broken
        ]

    # -- jobs that are expected to report ------------------------------------------------

    async def tell_job(self, name: str) -> None:
        """A report changed a job: its problem, or its end, is told at once."""
        row = self.store.job(name)
        if row and (signal := self.jobs.signal(row, utcnow())):
            await self.emit(signal)
        self.bus.publish("jobs", {})

    def close_gone_jobs(self) -> None:
        """A job that was forgotten or left the config: its problem ends without a
        message (an on-call page is resolved)."""
        names = {row.name for row in self.store.jobs()}
        for incident_id, key, subject in self.store.active_failing_keys(f"{JOB_SOURCE}:"):
            if subject not in names:
                note = "this job is not watched any more"
                self._close_gone(incident_id, key, subject, note)

    def _close_gone(self, incident_id: int, key: str, subject: str, note: str) -> None:
        """`_close_quietly` for something that is gone for good: an alert that still waits
        for its diagnosis would say "down" about it, so it is not sent."""
        events = self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())
        if self.store.get_incident(incident_id).state is IncidentState.RESOLVED:
            self.outbox.drop_held(incident_id)
        for event in events:
            self.dispatch(event)
        self.bus.publish("incident", {"id": incident_id})

    # -- what is not watched any more ----------------------------------------------------

    def close_unwatched(self) -> None:
        """Close the open problems of what nothing looks after any more: it left the config,
        its check is switched off, or its proxy route is gone. Without "Recovered". Called at
        the start and after each look at the proxies: nothing else changes while we run."""
        if self.missing_config is not None:
            return  # a folder that is not mounted must not wipe the open problems
        with _storage_may_fail("close the problems of what is not watched any more"):
            for incident_id, key, subject, why in self._unwatched():
                log.info("#%d: %s is %s", incident_id, key, why)
                self._close_gone(incident_id, key, subject, why)

    def _unwatched(self) -> list[tuple[int, str, str, str]]:
        """(incident, key, subject, why) of every open problem that nobody looks after."""
        det = self.config.detectors
        known = {s for cls in DETECTOR_CLASSES for s in getattr(cls, "sources", ())}
        # Checks that are on but have nothing to look at do not run.
        empty = {"probe:": det.probes.enabled, "tls:": det.tls.enabled, "dns:": det.dns.enabled}
        empty["address:"] = det.network.enabled
        apps = {a.name for a in self.config.apps}
        kept_long = {
            (incident_id, key)
            for incident_id, key, _ in self.store.stale_failing(
                ["probe:", "tls:"], utcnow() - timedelta(seconds=ROUTE_KEPT_S)
            )
        }
        proxies_ok = self.discovery.looked and not self.discovery.errors
        missing: dict[str, float] = {}
        found: list[tuple[int, str, str, str]] = []
        for incident_id, key, subject in self.store.active_failing_keys(""):
            if key.startswith("app:"):
                if key.split(":", 2)[1] not in apps:
                    found.append((incident_id, key, subject, APP_GONE))
                continue
            source = next((s for s in known if key.startswith(s)), None)
            if source is None:
                continue  # "job:" and "monaitoring:" have rules of their own
            running = [d for d in self.detectors if source in getattr(d, "sources", ())]
            if running:
                reasons = [
                    ask(key) if (ask := getattr(d, "not_watched", None)) else None for d in running
                ]
                why = reasons[0] if all(reasons) else None
            elif source == "systemd:":
                why = None  # the `OnFailure=` hook still reports: these expire
            else:
                why = NOT_IN_CONFIG if empty.get(source) else CHECK_OFF
            ignored = source == "tls:" and key.removeprefix("tls:") in {
                f"{host}:{port}" for host, port in self._ignored_certificates()
            }
            if why and ignored:
                why = TLS_IGNORED  # no route of a proxy brings it back
            elif why == NOT_IN_CONFIG and source in ("probe:", "tls:") and self.discovery.enabled:
                report = self.store.last_details(incident_id, source[:-1], subject)
                if not proxies_ok:
                    why = None
                elif self._ignored_host(source, subject, str(report.get("url") or "")):
                    why = HOST_IGNORED
                elif not report.get(CONFIGURED):
                    now = self._clock()
                    since = missing[key] = self._route_missing.get(key, now)
                    gone = (incident_id, key) in kept_long and now - since >= ROUTE_MISSING_S
                    why = ROUTE_GONE if gone else None
            if why:
                found.append((incident_id, key, subject, why))
        self._route_missing = missing
        return found

    def _ignored_host(self, source: str, subject: str, url: str) -> bool:
        """Whether this website or certificate is one that `ignore` of a proxy leaves out."""
        if source == "tls:":
            return self.discovery.ignores_host(subject.rpartition(":")[0])
        if "." in subject and self.discovery.ignores_host(subject):
            return True
        # A short name ("jellyfin") does not say the host: the address it was checked at does.
        return bool(url) and self.discovery.ignores(subject, url)

    def jobs_still_broken(self, incident_id: int) -> list[str]:
        """Jobs of an incident that the next look would report again."""
        broken = []
        for key in self.store.failing_keys(incident_id):
            source, _, name = key.partition(":")
            row = self.store.job(name) if source == JOB_SOURCE else None
            if row and self.jobs.verdict(row, utcnow()).problem:
                broken.append(name)
        return broken

    def job_of_ping(self, request: Request, token: str) -> str:
        """The job of a token in /ping/TOKEN. Wrong ones are counted per address and slowed
        down. Unlike with the admin token a right one always counts: one wrong line in a
        crontab must not make every other job of that computer look late, and somebody who
        guessed a token could only report about its job. Never logs the token."""
        if token and (name := self.jobs.job_of_token(token)) is not None:
            return name
        address = self.auth.client_address(request)
        key = counted_as(address)
        if wait := self.ping_guesses.wait(key):
            raise HTTPException(429, "too many wrong tokens", headers={"Retry-After": str(wait)})
        if token and self.ping_guesses.add(key) <= MAX_WRONG:
            log.warning("ping with a wrong token from %s", address)
        raise HTTPException(404, "not found")

    # One behaviour for the buttons of the dashboard and the links in messages.
    def acknowledge(self, incident_id: int, actor: str) -> None:
        self.store.set_ack(incident_id, actor, self.now())
        self.bus.publish("incident", {"id": incident_id})

    def mute_until(self, incident_id: int, until: datetime, actor: str) -> None:
        self.store.mute_incident(incident_id, until, actor)
        self.outbox.mute_held()
        self.bus.publish("incident", {"id": incident_id})

    def open_link(self, request: Request, token: str) -> Response:
        """The page of `/a/LINK`; a POST does what the link is for. Nothing here waits, so
        two requests cannot both do it."""
        try:
            sign, find = self.auth.sign_link, self.store.get_incident
            if link := message_links.read(token, sign, find, utcnow()):
                if not link.usable:
                    return _link_page(message_links.TOO_OLD)
                return _link_page(self._answer_link(link, press=request.method == "POST"))
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return _link_page(message_links.CANNOT_SAVE)
        # A right link is never held back: behind a proxy, everybody has one address.
        address = self.auth.client_address(request)
        key = counted_as(address)
        if wait := self.link_guesses.wait(key):
            return _link_page(message_links.SLOW_DOWN, {"Retry-After": str(wait)})
        if token and self.link_guesses.add(key) <= MAX_WRONG:
            log.warning("wrong link of a message from %s", address)
        return _link_page(message_links.NOT_OURS)

    def _answer_link(self, link: message_links.Link, *, press: bool) -> message_links.Page:
        now = self.now()
        ident = link.incident_id
        incident = self.store.get_incident(ident, now)

        def page(text: str, status: int = 200, button: str = "") -> message_links.Page:
            title = self.redact(incident.title)
            return message_links.Page(status, text, title, button, f"../incidents/{ident}")

        if incident.state not in message_links.ACTIVE:
            return page("This problem is over already. There is nothing to do.")
        if link.action == message_links.SEEN:
            if not incident.ack_by and not press:
                return page(
                    "Say that you have seen it, and its reminders stop for 7 days.",
                    button="I have seen it",
                )
            if not incident.ack_by:
                self.acknowledge(ident, message_links.ACTOR)
                self.store.add_link_press(
                    ident, LinkPress(ts=now, action=link.action, end=link.end)
                )
            if incident.ack_by not in (None, message_links.ACTOR):  # on the dashboard
                return page("This problem is marked as seen already. There is nothing to do.")
            return page(
                "You said that you have seen it. There are no reminders in the 7 days after that."
            )

        def quiet() -> message_links.Page:
            until = incident.muted_until
            text = message_links.until_text(until, now) if until and until > now else ""
            return page(f"Quiet {text}." if text else "This problem is muted.")

        target = now + message_links.MUTE_FOR
        used = any(
            p.action == link.action and p.end == link.end for p in self.store.link_presses(ident)
        )
        if incident.muted_until and incident.muted_until >= target:
            return quiet()
        if used:  # one link mutes once, also after somebody unmuted
            if incident.muted:
                return quiet()
            return page(
                "This link was used already, and the problem is not muted now. Open the "
                "dashboard to mute it again."
            )
        if incident.severity is Severity.CRITICAL:
            return page(
                "This problem is critical, so a link cannot mute it. Open the dashboard to "
                "mute it.",
                409,
            )
        if not press:
            return page(
                "Mute this problem, and there are no messages about it for 8 hours, unless it "
                "becomes critical.",
                button="Mute for 8 hours",
            )
        self.mute_until(ident, target, message_links.ACTOR)
        self.store.add_link_press(
            ident, LinkPress(ts=now, action=link.action, until=target, end=link.end)
        )
        incident = self.store.get_incident(ident, now)
        return quiet()

    async def ping(
        self, name: str, action: str, run: str | None, body: bytes, truncated: bool
    ) -> None:
        """One request to /ping/TOKEN: `action` is "", "start", "fail", "log" or a number."""
        output = ""
        if body:
            redact, tokens = self.redaction(), self.jobs.tokens()
            output = await asyncio.to_thread(
                functools.partial(clean_output, body, redact, truncated=truncated, tokens=tokens)
            )
        now = utcnow()
        self.jobs.look(now)
        self.jobs.declare(name, now, every_s=None, grace_s=None, max_runtime_s=None, severity=None)
        if action == "start":
            self.store.start_job_run(name, run, now)
        elif action == "log":
            row = self.store.job(name)
            said = "\n".join(t for t in (row.pending_output if row else "", output) if t)
            said = said[-MAX_OUTPUT_BYTES:]
            if output:
                self.store.update_job(name, pending_output=said, last_output=said)
        else:
            code = int(action) if action.isdigit() else None
            self.store.end_job_run(
                name,
                run,
                now,
                exit_code=code,
                failed=action == "fail" or bool(code),
                duration_s=None,
                output=output,
            )
        await self.tell_job(name)

    async def job_report(self, report: JobReport) -> JobAnswer:
        """What `monaitoring job` sends."""
        output = ""
        if report.output:
            redact, tokens = self.redaction(), self.jobs.tokens()
            data = report.output.encode("utf-8", errors="replace")
            output = await asyncio.to_thread(
                functools.partial(
                    clean_output, data, redact, tokens=tokens, max_lines=MAX_OUTPUT_LINES
                )
            )
        now = utcnow()
        self.jobs.look(now)
        new = self.jobs.declare(
            report.name,
            now,
            every_s=report.every_s,
            grace_s=report.grace_s,
            max_runtime_s=report.max_runtime_s,
            severity=report.severity,
        )
        if report.unit:
            self.jobs.units[report.name] = report.unit
        else:
            self.jobs.units.pop(report.name, None)
        if report.event == "start":
            self.store.start_job_run(report.name, report.run, now)
        else:
            self.store.end_job_run(
                report.name,
                report.run,
                now,
                exit_code=report.exit_code,
                failed=report.exit_code != 0,
                duration_s=report.duration_s,
                output=output,
            )
        await self.tell_job(report.name)
        row = self.store.job(report.name)
        every = self.jobs.numbers(row).every_s if row else None
        return JobAnswer(new=new, every_s=every)

    def app_for_token(self, token: str) -> AppConfig | None:
        digest = _hash(token)
        for known, app in self._app_tokens.items():
            if hmac.compare_digest(known, digest):
                return app
        return None

    def allow_event(self, app_name: str, limit_per_min: int) -> bool:
        now = time.monotonic()
        hits = self._app_hits.setdefault(app_name, deque())
        while hits and now - hits[0] > 60:
            hits.popleft()
        if len(hits) >= limit_per_min:
            return False
        hits.append(now)
        return True

    def redact(self, text: str) -> str:
        return self.redaction()(text)

    def _website_severities(self) -> list[tuple[str, Severity]]:
        """(url, severity) of every website whose certificate is checked. A route of a proxy
        without a check of its own has the severity of the discovery settings."""
        found = [(str(p.url), p.severity) for p in self.all_probes() if p.tls == "verify"]
        # The route of a website with `tls: ignore` is left out too.
        checked = https_targets(url for url, _ in found) | self._ignored_certificates()
        for host in self.discovery.hosts:
            url = f"https://{host}/"
            if not https_targets([url]) <= checked:
                found.append((url, self.discovery.host_severity.get(host, Severity.MAJOR)))
        return found

    def _ignored_certificates(self) -> set[tuple[str, int]]:
        """(host, port) that only websites with `tls: ignore` lead to."""
        probes = self.all_probes()
        ignored = https_targets(str(p.url) for p in probes if p.tls == "ignore")
        return ignored - https_targets(str(p.url) for p in probes if p.tls == "verify")

    async def _certificate(self, host: str, port: int) -> tuple[str, bool] | None:
        """For a website check that failed on the certificate of `host`: (cause marker,
        expired). When the certificate check has not reported that yet, it looks now and
        is heard first, so that the first message names every site."""
        tls = self.tls
        if tls is None or (found := await tls.certificate(host, port)) is None:
            return None
        target = f"{host}:{port}"
        async with self._certificate_look:  # twelve websites fail in the same second
            if (
                tls.reported.get(target) != found
                and (host, port) in tls.targets(host)
                and time.monotonic() - self._certificate_looked >= CERTIFICATE_LOOK_S
            ):
                self._certificate_looked = time.monotonic()
                try:
                    await self.emit_together(await tls.check())
                except Exception:  # the website's own result must not be lost with it
                    log.exception("the certificate check for %s failed", target)
        return found

    def address_looks(self) -> Mapping[str, tuple[datetime, bool]]:
        looks = (d.looks for d in self.detectors if isinstance(d, PublicNameDetector))
        return next(looks, {})

    def dns_looks(self) -> Mapping[str, tuple[datetime, bool]]:
        """DNS name -> when it was looked up last and whether that worked."""
        return next((d.looks for d in self.detectors if isinstance(d, DnsDetector)), {})

    async def emit(self, signal: Signal) -> None:
        await self._emit([signal])

    async def emit_together(self, signals: list[Signal]) -> None:
        """Signals that are about one another: each message is written from the incident
        with all of them in it."""
        await self._emit(signals, before_dispatch=lambda: None)

    async def _emit(
        self, signals: list[Signal], before_dispatch: Callable[[], None] | None = None
    ) -> None:
        # The engine is synchronous, so signals cannot interleave on the event loop.
        was_saving = self.store.write_error is None
        try:
            events: list[Event] = []
            try:
                for signal in signals:
                    events += self._process(signal)
                if before_dispatch is not None:
                    before_dispatch()
                    events = [
                        e.with_diagnosis(e.diagnosis, self.store.get_incident(e.incident.id))
                        for e in events
                    ]
            finally:
                # The engine counts the user as told: what it returned goes out even when
                # a later signal could not be saved.
                for event in events:
                    self.dispatch(event)
        finally:
            # Tell at once when saving stops; the sweep does the retries, so that a slow
            # notifier does not hold up every later signal.
            if was_saving and self.store.write_error is not None:
                await self.storage.update()

    def _process(self, signal: Signal) -> list[Event]:
        # Cleaned here, once, before anything is stored, shown or sent. `source` and
        # `subject` stay as they are: they are the identity of the problem.
        redact = self.redaction()
        details = redact.data(signal.details)
        if signal.status is SignalStatus.FAILING and signal.key in self._configured:
            details = details | {CONFIGURED: True}
        signal = signal.model_copy(
            update={
                "message": redact(signal.message),
                "title": redact(signal.title),
                "details": details,
            }
        )
        if self._waits_for_power(signal):
            events = []
        else:
            events = self.engine.process(signal)
        if signal.source == "power":
            self._note_held()
        self.metrics.signals.labels(signal.source, signal.status.value).inc()
        if signal.status is SignalStatus.FAILING or events:
            self.bus.publish("signal", {"key": signal.key, "status": signal.status.value})
        return events

    # -- a power failure (powerhold.py) --------------------------------------------------

    def _waits_for_power(self, signal: Signal) -> bool:
        """While the power is gone, a new failure of something outside of this computer
        opens nothing: it is noted in the power incident."""
        if self.power is None or signal.severity is Severity.INFO:
            return False
        hold = self.power.hold
        if signal.status is SignalStatus.OK:
            hold.answers(signal)
            return False
        if not hold.holding() or signal.source == "power":
            return False
        if self.store.find_active_by_key(signal.key, info=False) is not None:
            return False  # it failed before: as always
        if not hold.outage(signal, self._outside):
            return False
        self._note_held()
        return True

    def _outside(self, signal: Signal) -> bool:
        """Whether it is about something outside of this computer."""
        if signal.source in ("network", "vpn"):
            return True
        if signal.source == "dns":
            return resolver_elsewhere()
        if signal.source == "probe" and self.probe_detector is not None:
            return self.probe_detector.elsewhere(signal.subject)
        return signal.outside

    def _note_held(self) -> None:
        """Into the history of the power incident, when there is one by now."""
        if self.power is None or not (self.power.hold.held and self.power.hold.holding()):
            return
        found = self.power.hold.incident  # recovered by now
        try:
            for incident_id, _key, _subject in self.store.active_failing_keys("power:"):
                if is_power_failure(self.store.get_incident(incident_id)):
                    found = incident_id
                    break
        except sqlite3.DatabaseError as exc:  # the message of the power failure still goes
            if not is_storage_error(exc):
                raise
            return
        if found is not None:
            self.power.hold.note(found)

    # -- monaitoring itself --------------------------------------------------------------

    async def report_checks(self) -> None:
        """One incident for the checks and loops that stopped working; it closes when they
        work again. Writes nothing while nothing changes."""
        broken = {b.check: b for b in self.selfwatch.broken()}
        prefix = f"monaitoring:{CHECK_SUBJECT}"
        reported = {
            subject.removeprefix(CHECK_SUBJECT): (incident_id, key, subject)
            for incident_id, key, subject in self.store.active_failing_keys(prefix)
        }
        signals: list[Signal] = []
        for name, check in broken.items():
            if name not in reported:
                log.warning("%s: %s", check.title, check.error)
                signals.append(self._check_signal(name, SignalStatus.FAILING, check))
        for name, (incident_id, key, subject) in reported.items():
            if name in broken:
                continue
            if name not in self.selfwatch.names():
                self._close_quietly(incident_id, key, subject, "this check is switched off now")
            elif self.selfwatch.healthy(name):
                signals.append(self._check_signal(name, SignalStatus.OK))
        incidents = {incident_id for incident_id, _key, _subject in reported.values()}
        await self._emit(signals, functools.partial(self._title_checks, incidents))

    def _close_containers(self, names: set[str], note: str) -> None:
        """Containers that are not waited for any more: stopped on purpose, or of an engine
        that was removed."""
        found = self.store.active_failing_keys("container:")
        found += self.store.active_failing_keys("container-none:")
        for incident_id, key, subject in found:
            if subject in names:
                self._close_quietly(incident_id, key, subject, note)

    def _close_quietly(self, incident_id: int, key: str, subject: str, note: str) -> None:
        """For something that is not watched any more. Nobody hears "Recovered"."""
        for event in self.engine.close_without_recovery(incident_id, key, subject, note, utcnow()):
            self.dispatch(event)
        self.bus.publish("incident", {"id": incident_id})

    def _check_signal(
        self, name: str, status: SignalStatus, check: BrokenCheck | None = None
    ) -> Signal:
        return Signal(
            source="monaitoring",
            subject=f"{CHECK_SUBJECT}{name}",
            status=status,
            # The error is what the incident page shows: its timeline lists the messages.
            message=f"{check.title}: {check.error}" if check else "the check works again",
            severity=Severity.MAJOR,
            cause_marker=CHECKS_MARKER,  # several at once are one incident
        )

    def _title_checks(self, was_open: set[int]) -> None:
        """The title names the one check that is broken, or says that there are several.
        When all work again it is about all of them, as the "Recovered" push will be."""
        failing: dict[int, list[str]] = {}
        for incident_id, _key, subject in self.store.active_failing_keys(
            f"monaitoring:{CHECK_SUBJECT}"
        ):
            failing.setdefault(incident_id, []).append(subject.removeprefix(CHECK_SUBJECT))
        titles = {
            incident_id: title_of(names[0]) if len(names) == 1 else CHECKS_TITLE
            for incident_id, names in failing.items()
        }
        for incident_id in was_open - failing.keys():
            if len(self.store.subjects_of(incident_id)) > 1:
                titles[incident_id] = CHECKS_TITLE
        for incident_id, title in titles.items():
            if self.store.get_incident(incident_id).title != title:
                self.store.set_title(incident_id, title)

    async def selfcheck_forever(self) -> None:
        while True:
            await asyncio.sleep(SELFCHECK_INTERVAL_S)
            try:
                await self.report_checks()
                self.metrics.loop_done("selfcheck")
            except Exception as exc:
                if self.metrics.loop_failed("selfcheck", exc):
                    log.exception("could not report on the checks")

    def background(self) -> list[asyncio.Task[None]]:
        """Start every check and loop, watched and started again if it ends."""
        tasks: list[asyncio.Task[None]] = []

        def loop(name: str, run: Callable[[], Awaitable[object]]) -> None:
            tasks.append(asyncio.create_task(supervise(self.selfwatch, name, run), name=name))

        def passing(name: str, run: Callable[[], Awaitable[object]], interval_s: float) -> None:
            self.selfwatch.watch(name, interval_s=interval_s)
            loop(name, run)

        def running(name: str, run: Callable[[], Awaitable[object]]) -> None:
            self.selfwatch.watch(name, passes=False)
            loop(name, run)

        for d in self.detectors:
            # A probe may take as long as its `timeout_s` says, which has no upper bound.
            slow = d.longest_s if isinstance(d, HttpProbeDetector) else 0
            self.selfwatch.watch(d.name, interval_s=d.interval_s, slow_s=slow)
            limit = check_limit(d.interval_s, slow)
            loop(
                d.name,
                functools.partial(
                    run_periodic,
                    d,
                    self.emit,
                    self.metrics.detector_run,
                    limit,
                    emit_together=self.emit_together,
                ),
            )
        for channel in ("", *self.outbox.notifiers):
            self.selfwatch.watch("outbox", part=channel)
        loop(OUTBOX_TASK, self.outbox.run_forever)
        passing("sweep", self.sweep_forever, SWEEP_INTERVAL_S)
        passing("vitals", self.vitals_forever, 15)
        passing("selfcheck", self.selfcheck_forever, SELFCHECK_INTERVAL_S)
        running("prune", self.prune_forever)
        running("history", self.history_forever)
        running("listeners", self.listeners_forever)
        config = self.config
        if self.discovery.enabled:
            running("discovery", self.discovery_forever)
        if config.digest.enabled:
            running("digest", self.digest_forever)
        if config.heartbeat.url or config.heartbeat.url_file:
            running("heartbeat", self.heartbeat_forever)
        if self.nixos is not None:
            running("nixos", self.nixos.refresh_forever)
        if self.images is not None:
            running("images", self.images.run_forever)
        if self.newversion is not None:
            running("newversion", self.newversion.run_forever)
        return tasks

    async def check_storage(self) -> None:
        """Try a write; tell the notifiers directly if saving stopped or started again."""
        self.store.check_writable()
        if self.store.write_error is None:
            unqueued, self._unqueued = self._unqueued, []
            for event in unqueued:
                self._enqueue_again(event)
        await self.storage.update()

    def _enqueue(self, event: Event, not_before: datetime | None = None) -> int:
        try:
            return self.outbox.enqueue(event, not_before=not_before)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            # The engine already counts the user as told, so nothing else would push this.
            log.error("could not queue the push for #%d; kept in memory", event.incident.id)
            self._unqueued.append(event)
            return 0

    def _enqueue_again(self, event: Event) -> None:
        try:
            incident = self.store.get_incident(event.incident.id)
        except KeyError:
            log.info("#%d is gone; its unsent push is dropped", event.incident.id)
            return
        down = (
            EventKind.OPENED,
            EventKind.REOPENED,
            EventKind.ESCALATED,
            EventKind.FLAPPING,
            EventKind.IMPROVED,
        )
        # "Down" after the user heard "recovered", or the other way round, would be wrong.
        stale = (event.kind in down and incident.user_state is not UserState.DOWN) or (
            event.kind is EventKind.RECOVERED and incident.user_state is not UserState.RECOVERED
        )
        if stale:
            log.info("#%d changed since; its unsent %s push is dropped", incident.id, event.kind)
            return
        self._enqueue(event)

    # -- delivery and diagnosis ----------------------------------------------------------

    def dispatch(self, event: Event) -> None:
        """Hand an engine event to the outbox, where a new incident's push waits for its
        diagnosis. News about that incident first sends the waiting push, so that nothing
        newer is held up behind it. A failure that is only seen again (UPDATED) or got worse
        does not: the push keeps waiting, with what has joined the incident since."""
        inc_id = event.incident.id
        if event.kind is not EventKind.BASELINE or event.notify:
            self._count_event(event)
        if event.kind is not EventKind.BASELINE:
            again = event.kind in (EventKind.UPDATED, EventKind.ESCALATED)
            self._release(inc_id, None, send=not again)
        if event.kind is EventKind.BASELINE and event.settle is not None:
            self._settled(event)
            self.bus.publish("incident", {"id": inc_id, "kind": event.kind.value})
            return
        # No model is asked by itself about `info`; the button on the page still works.
        # Nor about "no internet": the message says what is wrong, and a model that is
        # outside cannot be reached.
        starts = (
            event.kind in (EventKind.OPENED, EventKind.REOPENED)
            and event.incident.severity is not Severity.INFO
            and not asks_no_model(event.incident)
        )
        if starts and self.diagnoser.enabled:
            latest = self.store.latest_diagnosis(inc_id)
            known = latest.result if latest else None
            # An "opened" can be late: the problem was held, and is explained already.
            fresh = latest is None or (event.kind is EventKind.OPENED and known is None)
            # Hold only while a diagnosis is actually on its way; a reopen of an incident
            # that was already diagnosed goes out at once, with the known cause.
            coming = inc_id in self._running or fresh
            # The daily limit leaves nobody to ask: no point in waiting, say why instead.
            left_out = ""
            if fresh and inc_id not in self._running:
                left_out = self.diagnoser.left_out_now(utcnow()) or ""
            if event.notify and left_out:
                self._enqueue(replace(event, note=left_out))
            elif event.notify:
                later = self._wait_for_answer() if coming else None
                self._enqueue(event.with_diagnosis(known, event.incident), later)
            if fresh and not event.quiet:  # settling: diagnosed when the period ends
                self.start_investigation(inc_id)
        else:
            later = None
            if event.kind is EventKind.ESCALATED and self.diagnoser.enabled:
                # For whom this is the first message: it waits for an answer on its way.
                later = self._wait_for_answer() if inc_id in self._running else None
                event = replace(event, note=self.diagnoser.left_out_note(inc_id))
            self._enqueue(event, later)
            # Without an AI (else `starts` took the other way): the page gets the end of
            # the log all the same, and the message does not wait for it.
            if starts and not event.quiet:
                self._collect_by_itself(event.incident)
            elif event.kind is EventKind.BASELINE and not self.diagnoser.enabled:
                # What was broken before the first start, the worst first.
                for incident_id in event.incident_ids:
                    with contextlib.suppress(KeyError):
                        self._collect_by_itself(self.store.get_incident(incident_id))
        self.bus.publish("incident", {"id": inc_id, "kind": event.kind.value})

    def _wait_for_answer(self) -> datetime | None:
        """Until when a message waits for the AI, from now on."""
        wait = self.config.diagnosis.notify_wait_s  # at most a day (config.py)
        return utcnow() + timedelta(seconds=wait) if wait > 0 else None

    def _settled(self, event: Event) -> None:
        """The settle period ended and these incidents are still failing: one summary to the
        chat channels, then normal per-incident behaviour. On-call tools get a page per
        incident (they never take summaries), and the diagnosis held back starts now. An
        event that sends nothing (quiet hours go on) only starts the diagnoses."""
        self._enqueue(event)
        for incident_id in event.incident_ids:
            try:
                incident = self.store.get_incident(incident_id)
            except KeyError:
                continue
            if event.notify:
                self._enqueue(Event(EventKind.OPENED, incident, notify=False, page_only=True))
            if asks_no_model(incident):
                continue
            if not self.diagnoser.enabled:
                if incident.severity is not Severity.INFO:
                    self._collect_by_itself(incident)
            elif self.store.latest_diagnosis(incident_id) is None:
                self.start_investigation(incident_id)

    def _count_event(self, event: Event) -> None:
        self.metrics.incident_events.labels(event.kind.value, event.incident.severity.value).inc()

    def _release(
        self,
        incident_id: int,
        diagnosis: dict[str, Any] | None,
        *,
        send: bool = True,
        note: str = "",
        headline: str = "",
        brief: str = "",
    ) -> None:
        """Send the waiting push now, or with `send=False` only write it again."""
        try:
            self.outbox.rewrite_held(
                incident_id,
                diagnosis,
                send=send,
                note=note,
                headline=headline,
                brief=brief,
            )
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            # The row stays as it was saved: it goes out plain when its wait is over. A
            # repeat of the same failure comes often, and the store already logged why.
            level = logging.WARNING if send else logging.DEBUG
            log.log(level, "could not change the waiting push for #%d", incident_id)

    def _spawn[T](self, coro: Coroutine[Any, Any, T]) -> asyncio.Task[T]:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    # -- evidence ------------------------------------------------------------------------

    async def _collect_evidence(
        self, incident_id: int, *, in_line: bool
    ) -> tuple[Incident, dict[str, str], datetime]:
        """Read the evidence of an incident. The caller saves it. `in_line` for what
        monaitoring does by itself: at most `EVIDENCE_AT_ONCE` at the same time."""
        self._gathering.add(incident_id)
        try:
            async with self._collecting if in_line else nullcontext():
                now = utcnow()
                incident = self.store.get_incident(incident_id, now)
                return incident, await self.collector.collect(incident, now), now
        finally:
            self._gathering.discard(incident_id)

    def _collect_by_itself(self, incident: Incident) -> None:
        """For a setup without an AI: collect and save, within the limit."""
        if incident.muted or asks_no_model(incident) or incident.id in self._gathering:
            return
        now = self._clock()
        while self._gathered and now - self._gathered[0] >= EVIDENCE_ALONE_WINDOW_S:
            self._gathered.popleft()
        if len(self._gathered) >= EVIDENCE_ALONE:
            log.debug("#%d: many problems at once, its evidence is not collected", incident.id)
            return
        self._gathered.append(now)
        self.start_collection(incident.id, in_line=True)

    def start_collection(self, incident_id: int, *, in_line: bool = False) -> bool:
        """Collect and save the evidence in the background, without asking anybody. False
        when that is already being done: the claim is synchronous, as for investigations."""
        if incident_id in self._gathering or incident_id in self._running:
            return False
        self._gathering.add(incident_id)
        self._spawn(self._collection(incident_id, in_line))
        self.bus.publish("diagnosis", {"id": incident_id, "state": "collecting"})
        return True

    async def _collection(self, incident_id: int, in_line: bool) -> None:
        try:
            _, parts, when = await self._collect_evidence(incident_id, in_line=in_line)
            self.store.save_evidence(incident_id, parts, when)
        except Exception as exc:  # the checks and the messages go on without it
            if isinstance(exc, KeyError) and exc.args == (incident_id,):
                log.debug("#%d is gone; nothing to collect", incident_id)
            elif isinstance(exc, sqlite3.DatabaseError) and is_storage_error(exc):
                log.warning("could not save the evidence of #%d", incident_id)
            else:
                log.exception("could not collect the evidence of #%d", incident_id)
        finally:
            self._gathering.discard(incident_id)
            self.bus.publish("diagnosis", {"id": incident_id, "state": "finished"})

    def start_investigation(self, incident_id: int, *, tier: int | None = None) -> bool:
        """Claim the incident and start an investigation in the background. One per incident
        at a time; the claim is synchronous, so two callers can never both start one."""
        if incident_id in self._running:
            return False
        # What monaitoring asks by itself is told in the message, if a model is left to ask.
        if tier is None and self.diagnoser.left_out_now(utcnow()) is None:
            self._looking.add(incident_id)
        self._running.add(incident_id)
        # In line from now on, so that others see it while it still collects its evidence.
        entry = self.diagnoser.line.join(incident_id) if tier is None else None
        self._spawn(self._investigation(incident_id, tier, entry))
        return True

    async def ask_again_after_start(self) -> None:
        """Once the checks had their round and no boot or pause holds messages: ask about
        the open problems that the last run left without an answer."""
        await asyncio.sleep(ASK_AGAIN_AFTER_S)
        while self.settle.settling(utcnow()):  # noqa: ASYNC110 (no event tells the end)
            await asyncio.sleep(SWEEP_INTERVAL_S)
        try:
            self.ask_unanswered(utcnow())
        except Exception:
            log.exception("could not ask again about the open problems")

    def ask_unanswered(self, now: datetime) -> None:
        """Ask about the open problems of the last 24 h that have no answer: nobody was
        asked, or a restart cut the question off. Once for each problem, so that a question
        that ends monaitoring cannot do so again and again."""
        if not self.diagnoser.enabled:
            return
        found = self.store.list_incidents(list(ACTIVE), limit=500, info=False)
        before = set(json.loads(self.store.meta(ASKED_AGAIN) or "[]"))
        ask = []
        for incident in sorted(found, key=lambda i: (-i.severity.rank, i.opened_at)):
            if (
                incident.id in before
                or incident.id in self._running
                or incident.muted
                or asks_no_model(incident)
                or now - incident.opened_at > ASK_AGAIN_FOR
            ):
                continue
            runs = self.store.diagnoses_for(incident.id)
            cut = sum(r.error == INTERRUPTED for r in runs)
            if runs and (
                runs[-1].error != INTERRUPTED or cut > 1 or any(r.status == "done" for r in runs)
            ):
                continue
            ask.append(incident.id)
        # Saved before the questions are asked.
        kept = before & {i.id for i in found}
        self.store.set_meta(ASKED_AGAIN, json.dumps(sorted(kept.union(ask))))
        if ask:
            log.info("asking about %d open problem(s) that have no answer", len(ask))
        for incident_id in ask:
            self.start_investigation(incident_id)

    async def _investigation(
        self, incident_id: int, tier: int | None, entry: together.Entry | None
    ) -> None:
        """Collect evidence, run tier 1 (or the requested tier), escalate when warranted."""
        try:
            await self._investigate(incident_id, tier, entry)
        except Exception:
            log.exception("investigation of #%d failed", incident_id)
            self._looking.discard(incident_id)
            self._release(incident_id, None)
        finally:
            if entry is not None:
                self.diagnoser.line.leave(entry)
            self._looking.discard(incident_id)
            self._running.discard(incident_id)
            self.bus.publish("diagnosis", {"id": incident_id, "state": "finished"})

    async def _investigate(
        self, incident_id: int, tier: int | None, entry: together.Entry | None
    ) -> None:
        auto = entry is not None  # else a person asked, who is never limited and never in line
        self.bus.publish("diagnosis", {"id": incident_id, "state": "collecting"})
        incident, parts, now = await self._collect_evidence(incident_id, in_line=auto)
        if entry is not None and not entry.parts.done():
            entry.parts.set_result(parts)
        self.store.save_evidence(incident_id, parts, now)
        previous = self.store.latest_diagnosis(incident_id)

        first = tier or 1
        self.bus.publish("diagnosis", {"id": incident_id, "state": "running", "tier": first})
        if entry is not None:
            result = await self._first_answer(incident, parts, entry)
            if entry.group is not None:  # one answer for several problems
                await self._second_opinion(incident_id, parts, entry.group)
                return
        else:
            result = await self.diagnoser.diagnose(incident, parts, first, utcnow())
        left_out = ""
        if auto and result is None:
            left_out = self.diagnoser.left_out_note(incident_id)
        if result is not None:
            self.store.mark_diagnosed(incident_id)
            self.claude_problem = ""  # a model answers, whatever was missing at the start
        payload = result.model_dump(mode="json") if result else None
        self._looking.discard(incident_id)
        waited = auto and self._message_waits(incident_id, utcnow())
        self._release(incident_id, payload, note=left_out)
        if auto and payload and not waited:  # the message went out without it
            self._announce_improved_from(incident_id, payload)
        self.bus.publish("incident", {"id": incident_id, "kind": "diagnosed"})
        if left_out:
            return  # no second AI in place of the first one

        if auto:
            incident = self.store.get_incident(incident_id)  # it may have got worse meanwhile
            reason = self.diagnoser.should_escalate(incident, result, utcnow())
            if reason is not None:
                await self._escalate(incident, parts, reason)
        elif payload and previous and previous.result:
            # Asked for by hand: tell the user only if the cause actually changed.
            if not same_cause(previous.result, payload):
                self._announce_improved_from(incident_id, payload, asked=True)

    async def _first_answer(
        self, incident: Incident, parts: dict[str, str], entry: together.Entry
    ) -> DiagnosisResult | None:
        """Tier 1 on its own: alone, or with others that wait. When a common question
        explained this problem, `entry.group` stays set and there is nothing left to say."""
        while True:
            if entry.group is None:
                result = await self.diagnoser.diagnose(
                    incident,
                    parts,
                    1,
                    utcnow(),
                    auto=True,
                    entry=entry,
                    with_others=lambda: self._ask_with_others(entry),
                )
                if entry.group is None:
                    return result
            group = entry.group
            await asyncio.shield(group.done)  # a stop of this one must not stop the others
            if incident.id in group.explained:
                return None
            if entry.group is group:  # not taken into the next one meanwhile
                entry.group = None  # in line again, at the old place

    async def _second_opinion(
        self, incident_id: int, parts: dict[str, str], group: together.Group
    ) -> None:
        """Tier 2 after a common question: at most once, about its first problem."""
        if incident_id != group.first:
            return
        latest = self.store.latest_diagnosis(incident_id)
        if latest is None or latest.result is None:
            return
        incident = self.store.get_incident(incident_id)
        result = DiagnosisResult.model_validate(latest.result)
        reason = self.diagnoser.should_escalate(incident, result, utcnow())
        if reason is None and group.critical and self.diagnoser.budget_left(utcnow()) > 0:
            reason = "critical severity"
        if reason is not None:
            link = latest.result.get("group")
            await self._escalate(incident, parts, reason, group=link)

    async def _escalate(
        self,
        incident: Incident,
        parts: dict[str, str],
        reason: str,
        *,
        group: dict[str, int] | None = None,
    ) -> None:
        log.info("escalating #%d to tier 2: %s", incident.id, reason)
        self.bus.publish("diagnosis", {"id": incident.id, "state": "running", "tier": 2})
        better = await self.diagnoser.diagnose(incident, parts, 2, utcnow(), auto=True, group=group)
        if better is not None:
            self.store.mark_diagnosed(incident.id)
            self._announce_improved_from(incident.id, better.model_dump(mode="json"))

    def _began_together(
        self, entry: together.Entry, now: datetime
    ) -> list[tuple[together.Entry, Incident]]:
        """Who can be asked about together with `entry`: still waiting or collecting, opened
        within a few minutes of it, still failing and never asked about."""
        try:
            began = self.store.get_incident(entry.incident_id, now).opened_at
        except KeyError:
            return []
        found = []
        for other in self.diagnoser.line.entries.values():
            group = other.group
            if group and (not group.done.done() or other.incident_id in group.explained):
                continue
            if other.alone or other.rounds > 1:
                continue
            # Remembered, so that most others cost no read of the database at later turns.
            if other.opened_at is not None and abs(other.opened_at - began) > together.WITHIN:
                continue
            try:
                incident = self.store.get_incident(other.incident_id, now)
            except KeyError:
                continue
            other.opened_at = incident.opened_at
            if (
                abs(incident.opened_at - began) <= together.WITHIN
                and incident.state in ACTIVE
                and incident.severity is not Severity.INFO
                and not asks_no_model(incident)
                and not self.store.diagnoses_for(incident.id)
            ):
                found.append((other, incident))
        found.sort(key=lambda pair: (pair[1].opened_at, pair[1].id))
        return found

    async def _ask_with_others(self, entry: together.Entry) -> bool:
        """Called when the turn of `entry` has come. True when it was asked about in a common
        question; False when it has to be asked about alone."""
        if entry.group is not None:
            return True  # another one took it along just after it had got its place
        now = utcnow()
        members: list[tuple[together.Entry, Incident]] = []
        if not entry.alone and entry.rounds <= 1 and not self.diagnoser.left_out_now(now):
            members = self._began_together(entry, now)
        if len(members) < together.AT_LEAST or all(e is not entry for e, _ in members):
            entry.alone = True
            return False
        # Taken without an await in between: no problem is asked about twice.
        group = together.Group(asyncio.get_running_loop().create_future())
        for other, _ in members:
            other.group = group
            self.diagnoser.line.pull(other)
        try:
            await self._ask_together(group, members)
        finally:
            group.done.set_result(None)
        return True

    async def _ask_together(
        self, group: together.Group, members: list[tuple[together.Entry, Incident]]
    ) -> None:
        listed = members[: together.LIST_MOST]
        oldest = listed[: together.OWN_OF]
        # Most have their evidence by now: they got in line first.
        await asyncio.wait([e.parts for e, _ in oldest], timeout=OTHERS_EVIDENCE_WAIT_S)
        parts = together.merge_parts(
            [
                (i.id, e.parts.result() or {})
                for e, i in oldest
                if e.parts.done() and not e.parts.cancelled()
            ]
        )
        redact = self.redaction()

        def line(incident: Incident) -> str:
            title = one_line(redact(incident.title), together.LINE_CHARS)  # redacted, then cut
            return f"#{incident.id} {incident.opened_at:%Y-%m-%d %H:%M:%S} {title}"

        head = [
            f"There is also no internet at the moment (not to be explained): {line(i)}"
            for i in self.store.list_incidents(ACTIVE, limit=500, info=False)
            if is_outage(i)
        ][:1]
        answer = await self.diagnoser.ask_group(
            head, [(i.id, line(i)) for _, i in listed], parts, utcnow()
        )
        if answer is None:  # it failed: everything goes on as without it
            for e, _ in members:
                e.alone = True
            return
        self.claude_problem = ""
        seen = [e for e, _ in listed[: answer.listed]]
        for e in seen:
            e.rounds += 1
        if not answer.explains:  # the same ones together would get the same answer
            for e in seen:
                e.alone = True
            return
        self._apply(group, answer)

    def _apply(self, group: together.Group, answer: GroupAnswer) -> None:
        """Store the common answer with each problem that it explains, and say it once.
        Without an await: nothing can change in between."""
        now = utcnow()
        found = []
        for incident_id in answer.explains:
            with contextlib.suppress(KeyError):  # deleted while the question ran
                found.append(self.store.get_incident(incident_id, now))
        if not found:
            return
        found.sort(key=lambda i: (i.opened_at, i.id))
        first = found[0]
        ids = [i.id for i in found]
        link: dict[str, Any] = {"first": first.id, "count": len(found)}
        with self.store.one_write():  # hundreds of rows, on the event loop
            for incident in found:
                own = link | {"others": ids[1:11]} if incident is first else link
                self.diagnoser.keep_shared(answer, incident.id, own, first=incident is first)
                self.store.mark_diagnosed(incident.id)
        group.first, group.count = first.id, len(found)
        group.critical = any(i.severity is Severity.CRITICAL for i in found)
        group.explained = frozenset(ids)
        self._looking.difference_update(ids)

        # Nothing is said about what recovered, was resolved or is muted meanwhile.
        failing = [i for i in found if i.state in ACTIVE and not i.muted]
        payload = answer.result.model_dump(mode="json")
        headline = f"{len(failing)} problems have probably one cause: " if len(failing) > 1 else ""
        waiting = [i for i in failing if self._message_waits(i.id, now)]
        if waiting:
            teller = waiting[0]
            title = one_line(self.redact(teller.title), 200)
            self._release(teller.id, payload, headline=headline)
            for incident in failing:
                if incident is not teller:
                    brief = f'Probably the same cause as "{title}".'
                    self._release(incident.id, payload, brief=brief)
        else:
            for incident in failing:  # waiting pages of on-call tools
                self._release(incident.id, payload)
            if failing:
                self._announce_improved_from(failing[0].id, payload, headline=headline)
        for incident in found:
            self.bus.publish("incident", {"id": incident.id, "kind": "diagnosed"})

    def _message_waits(self, incident_id: int, now: datetime) -> bool:
        """Does a message about this problem still wait that a chat channel or webhook
        gets? It then carries the answer."""
        pages = {n.name for n in self.outbox.notifiers.values() if n.pages}
        return any(r.notifier not in pages for r in self.outbox.held(now, incident_id))

    def _announce_improved_from(
        self,
        incident_id: int,
        after: dict[str, Any],
        *,
        headline: str = "",
        asked: bool = False,
        now: datetime | None = None,
    ) -> None:
        """Send an answer as a message of its own. Each notifier gets what is news to it
        (`Outbox.enqueue`): "Explained" where no cause was told yet, "New diagnosis" for
        another cause than was told. `asked`: a person pressed the button and looks at it,
        so only a changed cause is news."""
        incident = self.store.get_incident(incident_id)
        # `state`: it can work again before the user is told so.
        notify = incident.user_state is UserState.DOWN and not incident.muted
        notify &= incident.state in ACTIVE
        now = now or utcnow()
        night = self.settle.night(now) is not None
        notify &= self.settle.paused(now) is None
        notify &= incident.severity is Severity.CRITICAL or not night
        event = Event(
            EventKind.IMPROVED,
            incident,
            notify=notify,
            diagnosis=after,
            headline=headline,
            may_explain=not asked and after.get("confidence", 0) > UNSURE_AT_MOST,
        )
        if self._enqueue(event):
            self._count_event(event)
        self.bus.publish("incident", {"id": incident_id, "kind": "improved"})

    async def ask(self, incident_id: int, question: str) -> None:
        """Answer the question that the route has entered in `answering`."""
        try:
            await self._answer(incident_id, question)
        finally:  # also a stop or a full disk must not leave the page waiting
            self.answering.pop(incident_id, None)
            self.bus.publish("message", {"id": incident_id})

    async def _answer(self, incident_id: int, question: str) -> None:
        try:
            answer = await self.diagnoser.answer(self.store.get_incident(incident_id), question)
        except Exception as exc:
            # Only ProviderError messages are known to be safe to show (no URLs, no keys).
            reason = str(exc) if isinstance(exc, ProviderError) and str(exc) else None
            answer = f"(no answer: {self.redact(reason or type(exc).__name__)})"
            log.warning("follow-up on #%d failed: %s", incident_id, type(exc).__name__)
        self.store.add_message(incident_id, "assistant", answer, utcnow())

    async def vitals_forever(self, interval_s: float = 15) -> None:
        while True:
            try:
                # The dashboard shows the last values rather than wait for a slow disk.
                self.vitals = await self.vitals_reader.read(disk_wait_s=0.5, gpu_wait_s=0.5)
                self.bus.publish("vitals", {})
                self.metrics.loop_done("vitals")
            except Exception as exc:
                if self.metrics.loop_failed("vitals", exc):
                    log.exception("reading vitals failed")
            else:
                await self.keep_history(self.vitals)
            await asyncio.sleep(interval_s)

    def _memory_grew(self, current: Mapping[str, float]) -> list[Grown]:
        return self.history.who_grew(int(utcnow().timestamp()), current)

    async def keep_history(self, vitals: Vitals) -> None:
        """Hand a reading to the history; write the minute that it ended, if it did."""
        try:
            if (minute := self.history.add(vitals)) is not None:
                # In one transaction with the minute: no second write, no gap in the lines.
                try:
                    rows = await self.service_memory.rows(minute.ts)
                except Exception as exc:  # the values of the computer are written anyway
                    rows = []
                    if self.metrics.loop_failed("history", exc):
                        log.exception("reading the memory of the services failed")
                await asyncio.to_thread(
                    self.history.write, minute._replace(rows=[*minute.rows, *rows])
                )
        except Exception as exc:
            if self.metrics.loop_failed("history", exc):
                log.exception("keeping the history of the host values failed")

    async def history_forever(self) -> None:
        """Add up and delete old values, in short steps with a pause between them."""
        await asyncio.sleep(TIDY_FIRST_S)
        while True:
            try:
                await _in_steps(self.history.tidy(utcnow()))
                self.selfwatch.ok("history")  # no metric: it is not a loop of passes
            except Exception as exc:
                # A database that cannot be written is logged and told by the store.
                if not is_storage_error(exc) and self.metrics.loop_failed("history", exc):
                    log.exception("cleaning up the history of the host values failed")
            await asyncio.sleep(HISTORY_TIDY_S)

    def send_digest(self, now: datetime) -> int:
        cfg = self.config
        title, body, data = digest_mod.build(
            self.store,
            now,
            vitals=self.vitals,
            certs=self.tls.status if self.tls else {},
            cert_warn_days=cfg.detectors.tls.warn_days,
            disk_warn_percent=cfg.detectors.resources.disk_percent,
            disk_free_gb=cfg.detectors.resources.disk_free_gb,
            redact=self.redact,
            ai_line=aiuse.digest_line(self.store, aiuse.configured_models(self.diagnoser), now),
            jobs_line=self.jobs.digest_line(now),
            restart_line=self.upkeep.restart_line(now) if self.upkeep else "",
            support_line=self.upkeep.support_line(now) if self.upkeep else "",
            updates_line=self.updates.line(now) if self.updates else "",
            version_line=self.newversion.line() if self.newversion else "",
            logins_line=self.logins.failed_line(now) if self.logins else "",
            pause=self.settle.paused_by_hand(now),
        )
        digest_id = self.store.add_digest(now, title, body, data)
        quiet = not data["incidents"] and not data["open"] and not data["warnings"]
        if not quiet or cfg.digest.when_quiet:
            self.outbox.enqueue_message(
                kind="digest",
                title=title,
                body=body,
                priority="low",
                payload={"digest_id": digest_id} | data,
                now=now,
            )
        self.bus.publish("digest", {"id": digest_id})
        return digest_id

    async def digest_forever(self) -> None:
        """Send the summary when the newest due time has none yet: after a start, a sleep
        of the computer and a corrected clock alike. So one that was missed is sent late."""
        at = self.config.digest.at
        # A new install has no summary at all: it gets none for a time long before it.
        new_from = utcnow() - timedelta(hours=1)
        tried = None  # one try for each due time: a failing one is not repeated every minute
        await asyncio.sleep(DIGEST_FIRST_S)  # let the first checks and vitals come in
        while True:
            time.tzset()  # the owner may have changed the time zone
            now = utcnow()
            due = digest_mod.last_run(now, at)
            if due != tried:
                # A summary far in the future is of a clock that was wrong: not counted.
                last = self.store.last_digest_at(now + DIGEST_AHEAD)
                if due >= new_from if last is None else last < due:
                    self._safe_digest()
                tried = due
            # Never one long sleep: its clock stands still while the computer sleeps.
            left = (digest_mod.next_run(now, at) - now).total_seconds()
            await asyncio.sleep(min(DIGEST_LOOK_S, max(1.0, left)))

    def _safe_digest(self) -> None:
        try:
            self.send_digest(utcnow())
        except Exception:
            log.exception("daily digest failed")

    def failing_notifiers(self) -> list[dashboard.FailingNotifier]:
        return [
            dashboard.FailingNotifier(notifier=name, error=error, since=since, waiting=waiting)
            for name, error, since, waiting in self.outbox.failing(utcnow())
        ]

    def heartbeat_url(self) -> str | None:
        hb = self.config.heartbeat
        if hb.url_file is not None:
            try:
                url = read_secret_file(hb.url_file)
                self._heartbeat_file_read = True
                return url or None
            except (OSError, UnicodeError) as exc:
                # Once, when it stops working. A file that never could be read is said by
                # the check of the config at the start.
                if self._heartbeat_file_read:
                    log.warning("heartbeat: cannot read url_file (%s)", type(exc).__name__)
                    self._heartbeat_file_read = False
                return None
        return str(hb.url) if hb.url else None

    async def heartbeat_once(self) -> bool:
        """Ping while healthy. When notifications do not arrive, stay silent instead,
        so the outside dead-man's switch raises the alarm through its own channel."""
        url = self.heartbeat_url()
        if url is None:
            if self.config.heartbeat.url_file is not None:
                self.heartbeat_last = (
                    "The heartbeat address cannot be read from url_file.",
                    "Check that the file holds the address and that monaitoring may read it.",
                )
            return False
        held = "The heartbeat is held back on purpose: "
        if self.store.write_error is not None:
            self.heartbeat_last = (
                held + "the database cannot be written.",
                "Free some disk space.",
            )
            log.warning("heartbeat skipped: cannot save (%s)", self.store.write_error)
            return False
        given_up = self.store.given_up()
        fix_messages = "Fix what is said about Messages."
        if given_up:
            self.heartbeat_last = (held + "messages do not arrive.", fix_messages)
            log.warning(
                "heartbeat skipped: %d notification(s) via %s could not be delivered",
                sum(given_up.values()),
                ", ".join(given_up),
            )
            return False
        broken = ", ".join(name for name, *_ in self.outbox.failing(utcnow()))
        if broken:
            self.heartbeat_last = (held + "messages do not arrive.", fix_messages)
            if broken != self._heartbeat_broken:  # once, not at every ping
                log.warning("heartbeat skipped: notifications via %s are not arriving", broken)
            self._heartbeat_broken = broken
            return False
        self._heartbeat_broken = ""
        # Not the heartbeat's own loop: it would keep itself silent.
        stopped = ", ".join(b.check for b in self.selfwatch.broken() if b.check != "heartbeat")
        if stopped:
            self.heartbeat_last = (
                held + "a check of monaitoring stopped working.",
                coverage.CHECK_FAILED_FIX,
            )
            if stopped != self._heartbeat_checks:  # once, not at every ping
                log.warning("heartbeat skipped: these checks stopped working: %s", stopped)
            self._heartbeat_checks = stopped
            return False
        self._heartbeat_checks = ""
        try:
            resp = await fetch(
                self.send_client, "GET", url, deadline_s=10, max_bytes=0, truncate=True
            )
            resp.raise_for_status()
        # The last two: an address that is none (two lines in url_file, a bad host name).
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as exc:
            from .notifiers import describe_error

            log.warning("heartbeat failed: %s", describe_error(exc))  # never the URL
            self.heartbeat_last = (
                "The heartbeat address did not answer.",
                "Check the address under heartbeat and the network.",
            )
            return False
        self.heartbeat_last = ("", "")
        self.metrics.heartbeat_last_success = time.time()
        return True

    async def heartbeat_forever(self) -> None:
        while True:
            await self.heartbeat_once()
            await asyncio.sleep(self.config.heartbeat.interval_s)

    async def sweep_forever(self) -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL_S)
            try:
                await self.check_storage()
            except Exception:
                log.exception("storage check failed")
            try:
                self.poll_settle(utcnow())
                for event in self.engine.sweep(utcnow()):
                    self.dispatch(event)
                self.tell_new_notifiers(utcnow())
                self.metrics.loop_done("sweep")
            except Exception as exc:
                if self.metrics.loop_failed("sweep", exc):
                    log.exception("sweep failed")

    def tell_new_notifiers(self, now: datetime) -> None:
        """After the events of a sweep were handed on. Not while the host settles or a
        pause holds messages (the summary comes first), and not while a push still waits
        for the database. In quiet hours only reminders of critical problems."""
        if time.monotonic() < self._lists_from or self._unqueued:
            return
        if not self.settle.holding(now):
            self.outbox.tell_unheard(now)
            self.outbox.remind(now)  # after the lists: they say the same
        elif not self.settle.settling(now):
            self.outbox.remind(now, critical_only=True)

    async def prune_forever(self) -> None:
        r = self.config.retention
        await asyncio.sleep(TIDY_FIRST_S)
        while True:
            now = utcnow()
            try:
                await _in_steps(self.store.tidy_probes(now, r.probe_days, r.probe_hourly_days))
                await asyncio.to_thread(self.store.prune_records, now, r.incident_days)
            except Exception:
                log.exception("retention pass failed")
            await asyncio.sleep(PRUNE_INTERVAL_S)


async def _in_steps(steps: Iterator[object]) -> None:
    """A long clean-up in a thread. After each step a pause in which everything else gets the
    database: as long as the step took, so at most half of the time goes to the clean-up."""
    end = object()
    while True:
        began = time.monotonic()
        if await asyncio.to_thread(next, steps, end) is end:
            return
        await asyncio.sleep(max(TIDY_PAUSE_S, time.monotonic() - began))


class AppEvent(BaseModel):
    subject: str = Field(pattern=r"^[^\x00-\x1f\x7f]{1,200}$")
    status: SignalStatus = SignalStatus.FAILING
    message: str = Field(default="", max_length=2000)
    severity: Severity = Severity.MAJOR
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _small(cls, details: dict[str, Any]) -> dict[str, Any]:
        if len(str(details).encode()) > MAX_DETAILS_BYTES:
            raise ValueError(f"details larger than {MAX_DETAILS_BYTES} bytes")
        return details


class JobReport(BaseModel):
    """What `monaitoring job` sends about one run."""

    name: str = Field(max_length=64)
    event: Literal["start", "end"]
    run: str = Field(pattern=r"^[A-Za-z0-9-]{1,64}$")
    exit_code: int | None = Field(default=None, ge=0, le=255)
    output: str = Field(default="", max_length=20_000)
    duration_s: float | None = Field(default=None, ge=0, le=10 * 366 * 86400)
    every_s: int | None = Field(default=None, ge=JOB_LIMITS["every"][0], le=JOB_LIMITS["every"][1])
    grace_s: int | None = Field(default=None, ge=JOB_LIMITS["grace"][0], le=JOB_LIMITS["grace"][1])
    max_runtime_s: int | None = Field(
        default=None, ge=JOB_LIMITS["max_runtime"][0], le=JOB_LIMITS["max_runtime"][1]
    )
    severity: Severity | None = None
    # The systemd service whose command the wrapper is, when there is one.
    unit: str | None = Field(
        default=None, max_length=256, pattern=r"^[A-Za-z0-9:_.\\@-]+\.service$"
    )

    @field_validator("name")
    @classmethod
    def _plain_name(cls, name: str) -> str:
        if not JOB_NAME.match(name):
            raise ValueError("use letters, digits, spaces and . _ - only, at most 64")
        return name


class JobAnswer(BaseModel):
    new: bool  # the job was not known before
    every_s: int | None  # None: only failures are noticed


class MuteRequest(BaseModel):
    hours: float = Field(default=24, gt=0, le=24 * 30)
    # No end: stays until cleared in Settings (or DELETE). For an incident, this mutes its
    # subjects (the watched things), so later incidents of the same thing stay quiet too.
    forever: bool = False


def _pause_reason(redact: Callable[[str], str], text: str) -> str:
    """Redacted before it is cut; characters that chat services read as markup go."""
    return re.sub(r"[<>`]", "", one_line(redact(text), 200))


class PauseRequest(BaseModel):
    minutes: int = Field(default=60, ge=1, le=int(PAUSE_MAX.total_seconds() // 60))
    # Shown in messages, on the page and to the AI: one line, no markup.
    reason: str = Field(default="", max_length=200)


class ServiceMuteRequest(MuteRequest):
    key: str = Field(pattern=r"^[^\x00-\x1f\x7f]{1,300}$")  # source:subject


class Question(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class VerdictRequest(BaseModel):
    verdict: Literal["right", "wrong"] | None


class OwnerNote(BaseModel):
    text: str = Field(max_length=NOTE_CHARS)


class InvestigateRequest(BaseModel):
    tier: int | None = Field(default=None, ge=1, le=2)


# In Settings, in place of an address or a path, while nobody is logged in.
HIDDEN = "log in to see this"


class NotifierInfo(BaseModel):
    name: str
    type: str
    min_severity: Severity
    buttons: bool = False  # "Seen" and "Mute 8 h" in its messages
    no_buttons: str | None = None  # why not


class ConfigProblem(BaseModel):
    key: str
    text: str  # what is wrong and what to do; never a value from the config
    level: str  # "error", "warning" or "hint"


class DashboardLinks(BaseModel):
    """The address the links in messages use."""

    url: str | None = None
    source: AddressSource | None = None
    own: list[str] = []  # the channels with a `base_url` of their own


class Settings(BaseModel):
    """What the Settings page shows. Never secrets: no URLs, tokens or key files."""

    # Nobody is logged in: addresses, paths and error texts are replaced by HIDDEN.
    limited: bool = False
    version: str
    detectors: dict[str, Any]
    notify_rules: dict[str, Any]
    retention: dict[str, Any]
    probes: list[dict[str, Any]]
    notifiers: list[NotifierInfo]
    links: DashboardLinks = DashboardLinks()
    apps: list[dict[str, Any]]
    models: dict[str, Any]
    tier2_budget: int | None
    # A newer release of monaitoring, when the question is on and has an answer; not to the limited.
    newer: dict[str, Any] | None = None
    tier2_used_today: int
    # The daily limit of the first AI, and what was used. None while nobody is logged in.
    ai: aiuse.AiUse | None = None
    mutes: list[MuteRecord]
    site_notes: bool
    discovered_probes: int = 0
    discovery_errors: dict[str, str] = {}
    digest: dict[str, Any] = {}
    heartbeat: bool = False
    failing: list[dashboard.FailingNotifier] = []
    checks: list[BrokenCheck] = []
    tools: list[str] = []
    containers: str | None = None
    nixos: dict[str, Any] | None = None
    settle: dict[str, Any] = {}
    pressure_available: bool = False  # the kernel reports pressure (PSI)
    problems: list[ConfigProblem] = []  # what the config names and is not right


class Digest(BaseModel):
    id: int
    ts: datetime
    title: str
    body: str
    data: dict[str, Any]


class TestResult(BaseModel):
    notifier: str
    ok: bool
    error: str | None = None


class ModelTest(BaseModel):
    tier: int
    fallback: int  # 0 is the first model of the tier
    provider: str
    model: str
    ok: bool
    error: str | None = None
    seconds: float


class Accepted(BaseModel):
    status: str = "accepted"


class SessionRequest(BaseModel):
    token: str = Field(max_length=1000)  # the admin token


class SessionInfo(BaseModel):
    read: Literal["open", "login"]  # whether reading needs a login
    signed_in: bool
    actor: str | None = None  # "admin-token", or the name from the user's proxy
    exposed: bool = False  # the network can read the dashboard and nobody decided that


class Health(BaseModel):
    # "ok" (HTTP 200), or "degraded" (HTTP 503): cannot save, notifications were dropped, a
    # notifier is not working, or a check of monaitoring stopped working
    status: str
    version: str
    notifications_pending: int = 0
    notifications_failed: int = 0
    reason: str | None = None  # why it is degraded, in words
    failing: list[dashboard.FailingNotifier] = []  # the notifiers that are not working
    checks: list[BrokenCheck] = []  # monaitoring's own checks and loops that stopped working


def _notifier_info(
    entry: NotifierConfig,
    name: str,
    rules: NotifyRules,
    address: str | None,
    auth: Auth,
    limited: bool,
) -> NotifierInfo:
    why = message_links.why_none(entry, rules)
    if why is None and not (entry.base_url or address):
        why = "there is no address that people can open; set server.public_url"
    elif why is None and not auth.token_usable:
        why = "the file of the admin token cannot be used; the log says why"
    return NotifierInfo(
        name=name,
        type=entry.type,
        min_severity=entry.min_severity,
        buttons=why is None,
        no_buttons=HIDDEN if why and limited else why,
    )


def get_monitor(request: Request) -> Monitor:
    monitor: Monitor = request.app.state.monitor
    return monitor


MonitorDep = Annotated[Monitor, Depends(get_monitor)]


def admin_actor(request: Request, monitor: MonitorDep) -> str:
    """Dependency for every call that changes state."""
    check_same_origin(request)
    actor = monitor.auth.admin_actor(request)
    if actor is None:
        why = monitor.auth.proxy_refusal(request, monitor.redact) or "admin token required"
        raise HTTPException(401, why, headers={"WWW-Authenticate": "Bearer"})
    return actor


ActorDep = Annotated[str, Depends(admin_actor)]


def _with_hook_token(request: Request, monitor: MonitorDep) -> None:
    """Before the body is looked at."""
    if not monitor.auth.hook_ok(request):
        raise HTTPException(401, "hook token required")


def _say_what_is_set_up(monitor: Monitor) -> None:
    """Two lines after a good start: where the admin token is, and what is off because the
    config says nothing about it."""
    config = monitor.config
    if where := monitor.auth.admin_file:
        log.info("the admin token, for the buttons in the dashboard, is in %s", where.absolute())
    off = []
    if not config.notify:
        off.append("messages (notify is empty)")
    # With editing in the dashboard on, websites can still be added: they are not off.
    if (
        config.detectors.probes.enabled
        and not config.probes
        and not monitor.discovery.enabled
        and not monitor.dashboard_checks.editable
    ):
        off.append("website checks (probes is empty)")
    if config.models.default is None and config.models.escalation is None:
        off.append("AI (models is empty)")
    if off:
        log.info("off: %s", ", ".join(off))


def create_app(
    config: Config,
    *,
    start_background: bool = True,
    store: Store | None = None,
    http_client: httpx.AsyncClient | None = None,
    units: UnitSource | None = None,
    told: dict[str, Told] | None = None,
    watchdog: Watchdog | None = None,
    missing_config: Path | None = None,
    references: References | None = None,
    zone: HostZone | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        asyncio.get_running_loop().set_exception_handler(ignore_late_answers)
        # A client that was handed in does all three jobs, and stays the caller's to close.
        clients = (
            Clients(http_client, http_client, http_client, http_client)
            if http_client
            else app_clients()
        )
        db = store or Store(config.server.state_dir / "monaitoring.db")
        source = units
        if source is None and start_background and config.detectors.systemd.enabled:
            source = DbusUnits()  # connects when first asked, so it never delays the start
        monitor = Monitor(
            config,
            db,
            clients.checks,
            source,
            told,
            missing_config=missing_config,
            send_client=clients.send,
            ai_client=clients.ai,
            unverified_client=clients.unverified,
        )
        app.state.monitor = monitor
        app.state.references = references or References(config)
        # Before anything is sent or served: titles and waiting pushes of an older version.
        scrub_live(db, monitor.redaction())
        with _storage_may_fail("give stored messages the names of the notifiers"):
            monitor.outbox.sync()  # else before the next message is queued or sent
        # Before the first diagnosis: what a killed monitor left of a claude-code run.
        ClaudeCodeProvider.remove_leftovers(config.server.state_dir)
        tasks: list[asyncio.Task[None]] = []
        if start_background:
            await monitor.check_claude_code()
            try:  # before the probes start, so discovered targets are checked right away
                await asyncio.wait_for(monitor.refresh_discovery(), 15)
            except Exception as exc:
                log.warning("discovery at start failed: %s", type(exc).__name__)
            try:  # before the checks, which would not look at them
                monitor.close_unwatched()
            except Exception:  # also a bug here must not keep monaitoring from starting
                log.exception("could not close the problems of what is not watched any more")
            tasks = monitor.background()
            tasks.append(asyncio.create_task(monitor.auth.repair()))
            if zone is not None and zone.follows:
                monitor.selfwatch.watch("timezone", passes=False)
                follow = supervise(monitor.selfwatch, "timezone", zone.follow)
                tasks.append(asyncio.create_task(follow, name="timezone"))
            tasks.append(asyncio.create_task(scrub_history(db, monitor.redaction)))
            if config.detectors.containers.enabled or config.images.enabled:
                sockets = config.detectors.containers.sockets
                tasks.append(asyncio.create_task(check_container_api(sockets)))
        with _storage_may_fail("mark interrupted diagnoses as failed"):
            if db.interrupted_diagnoses(INTERRUPTED):
                log.info("marked diagnoses interrupted by the last restart as failed")
        with _storage_may_fail("answer the questions that the last run left open"):
            db.answer_lost_questions(LOST_ANSWER, utcnow())
        with _storage_may_fail("send the pushes that waited for a diagnosis"):
            # No answer can come for them any more, and one that failed gets a new try.
            db.release_waiting(utcnow())
        if start_background:
            monitor._spawn(monitor.ask_again_after_start())
        if watchdog is not None:  # the server is about to run: now the loop has to be alive
            tasks.append(asyncio.create_task(watchdog.run_beat()))
        if start_background:
            app.state.references.start(tell=True)  # in a thread: it never holds up the start
            _say_what_is_set_up(monitor)
        try:
            yield
        finally:
            # First: how far the log was read, and that this is a clean stop.
            monitor.log_position.stop(utcnow())
            for detector in monitor.detectors:
                if isinstance(detector, CrashesDetector):
                    detector.stop()
                elif isinstance(detector, JobsDetector):
                    await detector.close()  # the looks at job files, cancelled and awaited
                elif isinstance(detector, ChecksDetector):
                    await detector.stop_programs()  # the programs of checks, ended as a group
            if watchdog is not None:
                watchdog.disarm()
            tasks += list(monitor._tasks)
            deadline = asyncio.get_running_loop().time() + STOP_WAIT_S
            # The outbox goes on for a moment: a message that is cut off now would arrive
            # and be sent again after the start. The others end meanwhile.
            for t in tasks:
                if t.get_name() != OUTBOX_TASK:
                    t.cancel()
            try:
                await monitor.outbox.close(OUTBOX_WAIT_S)
            finally:
                for t in tasks:
                    if t.get_name() == OUTBOX_TASK:
                        t.cancel()
            if tasks:
                # A task that failed earlier must not keep the clients and the database
                # from being closed, and one that does not end must not hold up the stop.
                left = max(0, deadline - asyncio.get_running_loop().time())
                done, hanging = await asyncio.wait(tasks, timeout=left)
                for t in done:
                    if not t.cancelled() and (failure := t.exception()) is not None:
                        log.error("a background task had failed", exc_info=failure)
                if hanging:
                    log.warning("%d background task(s) did not stop", len(hanging))
            if http_client is None:
                await clients.aclose()
            if isinstance(source, DbusUnits):
                source.close()
            await monitor.usage.aclose()
            await monitor.gpu_reader.aclose()
            for detector in monitor.detectors:
                if isinstance(detector, ResourcesDetector):
                    await detector.aclose()
            if monitor.images is not None:
                await monitor.images.aclose()
            if monitor.containers is not None:
                await monitor.containers.aclose()
            if monitor._images_client is not None:
                await monitor._images_client.aclose()
            db.close()

    return build_app(config.server, lifespan)


def build_app(
    server: ServerConfig, lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]]
) -> FastAPI:
    """The routes and the dashboard. `lifespan` puts the monitor they ask into
    `app.state.monitor`: the real one (create_app) or the made-up one (demo.py)."""

    class App(FastAPI):
        def build_middleware_stack(self) -> ASGIApp:
            # Around everything, the handler of unexpected errors included.
            return SecurityHeaders(super().build_middleware_stack(), server.frame_ancestors)

    # No /docs and /redoc: their pages load scripts from another server.
    app = App(
        title="monaitoring",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )

    @app.exception_handler(CheckError)
    async def refused_check(request: Request, exc: CheckError) -> JSONResponse:
        """A refused check: the text for the message, and the field it is about, so the page
        shows it under that field."""
        return JSONResponse({"detail": exc.text, "field": exc.field}, status_code=exc.status)

    app.add_middleware(ReadGate)  # added first: inside the others
    app.add_middleware(HeadLikeGet)
    app.add_middleware(BodyLimitMiddleware)
    app.add_middleware(HostMiddleware, server=server)
    app.add_middleware(PingPaths)  # added last: outside the others

    @app.get("/api/session")
    async def session(request: Request, monitor: MonitorDep) -> SessionInfo:
        actor = monitor.auth.viewer(request)
        return SessionInfo(
            read=monitor.config.read_mode,
            signed_in=actor is not None,
            actor=actor,
            exposed=monitor.config.exposed,
        )

    @app.post("/api/session", status_code=204)
    async def log_in(body: SessionRequest, request: Request, monitor: MonitorDep) -> Response:
        """A session for reading, in a cookie. Changes still need the token itself."""
        check_same_origin(request)
        value = monitor.auth.login(request, body.token)
        if value is None:
            if not monitor.auth.token_usable:
                raise HTTPException(
                    401,
                    "monaitoring cannot use the file of the admin token; its log says why",
                )
            raise HTTPException(401, "wrong admin token")
        response = Response(status_code=204)
        response.set_cookie(monitor.auth.cookie, value, max_age=SESSION_S, **_cookie_flags(request))
        return response

    @app.delete("/api/session", status_code=204)
    async def log_out(request: Request, monitor: MonitorDep) -> Response:
        check_same_origin(request)
        response = Response(status_code=204)
        response.delete_cookie(monitor.auth.cookie, **_cookie_flags(request))
        return response

    @app.get("/api/health", response_model_exclude_unset=True)
    async def health(request: Request, monitor: MonitorDep, response: Response) -> Health:
        error = monitor.store.write_error
        try:
            pending = monitor.store.pending_count()
            given_up = monitor.store.given_up()
        except sqlite3.DatabaseError as exc:
            if error is None or not is_storage_error(exc):
                raise
            pending, given_up = 0, {}  # a damaged database may not be readable either
        failing = monitor.failing_notifiers()
        reasons = [f"cannot save to the database: {error}"] if error else []
        reasons += [f"notifications via {f.notifier} are not arriving: {f.error}" for f in failing]
        checks = monitor.selfwatch.broken()
        reasons += [f"{c.title}: {c.error.partition(':')[0]}" for c in checks]
        failed = sum(given_up.values())
        if failed:
            what = "notification" if failed == 1 else "notifications"
            verb = "was" if failed == 1 else "were"
            reasons.append(f"{failed} {what} via {', '.join(given_up)} {verb} given up on")
        if reasons:
            response.status_code = 503  # dead-man checks often look at the status code only
        # The reasons name services: with a login for reading, only for who is logged in.
        if monitor.config.read_mode == "login" and monitor.auth.viewer(request) is None:
            return Health(status="degraded" if reasons else "ok", version=__version__)
        return Health(
            status="degraded" if reasons else "ok",
            reason="; ".join(reasons) or None,
            failing=failing,
            checks=checks,
            version=__version__,
            notifications_pending=pending,
            notifications_failed=failed,
        )

    @app.get("/api/incidents")
    async def list_incidents(
        monitor: MonitorDep,
        state: IncidentState | None = None,
        service: str | None = None,
        since: datetime | None = None,
        severity: Severity | None = None,
        before: Annotated[int | None, Query(ge=1, le=2**62)] = None,  # an id: only older ones
        limit: Annotated[int, Query(ge=1, le=200)] = 200,
    ) -> list[IncidentRow]:
        if since is not None and since.tzinfo is None:
            since = since.replace(tzinfo=UTC)  # a bare timestamp means UTC, never server-local
        # Without `severity`: the newest of severity `info` and the newest of the others,
        # `limit` of each, so that known log errors cannot push real incidents out.
        incidents = [
            i
            for info in ((None,) if severity else (False, True))
            for i in monitor.store.list_incidents(
                [state] if state else None,
                service=service,
                since=since,
                info=info,
                severity=severity,
                before=before,
                limit=limit,
            )
        ]
        incidents.sort(key=lambda i: -i.id)
        return [dashboard.incident_row(monitor.store, i) for i in incidents]

    def _require(monitor: Monitor, incident_id: int) -> Incident:
        try:
            return monitor.store.get_incident(incident_id)
        except KeyError:
            raise HTTPException(404, "no such incident") from None

    def _ai_state(monitor: Monitor) -> dashboard.AiState:
        diag = monitor.diagnoser
        esc = monitor.config.models.escalation
        if not diag.enabled or esc is None or 2 not in diag.tiers:
            return dashboard.AiState(enabled=diag.enabled, deeper=False)
        return dashboard.AiState(
            enabled=True,
            deeper=True,
            deeper_left=diag.budget_left(monitor.now()),
            deeper_limit=esc.daily_budget,
        )

    def _last_time(monitor: Monitor, incident: Incident) -> LastTime | None:
        found = last_time(monitor.store, incident)
        if found is not None:  # redacted again: a secret file may have gained a value
            found.text = monitor.redaction()(found.text)
        return found

    @app.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: int, monitor: MonitorDep) -> IncidentDetail:
        incident = _require(monitor, incident_id)
        store = monitor.store
        signals = store.signals_for(incident_id)
        # In a thread: it reads several values of every service.
        memory_of = await asyncio.to_thread(monitor.history.memory_of, incident.down_since, signals)
        return IncidentDetail(
            incident=incident,
            memory_of=memory_of,
            signals=signals,
            notifications=store.notifications_for(incident_id),
            diagnoses=store.diagnoses_for(incident_id),
            evidence=store.evidence_for(incident_id),
            evidence_at=store.evidence_at(incident_id),
            collecting=incident_id in monitor._gathering,
            messages=store.messages_for(incident_id),
            investigating=incident_id in monitor._running,
            answering=monitor.answering.get(incident_id),
            now=monitor.now(),
            ai=_ai_state(monitor),
            link_presses=store.link_presses(incident_id),
            owner_note=store.owner_note(incident_id),
            last_time=_last_time(monitor, incident),
            job_outputs=monitor.jobs.outputs(
                [s for k, s, _ in store.subjects_of(incident_id) if k.startswith(f"{JOB_SOURCE}:")],
                incident.opened_at - timedelta(minutes=5),
                incident.resolved_at or incident.recovered_at or monitor.now(),
            ),
        )

    @app.get("/api/incidents/{incident_id}/case")
    async def save_case(incident_id: int, monitor: MonitorDep) -> Response:
        """The problem as a file for `monaitoring eval --file` (casefile.py)."""
        incident = _require(monitor, incident_id)
        redact = monitor.redaction()
        # Off the event loop: the logs of one problem can be large.
        text = await asyncio.to_thread(case_text, monitor.store, incident, redact, monitor.now())
        if text is None:
            raise HTTPException(409, "nothing was collected for this problem yet")
        name = f"monaitoring-case-{incident_id}.yaml"
        return Response(
            text,
            media_type="text/yaml; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{name}"',
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/incidents/{incident_id}/investigate", status_code=202)
    async def investigate(
        incident_id: int,
        monitor: MonitorDep,
        actor: ActorDep,
        body: InvestigateRequest | None = None,
    ) -> Accepted:
        _require(monitor, incident_id)
        diag = monitor.diagnoser
        if not diag.enabled:
            raise HTTPException(409, "no model configured (models.default)")
        tier = body.tier if body and body.tier else (2 if 2 in diag.tiers else 1)
        if tier not in diag.tiers:
            raise HTTPException(409, f"tier {tier} is not configured")
        if tier == 2 and diag.budget_left(monitor.now()) <= 0:
            raise HTTPException(429, "tier 2 daily budget used up")
        if not monitor.start_investigation(incident_id, tier=tier):
            raise HTTPException(409, "an investigation is already running")
        return Accepted()

    @app.post("/api/incidents/{incident_id}/evidence", status_code=202)
    async def collect_evidence(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Accepted:
        """Collect (again) without an AI. With one, asking it collects."""
        incident = _require(monitor, incident_id)
        if monitor.diagnoser.enabled:
            raise HTTPException(409, "an AI is set up: asking it collects the evidence again")
        # Days later the system log says other things: what was read about the failure stays.
        if incident.state is IncidentState.RESOLVED and monitor.store.evidence_at(incident_id):
            raise HTTPException(409, "the problem is resolved; what was collected then is kept")
        if not monitor.start_collection(incident_id):
            raise HTTPException(409, "the evidence is already being collected")
        return Accepted()

    @app.post("/api/incidents/{incident_id}/messages", status_code=202)
    async def ask(
        incident_id: int, body: Question, monitor: MonitorDep, actor: ActorDep
    ) -> Accepted:
        _require(monitor, incident_id)
        if not monitor.diagnoser.enabled:
            raise HTTPException(409, "no model configured (models.default)")
        # No await from here to the entry: two questions at once cannot both pass.
        if incident_id in monitor.answering:
            raise HTTPException(
                409,
                "The AI is still answering your last question. Wait for the answer, then send"
                " this one.",
            )
        # Redacted before it is stored, shown or sent: people paste log lines with secrets.
        text = monitor.collector.redactor()(body.text)
        monitor.store.add_message(incident_id, "user", text, monitor.now())
        # Before the answer to this request: the page may load again before the task runs.
        monitor.answering[incident_id] = monitor.now()
        monitor.bus.publish("message", {"id": incident_id})
        monitor._spawn(monitor.ask(incident_id, text))
        return Accepted()

    @app.post("/api/incidents/{incident_id}/diagnoses/{diagnosis_id}/verdict", status_code=204)
    async def answer_right_or_wrong(
        incident_id: int,
        diagnosis_id: int,
        body: VerdictRequest,
        monitor: MonitorDep,
        actor: ActorDep,
    ) -> None:
        """ "Was this right?" about one explanation; `null` takes the answer back."""
        _require(monitor, incident_id)
        store = monitor.store
        found = [d for d in store.diagnoses_for(incident_id) if d.id == diagnosis_id]
        if not found:
            raise HTTPException(404, "this problem has no such explanation; reload the page")
        if found[0].status != "done" or not found[0].result:
            raise HTTPException(409, "there is no finished explanation here to answer about")
        members = store.same_answer(found[0])
        store.set_verdict([ident for ident, _ in members], body.verdict)
        for _, problem in members:
            monitor.bus.publish("incident", {"id": problem})

    @app.post("/api/incidents/{incident_id}/note", status_code=204)
    async def what_it_was(
        incident_id: int, body: OwnerNote, monitor: MonitorDep, actor: ActorDep
    ) -> None:
        """ "What was it?", in the owner's words; an empty text removes it."""
        _require(monitor, incident_id)
        # Redacted before it is stored, like a question; cut after that.
        text = monitor.collector.redactor()(body.text).strip()[:NOTE_CHARS]
        problems = monitor.store.explained_together(incident_id)
        monitor.store.set_owner_note(problems, text)
        for problem in problems:
            monitor.bus.publish("incident", {"id": problem})

    @app.get("/api/usage")
    async def get_usage(monitor: MonitorDep) -> dashboard.UsageReport:
        return dashboard.usage_report(await monitor.usage.read(), monitor.collector.redactor())

    @app.get("/api/overview")
    async def get_overview(monitor: MonitorDep, request: Request) -> Overview:
        vitals = monitor.vitals
        resources = monitor.config.detectors.resources
        if vitals is not None and resources.enabled:
            vitals = vitals.model_copy(update={"memory_limit_percent": resources.memory_percent})
        return dashboard.overview(
            monitor.store,
            monitor.now(),
            _probe_list(monitor, hide=anonymous_view(monitor, request)),
            monitor.config.detectors.dns.names,
            vitals,
            monitor.diagnoser.enabled,
            _links(monitor),
            monitor.failing_notifiers(),
            monitor.selfwatch.broken(),
            monitor.log_learning_until(),
            monitor.hints(),
            host=monitor.host_name(),
            restart=monitor.upkeep.restart_line(monitor.now()) if monitor.upkeep else "",
            support=monitor.upkeep.support_line(monitor.now()) if monitor.upkeep else "",
            updates=monitor.updates.line(monitor.now()) if monitor.updates else "",
            ups=monitor.ups_views(),
            checked=_checked(monitor),
        )

    @app.get("/api/open")
    async def get_open(monitor: MonitorDep) -> dashboard.OpenCount:
        return dashboard.OpenCount(
            host=monitor.host_name(), open_count=dashboard.open_count(monitor.store)
        )

    @app.get("/api/host/history")
    async def host_history(
        monitor: MonitorDep,
        key: Annotated[list[str] | None, Query(max_length=100)] = None,
        hours: Annotated[float, Query(ge=1, le=24 * 365)] = 24,
        until: datetime | None = None,
        points: Annotated[int, Query(ge=2, le=300)] = 300,
    ) -> HostHistory:
        """The values of the computer over time, for the lines and charts."""
        days = monitor.config.history.days
        if hours > 24 * days:
            raise HTTPException(422, f"hours can be at most {24 * days} (history.days: {days})")
        now = monitor.now()
        end = until or now
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        last = int(end.timestamp())
        # In a thread: a year of 60 values takes a moment.
        return await asyncio.to_thread(
            monitor.history.read, key, last - round(hours * 3600), last, points, now
        )

    @app.get("/api/services")
    async def list_services(monitor: MonitorDep, request: Request) -> list[ServiceSummary]:
        return dashboard.services(
            monitor.store,
            monitor.now(),
            _probe_list(monitor, hide=anonymous_view(monitor, request)),
            monitor.config.detectors.dns.names,
            _links(monitor),
            checked=_checked(monitor),
        )

    @app.get("/api/services/{name:path}")
    async def get_service(name: str, monitor: MonitorDep, request: Request) -> ServiceDetail:
        now = monitor.now()
        all_services = dashboard.services(
            monitor.store,
            now,
            _probe_list(monitor, hide=anonymous_view(monitor, request)),
            monitor.config.detectors.dns.names,
            _links(monitor),
            checked=_checked(monitor),
            pages=True,
        )
        match = next((x for x in all_services if x.key == name), None) or next(
            (x for x in all_services if x.name == name), None
        )
        if match is None:
            raise HTTPException(404, "no such service")
        logs = None
        if match.kind == "unit" and monitor.journal.available:
            matches = journal_matches(match.name)  # not None for a service of a user
            try:
                lines = await monitor.journal.read(
                    unit=match.name if matches is None else None,
                    matches=matches or (),
                    since=now - timedelta(days=1),
                    lines=200,
                )
            except ValueError:
                lines = None
            except JournalError:
                lines = ["(the system log could not be read)"]
            if lines is not None:
                logs = [monitor.collector.redactor()(ln) for ln in lines]
        memory = monitor.history.has_memory(_memory_keys(monitor, match))
        return dashboard.service_detail(monitor.store, now, match, logs, memory)

    def _memory_keys(monitor: Monitor, service: ServiceSummary) -> list[str | None]:
        """Under which keys the memory of what is behind a page may be kept."""
        name = service.name
        if service.kind == "unit":
            return [memory_key("service", name)]
        if service.kind == "container":
            return [memory_key("container", name)]
        if service.kind != "probe":
            return []
        probe = next((p for p in monitor.config.probes if p.name == name), None)
        said = []
        if probe is not None and probe.container:
            said.append(memory_key("container", probe.container))
        if probe is not None and probe.unit:
            said.append(memory_key("service", probe.unit))
        return said or [memory_key("container", name), memory_key("service", f"{name}.service")]

    @app.get("/api/drives")
    async def list_drives(monitor: MonitorDep) -> list[DriveView]:
        """The drives that report their health. Empty when there is none."""
        return monitor.drive_views()

    @app.get("/api/images")
    async def list_images(monitor: MonitorDep, disk: bool = False) -> ImagesReport:
        """Container images, the containers using them, and whether their tags moved on.
        With `disk` (the Images page), the engines are also asked what can be freed."""
        if monitor.images is None:
            return disabled_report()
        if disk:
            monitor.images.count_disk_use()
        return monitor.images.report()

    @app.get("/api/settings")
    async def get_settings(request: Request, monitor: MonitorDep) -> Settings:
        problems = await request.app.state.references.current()
        cfg = monitor.config
        # Also while reading is open: addresses and paths are for who is logged in.
        limited = monitor.auth.viewer(request) is None
        esc = cfg.models.escalation
        address, address_from = monitor.dashboard_address()

        def model_info(m: Any, tier: int) -> dict[str, Any] | None:
            if not m:
                return None
            running = [p for _, p in monitor.diagnoser.chain(tier)]

            def one(i: int, p: Any) -> dict[str, Any]:
                # Where the credentials come from (a folder, a key file, a variable), no secret.
                info = {
                    "provider": p.provider,
                    "model": p.model,
                    "credentials": credential_source(p),
                }
                live = running[i] if i < len(running) else None
                if isinstance(live, OpenAIProvider):
                    window = live.window_of.known()  # asks nobody
                    info["context"] = {"tokens": window.size, "source": window.source}
                if isinstance(live, ClaudeCodeProvider):
                    info["status"] = live.status()  # CLI, seed, login copy, last error
                if limited:
                    info["credentials"] = HIDDEN
                    info.pop("status", None)  # paths, and error texts that may hold them
                    if str(info["model"] or "").startswith("/"):  # a model file
                        info["model"] = HIDDEN
                return info

            return {**one(0, m), "fallbacks": [one(i + 1, f) for i, f in enumerate(m.fallbacks)]}

        detectors = cfg.detectors.model_dump(mode="json")
        links = DashboardLinks(
            url=address,
            source=address_from,
            own=[
                name
                for n, name in zip(cfg.notify, notifier_names(cfg.notify), strict=True)
                if n.base_url
            ],
        )
        failing = monitor.failing_notifiers()
        checks = monitor.selfwatch.broken()
        containers = monitor.containers.describe() if monitor.containers is not None else None
        nixos = monitor.nixos.status() if monitor.nixos is not None else None
        if limited:
            detectors["resources"]["disks"] = HIDDEN
            detectors["resources"]["disks_ignore"] = HIDDEN
            detectors["containers"]["sockets"] = HIDDEN
            links = DashboardLinks(own=links.own)
            failing = [f.model_copy(update={"error": HIDDEN}) for f in failing]
            checks = [c.model_copy(update={"error": HIDDEN}) for c in checks]
            containers = None if containers is None else HIDDEN
            if nixos is not None:
                nixos |= {k: HIDDEN for k in ("repo", "path", "error") if nixos[k]}
                nixos["requests"] = []  # their addresses and branches name repo and host
        return Settings(
            limited=limited,
            version=__version__,
            newer=None if limited or monitor.newversion is None else monitor.newversion.notice(),
            detectors=detectors,
            notify_rules=cfg.notify_rules.model_dump(mode="json")
            | {
                "pauses": [
                    p.model_copy(update={"reason": _pause_reason(monitor.redact, p.reason)}).words()
                    for p in cfg.notify_rules.pauses
                ]
            },
            retention=cfg.retention.model_dump(mode="json"),
            probes=[
                {"name": p.name, "severity": p.severity, "expect_status": p.expect_status}
                for p in monitor.all_probes()
            ],
            notifiers=[
                _notifier_info(n, name, cfg.notify_rules, address, monitor.auth, limited)
                for n, name in zip(cfg.notify, notifier_names(cfg.notify), strict=True)
            ],
            links=links,
            apps=[
                {
                    "name": a.name,
                    "max_severity": a.max_severity,
                    "rate_limit_per_min": a.rate_limit_per_min,
                }
                for a in cfg.apps
            ],
            models={
                "default": model_info(cfg.models.default, 1),
                "escalation": model_info(esc, 2),
            },
            tier2_budget=esc.daily_budget if esc else None,
            tier2_used_today=(esc.daily_budget - monitor.diagnoser.budget_left(monitor.now()))
            if esc
            else 0,
            ai=None
            if limited
            else aiuse.summary(monitor.store, cfg.models.default, monitor.diagnoser, monitor.now()),
            mutes=monitor.store.list_mutes(monitor.now()),
            site_notes=cfg.site_notes is not None,
            discovered_probes=len(monitor.discovery.probes),
            discovery_errors=dict(monitor.discovery.errors),
            digest=cfg.digest.model_dump(mode="json"),
            heartbeat=bool(cfg.heartbeat.url or cfg.heartbeat.url_file),
            failing=failing,
            checks=checks,
            tools=[t.name for t in monitor.toolbox.specs()],
            containers=containers,
            nixos=nixos,
            settle=cfg.settle.model_dump(mode="json"),
            pressure_available=monitor.pressure_available(),
            problems=[
                ConfigProblem(key=p.key, text=p.text, level=p.level)
                for p in problems
                if not p.covered
            ],
        )

    @app.get("/api/coverage")
    async def get_coverage(monitor: MonitorDep, names: bool = True) -> coverage.Coverage:
        """What is watched and what is not, from what the checks know already. `names=0`: no
        name and no error text in it (`monaitoring doctor`)."""
        return monitor.coverage(names)

    def _hide(monitor: Monitor, ident: str, hidden: bool) -> None:
        if ident not in coverage.SUGGESTIONS:
            raise HTTPException(404, "no such suggestion")
        coverage.set_hidden(monitor, ident, hidden)

    @app.post("/api/coverage/suggestions/{ident}/hide", status_code=204)
    async def hide_suggestion(ident: str, monitor: MonitorDep, actor: ActorDep) -> None:
        _hide(monitor, ident, True)

    @app.delete("/api/coverage/suggestions/{ident}/hide", status_code=204)
    async def show_suggestion(ident: str, monitor: MonitorDep, actor: ActorDep) -> None:
        _hide(monitor, ident, False)

    @app.get("/api/settle")
    async def get_settle(monitor: MonitorDep) -> SettleStatus:
        """Whether notifications are held (a pause, a boot or a rebuild), and until when."""
        return monitor.settle.status(monitor.now())

    def _paused_changed(monitor: Monitor) -> SettleStatus:
        status = monitor.settle.status(monitor.now())
        monitor.bus.publish("settle", {"active": status.active})
        return status

    @app.post("/api/pause")
    async def pause(body: PauseRequest, monitor: MonitorDep, actor: ActorDep) -> SettleStatus:
        """Send nothing for a while; everything is still checked and recorded."""
        reason = _pause_reason(monitor.redact, body.reason)
        event = monitor.settle.pause(monitor.now(), body.minutes, reason)
        assert event.until is not None
        log.info(
            "paused until %s by %s",
            event.until.astimezone().isoformat(timespec="minutes"),
            actor,
        )
        return _paused_changed(monitor)

    @app.delete("/api/pause")
    async def resume(monitor: MonitorDep, actor: ActorDep) -> SettleStatus:
        """End the pause now. The summary goes out with the next sweep."""
        if not monitor.settle.resume(monitor.now()):
            raise HTTPException(404, "no pause is running")
        log.info("the pause was ended by %s", actor)
        return _paused_changed(monitor)

    @app.get("/api/host-events")
    async def list_host_events(monitor: MonitorDep) -> list[HostEvent]:
        """Recorded boots, NixOS rebuilds and pauses, newest first (the last 30 days)."""
        since = monitor.now() - timedelta(days=30)
        # Planned pauses have a limit of their own: one each night would push out the rest.
        found = monitor.store.host_events(since, planned=False)
        found += monitor.store.planned_events(since)
        return sorted(found, key=lambda e: (e.ts, e.id), reverse=True)

    @app.post("/api/notify/test")
    async def notify_test(monitor: MonitorDep, actor: ActorDep) -> list[TestResult]:
        from .notifiers import send_test

        results = await send_test(
            list(monitor.outbox.notifiers.values()),
            f"from the dashboard by {actor}",
            monitor.redact,
            monitor.public_url(),
        )
        for notifier, error in results:
            if error is None:
                monitor.outbox.note_success(notifier.name)
        return [TestResult(notifier=n.name, ok=e is None, error=e) for n, e in results]

    @app.post("/api/models/test")
    async def models_test(monitor: MonitorDep, actor: ActorDep) -> list[ModelTest]:
        # No await from here to the task: two presses at once cannot both pass.
        if monitor.model_test is not None and not monitor.model_test.done():
            raise HTTPException(409, "A test is running already.")
        # A task that the stop of monaitoring cancels and waits for.
        monitor.model_test = task = monitor._spawn(monitor.test_models())
        # Not `await task`: a stop cancels it, and that must not end this request in a trace.
        await asyncio.wait({task})
        if task.cancelled():
            raise HTTPException(503, "monaitoring is stopping")
        return task.result()

    @app.get("/api/digests")
    async def list_digests(monitor: MonitorDep) -> list[Digest]:
        return [Digest(**d) for d in monitor.store.list_digests()]

    @app.post("/api/digest/send", status_code=202)
    async def digest_now(monitor: MonitorDep, actor: ActorDep) -> Accepted:
        """Build and send the digest now (to try the notifiers, or after a change)."""
        monitor.send_digest(monitor.now())
        return Accepted()

    @app.post("/internal/mcp", include_in_schema=False)
    async def mcp(request: Request, monitor: MonitorDep) -> Response:
        """Read-only tools for the claude-code provider, as an MCP server (streamable HTTP,
        JSON responses). Only a token of a running diagnosis gets in."""
        session = monitor.mcp.get(bearer(request))
        if session is None:
            raise HTTPException(401, "unknown session")
        try:
            msg = await request.json()
        except ValueError:
            return JSONResponse(_rpc_error(None, -32700, "parse error"), status_code=400)
        if isinstance(msg, list):
            replies = [r for m in msg if (r := await _mcp_handle(session, m)) is not None]
            return JSONResponse(replies) if replies else Response(status_code=202)
        reply = await _mcp_handle(session, msg)
        return JSONResponse(reply) if reply is not None else Response(status_code=202)

    @app.api_route("/internal/mcp", methods=["GET", "DELETE"], include_in_schema=False)
    async def mcp_other() -> Response:
        return Response(status_code=405, headers={"Allow": "POST"})

    @app.get("/api/stream")
    async def stream(request: Request, monitor: MonitorDep) -> StreamingResponse:
        events = monitor.bus.stream()
        cookie = request.cookies.get(monitor.auth.cookie, "")
        if monitor.config.read_mode == "login" and monitor.auth.session_ok(cookie):
            events = _while_signed_in(events, monitor, cookie)
        return StreamingResponse(
            events,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/incidents/{incident_id}/ack")
    async def ack(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.acknowledge(incident_id, actor)
        return monitor.store.get_incident(incident_id)

    @app.post("/api/incidents/{incident_id}/resolve")
    async def resolve(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        broken = await monitor.units_still_broken(incident_id)
        if broken:
            units = ", ".join(broken)
            raise HTTPException(
                409,
                f"cannot resolve: {units} is still failed or crash-looping, so the next "
                "systemd scan would open a new incident and push again. Fix the unit and clear "
                f"its failed state (`systemctl reset-failed {broken[0]}`) first; to stay quiet "
                "instead, mute the incident or add the unit to detectors.systemd.ignore_units.",
            )
        if timers := monitor.timers_still_broken(incident_id):
            raise HTTPException(
                409,
                f"cannot resolve: {', '.join(timers)} still does not start its job, so "
                "monaitoring would report it again within 5 minutes. Do what the message says; "
                "to stay quiet instead, mute the incident or add the timer to "
                "detectors.systemd.ignore_units.",
            )
        if jobs := monitor.jobs_still_broken(incident_id):
            raise HTTPException(
                409,
                f"cannot resolve: {', '.join(jobs)} still has this problem, so monaitoring "
                "would report it again within 30 seconds. It closes by itself after the next "
                "good run; to stay quiet instead, mute the incident, or forget the job.",
            )
        resolved = monitor.engine.resolve_by_hand(incident_id, monitor.now())
        if monitor.sensors is not None:
            monitor.sensors.resolved_by_hand(incident_id)
        # A push still waiting for its diagnosis would say "down" after this.
        monitor.outbox.drop_held(incident_id)
        # Close the page in on-call tools too; chat channels are not told.
        monitor.outbox.enqueue_resolved(resolved, actor)
        monitor.bus.publish("incident", {"id": incident_id})
        return resolved

    @app.post("/api/incidents/{incident_id}/mute")
    async def mute(
        incident_id: int, body: MuteRequest, monitor: MonitorDep, actor: ActorDep
    ) -> Incident:
        _require(monitor, incident_id)
        if body.forever:
            # "Never tell me about this again": the watched things, not only this incident.
            for key, _subject, _failing in monitor.store.subjects_of(incident_id):
                monitor.store.set_mute(key, FOREVER, actor)
            monitor.mute_until(incident_id, FOREVER, actor)
        else:
            monitor.mute_until(incident_id, monitor.now() + timedelta(hours=body.hours), actor)
        return monitor.store.get_incident(incident_id)

    @app.delete("/api/incidents/{incident_id}/mute")
    async def unmute(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.store.unmute_incident(incident_id)
        # A "forever" mute set from this incident lives on its subjects: lift that too.
        monitor.store.clear_forever_mutes([k for k, _, _ in monitor.store.subjects_of(incident_id)])
        monitor.bus.publish("incident", {"id": incident_id})
        return monitor.store.get_incident(incident_id)

    @app.get("/api/mutes")
    async def list_mutes(monitor: MonitorDep) -> list[MuteRecord]:
        return monitor.store.list_mutes(monitor.now())

    @app.post("/api/mutes")
    async def add_mute(
        body: ServiceMuteRequest, monitor: MonitorDep, actor: ActorDep
    ) -> MuteRecord:
        until = FOREVER if body.forever else monitor.now() + timedelta(hours=body.hours)
        monitor.store.set_mute(body.key, until, actor, monitor.store.severity_of_key(body.key))
        monitor.outbox.mute_held()
        monitor.bus.publish("incident", {})
        return MuteRecord(key=body.key, until=until, by=actor, forever=body.forever)

    @app.delete("/api/mutes/{key:path}", status_code=204)
    async def delete_mute(key: str, monitor: MonitorDep, actor: ActorDep) -> None:
        if not monitor.store.clear_mute(key):
            raise HTTPException(404, "no such mute")

    # Checks of the dashboard (dashboard_checks.py). Reads are open like the others; every
    # change and the test need the admin key.
    @app.get("/api/checks")
    async def list_checks(monitor: MonitorDep, request: Request) -> dict[str, Any]:
        return monitor.dashboard_checks.listing(
            monitor.redact, limited=anonymous_view(monitor, request)
        )

    @app.get("/api/checks/yaml", response_class=PlainTextResponse)
    async def checks_as_yaml(monitor: MonitorDep, request: Request) -> str:
        if anonymous_view(monitor, request):  # the file shows every address: login only
            raise HTTPException(401, HIDDEN)
        return monitor.dashboard_checks.yaml_text()

    @app.post("/api/checks", status_code=201)
    async def add_check(
        body: dict[str, Any], monitor: MonitorDep, actor: ActorDep
    ) -> dict[str, Any]:
        row = monitor.dashboard_checks.create(body, actor, monitor.now())
        monitor.dashboard_checks_changed()
        return monitor.dashboard_checks.describe(row)

    @app.put("/api/checks/{check_id}")
    async def change_check(
        check_id: int, body: dict[str, Any], monitor: MonitorDep, actor: ActorDep
    ) -> dict[str, Any]:
        row = monitor.dashboard_checks.change(check_id, body, actor, monitor.now())
        monitor.dashboard_checks_changed()
        return monitor.dashboard_checks.describe(row)

    @app.delete("/api/checks/{check_id}", status_code=204)
    async def remove_check(check_id: int, monitor: MonitorDep, actor: ActorDep) -> None:
        monitor.dashboard_checks.remove(check_id, actor, monitor.now())
        monitor.dashboard_checks_changed()

    @app.post("/api/checks/undo")
    async def undo_check(monitor: MonitorDep, actor: ActorDep, request: Request) -> dict[str, Any]:
        monitor.dashboard_checks.undo(actor, monitor.now())
        monitor.dashboard_checks_changed()
        return monitor.dashboard_checks.listing(
            monitor.redact, limited=anonymous_view(monitor, request)
        )

    @app.post("/api/checks/test")
    async def test_check(
        body: dict[str, Any], monitor: MonitorDep, actor: ActorDep
    ) -> dict[str, Any]:
        return await monitor.dashboard_checks.test(
            body,
            client=monitor.client,
            unverified=monitor.unverified_client,
            redact=monitor.redact,
            timeout_s=monitor.config.detectors.probes.timeout_s,
        )

    @app.post("/api/events", status_code=202)
    async def app_event(event: AppEvent, request: Request, monitor: MonitorDep) -> Accepted:
        app_cfg = monitor.app_for_token(bearer(request))
        if app_cfg is None:
            raise HTTPException(401, "invalid or missing app token")
        if not monitor.allow_event(app_cfg.name, app_cfg.rate_limit_per_min):
            monitor.metrics.app_events.labels(app_cfg.name, "rate_limited").inc()
            raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
        # The app name is the trusted prefix, and severity is capped by the app's grant.
        severity = min(event.severity, app_cfg.max_severity, key=lambda s: s.rank)
        monitor.metrics.app_events.labels(app_cfg.name, "accepted").inc()
        await monitor.emit(
            Signal(
                source=f"app:{app_cfg.name}",
                subject=event.subject,
                status=event.status,
                message=event.message,
                severity=severity,
                details=event.details,
            )
        )
        return Accepted()

    async def ping(request: Request, monitor: MonitorDep, rest: str = "") -> Response:
        """`/ping/TOKEN`, `.../start`, `.../fail`, `.../log` and `.../0` to `.../255`, as
        healthchecks.io has them. `PingPaths` has taken the token out of the path."""
        name = monitor.job_of_ping(request, request.scope.get(PING_TOKEN_KEY, ""))
        number = rest.isascii() and rest.isdigit() and len(rest) <= 3 and int(rest) <= 255
        if rest not in ("", "start", "fail", "log") and not number:
            raise HTTPException(404, "not found")
        if not monitor.allow_event(f"ping:{name}", PINGS_PER_MIN):
            raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
        body, truncated = await _ping_body(request)
        run = request.query_params.get("rid", "")
        known = run if re.fullmatch(r"[A-Za-z0-9-]{1,64}", run) else None
        await monitor.ping(name, rest, known, body, truncated)
        return PlainTextResponse("OK")

    for path in ("/ping", "/ping/{rest:path}"):
        app.add_api_route(path, ping, methods=["GET", "HEAD", "POST"], include_in_schema=False)

    async def message_link(request: Request, monitor: MonitorDep) -> Response:
        """`/a/LINK`; `PingPaths` has taken the link out of the path."""
        response = monitor.open_link(request, request.scope.get(LINK_TOKEN_KEY, ""))
        if request.method == "POST":
            # The web app of ntfy sends from its own site and must see that it worked. This
            # lets no page do more than it can with the link alone.
            response.headers["Access-Control-Allow-Origin"] = "*"
        return response

    app.add_api_route("/a", message_link, methods=["GET", "HEAD", "POST"], include_in_schema=False)

    @app.post("/internal/job", include_in_schema=False, dependencies=[Depends(_with_hook_token)])
    async def job_report(report: JobReport, monitor: MonitorDep) -> JobAnswer:
        cfg = monitor.jobs.configured.get(report.name)
        if cfg is not None and cfg.files is not None:
            raise HTTPException(
                409,
                f"job {report.name!r} watches its files, so a report is refused: it would "
                "hide that no new file came.",
            )
        try:
            return await monitor.job_report(report)
        except TooManyJobs:
            raise HTTPException(
                409,
                f"there are {MAX_JOBS} jobs already; forget one on the dashboard or remove "
                "one from the config",
            ) from None

    @app.get("/api/jobs")
    async def list_jobs(monitor: MonitorDep) -> list[JobView]:
        return monitor.jobs.view(monitor.now())

    @app.delete("/api/jobs/{name}", status_code=204)
    async def forget_job(name: str, monitor: MonitorDep, actor: ActorDep) -> None:
        if name in monitor.jobs.configured:
            raise HTTPException(
                409,
                f"{name} is in the config; remove it from `jobs:` and restart monaitoring",
            )
        if monitor.store.job(name) is None:
            raise HTTPException(404, "no such job")
        monitor.jobs.forget(name)
        monitor.close_gone_jobs()
        monitor.bus.publish("jobs", {})

    @app.post("/internal/unit-failed/{unit}", status_code=202, include_in_schema=False)
    async def unit_failed(
        unit: str,
        request: Request,
        monitor: MonitorDep,
        result: str | None = None,
        exit_code: str | None = None,
        exit_status: str | None = None,
    ) -> Accepted:
        if not monitor.auth.hook_ok(request):
            raise HTTPException(401, "hook token required")
        if not _valid_unit(unit):
            raise HTTPException(422, "invalid unit name")
        if is_ignored(unit, monitor.config.detectors.systemd.ignore_units):
            log.info("hook: %s failed, ignored (detectors.systemd.ignore_units)", unit)
            return Accepted()  # accepted, so the report unit does not fail too
        info = exit_info(result, exit_code, exit_status)
        if monitor.unit_reports is None:
            await monitor.unit_failed(unit, reason(info, {}) or UNKNOWN_REASON)
        else:
            monitor.unit_reports.report(unit, info)
        return Accepted()

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request, monitor: MonitorDep) -> Response:
        """Prometheus text format, or OpenMetrics when the scraper's Accept asks for it."""
        cfg = monitor.config.metrics
        if not cfg.enabled:
            raise HTTPException(404, "metrics are off (metrics.enabled)")
        expected = cfg.token()
        if expected is not None:
            given = bearer(request)
            if not (expected and given and hmac.compare_digest(_hash(expected), _hash(given))):
                raise HTTPException(
                    401, "metrics token required", headers={"WWW-Authenticate": "Bearer"}
                )
        body, content_type = monitor.metrics.render(request.headers.get("accept"))
        return Response(body, media_type=content_type, headers={"Cache-Control": "no-store"})

    @app.get("/themes/{name}", include_in_schema=False)
    async def theme(name: str, monitor: MonitorDep) -> Response:
        """A theme file from server.themes_dir; an empty stylesheet when there is none. Also
        the fonts and pictures of a theme: the dashboard loads nothing from other servers."""
        folder = monitor.config.server.themes_dir
        headers = {"Cache-Control": "no-cache"}
        if folder and re.fullmatch(r"[A-Za-z0-9_-]{1,64}\.css", name):
            path = folder / name
            if path.is_file():
                return FileResponse(path, media_type="text/css", headers=headers)
        if folder and (asset := re.fullmatch(THEME_ASSET, name)):
            try:  # only a file that really is in the folder: a link must not lead out
                path = (folder / name).resolve(strict=True)
                inside = path.is_file() and path.is_relative_to(folder.resolve())
            except (OSError, RuntimeError):  # not there, not readable, a link in a circle
                inside = False
            if inside:
                media_type = THEME_TYPES[asset[1].lower()]
                return FileResponse(path, media_type=media_type, headers=headers)
        if not name.endswith(".css"):
            raise HTTPException(404, "not found")
        return Response("", media_type="text/css", headers=headers)

    _mount_ui(app)
    return app


def _link_page(page: message_links.Page, more: dict[str, str] | None = None) -> Response:
    headers = message_links.HEADERS | (more or {})
    return HTMLResponse(page.html(), status_code=page.status, headers=headers)


def _cookie_flags(request: Request) -> dict[str, Any]:
    # `Secure` when the browser says that it came over HTTPS; X-Forwarded-Proto is not
    # trusted here. Lax: not sent along with a request that another site makes.
    secure = request.headers.get("origin", "").startswith("https://")
    return {"path": "/", "httponly": True, "samesite": "lax", "secure": secure}


async def _while_signed_in(
    events: AsyncGenerator[str], monitor: Monitor, cookie: str
) -> AsyncGenerator[str]:
    """End a live stream once its session is over: looked at before each part, and the
    stream sends a keep-alive every 15 s, so never later than that."""
    async with aclosing(events):
        async for chunk in events:
            if not monitor.auth.session_ok(cookie):
                return
            yield chunk


MCP_PROTOCOL = "2025-06-18"


def _rpc_error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


async def _mcp_handle(session: Any, msg: Any) -> dict[str, Any] | None:
    """One JSON-RPC message. Notifications (no id) get no reply."""
    if not isinstance(msg, dict):
        return _rpc_error(None, -32600, "invalid request")
    method = msg.get("method")
    msg_id = msg.get("id")
    raw_params = msg.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
    if msg_id is None:
        return None
    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": str(params.get("protocolVersion") or MCP_PROTOCOL),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "monaitoring", "version": __version__},
            "instructions": "Read-only tools for diagnosing this host. They never change it.",
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {
            "tools": [
                {"name": s.name, "description": s.description, "inputSchema": s.parameters}
                for s in session.specs()
            ]
        }
    elif method == "tools/call":
        text, ok = await session.call(str(params.get("name", "")), params.get("arguments") or {})
        result = {"content": [{"type": "text", "text": text}], "isError": not ok}
    else:
        return _rpc_error(msg_id, -32601, f"method not found: {method}")
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


UI_DIR = Path(__file__).parent / "web"
# What a theme may bring besides CSS, by the ending of the name.
THEME_TYPES = {
    "woff2": "font/woff2",
    "woff": "font/woff",
    "ttf": "font/ttf",
    "otf": "font/otf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "svg": "image/svg+xml",
}
THEME_ASSET = rf"[A-Za-z0-9_-][A-Za-z0-9_.-]{{0,63}}\.((?i:{'|'.join(THEME_TYPES)}))"


def _mount_ui(app: FastAPI) -> None:
    """Serve the built dashboard (src/monaitoring/web, from `npm run build` in frontend/).
    Unknown paths get index.html so deep links (/incidents/7) work; /api stays JSON."""
    index = UI_DIR / "index.html"

    @app.get("/{path:path}", include_in_schema=False)
    async def ui(path: str) -> Response:
        # "docs" and "redoc": API pages that are turned off, not pages of the dashboard.
        gone = {"api", "internal", "metrics", "docs", "redoc"}
        if path.startswith(("api/", "internal/", "docs/", "redoc/")) or path in gone:
            raise HTTPException(404, "not found")
        if not index.exists():
            return Response(
                "monaitoring: the dashboard is not built. Run `npm ci && npm run build` in "
                "frontend/, or use the API under /api.\n",
                media_type="text/plain",
                status_code=503,
            )
        candidate = (UI_DIR / path).resolve()
        if path and candidate.is_file() and candidate.is_relative_to(UI_DIR.resolve()):
            cache = (
                "public, max-age=31536000, immutable" if "/assets/" in f"/{path}" else "no-cache"
            )
            return FileResponse(candidate, headers={"Cache-Control": cache})
        if path.startswith("assets/"):
            # A script or style file of an older version: the page must see an error, not
            # index.html under the old name, which the browser cannot read as a script.
            raise HTTPException(404, "not found")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})


async def _ping_body(request: Request) -> tuple[bytes, bool]:
    """The end of the body of a ping, and whether there was more before. Refused above
    PING_MAX_BYTES; only the end is kept in memory."""
    too_large = HTTPException(413, "request body too large")
    declared = request.headers.get("content-length", "")
    if declared.isascii() and declared.isdigit() and int(declared) > PING_MAX_BYTES:
        raise too_large
    kept = bytearray()
    total = 0
    try:
        async with asyncio.timeout(PING_BODY_S):
            async for chunk in request.stream():
                total += len(chunk)
                if total > PING_MAX_BYTES:
                    raise too_large
                kept += chunk
                if len(kept) > 2 * WINDOW_BYTES:
                    del kept[:-WINDOW_BYTES]
    except TimeoutError:
        raise HTTPException(408, "the body took too long") from None
    except ClientDisconnect:
        raise HTTPException(400, "the client went away") from None
    return bytes(kept), total > len(kept)


def _probe_list(monitor: Monitor, hide: bool = False) -> list[tuple[str, str]]:
    """(name, address) of the websites. `hide`, for a visitor without a login: the address is
    there, because the overview links to it, but not its query, which can hold a token."""
    return [
        (p.name, str(p.url).partition("?")[0] if hide else str(p.url)) for p in monitor.all_probes()
    ]


def anonymous_view(monitor: Monitor, request: Request) -> bool:
    """True when nobody is logged in: then addresses, values and changes stay hidden."""
    return monitor.auth.viewer(request) is None


def _checked(monitor: Monitor) -> dashboard.Checked:
    det = monitor.config.detectors
    groups = {
        p.name: p.group or "Devices"
        for p in monitor.all_probes()
        if p.group or p.url.scheme == "ping"
    }
    return dashboard.Checked(
        groups=groups,
        probe_every_s=det.probes.interval_s if det.probes.enabled else None,
        dns_every_s=det.dns.interval_s if det.dns.enabled else None,
        dns_looks=monitor.dns_looks(),
        public_names=det.network.public_names,
        address_every_s=ADDRESS_EVERY_S if det.network.enabled else None,
        address_looks=monitor.address_looks(),
    )


def _links(monitor: Monitor) -> dashboard.LinkTable:
    """Discovered links per probe (by upstream), then the config's `link:` and `links:`."""
    probes = monitor.all_probes()
    return dashboard.LinkTable.build(
        # Not for a ping: it has no port, so it is no upstream of a route.
        (
            (p.name, monitor.discovery.links_for(str(p.url)))
            for p in probes
            if p.url.scheme != "ping"
        ),
        [
            *((p.name, [str(p.link)]) for p in probes if p.link is not None),
            *((name, [str(u) for u in urls]) for name, urls in monitor.config.links.items()),
        ],
    )


_UNIT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:-_.\\@")


def _valid_unit(unit: str) -> bool:
    return 0 < len(unit) <= 256 and set(unit) <= _UNIT_CHARS and "." in unit
