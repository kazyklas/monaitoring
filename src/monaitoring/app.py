"""FastAPI app and the monitor that wires detectors, engine, store and notifiers together."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import time
from collections import deque
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, field_validator

from . import __version__
from .auth import Auth, bearer, check_same_origin
from .config import AppConfig, Config
from .detectors import Detector, run_periodic
from .detectors.dns import DnsDetector
from .detectors.http_probe import HttpProbeDetector
from .detectors.systemd import (
    DbusUnits,
    UnitRecoveryDetector,
    UnitScanDetector,
    UnitSource,
    is_ignored,
)
from .engine import Engine
from .limits import BodyLimitMiddleware
from .models import (
    Incident,
    IncidentState,
    MuteRecord,
    NotificationRecord,
    Severity,
    Signal,
    SignalRecord,
    SignalStatus,
    utcnow,
)
from .notifiers import Outbox, build_notifiers
from .store import Store

log = logging.getLogger(__name__)

SWEEP_INTERVAL_S = 15
PRUNE_INTERVAL_S = 3600
MAX_DETAILS_BYTES = 8 * 1024
FALLBACK_SYSTEMD_TTL_S = 3600


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Monitor:
    def __init__(
        self,
        config: Config,
        store: Store,
        client: httpx.AsyncClient,
        units: UnitSource | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.client = client
        self.units = units
        self.auth = Auth(config.auth, config.server.state_dir)
        # Push-style sources never send "ok": they recover after a silence.
        ttl = {f"app:{a.name}:": a.expire_after_s for a in config.apps if a.expire_after_s}
        self.engine = Engine(store, config.notify_rules, ttl)
        self.outbox = Outbox(store, build_notifiers(config.notify, client), config.notify_rules)
        self._app_tokens = {_hash(a.token): a for a in config.apps}
        self._app_hits: dict[str, deque[float]] = {}
        self.detectors: list[Detector] = []
        self.unit_scan: UnitScanDetector | None = None
        self._build_detectors()

    def _build_detectors(self) -> None:
        det = self.config.detectors
        if det.probes.enabled and self.config.probes:
            self.detectors.append(
                HttpProbeDetector(
                    self.config.probes,
                    self.client,
                    self.store,
                    interval_s=det.probes.interval_s,
                    failures_to_open=det.probes.failures_to_open,
                )
            )
        if det.dns.enabled and det.dns.names:
            self.detectors.append(DnsDetector(det.dns))
        if det.systemd.enabled and self.units is not None:
            self.detectors.append(UnitRecoveryDetector(self.units, self.store, det.systemd))
            self.unit_scan = UnitScanDetector(self.units, self.store, det.systemd)
            self.detectors.append(self.unit_scan)
        elif det.systemd.enabled:
            # Without D-Bus we cannot see a unit come back, so let reports expire.
            log.warning("systemd detectors off; failed-unit incidents expire after 1 h")
            self.engine.ttl["systemd:"] = FALLBACK_SYSTEMD_TTL_S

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

    async def emit(self, signal: Signal) -> None:
        # The engine is synchronous, so signals cannot interleave on the event loop.
        for event in self.engine.process(signal):
            self.outbox.enqueue(event)

    async def sweep_forever(self) -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL_S)
            try:
                for event in self.engine.sweep(utcnow()):
                    self.outbox.enqueue(event)
            except Exception:
                log.exception("sweep failed")

    async def prune_forever(self) -> None:
        r = self.config.retention
        while True:
            try:
                self.store.prune(
                    utcnow(),
                    probe_days=r.probe_days,
                    probe_hourly_days=r.probe_hourly_days,
                    incident_days=r.incident_days,
                )
            except Exception:
                log.exception("retention pass failed")
            await asyncio.sleep(PRUNE_INTERVAL_S)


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


class MuteRequest(BaseModel):
    hours: float = Field(default=24, gt=0, le=24 * 30)


class ServiceMuteRequest(MuteRequest):
    key: str = Field(pattern=r"^[^\x00-\x1f\x7f]{1,300}$")  # source:subject


class IncidentDetail(BaseModel):
    incident: Incident
    signals: list[SignalRecord]
    notifications: list[NotificationRecord]


class Accepted(BaseModel):
    status: str = "accepted"


class Health(BaseModel):
    status: str  # "ok" (HTTP 200), or "degraded" (HTTP 503) when notifications were dropped
    version: str
    notifications_pending: int = 0
    notifications_failed: int = 0


def get_monitor(request: Request) -> Monitor:
    monitor: Monitor = request.app.state.monitor
    return monitor


MonitorDep = Annotated[Monitor, Depends(get_monitor)]


def admin_actor(request: Request, monitor: MonitorDep) -> str:
    """Dependency for every call that changes state."""
    check_same_origin(request)
    actor = monitor.auth.admin_actor(request)
    if actor is None:
        raise HTTPException(401, "admin token required", headers={"WWW-Authenticate": "Bearer"})
    return actor


ActorDep = Annotated[str, Depends(admin_actor)]


def create_app(
    config: Config,
    *,
    start_background: bool = True,
    store: Store | None = None,
    http_client: httpx.AsyncClient | None = None,
    units: UnitSource | None = None,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        client = http_client or httpx.AsyncClient(timeout=config.detectors.probes.timeout_s)
        db = store or Store(config.server.state_dir / "monaitoring.db")
        source = units
        if source is None and start_background and config.detectors.systemd.enabled:
            source = await DbusUnits.connect()
        monitor = Monitor(config, db, client, source)
        app.state.monitor = monitor
        tasks: list[asyncio.Task[None]] = []
        if start_background:
            tasks = [asyncio.create_task(run_periodic(d, monitor.emit)) for d in monitor.detectors]
            tasks += [
                asyncio.create_task(monitor.outbox.run_forever()),
                asyncio.create_task(monitor.sweep_forever()),
                asyncio.create_task(monitor.prune_forever()),
            ]
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()
            for t in tasks:
                with suppress(asyncio.CancelledError):
                    await t
            if http_client is None:
                await client.aclose()
            db.close()

    app = FastAPI(title="monaitoring", version=__version__, lifespan=lifespan)
    app.add_middleware(BodyLimitMiddleware)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.server.effective_allowed_hosts())

    @app.get("/api/health")
    async def health(monitor: MonitorDep, response: Response) -> Health:
        pending, failed = monitor.store.notification_counts()
        if failed:
            response.status_code = 503  # dead-man checks often look at the status code only
        return Health(
            status="degraded" if failed else "ok",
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
    ) -> list[Incident]:
        if since is not None and since.tzinfo is None:
            since = since.replace(tzinfo=UTC)  # a bare timestamp means UTC, never server-local
        return monitor.store.list_incidents(
            [state] if state else None, service=service, since=since
        )

    def _require(monitor: Monitor, incident_id: int) -> Incident:
        try:
            return monitor.store.get_incident(incident_id)
        except KeyError:
            raise HTTPException(404, "no such incident") from None

    @app.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: int, monitor: MonitorDep) -> IncidentDetail:
        incident = _require(monitor, incident_id)
        return IncidentDetail(
            incident=incident,
            signals=monitor.store.signals_for(incident_id),
            notifications=monitor.store.notifications_for(incident_id),
        )

    @app.post("/api/incidents/{incident_id}/ack")
    async def ack(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.store.set_ack(incident_id, actor)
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
        return monitor.engine.resolve_by_hand(incident_id, utcnow())

    @app.post("/api/incidents/{incident_id}/mute")
    async def mute(
        incident_id: int, body: MuteRequest, monitor: MonitorDep, actor: ActorDep
    ) -> Incident:
        _require(monitor, incident_id)
        monitor.store.mute_incident(incident_id, utcnow() + timedelta(hours=body.hours), actor)
        return monitor.store.get_incident(incident_id)

    @app.delete("/api/incidents/{incident_id}/mute")
    async def unmute(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.store.unmute_incident(incident_id)
        return monitor.store.get_incident(incident_id)

    @app.get("/api/mutes")
    async def list_mutes(monitor: MonitorDep) -> list[MuteRecord]:
        return monitor.store.list_mutes(utcnow())

    @app.post("/api/mutes")
    async def add_mute(
        body: ServiceMuteRequest, monitor: MonitorDep, actor: ActorDep
    ) -> MuteRecord:
        until = utcnow() + timedelta(hours=body.hours)
        monitor.store.set_mute(body.key, until, actor)
        return MuteRecord(key=body.key, until=until, by=actor)

    @app.delete("/api/mutes/{key:path}", status_code=204)
    async def delete_mute(key: str, monitor: MonitorDep, actor: ActorDep) -> None:
        if not monitor.store.clear_mute(key):
            raise HTTPException(404, "no such mute")

    @app.post("/api/events", status_code=202)
    async def app_event(event: AppEvent, request: Request, monitor: MonitorDep) -> Accepted:
        app_cfg = monitor.app_for_token(bearer(request))
        if app_cfg is None:
            raise HTTPException(401, "invalid or missing app token")
        if not monitor.allow_event(app_cfg.name, app_cfg.rate_limit_per_min):
            raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": "60"})
        # The app name is the trusted prefix, and severity is capped by the app's grant.
        severity = min(event.severity, app_cfg.max_severity, key=lambda s: s.rank)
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

    @app.post("/internal/unit-failed/{unit}", status_code=202, include_in_schema=False)
    async def unit_failed(unit: str, request: Request, monitor: MonitorDep) -> Accepted:
        if not monitor.auth.hook_ok(request):
            raise HTTPException(401, "hook token required")
        if not _valid_unit(unit):
            raise HTTPException(422, "invalid unit name")
        if is_ignored(unit, monitor.config.detectors.systemd.ignore_units):
            log.info("hook: %s failed, ignored (detectors.systemd.ignore_units)", unit)
            return Accepted()  # accepted, so the report unit does not fail too
        await monitor.emit(
            Signal(
                source="systemd",
                subject=unit,
                status=SignalStatus.FAILING,
                message="unit entered failed state",
                cause_marker=f"unit:{unit}",
            )
        )
        return Accepted()

    return app


_UNIT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:-_.\\@")


def _valid_unit(unit: str) -> bool:
    return 0 < len(unit) <= 256 and set(unit) <= _UNIT_CHARS and "." in unit
