"""FastAPI app and the monitor that wires detectors, engine, store and notifiers together."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import re
import time
from collections import deque
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from . import __version__, dashboard
from .auth import Auth, bearer, check_same_origin
from .config import AppConfig, Config
from .dashboard import IncidentDetail, IncidentRow, Overview, ServiceDetail, ServiceSummary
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
from .diagnosis import Diagnoser
from .engine import Engine, Event, EventKind
from .events import EventBus
from .evidence import Collector
from .host import Journal, Vitals, VitalsReader
from .limits import BodyLimitMiddleware
from .models import (
    Incident,
    IncidentState,
    MuteRecord,
    Severity,
    Signal,
    SignalStatus,
    UserState,
    utcnow,
)
from .notifiers import Outbox, build_notifiers
from .providers import ProviderError, build_provider
from .store import Store

log = logging.getLogger(__name__)

SWEEP_INTERVAL_S = 15
PRUNE_INTERVAL_S = 3600
MAX_DETAILS_BYTES = 8 * 1024
FALLBACK_SYSTEMD_TTL_S = 3600


def _same_cause(a: dict[str, Any], b: dict[str, Any]) -> bool:
    norm = " ".join(str(a.get("probable_cause", "")).lower().split())
    return norm == " ".join(str(b.get("probable_cause", "")).lower().split())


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
        self.bus = EventBus()
        self.journal = Journal()
        self.vitals_reader = VitalsReader([str(config.server.state_dir), "/"])
        self.vitals: Vitals | None = None
        self.collector = Collector(
            config,
            store,
            journal=self.journal,
            units=units if hasattr(units, "unit_properties") else None,  # type: ignore[arg-type]
            vitals=self.vitals_reader,
        )
        models = config.models
        self.diagnoser = Diagnoser(
            config,
            store,
            build_provider(models.default, client) if models.default else None,
            build_provider(models.escalation, client) if models.escalation else None,
        )
        # "Opened" pushes held back until the diagnosis is ready (or notify_wait_s passed).
        self._held: dict[int, Event] = {}
        self._running: set[int] = set()  # incidents with an investigation in progress
        self._tasks: set[asyncio.Task[None]] = set()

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
        events = self.engine.process(signal)
        if signal.status is SignalStatus.FAILING or events:
            self.bus.publish("signal", {"key": signal.key, "status": signal.status.value})
        for event in events:
            self.dispatch(event)

    # -- delivery and diagnosis ----------------------------------------------------------

    def dispatch(self, event: Event) -> None:
        """Hand an engine event to the outbox, holding a new incident's push for its
        diagnosis. Anything else about a held incident first releases the held push, so
        pushes never arrive out of order ("recovered" before "down")."""
        inc_id = event.incident.id
        if inc_id in self._held and event.kind is not EventKind.BASELINE:
            self._release(inc_id, None)
        starts = event.kind in (EventKind.OPENED, EventKind.REOPENED)
        if starts and self.diagnoser.enabled:
            latest = self.store.latest_diagnosis(inc_id)
            fresh = event.kind is EventKind.OPENED or latest is None
            # Hold only while a diagnosis is actually on its way; a reopen of an incident
            # that was already diagnosed goes out at once, with the known cause.
            coming = inc_id in self._running or fresh
            if event.notify and coming and self.config.diagnosis.notify_wait_s > 0:
                self._held[inc_id] = event
                self._spawn(self._release_later(inc_id))
            elif event.notify:
                known = latest.result if latest and not fresh else None
                self.outbox.enqueue(event.with_diagnosis(known, event.incident))
            if fresh:
                self.start_investigation(inc_id)
        else:
            self.outbox.enqueue(event)
        self.bus.publish("incident", {"id": inc_id, "kind": event.kind.value})

    def _release(self, incident_id: int, diagnosis: dict[str, Any] | None) -> None:
        event = self._held.pop(incident_id, None)
        if event is None:
            return
        try:
            incident = self.store.get_incident(incident_id)
        except KeyError:
            return
        self.outbox.enqueue(event.with_diagnosis(diagnosis, incident))

    async def _release_later(self, incident_id: int) -> None:
        await asyncio.sleep(self.config.diagnosis.notify_wait_s)
        if incident_id in self._held:
            log.info("diagnosis of #%d not ready; sending the plain alert", incident_id)
            self._release(incident_id, None)

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def start_investigation(self, incident_id: int, *, tier: int | None = None) -> bool:
        """Claim the incident and start an investigation in the background. One per incident
        at a time; the claim is synchronous, so two callers can never both start one."""
        if incident_id in self._running:
            return False
        self._running.add(incident_id)
        self._spawn(self._investigation(incident_id, tier))
        return True

    async def _investigation(self, incident_id: int, tier: int | None) -> None:
        """Collect evidence, run tier 1 (or the requested tier), escalate when warranted."""
        try:
            await self._investigate(incident_id, tier)
        except Exception:
            log.exception("investigation of #%d failed", incident_id)
            self._release(incident_id, None)
        finally:
            self._running.discard(incident_id)
            self.bus.publish("diagnosis", {"id": incident_id, "state": "finished"})

    async def _investigate(self, incident_id: int, tier: int | None) -> None:
        now = utcnow()
        incident = self.store.get_incident(incident_id, now)
        self.bus.publish("diagnosis", {"id": incident_id, "state": "collecting"})
        parts = await self.collector.collect(incident, now)
        self.store.save_evidence(incident_id, parts, now)
        previous = self.store.latest_diagnosis(incident_id)

        first = tier or 1
        self.bus.publish("diagnosis", {"id": incident_id, "state": "running", "tier": first})
        result = await self.diagnoser.diagnose(incident, parts, first, utcnow())
        if result is not None:
            self.store.mark_diagnosed(incident_id)
        payload = result.model_dump(mode="json") if result else None
        self._release(incident_id, payload)
        self.bus.publish("incident", {"id": incident_id, "kind": "diagnosed"})

        if tier is None:
            reason = self.diagnoser.should_escalate(incident, result, utcnow())
            if reason is None:
                return
            log.info("escalating #%d to tier 2: %s", incident_id, reason)
            self.bus.publish("diagnosis", {"id": incident_id, "state": "running", "tier": 2})
            better = await self.diagnoser.diagnose(incident, parts, 2, utcnow())
            if better is not None:
                self.store.mark_diagnosed(incident_id)
                self._announce_improved(incident_id, result, better.model_dump(mode="json"))
        elif result is not None and previous and previous.result:
            # Asked for by hand: tell the user only if the cause actually changed.
            self._announce_improved_from(incident_id, previous.result, payload)

    def _announce_improved(self, incident_id: int, before: Any, after: dict[str, Any]) -> None:
        old = before.model_dump(mode="json") if before is not None else None
        self._announce_improved_from(incident_id, old, after)

    def _announce_improved_from(
        self, incident_id: int, before: dict[str, Any] | None, after: dict[str, Any] | None
    ) -> None:
        if after is None:
            return
        if before and _same_cause(before, after):
            return
        incident = self.store.get_incident(incident_id)
        notify = incident.user_state is UserState.DOWN and not incident.muted
        self.outbox.enqueue(Event(EventKind.IMPROVED, incident, notify=notify, diagnosis=after))
        self.bus.publish("incident", {"id": incident_id, "kind": "improved"})

    async def ask(self, incident_id: int, question: str) -> None:
        try:
            answer = await self.diagnoser.answer(self.store.get_incident(incident_id), question)
        except Exception as exc:
            # Only ProviderError messages are known to be safe to show (no URLs, no keys).
            reason = str(exc) if isinstance(exc, ProviderError) and str(exc) else None
            answer = f"(no answer: {reason or type(exc).__name__})"
            log.warning("follow-up on #%d failed: %s", incident_id, type(exc).__name__)
        self.store.add_message(incident_id, "assistant", answer, utcnow())
        self.bus.publish("message", {"id": incident_id})

    async def vitals_forever(self, interval_s: float = 15) -> None:
        while True:
            try:
                self.vitals = await self.vitals_reader.read()
                self.bus.publish("vitals", {})
            except Exception:
                log.exception("reading vitals failed")
            await asyncio.sleep(interval_s)

    async def sweep_forever(self) -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL_S)
            try:
                for event in self.engine.sweep(utcnow()):
                    self.dispatch(event)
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


class Question(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class InvestigateRequest(BaseModel):
    tier: int | None = Field(default=None, ge=1, le=2)


class NotifierInfo(BaseModel):
    name: str
    type: str
    min_severity: Severity


class Settings(BaseModel):
    """What the Settings page shows. Never secrets: no URLs, tokens or key files."""

    version: str
    detectors: dict[str, Any]
    notify_rules: dict[str, Any]
    retention: dict[str, Any]
    probes: list[dict[str, Any]]
    notifiers: list[NotifierInfo]
    apps: list[dict[str, Any]]
    models: dict[str, Any]
    tier2_budget: int | None
    tier2_used_today: int
    mutes: list[MuteRecord]
    site_notes: bool


class TestResult(BaseModel):
    notifier: str
    ok: bool
    error: str | None = None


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
                asyncio.create_task(monitor.vitals_forever()),
            ]
        if db.interrupted_diagnoses():
            log.info("marked diagnoses interrupted by the last restart as failed")
        try:
            yield
        finally:
            # Held "opened" pushes live in memory only: queue them plain before stopping,
            # or a restart inside notify_wait_s would swallow the alert for good.
            for inc_id in list(monitor._held):
                monitor._release(inc_id, None)
            tasks += list(monitor._tasks)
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
    ) -> list[IncidentRow]:
        if since is not None and since.tzinfo is None:
            since = since.replace(tzinfo=UTC)  # a bare timestamp means UTC, never server-local
        incidents = monitor.store.list_incidents(
            [state] if state else None, service=service, since=since
        )
        return [dashboard.incident_row(monitor.store, i) for i in incidents]

    def _require(monitor: Monitor, incident_id: int) -> Incident:
        try:
            return monitor.store.get_incident(incident_id)
        except KeyError:
            raise HTTPException(404, "no such incident") from None

    @app.get("/api/incidents/{incident_id}")
    async def get_incident(incident_id: int, monitor: MonitorDep) -> IncidentDetail:
        incident = _require(monitor, incident_id)
        store = monitor.store
        return IncidentDetail(
            incident=incident,
            signals=store.signals_for(incident_id),
            notifications=store.notifications_for(incident_id),
            diagnoses=store.diagnoses_for(incident_id),
            evidence=store.evidence_for(incident_id),
            messages=store.messages_for(incident_id),
            investigating=incident_id in monitor._running,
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
        if tier == 2 and diag.budget_left(utcnow()) <= 0:
            raise HTTPException(429, "tier 2 daily budget used up")
        if not monitor.start_investigation(incident_id, tier=tier):
            raise HTTPException(409, "an investigation is already running")
        return Accepted()

    @app.post("/api/incidents/{incident_id}/messages", status_code=202)
    async def ask(
        incident_id: int, body: Question, monitor: MonitorDep, actor: ActorDep
    ) -> Accepted:
        _require(monitor, incident_id)
        if not monitor.diagnoser.enabled:
            raise HTTPException(409, "no model configured (models.default)")
        # Redacted before it is stored, shown or sent: people paste log lines with secrets.
        text = monitor.collector.redactor()(body.text)
        monitor.store.add_message(incident_id, "user", text, utcnow())
        monitor.bus.publish("message", {"id": incident_id})
        monitor._spawn(monitor.ask(incident_id, text))
        return Accepted()

    @app.get("/api/overview")
    async def get_overview(monitor: MonitorDep) -> Overview:
        return dashboard.overview(
            monitor.store,
            utcnow(),
            _probe_list(monitor),
            monitor.config.detectors.dns.names,
            monitor.vitals,
            monitor.diagnoser.enabled,
        )

    @app.get("/api/services")
    async def list_services(monitor: MonitorDep) -> list[ServiceSummary]:
        return dashboard.services(
            monitor.store, utcnow(), _probe_list(monitor), monitor.config.detectors.dns.names
        )

    @app.get("/api/services/{name:path}")
    async def get_service(name: str, monitor: MonitorDep) -> ServiceDetail:
        now = utcnow()
        all_services = dashboard.services(
            monitor.store, now, _probe_list(monitor), monitor.config.detectors.dns.names
        )
        match = next((x for x in all_services if x.key == name), None) or next(
            (x for x in all_services if x.name == name), None
        )
        if match is None:
            raise HTTPException(404, "no such service")
        logs = None
        if match.kind == "unit" and monitor.journal.available:
            try:
                lines = await monitor.journal.read(
                    unit=match.name, since=now - timedelta(days=1), lines=200
                )
            except ValueError:
                lines = None
            if lines is not None:
                logs = [monitor.collector.redactor()(ln) for ln in lines]
        return dashboard.service_detail(monitor.store, now, match, logs)

    @app.get("/api/settings")
    async def get_settings(monitor: MonitorDep) -> Settings:
        cfg = monitor.config
        esc = cfg.models.escalation

        def model_info(m: Any) -> dict[str, Any] | None:
            return {"provider": m.provider, "model": m.model} if m else None

        return Settings(
            version=__version__,
            detectors=cfg.detectors.model_dump(mode="json"),
            notify_rules=cfg.notify_rules.model_dump(mode="json"),
            retention=cfg.retention.model_dump(mode="json"),
            probes=[
                {"name": p.name, "severity": p.severity, "expect_status": p.expect_status}
                for p in cfg.probes
            ],
            notifiers=[
                NotifierInfo(name=f"{n.type}:{i}", type=n.type, min_severity=n.min_severity)
                for i, n in enumerate(cfg.notify)
            ],
            apps=[
                {
                    "name": a.name,
                    "max_severity": a.max_severity,
                    "rate_limit_per_min": a.rate_limit_per_min,
                }
                for a in cfg.apps
            ],
            models={
                "default": model_info(cfg.models.default),
                "escalation": model_info(esc),
            },
            tier2_budget=esc.daily_budget if esc else None,
            tier2_used_today=(esc.daily_budget - monitor.diagnoser.budget_left(utcnow()))
            if esc
            else 0,
            mutes=monitor.store.list_mutes(utcnow()),
            site_notes=cfg.site_notes is not None,
        )

    @app.post("/api/notify/test")
    async def notify_test(monitor: MonitorDep, actor: ActorDep) -> list[TestResult]:
        from .notifiers import Message, describe_error

        out: list[TestResult] = []
        message = Message(
            kind="test",
            title="monaitoring test notification",
            body=f"Sent from the dashboard by {actor}.",
            priority="low",
            incident_id=0,
            payload={},
        )
        for notifier in monitor.outbox.notifiers.values():
            try:
                await notifier.send(message)
            except Exception as exc:
                out.append(TestResult(notifier=notifier.name, ok=False, error=describe_error(exc)))
            else:
                out.append(TestResult(notifier=notifier.name, ok=True))
        return out

    @app.get("/api/stream")
    async def stream(monitor: MonitorDep) -> StreamingResponse:
        return StreamingResponse(
            monitor.bus.stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/incidents/{incident_id}/ack")
    async def ack(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.store.set_ack(incident_id, actor)
        monitor.bus.publish("incident", {"id": incident_id})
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
        resolved = monitor.engine.resolve_by_hand(incident_id, utcnow())
        monitor.bus.publish("incident", {"id": incident_id})
        return resolved

    @app.post("/api/incidents/{incident_id}/mute")
    async def mute(
        incident_id: int, body: MuteRequest, monitor: MonitorDep, actor: ActorDep
    ) -> Incident:
        _require(monitor, incident_id)
        monitor.store.mute_incident(incident_id, utcnow() + timedelta(hours=body.hours), actor)
        monitor.bus.publish("incident", {"id": incident_id})
        return monitor.store.get_incident(incident_id)

    @app.delete("/api/incidents/{incident_id}/mute")
    async def unmute(incident_id: int, monitor: MonitorDep, actor: ActorDep) -> Incident:
        _require(monitor, incident_id)
        monitor.store.unmute_incident(incident_id)
        monitor.bus.publish("incident", {"id": incident_id})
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

    @app.get("/themes/{name}", include_in_schema=False)
    async def theme(name: str, monitor: MonitorDep) -> Response:
        """A theme file from server.themes_dir; an empty stylesheet when there is none."""
        folder = monitor.config.server.themes_dir
        if folder and re.fullmatch(r"[A-Za-z0-9_-]{1,64}\.css", name):
            path = folder / name
            if path.is_file():
                return FileResponse(
                    path, media_type="text/css", headers={"Cache-Control": "no-cache"}
                )
        return Response("", media_type="text/css", headers={"Cache-Control": "no-cache"})

    _mount_ui(app)
    return app


UI_DIR = Path(__file__).parent / "web"


def _mount_ui(app: FastAPI) -> None:
    """Serve the built dashboard (src/monaitoring/web, from `npm run build` in frontend/).
    Unknown paths get index.html so deep links (/incidents/7) work; /api stays JSON."""
    index = UI_DIR / "index.html"

    @app.get("/{path:path}", include_in_schema=False)
    async def ui(path: str) -> Response:
        if path.startswith(("api/", "internal/")) or path in {"api", "internal"}:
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
        return FileResponse(index, headers={"Cache-Control": "no-cache"})


def _probe_list(monitor: Monitor) -> list[tuple[str, str]]:
    return [(p.name, str(p.url)) for p in monitor.config.probes]


_UNIT_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:-_.\\@")


def _valid_unit(unit: str) -> bool:
    return 0 < len(unit) <= 256 and set(unit) <= _UNIT_CHARS and "." in unit
