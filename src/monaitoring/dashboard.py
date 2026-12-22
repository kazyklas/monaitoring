"""Read models for the dashboard: overview, services, incident rows.

A "service" is a watched thing: every configured probe, every DNS name, and every subject
that ever had an incident (systemd units, apps). Its status comes from open incidents
first, then from the latest probe result.
"""

from __future__ import annotations

import socket
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel

from . import __version__
from .host import Vitals
from .models import (
    DiagnosisRecord,
    Incident,
    IncidentState,
    MessageRecord,
    NotificationRecord,
    ProbeRow,
    SignalRecord,
)
from .store import Store

Status = Literal["ok", "degraded", "down", "muted", "unknown"]
ACTIVE = [IncidentState.OPEN, IncidentState.DIAGNOSED]
KINDS = {
    "probe": "probe",
    "dns": "dns",
    "systemd": "unit",
    "systemd-restart": "unit",
}


class IncidentRow(Incident):
    summary: str | None = None
    probable_cause: str | None = None
    confidence: float | None = None
    diagnosis_tier: int | None = None


class UptimeBucket(BaseModel):
    start: datetime
    checks: int
    ok: int
    avg_latency_ms: float | None


class ServiceSummary(BaseModel):
    name: str
    key: str
    kind: str  # probe, dns, unit, app
    status: Status
    url: str | None = None
    latency_ms: float | None = None
    uptime_24h: float | None = None  # percent of ok checks
    buckets: list[UptimeBucket] = []  # 24 hourly buckets, oldest first
    open_incident: int | None = None
    last_checked: datetime | None = None


class Overview(BaseModel):
    host: str
    version: str
    status: Literal["ok", "incidents"]
    open_count: int
    headline: str | None  # the first open incident's one-line cause
    incidents: list[IncidentRow]
    services: list[ServiceSummary]
    vitals: Vitals | None
    diagnosis_enabled: bool


class ServiceDetail(BaseModel):
    service: ServiceSummary
    daily: list[UptimeBucket]  # 30 days
    probes: list[ProbeRow]
    incidents: list[IncidentRow]
    logs: list[str] | None


class IncidentDetail(BaseModel):
    incident: Incident
    signals: list[SignalRecord]
    notifications: list[NotificationRecord]
    diagnoses: list[DiagnosisRecord] = []
    evidence: dict[str, str] = {}
    messages: list[MessageRecord] = []
    investigating: bool = False
    resolvable: bool = True


def incident_row(store: Store, incident: Incident) -> IncidentRow:
    row = IncidentRow(**incident.model_dump())
    latest = store.latest_diagnosis(incident.id)
    if latest and latest.result:
        row.summary = latest.result.get("summary")
        row.probable_cause = latest.result.get("probable_cause")
        conf = latest.result.get("confidence")
        row.confidence = float(conf) if isinstance(conf, int | float) else None
        row.diagnosis_tier = latest.tier
    return row


def _kind(key: str) -> str:
    source = key.split(":", 1)[0]
    return KINDS.get(source, "app" if source == "app" else source)


def _buckets(store: Store, name: str, now: datetime, hours: int, size_s: int) -> list[UptimeBucket]:
    since = now - timedelta(hours=hours)
    raw = store.probe_buckets(name, since, size_s)
    by_start = {b[0]: b for b in raw}
    out: list[UptimeBucket] = []
    first = int(since.timestamp()) // size_s * size_s + size_s
    for i in range(hours * 3600 // size_s):
        start = datetime.fromtimestamp(first + i * size_s, now.tzinfo)
        b = by_start.get(start)
        out.append(
            UptimeBucket(
                start=start,
                checks=b[1] if b else 0,
                ok=b[2] if b else 0,
                avg_latency_ms=round(b[3], 1) if b and b[3] is not None else None,
            )
        )
    return out


def services(
    store: Store,
    now: datetime,
    probes: list[tuple[str, str]],
    dns_names: list[str],
) -> list[ServiceSummary]:
    """`probes` is (name, url) from the config."""
    active = store.list_incidents(ACTIVE, limit=500)
    failing: dict[str, Incident] = {}
    for inc in active:
        for key in store.failing_keys(inc.id):
            failing.setdefault(key, inc)
    muted = store.muted_keys(now)

    seen: set[str] = set()
    out: list[ServiceSummary] = []

    def status_for(key: str, ok: bool | None) -> tuple[Status, int | None]:
        inc = failing.get(key)
        if key in muted or (inc and inc.muted):
            return "muted", inc.id if inc else None
        if inc is not None:
            return "down", inc.id
        if ok is None:
            return "unknown", None
        return ("ok" if ok else "degraded"), None

    for name, url in probes:
        key = f"probe:{name}"
        seen.add(key)
        last = store.probe_history(name, 1)
        buckets = _buckets(store, name, now, 24, 3600)
        checks = sum(b.checks for b in buckets)
        ok = sum(b.ok for b in buckets)
        status, inc_id = status_for(key, last[0].ok if last else None)
        out.append(
            ServiceSummary(
                name=name,
                key=key,
                kind="probe",
                status=status,
                url=url,
                latency_ms=last[0].latency_ms if last else None,
                uptime_24h=round(100 * ok / checks, 2) if checks else None,
                buckets=buckets,
                open_incident=inc_id,
                last_checked=last[0].ts if last else None,
            )
        )
    for name in dns_names:
        key = f"dns:{name}"
        seen.add(key)
        status, inc_id = status_for(key, True)
        out.append(
            ServiceSummary(name=name, key=key, kind="dns", status=status, open_incident=inc_id)
        )
    for key, subject in sorted(store.subject_keys(), key=lambda ks: ks[1]):
        if key in seen:
            continue
        seen.add(key)
        status, inc_id = status_for(key, True)
        out.append(
            ServiceSummary(
                name=subject, key=key, kind=_kind(key), status=status, open_incident=inc_id
            )
        )
    return out


def overview(
    store: Store,
    now: datetime,
    probes: list[tuple[str, str]],
    dns_names: list[str],
    vitals: Vitals | None,
    diagnosis_enabled: bool,
) -> Overview:
    rows = [incident_row(store, i) for i in store.list_incidents(ACTIVE, limit=100)]
    headline = None
    if rows:
        first = rows[0]
        headline = first.summary or first.title
    return Overview(
        host=socket.gethostname(),
        version=__version__,
        status="incidents" if rows else "ok",
        open_count=len(rows),
        headline=headline,
        incidents=rows,
        services=services(store, now, probes, dns_names),
        vitals=vitals,
        diagnosis_enabled=diagnosis_enabled,
    )


def service_detail(
    store: Store,
    now: datetime,
    summary: ServiceSummary,
    logs: list[str] | None,
) -> ServiceDetail:
    daily = _buckets(store, summary.name, now, 30 * 24, 86400) if summary.kind == "probe" else []
    probes = store.probe_history(summary.name, 60) if summary.kind == "probe" else []
    incidents = [
        incident_row(store, i) for i in store.list_incidents(service=summary.key, limit=50)
    ]
    return ServiceDetail(
        service=summary, daily=daily, probes=probes, incidents=incidents, logs=logs
    )
