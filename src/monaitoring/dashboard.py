"""Read models for the dashboard: overview, services, incident rows.

A "service" is a watched thing: every configured probe, every DNS name, and every subject
that ever had an incident (systemd units, apps). Its status comes from open incidents
first, then from the latest probe result.

Links (where a person opens a service) match by name: see `link_key`.
"""

from __future__ import annotations

import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel

from . import __version__
from .host import Vitals
from .jobs import JobOutput
from .logsources import is_covered
from .models import (
    OTHER_UNITS,
    DiagnosisRecord,
    Incident,
    IncidentState,
    MessageRecord,
    NotificationRecord,
    ProbeRow,
    ServiceLink,
    Severity,
    SignalRecord,
    clean_link,
)
from .selfwatch import BrokenCheck
from .store import Store
from .usage import Usage

Status = Literal["ok", "degraded", "down", "muted", "unknown"]
ACTIVE = [IncidentState.OPEN, IncidentState.DIAGNOSED]
KINDS = {
    "probe": "probe",
    "dns": "dns",
    "systemd": "unit",
    "systemd-restart": "unit",
    "systemd-timer": "unit",
}
# Sources that use the severity `info` for what is worth a look, but no failure.
ONLY_SHOWN = ("journal:", "crashes:", "heat:")
# Kinds that take a probe's discovered links by name. Others get only configured links.
LINK_KINDS = {"probe", "unit", "container"}


class IncidentRow(Incident):
    summary: str | None = None
    probable_cause: str | None = None
    confidence: float | None = None
    diagnosis_tier: int | None = None


USAGE_EACH = 30  # the biggest of each kind that `/api/usage` answers


class UsageEntry(BaseModel):
    """A service or container. None: not known."""

    name: str
    kind: Literal["service", "container", "other"]
    memory: int | None  # bytes that cannot be given back: without file cache
    cache: int | None
    swap: int | None
    limit: int | None
    peak: int | None
    processes: int | None
    oom_kills: int | None
    cpu: float | None  # processors in use
    read_bps: float | None
    write_bps: float | None


class UsageReport(BaseModel):
    at: datetime
    processors: int
    reason: str = ""  # why `entries` is empty, and what to do
    entries: list[UsageEntry]


def usage_report(usage: Usage, redact: Callable[[str], str]) -> UsageReport:
    top = {e.path: e for by in ("memory", "cpu", "io", "swap") for e in usage.top(by, USAGE_EACH)}
    return UsageReport(
        at=usage.at,
        processors=usage.processors,
        reason=usage.reason,
        entries=[
            UsageEntry(
                name=redact(e.name),
                kind=e.kind,
                memory=e.memory,
                cache=e.cache,
                swap=e.swap,
                limit=e.limit,
                peak=e.peak,
                processes=e.processes,
                oom_kills=e.oom_kills,
                cpu=e.cpu,
                read_bps=e.read_bps,
                write_bps=e.write_bps,
            )
            for e in sorted(top.values(), key=lambda e: (-(e.memory or 0), e.name))
        ],
    )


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
    links: list[ServiceLink] = []  # where to open it: proxy routes, or the config
    restarts_24h: int | None = None  # units systemd restarted by itself; None: none seen


def link_key(name: str) -> str:
    """The name services are matched on for links: exact and case-insensitive, with a systemd
    service unit's `.service` left off, so the probe `jellyfin`, the unit `jellyfin.service`
    and the container `jellyfin` are one service. No fuzzy matching: a wrong link is worse
    than none."""
    key = name.strip().lower()
    if key.endswith(".service") and key != ".service":
        key = key.removesuffix(".service")
    return key


def _clean(links: Iterable[ServiceLink]) -> list[ServiceLink]:
    out: list[ServiceLink] = []
    for link in links:
        url = clean_link(link.url)
        if url is not None and url not in {o.url for o in out}:
            out.append(ServiceLink(url=url, source=link.source))
    return out


@dataclass
class LinkTable:
    """Links per `link_key`. `manual` (from the config) replaces `discovered` for a name."""

    discovered: dict[str, list[ServiceLink]] = field(default_factory=dict)
    manual: dict[str, list[ServiceLink]] = field(default_factory=dict)

    @classmethod
    def build(
        cls,
        discovered: Iterable[tuple[str, list[ServiceLink]]],
        manual: Iterable[tuple[str, list[str]]],
    ) -> LinkTable:
        table = cls()
        for name, links in discovered:
            cleaned = _clean(links)
            if cleaned:
                table.discovered.setdefault(link_key(name), cleaned)  # the first probe wins
        for name, urls in manual:  # later entries win: probe `link:` first, then `links:`
            table.manual[link_key(name)] = _clean(ServiceLink(url=u, source="config") for u in urls)
        return table

    def get(self, name: str, kind: str) -> list[ServiceLink]:
        key = link_key(name)
        if key in self.manual:
            return list(self.manual[key])
        return list(self.discovered.get(key, [])) if kind in LINK_KINDS else []


class FailingNotifier(BaseModel):
    """A notification channel that is not working: at least 3 failed tries over 5 minutes
    or more, and nothing got through."""

    notifier: str
    error: str  # already redacted
    since: datetime
    waiting: int  # messages that wait for it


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
    failing: list[FailingNotifier] = []
    checks: list[BrokenCheck] = []  # monaitoring's own checks that stopped working
    # Log sources with an open `info` incident; `info` is in none of the numbers above.
    quiet_log_sources: int = 0
    log_learning_until: datetime | None = None  # until then no log burst sends a message
    hints: list[str] = []  # what is left to set up (no config, no access to the log or D-Bus)
    restart: str = ""  # why a restart is needed and since when
    support: str = ""  # when the security updates of this system end, from 60 days before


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
    job_outputs: list[JobOutput] = []  # of the failed runs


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
    links: LinkTable | None = None,
    *,
    quiet_logs: bool = False,
) -> list[ServiceSummary]:
    """`probes` is (name, url) from the config. `quiet_logs`: also what is no tile but has a
    page: temperatures, and what only had `info` incidents, as many log sources."""
    active = store.list_incidents(ACTIVE, limit=500, info=False)
    active += store.list_incidents(ACTIVE, limit=500, info=True)
    failing: dict[str, Incident] = {}
    for inc in active:
        for key in store.failing_keys(inc.id):
            # Known errors in its log and the like do not make a service "down". A website or
            # an app that the owner gave the severity `info` is down when it fails.
            if not (inc.severity is Severity.INFO and key.startswith(ONLY_SHOWN)):
                failing.setdefault(key, inc)
    muted = store.muted_keys(now)

    seen: set[str] = set()
    out: list[ServiceSummary] = []

    def status_for(key: str, ok: bool | None) -> tuple[Status, int | None]:
        inc = failing.get(key)
        if is_covered(key, muted) or (inc and inc.muted):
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
    keys = store.subject_keys() if quiet_logs else store.service_keys()
    for key, subject in sorted(keys, key=lambda ks: ks[1]):
        # monaitoring's own troubles (its checks, systemd or the log out of sight) are
        # incidents, not services of the host.
        if key in seen or key.startswith(("monaitoring:", "job:")):  # jobs have a card
            continue
        # "The computer is too hot: ok" says nothing: temperatures have a place of their own.
        if key.startswith("heat:") and not quiet_logs:
            continue
        seen.add(key)
        status, inc_id = status_for(key, True)
        # A mount, timer or socket is no service: in the grid only while it has an incident.
        if inc_id is None and not quiet_logs and _kind(key) == "unit":
            if subject.endswith(OTHER_UNITS):
                continue
        out.append(
            ServiceSummary(
                name=subject, key=key, kind=_kind(key), status=status, open_incident=inc_id
            )
        )
    restarts = store.restarts_since(now - timedelta(hours=24))
    for summary in out:
        if summary.kind == "unit":
            summary.restarts_24h = restarts.get(summary.name)
    # A unit that only restarted quietly never had an incident, and still gets a page.
    listed = {summary.name for summary in out if summary.kind == "unit"}
    for unit in sorted(restarts.keys() - listed):
        key = f"systemd:{unit}"
        status, inc_id = status_for(key, True)
        out.append(
            ServiceSummary(
                name=unit,
                key=key,
                kind="unit",
                status=status,
                open_incident=inc_id,
                restarts_24h=restarts[unit],
            )
        )
    if links is not None:
        for summary in out:
            summary.links = links.get(summary.name, summary.kind)
    return out


def overview(
    store: Store,
    now: datetime,
    probes: list[tuple[str, str]],
    dns_names: list[str],
    vitals: Vitals | None,
    diagnosis_enabled: bool,
    links: LinkTable | None = None,
    failing: list[FailingNotifier] | None = None,
    checks: list[BrokenCheck] | None = None,
    log_learning_until: datetime | None = None,
    hints: list[str] | None = None,
    *,
    host: str | None = None,
    restart: str = "",
    support: str = "",
) -> Overview:
    rows = [incident_row(store, i) for i in store.list_incidents(ACTIVE, limit=100, info=False)]
    muted = store.muted_keys(now)
    quiet = {
        key
        for incident in store.list_incidents(ACTIVE, limit=500, info=True)
        if not incident.muted
        for key in store.failing_keys(incident.id)
        if key.startswith("journal:") and not is_covered(key, muted)
    }
    headline = None
    if rows:
        first = rows[0]
        headline = first.summary or first.title
    return Overview(
        host=host or socket.gethostname(),
        version=__version__,
        status="incidents" if rows else "ok",
        open_count=len(rows),
        headline=headline,
        incidents=rows,
        services=services(store, now, probes, dns_names, links),
        vitals=vitals,
        diagnosis_enabled=diagnosis_enabled,
        failing=failing or [],
        checks=checks or [],
        quiet_log_sources=len(quiet),
        log_learning_until=log_learning_until,
        hints=hints or [],
        restart=restart,
        support=support,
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
