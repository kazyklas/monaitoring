"""Prometheus / OpenMetrics metrics about monaitoring itself, served on GET /metrics.

Built on the official `prometheus_client`: it speaks both the Prometheus text format and
OpenMetrics (chosen from the scraper's Accept header), and an OpenTelemetry Collector reads
the same endpoint with its `prometheus` receiver, so one exposition serves both worlds.

Naming follows https://prometheus.io/docs/practices/naming/ and the OpenTelemetry
Prometheus-compatibility spec: a `monaitoring_` prefix, base units in the name (`_seconds`,
`_ratio`), `_total` on counters, `_timestamp_seconds` for freshness, `_info` for metadata.

Label rule: only bounded values, i.e. things named in the config or fixed by the code
(detector, probe, notifier, app, tier, provider, model, severity, state, kind, outcome).
Never an incident ID, a unit name from the host, a message or a timestamp: those live in
the API and the store, where a dashboard link can find them.

Event counters are counted in the process (they reset on restart, as Prometheus expects);
state gauges (incidents, outbox, probe up/down, budgets) are read from the monitor at scrape
time, so they are exactly what the dashboard shows.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING

from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    disable_created_metrics,
)
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.exposition import choose_encoder
from prometheus_client.gc_collector import GCCollector
from prometheus_client.platform_collector import PlatformCollector
from prometheus_client.process_collector import ProcessCollector
from prometheus_client.registry import Collector

from . import __version__
from .detectors.power import UpsView
from .models import FanInfo, GpuInfo, SensorInfo, utcnow
from .notifier_ids import notifier_names

if TYPE_CHECKING:
    from .app import Monitor
    from .config import Config
    from .selfwatch import Selfwatch

# No `*_created` series: in the Prometheus text format they are an extra gauge per counter
# and histogram series that nobody queries, nearly doubling the series count.
disable_created_metrics()  # type: ignore[no-untyped-call]

SEVERITIES = ("info", "minor", "major", "critical")
ACTIVE_STATES = ("open", "diagnosed", "recovered")
EVENT_KINDS = (
    "opened",
    "reopened",
    "flapping",
    "escalated",
    "updated",
    "recovered",
    "baseline",
    "improved",
    "expired",
)
DELIVERY_OUTCOMES = ("sent", "retry", "dropped")
MAX_DRIVE_SERIES = 64
MAX_GPU_SERIES = 16
MAX_UPS_SERIES = 16
TOKEN_KINDS = ("input", "cache_write", "cache_read", "output")

DETECTOR_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60)
# The index is the value of monaitoring_job_state.
JOB_STATES = ("ok", "waiting", "running", "late", "overrun", "failed")
PROBE_BUCKETS = (0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)
DIAGNOSIS_BUCKETS = (1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600)
CONFIDENCE_BUCKETS = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)


def _temperatures(sensors: list[SensorInfo], fans: list[FanInfo]) -> Iterator[GaugeMetricFamily]:
    """A sensor without a value has no series. Drives read by UDisks2 have their own metric."""
    temperature = GaugeMetricFamily(
        "monaitoring_temperature_celsius",
        "Temperature of a sensor of the computer (hwmon).",
        labels=["sensor"],
    )
    for sensor in sensors:
        if sensor.celsius is not None and not sensor.key.startswith("drive/"):
            temperature.add_metric([sensor.key], sensor.celsius)
    speed = GaugeMetricFamily(
        "monaitoring_fan_rpm", "Turns per minute of a fan (hwmon).", labels=["sensor"]
    )
    for fan in fans:
        if fan.rpm is not None:
            speed.add_metric([fan.key], fan.rpm)
    yield temperature
    yield speed


def _ups(units: list[UpsView]) -> Iterator[Metric]:
    """Only what is known just now: a UPS without contact has no series. The battery of a
    laptop is called "laptop"."""
    values: list[tuple[str, str, Callable[[UpsView], float | None]]] = [
        ("on_battery", "1 while it runs on battery, else 0.", lambda u: u.on_battery),
        (
            "battery_charge_ratio",
            "How full the battery of the UPS or laptop is, 0 to 1.",
            lambda u: None if u.charge is None else u.charge / 100,
        ),
        (
            "runtime_seconds",
            "How long the battery lasts at this load, as estimated.",
            lambda u: u.runtime_s,
        ),
        (
            "load_ratio",
            "Load of the UPS; 1 is all it can give.",
            lambda u: None if u.load is None else u.load / 100,
        ),
    ]
    for suffix, help_text, value in values:
        family = GaugeMetricFamily(f"monaitoring_ups_{suffix}", help_text, labels=["ups"])
        for unit in units:
            if (number := value(unit)) is not None:
                family.add_metric([unit.name], float(number))
        if family.samples:
            yield family


def _graphics(cards: list[GpuInfo]) -> Iterator[Metric]:
    """One label, the shown name: two equal cards have their address in it. The number of a
    card can change at a restart."""
    values: list[tuple[str, str, Callable[[GpuInfo], float | None]]] = [
        ("temperature_celsius", "Temperature of a graphics card.", lambda g: g.temperature_c),
        (
            "utilization_ratio",
            "Share of the time a graphics card was busy, 0 to 1.",
            lambda g: None if g.utilization_percent is None else g.utilization_percent / 100,
        ),
        (
            "memory_used_bytes",
            "Memory of a graphics card that is in use.",
            lambda g: None if g.memory_used_mb is None else g.memory_used_mb * 2**20,
        ),
        (
            "memory_total_bytes",
            "Memory of a graphics card.",
            lambda g: None if g.memory_total_mb is None else g.memory_total_mb * 2**20,
        ),
        ("power_watts", "Power that a graphics card draws.", lambda g: g.power_w),
    ]
    for suffix, help_text, get in values:
        family = GaugeMetricFamily(f"monaitoring_gpu_{suffix}", help_text, labels=["gpu"])
        for card in cards:
            if (value := get(card)) is not None:
                family.add_metric([card.name], value)
        if family.samples:
            yield family


class Metrics:
    """Every instrument, on a registry of its own (never the global default one, so two
    apps in one process, as in the tests, never share or clash)."""

    def __init__(self, config: Config) -> None:
        r = self.registry = CollectorRegistry()
        # The standard process_* / python_* metrics, as every Prometheus Python exporter has.
        ProcessCollector(registry=r)
        PlatformCollector(registry=r)
        GCCollector(registry=r)

        Gauge(
            "monaitoring_build_info",
            "Always 1; the labels say which monaitoring is running.",
            ["version"],
            registry=r,
        ).labels(__version__).set(1)

        self.detector_runs = Counter(
            "monaitoring_detector_runs_total",
            "Detector checks run, by outcome (ok: the check ran, whatever it found; error: "
            "the check itself crashed).",
            ["detector", "outcome"],
            registry=r,
        )
        self.detector_duration = Histogram(
            "monaitoring_detector_run_duration_seconds",
            "How long one detector check took.",
            ["detector"],
            buckets=DETECTOR_BUCKETS,
            registry=r,
        )
        self.detector_last_success = Gauge(
            "monaitoring_detector_last_success_timestamp_seconds",
            "Unix time of the detector's last check that did not crash.",
            ["detector"],
            registry=r,
        )

        self.probe_checks = Counter(
            "monaitoring_probe_checks_total",
            "Checks of `probes` (web, TCP and ping), by result.",
            ["probe", "result"],
            registry=r,
        )
        self.probe_duration = Histogram(
            "monaitoring_probe_duration_seconds",
            "Duration of a check of `probes`, failures included.",
            ["probe"],
            buckets=PROBE_BUCKETS,
            registry=r,
        )

        self.signals = Counter(
            "monaitoring_signals_total",
            "Signals from detectors, the OnFailure hook and apps, by source and status.",
            ["source", "status"],
            registry=r,
        )
        self.incident_events = Counter(
            "monaitoring_incident_events_total",
            "Incident lifecycle events from the engine (opened, recovered, flapping, ...).",
            ["kind", "severity"],
            registry=r,
        )
        for kind in EVENT_KINDS:
            for sev in SEVERITIES:
                self.incident_events.labels(kind, sev)

        self.diagnosis_runs = Counter(
            "monaitoring_diagnosis_runs_total",
            "AI diagnosis attempts (each provider tried in a fallback chain counts), by tier, "
            "provider, model and outcome.",
            ["tier", "provider", "model", "outcome"],
            registry=r,
        )
        self.diagnosis_duration = Histogram(
            "monaitoring_diagnosis_duration_seconds",
            "Wall time of one AI diagnosis run, tool calls included.",
            ["tier"],
            buckets=DIAGNOSIS_BUCKETS,
            registry=r,
        )
        self.diagnosis_tokens = Counter(
            "monaitoring_diagnosis_tokens_total",
            "Tokens processed by AI diagnosis runs (input, cached included, plus output).",
            ["tier", "provider", "model"],
            registry=r,
        )
        self.diagnosis_left_out = Counter(
            "monaitoring_diagnosis_left_out_total",
            "Problems that got no AI explanation because the daily limit of tier 1 was used up.",
            registry=r,
        )
        self.diagnosis_tokens_by_kind = Counter(
            "monaitoring_diagnosis_tokens_by_kind_total",
            "The same tokens by kind, as far as the provider or the server tells them apart.",
            ["tier", "provider", "model", "kind"],
            registry=r,
        )
        self.diagnosis_tool_calls = Counter(
            "monaitoring_diagnosis_tool_calls_total",
            "Read-only tool calls made by the model during diagnosis runs.",
            ["tier"],
            registry=r,
        )
        self.diagnosis_confidence = Histogram(
            "monaitoring_diagnosis_confidence_ratio",
            "Confidence of successful diagnoses after the quote check (0 to 1).",
            ["tier"],
            buckets=CONFIDENCE_BUCKETS,
            registry=r,
        )

        self.deliveries = Counter(
            "monaitoring_notification_deliveries_total",
            "Notification delivery attempts, by notifier and outcome (sent; retry: failed, "
            "will be retried; dropped: failed for good).",
            ["notifier", "outcome"],
            registry=r,
        )
        for name in notifier_names(config.notify):
            for outcome in DELIVERY_OUTCOMES:
                self.deliveries.labels(name, outcome)

        self.app_events = Counter(
            "monaitoring_app_events_total",
            "Events posted by apps to /api/events, by app and outcome.",
            ["app", "outcome"],
            registry=r,
        )
        for a in config.apps:
            for outcome in ("accepted", "rate_limited"):
                self.app_events.labels(a.name, outcome)

        self.loop_last_success = Gauge(
            "monaitoring_loop_last_success_timestamp_seconds",
            "Unix time of the last completed pass of an internal loop (sweep, outbox, vitals, "
            "selfcheck, discovery).",
            ["loop"],
            registry=r,
        )
        self.heartbeat_last_success: float | None = None
        self.selfwatch: Selfwatch | None = None  # told about every run and pass

    # -- recording helpers -----------------------------------------------------------------

    def detector_run(
        self, detector: str, seconds: float, ok: bool, error: BaseException | None = None
    ) -> None:
        if self.selfwatch is not None:
            if ok:
                self.selfwatch.ok(detector)
            elif error is not None:
                self.selfwatch.failed(detector, error)
        self.detector_runs.labels(detector, "ok" if ok else "error").inc()
        self.detector_duration.labels(detector).observe(seconds)
        if ok:
            self.detector_last_success.labels(detector).set(time.time())

    def probe_result(self, probe: str, seconds: float, ok: bool) -> None:
        self.probe_checks.labels(probe, "success" if ok else "failure").inc()
        self.probe_duration.labels(probe).observe(seconds)

    def forget_probes(self, names: Iterable[str]) -> None:
        """Drop the series of probes that no longer exist (a route left the proxy), so a
        removed target does not linger until the next restart."""
        for name in names:
            for result in ("success", "failure"):
                _remove(self.probe_checks, name, result)
            _remove(self.probe_duration, name)

    def diagnosis(
        self,
        *,
        tier: int,
        provider: str,
        model: str,
        ok: bool,
        seconds: float,
        tokens: int | None = None,
        tool_calls: int = 0,
        confidence: float | None = None,
        token_kinds: dict[str, int] | None = None,
    ) -> None:
        t = str(tier)
        self.diagnosis_runs.labels(t, provider, model, "success" if ok else "failure").inc()
        self.diagnosis_duration.labels(t).observe(seconds)
        if tokens:
            self.diagnosis_tokens.labels(t, provider, model).inc(tokens)
        for kind in TOKEN_KINDS if token_kinds is not None else ():
            count = (token_kinds or {}).get(kind, 0)
            self.diagnosis_tokens_by_kind.labels(t, provider, model, kind).inc(count)
        if tool_calls:
            self.diagnosis_tool_calls.labels(t).inc(tool_calls)
        if ok and confidence is not None:
            self.diagnosis_confidence.labels(t).observe(confidence)

    def loop_done(self, loop: str, part: str = "") -> None:
        self.loop_last_success.labels(loop).set(time.time())
        if self.selfwatch is not None:
            self.selfwatch.ok(loop, part)

    def loop_alive(self, loop: str, part: str) -> None:
        """A long pass is making progress; only the watch over the loops is told."""
        if self.selfwatch is not None:
            self.selfwatch.alive(loop, part)

    def loop_failed(self, loop: str, error: BaseException, part: str = "") -> bool:
        """True when the failure is worth a log line (see `Selfwatch.failed`)."""
        return self.selfwatch is None or self.selfwatch.failed(loop, error, part)

    def watch(self, monitor: Monitor) -> None:
        """Add the gauges that are read from the monitor's state at scrape time."""
        self.registry.register(StateCollector(monitor, self))

    def render(self, accept: str | None) -> tuple[bytes, str]:
        """The exposition and its content type, OpenMetrics when the scraper asks for it."""
        encoder, content_type = choose_encoder(accept or "")
        return encoder(self.registry), content_type


def _remove(metric: Counter | Histogram, *labels: str) -> None:
    try:
        metric.remove(*labels)
    except KeyError:
        pass


class StateCollector(Collector):
    """Gauges computed from current state on every scrape."""

    def __init__(self, monitor: Monitor, metrics: Metrics) -> None:
        self.monitor = monitor
        self.metrics = metrics

    def describe(self) -> Iterable[Metric]:
        return []  # dynamic: some families exist only when their feature is configured

    def collect(self) -> Iterator[Metric]:
        m = self.monitor
        cfg = m.config
        store = m.store

        incidents = GaugeMetricFamily(
            "monaitoring_incidents",
            "Incidents that are not resolved yet, by state and severity.",
            labels=["state", "severity"],
        )
        counts = store.active_incident_counts()
        for state in ACTIVE_STATES:
            for sev in SEVERITIES:
                incidents.add_metric([state, sev], counts.get((state, sev), 0))
        yield incidents

        connection = getattr(m, "connection", None)
        if connection is not None and connection.state not in ("unknown", "unwatched"):
            yield GaugeMetricFamily(
                "monaitoring_network_internet_up",
                "1 if something outside answers, 0 while nothing does.",
                value=1 if connection.answered else 0,
            )

        upkeep = getattr(m, "upkeep", None)
        if upkeep is not None and upkeep.offset is not None:
            yield GaugeMetricFamily(
                "monaitoring_host_clock_offset_seconds",
                "How far the clock of this computer is off; positive: it is ahead.",
                value=upkeep.offset,
            )
        if upkeep is not None and upkeep.restart_needed is not None:
            yield GaugeMetricFamily(
                "monaitoring_host_restart_needed",
                "1 if a restart is needed to use what was installed, else 0.",
                value=int(upkeep.restart_needed),
            )

        updates = getattr(m, "updates", None)
        if updates is not None and updates.security_waiting is not None:
            yield GaugeMetricFamily(
                "monaitoring_host_security_updates_waiting",
                "Security updates that wait to be installed.",
                value=updates.security_waiting,
            )

        pending, failed = store.notification_counts()
        yield GaugeMetricFamily(
            "monaitoring_notifications_pending",
            "Notifications queued and not delivered yet.",
            value=pending,
        )
        yield GaugeMetricFamily(
            "monaitoring_notifications_failed",
            "Notifications given up on since their notifier, one in the config, last "
            "delivered one or passed a test (> 0 means /api/health reports degraded).",
            value=failed,
        )

        broken = {name for name, *_ in m.outbox.failing(utcnow())}
        failing = GaugeMetricFamily(
            "monaitoring_notifier_failing",
            "1 while a notifier is not working: at least 3 tries failed over 5 minutes or "
            "more and nothing got through (/api/health reports degraded); else 0.",
            labels=["notifier"],
        )
        for name in m.outbox.notifiers:
            failing.add_metric([name], 1 if name in broken else 0)
        yield failing

        stopped = {b.check for b in m.selfwatch.broken()}
        checks = GaugeMetricFamily(
            "monaitoring_check_failing",
            "1 while one of monaitoring's own checks or loops has stopped working "
            "(/api/health reports degraded); else 0.",
            labels=["check"],
        )
        for name in m.selfwatch.names():
            checks.add_metric([name], 1 if name in stopped else 0)
        yield checks

        yield GaugeMetricFamily(
            "monaitoring_diagnoses_in_progress",
            "AI investigations running right now.",
            value=len(m._running),
        )

        jobs = m.jobs.view(utcnow())
        if jobs:
            job_state = GaugeMetricFamily(
                "monaitoring_job_state",
                "0 ran well, 1 waiting for its first run, 2 running, 3 late, 4 runs longer "
                "than allowed, 5 the last run failed.",
                labels=["name"],
            )
            success = GaugeMetricFamily(
                "monaitoring_job_last_success_timestamp_seconds",
                "Unix time of the job's last good run; absent until there was one.",
                labels=["name"],
            )
            duration = GaugeMetricFamily(
                "monaitoring_job_last_duration_seconds",
                "How long the job's last run with a known start took.",
                labels=["name"],
            )
            for job in jobs:
                job_state.add_metric([job.name], JOB_STATES.index(job.state))
                if job.last_success is not None:
                    success.add_metric([job.name], job.last_success.timestamp())
                if job.last_duration_s is not None:
                    duration.add_metric([job.name], job.last_duration_s)
            yield job_state
            yield success
            yield duration

        if units := m.ups_views()[:MAX_UPS_SERIES]:
            yield from _ups(units)

        if m.vitals is not None and (cards := m.vitals.gpus[:MAX_GPU_SERIES]):
            yield from _graphics(cards)

        if m.vitals is not None:
            yield from _temperatures(m.vitals.sensors, m.vitals.fans)

        if drives := m.drive_views()[:MAX_DRIVE_SERIES]:
            temperature = GaugeMetricFamily(
                "monaitoring_drive_temperature_celsius",
                "Temperature of a drive, as the drive reports it.",
                labels=["drive"],
            )
            wear = GaugeMetricFamily(
                "monaitoring_drive_wear_ratio",
                "Share of the planned life of an SSD that is used up; can be above 1.",
                labels=["drive"],
            )
            bad = GaugeMetricFamily(
                "monaitoring_drive_bad_sectors",
                "Bad sectors of a drive (pending and moved ones). Can fall.",
                labels=["drive"],
            )
            for drive in drives:
                if drive.temperature_c is not None:
                    temperature.add_metric([drive.name], drive.temperature_c)
                if drive.wear_percent is not None:
                    wear.add_metric([drive.name], drive.wear_percent / 100)
                if drive.bad_sectors is not None:
                    bad.add_metric([drive.name], drive.bad_sectors)
            yield temperature
            yield wear
            yield bad

        if m.probe_detector is not None:
            up = GaugeMetricFamily(
                "monaitoring_probe_success",
                "1 if the probe's last check succeeded, 0 if it failed (like blackbox "
                "exporter's probe_success). Absent until the probe has run once.",
                labels=["probe"],
            )
            last = m.probe_detector.last_ok
            for probe in m.all_probes():
                if probe.name in last:
                    up.add_metric([probe.name], 1 if last[probe.name] else 0)
            yield up

        if m.tls is not None:
            expiry = GaugeMetricFamily(
                "monaitoring_tls_certificate_expiry_timestamp_seconds",
                "Unix time the certificate of an https probe target expires.",
                labels=["target"],
            )
            for target, status in sorted(m.tls.status.items()):
                if status.expires is not None:
                    expiry.add_metric([target], status.expires.timestamp())
            yield expiry

        limit = m.diagnoser.daily_limit(m.now())
        if limit is not None:
            yield GaugeMetricFamily(
                "monaitoring_diagnosis_daily_limit",
                "Tier 1 runs monaitoring starts by itself per UTC day (only when limited).",
                value=limit.number,
            )
            yield GaugeMetricFamily(
                "monaitoring_diagnosis_daily_limit_remaining",
                "Runs of that limit left today.",
                value=max(0, limit.number - limit.used),
            )

        esc = cfg.models.escalation
        if esc is not None and 2 in m.diagnoser.tiers:
            yield GaugeMetricFamily(
                "monaitoring_escalation_daily_budget",
                "Tier 2 runs allowed per UTC day (models.escalation.daily_budget).",
                value=esc.daily_budget,
            )
            yield GaugeMetricFamily(
                "monaitoring_escalation_budget_remaining",
                "Tier 2 runs left today.",
                value=m.diagnoser.budget_left(utcnow()),
            )

        if m.discovery.enabled:
            discovery = GaugeMetricFamily(
                "monaitoring_discovery_up",
                "1 if the last route discovery from this reverse proxy worked, else 0.",
                labels=["proxy"],
            )
            for proxy in ("caddy", "traefik"):
                if getattr(cfg.discovery, proxy).enabled:
                    discovery.add_metric([proxy], 0 if proxy in m.discovery.errors else 1)
            yield discovery
            yield GaugeMetricFamily(
                "monaitoring_discovered_probes",
                "Probe targets currently discovered from reverse proxies.",
                value=len(m.discovery.probes),
            )

        if m.images is not None and m.images.client.available:
            report = m.images.report()
            images = GaugeMetricFamily(
                "monaitoring_images",
                "Container images on the Images page, by status (up_to_date, "
                "update_available, pinned, local, unchecked, unknown).",
                labels=["status"],
            )
            for image_status, n in sorted(report.counts.items()):
                images.add_metric([image_status], n)
            yield images
            newer = GaugeMetricFamily(
                "monaitoring_images_newer_version",
                "Images with a version tag for which the registry has a newer version, in the "
                "same major or in a higher one (only with images.registry_check).",
                labels=["scope"],
            )
            newer.add_metric(["same_major"], report.newer_count)
            newer.add_metric(["new_major"], report.newer_major_count)
            yield newer
            yield GaugeMetricFamily(
                "monaitoring_containers_recreate_needed",
                "Containers still running an older image than their tag now points to.",
                value=report.recreate_count,
            )

        if self.metrics.heartbeat_last_success is not None:
            yield GaugeMetricFamily(
                "monaitoring_heartbeat_last_success_timestamp_seconds",
                "Unix time of the last successful dead-man's-switch ping.",
                value=self.metrics.heartbeat_last_success,
            )

        if cfg.digest.enabled:
            last_digest = store.last_digest_at()
            if last_digest is not None:
                yield GaugeMetricFamily(
                    "monaitoring_digest_last_sent_timestamp_seconds",
                    "Unix time the last daily digest was built and queued.",
                    value=last_digest.timestamp(),
                )
