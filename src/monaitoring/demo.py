"""`monaitoring demo`: the real dashboard and API on made-up data.

It reads no config, writes no file (the database is in memory), watches nothing, asks no
model, sends nothing and opens no connection. That is not done by switching parts off:
`DemoMonitor` never builds them. It has the store, the engine and the digest of the real
program, so that the data goes the same way as real data, and small stand-ins where the
routes of `app.py` ask for something that would touch the computer or the network.

A field that a new page shows needs a value here too (tests/test_demo.py opens them all).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import logging
import math
import secrets
import sys
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request

from . import __version__, message_links
from .aiuse import DailyLimit, daily_limit, day_of
from .app import ModelTest, Monitor, build_app
from .auth import bearer
from .clients import new_client
from .clock import Measurements, read_timedate
from .config import Config, ServerConfig, SettleConfig
from .containers import ContainerInfo
from .coverage import AREAS, Coverage, area, assemble, hidden_ids
from .dashboard import FailingNotifier
from .dashboard_checks import DashboardChecks
from .detectors.container_memory import OUT_OF_MEMORY
from .detectors.drives import DriveView
from .detectors.power import UpsView
from .detectors.tls import CertStatus
from .detectors.upkeep import UpdatesDetector, UpkeepDetector
from .diagnosis import DiagnosisResult, quote_check
from .discovery import AddressSource, Discovery
from .disks import DiskUsage, judge, words
from .engine import Engine, Event
from .events import EventBus
from .history import DAY as DAY_S
from .history import HOUR, MINUTE, TEN, History, values_of
from .host import NetTraffic, Vitals
from .images import DiskUse, Images, UnusedVolume, Writer, build_rows, parse_version
from .jobs import Jobs
from .limits import WrongGuesses
from .memstat import Pressure, PressureStat, PressureValues
from .metrics import Metrics
from .models import (
    FOREVER,
    FanInfo,
    GpuInfo,
    LinkPress,
    SensorInfo,
    Severity,
    Signal,
    SignalStatus,
    utcnow,
)
from .newversion import NewVersion, Release, plain
from .notifier_ids import notifier_names
from .notifiers import Message, render
from .providers import AnthropicProvider, McpSessions, OpenAIProvider
from .redact import Redactor
from .references import Problem
from .restart import Found, Reason, RestartReader
from .selfwatch import Selfwatch
from .settle import Settle, SettleStatus
from .store import Store
from .tools import SPECS, ToolSpec
from .updates import Seen, UpdatesReader, Waiting
from .usage import Entry, Usage

log = logging.getLogger(__name__)

KEY = "demo"  # what the buttons ask for; the banner says so
HOST = "homeserver"
PORT = 9131

ANSWER = (
    "This is the demo, so no model reads your question. With your own model, monaitoring "
    "answers here from the evidence it collected for this incident."
)

# -- the computer ------------------------------------------------------------------------

# name, the address that is checked, the link a person opens, usual latency in ms
SERVICES = [
    ("jellyfin", "http://127.0.0.1:8096/health", "https://jellyfin.example.org", 18),
    ("nextcloud", "http://127.0.0.1:8081/status.php", "https://cloud.example.org", 84),
    ("immich", "http://127.0.0.1:2283/api/server/ping", "https://photos.example.org", 31),
    ("paperless", "http://127.0.0.1:8010/", "https://paper.example.org", 57),
    ("vaultwarden", "http://127.0.0.1:8222/alive", "https://vault.example.org", 7),
    ("home-assistant", "http://127.0.0.1:8123/", "https://home.example.org", 42),
    ("gitea", "http://127.0.0.1:3000/api/healthz", "https://git.example.org", 23),
    ("grafana", "http://127.0.0.1:3001/api/health", "https://grafana.example.org", 12),
    ("pihole", "http://127.0.0.1:8053/admin/", "https://pihole.example.org", 9),
    ("syncthing", "http://127.0.0.1:8384/rest/noauth/health", "https://sync.example.org", 5),
    ("nas", "https://nas.example.org/", "https://nas.example.org", 64),
    ("printer", "ping://printer.example.org", None, 3),  # a device, no web page
]
# Under a heading of their own on the dashboard.
GROUPS = {"nas": "Devices", "printer": "Devices"}
DNS_NAMES = ["example.org"]
PUBLIC_NAMES = ["home.example.org"]
DOMAIN_NAMES = ["example.org"]
GPU = "NVIDIA GeForce RTX 3060"
MUTED = "probe:syncthing"
CERT = "nas.example.org:443"
# Which container and website are one service, as topology.py finds out on a real computer.
BEHIND = {("container", "paperless-db"): "paperless", ("container", "jellyfin"): "jellyfin"}

# -- what happened -----------------------------------------------------------------------


@dataclass(frozen=True)
class Story:
    """One incident. `ago` and `lasted` are minutes; `lasted` None: it is still open."""

    source: str
    subject: str
    message: str
    ago: float
    lasted: float | None
    summary: str
    cause: str
    logs: tuple[str, ...]  # the evidence; the diagnosis quotes the first two
    fix: tuple[str, ...]
    verify: tuple[str, ...]
    confidence: float = 0.9
    severity: Severity = Severity.MAJOR
    also: tuple[tuple[str, str, str], ...] = ()  # (source, subject, message) that join
    change: str | None = None
    end: str = "recovered"  # or "by hand", "silent" (no more reports), "flapping"
    seen: bool = False
    part: int | None = None  # the model got only this much of the evidence, in percent
    together: bool = False  # one of `UNPLUGGED`: asked about in one question


DAY = 24 * 60

# What the model says about the late job; the job itself is seeded in `_seed_jobs`.
LATE_JOB = Story(
    source="job",
    subject="photo copy to the NAS",
    message="",
    ago=0,
    lasted=None,
    summary="The nightly copy of the photos has not run for two days",
    cause="Its last runs ended well, then none was reported: the cron line or the timer "
    "that starts it is most likely gone or switched off.",
    logs=("last good run", "last runs (start, result, seconds, exit code):"),
    fix=("Check that the line that starts the copy is still in the crontab",),
    verify=("crontab -l",),
    confidence=0.6,
)

OPEN = [
    Story(
        "container",
        "paperless-db",
        "container exited with code 1, restarting",
        ago=17,
        lasted=None,
        summary="The Paperless database does not start since its image was updated.",
        cause=(
            "The image of paperless-db changed from PostgreSQL 16 to 17. PostgreSQL 17 "
            "cannot read the data directory that version 16 made, so it stops at once and "
            "is restarted again and again. Paperless has no database and does not answer."
        ),
        logs=(
            "FATAL:  database files are incompatible with server",
            "DETAIL:  The data directory was initialized by PostgreSQL version 16, which is "
            "not compatible with this version 17.4.",
            "LOG:  database system is shut down",
        ),
        fix=(
            "In compose.yaml set the image of paperless-db back to postgres:16",
            "podman compose up -d paperless-db",
            "To move to 17 later: dump with pg_dumpall while 16 runs, start 17 with an empty "
            "data volume and load the dump",
        ),
        verify=(
            "podman compose exec paperless-db pg_isready",
            "curl -I http://127.0.0.1:8010/",
        ),
        confidence=0.95,
        severity=Severity.CRITICAL,
        also=(("probe", "paperless", "HTTP 500"),),
        change="image postgres:17 pulled 3 minutes before the first failure",
    ),
    Story(
        "disk",
        "/srv/backup",
        "disk /srv/backup is 97% full",
        ago=3 * 60 + 12,
        lasted=None,
        summary="The backup disk is almost full: old backups are not removed any more.",
        part=62,
        cause=(
            "The nightly job makes a backup and then removes old ones. A stale lock is left "
            "in the restic repository, so the removing step fails every night while new "
            "backups are still added."
        ),
        logs=(
            "unable to create lock in backend: repository is already locked by PID 4121 on "
            "homeserver by root (UID 0, GID 0)",
            "restic forget: exit status 11, old snapshots were kept",
        ),
        fix=(
            "pgrep -a restic   # go on only if no restic is running",
            "sudo restic -r /srv/backup/restic unlock",
            "sudo restic -r /srv/backup/restic forget --keep-daily 7 --keep-weekly 4 "
            "--keep-monthly 6 --prune",
        ),
        verify=("df -h /srv/backup", "sudo restic -r /srv/backup/restic list locks"),
        confidence=0.88,
    ),
    Story(
        "tls",
        CERT,
        "certificate expires in 6 days",
        ago=26 * 60,
        lasted=None,
        summary="The certificate of nas.example.org is not renewed: the certbot timer is off.",
        cause=(
            "certbot renews certificates 30 days before they end, when its timer runs it. "
            "certbot.timer is disabled, so nothing has tried to renew this one."
        ),
        logs=(
            "certbot.timer: Active: inactive (dead)",
            "Loaded: loaded (/usr/lib/systemd/system/certbot.timer; disabled)",
        ),
        fix=(
            "sudo certbot renew --deploy-hook 'systemctl reload nginx'",
            "sudo systemctl enable --now certbot.timer",
        ),
        verify=("systemctl list-timers certbot.timer", "sudo certbot certificates"),
        confidence=0.9,
        severity=Severity.MINOR,
        seen=True,
    ),
]

# What the owner wrote the last time the backup disk was full, so that today's problem
# shows it.
BEFORE = "The old pictures of the camera were copied there twice. I deleted one copy."

OLD = [
    Story(
        "disk",
        "/srv/backup",
        "disk /srv/backup is 95% full",
        ago=40 * DAY + 200,
        lasted=90,
        summary="The backup disk is almost full.",
        cause="Something large was copied to the disk.",
        logs=("/srv/backup 95% used", "rsync: sent 410G bytes"),
        fix=("sudo du -xh --max-depth=2 /srv/backup | sort -h | tail",),
        verify=("df -h /srv/backup",),
    ),
    Story(
        "probe",
        "nextcloud",
        "HTTP 503",
        ago=28 * DAY + 190,
        lasted=47,
        summary="Nextcloud was left in maintenance mode after an update.",
        cause="The update stopped half way, and maintenance mode stayed on.",
        logs=("Nextcloud is in maintenance mode - no apps have been loaded", "GET 503"),
        fix=(
            "podman exec -u www-data nextcloud php occ upgrade",
            "podman exec -u www-data nextcloud php occ maintenance:mode --off",
        ),
        verify=("curl -s http://127.0.0.1:8081/status.php",),
        end="by hand",
        seen=True,
    ),
    Story(
        "disk",
        "/",
        "disk / is 91% full",
        ago=23 * DAY + 400,
        lasted=130,
        summary="The system journal had grown to 8 GB.",
        cause="The journal had no size limit, and one service logged every request.",
        logs=("Archived and active journals take up 8.1G in the file system.", "/ 91% used"),
        fix=("sudo journalctl --vacuum-size=500M",),
        verify=("journalctl --disk-usage", "df -h /"),
    ),
    Story(
        "systemd",
        "restic-backup.service",
        "unit is failed",
        ago=20 * DAY + 300,
        lasted=24 * 60,
        summary="The backup could not reach the other computer, which was off.",
        cause="The target of the off-site copy did not answer on port 22.",
        logs=(
            "ssh: connect to host 192.0.2.20 port 22: No route to host",
            "Fatal: unable to open repository",
        ),
        fix=("Switch the other computer on", "sudo systemctl start restic-backup.service"),
        verify=("systemctl status restic-backup.service",),
    ),
    Story(
        "probe",
        "home-assistant",
        "no answer within 10 s",
        ago=16 * DAY + 100,
        lasted=6,
        summary="Home Assistant was busy cleaning a large history database.",
        cause="The nightly cleanup of the recorder blocked it for a few minutes.",
        logs=("Purging the database took 372 seconds", "Setup of http is taking over 10 s"),
        fix=("Set purge_keep_days: 7 under recorder: in configuration.yaml",),
        verify=("curl -I http://127.0.0.1:8123/",),
        confidence=0.7,
        severity=Severity.MINOR,
    ),
    Story(
        "probe",
        "gitea",
        "connection refused",
        ago=13 * DAY + 700,
        lasted=3,
        summary="Gitea was restarted several times in a row by automatic updates.",
        cause="The container was replaced three times within a few minutes.",
        logs=("Stopping container gitea for update", "Server listening on :3000"),
        fix=("systemctl list-timers podman-auto-update.timer",),
        verify=("curl -s http://127.0.0.1:3000/api/healthz",),
        confidence=0.72,
        severity=Severity.MINOR,
        end="flapping",
    ),
    Story(
        "crashes",
        "computer",
        "restarted without a shutdown; the log ends at 03:12, after 41 days",
        ago=5 * DAY + 300,
        lasted=380,
        summary="The power went away for a moment at night.",
        cause="The log stops in the middle of normal work, and no kernel crash was recorded.",
        logs=("eno1: Link is Up 1000 Mbps Full Duplex", "Started Daily backup of /srv"),
        fix=("journalctl -b -1 -e", "Think about a UPS for the computer and the router"),
        verify=("journalctl --list-boots",),
        confidence=0.6,
        end="by hand",
    ),
    Story(
        "app:photo-sync",
        "upload",
        "upload to the cloud failed: quota exceeded",
        ago=10 * DAY + 50,
        lasted=60,
        summary="The cloud storage for the photo copy is full.",
        cause="The provider refused new files because the paid space is used up.",
        logs=("Failed to copy: quota exceeded", "Transferred: 0 B / 3.2 GiB"),
        fix=("rclone about photos:", "Remove old files there, or buy more space"),
        verify=("rclone about photos:",),
        end="silent",
    ),
    Story(
        "dns",
        "example.org",
        "no answer from the resolver",
        ago=8 * DAY + 900,
        lasted=4,
        summary="Names could not be looked up while the router restarted.",
        cause="The only DNS server of this computer is the router.",
        logs=("Using degraded feature set UDP instead of UDP+EDNS0", "link enp3s0: down"),
        fix=("Give the computer a second DNS server in the router's DHCP settings",),
        verify=("resolvectl status", "resolvectl query example.org"),
        confidence=0.75,
    ),
    Story(
        "gpu",
        GPU,
        "GPU at 89 °C",
        ago=6 * DAY + 200,
        lasted=22,
        summary="The graphics card got hot during a long video conversion.",
        cause="Several conversions ran at once and the case fan turned slowly.",
        logs=("GPU temperature 89 C, fan 38 %", "ffmpeg: 3 transcode sessions active"),
        fix=("Clean the fans and check the fan curve", "Allow fewer conversions at once"),
        verify=("nvidia-smi --query-gpu=temperature.gpu,fan.speed --format=csv",),
        confidence=0.65,
    ),
    Story(
        "probe",
        "jellyfin",
        "HTTP 502",
        ago=4 * DAY + 600,
        lasted=9,
        summary="Jellyfin was still changing its database after an update.",
        cause="The new version converts the library before it answers requests.",
        logs=("Migrating the database, this may take a while", "upstream connect error"),
        fix=("podman logs --tail 50 jellyfin", "Wait until the migration is done"),
        verify=("curl -fsS http://127.0.0.1:8096/health",),
        seen=True,
    ),
    Story(
        "memory",
        "ram",
        "memory 94% used",
        ago=2 * DAY + 80,
        lasted=35,
        summary="A large language model stayed in memory after it was used.",
        cause="Ollama was set to keep models loaded for ever.",
        logs=("OLLAMA_KEEP_ALIVE=-1", "model loaded: 19.8 GiB in system memory"),
        fix=(
            "sudo systemctl edit ollama   # [Service] Environment=OLLAMA_KEEP_ALIVE=5m",
            "sudo systemctl restart ollama",
        ),
        verify=("ollama ps", "free -h"),
        confidence=0.82,
    ),
]

# Five things that broke in the same minute: the AI was asked once about all of them.
UNPLUGGED = [
    Story(
        "probe",
        name,
        "no answer within 10 s",
        ago=11 * DAY + 500 - n / 100,
        lasted=5,
        summary="The network cable of this computer was out for a few minutes.",
        cause="The network card lost its link, so nothing could be reached over the network.",
        logs=("enp3s0: Link is Down", "enp3s0: Link is Up 1000 Mbps Full Duplex"),
        fix=("Check the cable and the port of the switch",),
        verify=("ip link show enp3s0",),
        confidence=0.85,
        together=True,
    )
    for n, name in enumerate(("nextcloud", "immich", "vaultwarden", "paperless", "grafana"))
]

# It begins while somebody looks at the demo.
LIVE = Story(
    "container",
    "jellyfin",
    f"container exited with code 137 {OUT_OF_MEMORY}",
    ago=0,
    lasted=None,
    summary="Jellyfin was stopped because it reached its memory limit.",
    cause=(
        "A video was converted and the container needed more than the 2 GB it is allowed. "
        "The kernel stopped it; its restart policy starts it again."
    ),
    logs=(
        "Memory cgroup out of memory: Killed process 51877 (ffmpeg)",
        "memory: usage 2097152kB, limit 2097152kB, failcnt 812",
    ),
    fix=(
        "In compose.yaml set mem_limit: 4g for jellyfin",
        "podman compose up -d jellyfin",
    ),
    verify=("podman stats --no-stream jellyfin",),
    confidence=0.92,
    also=(("probe", "jellyfin", "connection refused"),),
)

# -- container images --------------------------------------------------------------------

# container, image, age in days, size in MB, what is special
IMAGES = [
    ("jellyfin", "docker.io/jellyfin/jellyfin:latest", 34, 1210, "update"),
    ("nextcloud", "docker.io/library/nextcloud:30-apache", 12, 1340, "recreate"),
    ("immich-server", "ghcr.io/immich-app/immich-server:release", 8, 1900, ""),
    ("paperless", "ghcr.io/paperless-ngx/paperless-ngx:latest", 20, 1650, ""),
    ("paperless-db", "docker.io/library/postgres:17", 1, 445, ""),
    ("vaultwarden", "docker.io/vaultwarden/server:1.32.0", 75, 260, "1.32.5"),
    ("gitea", "docker.io/gitea/gitea:1.22", 41, 180, ""),
    ("grafana", "docker.io/grafana/grafana:11.2.0", 66, 480, ""),
]


@dataclass(frozen=True)
class Timing:
    """The live part, in seconds: when it begins, when the explanation comes, how long it
    lasts after that."""

    begins_s: float = 30
    explained_s: float = 10
    over_s: float = 120


CONTEXT_TOKENS = 8192  # what the made-up local model reads at once


def config(server: ServerConfig) -> Config:
    """What Settings shows. Built here, never read; the addresses are never used."""
    cfg = Config.model_validate(
        {
            "auth": {"read": "open"},  # nothing here is real, also with --listen 0.0.0.0
            "probes": [
                {"name": n, "url": u, "group": GROUPS.get(n)} | ({"link": link} if link else {})
                for n, u, link, _ in SERVICES
            ],
            "detectors": {
                "dns": {"names": DNS_NAMES},
                "network": {"public_names": PUBLIC_NAMES},
                "domains": {"names": DOMAIN_NAMES},
                "resources": {"disks": ["/", "/srv/backup", "/srv/photos"]},
            },
            "notify_rules": {
                "pauses": [{"time": "03:00-04:30", "days": ["sun"], "reason": "weekly backup"}]
            },
            "notify": [
                {"name": "phone", "type": "ntfy", "url": "https://ntfy.test/homeserver"},
                {
                    "name": "mail",
                    "type": "email",
                    "smtp_host": "smtp.test",
                    "from_address": "monaitoring@example.org",
                    "to": ["admin@example.org"],
                    "min_severity": "major",
                },
            ],
            "apps": [
                {"name": "photo-sync", "token": secrets.token_hex(16), "expire_after_s": 3600}
            ],
            "models": {
                "default": {
                    "provider": "openai",
                    "url": "http://127.0.0.1:11434/v1",
                    "model": "qwen3:14b",
                    "context_tokens": CONTEXT_TOKENS,
                    "daily_budget": 50,
                },
                "escalation": {
                    "provider": "anthropic",
                    "model": "claude-opus-5-6",
                    "api_key_file": "/etc/monaitoring/anthropic-key",
                    "price_per_million": {"input": 4, "output": 20},
                },
            },
            "jobs": [
                {"name": "nightly backup", "every": "1d", "max_runtime": "6h"},
                {"name": "photo copy to the NAS", "every": "1d"},
            ],
            "digest": {"enabled": True, "at": "07:00"},
            "images": {"enabled": True, "registry_check": True, "majors": True},
        }
    )
    cfg.server = server
    return cfg


# -- stand-ins -----------------------------------------------------------------------------


def _past(key: str, value: float, hours_ago: float) -> float:
    """What a value was some hours ago, made up so that it ends at what is shown now."""
    began = OPEN[0].ago / 60  # hours since the newest problem began
    if key == "memory":  # what ollama holds is part of what the computer uses
        value_then = value + (_memory(hours_ago)["service:ollama.service:memory"] - 320) / 327.68
        if value_then > value:
            return min(94.0, value_then)
    if key == "memory" and began <= hours_ago < began + 9:  # a program that leaks
        return value + 46 * (1 - (hours_ago - began) / 9)
    if key == "disk:/srv/backup":  # grew slowly, then filled up in one night
        if hours_ago < 8:
            return value - (value - 74.0) * min(1.0, max(0.0, hours_ago - 3) / 5)
        return 74.0 - (hours_ago - 8) / 24 * 0.4
    if key == "disk:/srv/photos":
        return value - hours_ago / 24 * 0.3
    if key == "disk:/":
        return value - hours_ago / 24 * 0.05
    return value


def _memory(hours_ago: float) -> dict[str, float]:
    """The memory of services and containers in MiB: jellyfin grows over the day, and ollama
    held a large model before the older memory problem."""
    model = next(s for s in OLD if s.source == "memory").ago / 60  # hours since it began
    ollama = 320.0
    if model - 0.6 <= hours_ago < model + 5:
        ollama += 19_500 * min(1.0, 1 - (hours_ago - model) / 5)
    return {
        "container:jellyfin:memory": 3990 - 2900 * min(1.0, hours_ago / 20),
        "container:paperless:memory": 1640,
        "container:paperless-db:memory": 920,
        "container:nextcloud:memory": 820,
        "service:ollama.service:memory": ollama,
    }


class DemoStore(Store):
    """The real store in memory. Visitors can press the buttons for ever, so what a button
    adds is limited."""

    def __init__(self) -> None:
        super().__init__(":memory:")

    def _keep(self, table: str, newest: int, where: str = "1", *params: Any) -> None:
        with self._tx() as c:
            c.execute(
                f"DELETE FROM {table} WHERE {where} AND rowid NOT IN"
                f" (SELECT rowid FROM {table} WHERE {where} ORDER BY rowid DESC LIMIT ?)",
                (*params, *params, newest),
            )

    def add_message(self, incident_id: int, role: str, text: str, when: datetime) -> int:
        row = super().add_message(incident_id, role, text, when)
        self._keep("messages", 20, "incident_id=?", incident_id)
        return row

    def start_diagnosis(
        self,
        incident_id: int,
        tier: int,
        provider: str,
        model: str,
        when: datetime,
        *,
        fallback: bool = False,
    ) -> int:
        row = super().start_diagnosis(incident_id, tier, provider, model, when, fallback=fallback)
        self._keep("diagnoses", 5, "incident_id=?", incident_id)
        return row

    def add_digest(self, ts: datetime, title: str, body: str, data: dict[str, Any]) -> int:
        row = super().add_digest(ts, title, body, data)
        self._keep("digests", 10)
        return row

    def set_mute(
        self, key: str, until: datetime, by: str | None = None, severity: Severity | None = None
    ) -> None:
        super().set_mute(key, until, by, severity)
        self._keep("mutes", 100)


class _Auth:
    """The key of the demo is a word, not a file. auth.py is not involved."""

    def admin_actor(self, request: Request) -> str | None:
        return "demo" if hmac.compare_digest(bearer(request).encode(), KEY.encode()) else None

    cookie = "monaitoring_demo"
    token_usable = True
    # Nothing is sent in the demo, so nobody gets a link. One made with this random key
    # acts on the made-up data only.
    link_key = secrets.token_bytes(32)

    def sign_link(self, text: str) -> str:
        return message_links.signature(self.link_key, text)

    def viewer(self, request: Request) -> str | None:
        return "demo"  # everything is made up, so there is nothing to hide from anybody

    def login(self, request: Request, given: str) -> str | None:
        return KEY if hmac.compare_digest(given.encode(), KEY.encode()) else None

    def session_ok(self, value: str) -> bool:
        return False

    def proxy_refusal(self, request: Request, redact: object) -> str | None:
        return None

    def client_address(self, request: Request) -> str:
        return "unknown"

    def hook_ok(self, request: Request) -> bool:
        return False


class _Sends:
    """A channel for "Send test": it says yes and does nothing."""

    def __init__(self, name: str) -> None:
        self.name = name

    async def send(self, message: Message) -> None:
        return None


class _Outbox:
    def __init__(self, names: list[str]) -> None:
        self.notifiers = {name: _Sends(name) for name in names}

    def failing(self, now: datetime) -> list[FailingNotifier]:
        return []

    def note_success(self, name: str) -> None:
        pass

    def drop_held(self, incident_id: int) -> None:
        pass

    def mute_held(self) -> None:
        pass

    def enqueue_resolved(self, incident: object, actor: str) -> int:
        return 0

    def enqueue_message(self, **message: object) -> None:
        pass


class _Diagnoser:
    enabled = True
    tiers = {1: None, 2: None}

    def __init__(self, monitor: DemoMonitor) -> None:
        self.monitor = monitor
        # Only so that Settings can say how much the model reads. It is never asked.
        model = monitor.config.models.default
        assert model is not None
        self.model = (model, OpenAIProvider(model, new_client()))
        second = monitor.config.models.escalation
        assert second is not None
        self.second = (second, AnthropicProvider(second))

    def chain(self, tier: int) -> list[Any]:
        return [self.model if tier == 1 else self.second]

    def daily_limit(self, now: datetime) -> DailyLimit | None:
        model = self.monitor.config.models.default
        return daily_limit(self.monitor.store, model, [model], now)

    def budget_left(self, now: datetime) -> int:
        esc = self.monitor.config.models.escalation
        assert esc is not None
        day = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return max(0, esc.daily_budget - self.monitor.store.diagnoses_since(2, day))


class _Collector:
    def redactor(self) -> Redactor:
        return Redactor()


class _Journal:
    available = True

    def __init__(self, monitor: DemoMonitor) -> None:
        self.monitor = monitor

    async def read(self, *, unit: str, since: datetime, lines: int) -> list[str]:
        told = [s for s in (*OPEN, *OLD) if s.subject == unit]
        when = self.monitor.now() - timedelta(minutes=told[0].ago if told else 90)
        said = told[0].logs if told else ("Started.", "Finished successfully.")
        return [f"{when:%b %d %H:%M:%S} {HOST} {unit}: {line}" for line in said]


class _Containers:
    available = True

    def describe(self) -> str:
        return "Podman at /run/podman/podman.sock"


# (name, kind, GiB of memory, GiB of file cache, processors, MiB/s written)
USED: tuple[tuple[str, str, float, float, float, float], ...] = (
    ("container jellyfin", "container", 3.9, 2.1, 0.7, 0.2),
    ("container paperless", "container", 1.6, 0.4, 0.1, 0.0),
    ("container paperless-db", "container", 0.9, 0.7, 0.0, 0.1),
    ("container nextcloud", "container", 0.8, 0.5, 0.1, 0.0),
    ("monaitoring.service", "service", 0.1, 0.1, 0.0, 0.0),
    ("nginx.service", "service", 0.06, 0.3, 0.0, 0.0),
    ("restic-backup.service", "service", 0.04, 4.2, 0.3, 3.5),
)


class _Usage:
    def __init__(self, monitor: DemoMonitor) -> None:
        self.monitor = monitor

    async def read(self) -> Usage:
        gib = 1024**3
        return Usage(
            self.monitor.now(),
            tuple(
                Entry(
                    name,
                    kind,
                    name.removeprefix("container "),
                    (name,),
                    memory=int(memory * gib),
                    cache=int(cache * gib),
                    swap=0,
                    limit=4 * gib if name == "container jellyfin" else None,
                    peak=int((memory + cache) * gib),
                    processes=3,
                    oom_kills=0,
                    cpu=cpu,
                    read_bps=0.0,
                    write_bps=written * 1024**2,
                )
                for name, kind, memory, cache, cpu, written in USED
            ),
            processors=8,
        )


class _Toolbox:
    def specs(self) -> list[ToolSpec]:
        return list(SPECS)


class _Tls:
    def __init__(self, now: datetime) -> None:
        self.status = {
            CERT: CertStatus(CERT, now + timedelta(days=6, hours=3), None),
            "cloud.example.org:443": CertStatus(
                "cloud.example.org:443", now + timedelta(days=71), None
            ),
        }


class _Nixos:
    """For the Settings page only: a linked repository with two requests."""

    def __init__(self, now: datetime) -> None:
        self.now = now

    def status(self) -> dict[str, Any]:
        repo = "https://github.com/example/nixos-config"
        return {
            "repo": repo,
            "branch": "main",
            "path": "hosts/myhost",
            "commit": "4f2a9c1d0b7e",
            "fetched_at": self.now.isoformat(),
            "error": None,
            "pr_enabled": True,
            "pr_tiers": [1, 2],
            "forge": "github",
            "prs_today": 1,
            "max_prs_per_day": 3,
            "requests": [
                {
                    "incident": incident,
                    "branch": f"monaitoring/myhost/incident-{incident}",
                    "url": url,
                    "state": state,
                    "at": (self.now - timedelta(hours=hours)).isoformat(),
                }
                for incident, url, state, hours in (
                    (1, f"{repo}/pull/12", "opened", 3),
                    (2, "", "failed", 50),
                )
            ],
        }


class _Settle(Settle):
    """No boot or rebuild here; the pause buttons work, on the demo's own database."""

    def __init__(self, store: Store) -> None:
        super().__init__(SettleConfig(enabled=False), store, [])

    def status(self, now: datetime) -> SettleStatus:
        return super().status(now).model_copy(update={"enabled": True, "demo": True})


class _References:
    async def current(self) -> list[Problem]:
        return []  # all files that a config can name are there


# -- the monitor ---------------------------------------------------------------------------


class _Logins:
    """The failed logins of the daily summary."""

    def failed_line(self, now: datetime) -> str:
        return (
            "1,284 failed logins over SSH in the last 24 hours. That is normal for a computer "
            "that can be reached from the internet."
        )


def _demo_answer(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text="demo")


class DemoMonitor(Monitor):
    """What the routes of app.py ask. `Monitor.__init__` is not called on purpose: no
    detector, client, notifier, model or file of the real program exists here."""

    def __init__(self, cfg: Config, store: Store, at: datetime | None = None) -> None:
        self.config = cfg
        self.store = store
        self.at = at  # a clock that stands still, for pictures
        self.auth = _Auth()  # type: ignore[assignment]
        self.metrics = Metrics(cfg)
        self.selfwatch = Selfwatch()
        self.engine = Engine(
            store,
            cfg.notify_rules,
            service_of=lambda source, subject: BEHIND.get(
                (source, subject), subject if source == "probe" else None
            ),
        )
        self.outbox = _Outbox(notifier_names(cfg.notify))  # type: ignore[assignment]
        self.dashboard_checks = DashboardChecks(cfg, store)
        self.dashboard_checks.load()
        if not store.list_dashboard_checks():  # two, so that the page has what to show
            when = at or utcnow()
            wiki = {"name": "wiki", "url": "https://wiki.example.org/"}
            store.add_dashboard_check("probe", "wiki", wiki, "admin", when)
            store.add_dashboard_check("dns", "example.org", {"name": "example.org"}, "admin", when)
            self.dashboard_checks.refresh()
        # A test of a check never leaves the demo: every answer is made up.
        self.client = new_client(transport=httpx.MockTransport(_demo_answer))
        self.unverified_client = self.client
        self.redaction = Redactor  # type: ignore[assignment]
        self.bus = EventBus()
        self.diagnoser = _Diagnoser(self)  # type: ignore[assignment]
        self.collector = _Collector()  # type: ignore[assignment]
        self.journal = _Journal(self)  # type: ignore[assignment]
        self.containers = _Containers()  # type: ignore[assignment]
        self.usage = _Usage(self)  # type: ignore[assignment]
        self.toolbox = _Toolbox()  # type: ignore[assignment]
        self.discovery = Discovery(cfg.discovery, None)  # type: ignore[arg-type]  # off
        self.settle = _Settle(store)
        self.mcp = McpSessions()
        self.tls = _Tls(self.now())  # type: ignore[assignment]
        self.detectors = []
        self.units = None
        self.unit_scan = None
        self.timers = None
        self.unit_reports = None
        self.nixos = _Nixos(self.now())  # type: ignore[assignment]
        self.drives = None
        self.sensors = None
        self.upkeep = self._upkeep()
        self.updates = self._updates()
        self.newversion = self._newversion()
        self.logins = _Logins()  # type: ignore[assignment]
        self.power = None
        self.probe_detector = None
        self.model_test = None
        self._running = set()
        self._gathering = set()
        self.answering = {}
        self._tasks = set()
        self._app_tokens = {}
        self._app_hits = {}
        self.jobs = Jobs(store, cfg)
        self.ping_guesses = WrongGuesses()
        self.link_guesses = WrongGuesses()
        self.started = self.now()
        # Websites that do not answer now, and what the check says.
        self._down = {"paperless": "HTTP 500"}
        self.vitals = self._vitals()
        self.history = History(cfg.history, store)
        self._seed_history()
        self._seed()
        self.images = self._images()

    def dashboard_checks_changed(self) -> None:
        """The demo has no detectors to change, so only the rows are read again."""
        self.dashboard_checks.refresh()

    def now(self) -> datetime:
        return self.at or utcnow()

    def host_name(self) -> str:
        return HOST

    def dns_looks(self) -> Mapping[str, tuple[datetime, bool]]:
        return {name: (self.now(), True) for name in self.config.detectors.dns.names}

    def address_looks(self) -> Mapping[str, tuple[datetime, bool]]:
        return {name: (self.now(), True) for name in PUBLIC_NAMES}

    def pressure_available(self) -> bool:
        return True

    def drive_views(self) -> list[DriveView]:
        tb = 10**12
        return [
            DriveView(
                name="Samsung SSD 990 PRO 2TB (…7K2F)",
                health="good",
                device="nvme0n1",
                temperature_c=41,
                wear_percent=7,
                age_years=1.4,
                size_bytes=2 * tb,
                media_errors=0,
                folders=["/"],
            ),
            DriveView(
                name="WDC WD40EFRX-68N32N0 (…A1B2)",
                health="good",
                device="sda",
                temperature_c=34,
                age_years=3.2,
                size_bytes=4 * tb,
                bad_sectors=0,
                folders=["/srv/backup"],
            ),
            DriveView(
                name="CT2000MX500SSD1 (…C9D4)",
                health="worn",
                note="about 93% of the planned life of the drive is used up",
                device="sdb",
                temperature_c=38,
                wear_percent=93,
                wear_about=True,
                age_years=4.7,
                size_bytes=2 * tb,
                bad_sectors=0,
                folders=["/srv/photos"],
            ),
        ]

    def ups_views(self) -> list[UpsView]:
        return [UpsView("rack", "Smart-UPS 1500", "on line", False, False, 100, 1980, 23)]

    def _upkeep(self) -> UpkeepDetector:
        """A restart that is needed, and a clock that is right. Nothing is read."""
        found = UpkeepDetector(
            self.config.detectors.upkeep,
            self.store,
            close=self._close_quietly,
            clock=Measurements(),
            timedate=read_timedate,
            restart=RestartReader(logs={}),
            booted=lambda: None,
        )
        found.since = self.now() - timedelta(days=12)
        names = ("linux-image-6.12.9-amd64",)
        reason = Reason("a new kernel is installed", found.since, names, kernel=True)
        found.found = Found([reason], known=True)
        found.offset = 0.2
        found.running = "6.12.8-amd64"  # made up too, not the kernel of this computer
        return found

    def _newversion(self) -> NewVersion:
        """The next patch release is out. Nothing is asked: the answer is made up."""
        major, minor, patch = plain(__version__) or (0, 0, 0)
        found = NewVersion(self.store, running=__version__, nixos=False)
        found.found = Release((major, minor, patch + 1), f"v{major}.{minor}.{patch + 1}")
        return found

    def _updates(self) -> UpdatesDetector:
        """Security updates that wait. Nothing is read and nothing is run."""
        reader = UpdatesReader(Path("unused"), apt="unused", dnf="unused")
        found = UpdatesDetector(
            self.config.detectors.upkeep, self.store, close=self._close_quietly, reader=reader
        )
        security = ("curl", "libcurl4", "openssl")
        found.seen = Seen("apt", looked=self.now() - timedelta(hours=5))
        found.answer = Waiting((*security, "bash", "tzdata"), security)
        found.ages = {"curl": 5, "libcurl4": 5, "openssl": 2}
        return found

    def hints(self) -> list[str]:
        return []  # everything is set up

    def coverage(self, names: bool = True) -> Coverage:
        watched = {
            "services": "46 services, 5 timers, 3 drives and shares, and the services of 1 user",
            "log": "errors and known problems",
            "containers": f"{len(IMAGES)} containers",
            "images": f"{len(IMAGES)} images, newer ones looked for",
            "websites": f"{len(SERVICES)} checks",
            "certificates": "2 certificates",
            "dns": f"1 name: {DNS_NAMES[0]}",
            "network": "the default route and the internet through enp3s0",
            "public_name": f"1 name: {PUBLIC_NAMES[0]}",
            "domains": f"1 name: {DOMAIN_NAMES[0]}",
            "disks": "/, /srv/backup, /srv/photos",
            "storage": "1 RAID array, errors of 2 file systems",
            "drives": "3 drives",
            "crashes": "restarts, crashed programs, kernel and hardware errors",
            "logins": "logins over SSH from a new network",
            "accounts": "new users and new administrators",
            "sensors": (
                "processor, 2 memory modules, 1 drive, 2 other chips, "
                "1 fan, 1 more is being learned"
            ),
            "memory": "memory use and out-of-memory kills",
            "pressure": "memory, drive and processor pressure, swap",
            "gpu": f"temperature of {GPU}",
            "ai": "a model and a second model",
            "messages": "2 channels: phone, mail",
            "upkeep": "the clock, a needed restart, security updates",
            "power": "rack",
            "vpn": "Tailscale, wg0",
            "machines": "3 virtual machines",
            "jobs": "3 jobs",
            "checks": "4 result files; 2 exporter values",
        }
        # What is not set up says the same words as on a real computer.
        other = {
            "heartbeat": AREAS["heartbeat"][3](self) or {},
        }
        areas = [
            area(i, state="watching", detail=watched[i]) if i in watched else area(i, **other[i])
            for i in AREAS
        ]
        return assemble(areas, ["discovery-caddy"], hidden_ids(self))

    def dashboard_address(self) -> tuple[str | None, AddressSource | None]:
        return "https://monaitoring.example.org", "config"  # made up, like the rest

    # -- what the buttons do ---------------------------------------------------------------

    def start_investigation(self, incident_id: int, *, tier: int | None = None) -> bool:
        story = self._story_of(incident_id)
        if story is None or incident_id in self._running:
            return False
        self._explain(incident_id, story, self.now(), tier or 2)
        self.bus.publish("diagnosis", {"id": incident_id, "state": "finished"})
        return True

    async def test_models(self) -> list[ModelTest]:
        return [  # nothing is asked, the times are made up
            ModelTest(
                tier=tier, fallback=0, provider=p.name, model=p.model, ok=True, seconds=seconds
            )
            for tier, seconds in ((1, 1.4), (2, 2.3))
            for _, p in self.diagnoser.chain(tier)
        ]

    async def ask(self, incident_id: int, question: str) -> None:
        self.store.add_message(incident_id, "assistant", ANSWER, self.now())
        self.answering.pop(incident_id, None)
        self.bus.publish("message", {"id": incident_id})

    # -- the data --------------------------------------------------------------------------

    def _story_of(self, incident_id: int) -> Story | None:
        keys = [key for key, _, _ in self.store.subjects_of(incident_id)]
        first = keys[0] if keys else ""
        return next(
            (s for s in (*OPEN, LIVE, *OLD, *UNPLUGGED) if f"{s.source}:{s.subject}" == first), None
        )

    def _signal(
        self, source: str, subject: str, message: str, when: datetime, story: Story, ok: bool
    ) -> Signal:
        return Signal(
            source=source,
            subject=subject,
            status=SignalStatus.OK if ok else SignalStatus.FAILING,
            message=message,
            severity=story.severity,
            ts=when,
        )

    def _fail(self, story: Story, when: datetime) -> int:
        symptoms = [(story.source, story.subject, story.message), *story.also]
        for source, subject, message in symptoms:
            for event in self.engine.process(
                self._signal(source, subject, message, when, story, ok=False)
            ):
                self._record(event, when)
        incident = self.store.find_active_by_key(f"{story.source}:{story.subject}")
        assert incident is not None
        return incident.id

    def _recover(self, story: Story, when: datetime) -> None:
        for source, subject, _ in [(story.source, story.subject, ""), *story.also]:
            for event in self.engine.process(
                self._signal(source, subject, "healthy again", when, story, ok=True)
            ):
                self._record(event, when)

    def _sweep(self, when: datetime) -> None:
        for event in self.engine.sweep(when):
            self._record(event, when)

    def _record(self, event: Event, when: datetime) -> None:
        """The history of an incident shows its messages. Nothing is sent."""
        if event.notify:
            title, body, priority = render(event)
            for notifier in self.config.notify:
                if event.incident.severity.rank < notifier.min_severity.rank:
                    continue
                assert notifier.name is not None
                row = self.store.enqueue_notification(
                    incident_id=event.incident.id,
                    ts=when,
                    kind=event.kind.value,
                    priority=priority,
                    notifier=notifier.name,
                    title=title,
                    body=body,
                    payload={},
                )
                self.store.mark_sent(row, when)
        self.bus.publish("incident", {"id": event.incident.id, "kind": event.kind.value})

    def _explain(self, incident_id: int, story: Story, when: datetime, tier: int = 1) -> None:
        """A diagnosis as a model would give it, checked like one."""
        model = self.config.models.default if tier == 1 else self.config.models.escalation
        assert model is not None and model.model is not None
        source = {"container": "containers", "job": "job"}.get(story.source, "unit_logs")
        parts = {
            "signals": "\n".join(
                f"{s.ts:%H:%M} {s.message}" for s in self.store.signals_for(incident_id)
            ),
            source: "\n".join(story.logs),
            "recent_changes": story.change or "no package or configuration changes found",
        }
        result = DiagnosisResult(
            summary=story.summary,
            probable_cause=story.cause,
            confidence=story.confidence,
            severity=story.severity,
            evidence=[{"source": source, "quote": q} for q in story.logs[:2]],
            related_change=story.change,
            suggested_fix=list(story.fix),
            verify=list(story.verify),
            affected=[story.subject, *(s for _, s, _ in story.also)],
        )
        self.store.save_evidence(incident_id, parts, when)
        checked = quote_check(result, parts)
        stored = result.model_dump(mode="json")
        if story.together:
            stored["group"] = self._group_of(incident_id)
        if story.part is not None and tier == 1:
            stored["seen"] = {"percent": story.part, "window": CONTEXT_TOKENS, "source": "config"}
        self.store.add_ai_use(
            day_of(when),
            tier,
            model.provider,
            model.model,
            "auto",
            runs=1,
            counted=int(tier == 1),
            done=1,
            input=2900,
            output=280,
        )
        row = self.store.start_diagnosis(incident_id, tier, model.provider, model.model, when)
        self.store.finish_diagnosis(
            row,
            status="done",
            duration_ms=8400,
            tokens=3180,
            result=stored,
            quote_check=checked,
        )
        self.store.mark_diagnosed(incident_id)

    def _group_of(self, incident_id: int) -> dict[str, Any]:
        """The link between the problems of `UNPLUGGED`, which are all there by then."""
        ids = []
        for story in UNPLUGGED:
            key = f"{story.source}:{story.subject}"
            found = self.store.find_active_by_key(key)
            assert found is not None
            ids.append(found.id)
        ids.sort()
        link: dict[str, Any] = {"first": ids[0], "count": len(ids)}
        if incident_id == ids[0]:
            link["others"] = ids[1:]
        return link

    def _history(self, story: Story) -> list[tuple[datetime, int, Any]]:
        """What to do when, to make this incident; the steps of all are done in the order
        of time, as they would have happened."""
        begin = self.started - timedelta(minutes=story.ago)
        ident: list[int] = []

        def open_() -> None:
            ident.append(self._fail(story, begin))

        def explain() -> None:
            self._explain(ident[0], story, begin + timedelta(seconds=40))
            if story.seen:
                self.store.set_ack(ident[0], message_links.ACTOR)
                seen = begin + timedelta(minutes=3)
                self.store.add_link_press(ident[0], LinkPress(ts=seen, action="ack", end=0))

        # The five of one question must all be there when the first one is explained.
        asked = begin + timedelta(seconds=40) if story.together else begin
        steps: list[tuple[datetime, Any]] = [(begin, open_), (asked, explain)]
        if story.lasted is not None:
            over = begin + timedelta(minutes=story.lasted)
            if story.end == "by hand":
                steps.append((over, lambda: self.engine.resolve_by_hand(ident[0], over)))
            elif story.end == "silent":
                key = f"{story.source}:{story.subject}"
                steps.append(
                    (
                        over,
                        lambda: self.engine.close_without_recovery(
                            ident[0],
                            key,
                            story.subject,
                            "no reports for 3600 s, closed without a recovery",
                            over,
                        ),
                    )
                )
            else:
                if story.end == "flapping":
                    for n in range(1, 4):
                        down = begin + timedelta(minutes=4 * n)
                        up = down - timedelta(minutes=2)
                        steps.append((up, functools.partial(self._recover, story, up)))
                        steps.append((down, functools.partial(self._fail, story, down)))
                    over = begin + timedelta(minutes=16)
                steps.append((over, functools.partial(self._recover, story, over)))
                # The "Recovered" message waits a while, and later the incident is closed.
                for after in (timedelta(minutes=16), timedelta(hours=2)):
                    steps.append((over + after, functools.partial(self._sweep, over + after)))
        # The number keeps the order of steps that happen at the same moment.
        return [(when, n, step) for n, (when, step) in enumerate(steps) if when <= self.started]

    def _seed_history(self) -> None:
        """A month of values: disks that fill up, memory that grew until the newest problem
        began, and a service that grows."""
        assert self.vitals is not None
        self.history.add(self.vitals)  # the sizes of the disks
        now = int(self.started.timestamp())
        rows = []
        for step, keep in ((MINUTE, DAY_S), (TEN, 7 * DAY_S), (HOUR, 30 * DAY_S)):
            for ts in range((now - keep) // step * step + step, now, step):
                for key, value in values_of(self.vitals).items():
                    past = _past(key, value, (now - ts) / HOUR)
                    wave = math.sin(ts / 1900 + len(key))
                    avg = max(0.0, past + (0 if key.startswith("disk:") else wave))
                    high = avg if key.startswith("disk:") else avg + 2
                    rows.append((key, step, ts, round(10 * avg), round(10 * high)))
                for key, mib in _memory((now - ts) / HOUR).items():
                    rows.append((key, step, ts, round(10 * mib), round(10 * mib)))
        self.store.add_samples(rows)

    def _seed(self) -> None:
        self._probe_results()
        self.store.prune(self.started, probe_days=2, probe_hourly_days=90, incident_days=365)
        self._seed_jobs()
        steps = [step for story in (*OPEN, *OLD, *UNPLUGGED) for step in self._history(story)]
        # A digest at 07:00 of the last days, each built from what was known then.
        seven = self.started.astimezone().replace(hour=7, minute=0, second=0, microsecond=0)
        for days in range(5):
            when = seven - timedelta(days=days)
            if when <= self.started:
                steps.append((when, -1, functools.partial(self._digest, when)))
        for _, _, step in sorted(steps, key=lambda s: (s[0], s[1])):
            step()
        old = self.store.list_incidents(service="disk:/srv/backup")[-1]  # the oldest
        self.store.set_owner_note([old.id], BEFORE)
        self.store.set_mute(MUTED, FOREVER, "admin-token")
        # The second model was asked some days ago, so that Settings has an amount to show.
        second = self.config.models.escalation
        assert second is not None and second.model is not None
        self.store.add_ai_use(
            day_of(self.started - timedelta(days=3)),
            2,
            second.provider,
            second.model,
            "auto",
            runs=2,
            done=2,
            input=38_000,
            output=2_400,
        )

    def _seed_jobs(self) -> None:
        """Three jobs: one of the config that runs well, one that is late, and one that
        `monaitoring job` made known."""
        self.jobs.sync(self.started - timedelta(days=30))
        self.jobs.declare(
            "database dump",
            self.started - timedelta(days=30),
            every_s=3600,
            grace_s=None,
            max_runtime_s=None,
            severity=None,
        )
        day, hour = timedelta(days=1), timedelta(hours=1)
        # name, the newest run that ended, the time between runs, seconds of a run
        for name, newest, step, took in (
            ("nightly backup", self.started - 7 * hour, day, 754),
            ("photo copy to the NAS", self.started - 50 * hour, day, 192),
            ("database dump", self.started - timedelta(minutes=20), hour, 11),
        ):
            for n in reversed(range(12)):
                when = newest - n * step
                self.store.end_job_run(
                    name,
                    None,
                    when,
                    exit_code=0,
                    failed=False,
                    duration_s=took + (n * 37) % 23,
                    output="",
                )
        late = self.jobs.signal(
            next(r for r in self.store.jobs() if r.name == "photo copy to the NAS"),
            self.started - 20 * hour + timedelta(minutes=1),
        )
        assert late is not None
        for event in self.engine.process(late):
            self._record(event, late.ts)
        incident = self.store.find_active_by_key(late.key)
        assert incident is not None
        self._explain(incident.id, LATE_JOB, late.ts + timedelta(seconds=40))

    def _digest(self, when: datetime) -> None:
        # The backup disk filled up today: the digests of earlier days did not see it full.
        now = self.vitals
        assert now is not None
        if when < self.started - timedelta(hours=8):
            disks = [now.disks[0], now.disks[1].model_copy(update={"percent": 74.0})]
            self.vitals = now.model_copy(update={"disks": disks})
        self.send_digest(when)
        self.vitals = now

    def _probe(self, name: str, base: int, when: datetime, error: str | None = None) -> None:
        # The same curve at every start: it only depends on the name and the time.
        shift = hashlib.sha256(name.encode()).digest()[0]
        wave = math.sin(when.timestamp() / 5400 + shift) * 0.16
        ripple = math.sin(when.timestamp() / 700 + 2 * shift) * 0.07
        ok = error is None
        status = int(error.removeprefix("HTTP ")) if error and error.startswith("HTTP ") else None
        self.store.add_probe_result(
            name,
            when,
            ok,
            round(base * (1 + wave + ripple), 1) if ok else None,
            200 if ok and name != "printer" else status,
            error,
        )

    def _probe_results(self) -> None:
        """30 days: every hour, and every 10 minutes in the last 2 days. A website is down
        while one of its incidents says so."""
        down: dict[str, list[tuple[float, float, str]]] = {}
        for story in (*OPEN, *OLD):
            for source, subject, message in [
                (story.source, story.subject, story.message),
                *story.also,
            ]:
                if source == "probe":
                    end = story.ago - story.lasted if story.lasted is not None else -1.0
                    down.setdefault(subject, []).append((story.ago, end, message))
        minutes = [*range(30 * DAY, 2 * DAY, -60), *range(2 * DAY, -1, -10)]
        for name, _, _, base in SERVICES:
            for ago in minutes:
                error = next((m for b, e, m in down.get(name, []) if b >= ago >= e), None)
                self._probe(name, base, self.started - timedelta(minutes=ago), error)

    def _vitals(self) -> Vitals:
        now = self.now()
        wave = math.sin((now - self.started).total_seconds() / 40)
        gib = 1024**3

        def disk(path: str, size: int, percent: float, state: bool = False) -> DiskUsage:
            total = size * gib
            used = int(total * percent / 100)
            found = DiskUsage(
                path=path,
                total_bytes=total,
                used_bytes=used,
                percent=percent,
                free_bytes=total - used,
                inodes_percent=round(percent / 8, 1),
                state=state,
            )
            wrong = judge(found, percent=90, free_gb=100)
            found.problem = words(path, wrong) if wrong else None
            return found

        def stall(value: float) -> PressureStat:
            return PressureStat(some=PressureValues(avg10=value, avg60=value, avg300=value))

        return Vitals(
            ts=now,
            cpu_percent=round(14 + 5 * wave, 1),
            load=(round(0.9 + 0.3 * wave, 2), 1.02, 0.88),
            cpu_count=8,
            memory_total_bytes=32 * gib,
            memory_used_bytes=int(13.4 * gib + 0.3 * gib * wave),
            memory_percent=round(41.9 + wave, 1),
            disks=[
                disk("/", 480, 58.0, state=True),
                disk("/srv/backup", 3700, 97.4),
                disk("/srv/photos", 1850, 71.0),
            ],
            gpus=[
                GpuInfo(
                    name=GPU,
                    temperature_c=52,
                    memory_used_mb=4120,
                    memory_total_mb=12288,
                    utilization_percent=18,
                    memory_temperature_c=58,
                    power_w=48,
                    power_limit_w=170,
                    fan_percent=34,
                    slowed_heat=False,
                    slowed_power=False,
                )
            ],
            sensors=[
                SensorInfo(
                    key="k10temp/Tctl",
                    group="processor",
                    celsius=round(52 + 3 * wave, 1),
                    limit=95,
                ),
                SensorInfo(key="spd5118@0051/temp1", group="memory", celsius=41, limit=85),
                SensorInfo(key="spd5118@0053/temp1", group="memory", celsius=42, limit=85),
                SensorInfo(key="nvme/Composite", group="drive", celsius=41, limit=85),
                SensorInfo(key="drive/CT2000MX500SSD1 (…C9D4)", group="drive", celsius=38),
                SensorInfo(key="drive/WDC WD40EFRX-68N32N0 (…A1B2)", group="drive", celsius=34),
                SensorInfo(key="acpitz/temp1", group="other", celsius=33, aside=True),
            ],
            fans=[
                FanInfo(key="nct6798/fan1", rpm=920),
                FanInfo(key="nct6798/fan2", rpm=1140, always=True),
            ],
            uptime_s=23 * 86400 + 4 * 3600,
            last_switch=None,
            swap_total_bytes=8 * gib,
            swap_used_bytes=int(0.4 * gib),
            swap_in_per_s=0,
            swap_out_per_s=0,
            swap_devices=["zram"],
            net=NetTraffic(interface="enp3s0", rx_mbit=12.3, tx_mbit=1.4),
            pressure=Pressure(memory=stall(0.0), io=stall(1.3), cpu=stall(0.8)),
        )

    def _images(self) -> Images:
        """The real report of the Images page, on a made-up list of images."""
        raw: list[dict[str, Any]] = []
        containers: list[ContainerInfo] = []
        now = self.started

        def made_up(text: str) -> str:
            return "sha256:" + hashlib.sha256(text.encode()).hexdigest()

        for name, image, age, size, special in IMAGES:
            repository, tag = image.rsplit(":", 1)
            image_id, digest = made_up(image), made_up("digest " + image)
            raw.append(
                {
                    "Id": image_id,
                    "RepoTags": [image],
                    "RepoDigests": [f"{repository}@{digest}"],
                    "Created": int((now - timedelta(days=age)).timestamp()),
                    "Size": size * 1_000_000,
                }
            )
            runs = made_up("old " + image) if special == "recreate" else image_id
            containers.append(
                ContainerInfo(made_up(name)[7:19], name, image, "running", "Up", None, runs)
            )
            self.store.save_image_check(
                image,
                now - timedelta(hours=2),
                made_up("newer") if special == "update" else digest,
                None,
                newer=special if special[:1].isdigit() else None,
                newer_major="18" if tag == "17" else None,
                tags_error="" if parse_version(tag) else None,
            )
        images = Images(
            self.config.images,
            _Containers(),  # type: ignore[arg-type]
            None,  # type: ignore[arg-type]  # no registry is ever asked
            self.store,
        )
        images.rows = build_rows(raw, containers)
        images.disk = {
            "demo": DiskUse(
                engine="Podman",
                images_bytes=48 * 1024**3,
                unused_bytes=31 * 1024**3,
                prune_images="sudo podman image prune -a",
                command="sudo podman",
                volumes_bytes=14 * 1024**3,
                volumes_count=3,
                volumes=[
                    UnusedVolume(
                        name="immich_model-cache", size_bytes=9 * 1024**3, project="immich"
                    ),
                    UnusedVolume(name="old-database", size_bytes=4 * 1024**3, project=""),
                    UnusedVolume(name="4f1c9a0b7d2e", size_bytes=1024**3, project=""),
                ],
                written=[Writer(name="paperless", size_bytes=6 * 1024**3, running=True)],
                logs=["jellyfin", "traefik"],
            )
        }
        images.refreshed_at = now
        return images

    # -- the live part -----------------------------------------------------------------------

    async def live(self, timing: Timing) -> None:
        """Once: a new problem, its explanation, and its end."""
        await asyncio.sleep(timing.begins_s)
        self._down["jellyfin"] = LIVE.also[0][2]
        self._probe("jellyfin", 18, self.now(), self._down["jellyfin"])
        incident_id = self._fail(LIVE, self.now())
        self._running.add(incident_id)
        self.bus.publish("diagnosis", {"id": incident_id, "state": "running", "tier": 1})
        try:
            await asyncio.sleep(timing.explained_s)
            self._explain(incident_id, LIVE, self.now())
        finally:
            self._running.discard(incident_id)
        self.bus.publish("diagnosis", {"id": incident_id, "state": "finished"})
        await asyncio.sleep(timing.over_s)
        del self._down["jellyfin"]
        self._probe("jellyfin", 18, self.now())
        self._recover(LIVE, self.now())

    async def tick(self) -> None:
        """What keeps the pages alive: checks, vitals, the "Recovered" messages."""
        count = 0
        while True:
            await asyncio.sleep(15)
            count += 1
            now = self.now()
            self.vitals = self._vitals()
            self.bus.publish("vitals", {})
            if count % 2 == 0:
                for name, _, _, base in SERVICES:
                    self._probe(name, base, now, self._down.get(name))
                self.bus.publish("signal", {})
            self._sweep(now)
            if count % 240 == 0:  # once an hour, or the checks of days pile up in memory
                self.store.prune(now, probe_days=2, probe_hourly_days=90, incident_days=365)


def _say_failure(task: asyncio.Task[None]) -> None:
    if not task.cancelled() and (failure := task.exception()) is not None:
        log.error("a part of the demo stopped; the pages stay as they are", exc_info=failure)


def create_demo_app(
    server: ServerConfig, *, at: datetime | None = None, timing: Timing | None = None
) -> FastAPI:
    """The app of the demo. With `at` the clock stands there and nothing new happens."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        store = DemoStore()
        monitor = DemoMonitor(config(server), store, at)
        app.state.monitor = monitor
        app.state.references = _References()
        tasks: list[asyncio.Task[None]] = []
        if at is None:
            tasks = [
                asyncio.create_task(monitor.live(timing or Timing())),
                asyncio.create_task(monitor.tick()),
            ]
            for task in tasks:
                task.add_done_callback(_say_failure)
        try:
            yield
        finally:
            tasks += list(monitor._tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            store.close()

    return build_app(server, lifespan)


def run(listen: str, port: int, at: datetime | None = None) -> int:
    import uvicorn

    from . import listener
    from .cli import _serve, server_config

    server = ServerConfig(listen=listen, port=port)
    try:
        sockets = listener.open_sockets(server)
        try:
            listener.start_listening(sockets)
            app = create_demo_app(server, at=at)
            settings = server_config(app, config(server))
            # Every request on the terminal would hide the two lines below. uvicorn has set
            # its loggers up by now, so they are changed here.
            for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
                logging.getLogger(name).setLevel(logging.WARNING)
            print(
                f"monaitoring demo: {' and '.join(listener.urls(sockets))}\n"
                f"Nothing here is real. The buttons ask for a key: {KEY}. Ctrl+C stops it.",
                flush=True,
            )
            return _serve(uvicorn.Server(settings), app, sockets)
        finally:
            listener.close(sockets)
    except listener.ListenError as exc:
        print(f"monaitoring: {exc}. The demo takes --listen and --port.", file=sys.stderr)
        return 1
