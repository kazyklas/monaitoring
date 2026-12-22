"""YAML configuration. Everything has a default.

Unknown keys are ignored with a warning rather than rejected, so rolling back to an older
version with a newer config still starts. Typos are caught by the warning.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from .models import Severity

log = logging.getLogger(__name__)

# Sections the design describes but this version does not implement yet. Accepted silently.
RESERVED_KEYS = {"discovery", "digest", "heartbeat"}

Token = Annotated[str, StringConstraints(min_length=16, max_length=256)]


class _Section(BaseModel):
    # Never echo input values in validation errors: they can be tokens.
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)


class ServerAddress(_Section):
    """Where the API listens. Split out because `monaitoring report` needs only this."""

    listen: str = "127.0.0.1"
    port: int = Field(default=9130, ge=1, le=65535)


class ServerConfig(ServerAddress):
    state_dir: Path = Path("/var/lib/monaitoring")
    # Extra Host headers the API answers to, e.g. a reverse proxy's public name (defeats DNS
    # rebinding). Loopback names are always allowed. Empty on a non-loopback listen = any.
    allowed_hosts: list[str] = Field(default_factory=list)
    # Dashboard themes: CSS-variable files; `theme.css` in here is loaded on every page
    # (/etc/monaitoring/themes on a native install, /config/themes in the container).
    themes_dir: Path | None = None

    def effective_allowed_hosts(self) -> list[str]:
        """Loopback names are always allowed: the OnFailure hook and local tools reach the API
        that way, whatever public name a reverse proxy uses."""
        loopback = ["localhost", "127.0.0.1", "[::1]"]
        if self.allowed_hosts:
            return loopback + [h for h in self.allowed_hosts if h not in loopback]
        if self.listen in {"127.0.0.1", "::1", "localhost"}:
            return loopback
        return ["*"]  # exposed deliberately; actions are still protected by auth


class AuthConfig(_Section):
    """State-changing actions need an admin token, or an identity header from a trusted proxy."""

    admin_token_file: Path | None = None  # default: <state_dir>/admin-token (generated)
    hook_token_file: Path | None = None  # default: <state_dir>/hook-token (generated)
    # Identity from a reverse proxy is trusted only when ALL of these hold: the TCP peer is in
    # `trusted_proxies`, the request carries the proxy secret (X-Monaitoring-Proxy-Secret, from
    # `proxy_secret_file`, default <state_dir>/proxy-secret), and the identity header is set.
    # The proxy must also strip any identity header the client sends itself.
    trusted_proxies: list[str] = Field(default_factory=list)  # IPs or CIDRs
    identity_header: str | None = None  # e.g. Tailscale-User-Login, Remote-User
    proxy_secret_file: Path | None = None

    @model_validator(mode="after")
    def _proxy_auth_is_complete(self) -> AuthConfig:
        if self.identity_header and not self.trusted_proxies:
            raise ValueError("identity_header needs trusted_proxies (the proxy's address)")
        return self


class ProbeConfig(_Section):
    name: str = Field(min_length=1, max_length=100)
    url: HttpUrl
    severity: Severity = Severity.MAJOR
    expect_status: int | None = None  # None = any status below 400


class ProbesDetector(_Section):
    enabled: bool = True
    interval_s: float = Field(default=60, ge=1)
    failures_to_open: int = Field(default=2, ge=1)
    timeout_s: float = Field(default=10, gt=0)


class DnsDetector(_Section):
    enabled: bool = True
    # Empty by default: an offline-by-design host must not alert forever on a made-up name.
    names: list[str] = Field(default_factory=list)
    public_resolvers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])
    interval_s: float = Field(default=60, ge=1)
    failures_to_open: int = Field(default=2, ge=1)


class SystemdDetector(_Section):
    """Failed-unit scan, recovery and crash-loop detection, all over D-Bus."""

    enabled: bool = True
    interval_s: float = Field(default=30, ge=1)
    restarts_to_open: int = Field(default=3, ge=2)
    restart_window_s: int = 600
    # Without a restart counter (old systemd), a unit must sit in auto-restart this many
    # polls in a row to count as a crash loop.
    auto_restart_polls: int = Field(default=3, ge=2)
    # Units (fnmatch patterns) that are known to be broken and must never be reported,
    # neither by the scan nor by the OnFailure hook.
    ignore_units: list[str] = Field(default_factory=list)


class DetectorsConfig(_Section):
    probes: ProbesDetector = Field(default_factory=ProbesDetector)
    dns: DnsDetector = Field(default_factory=DnsDetector)
    systemd: SystemdDetector = Field(default_factory=SystemdDetector)


class NotifierConfig(_Section):
    type: Literal["ntfy", "webhook"]
    url: HttpUrl
    min_severity: Severity = Severity.MINOR
    base_url: str | None = None  # dashboard base URL for deep links
    token: str | None = (
        None  # ntfy access token (Authorization: Bearer ...), for locked-down servers
    )


class AppConfig(_Section):
    name: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    token: Token
    max_severity: Severity = Severity.MAJOR  # events are clamped to this
    rate_limit_per_min: int = Field(default=60, ge=1)
    expire_after_s: int | None = 3600  # push-style: auto-recover after this much silence


class NotifyRules(_Section):
    reopen_window_s: int = 30 * 60
    # The 2nd reopen within the window counts as flapping: one notice, then silence.
    flap_threshold: int = 2
    flap_window_s: int = 3600
    cause_window_s: int = 5 * 60
    # A recovery push waits this long, so a service that bounces back and forth in
    # minutes never leaves the user's last push saying "Recovered" while it is down.
    # It doubles with every recent reopen (capped at reopen_window_s).
    recovery_holddown_s: int = 120
    # Keep retrying a notification (backoff capped at 15 min) for this long, then give up
    # and report it in /api/health.
    delivery_ttl_s: int = 24 * 3600


class ModelConfig(_Section):
    """One model endpoint. `openai` covers any OpenAI-compatible server (Ollama, llama.cpp,
    vLLM, LM Studio) and hosted ones; `anthropic` is the Anthropic Messages API."""

    provider: Literal["openai", "anthropic"] = "openai"
    # openai: the server's /v1 base (default: Ollama on loopback). anthropic: leave unset.
    url: HttpUrl | None = None
    # Defaults: qwen4 (openai), claude-opus-5-5 (anthropic).
    model: str | None = Field(default=None, min_length=1, max_length=200)
    api_key_file: Path | None = None  # read at call time; never stored in the config itself
    timeout_s: float = Field(default=120, gt=0)  # a busy local server may queue the request
    max_tokens: int = Field(default=1500, ge=100)

    @model_validator(mode="after")
    def _provider_defaults(self) -> ModelConfig:
        if self.provider == "openai":
            self.url = self.url or HttpUrl("http://127.0.0.1:11434/v1")
            self.model = self.model or "qwen4"
        else:
            self.model = self.model or "claude-opus-5-5"
        return self


class EscalationConfig(ModelConfig):
    """Tier 2: off unless configured. Runs on low confidence, critical severity, a repeat of
    the same fingerprint within 24 h, or on request."""

    min_confidence: float = Field(default=0.6, ge=0, le=1)
    daily_budget: int = Field(default=20, ge=0)  # runs per UTC day


class ModelsConfig(_Section):
    default: ModelConfig | None = None
    escalation: EscalationConfig | None = None


class DiagnosisConfig(_Section):
    # Hold the "opened" push this long for the diagnosis, then send it plain.
    notify_wait_s: float = Field(default=90, ge=0)


class RedactConfig(_Section):
    # Every value in these files (KEY=value env files, or whole secret files) is replaced by
    # «redacted:name» before any prompt, and in the evidence the dashboard shows.
    files: list[Path] = Field(default_factory=list)


class RetentionConfig(_Section):
    probe_days: int = 7
    probe_hourly_days: int = 90
    incident_days: int = 365


class Config(_Section):
    server: ServerConfig = Field(default_factory=ServerConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    probes: list[ProbeConfig] = Field(default_factory=list)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    notify: list[NotifierConfig] = Field(default_factory=list)
    notify_rules: NotifyRules = Field(default_factory=NotifyRules)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    apps: list[AppConfig] = Field(default_factory=list)
    models: ModelsConfig = Field(default_factory=ModelsConfig)
    diagnosis: DiagnosisConfig = Field(default_factory=DiagnosisConfig)
    redact: RedactConfig = Field(default_factory=RedactConfig)
    site_notes: Path | None = None  # free text about this host, given to the model

    @field_validator("probes")
    @classmethod
    def _unique_probe_names(cls, probes: list[ProbeConfig]) -> list[ProbeConfig]:
        seen: set[str] = set()
        for probe in probes:
            if probe.name in seen:
                raise ValueError(f"duplicate probe name {probe.name!r}")
            seen.add(probe.name)
        return probes

    @field_validator("apps")
    @classmethod
    def _unique_app_names(cls, apps: list[AppConfig]) -> list[AppConfig]:
        names = [a.name for a in apps]
        if len(set(names)) != len(names):
            raise ValueError("duplicate app name")
        return apps

    @model_validator(mode="after")
    def _unique_tokens(self) -> Config:
        tokens = [a.token for a in self.apps]
        if len(set(tokens)) != len(tokens):
            raise ValueError("two apps share a token")
        return self


def unknown_keys(model: type[BaseModel], data: Any, prefix: str = "") -> list[str]:
    """Dotted paths in `data` that `model` does not know. Used to warn about typos."""
    if not isinstance(data, dict):
        return []
    found: list[str] = []
    for key, value in data.items():
        path = f"{prefix}{key}"
        field = model.model_fields.get(key)
        if field is None:
            if not (prefix == "" and key in RESERVED_KEYS):
                found.append(path)
            continue
        found += _nested_unknown(field.annotation, value, path)
    return found


def _nested_unknown(annotation: Any, value: Any, path: str) -> list[str]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return unknown_keys(annotation, value, f"{path}.")
    args = getattr(annotation, "__args__", ())
    if isinstance(value, list):
        out: list[str] = []
        for i, item in enumerate(value):
            for arg in args:
                if isinstance(arg, type) and issubclass(arg, BaseModel):
                    out += unknown_keys(arg, item, f"{path}[{i}].")
        return out
    return []


class ConfigError(Exception):
    """Invalid configuration, with a message that is safe to print (no input values)."""


def parse_config(data: Any) -> Config:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError("config must be a YAML mapping")
    for path in unknown_keys(Config, data):
        log.warning("config: unknown key %r ignored", path)
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        lines = [
            f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}"
            for err in exc.errors(include_input=False, include_url=False)
        ]
        raise ConfigError("invalid config:\n  " + "\n  ".join(lines)) from None


def load_server_address(path: Path) -> ServerAddress:
    """Read `server.listen` and `server.port` only, ignoring the rest of the file.

    The OnFailure hook must keep working when an unrelated part of the config is invalid
    (a short app token, say): monaitoring itself reports that at startup.
    """
    try:
        data = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {type(exc).__name__}") from None
    server = data.get("server") if isinstance(data, dict) else None
    try:
        return ServerAddress.model_validate(server if isinstance(server, dict) else {})
    except ValidationError as exc:
        fields = ", ".join(f"server.{err['loc'][0]}" for err in exc.errors() if err["loc"])
        raise ConfigError(f"invalid {fields or 'server'} in {path}") from None


def load_config(path: Path | None) -> Config:
    if path is None:
        return Config()
    try:
        data = yaml.safe_load(path.read_text())
        mode = path.stat().st_mode
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {type(exc).__name__}") from None
    if isinstance(data, dict) and (data.get("apps") or data.get("notify")) and mode & 0o007:
        log.warning(
            "config %s is readable by other users but holds secrets (app tokens, notifier "
            "URLs); run: chmod 0640 and give the service's group read access",
            path,
        )
    return parse_config(data)
