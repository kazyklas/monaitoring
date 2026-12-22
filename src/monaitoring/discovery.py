"""Route discovery: probe targets from a reverse proxy's configuration (Caddy, Traefik).

Each route with a host name and an upstream becomes one HTTP probe against the upstream
itself (`http://127.0.0.1:8096/`), named after the host's first label (`jellyfin`). Probing
the upstream directly keeps DNS and TLS out of the question "is the app up"; DNS and the
certificates have their own detectors.
"""

from __future__ import annotations

import fnmatch
import logging
import re
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import HttpUrl, ValidationError

from .config import ProbeConfig, ProxyDiscovery

log = logging.getLogger(__name__)

_HOST_RULE = re.compile(r"Host\(\s*`([^`]+)`(?:\s*,\s*`[^`]+`)*\s*\)")


def _name(host: str) -> str:
    return host.split(".", 1)[0]


def _walk_caddy(routes: Any, hosts: list[str], out: list[tuple[str, str]]) -> None:
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict):
            continue
        route_hosts = list(hosts)
        for match in route.get("match") or []:
            if isinstance(match, dict) and match.get("host"):
                route_hosts = [str(h) for h in match["host"]]
        for handler in route.get("handle") or []:
            if not isinstance(handler, dict):
                continue
            if handler.get("handler") == "subroute":
                _walk_caddy(handler.get("routes"), route_hosts, out)
            elif handler.get("handler") == "reverse_proxy":
                upstreams = handler.get("upstreams") or []
                dial = next(
                    (str(u["dial"]) for u in upstreams if isinstance(u, dict) and u.get("dial")),
                    None,
                )
                if dial is None:
                    continue
                for host in route_hosts:
                    out.append((host, dial))


def caddy_routes(config: Any) -> list[tuple[str, str]]:
    """(host, upstream dial address) pairs from Caddy's /config/ JSON."""
    out: list[tuple[str, str]] = []
    servers = (((config or {}).get("apps") or {}).get("http") or {}).get("servers") or {}
    for server in servers.values() if isinstance(servers, dict) else []:
        if isinstance(server, dict):
            _walk_caddy(server.get("routes"), [], out)
    return out


def traefik_routes(routers: Any, services: Any) -> list[tuple[str, str]]:
    """(host, upstream URL) pairs from Traefik's /api/http/routers and /api/http/services."""
    by_name: dict[str, str] = {}
    for svc in services if isinstance(services, list) else []:
        if not isinstance(svc, dict):
            continue
        servers = ((svc.get("loadBalancer") or {}).get("servers")) or []
        url = next((s.get("url") for s in servers if isinstance(s, dict) and s.get("url")), None)
        if url:
            by_name[str(svc.get("name"))] = str(url)
    out: list[tuple[str, str]] = []
    for router in routers if isinstance(routers, list) else []:
        if not isinstance(router, dict):
            continue
        service = str(router.get("service", ""))
        provider = str(router.get("provider", ""))
        url = by_name.get(service) or by_name.get(f"{service}@{provider}")
        if not url:
            continue
        for host in _HOST_RULE.findall(str(router.get("rule", ""))):
            out.append((host, url))
    return out


def to_probes(
    pairs: list[tuple[str, str]], cfg: ProxyDiscovery, taken: set[str]
) -> list[ProbeConfig]:
    out: list[ProbeConfig] = []
    names = set(taken)
    hosts: set[str] = set()
    for host, upstream in pairs:
        if "*" in host or host in hosts or any(fnmatch.fnmatchcase(host, p) for p in cfg.ignore):
            continue
        hosts.add(host)
        path = cfg.paths.get(host) or cfg.paths.get(_name(host)) or cfg.path
        base = upstream if "://" in upstream else f"http://{upstream}"
        name = _name(host)
        if name in names:
            name = host
        if name in names:
            continue
        try:
            # Any answer below 500 means the app is up: many answer / with 401 or 404.
            probe = ProbeConfig(
                name=name[:100],
                url=HttpUrl(base.rstrip("/") + path),
                severity=cfg.severity,
                max_ok_status=499,
            )
        except ValidationError:
            continue
        names.add(name)
        out.append(probe)
    return out


def _netloc(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.hostname}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


def _public_hosts(pairs: list[tuple[str, str]], cfg: ProxyDiscovery) -> list[str]:
    return [
        h
        for h, _ in pairs
        if "*" not in h and not any(fnmatch.fnmatchcase(h, p) for p in cfg.ignore)
    ]


class Discovery:
    def __init__(self, cfg: Any, client: httpx.AsyncClient) -> None:
        self.cfg = cfg  # DiscoveryConfig
        self.client = client
        self.probes: list[ProbeConfig] = []
        self.hosts: list[str] = []  # public host names, for the TLS expiry check
        self.errors: dict[str, str] = {}

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.caddy.enabled or self.cfg.traefik.enabled)

    async def _json(self, url: str) -> Any:
        resp = await self.client.get(url, timeout=10)
        resp.raise_for_status()
        return resp.json()

    async def refresh(self, configured: list[ProbeConfig]) -> list[ProbeConfig]:
        """Re-read the proxies. On failure the previous result is kept, not dropped."""
        taken = {p.name for p in configured}
        # An upstream that a configured probe already checks (any path) is not added again.
        netlocs = {_netloc(str(p.url)) for p in configured}
        found: list[ProbeConfig] = []
        hosts: list[str] = []
        ok = True
        if self.cfg.caddy.enabled:
            try:
                base = str(self.cfg.caddy.admin_url).rstrip("/")
                pairs = caddy_routes(await self._json(f"{base}/config/"))
                found += to_probes(pairs, self.cfg.caddy, taken)
                hosts += _public_hosts(pairs, self.cfg.caddy)
                self.errors.pop("caddy", None)
            except (httpx.HTTPError, ValueError) as exc:
                ok = False
                self.errors["caddy"] = type(exc).__name__
                log.warning("caddy discovery failed: %s", type(exc).__name__)
        if self.cfg.traefik.enabled:
            try:
                base = str(self.cfg.traefik.api_url).rstrip("/")
                routers = await self._json(f"{base}/api/http/routers")
                services = await self._json(f"{base}/api/http/services")
                pairs = traefik_routes(routers, services)
                found += to_probes(pairs, self.cfg.traefik, taken | {p.name for p in found})
                hosts += _public_hosts(pairs, self.cfg.traefik)
                self.errors.pop("traefik", None)
            except (httpx.HTTPError, ValueError) as exc:
                ok = False
                self.errors["traefik"] = type(exc).__name__
                log.warning("traefik discovery failed: %s", type(exc).__name__)
        found = [p for p in found if _netloc(str(p.url)) not in netlocs]
        if ok or found:
            self.probes = found
            self.hosts = sorted(set(hosts))
        return self.probes
