"""Route discovery: probe targets from a reverse proxy's configuration (Caddy, Traefik).

Each route with a host name and an upstream becomes one HTTP probe against the upstream
itself (`http://127.0.0.1:8096/`), named after the host's first label (`jellyfin`). Probing
the upstream directly keeps DNS and TLS out of the question "is the app up"; DNS and the
certificates have their own detectors.

Each route also keeps its public URL (`https://jellyfin.example.com/`): the scheme the proxy
serves it on, the host and the route's path prefix. It is never probed; the dashboard shows
it as a link on the services of that upstream.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import logging
import re
import socket
from collections.abc import Callable
from typing import Any, Literal, NamedTuple
from urllib.parse import urlsplit

import httpx
from pydantic import HttpUrl, ValidationError

from .config import ProbeConfig, ProxyDiscovery, ServerConfig, dashboard_url, is_loopback
from .fetch import fetch
from .hosts import HostNames
from .models import ServiceLink, Severity, clean_link

log = logging.getLogger(__name__)

# A Traefik rule that is about nothing but the host: Host(`a`), or several of them with ||.
_ONE_HOST = r"Host\(\s*`[^`]+`(?:\s*,\s*`[^`]+`)*\s*\)"
_ONLY_HOSTS = re.compile(rf"\s*{_ONE_HOST}(?:\s*\|\|\s*{_ONE_HOST})*\s*")
# Middlewares and handlers that leave the address of a request as it is, and let it through
# from anywhere. All others, and all that are not known, may lead a link somewhere else.
_PLAIN_MIDDLEWARES = frozenset(
    {"basicauth", "digestauth", "forwardauth", "headers", "compress", "ratelimit"}
)
_PLAIN_HANDLERS = frozenset(
    {"authentication", "encode", "headers", "request_body", "tracing", "vars"}
)
_HOST_RULE = re.compile(r"\bHost\(([^)]*)\)")
_PATH_RULE = re.compile(r"\bPathPrefix\(\s*`([^`]+)`")
_BACKTICKED = re.compile(r"`([^`]+)`")
MAX_LINKS = 10  # per upstream
# A proxy's whole configuration as JSON: far more than hundreds of routes need.
MAX_CONFIG_BYTES = 16 * 1024 * 1024


class Route(NamedTuple):
    host: str
    upstream: str  # Caddy dial address or Traefik server URL
    url: str | None = None  # the public URL, as the proxy serves it


def _name(host: str) -> str:
    return host.split(".", 1)[0]


def _public_url(scheme: str, host: str, port: int | None, path: str) -> str:
    default = 443 if scheme == "https" else 80
    shown = f":{port}" if port is not None and port != default else ""
    return f"{scheme}://{host}{shown}{path}"


def _listen_ports(listen: Any) -> list[int]:
    """Ports from listen addresses (":443", "0.0.0.0:80", "tcp/[::]:8443-8444")."""
    out: list[int] = []
    for addr in listen if isinstance(listen, list) else []:
        text = str(addr)
        if text.startswith("unix"):
            continue
        if "/" in text:
            text = text.split("/", 1)[1]  # network prefix, e.g. tcp/
        port = text.rsplit(":", 1)[-1].split("-", 1)[0] if ":" in text else ""
        if port.isdigit():
            out.append(int(port))
    return out


def _path_prefix(paths: Any) -> str:
    """A plain prefix from a Caddy path matcher ("/jellyfin/*" -> "/jellyfin/"), else "/"."""
    for raw in paths if isinstance(paths, list) else []:
        path = str(raw)
        base = path[:-1] if path.endswith("*") else path
        if base.startswith("/") and not any(c in base for c in "*?[%"):
            return base
    return "/"


class _CaddyServer:
    """How one Caddy server serves its hosts: https, unless it has no TLS policy of its own
    and listens only on the HTTP port or has automatic HTTPS off (or skipped for the host)."""

    def __init__(self, server: dict[str, Any], http_port: int, https_port: int) -> None:
        self.ports = _listen_ports(server.get("listen"))
        self.tls = bool(server.get("tls_connection_policies"))
        auto = server.get("automatic_https")
        auto = auto if isinstance(auto, dict) else {}
        self.auto_off = auto.get("disable") is True
        skip = auto.get("skip")
        self.skip = [str(h) for h in skip] if isinstance(skip, list) else []
        self.http_port = http_port
        self.https_port = https_port

    def url(self, host: str, path: str) -> str:
        plain = (
            self.auto_off
            or any(fnmatch.fnmatchcase(host, p) for p in self.skip)
            or bool(self.ports and all(p == self.http_port for p in self.ports))
        )
        https = self.tls or not plain
        want = self.https_port if https else self.http_port
        port = want if not self.ports or want in self.ports else self.ports[0]
        return _public_url("https" if https else "http", host, port, path)


def _walk_caddy(
    routes: Any, hosts: list[str], path: str, server: _CaddyServer, out: list[Route]
) -> None:
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict):
            continue
        route_hosts = list(hosts)
        route_path = path
        for match in route.get("match") or []:
            if not isinstance(match, dict):
                continue
            if match.get("host"):
                route_hosts = [str(h) for h in match["host"]]
            if match.get("path"):
                route_path = _path_prefix(match["path"])
        for handler in route.get("handle") or []:
            if not isinstance(handler, dict):
                continue
            if handler.get("handler") == "subroute":
                _walk_caddy(handler.get("routes"), route_hosts, route_path, server, out)
            elif handler.get("handler") == "reverse_proxy":
                upstreams = handler.get("upstreams") or []
                dial = next(
                    (str(u["dial"]) for u in upstreams if isinstance(u, dict) and u.get("dial")),
                    None,
                )
                if dial is None:
                    continue
                for host in route_hosts:
                    out.append(Route(host, dial, server.url(host, route_path)))


def caddy_routes(config: Any) -> list[Route]:
    """Routes (host, upstream dial address, public URL) from Caddy's /config/ JSON."""
    out: list[Route] = []
    http = ((config or {}).get("apps") or {}).get("http") or {}
    http_port = http.get("http_port")
    https_port = http.get("https_port")
    servers = http.get("servers") or {}
    for server in servers.values() if isinstance(servers, dict) else []:
        if isinstance(server, dict):
            info = _CaddyServer(
                server,
                http_port if isinstance(http_port, int) else 80,
                https_port if isinstance(https_port, int) else 443,
            )
            _walk_caddy(server.get("routes"), [], "/", info, out)
    return out


def traefik_entrypoints(entrypoints: Any) -> dict[str, tuple[bool, int | None]]:
    """Entry point name -> (serves TLS, port), from Traefik's /api/entrypoints."""
    out: dict[str, tuple[bool, int | None]] = {}
    for ep in entrypoints if isinstance(entrypoints, list) else []:
        if not isinstance(ep, dict) or not ep.get("name"):
            continue
        # The address may carry a protocol suffix: ":443/tcp".
        ports = _listen_ports([str(ep.get("address", "")).split("/", 1)[0]])
        port = ports[0] if ports else None
        http = ep.get("http")
        tls = (isinstance(http, dict) and http.get("tls") is not None) or port == 443
        out[str(ep["name"])] = (tls, port)
    return out


def _traefik_scheme(
    router: dict[str, Any], entrypoints: dict[str, tuple[bool, int | None]]
) -> tuple[str, int | None]:
    """https when the router has `tls` or one of its entry points serves TLS, else http."""
    names = [str(e) for e in router.get("entryPoints") or []]
    known = [entrypoints[n] for n in names if n in entrypoints]
    router_tls = router.get("tls") is not None
    for tls, port in known:
        if tls:
            return "https", port
    if router_tls:
        return "https", next((p for _, p in known if p not in (None, 80)), None)
    if not known and any(n in {"websecure", "https"} for n in names):
        return "https", None  # entry points unknown: go by the conventional name
    return "http", known[0][1] if known else None


def traefik_routes(routers: Any, services: Any, entrypoints: Any = None) -> list[Route]:
    """Routes from Traefik's /api/http/routers, /api/http/services and /api/entrypoints."""
    by_name: dict[str, str] = {}
    for svc in services if isinstance(services, list) else []:
        if not isinstance(svc, dict):
            continue
        servers = ((svc.get("loadBalancer") or {}).get("servers")) or []
        url = next((s.get("url") for s in servers if isinstance(s, dict) and s.get("url")), None)
        if url:
            by_name[str(svc.get("name"))] = str(url)
    eps = traefik_entrypoints(entrypoints)
    out: list[Route] = []
    for router in routers if isinstance(routers, list) else []:
        if not isinstance(router, dict):
            continue
        service = str(router.get("service", ""))
        provider = str(router.get("provider", ""))
        url = by_name.get(service) or by_name.get(f"{service}@{provider}")
        if not url:
            continue
        rule = str(router.get("rule", ""))
        prefix = _PATH_RULE.search(rule)
        path = prefix.group(1) if prefix and prefix.group(1).startswith("/") else "/"
        scheme, port = _traefik_scheme(router, eps)
        for group in _HOST_RULE.findall(rule):
            for host in _BACKTICKED.findall(group):
                out.append(Route(host, url, _public_url(scheme, host, port, path)))
    return out


def _caddy_match(route: dict[str, Any], host: str) -> tuple[bool | None, bool]:
    """Whether a route takes `GET /` for `host` (None: cannot tell), and whether it does so
    for no other reason than the host."""
    sets = route.get("match") or []
    if not sets:
        return True, True
    takes: bool | None = False
    for match in sets:
        if not isinstance(match, dict):
            takes = None
            continue
        names = match.get("host")
        if names and not any(fnmatch.fnmatchcase(host, str(n).lower()) for n in names):
            continue
        paths = match.get("path")
        if paths and not any(fnmatch.fnmatchcase("/", str(p)) for p in paths):
            continue
        if set(match) <= {"host"}:
            return True, True
        takes = True if set(match) <= {"host", "path"} else takes or None
    return takes, False


def _forward_auth(handler: dict[str, Any]) -> bool:
    """Caddy's `forward_auth`: asks another server, then goes on with the request."""
    return (
        handler.get("handler") == "reverse_proxy"
        and bool(handler.get("handle_response"))
        and bool(handler.get("rewrite"))
    )


def _changes_nothing(handlers: Any) -> bool:
    return all(
        isinstance(h, dict) and (h.get("handler") in _PLAIN_HANDLERS or _forward_auth(h))
        for h in handlers or []
    )


def _caddy_front(routes: Any, host: str) -> str | None:
    """The upstream that gets `GET /` for `host` from these routes, when nothing but the
    host decides that. "" when something else happens or it cannot be told, None when the
    routes do nothing with it."""
    groups: set[str] = set()  # of one group only the first route that matches runs
    for route in routes if isinstance(routes, list) else []:
        if not isinstance(route, dict) or route.get("group") in groups:
            continue
        takes, plain = _caddy_match(route, host)
        if takes is False:
            continue
        handlers = route.get("handle") or []
        if not plain:
            if _changes_nothing(handlers):
                continue
            return ""
        if route.get("group"):
            groups.add(route["group"])
        for handler in handlers:
            if _changes_nothing([handler]):
                continue
            kind = handler.get("handler") if isinstance(handler, dict) else None
            if kind == "subroute":
                found = _caddy_front(handler.get("routes"), host)
                if found is not None:
                    return found
                continue
            if kind != "reverse_proxy" or handler.get("rewrite"):
                return ""
            dials = {
                str(u["dial"]) if isinstance(u, dict) and u.get("dial") else ""
                for u in handler.get("upstreams") or []
            }
            return dials.pop() if len(dials) == 1 else ""
        if route.get("terminal"):
            return ""
    return None


def caddy_front_routes(config: Any, leads_here: Callable[[str], bool]) -> list[Route]:
    """Of the routes to an upstream that `leads_here`, those where the start page of the host
    gets there with no condition but the host."""
    out: list[Route] = []
    http = ((config or {}).get("apps") or {}).get("http") or {}
    servers = http.get("servers") or {}
    for name, server in servers.items() if isinstance(servers, dict) else []:
        if not isinstance(server, dict):
            continue
        one = {"apps": {"http": {**http, "servers": {name: server}}}}
        here = [r for r in caddy_routes(one) if leads_here(r.upstream)]
        # Each name is followed through all routes: not for a proxy with very many of them
        # to this port, where there is no single address to find.
        if len({r.host for r in here}) > MAX_LINKS:
            continue
        out += [r for r in here if _caddy_front(server.get("routes"), r.host.lower()) == r.upstream]
    return out


def traefik_front_routes(
    routers: Any, services: Any, entrypoints: Any, middlewares: Any
) -> list[Route]:
    """`traefik_routes` of the routers whose rule is about nothing but the host, and whose
    middlewares all leave the address as it is."""
    kinds = {
        str(m.get("name")): str(m.get("type", "")).lower()
        for m in (middlewares if isinstance(middlewares, list) else [])
        if isinstance(m, dict)
    }

    def plain(router: Any) -> bool:
        if not isinstance(router, dict) or router.get("status") == "disabled":
            return False
        provider = router.get("provider", "")
        return bool(_ONLY_HOSTS.fullmatch(str(router.get("rule", "")))) and all(
            (kinds.get(str(m)) or kinds.get(f"{m}@{provider}")) in _PLAIN_MIDDLEWARES
            for m in router.get("middlewares") or []
        )

    shown = [r for r in (routers if isinstance(routers, list) else []) if plain(r)]
    return traefik_routes(shown, services, entrypoints)


def _ignored(host: str, cfg: ProxyDiscovery) -> bool:
    return "*" in host or any(fnmatch.fnmatchcase(host, p) for p in cfg.ignore)


def to_probes(
    pairs: list[Route] | list[tuple[str, str]], cfg: ProxyDiscovery, taken: set[str]
) -> list[ProbeConfig]:
    out: list[ProbeConfig] = []
    names = set(taken)
    hosts: set[str] = set()
    for pair in pairs:
        host, upstream = pair[0], pair[1]
        if host in hosts or _ignored(host, cfg):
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
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        port = parts.port
    except ValueError:
        return url
    return f"{parts.hostname}:{port or (443 if parts.scheme == 'https' else 80)}"


def _public_hosts(pairs: list[Route], cfg: ProxyDiscovery) -> list[str]:
    return [r.host for r in pairs if not _ignored(r.host, cfg)]


def route_links(
    routes: list[Route], cfg: ProxyDiscovery, source: Literal["caddy", "traefik"]
) -> dict[str, list[ServiceLink]]:
    """Public URLs per upstream (host:port); every probe of that upstream shows them. The same
    host and path on both http and https (a redirect router) is listed once, as https."""
    out: dict[str, list[ServiceLink]] = {}
    for route in routes:
        url = clean_link(route.url) if route.url else None
        if url is None or _ignored(route.host, cfg):
            continue
        links = out.setdefault(_netloc(route.upstream), [])
        rest = url.split("://", 1)[1]
        twins = [lk for lk in links if lk.url.split("://", 1)[1] == rest]
        if twins:
            if not url.startswith("https://") or any(lk.url == url for lk in twins):
                continue
            links[:] = [lk for lk in links if lk not in twins]
        if len(links) < MAX_LINKS:
            links.append(ServiceLink(url=url, source=source))
    return out


def _leads_here(upstream: str, port: int, mine: set[str], local_proxy: bool) -> bool:
    """Whether this upstream is `port` of this computer. A loopback address in the config of
    a proxy that runs elsewhere means that other computer."""
    try:
        parts = urlsplit(upstream if "://" in upstream else f"http://{upstream}")
        if parts.scheme != "http" or parts.port != port:
            return False
    except ValueError:
        return False
    host = parts.hostname or ""
    if host in ("", "0.0.0.0", "::") or is_loopback(host):
        return local_proxy
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass  # a name
    return host in mine


class Discovery:
    def __init__(self, cfg: Any, client: httpx.AsyncClient) -> None:
        self.cfg = cfg  # DiscoveryConfig
        self.client = client
        self.probes: list[ProbeConfig] = []
        self.hosts: list[str] = []  # public host names, for the TLS expiry check
        self.host_severity: dict[str, Severity] = {}  # of each, from its proxy's settings
        self.links: dict[str, list[ServiceLink]] = {}  # upstream host:port -> public URLs
        self.errors: dict[str, str] = {}
        self.looked = False  # the proxies were read, or tried, at least once
        # (probe name, upstream host:port) of the routes that `ignore` left out
        self._ignored: set[tuple[str, str]] = set()
        # Of each proxy that could be read, as it was the last time: Caddy's config, and the
        # routes of Traefik that can give the address of the dashboard.
        self._caddy: Any = None
        self._traefik: list[Route] = []
        self.found_in: dict[str, str] = {}  # an address of `dashboard_urls` -> "caddy", ...
        # `dashboard_urls` is asked at every send, and a proxy can have very many routes.
        self._found: tuple[tuple[int, frozenset[str], frozenset[str]], list[str]] | None = None

    def dashboard_urls(self, port: int, mine: set[str], reaches: set[str]) -> list[str]:
        """The public addresses whose route leads to `port` of this computer. `mine` are its
        addresses and names, `reaches` those of them that monaitoring listens on (a loopback
        address always does)."""
        key = (port, frozenset(mine), frozenset(reaches))
        if self._found is not None and self._found[0] == key:
            return self._found[1]
        found: dict[str, str] = {}
        for source, cfg, api_url in (
            ("traefik", self.cfg.traefik, self.cfg.traefik.api_url),
            ("caddy", self.cfg.caddy, self.cfg.caddy.admin_url),
        ):
            api = urlsplit(str(api_url)).hostname or ""
            local = is_loopback(api) or api in mine

            def leads_here(upstream: str, local: bool = local) -> bool:
                return _leads_here(upstream, port, reaches, local)

            if source == "caddy":
                routes = caddy_front_routes(self._caddy, leads_here)
            else:
                routes = [r for r in self._traefik if leads_here(r.upstream)]
            # One key for all of them, so that http and https of one name are one address.
            here = [r._replace(upstream="here:1") for r in routes if not _ignored(r.host, cfg)]
            for link in route_links(here, ProxyDiscovery(), "caddy").get("here:1", []):
                parts = urlsplit(link.url)
                if parts.path not in ("", "/") or is_loopback(parts.hostname or ""):
                    continue
                try:
                    found[dashboard_url(link.url)] = source
                except ValueError:
                    continue  # a placeholder in place of a name, say
        self.found_in = found
        self._found = (key, sorted(found))
        return self._found[1]

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.caddy.enabled or self.cfg.traefik.enabled)

    async def _json(self, url: str) -> Any:
        resp = await fetch(self.client, "GET", url, deadline_s=10, max_bytes=MAX_CONFIG_BYTES)
        resp.raise_for_status()
        return resp.json()

    def ignores_host(self, host: str) -> bool:
        """Whether `ignore` of a proxy that is read matches this host name."""
        return any(
            proxy.enabled and _ignored(host, proxy) for proxy in (self.cfg.caddy, self.cfg.traefik)
        )

    def ignores(self, name: str, url: str) -> bool:
        """Whether the probe `name` of `url` is one that `ignore` leaves out."""
        return (name, _netloc(url)) in self._ignored

    def links_for(self, probe_url: str) -> list[ServiceLink]:
        """Public URLs of the routes whose upstream this probe checks."""
        return list(self.links.get(_netloc(probe_url), []))

    async def _optional(self, url: str) -> Any:
        """What helps but is not needed: entry points (which serve TLS; without them the
        router alone is asked) and middlewares (without them a router that has one gives no
        address for the dashboard). A failure here does not fail the discovery."""
        try:
            return await self._json(url)
        except (httpx.HTTPError, ValueError) as exc:
            log.debug("traefik %s unavailable: %s", url.rpartition("/")[2], type(exc).__name__)
            return None

    async def refresh(self, configured: list[ProbeConfig]) -> list[ProbeConfig]:
        """Re-read the proxies. On failure the previous result is kept, not dropped."""
        taken = {p.name for p in configured}
        # An upstream that a configured probe already checks (any path) is not added again.
        # A tcp:// or ping:// check says less than the check of the page, which is still added.
        netlocs = {_netloc(str(p.url)) for p in configured if p.url.scheme in ("http", "https")}
        found: list[ProbeConfig] = []
        hosts: list[str] = []
        severities: dict[str, Severity] = {}
        links: dict[str, list[ServiceLink]] = {}
        ignored: set[tuple[str, str]] = set()
        ok = True

        def add_ignored(pairs: list[Route], cfg: ProxyDiscovery) -> None:
            for route in pairs:
                if _ignored(route.host, cfg):
                    netloc = _netloc(route.upstream)
                    ignored.update({(route.host, netloc), (_name(route.host), netloc)})

        def add_hosts(pairs: list[Route], cfg: ProxyDiscovery) -> None:
            for host in _public_hosts(pairs, cfg):
                hosts.append(host)
                if host not in severities or cfg.severity.rank > severities[host].rank:
                    severities[host] = cfg.severity

        def add_links(more: dict[str, list[ServiceLink]]) -> None:
            for key, urls in more.items():
                have = links.setdefault(key, [])
                seen = {h.url for h in have}
                have += [u for u in urls if u.url not in seen]
                del have[MAX_LINKS:]

        if self.cfg.caddy.enabled:
            try:
                base = str(self.cfg.caddy.admin_url).rstrip("/")
                config = await self._json(f"{base}/config/")
                pairs = caddy_routes(config)
                self._caddy, self._found = config, None
                found += to_probes(pairs, self.cfg.caddy, taken)
                add_hosts(pairs, self.cfg.caddy)
                add_links(route_links(pairs, self.cfg.caddy, "caddy"))
                add_ignored(pairs, self.cfg.caddy)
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
                entrypoints = await self._optional(f"{base}/api/entrypoints")
                pairs = traefik_routes(routers, services, entrypoints)
                middlewares = await self._optional(f"{base}/api/http/middlewares")
                self._traefik = traefik_front_routes(routers, services, entrypoints, middlewares)
                self._found = None
                found += to_probes(pairs, self.cfg.traefik, taken | {p.name for p in found})
                add_hosts(pairs, self.cfg.traefik)
                add_links(route_links(pairs, self.cfg.traefik, "traefik"))
                add_ignored(pairs, self.cfg.traefik)
                self.errors.pop("traefik", None)
            except (httpx.HTTPError, ValueError) as exc:
                ok = False
                self.errors["traefik"] = type(exc).__name__
                log.warning("traefik discovery failed: %s", type(exc).__name__)
        found = [p for p in found if _netloc(str(p.url)) not in netlocs]
        if ok or found:
            self.probes = found
            self.hosts = sorted(set(hosts))
            self.host_severity = severities
            self.links = links
            self._ignored = ignored
        self.looked = True
        return self.probes


# Where the address in messages comes from: the config, or the settings of a proxy.
AddressSource = Literal["config", "caddy", "traefik"]


def dashboard_address(
    server: ServerConfig, discovery: Discovery, addresses: Callable[[], list[str]]
) -> tuple[str | None, AddressSource | None]:
    """The address for the links in messages, and where it comes from. Without
    `server.public_url` only a certain guess counts: one address of the reverse proxy leads
    here, and the dashboard answers to its name. A dead link is worse than none."""
    if server.public_url:
        return server.public_url, "config"
    mine = {socket.gethostname().lower(), *addresses()}
    if is_loopback(server.listen):
        reaches = set()
    elif server.listen in ("", "0.0.0.0", "::"):
        reaches = mine
    else:
        reaches = {server.listen.lower()}
    found = discovery.dashboard_urls(server.port, mine, reaches)
    if len(found) == 1:
        names = HostNames(server)
        if names.any_name or names.answers(urlsplit(found[0]).netloc)[0]:
            proxy = discovery.found_in[found[0]]
            return found[0], "traefik" if proxy == "traefik" else "caddy"
    return None, None
