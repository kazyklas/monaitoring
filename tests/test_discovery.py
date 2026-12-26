"""Discovery from Caddy and Traefik: the probes, and the service links (issue #17): public URLs
from the routes and the config, matched to services by name and served on /api/services."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from monaitoring.config import (
    CaddyDiscovery,
    Config,
    ProbeConfig,
    ServerConfig,
    TraefikDiscovery,
)
from monaitoring.dashboard import LinkTable, link_key
from monaitoring.discovery import caddy_routes, route_links, to_probes, traefik_routes
from monaitoring.models import ServiceLink, Signal, SignalStatus, clean_link

from .conftest import live_server


def _proxy(dial: str) -> dict[str, Any]:
    return {"handler": "reverse_proxy", "upstreams": [{"dial": dial}]}


CADDY: dict[str, Any] = {
    "apps": {
        "http": {
            "servers": {
                "srv0": {
                    "listen": [":443"],
                    "routes": [
                        {
                            "match": [{"host": ["jellyfin.example.com", "tv.example.com"]}],
                            "handle": [_proxy("127.0.0.1:8096")],
                        },
                        {
                            "match": [{"host": ["apps.example.com"]}],
                            "handle": [
                                {
                                    "handler": "subroute",
                                    "routes": [
                                        {
                                            "match": [{"path": ["/grafana/*"]}],
                                            "handle": [_proxy("127.0.0.1:3000")],
                                        }
                                    ],
                                }
                            ],
                        },
                    ],
                },
                "srv1": {
                    "listen": [":80"],
                    "routes": [
                        {
                            "match": [{"host": ["printer.lan"]}],
                            "handle": [_proxy("192.168.1.9:631")],
                        }
                    ],
                },
                "srv2": {
                    "listen": [":8443"],
                    "automatic_https": {"skip": ["plain.example.com"]},
                    "routes": [
                        {
                            "match": [{"host": ["nas.example.com", "plain.example.com"]}],
                            "handle": [_proxy("127.0.0.1:5000")],
                        }
                    ],
                },
                "srv3": {
                    "listen": [":9000"],
                    "automatic_https": {"disable": True},
                    "routes": [
                        {"match": [{"host": ["old.lan"]}], "handle": [_proxy("127.0.0.1:7000")]}
                    ],
                },
            }
        }
    }
}


def test_caddy_public_urls_follow_listen_and_automatic_https() -> None:
    urls = {r.host: r.url for r in caddy_routes(CADDY)}
    assert urls == {
        "jellyfin.example.com": "https://jellyfin.example.com/",
        "tv.example.com": "https://tv.example.com/",
        "apps.example.com": "https://apps.example.com/grafana/",
        "printer.lan": "http://printer.lan/",  # listens only on the HTTP port
        "nas.example.com": "https://nas.example.com:8443/",
        "plain.example.com": "http://plain.example.com:8443/",  # automatic_https.skip
        "old.lan": "http://old.lan:9000/",  # automatic_https.disable
    }


def test_caddy_tls_policy_means_https_even_with_auto_https_off() -> None:
    cfg = {
        "apps": {
            "http": {
                "servers": {
                    "s": {
                        "listen": [":443"],
                        "automatic_https": {"disable": True},
                        "tls_connection_policies": [{}],
                        "routes": [{"match": [{"host": ["a.example"]}], "handle": [_proxy("x:1")]}],
                    }
                }
            }
        }
    }
    assert [r.url for r in caddy_routes(cfg)] == ["https://a.example/"]


TRAEFIK_SERVICES = [
    {"name": "jellyfin@docker", "loadBalancer": {"servers": [{"url": "http://172.17.0.5:8096"}]}},
    {"name": "wiki@file", "loadBalancer": {"servers": [{"url": "http://127.0.0.1:3001"}]}},
    {"name": "lan@file", "loadBalancer": {"servers": [{"url": "http://127.0.0.1:4000"}]}},
]
TRAEFIK_ROUTERS = [
    {
        "name": "jellyfin-http@docker",
        "rule": "Host(`jellyfin.example.com`)",
        "entryPoints": ["web"],
        "service": "jellyfin",
        "provider": "docker",
    },
    {
        "name": "jellyfin@docker",
        "rule": "Host(`jellyfin.example.com`) || Host(`tv.example.com`)",
        "entryPoints": ["websecure"],
        "service": "jellyfin",
        "provider": "docker",
    },
    {
        "name": "wiki@file",
        "rule": "Host(`example.org`) && PathPrefix(`/wiki`)",
        "entryPoints": ["web"],
        "tls": {},
        "service": "wiki@file",
    },
    {
        "name": "lan@file",
        "rule": "Host(`lan.home`)",
        "entryPoints": ["alt"],
        "service": "lan@file",
    },
]
ENTRYPOINTS = [
    {"name": "web", "address": ":80"},
    {"name": "websecure", "address": ":443", "http": {"tls": {}}},
    {"name": "alt", "address": ":8081/tcp"},
]


def test_traefik_public_urls_from_tls_and_entry_points() -> None:
    routes = traefik_routes(TRAEFIK_ROUTERS, TRAEFIK_SERVICES, ENTRYPOINTS)
    assert [(r.host, r.url) for r in routes] == [
        ("jellyfin.example.com", "http://jellyfin.example.com/"),
        ("jellyfin.example.com", "https://jellyfin.example.com/"),
        ("tv.example.com", "https://tv.example.com/"),
        ("example.org", "https://example.org/wiki"),  # router tls on a plain entry point
        ("lan.home", "http://lan.home:8081/"),
    ]
    # The redirect router's http twin is folded into the https URL.
    links = route_links(routes, TraefikDiscovery(enabled=True), "traefik")
    assert [lk.url for lk in links["172.17.0.5:8096"]] == [
        "https://jellyfin.example.com/",
        "https://tv.example.com/",
    ]
    assert links["127.0.0.1:3001"] == [
        ServiceLink(url="https://example.org/wiki", source="traefik")
    ]


def test_traefik_without_entry_points_goes_by_router_tls_and_name() -> None:
    routes = traefik_routes(TRAEFIK_ROUTERS, TRAEFIK_SERVICES)
    assert [r.url for r in routes][:3] == [
        "http://jellyfin.example.com/",
        "https://jellyfin.example.com/",
        "https://tv.example.com/",
    ]
    assert routes[-1].url == "http://lan.home/"


def test_ignored_and_wildcard_hosts_get_no_links() -> None:
    routes = caddy_routes(CADDY)
    links = route_links(routes, CaddyDiscovery(enabled=True, ignore=["tv.*"]), "caddy")
    assert [lk.url for lk in links["127.0.0.1:8096"]] == ["https://jellyfin.example.com/"]


def test_clean_link_strips_credentials_and_rejects_other_schemes() -> None:
    assert clean_link("https://user:pw@Jelly.Example:8920/web?x=1#frag") == (
        "https://jelly.example:8920/web?x=1"
    )
    assert clean_link("http://[::1]:8080") == "http://[::1]:8080/"
    for bad in ["javascript:alert(1)", "data:text/html,x", "/relative", "ftp://x", "http://"]:
        assert clean_link(bad) is None


def test_link_matching_is_exact_case_insensitive_and_manual_wins() -> None:
    assert link_key("Jellyfin.service") == link_key("jellyfin") == "jellyfin"
    assert link_key("jellyfin.timer") == "jellyfin.timer"
    found = [ServiceLink(url="https://jellyfin.example.com/", source="caddy")]
    table = LinkTable.build(
        [("jellyfin", found), ("grafana", found)],
        [("grafana", ["https://user:pw@grafana.lan/"]), ("nas.example.com", ["http://nas/"])],
    )
    assert table.get("jellyfin.service", "unit") == found
    assert table.get("jellyfin", "container") == found
    assert table.get("JELLYFIN", "probe") == found
    assert table.get("jellyfin", "journal") == []  # discovered links only for probe/unit/container
    assert table.get("jellyfin-db", "container") == []  # no fuzzy matching
    assert table.get("grafana", "probe") == [
        ServiceLink(url="https://grafana.lan/", source="config")
    ]
    assert table.get("nas.example.com", "dns") == [ServiceLink(url="http://nas/", source="config")]


async def test_services_api_carries_links(tmp_path: Path) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        if r.url.path == "/config/":
            return httpx.Response(200, json=CADDY)
        return httpx.Response(200)

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        probes=[
            # Checks the same upstream as the Caddy route, so it takes that route's links.
            ProbeConfig(name="media", url="http://127.0.0.1:8096/health"),  # type: ignore[arg-type]
            ProbeConfig(
                name="router",
                url="http://192.168.1.1/",  # type: ignore[arg-type]
                link="https://admin:secret@router.lan/",  # type: ignore[arg-type]
            ),
        ],
        discovery={"caddy": {"enabled": True}},  # type: ignore[arg-type]
        links={"nas": ["https://nas.lan/"], "printer": []},  # type: ignore[dict-item]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with live_server(cfg, http_client=client) as live:
        m = live.monitor
        await m.refresh_discovery()
        # A failing container named like a discovered probe shows the probe's links.
        await m.emit(
            Signal(
                source="container",
                subject="old",
                status=SignalStatus.FAILING,
                message="exited",
                ts=datetime.now(UTC),
            )
        )
        async with httpx.AsyncClient(base_url=live.url) as c:
            services = (await c.get("/api/services")).json()
            detail = (await c.get("/api/services/probe:media")).json()
            overview = (await c.get("/api/overview")).json()
    by_key = {s["key"]: s["links"] for s in services}
    jelly = [
        {"url": "https://jellyfin.example.com/", "source": "caddy"},
        {"url": "https://tv.example.com/", "source": "caddy"},
    ]
    assert by_key["probe:media"] == jelly
    assert by_key["probe:router"] == [{"url": "https://router.lan/", "source": "config"}]
    assert by_key["probe:apps"] == [{"url": "https://apps.example.com/grafana/", "source": "caddy"}]
    assert by_key["probe:nas"] == [{"url": "https://nas.lan/", "source": "config"}]
    assert by_key["probe:printer"] == []  # links: {printer: []} hides the discovered one
    assert by_key["probe:old"] == [{"url": "http://old.lan:9000/", "source": "caddy"}]
    assert by_key["container:old"] == by_key["probe:old"]
    assert detail["service"]["links"] == jelly
    assert {s["key"]: s["links"] for s in overview["services"]} == by_key
    assert "secret" not in str(services)


# -- the probes that come from Caddy and Traefik -----------------------------------------


CADDY_UPSTREAMS = {
    "apps": {
        "http": {
            "servers": {
                "srv0": {
                    "routes": [
                        {
                            "match": [{"host": ["*.home.example"]}],
                            "handle": [
                                {
                                    "handler": "subroute",
                                    "routes": [
                                        {
                                            "match": [{"host": ["jellyfin.home.example"]}],
                                            "handle": [
                                                {
                                                    "handler": "reverse_proxy",
                                                    "upstreams": [{"dial": "127.0.0.1:8096"}],
                                                }
                                            ],
                                        },
                                        {
                                            "match": [{"host": ["llama.home.example"]}],
                                            "handle": [
                                                {"handler": "headers"},
                                                {
                                                    "handler": "reverse_proxy",
                                                    "upstreams": [{"dial": "127.0.0.1:8081"}],
                                                },
                                            ],
                                        },
                                    ],
                                }
                            ],
                        },
                        {
                            "match": [{"host": ["static.home.example"]}],
                            "handle": [{"handler": "file_server"}],
                        },
                    ]
                }
            }
        }
    }
}


def test_caddy_routes_become_upstream_probes() -> None:
    pairs = caddy_routes(CADDY_UPSTREAMS)
    assert [(r.host, r.upstream) for r in pairs] == [
        ("jellyfin.home.example", "127.0.0.1:8096"),
        ("llama.home.example", "127.0.0.1:8081"),
    ]
    probes = to_probes(
        pairs, CaddyDiscovery(enabled=True, paths={"llama": "/health"}), {"jellyfin"}
    )
    assert [(p.name, str(p.url)) for p in probes] == [
        ("jellyfin.home.example", "http://127.0.0.1:8096/"),
        ("llama", "http://127.0.0.1:8081/health"),
    ]
    assert probes[0].max_ok_status == 499


def test_traefik_routes() -> None:
    routers = [
        {
            "name": "app@docker",
            "rule": "Host(`app.example.org`)",
            "service": "app",
            "provider": "docker",
        },
        {"name": "api@internal", "rule": "PathPrefix(`/api`)", "service": "api@internal"},
    ]
    services = [
        {"name": "app@docker", "loadBalancer": {"servers": [{"url": "http://172.17.0.2:80"}]}}
    ]
    assert [(r.host, r.upstream) for r in traefik_routes(routers, services)] == [
        ("app.example.org", "http://172.17.0.2:80")
    ]
    probes = to_probes(traefik_routes(routers, services), TraefikDiscovery(enabled=True), set())
    assert str(probes[0].url) == "http://172.17.0.2/"


async def test_discovered_probes_join_the_probe_detector(tmp_path: Path) -> None:
    def handler(r: httpx.Request) -> httpx.Response:
        assert r.url.path == "/config/"
        return httpx.Response(200, json=CADDY_UPSTREAMS)

    cfg = Config(
        server=ServerConfig(state_dir=tmp_path),
        probes=[ProbeConfig(name="jellyfin", url="http://127.0.0.1:8096/health")],  # type: ignore[arg-type]
        discovery={"caddy": {"enabled": True}},  # type: ignore[arg-type]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    async with live_server(cfg, http_client=client) as live:
        m = live.monitor
        await m.refresh_discovery()
        names = [p.name for p in m.all_probes()]
        assert names == ["jellyfin", "llama"]  # the configured URL for jellyfin wins
        assert m.probe_detector is not None and [p.name for p in m.probe_detector.probes] == names
        assert "llama.home.example" in m.discovery.hosts
