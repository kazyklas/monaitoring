"""Which service a watched thing belongs to (topology.py)."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from monaitoring.config import ProbeConfig
from monaitoring.containers import ContainerInfo, parse_container
from monaitoring.listeners import Listener
from monaitoring.models import ServiceLink
from monaitoring.topology import GONE_LIMIT, Topology


def box(
    name: str,
    *,
    state: str = "running",
    unit: str = "",
    compose: str = "",
    ports: tuple[tuple[str, int], ...] = (),
    addresses: tuple[str, ...] = (),
) -> ContainerInfo:
    return ContainerInfo(
        id=name,
        name=name,
        image="img",
        state=state,
        status="",
        exit_code=None,
        unit=unit,
        compose=compose,
        ports=ports,
        addresses=addresses,
    )


def probe(name: str, url: str = "https://site.test/", **kwargs: Any) -> ProbeConfig:
    return ProbeConfig(name=name, url=url, **kwargs)


def topo(
    containers: list[ContainerInfo] | None = None,
    units: list[str] | None = None,
    probes: list[ProbeConfig] | None = None,
) -> Topology:
    t = Topology(lambda: probes or [], lambda: ["192.0.2.10", "192.0.2.11"], "myhost")
    t.saw_containers(containers or [])
    t.saw_units(units or [])
    return t


def probe_of(t: Topology, name: str) -> str | None:
    return t.service_of("probe", name)


# -- units --------------------------------------------------------------------------------


@pytest.mark.parametrize("source", ["systemd", "systemd-restart", "journal", "oom"])
def test_the_label_names_the_unit_of_a_container(source: str) -> None:
    t = topo([box("web", unit="my-web.service")])
    assert t.service_of(source, "my-web.service") == t.service_of("container", "web")


@pytest.mark.parametrize(
    "unit", ["podman-web.service", "docker-web.service", "container-web.service"]
)
def test_nixos_and_generated_unit_names(unit: str) -> None:
    t = topo([box("web")])
    assert t.service_of("systemd", unit) == t.service_of("container", "web")


def test_quadlet_name() -> None:
    t = topo([box("web")])
    assert t.service_of("systemd", "web.service") == t.service_of("container", "web")
    # Without that container the unit is a service of its own.
    assert topo().service_of("systemd", "web.service") != topo().service_of("container", "web")


def test_a_host_unit_and_a_container_of_the_same_name_are_two_services() -> None:
    t = topo([box("nginx", unit="podman-nginx.service")], ["nginx.service"], [probe("nginx")])
    assert t.service_of("systemd", "nginx.service") != t.service_of("container", "nginx")
    assert probe_of(t, "nginx") is None
    # The same without a label: the prefixed unit is there, so nginx.service is another thing.
    t = topo([box("nginx")], ["nginx.service", "docker-nginx.service"], [probe("nginx")])
    assert t.service_of("systemd", "nginx.service") != t.service_of("container", "nginx")
    assert probe_of(t, "nginx") is None


def test_one_unit_for_several_containers_stays_its_own_service() -> None:
    t = topo([box("a", unit="pod.service"), box("b", unit="pod.service", state="exited")])
    assert t.service_of("systemd", "pod.service") not in (
        t.service_of("container", "a"),
        t.service_of("container", "b"),
    )


def test_compose_services_of_one_project_are_two_services() -> None:
    t = topo([box("shop-app-1", compose="shop/app"), box("shop-db-1", compose="shop/db")])
    assert t.service_of("container", "shop-app-1") != t.service_of("container", "shop-db-1")
    # A unit with the name of a compose container is not that container.
    assert t.service_of("systemd", "shop-db-1.service") != t.service_of("container", "shop-db-1")


@pytest.mark.parametrize(
    ("source", "subject"),
    [
        ("systemd", "docker.service"),
        ("journal", "podman.service"),
        ("journal", "containerd.service"),
        ("journal", "user@1000.service"),
        ("journal", "kernel"),
        ("journal", "sshd"),
        ("oom", "java"),
        ("tls", "site.test"),
        ("dns", "site.test"),
        ("disk", "/"),
        ("monaitoring", "systemd"),
        ("container-engine", "/run/podman/podman.sock"),
        ("app:backup", "web.service"),
        ("probe", "unknown"),
    ],
)
def test_things_without_a_service(source: str, subject: str) -> None:
    assert topo([box("web")]).service_of(source, subject) is None


# -- probes -------------------------------------------------------------------------------


def test_config_keys_win() -> None:
    t = topo(
        [box("web", ports=(("", 80),)), box("other")],
        probes=[
            probe("a", "http://localhost/", container="other"),
            probe("b", unit="web"),
        ],
    )
    assert probe_of(t, "a") == t.service_of("container", "other")
    assert probe_of(t, "b") == t.service_of("container", "web")


def test_probe_config_takes_unit_or_container_not_both() -> None:
    with pytest.raises(ValidationError):
        probe("a", unit="x", container="y")
    with pytest.raises(ValidationError):
        probe("a", unit="x.timer")
    assert probe("a", unit="nextcloud").unit == "nextcloud.service"
    assert probe("a", unit="org.example.app").unit == "org.example.app.service"


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8096/",
        "http://127.0.0.1:8096/",
        "http://[::1]:8096/",
        "http://192.0.2.10:8096/",
        "http://myhost:8096/",
        "http://MyHost:8096/",
    ],
)
def test_published_port(url: str) -> None:
    t = topo([box("web", ports=(("0.0.0.0", 8096),))], probes=[probe("cloud", url)])
    assert probe_of(t, "cloud") == t.service_of("container", "web")


def test_default_port_of_the_scheme() -> None:
    t = topo([box("web", ports=(("", 443),))], probes=[probe("cloud", "https://localhost/")])
    assert probe_of(t, "cloud") == t.service_of("container", "web")


def test_same_port_on_different_addresses() -> None:
    t = topo(
        [box("a", ports=(("192.0.2.10", 80),)), box("b", ports=(("192.0.2.11", 80),))],
        probes=[
            probe("one", "http://192.0.2.10/"),
            probe("two", "http://192.0.2.11/"),
            probe("lo", "http://127.0.0.1/"),
            probe("host", "http://myhost/"),
        ],
    )
    assert probe_of(t, "one") == t.service_of("container", "a")
    assert probe_of(t, "two") == t.service_of("container", "b")
    assert probe_of(t, "lo") is None
    assert probe_of(t, "host") is None


def test_a_container_address() -> None:
    t = topo(
        [box("web", addresses=("10.88.0.5",))], probes=[probe("cloud", "http://10.88.0.5:80/")]
    )
    assert probe_of(t, "cloud") == t.service_of("container", "web")


def test_another_machine_is_not_matched_by_port() -> None:
    t = topo([box("web", ports=(("", 80),))], probes=[probe("cloud", "http://192.0.2.99/")])
    assert probe_of(t, "cloud") is None


def test_a_container_that_is_gone_is_remembered_and_a_running_one_wins() -> None:
    probes = [probe("cloud", "http://localhost:8096/")]
    t = topo([box("web", ports=(("", 8096),), unit="x.service")], probes=probes)
    web = t.service_of("container", "web")
    t.saw_containers([])
    assert probe_of(t, "cloud") == web
    assert t.service_of("systemd", "x.service") == web
    t.saw_containers([box("new", ports=(("", 8096),))])
    assert probe_of(t, "cloud") == t.service_of("container", "new")
    # Stopped ones are listed without their ports.
    t = topo([box("web", ports=(("", 8096),))], probes=probes)
    t.saw_containers([box("web", state="exited")])
    assert probe_of(t, "cloud") == t.service_of("container", "web")


def test_the_one_that_ran_last_has_the_port() -> None:
    probes = [probe("cloud", "http://localhost:8080/"), probe("ip", "http://10.88.0.5/")]
    where: dict[str, Any] = {"ports": (("", 8080),), "addresses": ("10.88.0.5",)}
    t = topo([box("old", **where)], probes=probes)
    t.saw_containers([box("new", **where)])  # "old" is gone, "new" took over
    t.saw_containers([box("new", state="exited")])  # and crashed: neither runs now
    for name in ("cloud", "ip"):
        assert probe_of(t, name) == t.service_of("container", "new")
    # A stopped container can be listed with its ports (Podman).
    t = topo([box("old", **where)], probes=probes)
    t.saw_containers([box("old", state="exited", **where), box("new", **where)])
    t.saw_containers([box("old", state="exited", **where), box("new", state="exited", **where)])
    assert probe_of(t, "cloud") == t.service_of("container", "new")
    # Two that ran at the same time stay ambiguous, also when both are gone.
    a, b = box("a", ports=(("192.0.2.10", 80),)), box("b", ports=(("192.0.2.11", 80),))
    t = topo([a, b], probes=[probe("host", "http://myhost/")])
    t.saw_containers([])
    assert probe_of(t, "host") is None


def test_an_old_stopped_container_does_not_win_over_the_name() -> None:
    """After a restart of monaitoring nobody knows when a stopped container last ran."""
    url = "http://localhost:8080/"
    probes = [probe("cloud", url), probe("site", url)]
    old, older = (box(n, state="exited", ports=(("", 8080),)) for n in ("old", "older"))
    t = topo([old], ["cloud.service"], probes)
    assert probe_of(t, "cloud") == t.service_of("systemd", "cloud.service")
    assert probe_of(t, "site") == t.service_of("container", "old")
    t = topo([old, older], ["cloud.service"], probes)
    assert probe_of(t, "cloud") == t.service_of("systemd", "cloud.service")
    assert probe_of(t, "site") is None
    # Seen running: the port is certain.
    t.saw_containers([box("old", ports=(("", 8080),)), older])
    t.saw_containers([old, older])
    assert probe_of(t, "cloud") == t.service_of("container", "old")


@pytest.mark.parametrize("suffix", ["socket", "slice", "device", "swap", "automount", "timer"])
def test_probe_unit_must_be_a_service(suffix: str) -> None:
    with pytest.raises(ValidationError):
        probe("a", unit=f"foo.{suffix}")


def test_the_memory_of_gone_containers_has_a_limit() -> None:
    t = topo([box("first", compose="p/s")])
    for i in range(GONE_LIMIT + 1):
        t.saw_containers([box(f"c{i}")])
    t.saw_containers([])
    assert t.service_of("container", "first") != "compose:p/s"
    assert len(t._containers) == GONE_LIMIT


@pytest.mark.parametrize("name", ["web", "Web"])
def test_the_name(name: str) -> None:
    t = topo([box("web")], ["podman-web.service"], [probe(name)])
    assert probe_of(t, name) == t.service_of("container", "web")
    t = topo(units=["web.service"], probes=[probe(name)])
    assert probe_of(t, name) == t.service_of("systemd", "web.service")
    t = topo([box("shop-web-1", compose="shop/web")], probes=[probe(name)])
    assert probe_of(t, name) == t.service_of("container", "shop-web-1")


def test_an_ambiguous_name_does_not_match() -> None:
    t = topo([box("a-db-1", compose="a/db"), box("b-db-1", compose="b/db")], probes=[probe("db")])
    assert probe_of(t, "db") is None


# -- what the container API says ------------------------------------------------------------


@pytest.mark.parametrize(
    "entry",
    [
        {},
        {"Names": None, "Ports": None, "Labels": None, "NetworkSettings": None},
        {"Ports": [None, {}, {"PublicPort": "x", "Type": "tcp"}], "Labels": []},
        {"NetworkSettings": {"Networks": {"a": None, "b": {"IPAddress": ""}}}},
        {"Ports": 5, "NetworkSettings": {"Networks": []}},
    ],
)
def test_odd_entries_of_the_container_list(entry: dict[str, Any]) -> None:
    info = parse_container({"Id": "abc", **entry})
    assert info.ports == () and info.addresses == ()
    topo([info]).service_of("container", info.name)


def test_the_values_that_are_kept() -> None:
    info = parse_container(
        {
            "Names": ["/shop-app-1"],
            "State": "running",
            "Labels": {
                "com.docker.compose.project": "shop",
                "com.docker.compose.service": "app",
                "PODMAN_SYSTEMD_UNIT": "shop.service",
                "password": "x" * 20,
            },
            "Ports": [
                {"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                {"PrivatePort": 53, "PublicPort": 53, "Type": "udp"},
                {"PrivatePort": 81, "Type": "tcp"},
            ],
            "NetworkSettings": {"Networks": {"n": {"IPAddress": "10.88.0.5"}}},
        }
    )
    assert info.compose == "shop/app"
    assert info.unit == "shop.service"
    assert info.ports == (("0.0.0.0", 8080),)
    assert info.addresses == ("10.88.0.5",)
    assert "x" * 20 not in repr(info)


# -- listening units and the proxy --------------------------------------------------------


def listening(
    port: int, unit: str, address: str = "127.0.0.1", *, days: int = 0, v6only: bool = False
) -> Listener:
    seen = datetime(2026, 1, 10, tzinfo=UTC) - timedelta(days=days)
    return Listener(address, port, unit, v6only, seen)


def site(url: str, *found: Listener, units: list[str] | None = None, **links: str) -> Topology:
    """A topology with the probe "site" and, as `up_PORT="https://..."`, proxy routes."""
    routes = {
        f"127.0.0.1:{key.removeprefix('up_')}": [ServiceLink(url=public, source="caddy")]
        for key, public in links.items()
    }
    t = Topology(lambda: [probe("site", url)], lambda: ["192.0.2.10"], "myhost", lambda: routes)
    t.saw_units(units or [e.unit for e in found])
    t.saw_listeners(found)
    return t


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "myhost", "192.0.2.10"])
def test_the_port_of_a_unit(host: str) -> None:
    address = "0.0.0.0" if host.startswith("192") else "127.0.0.1"
    t = site(f"http://{host}:8080/", listening(8080, "wiki.service", address))
    assert probe_of(t, "site") == "unit:wiki.service"
    # ... which is the service of the unit's own failures: one incident.
    assert t.service_of("systemd", "wiki.service") == "unit:wiki.service"


def test_another_computer_is_not_matched_by_a_unit() -> None:
    t = site("http://192.0.2.99:8080/", listening(8080, "wiki.service", "0.0.0.0"))
    assert probe_of(t, "site") is None


def test_two_units_on_two_addresses_with_the_same_port() -> None:
    both = (listening(8080, "a.service"), listening(8080, "b.service", "192.0.2.10"))
    assert probe_of(site("http://127.0.0.1:8080/", *both), "site") == "unit:a.service"
    assert probe_of(site("http://192.0.2.10:8080/", *both), "site") == "unit:b.service"
    assert probe_of(site("http://myhost:8080/", *both), "site") is None


def test_v6only_does_not_take_ipv4() -> None:
    t = site("http://127.0.0.1:8080/", listening(8080, "a.service", "::", v6only=True))
    assert probe_of(t, "site") is None


def test_a_container_wins_over_a_listener() -> None:
    t = site("http://127.0.0.1:8080/", listening(8080, "other.service"))
    t.saw_containers([box("wiki", ports=(("0.0.0.0", 8080),))])
    assert probe_of(t, "site") == "container:wiki"


def test_a_unit_that_is_gone() -> None:
    found = listening(8080, "wiki.service")
    t = site("http://127.0.0.1:8080/", found, units=["other.service"])
    assert probe_of(t, "site") is None
    t.saw_listeners([found], loadable=["wiki.service"])  # stopped and dropped from the list
    assert probe_of(t, "site") == "unit:wiki.service"


def test_the_one_seen_last_has_the_port() -> None:
    old = listening(8080, "old.service", days=3)
    new = listening(8080, "new.service", "0.0.0.0")
    assert probe_of(site("http://127.0.0.1:8080/", old, new), "site") == "unit:new.service"


def test_a_users_unit() -> None:
    t = site(
        "http://127.0.0.1:8080/", listening(8080, "s.service (user 1000)"), units=["x.service"]
    )
    assert probe_of(t, "site") == "unit:s.service (user 1000)"
    assert t.parts_of("unit:s.service (user 1000)") == (["s.service (user 1000)"], [])
    assert t.service_of("journal", "s.service (user 1000)") == "unit:s.service (user 1000)"


def test_a_public_address_leads_to_the_upstream_in_the_evidence_only() -> None:
    url = "https://wiki.example.org/"
    t = site(url, listening(8080, "wiki.service"), up_8080=url)
    served = t.served_by(url, "site")
    assert served.service == "unit:wiki.service"
    assert served.via == (url, "127.0.0.1:8080")
    assert probe_of(t, "site") is None  # not one incident


def test_the_path_of_a_route_is_a_prefix() -> None:
    t = site("https://h.example.org/", up_1="https://h.example.org/app/")
    assert [u for _, u in t.behind("https://h.example.org/app/x")] == ["127.0.0.1:1"]
    assert t.behind("https://h.example.org/apple") == []
    assert t.behind("http://h.example.org/app/") == []
    assert t.behind("https://h.example.org:8443/app/") == []


def test_two_public_hosts_on_one_upstream() -> None:
    routes = {
        "127.0.0.1:8080": [
            ServiceLink(url=f"https://{name}.example.org/", source="caddy") for name in "ab"
        ]
    }
    t = Topology(lambda: [], lambda: [], "myhost", lambda: routes)
    for name in "ab":
        assert t.behind(f"https://{name}.example.org/") == [
            (f"https://{name}.example.org/", "127.0.0.1:8080")
        ]


def test_port_443_of_this_computer_is_the_proxy() -> None:
    proxy = listening(443, "caddy.service", "0.0.0.0")
    wiki = listening(8080, "wiki.service")
    url = "https://myhost/"
    routed = site(url, proxy, wiki, up_8080=url)
    assert routed.served_by(url).service == "unit:wiki.service"
    assert probe_of(routed, "site") is None
    assert routed.proxies() == ["unit:caddy.service"]
    unrouted = site(url, proxy)
    assert unrouted.served_by(url).service == "unit:caddy.service"
    assert probe_of(unrouted, "site") == "unit:caddy.service"


@pytest.mark.parametrize("name", ["host.docker.internal", "host.containers.internal"])
@pytest.mark.parametrize("address", ["0.0.0.0", "172.17.0.1"])
def test_a_proxy_in_a_container_dials_this_computer(name: str, address: str) -> None:
    url = "https://wiki.example.org/"
    routes = {f"{name}:8080": [ServiceLink(url=url, source="traefik")]}
    t = Topology(lambda: [], lambda: [], "myhost", lambda: routes)
    t.saw_units(["wiki.service"])
    t.saw_listeners([listening(8080, "wiki.service", address)])
    assert t.served_by(url).service == "unit:wiki.service"
    t.saw_containers([box("wiki", ports=(("0.0.0.0", 8080),))])
    assert t.served_by(url).service == "container:wiki"


def test_an_upstream_that_is_a_container_name() -> None:
    routes = {"wiki:3000": [ServiceLink(url="https://w.example.org/", source="caddy")]}
    t = Topology(lambda: [], lambda: [], "myhost", lambda: routes)
    t.saw_containers([box("wiki")])
    assert t.served_by("https://w.example.org/").service == "container:wiki"


def test_the_parts_of_a_service_and_the_neighbours() -> None:
    t = topo(
        [
            box("p-web-1", compose="p/web", unit="web.service"),
            box("p-db-1", compose="p/db", state="exited"),
            box("other", compose="q/x"),
        ]
    )
    assert t.parts_of("compose:p/web") == (["web.service"], ["p-web-1"])
    assert t.neighbours(["p-web-1"]) == [("p", "p-db-1", "exited", "")]


# -- a port that another service took over -----------------------------------------------


def test_a_port_that_another_service_took_over_is_not_the_problems() -> None:
    topology = Topology(lambda: [], lambda: [], "myhost")

    def box(name: str, state: str) -> ContainerInfo:
        ports = (("0.0.0.0", 80),)
        return ContainerInfo(name, name, "i", state, "", None, ports=ports)

    topology.saw_containers([box("old", "running")])
    assert topology.published({"container:old"}) == [("0.0.0.0", 80)]
    topology.saw_containers([box("old", "exited")])
    assert topology.published({"container:old"}) == [("0.0.0.0", 80)]
    topology.saw_containers([box("old", "exited"), box("new", "running")])
    assert topology.published({"container:old"}) == []
    assert topology.published({"container:new"}) == [("0.0.0.0", 80)]
