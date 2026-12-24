"""Which service a watched thing belongs to (topology.py)."""

from typing import Any

import pytest
from pydantic import ValidationError

from monaitoring.config import ProbeConfig
from monaitoring.containers import ContainerInfo, parse_container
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
        ("systemd", "data.mount"),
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
