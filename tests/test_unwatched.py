"""A problem about something that is not watched any more closes by itself (issue #44)."""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx

from monaitoring import detectors
from monaitoring.app import DETECTOR_CLASSES, Monitor, create_app
from monaitoring.config import Config
from monaitoring.models import (
    OUTAGE_MARKER,
    IncidentState,
    Signal,
    SignalStatus,
    utcnow,
)
from monaitoring.store import Store

OFF = (
    "probes dns systemd resources storage drives crashes sensors pressure tls network journal"
    " containers upkeep"
).split()
ALL_OFF = {name: {"enabled": False} for name in OFF}
PREFIX = "not watched any more: "


class Units:
    """Enough of systemd for the checks to be built; they are not run here."""

    async def properties(self, path: str) -> dict[str, object]:
        return {}


class World:
    def __init__(self, tmp_path: Path, store: Store | None = None, **config: Any) -> None:
        self.got: list[tuple[str, dict[str, Any]]] = []
        self.caddy: dict[str, str] = {}  # host -> upstream
        self.caddy_answers = True
        self.store = store or Store(":memory:")
        self.config = Config.model_validate({"server": {"state_dir": str(tmp_path)}} | config)
        client = httpx.AsyncClient(transport=httpx.MockTransport(self._answer))
        self.m = Monitor(self.config, self.store, client, Units())  # type: ignore[arg-type]
        self.m.outbox.sync()

    def _answer(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/config/":
            if not self.caddy_answers:
                return httpx.Response(500)
            routes = [
                {
                    "match": [{"host": [host]}],
                    "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": upstream}]}],
                }
                for host, upstream in self.caddy.items()
            ]
            return httpx.Response(
                200, json={"apps": {"http": {"servers": {"s": {"routes": routes}}}}}
            )
        self.got.append((request.url.host, json.loads(request.content)))
        return httpx.Response(202)

    async def fail(
        self,
        key: str,
        *,
        hours_ago: float = 0,
        marker: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> int:
        source, _, subject = key.partition(":")
        if source == "app":
            name, _, subject = subject.partition(":")
            source = f"app:{name}"
        await self.m.emit(
            Signal(
                source=source,
                subject=subject,
                status=SignalStatus.FAILING,
                message="it broke",
                ts=utcnow() - timedelta(hours=hours_ago),
                cause_marker=marker,
                details=details or {},
            )
        )
        return next(i for i, k, _ in self.store.active_failing_keys(key) if k == key)

    def open(self) -> set[str]:
        return {key for _, key, _ in self.store.active_failing_keys("")}

    def why(self, incident_id: int) -> str:
        return self.store.signals_for(incident_id)[-1].message.removeprefix(PREFIX)

    async def sent(self) -> list[tuple[str, str]]:
        await self.m.outbox.deliver_pending(utcnow() + timedelta(hours=1))
        return [(host, str(body.get("event_action", "message"))) for host, body in self.got]


async def test_what_left_the_config_is_closed_and_says_why(tmp_path: Path) -> None:
    world = World(
        tmp_path,
        probes=[{"name": "web", "url": "https://web.test/"}],
        apps=[{"name": "kept", "token": "t" * 40, "expire_after_s": None}],
        detectors={
            "network": {"vpn_interfaces": ["wg0"]},
            "systemd": {"ignore_units": ["old.*"]},
        },
    )
    gone = {
        "probe:gone": "no check has this name now",
        "tls:gone.test:443": "no check has this name now",
        "dns:gone.test": "no check has this name now",  # the last name: the check does not run
        "network:vpn:wg9": "no check has this name now",
        "app:old:disk: full": "this app is not in the config",
        "systemd:old.service": "it is in ignore_units",
        "systemd-restart:old.service": "it is in ignore_units",
        "systemd-timer:old.timer": "it is in ignore_units",
    }
    ids = {key: await world.fail(key) for key in gone}
    stay = ["app:kept:job", "probe:web", "network:vpn:wg0", "systemd:new.service"]
    for key in stay:
        await world.fail(key)

    world.m.close_unwatched()

    assert world.open() == set(stay)
    for key, why in gone.items():
        assert world.store.get_incident(ids[key]).state is IncidentState.RESOLVED, key
        assert world.why(ids[key]) == why, key


async def test_every_kind_of_problem_closes_when_its_check_is_off(tmp_path: Path) -> None:
    keys = [
        "probe:a", "dns:a.test", "tls:a.test:443", "network:default-route", "network:internet",
        "disk:/srv", "memory:memory", "oom:prog", "gpu:card0", "storage:md0", "pressure:io",
        "journal:prog", "container:web", "container-engine:/run/x.sock", "crashes:prog",
        "drive:DRV", "heat:chip/x", "systemd-restart:a.service", "systemd-timer:a.timer",
        "upkeep:clock",
    ]  # fmt: skip
    world = World(tmp_path, detectors=ALL_OFF)
    ids = {key: await world.fail(key) for key in keys}
    # Not by this rule: the hook still reports failed units, and jobs end by their own check.
    await world.fail("systemd:a.service")
    await world.fail("job:backup")

    world.m.close_unwatched()

    assert world.open() == {"systemd:a.service", "job:backup"}
    assert {world.why(i) for i in ids.values()} == {"this check is switched off or cannot run here"}

    # A new check cannot forget to say what it reports.
    found = {
        cls
        for module in pkgutil.iter_modules(detectors.__path__)
        for _, cls in inspect.getmembers(
            importlib.import_module(f"monaitoring.detectors.{module.name}"), inspect.isclass
        )
        if cls.__name__.endswith("Detector") and cls.__name__ != "Detector"
        and cls.__module__.startswith("monaitoring.detectors.")
    }  # fmt: skip
    assert found == set(DETECTOR_CLASSES)
    assert all("sources" in vars(cls) for cls in found)


async def test_a_watched_thing_that_reports_nothing_stays_open(tmp_path: Path) -> None:
    # A probe with its first failure and a TLS host that does not answer give no signal.
    world = World(tmp_path, probes=[{"name": "web", "url": "https://127.0.0.1:1/"}])
    await world.fail("probe:web")
    await world.fail("tls:127.0.0.1:1")
    for detector in world.m.detectors:
        if detector.name in ("http-probe", "tls"):
            assert await detector.check() == []

    world.m.close_unwatched()

    assert world.open() == {"probe:web", "tls:127.0.0.1:1"}


async def test_only_the_removed_subject_leaves_an_incident(tmp_path: Path) -> None:
    world = World(tmp_path, probes=[{"name": "web", "url": "http://127.0.0.1:1/"}])
    first = await world.fail("probe:web", marker="same")
    assert await world.fail("probe:gone", marker="same") == first

    world.m.close_unwatched()

    assert world.store.get_incident(first).state is IncidentState.OPEN
    assert world.store.failing_keys(first) == ["probe:web"]


async def test_an_outage_ends_when_its_last_failing_website_is_removed(tmp_path: Path) -> None:
    world = World(tmp_path)
    outage = await world.fail("network:internet", marker=OUTAGE_MARKER)
    assert await world.fail("probe:gone", marker=OUTAGE_MARKER) == outage
    await world.m.emit(
        Signal(source="network", subject="internet", status=SignalStatus.OK, message="back")
    )

    world.m.close_unwatched()

    assert world.store.get_incident(outage).state is IncidentState.RESOLVED


async def test_a_website_whose_route_is_gone(tmp_path: Path) -> None:
    world = World(
        tmp_path,
        discovery={"caddy": {"enabled": True, "ignore": ["hidden.*"]}},
    )
    await world.fail("probe:shop", hours_ago=1)
    await world.fail("probe:blog", hours_ago=25)
    await world.fail("tls:blog.test:443", hours_ago=25)
    # A short name: which host it was is only known from the address that was checked.
    await world.fail("probe:hidden", details={"url": "http://127.0.0.1:7/"})
    await world.fail("tls:hidden.test:443")
    now = 0.0
    world.m._clock = lambda: now

    world.m.close_unwatched()  # the proxies were not read yet
    assert len(world.open()) == 5

    world.caddy = {"hidden.test": "127.0.0.1:7"}
    await world.m.refresh_discovery()
    world.m.close_unwatched()
    assert world.open() == {"probe:shop", "probe:blog", "tls:blog.test:443"}  # ignored: at once

    now += 3600
    world.caddy_answers = False
    await world.m.refresh_discovery()
    world.m.close_unwatched()
    assert len(world.open()) == 3  # an unread proxy closes nothing

    world.caddy_answers = True
    await world.m.refresh_discovery()
    world.m.close_unwatched()  # silent for a day, but only just seen without a route
    assert len(world.open()) == 3
    now += 600
    world.m.close_unwatched()
    assert world.open() == {"probe:shop"}  # it failed an hour ago: kept for a day


async def test_a_website_removed_from_the_config_waits_for_no_route(tmp_path: Path) -> None:
    caddy = {"caddy": {"enabled": True}}
    probes = [{"name": "web", "url": "https://web.test/"}]
    before = World(tmp_path, discovery=caddy, probes=probes)
    await before.fail("probe:web")
    await before.fail("tls:web.test:443")
    after = World(tmp_path, before.store, discovery=caddy)

    after.caddy_answers = False  # it may still be listed by the proxy
    await after.m.refresh_discovery()
    after.m.close_unwatched()
    assert after.open() == {"probe:web", "tls:web.test:443"}

    after.caddy_answers = True
    await after.m.refresh_discovery()
    after.m.close_unwatched()
    assert after.open() == set()


async def test_a_missing_config_file_closes_nothing(tmp_path: Path) -> None:
    world = World(tmp_path, detectors=ALL_OFF)
    await world.fail("disk:/srv")
    world.m.missing_config = tmp_path / "config.yaml"

    world.m.close_unwatched()

    assert world.open() == {"disk:/srv"}


async def test_reports_of_the_hook_expire_when_systemd_is_not_watched(tmp_path: Path) -> None:
    world = World(tmp_path, detectors=ALL_OFF)
    await world.fail("systemd:a.service")

    world.m.close_unwatched()
    world.m.engine.sweep(utcnow() + timedelta(minutes=59))
    assert world.open() == {"systemd:a.service"}
    world.m.engine.sweep(utcnow() + timedelta(minutes=61))
    assert world.open() == set()


async def test_an_open_page_is_resolved_and_no_chat_channel_hears_of_it(tmp_path: Path) -> None:
    world = World(
        tmp_path,
        detectors=ALL_OFF,
        notify=[
            {"type": "pagerduty", "token": "t" * 32},
            {"type": "slack", "url": "https://slack.test/hook"},
        ],
    )
    await world.fail("disk:/srv")
    await world.sent()
    # A second problem whose alert still waits for its diagnosis: it must not go out.
    [opened] = world.m.engine.process(
        Signal(source="disk", subject="/mnt", status=SignalStatus.FAILING, message="full")
    )
    world.m.outbox.enqueue(opened, not_before=utcnow() + timedelta(minutes=5))
    world.got.clear()

    world.m.close_unwatched()

    assert await world.sent() == [("events.pagerduty.com", "resolve")] * 2


async def test_the_start_closes_them_before_the_checks_run(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    world = World(tmp_path, detectors=ALL_OFF)
    world.m.store.close()
    seed = Monitor(world.config, store, world.m.client)
    await seed.emit(
        Signal(source="disk", subject="/srv", status=SignalStatus.FAILING, message="full")
    )
    app = create_app(world.config, store=store, http_client=world.m.client)
    seen: list[IncidentState] = []
    async with app.router.lifespan_context(app):
        seen = [store.get_incident(1).state]
    assert seen == [IncidentState.RESOLVED]
