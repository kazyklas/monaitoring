"""The engine joins the symptoms of one service into one incident (#45)."""

from datetime import UTC, datetime, timedelta
from itertools import permutations
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.app import Monitor
from monaitoring.config import Config, NotifyRules
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.containers import ContainerInfo
from monaitoring.detectors.containers import ContainerDetector
from monaitoring.detectors.journal import JournalDetector
from monaitoring.detectors.systemd import UnitInfo, UnitScanDetector
from monaitoring.engine import Engine
from monaitoring.evidence import Collector
from monaitoring.models import FOREVER, IncidentState, Severity, Signal, SignalStatus
from monaitoring.notifiers import Outbox, build_notifiers
from monaitoring.store import Store

from .test_engine import FAIL, OK, at, pushes
from .test_topology import box, probe, topo

WEB = "podman-web.service"
URL = "http://web.test/"
NOTIFY = Config.model_validate({"notify": [{"type": "webhook", "url": "http://hook.test/"}]}).notify
MARKERS = {"container": "container:web", "systemd": f"unit:{WEB}"}
SUBJECTS = {"container": "web", "systemd": WEB, "journal": WEB, "probe": "cloud"}
MESSAGES = {
    "container": "container exited with code 1",
    "systemd": "unit entered failed state",
    "journal": "12 errors in 5 min",
    "probe": "HTTP 502",
}


def make() -> tuple[Store, Engine]:
    store = Store(":memory:")
    topology = topo(
        [box("web", ports=(("", 8080),)), box("shop-db-1", compose="shop/db")],
        [WEB],
        [
            probe("cloud", "http://localhost:8080/"),
            probe("web"),
            probe("db"),
            probe("wiki", "http://localhost:8080/wiki"),
            probe("shop", "http://localhost:8080/shop"),
        ],
    )
    return store, Engine(store, NotifyRules(), service_of=topology.service_of)


def one(
    source: str,
    t: float = 0,
    status: SignalStatus = FAIL,
    *,
    subject: str = "",
    message: str = "",
    since: float | None = None,
    marker: str | None = None,
) -> Signal:
    return Signal(
        source=source,
        subject=subject or SUBJECTS[source],
        status=status,
        message=message or MESSAGES[source],
        severity=Severity.MINOR if source == "journal" else Severity.MAJOR,
        ts=at(t),
        cause_marker=marker or (MARKERS.get(source) if not subject else None),
        since=None if since is None else at(since),
    )


@pytest.mark.parametrize("order", list(permutations(SUBJECTS)))
def test_four_symptoms_are_one_incident_in_every_order(order: tuple[str, ...]) -> None:
    store, engine = make()
    events = []
    for i, source in enumerate(order):
        events += engine.process(one(source, 20 * i))
    [incident] = store.list_incidents()
    # Errors in the log are minor: the crash after them is one "Worse" message.
    assert len(pushes(events)) == (2 if order[0] == "journal" else 1)
    assert incident.title.startswith(("web: container", f"{WEB}: unit"))
    assert incident.affected[0] == incident.title.split(": ")[0]
    assert sorted(incident.affected) == sorted(["web", WEB, "cloud"])
    assert {s.source for s in store.signals_for(incident.id)} == set(order)


def test_two_services_that_fail_together_are_two_incidents() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("container", 1, subject="shop-db-1"))
    engine.process(one("probe", 2))
    engine.process(one("probe", 3, subject="db"))
    assert [i.affected for i in store.list_incidents()] == [["shop-db-1", "db"], ["web", "cloud"]]


def test_nothing_joins_after_the_cause_window() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("probe", 301))
    assert len(store.list_incidents()) == 2


def test_a_muted_log_does_not_hide_the_crash() -> None:
    store, engine = make()
    engine.process(one("journal"))
    store.mute_incident(1, FOREVER)
    assert pushes(engine.process(one("container", 30))) == ["opened"]


def test_a_muted_thing_never_joins() -> None:
    store, engine = make()
    engine.process(one("container"))
    store.set_mute("probe:cloud", FOREVER)
    events = engine.process(one("probe", 30))
    assert pushes(events) == []
    assert [i.affected for i in store.list_incidents()] == [["cloud"], ["web"]]


def test_a_dns_failure_says_nothing_about_the_service() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("probe", 30, marker="dns"))
    assert len(store.list_incidents()) == 2


def test_a_crash_does_not_disappear_in_the_dns_incident() -> None:
    store, engine = make()
    for name in ("cloud", "web2", "web3"):
        engine.process(one("probe", subject=name, marker="dns"))
    # The log of the service joins the incident its probe is in ...
    engine.process(one("journal", 10))
    assert len(store.list_incidents()) == 1
    # ... its crashed container does not.
    assert pushes(engine.process(one("container", 20))) == ["opened"]


def test_containers_lost_with_the_engine_and_then_their_symptoms() -> None:
    store, engine = make()
    events = []
    for name in ("web", "shop-db-1"):
        events += engine.process(one("container", subject=name, marker="container-engine:lost"))
    events += engine.process(one("probe", 30))
    events += engine.process(one("systemd", 40))
    events += engine.process(one("probe", 50, subject="db"))
    assert pushes(events) == ["opened"]
    assert len(store.list_incidents()) == 1


# -- titles -------------------------------------------------------------------------------


def test_the_most_telling_symptom_gives_the_title() -> None:
    store, engine = make()
    engine.process(one("journal"))
    engine.process(one("probe", 10))
    assert store.get_incident(1).title == "cloud: HTTP 502"
    engine.process(one("container", 20))
    assert store.get_incident(1).title == "web: container exited with code 1"
    engine.process(one("probe", 30, message="HTTP 503"))
    assert store.get_incident(1).title == "web: container exited with code 1"


def test_a_symptom_that_fails_again_gives_the_title_again() -> None:
    store, engine = make()
    engine.process(one("probe"))
    engine.process(one("container", 10))
    engine.process(one("container", 20, OK))
    engine.process(one("probe", 30, OK))
    engine.process(one("probe", 1000))  # told "Recovered" never, key known: reopen
    assert store.get_incident(1).title == "cloud: HTTP 502"
    engine.process(one("container", 1010))
    assert store.get_incident(1).title == "web: container exited with code 1"


def test_a_reopen_takes_the_title_of_what_fails_now() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("probe", 10))
    engine.process(one("container", 20, OK))
    engine.process(one("probe", 30, OK))
    engine.sweep(at(200))
    assert pushes(engine.process(one("probe", 250))) == ["reopened"]
    assert store.get_incident(1).title == "cloud: HTTP 502"


# -- shortly after a recovery --------------------------------------------------------------


def test_up_again_and_the_probe_still_fails() -> None:
    store, engine = make()
    events = engine.process(one("container"))
    events += engine.process(one("container", 20, OK))
    events += engine.process(one("probe", 90))
    incident = store.get_incident(1)
    assert incident.state is IncidentState.OPEN
    assert incident.down_since == at(0)
    assert incident.title == "cloud: HTTP 502"
    assert store.reopen_count(1, at(90), 3600) == 0
    events += engine.sweep(at(200))
    events += engine.process(one("probe", 270, OK))
    events += engine.sweep(at(400))
    assert pushes(events) == ["opened", "recovered"]
    assert len(store.list_incidents()) == 1


def test_after_recovered_was_told_a_new_failure_alerts() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("container", 20, OK))
    assert pushes(engine.sweep(at(150))) == ["recovered"]
    assert pushes(engine.process(one("probe", 160))) == ["opened"]


def test_the_same_thing_comes_before_the_same_service() -> None:
    """Else "Recovered" is sent while the probe is down."""
    store, engine = make()
    engine.process(one("probe"))
    engine.process(one("probe", 10, OK))
    # Another incident in which the service fails: two containers lost with the engine.
    for name in ("shop-db-1", "web"):
        engine.process(one("container", 20, subject=name, marker="container-engine:lost"))
    assert store.failing_keys(2) == ["container:shop-db-1", "container:web"]
    engine.process(one("probe", 30))
    assert store.get_incident(1).state is IncidentState.OPEN
    assert store.failing_keys(1) == ["probe:cloud"]


# -- log errors ----------------------------------------------------------------------------


def test_log_errors_do_not_keep_the_incident_open() -> None:
    store, engine = make()
    events = engine.process(one("container"))
    events += engine.process(one("journal", 10, since=5))
    events += engine.process(one("probe", 20))
    events += engine.process(one("container", 120, OK))
    events += engine.process(one("probe", 130, OK))
    assert store.get_incident(1).state is IncidentState.RECOVERED
    last = store.signals_for(1)
    assert [s.status for s in last if s.source == "journal"] == [FAIL, OK]
    events += engine.process(one("journal", 140, since=5))  # the old lines, still in the window
    events += engine.sweep(at(260))
    events += engine.process(one("journal", 270, since=5))
    assert pushes(events) == ["opened", "recovered"]
    assert len(store.list_incidents()) == 1
    assert store.get_incident(1).state is IncidentState.RECOVERED
    # The line is kept in the history once, not at every check.
    assert [s.status for s in store.signals_for(1) if s.source == "journal"] == [FAIL, OK, FAIL]
    # New errors count.
    assert pushes(engine.process(one("journal", 300, since=290))) == ["reopened"]


def test_old_lines_of_a_log_that_was_not_in_the_incident() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("container", 100, OK))
    assert engine.process(one("journal", 110, since=50)) == []
    assert store.get_incident(1).state is IncidentState.RECOVERED
    engine.sweep(at(300))
    assert engine.process(one("journal", 310, since=50)) == []
    assert len(store.list_incidents()) == 1


def test_old_lines_while_the_probe_still_fails_count() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("probe", 10))
    engine.process(one("container", 20, OK))
    engine.process(one("journal", 30, since=5))
    assert "journal:" + WEB in store.failing_keys(1)
    engine.process(one("probe", 40, OK))
    assert store.failing_keys(1) == []


def test_an_incident_about_the_log_only_works_as_before() -> None:
    store, engine = make()
    engine.process(one("journal", since=0))
    engine.process(one("probe", 10, OK))
    assert store.failing_keys(1) == ["journal:" + WEB]
    engine.process(one("journal", 900, OK))
    assert store.get_incident(1).state is IncidentState.RECOVERED


def test_an_oom_kill_does_not_eat_the_recovery() -> None:
    """A kill has no "ok": it must not stay until it expires, which sends no "Recovered"."""
    store, engine = make()
    events = engine.process(one("container"))
    events += engine.process(one("oom", 10, subject=WEB, message="killed"))
    events += engine.process(one("container", 100, OK))
    events += engine.sweep(at(300))
    assert pushes(events) == ["opened", "recovered"]
    # Another kill after "Recovered" was sent is news.
    assert pushes(engine.process(one("oom", 320, subject=WEB, message="killed"))) == ["reopened"]


def test_a_restart_in_the_middle(tmp_path: Path) -> None:
    path = f"{tmp_path}/db"
    topology = topo([box("web")], probes=[probe("cloud", container="web")])
    store = Store(path)
    Engine(store, NotifyRules(), service_of=topology.service_of).process(one("container"))
    store.close()
    store = Store(path)
    engine = Engine(store, NotifyRules(), service_of=topology.service_of)
    assert pushes(engine.process(one("probe", 60))) == []
    assert len(store.list_incidents()) == 1
    store.close()


# -- around the engine ----------------------------------------------------------------------


def test_a_waiting_push_takes_the_new_title() -> None:
    store, engine = make()
    outbox = Outbox(store, build_notifiers(NOTIFY, httpx.AsyncClient()), NotifyRules())
    [event] = engine.process(one("probe"))
    outbox.enqueue(event, not_before=datetime.now(UTC) + timedelta(hours=1))
    engine.process(one("container", 10))
    outbox.rewrite_held(1, send=False)
    [row] = store.held_notifications(datetime.now(UTC), 1)
    held = store._one("SELECT title, body FROM notifications WHERE id=?", (row.id,))
    assert held is not None
    assert held["title"] == "web: container exited with code 1"
    assert "affected: web, cloud" in held["body"]


async def test_the_evidence_has_each_unit_once(tmp_path: Path) -> None:
    class Units:
        asked: list[str] = []

        async def unit_properties(self, unit: str) -> dict[str, object]:
            self.asked.append(unit)
            return {}

    store, engine = make()
    for i, source in enumerate(("systemd", "systemd-restart", "journal")):
        engine.process(one(source, i, subject=WEB, message="boom"))
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    units = Units()
    collector = Collector(config, store, units=units)
    parts = await collector.collect(store.get_incident(1), at(10))
    assert parts["unit_state"].count(f"## {WEB}") == 1


async def test_the_journal_says_when_its_lines_were_written() -> None:
    now = datetime.now(UTC)
    lines = [
        {
            "unit": WEB,
            "identifier": "",
            "transport": "",
            "container": "",
            "message": "segfault" if i == 0 else "boom",
            "ts": str(int((now - timedelta(seconds=30 - i)).timestamp() * 1e6)),
        }
        for i in range(12)
    ]

    class Log:
        available = True

        async def entries(self, **query: Any) -> list[dict[str, str]]:
            return [e for e in lines if "grep" not in query or e["message"] == "segfault"]

    async def check(patterns: list[str]) -> Signal:
        settings = JournalSettings(patterns=patterns, errors_to_open=10)
        detector = JournalDetector(settings, Log(), Store(":memory:"))  # type: ignore[arg-type]
        [signal] = await detector.check()
        return signal

    burst = await check([])
    assert burst.since is not None
    assert abs((burst.since - (now - timedelta(seconds=28))).total_seconds()) < 0.01
    pattern = await check(["segfault"])
    assert pattern.since is not None
    assert abs((pattern.since - (now - timedelta(seconds=30))).total_seconds()) < 0.01


async def test_the_detectors_tell_the_topology_what_they_see(tmp_path: Path) -> None:
    class Units:
        async def list_services(self) -> list[UnitInfo]:
            return [UnitInfo(WEB, "active", "running", 0)]

        async def unit_state(self, unit: str) -> str:
            return "active"

    class Client:
        label = "engine"
        available = True

        async def ps(self) -> list[ContainerInfo]:
            return [box("web")]

        async def with_published_ports(self, found: list[ContainerInfo]) -> list[ContainerInfo]:
            return found

        async def inspect(self, name: str) -> dict[str, Any]:
            return {}

    config = Config.model_validate(
        {"server": {"state_dir": str(tmp_path)}, "probes": [{"name": "web", "url": URL}]}
    )
    async with httpx.AsyncClient() as client:
        monitor = Monitor(config, Store(":memory:"), client, units=Units())  # type: ignore[arg-type]
        for detector in monitor.detectors:
            if isinstance(detector, ContainerDetector):
                detector.client = Client()  # type: ignore[assignment]
            if isinstance(detector, ContainerDetector | UnitScanDetector):
                await detector.check()
    service_of = monitor.topology.service_of
    assert service_of("probe", "web") == service_of("container", "web")
    assert service_of("systemd", WEB) == service_of("container", "web")


# -- errors while the service starts again ---------------------------------------------------


@pytest.mark.parametrize("in_it", [False, True])
def test_errors_at_start_up_do_not_delay_recovered(in_it: bool) -> None:
    store, engine = make()
    events = engine.process(one("container"))
    if in_it:
        events += engine.process(one("journal", 5, since=1))
    events += engine.process(one("container", 60, OK))
    events += engine.process(one("journal", 70, since=65))
    events += engine.sweep(at(200))
    events += engine.process(one("journal", 210, since=65))  # still in the log's window
    assert pushes(events) == ["opened", "recovered"]
    assert store.get_incident(1).state is IncidentState.RECOVERED
    assert len(store.list_incidents()) == 1
    # Errors written after "Recovered" count.
    assert pushes(engine.process(one("journal", 500, since=490)))


def test_a_muted_incident_swallows_no_errors() -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(one("container", 60, OK))
    store.mute_incident(1, FOREVER)
    assert pushes(engine.process(one("journal", 70, since=50))) == ["opened"]


# -- two websites behind one container -------------------------------------------------------


def site(name: str, t: float, status: SignalStatus = FAIL) -> Signal:
    return one("probe", t, status, subject=name, message="HTTP 502")


def test_a_second_website_that_fails_later_is_told() -> None:
    store, engine = make()
    engine.process(site("wiki", 0))
    engine.process(site("wiki", 3590))
    assert pushes(engine.process(site("shop", 3600))) == ["opened"]


def test_a_second_website_after_a_recovery_is_told() -> None:
    store, engine = make()
    engine.process(site("wiki", 0))
    engine.process(site("wiki", 3600, OK))
    assert pushes(engine.process(site("shop", 3630))) == ["opened"]
    assert pushes(engine.sweep(at(3800))) == ["recovered"]


def test_websites_that_fail_together_are_one_incident() -> None:
    store, engine = make()
    engine.process(site("wiki", 0))
    assert pushes(engine.process(site("shop", 200))) == []
    assert len(store.list_incidents()) == 1


@pytest.mark.parametrize("back", [False, True])
def test_a_crashed_container_explains_its_websites(back: bool) -> None:
    store, engine = make()
    engine.process(one("container"))
    engine.process(site("wiki", 60))
    for t in range(300, 3600, 300):
        engine.process(site("wiki", t))
    if back:
        engine.process(one("container", 3500, OK))
    assert pushes(engine.process(site("shop", 3600))) == []
    assert len(store.list_incidents()) == 1


# -- a kill that is read late ----------------------------------------------------------------

DB = "db.service"


def kill(t: float) -> Signal:
    return one("oom", t, subject=DB, message="out of memory", marker="oom")


def test_a_late_kill_names_the_reason_of_the_recovery() -> None:
    store, engine = make()
    events = engine.process(one("systemd", subject=DB, message="unit entered failed state"))
    events += engine.process(one("systemd", 20, OK, subject=DB))
    events += engine.process(kill(40))
    recovered = engine.sweep(at(200))
    assert pushes(events) == ["opened"]
    assert [(e.kind.value, e.incident.title) for e in recovered] == [
        ("recovered", f"{DB}: out of memory")
    ]
    assert len(store.list_incidents()) == 1
    assert store.failing_keys(1) == []


@pytest.mark.parametrize("why", ["muted", "told"])
def test_a_late_kill_opens_its_own_incident(why: str) -> None:
    store, engine = make()
    engine.process(one("systemd", subject=DB, message="unit entered failed state"))
    engine.process(one("systemd", 20, OK, subject=DB))
    if why == "muted":
        store.mute_incident(1, FOREVER)
    else:
        engine.sweep(at(200))
    assert pushes(engine.process(kill(220))) == ["opened"]


def test_a_late_kill_does_not_hide_in_a_minor_incident() -> None:
    store, engine = make()
    engine.process(one("journal", subject=DB, message="12 errors in 5 min"))
    engine.process(one("journal", 900, OK, subject=DB))
    assert pushes(engine.process(kill(920))) == ["opened"]
