"""Containers of normal users (detectors/user_containers.py), from events as Podman writes them."""

import json
import sys
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import coverage
from monaitoring.config import ContainersDetector as Settings
from monaitoring.config import NotifyRules
from monaitoring.detectors import user_containers
from monaitoring.detectors.user_containers import FIELDS, UserContainersDetector
from monaitoring.engine import Engine, Event
from monaitoring.host import Journal
from monaitoring.models import IncidentState, Signal, SignalStatus, utcnow
from monaitoring.notifiers import render
from monaitoring.store import Store
from monaitoring.topology import Topology

BOOT = "a" * 32
WEB = "web (container, user 1000)"
KEY = f"user-container:{WEB}"


def event(
    what: str,
    ago: float = 120,
    name: str = "web",
    code: int | None = None,
    health: str = "",
    labels: dict[str, str] | None = None,
    uid: int = 1000,
    unit: str = "shell.service",
) -> dict[str, str]:
    at = utcnow() - timedelta(seconds=ago)
    return {
        "PODMAN_EVENT": what,
        "PODMAN_TYPE": "container",
        "PODMAN_NAME": name,
        "PODMAN_ID": f"id-{uid}-{name}",
        "PODMAN_IMAGE": "docker.io/library/alpine:3",
        "PODMAN_EXIT_CODE": "" if code is None else str(code),
        "PODMAN_LABELS": json.dumps(labels) if labels else "",
        "PODMAN_HEALTH_STATUS": health,
        "SYSLOG_IDENTIFIER": "podman",
        "_UID": str(uid),
        "_SYSTEMD_USER_UNIT": unit,
        "_BOOT_ID": BOOT,
        "ts": str(int(at.timestamp() * 1e6)),
    }


def run(*events: tuple[str, int | None], start: float = 600, **more: Any) -> list[dict[str, str]]:
    """A recorded order of events, one per second; `died` long after `start`."""
    out, ago = [], start
    for what, code in events:
        ago -= 200 if what == "died" else 1
        out.append(event(what, ago=ago, code=code, **more))
    return out


CRASH = (("create", None), ("init", None), ("start", None), ("died", 3), ("cleanup", None))


class Log:
    """journalctl: the matches of the event and the user, and the window."""

    available = True

    def __init__(self, *entries: dict[str, str]) -> None:
        self.entries = list(entries)
        self.asked: list[dict[str, Any]] = []

    async def records(self, **query: Any) -> list[dict[str, str]]:
        self.asked.append(query)
        since = query["since"].timestamp() * 1e6 if query["since"] else 0
        wanted: dict[str, set[str]] = {}
        for match in query["matches"]:
            name, _, value = match.partition("=")
            wanted.setdefault(name, set()).add(value)
        found = [
            e
            for e in self.entries
            if all(e[name] in values for name, values in wanted.items()) and int(e["ts"]) >= since
        ]
        return sorted(found, key=lambda e: int(e["ts"]))


class Units:
    """What the check of the services of users knows."""

    def __init__(self) -> None:
        self.users: frozenset[int] = frozenset({1000, 1001})
        self.running = frozenset({1000, 1001})
        self.failed: set[str] = set()
        self.now = 1000.0

    def managers(self) -> tuple[frozenset[int], float]:
        return self.running, self.now

    def login_at(self, number: int) -> None:
        return None

    def failed_near(self, number: int, unit: str, at: int, within_s: float) -> bool:
        return unit in self.failed


class World:
    def __init__(
        self, *entries: dict[str, str], store: Store | None = None, **settings: Any
    ) -> None:
        self.log = Log(*entries)
        self.units = Units()
        self.engine_ids: frozenset[str] = frozenset()
        self.store = store or Store(":memory:")
        self.topology = Topology(
            list, list, "myhost", container_units=lambda: self.detector.units_of
        )
        self.engine = Engine(self.store, NotifyRules(), service_of=self.topology.service_of)
        self.closed: list[str] = []
        self.detector = UserContainersDetector(
            Settings(**settings),
            self.units,  # type: ignore[arg-type]
            self.log,  # type: ignore[arg-type]
            self.store,
            self._close,
            engine_ids=lambda: self.engine_ids,
            boot=BOOT,
            booted=utcnow() - timedelta(days=1),
            clock=lambda: self.units.now,
        )

    def _close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.closed.append(note)
        self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())

    async def check(self, wait: float = 1) -> list[tuple[Signal, list[Event]]]:
        self.units.now += wait
        signals = await self.detector.check()
        out = [(s, self.engine.process(s)) for s in signals]
        self.detector.handed_over()
        return out

    async def look(self) -> list[Signal]:
        first = await self.check()
        return [s for s, _ in [*first, *await self.check()]]


async def test_a_crash_that_stays_for_a_minute_is_told_and_a_new_start_recovers() -> None:
    world = World(*run(*CRASH[:3]))
    assert await world.look() == []
    world.log.entries += [event("died", ago=0, code=3), event("cleanup", ago=0)]
    assert await world.look() == []  # not yet a minute
    [(signal, [opened])] = await world.check(wait=60)
    assert (signal.key, signal.severity) == (KEY, "major")
    assert opened.incident.title == f"{WEB}: container exited with code 3"
    assert signal.details["exit_code"] == 3
    assert signal.details["what_to_do"].endswith("As that user, run: podman logs web")
    world.log.entries.append(event("start", ago=0))
    await world.check()
    [(signal, _)] = await world.check(wait=60)
    assert signal.status is SignalStatus.OK
    world.log.entries.append(event("died", ago=0, code=1))
    await world.check()
    assert await world.check(wait=60) == []  # it had run for a moment only


async def test_the_summary_of_the_start_does_not_call_a_container_a_unit() -> None:
    world = World(*run(*CRASH))
    [signal] = await world.look()
    assert signal.baseline
    world.engine.process(signal)
    [event] = world.engine.sweep(utcnow() + timedelta(minutes=1))
    title, body, _ = render(event)
    assert title == "1 container was already broken when monaitoring started"
    assert body.endswith("can be listed in detectors.containers.ignore.")
    title, body, _ = render(replace(event, subjects=(WEB, "nginx.service")))
    assert title == "2 units and containers were already broken when monaitoring started"
    assert "detectors.containers.ignore or detectors.systemd.ignore_units" in body


async def test_stops_kills_jobs_that_somebody_watches_and_short_runs_are_not_crashes() -> None:
    stop = (("start", None), ("died", 137), ("cleanup", None))
    kill = (("start", None), ("kill", None), ("died", 143), ("cleanup", None))
    foreground = (("start", None), ("attach", None), ("died", 1), ("remove", 1))
    watched = (("start", None), ("attach", None), ("died", 1), ("cleanup", None))
    entries = [
        e
        for name, order in [("a", stop), ("b", kill), ("c", foreground), ("d", watched)]
        for e in run(*order, name=name)
    ]
    entries += [event("start", ago=130, name="e"), event("died", ago=120, name="e", code=3)]
    entries += [event("start", ago=600, name="f"), event("died", name="f")]  # 4.x: no code 0
    assert await World(*entries).look() == []


async def test_a_loop_of_automatic_restarts_is_one_incident_but_podman_restart_is_not() -> None:
    by_hand = [event("start", ago=900, name="m")]
    for i in range(3):  # `podman restart`: restart comes before died
        by_hand += [
            event(w, ago=60 - i * 9 - n, name="m", code=137 if w == "died" else None)
            for n, w in enumerate(("restart", "died", "start"))
        ]
    loop = [event("start", ago=20)]
    for i in range(3):
        loop += [
            event(w, ago=19 - i * 4 - n, code=5 if w == "died" else None)
            for n, w in enumerate(("died", "restart", "start"))
        ]
    world = World(*by_hand, *loop)
    world.units.running = frozenset()  # from before the login; it must not look like a logout
    assert await world.check() == []
    world.units.running = frozenset({1000})
    # Told at once: its newest event is never older than the list of logged-in users.
    world.log.entries.append(event("start", ago=0))
    [signal] = [s for s, _ in await world.check()]
    assert (signal.key, signal.message) == (KEY, "container restarted 3 times in 10 min")
    world.detector.cfg.restart_window_s = 0  # type: ignore[misc]
    [(signal, _)] = await world.check(wait=60)
    assert signal.status is SignalStatus.OK


async def test_unhealthy_is_told_once_until_it_was_healthy_again() -> None:
    store = Store(":memory:")
    sick = [
        event("start", ago=900),
        event("health_status", ago=40, health="unhealthy"),
        event("health_status", ago=10, health=""),  # says nothing
    ]
    world = World(*sick, store=store)
    [signal] = [s for s, _ in await world.check()]
    assert (signal.message, signal.severity) == ("container is unhealthy", "major")
    [incident] = store.list_incidents()
    store.set_state(incident.id, IncidentState.RESOLVED, utcnow())  # by hand
    again = event("health_status", ago=0, health="unhealthy")
    assert await World(*sick, again, store=store).look() == []  # also after a restart
    world.log.entries.append(event("health_status", ago=0, health="healthy"))
    await world.check()
    world.log.entries.append(event("health_status", ago=0, health="unhealthy"))
    [(signal, _)] = await world.check()
    assert signal.status is SignalStatus.FAILING
    world.log.entries.append(event("start", ago=0))  # restarted: not yet proven healthy
    await world.check()
    assert await world.check(wait=60) == []
    world.log.entries.append(event("health_status", ago=0, health="healthy"))
    [(signal, _)] = await world.check()
    assert signal.status is SignalStatus.OK


async def test_removal_and_a_stop_end_an_incident_without_recovered() -> None:
    world = World(*run(*CRASH), *run(*CRASH, name="old"))
    await world.look()
    world.log.entries.append(event("remove", ago=0, name="old"))
    world.log.entries.append(event("remove", ago=0))
    await world.check()
    world.log.entries += [event("start", ago=0), event("died", ago=0, code=3)]  # replaced
    await world.check(wait=61)
    await world.check(wait=61)
    assert world.closed == ["the container was removed"]  # "old" only: "web" crashed again
    world.log.entries.append(event("start", ago=0))
    world.log.entries.append(event("died", ago=0, code=143))
    await world.check()
    await world.check(wait=61)
    assert world.closed[1:] == ["the container was stopped"]


async def test_a_container_of_a_unit_tells_only_that_it_is_unhealthy() -> None:
    label = {"PODMAN_SYSTEMD_UNIT": "web.service"}
    world = World(*run(*CRASH, labels=label))
    assert await world.look() == []
    world.log.entries += [
        event("start", ago=0, labels=label),
        event("health_status", ago=0, health="unhealthy", labels=label),
    ]
    [(signal, _)] = await world.check()
    assert signal.cause_marker == "unit:web.service (user 1000)"
    assert world.topology.service_of("journal", WEB) == "unit:web.service (user 1000)"


async def test_the_unit_the_log_and_the_container_are_one_incident() -> None:
    world = World(*run(*CRASH, unit="job.service"))
    world.units.failed.add("job.service")
    unit = Signal(
        source="systemd-user",
        subject="job.service (user 1000)",
        status=SignalStatus.FAILING,
        message="unit entered failed state",
        cause_marker="unit:job.service (user 1000)",
    )
    world.engine.process(unit)
    await world.look()
    log_line = Signal(
        source="journal", subject=WEB, status=SignalStatus.FAILING, message="ERROR boom"
    )
    world.engine.process(log_line)
    [incident] = world.store.list_incidents()
    assert len(world.store.subjects_of(incident.id)) == 3


async def test_containers_that_people_work_in_and_ignored_ones_are_left_out() -> None:
    personal = [
        {"com.github.containers.toolbox": "true"},
        {"manager": "distrobox"},
        {"devcontainer.local_folder": "/home/me/code"},
    ]
    entries = [
        e for i, found in enumerate(personal) for e in run(*CRASH, name=f"p{i}", labels=found)
    ]
    entries += run(*CRASH, name="scratch") + run(*CRASH, name="tmp")
    assert await World(*entries, ignore=["scr*", "tmp (container, user 1000)"]).look() == []


async def test_a_container_that_an_engine_lists_belongs_to_that_check() -> None:
    world = World(*run(*CRASH))
    await world.look()
    world.engine_ids = frozenset({"id-1000-web"})
    assert await world.check() == []
    assert world.closed == ["watched through its engine"]


async def test_what_fails_at_a_logout_is_never_told_and_a_told_one_not_again() -> None:
    store = Store(":memory:")
    entries = run(*CRASH)
    world = World(*entries, store=store)
    world.units.running = frozenset()
    assert await world.look() == []
    world.units.running = frozenset({1000})
    assert await world.check() == []
    other = Store(":memory:")
    await World(*entries, store=other).look()
    [incident] = other.list_incidents()
    other.set_state(incident.id, IncidentState.RESOLVED, utcnow())
    assert await World(*entries, store=other).look() == []


async def test_an_incident_from_before_the_boot_ends_when_nothing_is_heard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    await World(*run(*CRASH), store=store).look()
    world = World(store=store)
    world.detector.booted = utcnow()
    await world.look()
    assert world.closed == []  # not an hour yet
    monkeypatch.setattr(user_containers, "NOT_HEARD", timedelta(0))
    await world.check()
    assert world.closed == ["nothing was heard of it since the computer started"]


async def test_one_user_cannot_speak_for_another_and_odd_text_breaks_nothing() -> None:
    entries = run(*CRASH)
    entries.append(event("remove", ago=0, uid=1001))  # their own "web"
    entries += run(*CRASH, name="x (container, user 0)") + run(*CRASH, name="n" * 101)
    odd = run(*CRASH, name="odd")
    for e in odd:
        e["PODMAN_LABELS"], e["PODMAN_EXIT_CODE"] = "[" * 100_000, e["PODMAN_EXIT_CODE"] and "x"
    forged = run(*CRASH, name="forged")
    for e in forged:
        e["SYSLOG_IDENTIFIER"] = "logger"
    [signal] = await World(*entries, *odd, *forged).look()
    assert signal.key == KEY


async def test_health_checks_of_the_whole_boot_are_never_read() -> None:
    world = World(*run(*CRASH), event("health_status", ago=3600, health="unhealthy", name="b"))
    await world.look()
    for query in world.log.asked:
        events = {m for m in query["matches"] if m.startswith("PODMAN_EVENT=")}
        assert events
        if "PODMAN_EVENT=health_status" in events:
            assert utcnow() - query["since"] < timedelta(minutes=11)


async def test_what_is_watched_counts_them_also_without_an_engine() -> None:
    world = World(event("start"))
    await world.look()
    assert world.detector.running == 1
    monitor = SimpleNamespace(
        detectors=[world.detector],
        containers=SimpleNamespace(sockets=["/x"], status=list, denied=list),
        config=SimpleNamespace(detectors=SimpleNamespace(containers=SimpleNamespace(enabled=True))),
        store=world.store,
        selfwatch=SimpleNamespace(failing=lambda name: False),
    )
    row = coverage._containers(monitor)  # type: ignore[arg-type]
    assert (row["state"], row["detail"]) == ("watching", "1 container of normal users")


async def test_long_labels_are_read_whole(tmp_path: Path) -> None:
    labels = json.dumps({"x": "y" * 3000, "manager": "distrobox"})
    line = {"PODMAN_LABELS": labels, "__REALTIME_TIMESTAMP": "1"}
    fake = tmp_path / "journalctl"
    fake.write_text(f"#!{sys.executable}\nprint({json.dumps(line)!r})\n")
    fake.chmod(0o755)
    matches = ("PODMAN_TYPE=container", "PODMAN_EVENT=health_status")
    [entry] = await Journal(str(fake)).records(
        fields=FIELDS, long=("PODMAN_LABELS",), matches=matches
    )
    assert entry["PODMAN_LABELS"] == labels
