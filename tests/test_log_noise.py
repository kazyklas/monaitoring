"""Log bursts: only new errors send a message (issue #50)."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections.abc import AsyncIterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import dashboard, digest
from monaitoring.app import Monitor
from monaitoring.config import Config
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.detectors import journal as journal_module
from monaitoring.detectors.journal import JournalDetector, container_line_is_error
from monaitoring.evidence import Collector
from monaitoring.host import Journal, JournalError
from monaitoring.logpatterns import pattern_hash, pattern_of
from monaitoring.logsources import covering_mutes, journal_matches, source_name
from monaitoring.models import (
    FOREVER,
    HostEvent,
    IncidentState,
    Severity,
    Signal,
    SignalStatus,
    utcnow,
)
from monaitoring.store import MIGRATIONS, PATTERNS_PER_SOURCE, Store, _split
from monaitoring.topology import Topology

from .conftest import live_server, raw_client

USER = "user@1000.service"


class Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = utcnow()
        monkeypatch.setattr(journal_module, "utcnow", lambda: self.now)


class Log:
    """What the journal got since the last read."""

    available = True

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.lines: list[dict[str, str]] = []
        self._ts = 0

    def add(self, message: str, n: int = 1, unit: str = "app.service", **fields: str) -> None:
        for _ in range(n):
            self._ts = max(self._ts + 1, int(self.clock.now.timestamp() * 1e6))
            entry = {"unit": unit, "identifier": "app", "transport": "journal", "container": ""}
            self.lines.append(entry | fields | {"message": message, "ts": str(self._ts)})

    async def entries(self, **query: Any) -> list[dict[str, str]]:
        since = (self.clock.now - timedelta(hours=2)).timestamp() * 1e6
        found = [e for e in self.lines if int(e["ts"]) >= since]
        if "grep" in query:
            found = [e for e in found if re.search(query["grep"], e["message"], re.IGNORECASE)]
        return found


class Settling:
    def __init__(self) -> None:
        self.on = True
        self.event = HostEvent(id=1, kind="boot", ts=utcnow(), detail="host boot")

    def quiet_for(self, severity: Severity, now: datetime) -> bool:
        return self.on

    def holding(self, now: datetime) -> bool:
        return self.on

    def settling_for(self, severity: object, now: datetime) -> bool:
        return self.on

    def night(self, now: datetime) -> None:
        return None

    def paused(self, now: datetime) -> None:
        return None

    def paused_by_hand(self, now: datetime) -> None:
        return None

    def ready(self, now: datetime) -> bool:
        return True

    def status(self, now: datetime) -> Any:
        return type("S", (), {"active": self.on, "cause": self.event if self.on else None})()

    def cause_of(self, now: datetime) -> HostEvent | None:
        return None


class World:
    """The detector, the engine and the outbox with a chat channel at the default severity
    and one that asks for `info`. Nothing is delivered: the queued messages are read."""

    def __init__(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        *,
        learning: bool = False,
        client: httpx.AsyncClient,
        holddown: int = 120,
        **journal: Any,
    ) -> None:
        config = Config.model_validate(
            {
                "server": {"state_dir": str(tmp_path)},
                "notify_rules": {"recovery_holddown_s": holddown},
                "notify": [
                    {"type": "ntfy", "name": "phone", "url": "http://ntfy.test/a"},
                    {
                        "type": "ntfy",
                        "name": "all",
                        "url": "http://ntfy.test/b",
                        "min_severity": "info",
                    },
                ],
            }
        )
        self.clock = Clock(monkeypatch)
        self.store = Store(tmp_path / "m.db")
        if not learning:
            self.store.start_learning(self.clock.now - timedelta(days=2))
        self.monitor = Monitor(config, self.store, client)
        self.log = Log(self.clock)
        self.settings = JournalSettings(**journal)
        self.restart()

    def restart(self) -> None:
        """A new detector over the same database, as after a crash."""
        self.detector = JournalDetector(
            self.settings,
            self.log,  # type: ignore[arg-type]
            self.store,
            redact=self.monitor.redact,
        )

    async def tick(self, minutes: float = 1, *, emit: bool = True) -> list[Signal]:
        self.clock.now += timedelta(minutes=minutes)
        signals = await self.detector.check()
        if emit:
            for signal in signals:
                await self.monitor.emit(signal)
            for event in self.monitor.engine.sweep(self.clock.now):
                self.monitor.dispatch(event)
        return signals

    async def burst(self, message: str, n: int = 10, **fields: str) -> list[Signal]:
        self.clock.now += timedelta(seconds=1)
        self.log.add(message, n, **fields)
        return await self.tick(0.1)

    async def calm(self, hours: float = 2) -> None:
        """Long enough for "Recovered" and for the incident to be resolved."""
        for _ in range(int(hours * 4)):
            await self.tick(15)

    def sent(self, name: str = "phone") -> list[tuple[str, str]]:
        rows = self.store._all(
            "SELECT kind, title FROM notifications WHERE notifier=? ORDER BY id", (name,)
        )
        return [(r["kind"], r["title"]) for r in rows]

    def incidents(self) -> list[tuple[str, str]]:
        found = self.store.list_incidents()
        return [(i.severity.value, i.title) for i in reversed(found)]

    def kinds(self, name: str = "phone") -> list[str]:
        return [kind for kind, _ in self.sent(name)]

    async def noise(self, minutes: int, *messages: tuple[str, int], **fields: str) -> None:
        """A check every minute with these lines (message, how many) before it."""
        for _ in range(minutes):
            for message, n in messages:
                self.log.add(message, n, **fields)
            await self.tick()

    def active(self) -> list[str]:
        states = [IncidentState.OPEN, IncidentState.DIAGNOSED]
        return [i.severity.value for i in self.store.list_incidents(states)]

    def known(self, source: str = "app.service") -> int:
        return len(self.store.journal_patterns(source, self.clock.now))


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as c:
        yield c


NEW = 'app.service: 10 new errors in 5 min: "cannot open the cache"'


async def test_a_new_error_is_sent_once_and_is_known_afterwards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("cannot open the cache")
    assert w.sent() == [("opened", NEW)]
    assert w.known() == 0  # saved with the next check, after the incident recorded it
    await w.tick()
    assert w.known() == 1
    await w.calm()
    assert [kind for kind, _ in w.sent()] == ["opened", "recovered"]
    await w.burst("cannot open the cache", 100)  # the same burst a second time
    await w.calm()
    assert [kind for kind, _ in w.sent()] == ["opened", "recovered"]
    assert w.incidents()[-1] == ("info", "app.service: 100 errors in 5 min")
    assert ("opened", "app.service: 100 errors in 5 min") in w.sent("all")


async def test_new_lines_are_found_in_a_noisy_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("the usual noise")
    await w.tick()
    await w.calm()
    w.log.add("the usual noise", 100)
    w.log.add("cannot open the cache", 10)
    await w.tick(0.1)
    assert w.sent()[-1] == ("opened", NEW)


async def test_a_few_new_lines_in_the_noise_are_no_news_and_stay_new(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("the usual noise")
    await w.tick()
    await w.calm()
    before = len(w.sent())
    w.log.add("the usual noise", 8)
    w.log.add("cannot open the cache", 2)
    await w.tick(0.1)
    await w.tick()
    assert len(w.sent()) == before
    assert w.incidents()[-1] == ("info", "app.service: 10 errors in 5 min")
    assert w.known() == 1
    assert pattern_hash("cannot open the cache") not in w.store.journal_patterns(
        "app.service", w.clock.now
    )


async def test_one_or_two_lines_are_not_learned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("cannot open the cache", 2)
    await w.calm()
    assert w.known() == 0
    await w.burst("cannot open the cache")
    assert w.sent() == [("opened", NEW)]


async def test_sources_whose_lines_never_look_the_same_get_quiet_after_three_messages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    for word in ("alpha", "beta", "gamma", "delta", "epsilon"):
        await w.burst(f"{word} went wrong")
        await w.tick()
        await w.calm()
    assert [k for k, _ in w.sent()].count("opened") == 3
    assert [s for s, _ in w.incidents()] == ["minor", "minor", "minor", "info", "info"]
    signal = w.store.signals_for(5)[0]
    assert signal.details == {"why": "noisy"}


async def test_a_crash_after_the_report_sends_nothing_twice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("cannot open the cache")
    w.restart()
    assert w.known() == 0
    await w.burst("cannot open the cache")
    await w.tick()
    assert len(w.sent()) == 1 and len(w.incidents()) == 1
    assert w.known() == 1


async def test_what_no_incident_recorded_is_not_learned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    w.log.add("cannot open the cache", 10)
    await w.tick(0.1, emit=False)  # the signal was lost (a crash, a full disk)
    await w.tick()
    assert w.known() == 0


async def test_the_learning_time_sends_nothing_and_survives_a_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    start = w.clock.now
    await w.burst("cannot open the cache")
    await w.tick()
    assert w.sent() == [] and w.known() == 1
    assert w.incidents() == [("info", "app.service: 10 errors in 5 min")]
    until = w.detector.learning_until(w.clock.now)
    assert until is not None and timedelta(hours=23) < until - start <= timedelta(hours=25)
    w.restart()
    await w.tick(60 * 23)
    await w.burst("another thing broke")
    assert w.sent() == []
    await w.tick()
    await w.tick(60)
    await w.calm()
    assert w.detector.learning_until(w.clock.now) is None
    await w.burst("cannot open the cache")  # learned
    assert w.sent() == []
    await w.calm()
    await w.burst("a third thing broke")
    assert [k for k, _ in w.sent()] == ["opened"]


async def test_a_learning_start_in_the_future_begins_again_now(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    w.store.start_learning(w.clock.now + timedelta(days=300))
    await w.tick()
    assert w.store.learning_started() == w.clock.now


async def test_known_bad_patterns_send_also_while_learning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    await w.burst("I/O error on sda", 1)
    assert w.sent() == [("opened", "app.service: logged 'I/O error'")]
    assert w.incidents() == [("major", "app.service: logged 'I/O error'")]


def unit_failed(w: World) -> Signal:
    return Signal(
        source="systemd",
        subject="app.service",
        status=SignalStatus.FAILING,
        message="unit failed",
        ts=w.clock.now,
    )


async def test_a_unit_that_fails_beside_known_errors_reads_like_an_opening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    await w.burst("cannot open the cache")
    opened = w.clock.now
    w.clock.now += timedelta(minutes=4)
    await w.monitor.emit(unit_failed(w))
    assert w.sent() == [("opened", "app.service: unit failed")]
    [incident] = w.store.list_incidents()
    assert incident.severity is Severity.MAJOR
    assert incident.down_since - opened > timedelta(minutes=3)


async def test_the_summary_of_a_settle_period_has_an_info_incident_that_got_worse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    settle = Settling()
    w.monitor.engine.settle = settle  # type: ignore[assignment]
    await w.burst("cannot open the cache")
    await w.burst("another noise", unit="other.service")
    assert w.sent() == []
    await w.monitor.emit(unit_failed(w))
    assert w.sent() == []
    settle.on = False
    await w.tick()
    [(kind, title)] = w.sent()
    assert kind == "baseline" and title.startswith("1 problem still failing")


async def test_known_lines_never_bring_a_recovered_incident_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("the usual noise")
    await w.tick()
    await w.tick(20)  # recovered, "Recovered" not sent yet
    await w.burst("the usual noise")
    assert [s for s, _ in w.incidents()] == ["minor", "info"]
    await w.tick(6)
    assert [k for k, _ in w.sent()] == ["opened", "recovered"]
    # Something new is one "Down again" of the old incident, and the info one ends.
    await w.burst("cannot open the cache")
    assert [k for k, _ in w.sent()] == ["opened", "recovered", "reopened"]
    active = w.store.list_incidents([IncidentState.OPEN])
    assert [i.severity for i in active] == [Severity.MINOR]


async def test_a_new_error_after_the_all_clear_is_sent_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("the first thing")
    await w.tick()
    await w.calm()
    await w.burst("the second thing")
    assert [k for k, _ in w.sent()] == ["opened", "recovered", "opened"]


async def test_the_history_gets_no_line_for_every_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    for word in ("the cache", "the cache", "the disk", "the cache"):
        await w.burst(f"cannot open {word}")
    assert len(w.store.signals_for(1)) == 1


@pytest.mark.parametrize("key", [f"journal:{USER}", "journal:app (user 1000)"])
async def test_a_mute_from_before_still_silences_what_a_user_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, key: str
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    w.store.set_mute(key, FOREVER)
    await w.burst("cannot open the cache", unit=USER, user_unit="app.scope", owner_uid="1000")
    await w.burst("I/O error", 1, unit=USER, user_unit="app.scope", owner_uid="1000")
    assert w.sent() == [] and w.sent("all") == []
    assert [i.muted for i in w.store.list_incidents()] == [True]


@pytest.mark.parametrize(
    ("pattern", "fields"),
    [
        (USER, {"unit": USER, "user_unit": "pipewire.service", "owner_uid": "1000"}),
        ("pipewire.service", {"unit": USER, "user_unit": "pipewire.service", "owner_uid": "1"}),
        ("docker.service", {"unit": "docker.service", "container": "web"}),
        ("session-*.scope", {"unit": "session-3.scope", "owner_uid": "1000"}),
        ("app (user 1000)", {"unit": "session-3.scope", "owner_uid": "1000"}),
    ],
)
async def test_ignore_units_matches_what_it_matched_before(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: httpx.AsyncClient,
    pattern: str,
    fields: dict[str, str],
) -> None:
    w = World(tmp_path, monkeypatch, client=client, ignore_units=[pattern])
    assert await w.burst("cannot open the cache", **fields) == []


@pytest.mark.parametrize(
    ("fields", "name"),
    [
        ({"unit": "", "transport": "kernel"}, "kernel"),
        ({"unit": "nginx.service"}, "nginx.service"),
        (
            {"unit": USER, "user_unit": "pipewire.service", "owner_uid": "1000"},
            "pipewire.service (user 1000)",
        ),
        (
            {"unit": USER, "user_unit": "app-org.a@12.service", "owner_uid": "1000"},
            "app (user 1000)",
        ),
        ({"unit": "run-p3335-i8544.scope", "identifier": "nix"}, "nix"),
        ({"unit": "systemd-coredump@3-12-0.service", "identifier": "nix"}, "nix"),
        ({"unit": "dbus-:1.2-org.a@0.service", "identifier": "a"}, "a"),
        (
            {"unit": "session-3.scope", "owner_uid": "1000", "identifier": "sudo"},
            "sudo (user 1000)",
        ),
        ({"unit": "session-3.scope", "identifier": ""}, "unknown"),
        ({"unit": "docker.service", "container": "web"}, "web (container)"),
        ({"unit": "libpod-12ab.scope", "container": "web"}, "web (container)"),
        ({"unit": "podman-web.service", "container": "web"}, "podman-web.service"),
        (
            {"unit": USER, "user_unit": "libpod-12.scope", "owner_uid": "1000", "container": "web"},
            "web (container, user 1000)",
        ),
    ],
)
def test_the_name_of_a_source(fields: dict[str, str], name: str) -> None:
    assert source_name({"identifier": "app", "transport": "journal"} | fields) == name


def test_only_a_container_of_the_system_joins_its_container() -> None:
    topology = Topology(lambda: [], lambda: [], "myhost")
    of = topology.service_of
    assert of("journal", "web (container)") == of("container", "web")
    assert of("journal", "web (container, user 1000)") is None
    assert of("journal", "nginx.service (user 1000)") == "unit:nginx.service (user 1000)"


def test_how_the_lines_of_a_source_are_read_again() -> None:
    assert journal_matches("kernel") == ("_TRANSPORT=kernel",)
    assert journal_matches("nginx.service") is None
    assert journal_matches("nix") == ("SYSLOG_IDENTIFIER=nix",)
    assert journal_matches("a.service (user 1000)") == (
        "_SYSTEMD_USER_UNIT=a.service",
        "_SYSTEMD_OWNER_UID=1000",
        "+",
        "USER_UNIT=a.service",
        "_UID=1000",
        "_COMM=systemd",
    )
    assert journal_matches("web (container)") == ("CONTAINER_NAME=web",)
    assert covering_mutes("journal:web (container, user 7)") == ("journal:user@7.service",)
    assert covering_mutes("journal:web (container)") == (
        "journal:docker.service",
        "journal:podman.service",
        "journal:containerd.service",
    )
    assert covering_mutes("journal:nginx.service") == ()
    assert covering_mutes("probe:x (user 7)") == ()
    assert covering_mutes("container:web (container)") == ()


async def test_journalctl_gets_each_match_as_one_checked_argument(tmp_path: Path) -> None:
    exe, args = tmp_path / "journalctl", tmp_path / "args"
    exe.write_text(f'#!/bin/sh\nfor a in "$@"; do echo "$a" >> {args}; done\n')
    exe.chmod(0o755)
    journal = Journal(str(exe))
    await journal.read(since=utcnow(), matches=("SYSLOG_IDENTIFIER=--flush; rm x",))
    assert "SYSLOG_IDENTIFIER=--flush; rm x" in args.read_text().splitlines()
    for bad in ("MESSAGE=x", "SYSLOG_IDENTIFIER=a\nb", "--rotate", "CONTAINER_NAME="):
        with pytest.raises(ValueError):
            await journal.read(since=utcnow(), matches=(bad,))


async def test_evidence_reads_the_lines_of_a_log_source(tmp_path: Path) -> None:
    asked: list[dict[str, Any]] = []
    states: list[str] = []

    class Reader:
        available = True

        async def read(self, **kw: Any) -> list[str]:
            asked.append(kw)
            return ["a line"]

    class Units:
        async def unit_properties(self, unit: str) -> dict[str, object]:
            states.append(unit)
            return {}

    store = Store(":memory:")
    incident = store.create_incident(
        fingerprint="f",
        title="t",
        severity=Severity.MINOR,
        opened_at=utcnow(),
        key="journal:kernel",
        subject="kernel",
        message="m",
        cause_marker=None,
        user_state=None,
    )
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    collector = Collector(config, store, journal=Reader(), units=Units())  # type: ignore[arg-type]
    parts = await collector.collect(incident, utcnow())
    assert "## kernel\na line" in parts["unit_logs"]
    assert asked[0]["matches"] == ("_TRANSPORT=kernel",) and "unit" not in asked[0]
    assert states == []


async def test_evidence_goes_on_after_a_name_journalctl_cannot_take(tmp_path: Path) -> None:
    exe = tmp_path / "journalctl"
    exe.write_text("#!/bin/sh\necho a line\n")
    exe.chmod(0o755)
    store = Store(":memory:")
    long = "x" * 300
    incident = store.create_incident(
        fingerprint="f",
        title="t",
        severity=Severity.MINOR,
        opened_at=utcnow(),
        key=f"journal:{long}",
        subject=long,
        message="m",
        cause_marker=None,
        user_state=None,
    )
    signal = Signal(source="journal", subject="kernel", status=SignalStatus.FAILING, message="m")
    store.touch_subject(incident.id, signal.key, signal.subject, signal)
    config = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    collector = Collector(config, store, journal=Journal(str(exe)))
    logs = (await collector.collect(incident, utcnow()))["unit_logs"]
    assert "(the system log could not be read)" in logs and "## kernel\na line" in logs


USUAL = ("the usual noise", 3)


async def usual_world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, **options: Any
) -> World:
    """A source that writes the same error all day, which is known."""
    w = World(tmp_path, monkeypatch, client=client, **options)
    await w.burst("the usual noise")
    await w.noise(30, USUAL)
    await w.calm()
    w.store._conn.execute("DELETE FROM notifications")
    w.store._conn.execute("DELETE FROM incidents")
    return w


@pytest.mark.parametrize("holddown", [0, 90])
async def test_constant_known_noise_does_not_keep_an_incident_about_new_errors_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, holddown: int
) -> None:
    w = await usual_world(tmp_path, monkeypatch, client, holddown=holddown)
    await w.noise(10, USUAL)
    w.log.add("cannot open the cache", 10)
    await w.noise(30, USUAL)
    assert w.kinds() == ["opened", "recovered"]
    assert w.active() == ["info"]  # the noise that goes on has its own
    w.log.add("the disk is read-only", 10)
    await w.noise(1, USUAL)
    assert w.kinds()[:2] == ["opened", "recovered"] and len(w.kinds()) == 3
    assert w.kinds()[2] in ("opened", "reopened")
    assert "the disk is read-only" in w.sent()[2][1]
    assert w.active() == ["minor"]


async def test_one_harmless_line_now_and_then_does_not_keep_an_incident_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, errors_to_open=20)
    w.log.add("cannot open the cache", 20)
    for _ in range(90):  # 30 min, a line every 20 s: 15 in 5 min
        w.log.add("a harmless thing")
        await w.tick(1 / 3)
    assert w.kinds() == ["opened", "recovered"]


async def test_a_known_bad_pattern_in_constant_noise_recovers_and_is_told_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = await usual_world(tmp_path, monkeypatch, client)
    w.log.add("I/O error")
    await w.noise(30, USUAL)
    assert w.kinds() == ["opened", "recovered"]
    [pattern_incident] = [i for i in w.store.list_incidents() if i.severity is Severity.MAJOR]
    messages = [s.message for s in w.store.signals_for(pattern_incident.id)]
    assert "not logged for 15 min" in messages
    w.log.add("I/O error")
    await w.noise(1, USUAL)
    assert len(w.kinds()) == 3


async def test_noise_that_came_and_went_is_not_counted_as_flapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    """Known noise around the limit opens and ends its quiet incident again and again. A real
    error in it is an opening, and its end is told as soon as any other."""
    w = await usual_world(tmp_path, monkeypatch, client, quiet_s=60)
    for _ in range(4):
        await w.burst("the usual noise")
        await w.tick(7)
    await w.burst("the usual noise")
    [noise] = w.store.list_incidents()
    assert noise.flapping and noise.severity is Severity.INFO and w.sent() == []
    for _ in range(2):
        w.log.add("I/O error")
        await w.noise(10)
    assert w.kinds() == ["opened", "recovered", "reopened", "recovered"]


@pytest.mark.parametrize("restarted", [False, True])
async def test_new_errors_that_go_on_are_not_called_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, restarted: bool
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    new = ("cannot open the cache", 3)
    w.log.add("cannot open the cache", 10)
    await w.noise(5, new)
    if restarted:
        w.restart()
    await w.noise(40, new)
    assert w.kinds() == ["opened"] and w.active() == ["minor"]
    [incident] = w.store.list_incidents()
    assert not [s for s in w.store.signals_for(incident.id) if s.status is SignalStatus.OK]
    await w.noise(30)
    assert w.kinds() == ["opened", "recovered"]
    recovery = w.store.signals_for(incident.id)[-1]
    assert recovery.message == "fewer than 10 such errors in 5 min, for 15 min"


async def test_a_unit_that_is_down_for_hours_gets_no_history_line_every_quiet_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = await usual_world(tmp_path, monkeypatch, client)
    await w.monitor.emit(unit_failed(w))
    for _ in range(180):
        w.log.add("the usual noise", 3)
        await w.tick()
        await w.monitor.emit(unit_failed(w))
    [incident] = w.store.list_incidents()
    logged = [s for s in w.store.signals_for(incident.id) if s.source == "journal"]
    assert 1 <= len(logged) <= 5 and all(s.status is SignalStatus.FAILING for s in logged)
    assert w.store.failing_keys(incident.id) == ["systemd:app.service"]


def unit_ok(w: World) -> Signal:
    return unit_failed(w).model_copy(update={"status": SignalStatus.OK, "message": "active"})


async def test_known_errors_before_each_failure_do_not_hide_that_a_unit_flaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = await usual_world(tmp_path, monkeypatch, client)
    for _ in range(6):
        w.log.add("the usual noise", 12)
        await w.tick(0.5)  # before the failure
        await w.monitor.emit(unit_failed(w))
        await w.tick(0.5)
        await w.monitor.emit(unit_ok(w))
        await w.tick(3)  # "Recovered" is sent
    kinds = w.kinds()
    assert kinds.count("opened") == 1 and "flapping" in kinds, kinds
    assert len(kinds) <= 4, kinds


@pytest.mark.parametrize("first_again", ["log", "unit"])
async def test_new_errors_after_an_info_incident_are_down_again_of_the_old_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, first_again: str
) -> None:
    w = await usual_world(tmp_path, monkeypatch, client)
    await w.monitor.emit(unit_failed(w))
    w.log.add("cannot open the cache", 12)
    await w.tick()
    await w.monitor.emit(unit_ok(w))
    await w.tick(16)  # the log is quiet long enough
    await w.tick(3)
    assert w.kinds() == ["opened", "recovered"]
    w.log.add("the usual noise", 12)
    await w.tick()
    assert w.active() == ["info"]
    if first_again == "log":
        w.log.add("the disk is read-only", 12)
        await w.tick()
    await w.monitor.emit(unit_failed(w))
    assert w.kinds() == ["opened", "recovered", "reopened"]
    assert w.active() == ["major"]


async def test_what_the_learning_time_teaches_is_saved_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    await w.burst("cannot open the cache")
    w.restart()  # before the next check
    assert w.known() == 1


@pytest.mark.parametrize("unit", ["docker.service", "podman.service", "containerd.service"])
async def test_a_mute_of_a_container_engine_still_covers_its_containers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient, unit: str
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    w.store.set_mute(f"journal:{unit}", FOREVER)
    await w.burst("ERROR cannot open the cache", unit=unit, container="web")
    await w.burst("ERROR I/O error", 1, unit=unit, container="web")
    assert w.sent() == [] and w.sent("all") == []


class TimedLog(Log):
    """Reads only the time asked for, and fails for a window longer than `limit`."""

    limit = timedelta(days=1)

    async def entries(self, **query: Any) -> list[dict[str, str]]:
        if "grep" in query:
            return []
        since, until = query["since"], query["until"]
        if until - since > self.limit:
            raise JournalError("no answer in 15 s")
        low, high = since.timestamp() * 1e6, until.timestamp() * 1e6
        return [e for e in self.lines if low <= int(e["ts"]) < high]


async def test_a_burst_cut_in_two_by_a_read_in_pieces_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    log = TimedLog(w.clock)
    w.log = log
    w.restart()
    await w.tick(0.5)
    log.limit = timedelta(0)  # the log cannot be read
    start = w.clock.now
    for i in range(14):  # a line every 10 s, so that every border of pieces is inside
        w.clock.now = start + timedelta(minutes=2, seconds=10 * i)
        log.add("cannot open the cache")
    w.clock.now = start
    for _ in range(20):
        await w.tick(0.5)
    log.limit = timedelta(seconds=90)
    for _ in range(40):
        await w.tick(0.5)
    [title] = [t for k, t in w.sent() if k == "opened" and "app.service" in t]
    assert re.fullmatch(r'app\.service: 1\d new errors in 5 min: "cannot open the cache"', title)


def test_patterns_ignore_what_changes() -> None:
    same = [
        'Failed to start job 17 at /run/a/b: "x" (pid=4)',
        'failed to   start job 99 at /var/c: "another text" (pid=12345)\nsecond line',
    ]
    assert len({pattern_hash(m) for m in same}) == 1
    a = "device 8d2b1c1e-9f0a-4b7e-a0d1-0123456789ab gone"
    assert pattern_of(a) == "device # gone"
    assert pattern_of("can't open 'a b' now, can't") == "can't open \"\" now, can't"
    assert pattern_of("cannot open the disk") != pattern_of("cannot open the cache")
    assert len(pattern_of("word " * 100)) == 80
    long = 'payload "' + "a b " * 500
    assert pattern_of(long + '" end') == pattern_of('payload "' + "c d " * 900)


@pytest.mark.parametrize(
    "shape", ['"', "'", " '", "`", "a/", "a1 ", "(", "x" * 100 + " ", "a'", " ", "\n"]
)
def test_the_time_for_a_pattern_has_a_limit(shape: str) -> None:
    text = (shape * (65_536 // len(shape) + 1))[:65_536]
    started = time.perf_counter()
    for _ in range(2000):  # as many lines as one read gives
        pattern_hash(text)
    assert time.perf_counter() - started < 5  # about 0.2 s on a desktop; CI is slow


async def test_the_quoted_line_is_redacted_before_it_is_cut(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    line = "cannot connect " + "to it " * 15 + "postgres://bob:" + "hunter" * 30 + "@192.0.2.1/db"
    await w.burst(line)
    [(_, title)] = w.sent()
    assert "hunter" not in title and title.startswith("app.service: 10 new errors")
    assert "hunter" not in json.dumps([s.message for s in w.store.signals_for(1)])


def test_known_kinds_are_limited_and_forgotten() -> None:
    store, now = Store(":memory:"), utcnow()
    store.save_journal_patterns([("a", "old")], now - timedelta(days=36))
    assert store.journal_patterns("a", now) == {}
    store.save_journal_patterns([("a", "monthly")], now - timedelta(days=34))
    store.save_journal_patterns([("a", str(i)) for i in range(PATTERNS_PER_SOURCE - 1)], now)
    assert len(store.journal_patterns("a", now)) == PATTERNS_PER_SOURCE
    store.save_journal_patterns([("a", "one more")], now)
    found = store.journal_patterns("a", now)
    assert len(found) == PATTERNS_PER_SOURCE and "monthly" not in found
    for i in range(45):
        rows = [(f"s{i}", str(n)) for n in range(PATTERNS_PER_SOURCE)]
        store.save_journal_patterns(rows, now)
    assert store._all("SELECT COUNT(*) AS n FROM journal_patterns")[0]["n"] == 20_000
    store.prune(now + timedelta(days=36), probe_days=1, probe_hourly_days=1, incident_days=30)
    assert store._all("SELECT COUNT(*) AS n FROM journal_patterns")[0]["n"] == 0


async def test_a_known_line_is_written_at_most_once_a_day(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client)
    await w.burst("the usual noise")
    await w.tick()
    await w.calm()
    writes: list[int] = []
    real = w.store.save_journal_patterns

    def counted(rows: list[tuple[str, str]], now: datetime) -> None:
        writes.extend([len(rows)] if rows else [])
        real(rows, now)

    monkeypatch.setattr(w.store, "save_journal_patterns", counted)
    for _ in range(5):
        await w.burst("the usual noise")
        await w.tick()
    assert writes == []
    await w.calm(25)
    await w.burst("the usual noise")
    await w.tick()
    assert writes == [1]


async def test_info_is_quiet_on_the_dashboard_and_one_line_in_the_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: httpx.AsyncClient
) -> None:
    w = World(tmp_path, monkeypatch, client=client, learning=True)
    for i in range(10):
        await w.burst("some noise", unit=f"s{i}.service")
    now = w.clock.now
    view = dashboard.overview(w.store, now, [], [], None, False)
    assert (view.status, view.open_count, view.headline, view.incidents) == ("ok", 0, None, [])
    assert view.services == [] and view.quiet_log_sources == 10
    title, body, data = digest.build(
        w.store, now, vitals=None, certs={}, cert_warn_days=14, disk_warn_percent=90
    )
    assert title == "Daily digest: all good"
    assert "No incidents in the last 24 h." in body
    assert "Known log errors: 10 bursts from 10 sources" in body
    assert "s1.service" not in body
    assert data["incidents"] == [] and data["open"] == [] and len(data["info"]) == 10
    w.store.set_mute("journal:s1.service", FOREVER)
    assert dashboard.overview(w.store, now, [], [], None, False).quiet_log_sources == 9
    # The unit fails for real: now it is a tile, and down.
    await w.monitor.emit(
        Signal(
            source="journal",
            subject="s2.service",
            status=SignalStatus.FAILING,
            message="10 new errors",
            severity=Severity.MINOR,
            ts=now,
        )
    )
    view = dashboard.overview(w.store, now, [], [], None, False)
    assert view.open_count == 1
    assert [(s.name, s.status) for s in view.services] == [("s2.service", "down")]


def test_a_unit_with_known_errors_is_not_down_but_a_failing_info_probe_is() -> None:
    store, now = Store(":memory:"), utcnow()
    for key, subject in (("journal:web.service", "web.service"), ("probe:shop", "shop")):
        store.create_incident(
            fingerprint=key,
            title=key,
            severity=Severity.INFO,
            opened_at=now,
            key=key,
            subject=subject,
            message="m",
            cause_marker=None,
            user_state=None,
        )
    [shop] = dashboard.services(store, now, [("shop", "http://192.0.2.1/")], [])
    assert (shop.name, shop.status) == ("shop", "down")
    # The page of a log source can still be opened.
    every = dashboard.services(store, now, [], [], pages=True)
    assert {s.name: s.status for s in every} == {"shop": "down", "web.service": "ok"}


async def test_no_model_is_asked_about_info_by_itself(tmp_path: Path) -> None:
    config = Config.model_validate(
        {
            "server": {"state_dir": str(tmp_path)},
            "models": {
                "default": {"provider": "openai", "base_url": "http://192.0.2.1", "model": "m"}
            },
        }
    )
    asked: list[int] = []
    async with live_server(config) as live:
        live.monitor.start_investigation = lambda i, **kw: asked.append(i)  # type: ignore[method-assign,assignment,func-returns-value]
        signal = Signal(
            source="journal",
            subject="a.service",
            status=SignalStatus.FAILING,
            message="10 errors in 5 min",
            severity=Severity.INFO,
        )
        await live.monitor.emit(signal)
        assert asked == []
        await live.monitor.emit(signal.model_copy(update={"severity": Severity.MINOR}))
        assert asked == [1]
        async with raw_client() as http:
            rows = (await http.get(f"{live.url}/api/incidents")).json()
            assert [r["severity"] for r in rows] == ["minor"]


@pytest.mark.parametrize("version", [12, 13])
def test_an_older_database_gets_the_table_of_patterns(tmp_path: Path, version: int) -> None:
    old = sqlite3.connect(tmp_path / "m.db")
    for step in MIGRATIONS[:version]:
        for statement in _split(step):
            old.execute(statement)
    old.execute("DELETE FROM cleanups")  # earlier cleanups finished long ago
    old.execute(f"PRAGMA user_version={version}")
    old.commit()
    old.close()
    store = Store(tmp_path / "m.db")
    assert store.schema_version() == len(MIGRATIONS)
    # Step 13 asks for the second cleanup of saved texts; from 13 only the patterns are new.
    marks = {r[0] for r in store._all("SELECT name FROM cleanups")}
    assert ("redact" in marks) is (version == 12)
    store.save_journal_patterns([("a", "b")], utcnow())
    assert store.learning_started() is None
    assert store.list_incidents([IncidentState.OPEN]) == []
    store.close()


# -- bursts, patterns and the level of container lines -----------------------------------


class FakeEntries:
    available = True

    def __init__(self) -> None:
        self.errors: list[dict[str, str]] = []
        self.matches: list[dict[str, str]] = []

    async def entries(self, **kw: Any) -> list[dict[str, str]]:
        return self.matches if kw.get("grep") else self.errors


def _entry(unit: str, msg: str, ts: int) -> dict[str, str]:
    return {
        "unit": unit,
        "identifier": unit.split(".")[0],
        "transport": "journal",
        "message": msg,
        "ts": str(ts),
    }


async def test_journal_detects_bursts_and_patterns_once() -> None:
    store = Store(":memory:")
    j = FakeEntries()
    det = JournalDetector(JournalSettings(errors_to_open=3), j, store)  # type: ignore[arg-type]
    j.errors = [_entry("backup.service", "boom", i) for i in range(1, 4)]
    j.matches = [_entry("finance.service", "Name or service not known", 10)]
    signals = await det.check()
    by_key = {s.key: s for s in signals}
    assert by_key["journal:backup.service"].message == "3 errors in 5 min"
    assert by_key["journal:finance.service"].cause_marker == "dns"
    # The same entries again (poll overlap) are not counted twice.
    signals = await det.check()
    assert "journal:finance.service" not in {s.key for s in signals}
    assert {s.key: s for s in signals}["journal:backup.service"].message == "3 errors in 5 min"


async def test_journal_ignores_monaitoring_itself() -> None:
    j = FakeEntries()
    det = JournalDetector(JournalSettings(errors_to_open=1), j, Store(":memory:"))  # type: ignore[arg-type]
    j.errors = [_entry("monaitoring.service", "x", 1)]
    assert await det.check() == []


def _ctr(unit: str, name: str, msg: str, ts: int) -> dict[str, str]:
    return _entry(unit, msg, ts) | {"identifier": name, "container": name}


# Lines as Podman's journald driver wrote them on a real host (all at priority err).
CONTAINER_NOISE = [
    'INFO:     10.88.0.1:52814 - "GET /api/healthz HTTP/1.1" 200 OK',
    '2026-12-22 17:38:07,110 INFO uvicorn.access: 10.0.2.100 - "GET /api/error HTTP/1.1" 200',
    "\x1b[32m[INFO]\x1b[0m setup plugin alembic.autogenerate.schemas",
    "2026-12-22 17:38:07 WARNING app.garmin: POST token: ConnectError (no error yet)",
    'time="2026-12-22T17:38:07Z" level=info msg="connected" error_count=0',
    '{"level":"debug","msg":"error budget fine"}',
    "2026-12-22 17:38:07.111 CET [1] LOG:  listening on IPv4 address 0.0.0.0, port 5432",
    '  File "/app/app/worker.py", line 186, in run_job',
    "Connection to localhost (::1) 8080 port [tcp/http-alt] succeeded!",
    "",
]


CONTAINER_ERRORS = [
    "2026-12-22 17:38:07,110 ERROR coach.worker: job 412 strava_sync failed",
    "\x1b[31m[ERROR]\x1b[0m [ComfyUI-Manager] PyTorch is not installed",
    "2026-12-22 17:38:07.110 CET [77] FATAL:  terminating connection",
    "s6-linux-init-shutdown: fatal: unable to talk to shutdownd",
    'time="2026-12-22T17:38:07Z" level=error msg="cannot open db"',
    '{"level":"error","msg":"upstream gone"}',
    "Traceback (most recent call last):",
    "panic: runtime error: index out of range",
    "Error: listen EADDRINUSE: address already in use :::3000",
]


@pytest.mark.parametrize("line", CONTAINER_NOISE)
def test_container_lines_below_error_level_are_not_errors(line: str) -> None:
    assert not container_line_is_error(line)


@pytest.mark.parametrize("line", CONTAINER_ERRORS)
def test_container_lines_at_error_level_are_errors(line: str) -> None:
    assert container_line_is_error(line)


async def test_journal_reads_the_level_of_container_lines() -> None:
    """Podman's journald driver logs a container's stderr at priority err, so health-check
    access logs opened "N errors in 5 min" incidents for healthy containers."""
    j = FakeEntries()
    det = JournalDetector(JournalSettings(errors_to_open=3), j, Store(":memory:"))  # type: ignore[arg-type]
    health = 'INFO:     10.88.0.1:52814 - "GET /api/healthz HTTP/1.1" 200 OK'
    j.errors = [_ctr("podman-api.service", "api", health, i) for i in range(1, 50)]
    j.errors += [_entry("backup.service", "plain unit lines still count", i) for i in range(50, 53)]
    keys = {s.key for s in await det.check()}
    assert keys == {"journal:backup.service"}
    j.errors = [
        _ctr("podman-api.service", "api", f"ERROR app: job {i} failed", 100 + i) for i in range(3)
    ]
    by_key = {s.key: s for s in await det.check()}
    assert by_key["journal:podman-api.service"].message == "3 errors in 5 min"


@pytest.mark.parametrize(("mode", "opens"), [("count", True), ("ignore", False)])
async def test_container_stderr_count_and_ignore(mode: str, opens: bool) -> None:
    j = FakeEntries()
    cfg = JournalSettings(errors_to_open=3, container_stderr=mode)  # type: ignore[arg-type]
    det = JournalDetector(cfg, j, Store(":memory:"))  # type: ignore[arg-type]
    lines = ["INFO ok", "ERROR bad", "ERROR worse"]
    j.errors = [_ctr("podman-api.service", "api", m, i) for i, m in enumerate(lines, 1)]
    j.matches = [_ctr("podman-db.service", "db", "Out of memory", 9)]
    keys = {s.key for s in await det.check()}
    assert ("journal:podman-api.service" in keys) is opens
    assert "journal:podman-db.service" in keys  # patterns apply in every mode
