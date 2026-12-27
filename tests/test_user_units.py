"""Services of normal users (detectors/user_units.py), with made-up entries of the log."""

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import coverage
from monaitoring.config import NotifyRules
from monaitoring.config import SystemdDetector as Settings
from monaitoring.detectors import user_units
from monaitoring.detectors.systemd import is_ignored
from monaitoring.detectors.user_units import MESSAGE_IDS, MOST_OPEN, UserUnitsDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.host import Journal, JournalError
from monaitoring.models import IncidentState, Signal, SignalStatus, utcnow
from monaitoring.store import Store
from monaitoring.topology import Topology

BOOT = "a" * 32
WEB = "web.service (user 1000)"
KEY = f"systemd-user:{WEB}"
IDS = {kind: ident for ident, kind in MESSAGE_IDS.items()}


def entry(
    kind: str,
    ago: float = 120,
    unit: str = "web.service",
    uid: int = 1000,
    pid: str = "900",
    message: str = "",
) -> dict[str, str]:
    at = utcnow() - timedelta(seconds=ago)
    return {
        "MESSAGE_ID": IDS[kind],
        "MESSAGE": message,
        "_COMM": "systemd",
        "_UID": str(uid),
        "_PID": pid,
        "_SYSTEMD_UNIT": f"user@{uid}.service",
        "USER_UNIT": unit,
        "_BOOT_ID": BOOT,
        "ts": str(int(at.timestamp() * 1e6)),
    }


class Log:
    """journalctl: the matches of the user numbers and the window."""

    available = True

    def __init__(self, *entries: dict[str, str]) -> None:
        self.entries = list(entries)
        self.asked: list[dict[str, Any]] = []

    async def records(self, **query: Any) -> list[dict[str, str]]:
        self.asked.append(query)
        since = query["since"].timestamp() * 1e6 if query["since"] else 0
        users = {m.partition("=")[2] for m in query["matches"] if m.startswith("_UID=")}
        found = [e for e in self.entries if e["_UID"] in users and int(e["ts"]) >= since]
        return sorted(found, key=lambda e: int(e["ts"]))


class World:
    def __init__(
        self,
        *entries: dict[str, str],
        users: dict[int, bool] | None = None,
        store: Store | None = None,
        booted_ago: float = 86400,
        **settings: Any,
    ) -> None:
        self.log = Log(*entries)
        self.users: dict[int, bool] | None = {1000: True} if users is None else users
        self.running = frozenset({1000, 1001})
        self.now = 1000.0  # the monotonic clock
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.closed: list[tuple[str, str]] = []
        self.detector = UserUnitsDetector(
            Settings(**settings),
            self.log,  # type: ignore[arg-type]
            self.store,
            self._close,
            managers=lambda: (self.running, self.now),
            logind=self._logind,
            boot=f"{BOOT[:8]}-{BOOT[8:]}",
            booted=utcnow() - timedelta(seconds=booted_ago),
            clock=lambda: self.now,
        )

    async def _logind(self) -> dict[int, bool] | None:
        return self.users

    def _close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.closed.append((subject, note))
        self.engine.close_without_recovery(incident_id, key, subject, note, utcnow())

    async def check(self, wait: float = 1) -> list[tuple[Signal, list[Event]]]:
        """One check, as run_periodic does it. The list of user managers is newer."""
        self.now += wait
        signals = await self.detector.check()
        out = [(s, self.engine.process(s)) for s in signals]
        self.detector.handed_over()
        return out

    async def look(self) -> list[Signal]:
        """The first check reads the log; the next has a newer list of user managers."""
        first = await self.check()
        return [s for s, _ in [*first, *await self.check()]]


async def test_a_short_loop_right_after_a_login_waits_for_a_newer_list_of_managers() -> None:
    restarts = [entry(kind, ago=5) for _ in range(5) for kind in ("failed", "restart")]
    world = World(*restarts, entry("failed", ago=4))
    world.running = frozenset()  # from before the login; it must not look like a logout
    assert await world.check() == []
    world.running = frozenset({1000})
    [(signal, _)] = await world.check()
    assert signal.message == "restarting repeatedly"


async def test_a_failure_that_stays_for_a_minute_is_told_like_one_of_the_system() -> None:
    world = World(entry("failed", ago=5))
    assert await world.look() == []
    [(signal, [event])] = await world.check(wait=60)  # known for that long: the clock can jump
    assert (signal.key, signal.severity) == (KEY, "major")
    assert event.kind is EventKind.BASELINE or event.incident.title.startswith(f"{WEB}: ")
    assert signal.message == "unit was already failed when monaitoring started"
    assert signal.baseline
    assert signal.details["what_to_do"] == (
        "This belongs to the user with the number 1000; if you do not need it any more, press "
        "Resolve. As that user, run: systemctl --user status web.service"
    )
    [(_, events)] = await world.check()  # it still fails: a website of it may join it later
    assert [e.notify for e in events] == [False]


async def test_started_recovers_and_the_next_failure_is_told_again() -> None:
    world = World(entry("failed"))
    await world.look()
    world.log.entries.append(entry("started", ago=0))
    [(signal, _)] = await world.check()
    assert signal.status is SignalStatus.OK
    world.log.entries.append(entry("failed", ago=0))
    assert await world.check() == []  # not yet a minute
    [(signal, _)] = await world.check(wait=60)
    assert (signal.status, signal.message) == (SignalStatus.FAILING, "unit entered failed state")


async def test_three_planned_restarts_are_one_incident_until_they_end() -> None:
    world = World(entry("started", ago=600))
    await world.look()
    for _ in range(3):
        world.log.entries += [entry("failed", ago=0), entry("restart", ago=0)]
    world.log.entries.append(entry("started", ago=0))
    # At once: while it goes on, every check finds something new.
    [(signal, _)] = await world.check()
    assert (signal.key, signal.message) == (KEY, "restarting repeatedly")
    assert "Resolve" not in signal.details["what_to_do"]
    [(signal, [event])] = await world.check()  # "started" is not the end
    assert signal.status is SignalStatus.FAILING and not event.notify
    world.detector.cfg.restart_window_s = 0  # type: ignore[misc]
    [(signal, _)] = await world.check()
    assert signal.status is SignalStatus.OK


async def test_a_stop_by_a_person_ends_quietly_but_a_logout_keeps_it_open() -> None:
    world = World(entry("failed", ago=300))
    await world.look()
    world.log.entries.append(entry("stopped", ago=0))
    world.running = frozenset()  # a logout stops everything
    await world.check()
    await world.check(wait=61)
    assert world.closed == []
    world.running = frozenset({1000})
    assert await world.check() == []
    assert world.closed == [(WEB, "stopped by hand")]


async def test_what_fails_while_a_user_logs_out_is_never_told() -> None:
    world = World(entry("failed"))
    world.running = frozenset()
    assert await world.look() == []
    world.running = frozenset({1000})  # logged in again
    assert await world.check() == []


async def test_a_quick_login_after_a_logout_is_a_new_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No check saw the user without a systemd: only its process id is another one."""
    world = World(entry("failed", ago=300))
    await world.look()
    world.log.entries += [
        entry("failed", ago=2, unit="desktop.service"),  # while it was stopped
        entry("started", ago=0, unit="default.target", pid="901"),
    ]
    await world.check()
    assert await world.check(wait=60) == []
    assert world.closed == []
    monkeypatch.setattr(user_units, "NOT_HEARD", timedelta(0))
    await world.check()  # of the service that failed before, nothing was heard since
    assert world.closed == [(WEB, "nothing was heard of it since the user logged in again")]


async def test_after_resolve_and_a_restart_only_a_newer_failure_is_told() -> None:
    store = Store(":memory:")
    old = entry("failed")
    world = World(old, store=store)
    await world.look()
    world.engine.resolve_by_hand(1, utcnow())
    again = World(old, store=store)
    assert await again.look() == []
    again.log.entries.append(entry("failed", ago=0))
    await again.check()
    assert len(await again.check(wait=60)) == 1


async def test_a_kill_between_the_engine_and_the_save_neither_loses_nor_doubles() -> None:
    store = Store(":memory:")
    old = entry("failed")
    world = World(old, store=store)
    await world.check()
    world.now += 1
    for signal in await world.detector.check():
        world.engine.process(signal)  # and no handed_over()
    world.now += 1
    assert len(await world.detector.check()) == 1
    again = World(old, store=store)
    assert len(await again.look()) == 1  # sent again, into the same incident
    assert len(store.active_failing_keys("systemd-user:")) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"_BOOT_ID": "b" * 32},  # an earlier boot
        {"_SYSTEMD_UNIT": "user@1001.service"},  # written by another user's process
        {"_COMM": "logger"},
    ],
)
async def test_only_entries_of_this_boot_that_the_users_systemd_wrote(
    change: dict[str, str],
) -> None:
    assert await World(entry("failed") | change).look() == []


async def test_names_that_are_not_watched() -> None:
    health = "0" * 64 + "-1f2e.service"
    names = ["run-r1.service", health, "x" * 101 + ".service", "no name", "off.service", "a.scope"]
    world = World(*(entry("failed", unit=name) for name in names), ignore_units=["off.*"])
    assert await world.look() == []
    # Run by root, the health check of an unhealthy container opened a second incident.
    assert is_ignored(health, []) and is_ignored(f"libpod-healthcheck-{health}", [])
    ignored = World(entry("failed"), ignore_units=[WEB])
    assert await ignored.look() == []
    assert ignored.detector.not_watched(KEY)


@pytest.mark.parametrize(
    ("message", "told"),
    [
        ("Started [systemd-run] /bin/sh -c 'exit 1'.", False),
        ("Started web.service - [systemd-run] /bin/false.", False),
        ("Started /usr/bin/false.", False),  # before systemd 257
        ("Started web.service.", True),
        ("Started Backup - /data.", True),
    ],
)
async def test_a_command_of_systemd_run_is_not_told(message: str, told: bool) -> None:
    """With `--collect` it is gone as soon as it failed, and the log does not say that."""
    world = World(entry("started", ago=121, message=message), entry("failed"))
    assert len(await world.look()) == told
    # One that never got as far as "Started" (Type=oneshot) is described after its failure.
    text = message.replace("Started", "Failed to start")
    oneshot = World(entry("failed"), entry("not started", ago=119, message=text))
    assert len(await oneshot.look()) == told


async def test_the_hint_about_users_who_are_not_watched() -> None:
    world = World(users={1000: False})
    monitor: Any = SimpleNamespace(detectors=[world.detector])
    for running, hint in ((frozenset({1000}), True), (frozenset({42}), False)):
        world.running = running
        await world.check()
        row = coverage._of_users(monitor, "3 services")
        assert ("enable-linger" in row["fix"]) is hint


async def test_whose_services_are_read() -> None:
    users = {0: True, 998: True, 1000: False, 1001: True}
    for setting, watched in (("auto", {998, 1001}), (True, {998, 1000, 1001})):
        world = World(users=users, user_units=setting)
        await world.check()
        assert world.detector.users == watched
    nobody = World(users={1000: False})
    await nobody.check()
    assert nobody.log.asked == []
    nobody.users = {1000: True}  # lingering was switched on: the log of this boot is read
    nobody.log.entries += [entry("failed"), entry("failed", ago=0, unit="new.service")]
    assert await nobody.look() == []  # logind is asked again after 10 minutes
    assert len([s for s, _ in await nobody.check(wait=600)]) == 0
    both = [s for s, _ in await nobody.check(wait=60)]
    assert [s.baseline for s in both] == [True, False]  # one failed before monaitoring started
    nobody.users[1002] = True
    nobody.running |= {1002}  # that is what switching it on does: no 10 minutes
    await nobody.check()
    assert nobody.detector.users == {1000, 1002}


async def test_at_most_20_services_of_one_user_open_incidents() -> None:
    world = World(*(entry("failed", unit=f"s{i}.service") for i in range(MOST_OPEN + 3)))
    assert len(await world.look()) == MOST_OPEN
    await world.check()
    assert world.detector.left_out == 3


async def test_an_old_incident_ends_an_hour_after_a_boot_without_a_word_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    await World(entry("failed"), store=store).look()
    young = World(store=store, booted_ago=600)
    await young.check()
    same_boot = World(store=store, booted_ago=7200)  # the incident is newer than the boot
    await same_boot.check()
    assert young.closed == same_boot.closed == []
    monkeypatch.setattr(user_units, "NOT_HEARD", timedelta(0))
    later = World(store=store, booted_ago=0)  # booted after the incident was opened
    await later.check()
    assert [name for name, _ in later.closed] == [WEB]
    assert store.get_incident(1).state is IncidentState.RESOLVED


async def test_a_log_that_cannot_be_read_stops_nothing() -> None:
    world = World(entry("failed"))

    async def broken(**query: Any) -> list[dict[str, str]]:
        raise JournalError("journalctl gave no answer in 15 s")

    working, world.log.records = world.log.records, broken  # type: ignore[method-assign]
    assert await world.look() == []
    world.log.records = working  # type: ignore[method-assign]
    assert len(await world.look()) == 1


def test_its_log_its_crash_its_website_and_its_failure_are_one_service() -> None:
    topology = Topology(list, list, "myhost")
    sources = ("systemd-user", "journal", "crashes")
    assert {topology.service_of(s, WEB) for s in sources} == {f"unit:{WEB}"}


async def test_the_read_passes_the_checks_of_the_journal() -> None:
    seen: list[list[str]] = []

    async def output(argv: list[str], *args: int) -> Any:
        seen.append(argv)
        return SimpleNamespace(lines=[])

    journal = Journal("journalctl")
    journal._output = output  # type: ignore[method-assign]
    world = World()
    world.detector.journal = journal
    await world.check()
    assert "--boot=" + BOOT in seen[0] and "_UID=1000" in seen[0] and "_COMM=systemd" in seen[0]


class Bus:
    """logind, as far as it is asked."""

    def __init__(self, **kwargs: object) -> None:
        pass

    async def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    async def call(self, message: Any) -> Any:
        from dbus_fast import MessageType, Variant

        if message.member == "ListUsers":
            body: list[Any] = [[[1000, "somebody", "/u/1000"], [1001, "other", "/u/1001"]]]
        else:
            body = [Variant("b", message.path == "/u/1000")]
        return SimpleNamespace(message_type=MessageType.METHOD_RETURN, body=body)


async def test_logind_is_asked_for_numbers_and_lingering(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.undo()  # the stand-in of conftest.py
    monkeypatch.setattr("dbus_fast.aio.MessageBus", Bus)
    assert await user_units.read_lingering() == {1000: True, 1001: False}
