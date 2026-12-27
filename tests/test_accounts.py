"""New users and new administrator rights (detectors/accounts.py)."""

import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import coverage
from monaitoring.config import AccountsDetector as Settings
from monaitoring.config import NotifyRules, SettleConfig, parse_config_text
from monaitoring.detectors import accounts as accounts_module
from monaitoring.detectors.accounts import AccountsDetector
from monaitoring.detectors.logins import switched_off
from monaitoring.engine import Engine, EventKind
from monaitoring.models import Severity, Signal, has_happened, utcnow
from monaitoring.redact import Redactor
from monaitoring.settle import Settle
from monaitoring.store import Store
from tests.conftest import live_server

NOLOGIN = "/usr/sbin/nologin"


class Host:
    """The files of a computer, written by the test."""

    def __init__(self, root: Path) -> None:
        self.root = root
        (root / "etc").mkdir()
        self.users = {"root": (0, 0, "/bin/bash"), "daemon": (1, 1, NOLOGIN)}
        self.groups: dict[str, tuple[int, str]] = {
            "root": (0, ""),
            "sudo": (27, ""),
            "docker": (998, ""),
            "disk": (6, ""),
        }
        self.write()

    def add(self, name: str, uid: int = 1000, gid: int = 1000, shell: str = "/bin/bash") -> None:
        self.users[name] = (uid, gid, shell)
        self.write()

    def join(self, group: str, members: str) -> None:
        self.groups[group] = (self.groups[group][0], members)
        self.write()

    def write(self) -> None:
        passwd = "".join(f"{n}:x:{u}:{g}::/home/{n}:{s}\n" for n, (u, g, s) in self.users.items())
        group = "".join(f"{n}:x:{g}:{m}\n" for n, (g, m) in self.groups.items())
        (self.root / "etc/passwd").write_text(passwd)
        (self.root / "etc/group").write_text(group)


@pytest.fixture
def host(tmp_path: Path) -> Host:
    return Host(tmp_path)


def detector(host: Host, store: Store) -> AccountsDetector:
    return AccountsDetector(Settings(), store, redact=Redactor([], emails=False), root=host.root)


async def look(d: AccountsDetector, times: int = 1) -> list[Signal]:
    signals: list[Signal] = []
    for _ in range(times):
        signals += await d.check()
        d.handed_over()
    return signals


async def ready(host: Host, store: Store) -> AccountsDetector:
    d = detector(host, store)
    assert await look(d) == []
    return d


async def test_a_new_user_is_told_once_at_the_second_look(host: Host) -> None:
    host.add("old", uid=1000)
    d = await ready(host, Store(":memory:"))  # the first look learns
    host.add("anna", uid=1001)
    assert await look(d) == []
    [signal] = await look(d)
    assert (signal.title, signal.severity) == ("New user: anna", Severity.MINOR)
    assert signal.message.startswith("The user anna was added to this computer after ")
    assert "usermod --lock --expiredate 1 anna" in signal.message
    assert await look(d, 3) == []


async def test_the_groups_that_come_a_moment_later_are_in_the_same_message(host: Host) -> None:
    d = await ready(host, Store(":memory:"))
    host.add("anna")
    host.add("brief", uid=1001)
    assert await look(d) == []
    del host.users["brief"]  # gone again before the second look: not told
    host.join("sudo", "anna")
    assert await look(d) == []
    [signal] = await look(d)
    assert (signal.title, signal.severity) == ("New administrator: anna", Severity.MAJOR)
    assert "in the group sudo" in signal.message and "as good as" not in signal.message


async def test_only_somebody_who_can_log_in_is_a_new_user(host: Host) -> None:
    d = await ready(host, Store(":memory:"))
    (host.root / "etc/login.defs").write_text("UID_MIN 500\nUID_MAX\t2000\n")
    host.add("nixbld1", uid=600, shell="/run/current-system/sw/bin/nologin")
    host.add("low", uid=499)
    host.add("high", uid=2001)
    host.add("git", uid=700, shell="/usr/bin/git-shell")
    host.add("empty", uid=800, shell="")  # means /bin/sh
    assert [s.title for s in await look(d, 2)] == ["New user: empty"]


async def test_a_line_that_the_c_library_accepts_hides_nobody(host: Host) -> None:
    d = await ready(host, Store(":memory:"))
    with (host.root / "etc/passwd").open("a") as file:
        file.write(
            "short::0:0\n long:x:1001:1001::/home/long:/bin/sh:more\nno:x:zero:0::/:/bin/sh\n"
        )
    assert [s.title for s in await look(d, 2)] == ["New user: long", "New administrator: short"]


async def test_who_becomes_an_administrator(host: Host) -> None:
    host.add("www", uid=33, shell=NOLOGIN)
    d = await ready(host, Store(":memory:"))
    host.join("docker", "www,root")  # also a user of a program; root is one already
    host.join("root", "operator")  # RHEL has such users in it
    host.add("toor", uid=0, gid=0)
    host.add("backup", uid=34, gid=6, shell=NOLOGIN)  # as the user's own group
    host.join("sudo", "ldapuser")  # a user that is not in passwd
    said = {s.title: s.message for s in await look(d, 2)}
    assert set(said) == {
        f"New administrator: {name}" for name in ("backup", "ldapuser", "toor", "www")
    }
    assert "The group docker is as good as administrator." in said["New administrator: www"]
    assert "The group disk is as good as" in said["New administrator: backup"]
    assert "user number 0, which makes it root" in said["New administrator: toor"]
    assert "sudo gpasswd --delete ldapuser sudo" in said["New administrator: ldapuser"]


async def test_what_changed_while_it_did_not_run_is_told_after_the_start(host: Host) -> None:
    store = Store(":memory:")
    await ready(host, store)
    stopped_at = utcnow()
    host.add("anna")
    d = detector(host, store)
    assert await look(d) == []
    [signal] = await d.check()  # killed before the engine had it
    again = detector(host, store)
    assert await look(again) == []
    [second] = await look(again)
    assert second.key == signal.key and second.details["since"] < stopped_at.isoformat()
    assert await look(detector(host, store), 3) == []


async def test_what_changed_while_it_was_off_is_not_news(host: Host) -> None:
    store = Store(":memory:")
    await ready(host, store)
    switched_off(store, accounts_module.META)
    host.add("anna")
    assert await look(detector(host, store), 3) == []
    assert await look(detector(host, store), 3) == []


async def test_who_is_gone_is_forgotten_but_not_after_one_look(host: Host) -> None:
    host.add("anna")
    host.join("sudo", "anna")
    d = await ready(host, Store(":memory:"))
    saved = dict(host.users), dict(host.groups)
    del host.users["anna"]
    host.join("sudo", "")
    assert await look(d) == []  # perhaps a file that is being written
    host.users, host.groups = dict(saved[0]), dict(saved[1])
    host.write()
    assert await look(d, 3) == []
    del host.users["anna"]
    host.join("sudo", "")
    assert await look(d, 2) == []
    host.users, host.groups = saved
    host.write()
    assert [s.title for s in await look(d, 2)] == ["New administrator: anna"]


@pytest.mark.parametrize("damage", ["missing", "empty", "no root", "too big", "a pipe"])
async def test_no_answer_is_never_that_all_are_gone(
    host: Host, damage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    host.add("anna")
    d = await ready(host, Store(":memory:"))
    passwd = host.root / "etc/passwd"
    if damage == "missing":
        passwd.unlink()
    elif damage == "empty":
        passwd.write_text("")
    elif damage == "no root":
        passwd.write_text("ben:x:1001:1001::/home/ben:/bin/sh\n")
    elif damage == "too big":
        monkeypatch.setattr(accounts_module, "MOST_BYTES", 20)
    else:
        passwd.unlink()
        os.mkfifo(passwd)
    assert await look(d, 3) == [] and d.error
    monkeypatch.undo()
    passwd.unlink(missing_ok=True)
    host.write()
    assert await look(d, 3) == [] and not d.error


async def test_many_at_once_are_one_message(host: Host) -> None:
    d = await ready(host, Store(":memory:"))
    for i in range(8):
        host.add(f"user{i}", uid=1000 + i)
    host.join("sudo", "user7")
    [signal] = await look(d, 2)
    assert (signal.title, signal.severity) == ("New users and administrators: 8", Severity.MAJOR)
    assert "user7, user0, user1, user2, user3 and 3 more" in signal.message


async def test_a_strange_name_stands_in_no_command(host: Host) -> None:
    d = await ready(host, Store(":memory:"))
    host.add("a;reboot", uid=1001)
    host.add("b\x1b[2J$(id)" + "n" * 200, uid=1002)
    signals = await look(d, 2)
    assert len(signals) == 2
    for signal in signals:
        assert "usermod" not in signal.message and "lock this user" in signal.message
        assert "\x1b" not in signal.title + signal.message and len(signal.title) < 90


async def test_it_is_something_that_happened(host: Host, tmp_path: Path) -> None:
    d = await ready(host, Store(":memory:"))
    host.add("anna")
    host.join("sudo", "anna")
    [signal] = await look(d, 2)
    config = parse_config_text(
        f"server: {{state_dir: '{tmp_path}/state'}}\n"
        "models: {default: {provider: openai, model: m, base_url: 'http://model.test/v1'}}\n"
    )
    asked: list[dict[str, Any]] = []

    async def read(**query: Any) -> list[str]:
        asked.append(query)
        return ["2026-12-26T14:03:00+0000 myhost useradd[7]: new user: name=anna"]

    async with live_server(config) as live:
        monitor = live.monitor
        monitor.collector.journal = type("J", (), {"available": True, "read": staticmethod(read)})()
        await monitor.emit(signal)
        [incident] = monitor.store.list_incidents(limit=5)
        assert has_happened(incident)
        assert not monitor._running and not monitor._gathering  # no model by itself
        assert "useradd" in (await monitor.collector.collect(incident, utcnow()))["account_log"]
        async with httpx.AsyncClient(base_url=live.url) as client:
            overview = (await client.get("/api/overview")).json()
        assert not [s for s in overview["services"] if s["key"].startswith("accounts:")]
        # A day later it is closed, without "Recovered".
        later = utcnow() + timedelta(days=1, minutes=1)
        assert all(e.kind is not EventKind.RECOVERED for e in monitor.engine.sweep(later))
        assert monitor.store.get_incident(incident.id, later).state.value == "resolved"
    [query] = [q for q in asked if "SYSLOG_IDENTIFIER=useradd" in q.get("matches", ())]
    assert query["since"] < signal.ts - timedelta(minutes=9)


async def test_the_container_says_that_it_does_not_watch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/etc/monaitoring/config.yaml")
    monitor: Any = type("M", (), {})()
    monitor.config = parse_config_text("")
    assert monitor.config.detectors.accounts.enabled
    assert "container" in coverage._accounts(monitor)["reason"]


async def test_it_is_held_by_a_pause_of_a_person_and_quiet_hours_but_not_by_a_boot(
    host: Host,
) -> None:
    store = Store(":memory:")
    d = await ready(host, store)
    for i, name in enumerate(("anna", "ben", "cora")):
        host.add(name, uid=1000 + i)
    anna, ben, cora = await look(d, 2)
    settle = Settle(SettleConfig(), store)
    engine = Engine(store, NotifyRules(), {"accounts:": 86400}, settle)
    store.add_host_event("boot", utcnow(), "host boot", "boot:x")
    assert engine.process(anna)[0].notify
    settle.pause(utcnow(), 60, "")
    assert not engine.process(ben)[0].notify
    store.end_pause(utcnow())
    now = utcnow().astimezone()
    settle.quiet_hours = f"{now - timedelta(hours=1):%H:%M}-{now + timedelta(hours=1):%H:%M}"
    assert not engine.process(cora)[0].notify
