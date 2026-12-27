"""Logins over SSH from a network that was not seen before (detectors/logins.py)."""

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import coverage, digest
from monaitoring.config import LoginsDetector as Settings
from monaitoring.config import NotifyRules, SettleConfig, parse_config_text
from monaitoring.detectors import logins as logins_module
from monaitoring.detectors.journalwatch import LogPosition
from monaitoring.detectors.logins import LoginsDetector, switched_off
from monaitoring.engine import Engine, EventKind
from monaitoring.host import Journal, JournalError
from monaitoring.models import Severity, Signal, has_happened, utcnow
from monaitoring.notifiers import render
from monaitoring.redact import Redactor
from monaitoring.references import check_references
from monaitoring.settle import Settle
from monaitoring.store import Store
from tests.conftest import live_server


def line(
    message: str, ago: float = 5, *, uid: str = "0", unit: str = "ssh.service", ident: str = "sshd"
) -> dict[str, str]:
    at = utcnow() - timedelta(seconds=ago)
    return {
        "MESSAGE": message,
        "_UID": uid,
        "_SYSTEMD_UNIT": unit,
        "SYSLOG_IDENTIFIER": ident,
        "ts": str(int(at.timestamp() * 1e6)),
    }


def accepted(
    user: str = "anna", address: str = "203.0.113.7", method: str = "publickey", **more: Any
) -> dict[str, str]:
    key = ": ED25519 SHA256:" + "f" * 43 if method == "publickey" else ""
    return line(f"Accepted {method} for {user} from {address} port 51234 ssh2{key}", **more)


def failed(address: str, ago: float = 30, user: str = "root") -> dict[str, str]:
    return line(f"Failed password for {user} from {address} port 40000 ssh2", ago)


class FakeJournal:
    """journalctl: the window, the pattern and the number of lines; the newest are kept."""

    available = True

    def __init__(self, *lines: dict[str, str], covers_days: int = 30) -> None:
        self.lines = list(lines)
        self.fails = False
        self.asked: list[dict[str, Any]] = []
        self.covers = timedelta(days=covers_days, hours=1)

    async def records(self, **query: Any) -> list[dict[str, str]]:
        if self.fails:
            raise JournalError("journalctl gave no answer in 15 s")
        self.asked.append(query)
        until = query.get("until") or utcnow()
        if "grep" not in query:  # how far back the log goes
            return [{"ts": "1"}] if utcnow() - until < self.covers else []
        since = query["since"].timestamp() * 1e6
        wanted = re.compile(query["grep"])
        found = [
            e
            for e in self.lines
            if since <= int(e["ts"]) <= until.timestamp() * 1e6 + 1e6
            and wanted.search(e["MESSAGE"])
        ]
        return sorted(found, key=lambda e: int(e["ts"]))[-query["lines"] :]


def detector(journal: FakeJournal, store: Store, **settings: Any) -> LoginsDetector:
    cfg = Settings(enabled=True, **settings)
    return LoginsDetector(cfg, journal, store, redact=Redactor([], emails=False))  # type: ignore[arg-type]


async def check(d: LoginsDetector) -> list[Signal]:
    signals = await d.check()
    d.handed_over()
    return signals


async def ready(store: Store, journal: FakeJournal, **settings: Any) -> LoginsDetector:
    """A detector that has learned an empty log and now tells."""
    lines, journal.lines = journal.lines, []
    d = detector(journal, store, **settings)
    await check(d)
    journal.lines = lines
    d._log.since = utcnow() - timedelta(minutes=1)  # the lines of the tests are newer
    return d


async def test_a_new_network_is_told_once() -> None:
    journal = FakeJournal(accepted())
    d = await ready(Store(":memory:"), journal)
    [signal] = await check(d)
    assert signal.severity is Severity.MINOR
    assert signal.title == "New login: anna from 203.0.113.0/24"
    assert re.search(r"at \d\d:\d\d on .* with a key from 203\.0\.113\.7\. If", signal.message)
    assert "SHA256" not in signal.model_dump_json()
    journal.lines = [accepted(address="203.0.113.99", ago=0), accepted("ben", ago=0)]
    assert [s.subject for s in await check(d)] == ["ben from 203.0.113.0/24"]


async def test_private_addresses_and_known_ones_are_never_told() -> None:
    quiet = ("127.0.0.1", "10.1.2.3", "172.31.0.1", "192.168.1.5", "100.100.1.1", "::1")
    quiet += ("fe80::1%eth0", "fd00::5", "::ffff:192.168.0.1", "198.51.100.9", "2001:db8:9::1")
    journal = FakeJournal(*(accepted(address=a) for a in quiet))
    d = await ready(Store(":memory:"), journal, known=["198.51.100.0/24", "2001:db8:9::/48"])
    assert await check(d) == []


async def test_ipv6_networks_are_64_bit() -> None:
    journal = FakeJournal(accepted(address="2001:db8:1:2::7"), accepted(address="2001:db8:1:2::8"))
    d = await ready(Store(":memory:"), journal)
    assert [s.subject for s in await check(d)] == ["anna from 2001:db8:1:2::/64"]


async def test_the_own_network_is_not_told_although_its_ipv6_addresses_are_public(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lines = [accepted(address="2001:db8:1:2::7"), accepted(address="2001:db8:1:3::7")]
    for own, told in (("192.168.1.5", 1), ("1.1.1.1", 2)):  # at home; in a data centre
        monkeypatch.setattr(logins_module, "own_addresses", lambda a=own: [a, "2001:db8:1:2::1"])
        d = await ready(Store(":memory:"), FakeJournal(*lines))
        assert len(await check(d)) == told


async def test_root_with_a_password_or_anybody_without_one_is_major() -> None:
    journal = FakeJournal(
        accepted("root", method="keyboard-interactive/pam"),
        accepted("root", "198.51.100.1"),
        accepted("anna", "198.51.100.1", "none"),
    )
    d = await ready(Store(":memory:"), journal)
    signals = await check(d)
    assert {s.subject: s.severity for s in signals} == {
        "root from 203.0.113.0/24": Severity.MAJOR,
        "root from 198.51.100.0/24": Severity.MINOR,
        "anna from 198.51.100.0/24": Severity.MAJOR,
    }
    assert any("without a password" in s.message for s in signals)


@pytest.mark.parametrize(
    ("attacker", "severity"),
    [("1.2.3.4", Severity.CRITICAL), ("11.2.3.45", Severity.MINOR)],
)
async def test_many_wrong_passwords_before_a_login(attacker: str, severity: Severity) -> None:
    lines = [failed(attacker) for _ in range(25)]
    # A user name that is typed to look like the line about this address does not count.
    lines += [failed("192.0.2.9", user="x from 1.2.3.4 port 1 ssh2") for _ in range(25)]
    lines.append(accepted(address="1.2.3.4", method="password"))
    d = await ready(Store(":memory:"), FakeJournal(*lines))
    [signal] = await check(d)
    assert signal.severity is severity
    assert ("20 or more wrong passwords" in signal.message) == (severity is Severity.CRITICAL)


async def test_only_lines_of_the_ssh_server_count() -> None:
    fake = accepted("mallory", uid="1000")
    other = accepted("mallory", unit="user@1000.service")
    logger = accepted("mallory", ident="logger")
    real = accepted("anna", unit="ssh@3-192.0.2.1:22-203.0.113.7:5.service", ident="sshd-session")
    # journald sometimes files the server's line under the session that just began.
    late = accepted("ben", unit="session-12.scope", ident="sshd-session")
    d = await ready(Store(":memory:"), FakeJournal(fake, other, logger, real, late))
    assert [s.subject.split()[0] for s in await check(d)] == ["anna", "ben"]


@pytest.mark.parametrize(
    "message",
    [  # as sshd wrote them: OpenSSH 9.2 (Debian 12), 10.0 (Debian 13), 10.6 (Fedora)
        "Accepted publickey for anna from 2001:db8::7 port 36088 ssh2: ED25519 SHA256:x",
        "Accepted password for root from 2001:db8::7 port 54480 ssh2",
        "Accepted keyboard-interactive/pam for root from 2001:db8::7 port 58732 ssh2",
    ],
)
async def test_the_lines_of_openssh(message: str) -> None:
    d = await ready(Store(":memory:"), FakeJournal(line(message)))
    assert len(await check(d)) == 1


async def test_a_strange_user_name_is_kept_and_nothing_is_cut_by_redaction() -> None:
    names = ("john smith", "corp\\anna@example.org", "token", "password")
    d = await ready(
        Store(":memory:"), FakeJournal(*(accepted(n, method="password") for n in names))
    )
    signals = await check(d)
    assert [s.subject for s in signals] == [f"{n} from 203.0.113.0/24" for n in names]
    assert all("203.0.113.7" in s.message and s.details["address"] for s in signals)


async def test_the_log_of_before_is_learned() -> None:
    journal = FakeJournal(accepted(ago=20 * 86400))
    store = Store(":memory:")
    d = detector(journal, store)
    assert await check(d) == []
    assert journal.asked[0]["since"] > utcnow() - timedelta(days=30, minutes=1)
    journal.lines = [accepted(ago=0), accepted(address="192.0.2.1", ago=0)]
    assert [s.subject for s in await check(d)] == ["anna from 192.0.2.0/24"]


async def test_a_short_log_is_quiet_until_seven_days_are_covered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal = FakeJournal(covers_days=2)
    store = Store(":memory:")
    d = detector(journal, store)
    await check(d)
    ends = d.learning_until(utcnow())
    assert ends is not None and timedelta(days=4) < ends - utcnow() <= timedelta(days=5)
    monitor: Any = type("M", (), {"now": staticmethod(utcnow)})()
    monitor.config = parse_config_text("detectors: {logins: {enabled: true}}")
    monkeypatch.setattr(coverage, "_failed", lambda *_: False)
    monitor.detectors = [d]
    assert coverage._logins(monitor)["detail"].startswith("learning until ")
    journal.lines = [accepted(ago=0)]
    assert await check(d) == []  # and known from now on
    d._memory["until"] = (utcnow() - timedelta(seconds=1)).isoformat()
    journal.lines = [accepted(ago=0), accepted("ben", ago=0)]
    assert [s.subject for s in await check(d)] == ["ben from 203.0.113.0/24"]


async def test_a_log_that_cannot_be_read_does_not_keep_it_quiet_for_ever() -> None:
    journal = FakeJournal()
    journal.fails = True
    d = detector(journal, Store(":memory:"))
    for _ in range(6):
        await check(d)
    journal.fails = False
    assert d.learning_until(utcnow()) is not None


async def test_a_log_that_can_be_read_for_one_day_only_covers_one_day() -> None:
    journal = FakeJournal()
    journal.fails = True
    d = detector(journal, Store(":memory:"))
    for _ in range(2):  # 30 days, 7 days
        await check(d)
    journal.fails = False
    await check(d)
    ends = d.learning_until(utcnow())
    assert ends is not None and timedelta(days=5) < ends - utcnow() <= timedelta(days=6)


async def test_slow_searches_do_not_use_up_the_time_of_a_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logins_module, "SEARCH_S", -1.0)
    d = await ready(Store(":memory:"), FakeJournal(accepted(), accepted("ben")))
    signals = await check(d)
    assert len(signals) == 2
    assert all("could not be searched" in s.message for s in signals)


async def test_a_restart_tells_nothing_twice_and_loses_nothing() -> None:
    store = Store(":memory:")
    journal = FakeJournal()
    d = await ready(store, journal)
    position = LogPosition(store, boot="b", booted=None, now=utcnow())
    d.position = position
    position.follow(d._log, utcnow())
    journal.lines = [accepted(ago=2)]
    assert len(await check(d)) == 1
    position.stop(utcnow())
    journal.lines.append(accepted("ben", ago=0))  # while monaitoring is stopped
    again = LogPosition(store, boot="b", booted=None, now=utcnow())
    after = LoginsDetector(Settings(enabled=True), journal, store, position=again)  # type: ignore[arg-type]
    assert [s.subject for s in await check(after)] == ["ben from 203.0.113.0/24"]


async def test_what_happened_while_it_was_off_is_learned() -> None:
    store = Store(":memory:")
    journal = FakeJournal()
    await ready(store, journal)
    switched_off(store)
    journal.lines = [accepted(ago=0)]
    d = detector(journal, store)
    assert await check(d) == []
    assert "203.0.113.0/24" in json.loads(store.meta("logins") or "")["users"]["anna"]


async def test_a_thousand_logins_cost_one_save_and_few_messages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    journal = FakeJournal()
    d = await ready(store, journal)
    journal.lines = [accepted(f"u{i % 40}", f"198.{i % 200}.1.1", ago=1) for i in range(1000)]
    saves: list[str] = []
    monkeypatch.setattr(store, "set_meta", lambda key, value: saves.append(key))
    signals = await check(d)
    assert len(signals) == logins_module.MOST_SIGNALS + 1
    assert saves == ["logins"]
    assert len(d._memory["users"]) == 40


async def test_the_engine_tells_it_after_a_boot_but_not_in_a_pause() -> None:
    store = Store(":memory:")
    settle = Settle(SettleConfig(), store)
    engine = Engine(store, NotifyRules(), {"logins:": 86400}, settle)
    store.add_host_event("boot", utcnow(), "host boot", "boot:x")
    [signal] = await check(await ready(store, FakeJournal(accepted())))
    [event] = engine.process(signal)
    assert event.notify and has_happened(event.incident)
    title, body, _ = render(event)
    assert title == "New login: anna from 203.0.113.0/24"
    assert body.startswith("minor\nanna logged in at ")
    # A day later it is closed, without "Recovered".
    later = utcnow() + timedelta(days=1, minutes=1)
    assert all(e.kind is not EventKind.RECOVERED for e in engine.sweep(later))
    assert store.get_incident(event.incident.id, later).state.value == "resolved"
    # In a pause it waits, also longer than a day, and is in the summary at the end.
    settle.pause(utcnow(), 3 * 24 * 60, "")
    [held] = engine.process(signal.model_copy(update={"subject": "ben from 203.0.113.0/24"}))
    update = {"subject": "eve from 203.0.113.0/24", "severity": Severity.CRITICAL}
    [urgent] = engine.process(signal.model_copy(update=update))
    assert not held.notify and not urgent.notify
    [told] = engine.sweep(utcnow() + timedelta(days=2))  # critical: after 4 h anyway
    assert "anna logged in at " in render(told)[1]
    [summary] = [
        e for e in engine.sweep(utcnow() + timedelta(days=4)) if e.kind is EventKind.BASELINE
    ]
    assert held.incident.id in summary.incident_ids


async def test_the_model_gets_the_network_and_is_not_asked_by_itself(tmp_path: Path) -> None:
    attack = [failed("203.0.113.7") for _ in range(20)]
    d = await ready(Store(":memory:"), FakeJournal(*attack, accepted(method="password")))
    [signal] = await check(d)
    config = parse_config_text(
        f"server: {{state_dir: '{tmp_path}'}}\n"
        "models: {default: {provider: openai, model: m, base_url: 'http://model.test/v1'}}\n"
    )
    async with live_server(config) as live:
        monitor = live.monitor
        await monitor.emit(signal)
        [incident] = monitor.store.list_incidents(limit=5)
        assert incident.severity is Severity.CRITICAL
        assert not monitor._running and not monitor._gathering
        parts = await monitor.collector.collect(incident, utcnow())
        [(cfg, provider)] = monitor.diagnoser.chain(1)
        session = monitor.diagnoser.tool_session(2, cfg, provider, incident.id)
    said = "\n".join(parts.values())
    assert "203.0.113.0/24" in parts["signals"] and "203.0.113.7" not in said
    assert session is not None and session.scrub is not None  # also what a tool reads
    assert session.scrub("from 203.0.113.7 port 5, 203.0.113.70") == (
        "from 203.0.113.0/24 port 5, 203.0.113.70"
    )


def test_a_wrong_network_is_named() -> None:
    config = parse_config_text("detectors: {logins: {known: [192.0.2.0/24, my-laptop]}}")
    assert config.detectors.logins.enabled is False
    [problem] = [p for p in check_references(config) if "logins" in p.key]
    assert "not an address or a network" in problem.text


async def test_journalctl_gets_the_pattern_and_the_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    journal = Journal("journalctl")
    asked: list[list[str]] = []

    async def output(argv: list[str], *_: Any) -> Any:
        asked.append(argv)
        return type("O", (), {"lines": []})()

    monkeypatch.setattr(journal, "_output", output)
    d = LoginsDetector(Settings(enabled=True), journal, Store(":memory:"))
    d._memory["learn"] = None
    await d.check()
    assert "--case-sensitive=true" in asked[0] and f"--grep={logins_module.GREP}" in asked[0]
    assert set(logins_module.MATCHES) <= set(asked[0])


async def test_failed_logins_are_counted_as_connections_that_did_not_get_in() -> None:
    def said(message: str, ago: float = 3 * 3600, **more: Any) -> dict[str, str]:
        return line(message, ago, **more)

    journal = FakeJournal(
        # What OpenSSH 10 writes: for a password, and for a key that it does not know.
        said("Invalid user x from 192.0.2.9 port 5 from 203.0.113.7 port 40001"),
        said("Failed password for invalid user x from 203.0.113.7 port 40001 ssh2"),
        said("Failed password for invalid user x from 203.0.113.7 port 40001 ssh2"),
        said("Connection closed by invalid user x 203.0.113.7 port 40001 [preauth]"),
        said("Connection closed by authenticating user root 2001:db8::1 port 40002 [preauth]"),
        said("Disconnecting invalid user a b 198.51.100.1 port 3: Too many failures [preauth]"),
        # A key agent that offers some keys in vain (here over the border of two reads), a port
        # scan and a program's own line.
        said("Failed publickey for anna from 203.0.113.8 port 40003 ssh2: RSA SHA256:abc", 9001),
        said("Accepted publickey for anna from 203.0.113.8 port 40003 ssh2: RSA SHA256:def", 8999),
        said("Connection closed by 203.0.113.9 port 40004 [preauth]"),
        said("Invalid user y from 203.0.113.9 port 40005", uid="1000"),
    )
    store = Store(":memory:")
    d = detector(journal, store)
    d._memory["learn"] = None
    await check(d)
    line_said = d.failed_line(utcnow())
    assert line_said.startswith("3 failed logins over SSH in the last 24 hours. That is normal")
    again = detector(journal, store)
    asked = len(journal.asked)
    await check(again)
    assert again.failed_line(utcnow()) == line_said
    assert len(journal.asked) == asked + 1  # the new logins only: an hour is counted once

    _, body, data = digest.build(
        store,
        utcnow(),
        vitals=None,
        certs={},
        cert_warn_days=14,
        disk_warn_percent=90,
        logins_line=line_said,
    )
    assert line_said in body and not (data["incidents"] or data["open"] or data["warnings"])
    assert not again.failed_line(utcnow() + timedelta(hours=25))


async def test_a_limit_of_the_count_is_said(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(logins_module, "LINES", 3)
    journal = FakeJournal(*(failed("203.0.113.7", 2 * 3600) for _ in range(5)))
    for i, entry in enumerate(journal.lines):
        entry["MESSAGE"] = entry["MESSAGE"].replace("port 40000", f"port {40000 + i}")
    d = detector(journal, Store(":memory:"))
    d._memory["learn"] = None
    await check(d)
    assert d.failed_line(utcnow()).startswith("More than 3 failed logins")
