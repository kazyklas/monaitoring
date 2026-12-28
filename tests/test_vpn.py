"""Tailscale and tunnels (issue #92, step 2). Tailscale is a made-up server on a unix socket
in a folder of the test; the one of this computer is never asked (conftest.py)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from monaitoring import coverage
from monaitoring.config import NotifyRules
from monaitoring.config import VpnDetector as Settings
from monaitoring.connection import Connection, Outside
from monaitoring.detectors import netcheck
from monaitoring.detectors.vpn import VpnDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import OUTAGE_MARKER, Severity, Signal, SignalStatus
from monaitoring.notifiers import render
from monaitoring.store import Store

START = datetime(2027, 3, 1, 12, tzinfo=UTC)
SECRETS = ("zq-laptop", "zq-tailnet.ts.net", "zq@zq.test", "100.64.7.8")


def status(state: str = "Running", **own: Any) -> dict[str, Any]:
    """As tailscaled answers, with names that monaitoring must never repeat."""
    return {
        "BackendState": state,
        "AuthURL": "https://login.zq.test/zq-laptop",
        "TailscaleIPs": ["100.64.7.8"],
        "MagicDNSSuffix": "zq-tailnet.ts.net",
        "CurrentTailnet": {"Name": "zq@zq.test"},
        "Health": ["zq-laptop cannot reach zq-tailnet.ts.net"],
        "User": {"1": {"LoginName": "zq@zq.test"}},
        "Self": {"HostName": "zq-laptop", "DNSName": "zq-laptop.zq-tailnet.ts.net.", "Online": True}
        | own,
    }


def ends_in(**left: float) -> dict[str, str]:
    return {"KeyExpiry": (START + timedelta(**left)).isoformat().replace("+00:00", "Z")}


@dataclass
class Tailscaled:
    """A `tailscaled` of which only the status can be asked."""

    path: Path
    answer: Any = field(default_factory=status)
    head: str = "HTTP/1.0 200 OK"
    hang: bool = False
    release: asyncio.Event = field(default_factory=asyncio.Event)
    asked: asyncio.Event = field(default_factory=asyncio.Event)
    requests: list[str] = field(default_factory=list)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(ConnectionError):
            self.requests.append((await reader.readuntil(b"\r\n\r\n")).decode())
            self.asked.set()
            if self.hang:
                await self.release.wait()
            body = self.answer if isinstance(self.answer, bytes) else json.dumps(self.answer)
            writer.write(f"{self.head}\r\n\r\n".encode())
            writer.write(body if isinstance(body, bytes) else body.encode())
            await writer.drain()
        writer.close()


@contextlib.asynccontextmanager
async def tailscaled(tmp_path: Path) -> AsyncIterator[Tailscaled]:
    fake = Tailscaled(tmp_path / "ts.sock")
    server = await asyncio.start_unix_server(fake.serve, str(fake.path))
    try:
        yield fake
    finally:
        fake.release.set()
        server.close()


def interface(sys_net: Path, name: str, up: bool = True, kind: str = "wireguard") -> None:
    (sys_net / name).mkdir(parents=True, exist_ok=True)
    (sys_net / name / "flags").write_text("0x1091\n" if up else "0x1090\n")
    (sys_net / name / "uevent").write_text(f"DEVTYPE={kind}\nINTERFACE={name}\n")


class Watch:
    """The detector and the engine, with a clock that the test moves."""

    def __init__(
        self,
        tmp_path: Path,
        fake: Tailscaled | None = None,
        *,
        store: Store | None = None,
        outside: bool = False,
        elsewhere: list[str] | None = None,
        **cfg: Any,
    ) -> None:
        self.store = store or Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.mono = 1000.0
        self.now = START
        self.sys_net = tmp_path / "net"
        self.sys_net.mkdir(exist_ok=True)
        self.internet = True

        async def connect(address: str, port: int, limit_s: float) -> bool:
            return self.internet

        self.outside = None
        if outside:
            self.outside = Outside(
                Connection(proc=tmp_path, connect=connect, clock=lambda: self.mono)
            )
        settings = {"tailscale": str(fake.path) if fake else False} | cfg
        self.detector = VpnDetector(
            Settings.model_validate(settings),
            self.store,
            self.close,
            elsewhere=elsewhere or [],
            outside=self.outside,
            sys_net=self.sys_net,
            own=lambda: ["10.0.0.2"],
            now=lambda: self.now,
            clock=lambda: self.mono,
        )
        self.events: list[Event] = []

    def close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.engine.close_without_recovery(incident_id, key, subject, note, self.now)

    async def look(self, later: float = 60) -> list[Signal]:
        self.mono += later
        self.now += timedelta(seconds=later)
        signals = await self.detector.check()
        self.events = [e for s in signals for e in self.engine.process(s)]
        return signals

    async def looks(self, number: int) -> list[str]:
        """The titles of what is told during them."""
        told = []
        for _ in range(number):
            await self.look()
            told += [e.incident.title for e in self.events if e.notify]
        return told

    def open(self) -> list[tuple[str, Severity]]:
        found = self.store.active_failing_keys("vpn:")
        return [(key, self.store.get_incident(i).severity) for i, key, _ in found]


async def test_only_the_status_is_asked_and_no_name_is_kept(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        signals = await watch.look()
        fake.answer = status("NeedsLogin")
        for _ in range(6):
            signals += await watch.look()
    assert fake.requests[0] == (
        "GET /localapi/v0/status?peers=false HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n"
    )
    assert watch.open() == [("vpn:Tailscale", Severity.MAJOR)]
    said = f"{[s.model_dump_json() for s in signals]} {watch.store.meta('vpn_tailscale')}"
    said += caplog.text
    assert not [name for name in SECRETS if name in said]


async def test_a_logout_is_told_after_five_minutes_and_after_a_restart(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        fake.answer = status("NeedsLogin")
        assert await watch.looks(8) == []  # it never ran: installed and not used
        fake.answer = status()
        await watch.look()
        fake.answer = status("NeedsLogin")
        watch = Watch(tmp_path, fake, store=watch.store)  # a restart of monaitoring
        assert await watch.looks(5) == []
        assert await watch.looks(1) == ["Tailscale: this computer is logged out"]
        fake.answer = status()
        await watch.look()
        assert watch.open() == []


async def test_resolve_on_a_logout_forgets_tailscale(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        await watch.look()
        fake.answer = status("NeedsMachineAuth")
        assert await watch.looks(6) == ["Tailscale: an admin must approve this computer"]
        [incident] = watch.store.active_failing_keys("vpn:")
        watch.engine.resolve_by_hand(incident[0], watch.now)
        assert await watch.looks(8) == []
        assert watch.detector.tailscale == ""


async def test_the_login_that_ends_is_told_early_and_again_when_close(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        fake.answer = status(**ends_in(days=30))
        assert await watch.looks(2) == []
        fake.answer = status(**ends_in(days=13, hours=12))
        assert await watch.looks(3) == ["Tailscale login: ends in 13 days"]
        assert watch.open() == [("vpn:Tailscale login", Severity.MINOR)]
        fake.answer = status(**ends_in(days=2, hours=5))
        assert await watch.looks(2) == ["Tailscale login: ends in 2 days"]
        assert watch.open() == [("vpn:Tailscale login", Severity.MAJOR)]
        fake.answer = status(**ends_in(days=180))
        await watch.look()
        [event] = watch.events
        assert event.kind is EventKind.RECOVERED
        assert render(event)[0] == "Recovered: Tailscale login: renewed"


async def test_a_key_that_lives_a_week_is_no_problem_from_its_first_day(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        fake.answer = status(**ends_in(days=1))
        assert await watch.looks(1) == ["Tailscale login: ends in less than a day"]
        fake.answer = status(**ends_in(days=1, minutes=30))  # extended by an admin, no new key
        await watch.look()
        assert watch.open() == [("vpn:Tailscale login", Severity.MAJOR)]
        fake.answer = status(**ends_in(days=7))
        await watch.look()
        assert [e.kind for e in watch.events] == [EventKind.RECOVERED]
        later = Watch(tmp_path, fake, store=watch.store)  # monaitoring was restarted
        for day, told in ((3, []), (5, ["Tailscale login: ends in 1 day"])):
            later.now = START + timedelta(days=day)
            assert await later.looks(2) == told


async def test_an_ended_login_is_one_problem(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        fake.answer = status(**ends_in(days=1))
        assert await watch.looks(1) == ["Tailscale login: ends in less than a day"]
        watch.now += timedelta(days=2)
        fake.answer = status("NeedsLogin", Online=False, Expired=True)
        assert await watch.looks(10) == ["Tailscale login: has ended"]
        assert watch.open() == [("vpn:Tailscale login", Severity.MAJOR)]


async def test_a_running_login_in_the_past_means_our_clock_is_wrong(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        for past in (ends_in(days=-1), {"KeyExpiry": "0001-01-01T00:00:00Z"}):
            fake.answer = status(**past)
            assert [s.subject for s in await watch.look()] == ["Tailscale"]  # ok, no login


async def test_switched_off_by_hand_is_no_alarm_and_ends_one(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        fake.answer = status(**ends_in(days=10))
        await watch.look()
        fake.answer = status("NeedsLogin")
        await watch.looks(6)
        fake.answer = status("Stopped")
        assert await watch.looks(8) == []
        assert watch.open() == [] and watch.detector.tailscale == "off"
        # A login that ends stays open over `down` and `up`: not told at every `up`.
        fake.answer = status(**ends_in(days=10))
        assert len(await watch.looks(1)) == 1
        fake.answer = status("Stopped")
        await watch.looks(2)
        fake.answer = status(**ends_in(days=10))
        assert await watch.looks(2) == []


async def test_no_connection_counts_only_while_the_internet_works(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake, outside=True)
        await watch.look()
        fake.answer = status("Starting", Online=False)
        watch.internet = False
        assert await watch.looks(20) == []
        watch.internet = True
        assert await watch.looks(10) == []  # 10 minutes from the first look that counts
        assert await watch.looks(2) == ["Tailscale: no connection to its servers"]
        assert watch.open() == [("vpn:Tailscale", Severity.MINOR)]


@pytest.mark.parametrize(
    ("head", "answer"),
    [
        ("HTTP/1.0 403 Forbidden", b"denied"),
        ("HTTP/1.0 200 OK", b"[1, 2]"),
        ("HTTP/1.0 200 OK", b"[" * 100_000),
        ("HTTP/1.0 200 OK", b" " * (1024 * 1024 + 1)),
    ],
)
async def test_an_answer_that_is_no_status_is_no_alarm(
    tmp_path: Path, head: str, answer: bytes
) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        await watch.look()
        fake.head, fake.answer = head, answer
        assert await watch.looks(3) == []
        assert watch.detector.tailscale == "silent"


async def test_a_socket_that_never_answers_holds_up_no_stop(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        fake.hang = True
        watch = Watch(tmp_path, fake)
        check = asyncio.create_task(watch.detector.check())
        await asyncio.wait_for(fake.asked.wait(), 5)
        check.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(check, 3)


async def test_a_socket_that_is_gone_closes_the_problem_without_a_message(
    tmp_path: Path,
) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake)
        await watch.look()
        fake.answer = status("NeedsLogin")
        await watch.looks(6)
        fake.path.unlink()
        assert await watch.looks(10) == [] and len(watch.open()) == 1
        assert await watch.looks(1) == [] and watch.open() == []
        assert watch.detector.tailscale == "gone"


async def test_after_a_sleep_nothing_is_in_a_row(tmp_path: Path) -> None:
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake, tunnels={"wg0": []})
        await watch.look()
        fake.answer = status("NeedsLogin")
        assert await watch.looks(1) == []  # logged out for 0 s, wg0 missing for 2 looks
        await watch.look(later=8 * 3600)
        assert watch.events == [] and watch.open() == []  # one look, not three


async def test_a_tunnel_that_is_down_is_one_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked = []

    async def ping(host: str, timeout_s: float) -> netcheck.Answer:
        asked.append(host)
        return netcheck.Answer()

    monkeypatch.setattr(netcheck, "ping", ping)
    watch = Watch(tmp_path, tunnels={"wg0": "10.0.0.1", "wg1": []}, elsewhere=["wg1"])
    interface(watch.sys_net, "wg0", up=False)
    assert await watch.looks(5) == ["wg0: the tunnel interface is down or missing"]
    assert asked == []  # and nothing about wg1: network.vpn_interfaces reports that one
    interface(watch.sys_net, "wg0")
    await watch.look()
    assert watch.open() == [] and asked == ["10.0.0.1"]
    # What leaves the config ends quietly.
    assert watch.detector.not_watched("vpn:wg0") is None
    assert watch.detector.not_watched("vpn:wg0 to 10.0.0.9")
    assert watch.detector.not_watched("vpn:wg1")


async def test_the_other_side_of_a_tunnel_does_not_answer(tmp_path: Path) -> None:
    server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    watch = Watch(tmp_path, tunnels={"wg0": f"127.0.0.1:{port}"})
    interface(watch.sys_net, "wg0")
    assert await watch.looks(3) == []
    assert watch.detector.own_addresses == [f"wg0 to 127.0.0.1:{port}"]  # it is this computer
    server.close()
    await server.wait_closed()
    assert await watch.looks(2) == []
    title = f"wg0 to 127.0.0.1:{port}: the other side does not answer"
    assert await watch.looks(1) == [title]


async def test_a_tunnel_failure_joins_the_internet_outage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def ping(host: str, timeout_s: float) -> netcheck.Answer:
        return netcheck.Answer() if watch.internet else netcheck.Answer("no answer within 5 s")

    monkeypatch.setattr(netcheck, "ping", ping)
    watch = Watch(tmp_path, outside=True, tunnels={"wg0": "192.0.2.1"})
    interface(watch.sys_net, "wg0")
    watch.detector.now = lambda: datetime.now(UTC)  # as the internet signal does
    await watch.outside.connection.look()  # type: ignore[union-attr]
    await watch.look()
    watch.internet = False
    await watch.looks(6)
    assert [e.cause_marker for e in watch.store.list_incidents()] == [OUTAGE_MARKER]
    assert watch.open() == [("vpn:wg0 to 192.0.2.1", Severity.CRITICAL)]  # of the outage


async def test_what_is_watched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def ping(host: str, timeout_s: float) -> netcheck.Answer:
        raise netcheck.PingNotAllowed

    monkeypatch.setattr(netcheck, "ping", ping)

    def row(watch: Watch, names: bool = True) -> tuple[str, str, str]:
        class Monitor:
            detectors = [watch.detector]

            class config:  # noqa: N801
                class detectors:  # noqa: N801
                    vpn = watch.detector.cfg

                    class network:  # noqa: N801
                        enabled = True
                        vpn_interfaces: list[str] = []

            class selfwatch:  # noqa: N801
                @staticmethod
                def failing(check: str) -> bool:
                    return False

        before = coverage._WITH_NAMES.set(names)
        try:
            found = coverage._vpn(Monitor())  # type: ignore[arg-type]
        finally:
            coverage._WITH_NAMES.reset(before)
        return found["state"], found["detail"], found["reason"]

    watch = Watch(tmp_path)
    interface(watch.sys_net, "wg0")
    await watch.look()
    state, _, reason = row(watch)
    assert state == "unset" and reason.startswith("wg0 is there, but nobody checks")
    assert row(watch, names=False)[2].startswith("1 WireGuard interface is there")
    async with tailscaled(tmp_path) as fake:
        watch = Watch(tmp_path, fake, tunnels={"wg0": "10.0.0.1"})
        await watch.looks(5)
        assert await watch.looks(1) == []  # no right to ping is no alarm
        state, detail, reason = row(watch)
    assert (state, detail) == ("watching", "Tailscale, wg0")
    assert reason == "Pings are not allowed, so nothing asks wg0 to 10.0.0.1."


async def test_the_tunnel_has_the_title_of_what_is_behind_it(tmp_path: Path) -> None:
    watch = Watch(tmp_path, tunnels={"wg0": []})
    watch.engine.process(
        Signal(
            source="probe",
            subject="NAS",
            status=SignalStatus.FAILING,
            message="no answer within 10 s",
            cause_marker="tunnel:wg0",
            ts=watch.now,
        )
    )
    await watch.looks(3)  # the interface is not there
    [incident] = watch.store.list_incidents()
    assert incident.title == "wg0: the tunnel interface is down or missing"
    assert len(incident.affected) == 2
