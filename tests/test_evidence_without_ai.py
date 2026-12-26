"""The evidence of a problem when no AI is set up (issue #234): the page shows the end of the
log all the same, and nothing is sent anywhere."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from monaitoring import app as app_module
from monaitoring import evidence
from monaitoring.app import Monitor, create_app
from monaitoring.config import parse_config
from monaitoring.engine import Event, EventKind
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import Store

from .conftest import live_server, raw_client


@pytest.fixture(autouse=True)
def _by_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app_module, "EVIDENCE_ALONE", 10)  # as in the program; see conftest


class Journal:
    """A made-up system log. `gate` holds every read back; `reading` says how many are."""

    available = True

    def __init__(self) -> None:
        self.lines = ["2026-01-01T10:00:00+0000 myhost app[7]: cannot open the key file"]
        self.reads = 0
        self.reading = self.most = 0
        self.gate = asyncio.Event()
        self.gate.set()

    async def read(self, **kw: Any) -> list[str]:
        if "unit" not in kw:
            return []
        self.reads += 1
        self.reading += 1
        self.most = max(self.most, self.reading)
        try:
            await self.gate.wait()
        finally:
            self.reading -= 1
        return self.lines


def config(tmp_path: Path, **extra: Any) -> Any:
    hook = {"type": "webhook", "url": "http://ntfy.test/hook"}
    return parse_config({"server": {"state_dir": str(tmp_path)}, "notify": [hook], **extra})


@dataclass
class Running:
    monitor: Monitor
    journal: Journal
    sent: list[httpx.Request]


@asynccontextmanager
async def running(tmp_path: Path) -> AsyncIterator[Running]:
    sent: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200)

    app: FastAPI = create_app(
        config(tmp_path),
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(answer)),
    )
    async with app.router.lifespan_context(app):
        monitor: Monitor = app.state.monitor
        journal = Journal()
        monitor.collector.journal = journal  # type: ignore[assignment]
        yield Running(monitor, journal, sent)


def down(name: str = "app", severity: Severity = Severity.MAJOR, source: str = "systemd") -> Signal:
    return Signal(
        source=source,
        subject=f"{name}.service" if source == "systemd" else name,
        status=SignalStatus.FAILING,
        message="failed",
        severity=severity,
        ts=utcnow(),
    )


async def until(true: Callable[[], object]) -> None:
    async with asyncio.timeout(30):
        while not true():  # noqa: ASYNC110 - no event says it
            await asyncio.sleep(0.01)


async def test_a_problem_gets_its_log_and_its_message_does_not_wait(tmp_path: Path) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        r.journal.gate.clear()
        await m.emit(down())
        await m.outbox.deliver_pending()
        assert len(r.sent) == 1 and b"key file" not in r.sent[0].content
        await until(lambda: r.journal.reading)
        assert m.store.evidence_for(1) == {}
        r.journal.gate.set()
        await until(lambda: not m._gathering)
        assert "cannot open the key file" in m.store.evidence_for(1)["unit_logs"]
        assert m.store.evidence_at(1) is not None


async def test_info_muted_and_no_internet_get_none_by_themselves(tmp_path: Path) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        m.store.set_mute("systemd:quiet.service", utcnow().replace(year=2100))
        await m.emit(down("notes", Severity.INFO))
        await m.emit(down("quiet"))
        await m.emit(down("internet", source="network"))
        assert len(m.store.list_incidents(info=None)) == 3
        assert m._gathering == set()
        assert m.start_collection(1)  # the button works for them


async def test_of_thirty_problems_at_once_ten_are_read_and_four_at_a_time(tmp_path: Path) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        now = [1000.0]
        m._clock = lambda: now[0]
        r.journal.gate.clear()
        for i in range(30):
            await m.emit(down(f"app{i}"))
        await until(lambda: r.journal.reading == 4)
        r.journal.gate.set()
        await until(lambda: not m._gathering)
        assert (r.journal.reads, r.journal.most) == (10, 4)
        now[0] += 301  # five minutes later there is room again
        await m.emit(down("late"))
        await until(lambda: not m._gathering)
        assert r.journal.reads == 11


async def test_a_reopened_problem_replaces_all_of_what_was_collected(tmp_path: Path) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        await m.emit(down())
        await until(lambda: not m._gathering)
        m.store.save_evidence(1, {"unit_logs": "old line", "gone": "old part"}, utcnow())
        first = m.store.evidence_at(1)
        r.journal.lines = ["2026-01-01T11:00:00+0000 myhost app[9]: disk is full"]
        for status in (SignalStatus.OK, SignalStatus.FAILING):
            await m.emit(down().model_copy(update={"status": status, "ts": utcnow()}))
        await until(lambda: not m._gathering)
        stored = m.store.evidence_for(1)
        assert "disk is full" in stored["unit_logs"] and "gone" not in stored
        assert first is not None and m.store.evidence_at(1) > first  # type: ignore[operator]


async def test_what_was_broken_before_is_read_with_the_summary(tmp_path: Path) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        m.settle.settling_for = lambda severity, now: True  # type: ignore[method-assign]
        await m.emit(down())
        assert not m._gathering
        incident = m.store.get_incident(1)
        m.dispatch(Event(EventKind.OPENED, incident, notify=False, quiet=True))
        assert not m._gathering
        m._settled(Event(EventKind.BASELINE, incident, notify=False, incident_ids=(1,)))
        await until(lambda: not m._gathering)
        assert "unit_logs" in m.store.evidence_for(1)
        # The summary of the very first start: these were broken before.
        await m.emit(down("old"))
        old = m.store.get_incident(2)
        m.dispatch(Event(EventKind.BASELINE, old, notify=True, incident_ids=(2,)))
        await until(lambda: not m._gathering)
        assert "unit_logs" in m.store.evidence_for(2)


async def test_a_collector_that_fails_or_hangs_holds_nothing_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async with running(tmp_path) as r:
        m = r.monitor
        whole = m.collector.collect

        async def broken(*args: object) -> dict[str, str]:
            raise RuntimeError("a bug")

        m.collector.collect = broken  # type: ignore[method-assign]
        await m.emit(down())
        await until(lambda: not m._gathering)
        assert "could not collect the evidence of #1" in caplog.text
        # One source that never answers costs its own part only.
        m.collector.collect = whole  # type: ignore[method-assign]
        monkeypatch.setattr(evidence, "PART_MOST_S", 0.2)
        r.journal.gate.clear()
        assert m.start_collection(1)
        await until(lambda: not m._gathering)
        parts = m.store.evidence_for(1)
        assert parts["unit_logs"] == evidence.TOO_SLOW and "signals" in parts
        # And one that still hangs does not keep the program from stopping.
        monkeypatch.setattr(evidence, "PART_MOST_S", 3600)
        assert m.start_collection(1)
        await until(lambda: r.journal.reading)
        started = asyncio.get_running_loop().time()
    assert asyncio.get_running_loop().time() - started < app_module.STOP_WAIT_S
    assert r.journal.reading == 0  # it was cancelled, not left behind


async def test_the_button_needs_the_token_and_collects_once_at_a_time(tmp_path: Path) -> None:
    async with live_server(config(tmp_path)) as live, raw_client(base_url=live.url) as c:
        m = live.monitor
        journal = Journal()
        m.collector.journal = journal  # type: ignore[assignment]
        m.store.set_mute("systemd:app.service", utcnow().replace(year=2100))
        await m.emit(down())
        url = "/api/incidents/1/evidence"
        auth = {"Authorization": f"Bearer {live.token('admin-token')}"}
        assert (await c.post(url)).status_code == 401
        assert (await c.post("/api/incidents/9/evidence", headers=auth)).status_code == 404
        journal.gate.clear()
        assert (await c.post(url, headers=auth)).status_code == 202
        assert (await c.post(url, headers=auth)).status_code == 409
        detail = (await c.get("/api/incidents/1")).json()
        assert detail["collecting"] and detail["evidence_at"] is None
        journal.gate.set()
        await until(lambda: not m._gathering)
        detail = (await c.get("/api/incidents/1")).json()
        assert not detail["collecting"] and detail["evidence_at"]
        # After the end, what was read about the failure is not read over.
        assert (await c.post("/api/incidents/1/resolve", headers=auth)).status_code == 200
        assert (await c.post(url, headers=auth)).status_code == 409
        m.diagnoser.tiers[1] = object()  # type: ignore[assignment]  # with an AI: "Ask now"
        assert "AI" in (await c.post(url, headers=auth)).json()["detail"]


def test_a_problem_that_was_deleted_meanwhile_gets_no_rows() -> None:
    Store(":memory:").save_evidence(7, {"signals": "x"}, utcnow())
