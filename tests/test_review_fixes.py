"""Regressions found in the review of M1/M2 (PR #2)."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from monaitoring.app import create_app
from monaitoring.diagnosis import DiagnosisResult
from monaitoring.models import Signal, SignalStatus
from monaitoring.store import Store

from .test_diagnosis import (
    GOOD,
    FakeProvider,
    Hits,
    config,
    failing,
    mon,
    settle,
    start,
)


@pytest.fixture
def hits() -> Hits:
    return Hits()


class Boom:
    """A provider that fails with something other than ProviderError (an SDK bug, a
    response-validation error, a TypeError from an unexpected shape)."""

    name = "openai"
    model = "boom"

    async def complete(self, *_: object, **__: object) -> object:
        raise RuntimeError("unexpected")


@pytest.mark.parametrize(
    "reply",
    [
        GOOD | {"severity": ["major"]},  # unhashable: TypeError inside a validator
        GOOD | {"severity": {"x": 1}},
        GOOD | {"summary": "x" * 900},  # longer than the field allows
        GOOD | {"probable_cause": "y" * 5000},
        GOOD | {"summary": 42, "probable_cause": None},
    ],
)
def test_odd_replies_are_normalised_not_fatal(reply: dict[str, object]) -> None:
    result = DiagnosisResult.model_validate(reply)
    assert len(result.summary) <= 500 and len(result.probable_cause) <= 2000
    assert result.severity.value in {"minor", "major", "critical"}


async def test_unexpected_provider_error_never_leaves_a_running_diagnosis(
    tmp_path: Path, hits: Hits
) -> None:
    async with start(tmp_path, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Boom()  # type: ignore[assignment]
        await m.emit(failing())
        await settle(m)
        [d] = m.store.diagnoses_for(m.store.list_incidents()[0].id)
        assert d.status == "failed"
        assert len(hits.bodies) == 1  # the plain alert still went out


async def test_follow_up_question_is_redacted_before_store_and_model(
    tmp_path: Path, hits: Hits
) -> None:
    secret = tmp_path / "env"
    secret.write_text("BANK_TOKEN=tok-9f8e7d6c5b4a\n")
    async with start(tmp_path, hits, secrets=(secret,)) as app:
        m = mon(app)
        tier1 = FakeProvider("openai", [json.dumps(GOOD), "answer with tok-9f8e7d6c5b4a"])
        m.diagnoser.tiers[1] = tier1
        await m.emit(failing())
        await settle(m)
        inc = m.store.list_incidents()[0]
        transport = httpx.ASGITransport(app=app)
        token = (tmp_path / "admin-token").read_text().strip()
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
            r = await c.post(
                f"/api/incidents/{inc.id}/messages",
                json={"text": "is tok-9f8e7d6c5b4a still valid?"},
                headers={"Authorization": f"Bearer {token}"},
            )
            assert r.status_code == 202
        for _ in range(100):
            if len(m.store.messages_for(inc.id)) == 2:
                break
            await asyncio.sleep(0.01)
        sent = json.dumps(tier1.calls[-1][1], ensure_ascii=False)
        assert "tok-9f8e7d6c5b4a" not in sent
        assert "is «redacted:BANK_TOKEN» still valid?" in sent
        stored = [x.text for x in m.store.messages_for(inc.id)]
        assert "tok-9f8e7d6c5b4a" not in json.dumps(stored)
        assert stored[1] == "answer with «redacted:BANK_TOKEN»"  # the answer too
        # The question went to the model exactly once.
        assert sent.count("still valid?") == 1


async def test_reopen_of_a_diagnosed_incident_is_not_held(tmp_path: Path, hits: Hits) -> None:
    async with start(tmp_path, hits, wait=30) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(GOOD)])
        await m.emit(failing())
        await settle(m)
        await m.emit(Signal(source="probe", subject="finance", status=SignalStatus.OK))
        for event in m.engine.sweep(datetime.now(UTC) + timedelta(minutes=5)):
            m.dispatch(event)
        await m.outbox.deliver_pending()
        assert [b["event"] for b in hits.bodies] == ["opened", "recovered"]
        await m.emit(failing())
        await m.outbox.deliver_pending()
        # No new investigation runs, so there is nothing to wait for: send it now.
        assert [b["event"] for b in hits.bodies] == ["opened", "recovered", "reopened"]
        # And it carries what is already known about the cause.
        assert "Cause: The router returns malformed EDNS0 replies" in hits.bodies[-1]["body"]


async def test_held_push_survives_a_shutdown(tmp_path: Path, hits: Hits) -> None:
    client = httpx.AsyncClient(transport=httpx.MockTransport(hits))

    def app() -> FastAPI:
        return create_app(
            config(tmp_path, wait=60),
            start_background=False,
            store=Store(tmp_path / "db.sqlite"),
            http_client=client,
        )

    first = app()
    async with first.router.lifespan_context(first):
        m = mon(first)
        m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(GOOD)], delay=10)
        await m.emit(failing())
    # Stopped mid-hold: nothing was sent, and the next start sends it at once.
    assert hits.bodies == []
    again = app()
    async with again.router.lifespan_context(again):
        await mon(again).outbox.deliver_pending()
    assert [b["event"] for b in hits.bodies] == ["opened"]
    await client.aclose()


def test_url_password_with_a_slash_is_redacted() -> None:
    from monaitoring.redact import Redactor

    out = Redactor()("connect postgres://app:pa/ss+w0rd@db:5432/x failed")
    assert "pa/ss+w0rd" not in out and "@db:5432/x" in out


async def test_model_calls_are_capped_during_a_correlated_outage(
    tmp_path: Path, hits: Hits
) -> None:
    from monaitoring.diagnosis import MAX_CONCURRENT_CALLS

    class Counting(FakeProvider):
        live = 0
        peak = 0

        async def complete(self, *args: object, **kw: object) -> object:
            Counting.live += 1
            Counting.peak = max(Counting.peak, Counting.live)
            try:
                return await super().complete(*args, **kw)  # type: ignore[arg-type]
            finally:
                Counting.live -= 1

    async with start(tmp_path, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Counting("openai", [json.dumps(GOOD)], delay=0.02)
        for i in range(6):
            await m.emit(failing(f"svc{i}"))
        await settle(m)
        assert Counting.peak == MAX_CONCURRENT_CALLS
        assert len(m.store.list_incidents()) == 6


async def test_the_waiting_push_carries_the_title_of_a_later_kill(
    tmp_path: Path, hits: Hits
) -> None:
    async with start(tmp_path, hits, wait=30) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(GOOD)], delay=0.5)
        await m.emit(
            Signal(
                source="journal",
                subject="mysql.service",
                status=SignalStatus.FAILING,
                message="logged 'Out of memory'",
                cause_marker="oom",
            )
        )
        await m.emit(
            Signal(
                source="oom",
                subject="redis",
                status=SignalStatus.FAILING,
                message="out of memory: kernel killed redis",
                cause_marker="oom",
                headline=True,
            )
        )
        await m.outbox.deliver_pending()
        assert hits.bodies == []  # still waiting for the diagnosis
        await settle(m)
        await m.outbox.deliver_pending()
        [body] = hits.bodies
        assert "redis: out of memory: kernel killed redis" in body["title"]
        assert "Cause: " in body["body"]
