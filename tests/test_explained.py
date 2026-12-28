"""An explanation that comes after the message follows as a quiet message of its own, and a
question that a restart cut off is asked again."""

import asyncio
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.app import Monitor
from monaitoring.config import SettleConfig
from monaitoring.models import Severity, Signal, SignalStatus
from monaitoring.settle import Settle
from monaitoring.store import Store
from tests.test_ai_limit import running, until
from tests.test_diagnosis import GOOD, FakeProvider, Hits, config, failing, mon, settle
from tests.test_settle import Once, boot_at

LOOKING = "The AI is still looking for the cause."


@pytest.fixture
def hits() -> Hits:
    return Hits()


def slow(m: Monitor, *replies: dict[str, Any] | str, delay: float = 0.3) -> FakeProvider:
    texts = [r if isinstance(r, str) else json.dumps(r) for r in replies or (GOOD,)]
    model = m.diagnoser.tiers[1] = FakeProvider("openai", texts, delay=delay)
    return model


async def told_without(m: Monitor, hits: Hits, count: int = 1) -> None:
    """The message goes out after the wait, while the model still works."""
    await asyncio.sleep(0.1)
    await m.outbox.deliver_pending()
    assert len(hits.bodies) == count


async def test_a_late_answer_follows_as_a_quiet_message(tmp_path: Path, hits: Hits) -> None:
    async with running(config(tmp_path, wait=0.05), hits) as app:
        m = mon(app)
        slow(m)
        await m.emit(failing())
        await told_without(m, hits)
        (incident,) = m.store.list_incidents()
        since = m.store.reminding(m.now())[0].told_at
        await settle(m)
        first, later = hits.bodies
        assert first["body"].endswith(LOOKING) and "Cause:" not in first["body"]
        assert later["event"] == "improved" and later["priority"] == "low"
        assert later["title"] == f"Explained: {incident.title}"
        assert "Cause: The router returns malformed EDNS0 replies" in later["body"]
        assert LOOKING not in later["body"]
        assert m.store.reminding(m.now())[0].told_at == since  # no new alarm


async def test_the_sentence_survives_a_joined_symptom_and_goes_with_a_failure(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(config(tmp_path, wait=30), hits) as app:
        m = mon(app)
        slow(m, "ERROR", delay=0.05)
        await m.emit(failing())
        await settle(m)
        assert LOOKING not in hits.bodies[0]["body"]
    hits.bodies.clear()
    async with running(config(tmp_path, wait=0), hits) as app:
        m = mon(app)
        slow(m, delay=10)
        await m.emit(failing())
        await m.emit(failing(message="now it times out"))
        await m.outbox.deliver_pending()
        assert hits.bodies[0]["body"].endswith(LOOKING)


@pytest.mark.parametrize("meanwhile", ["not sure", "recovered", "muted"])
async def test_no_news_no_second_message(tmp_path: Path, hits: Hits, meanwhile: str) -> None:
    async with running(config(tmp_path, wait=0.05), hits) as app:
        m = mon(app)
        slow(m, GOOD | {"confidence": 0.5} if meanwhile == "not sure" else GOOD)
        await m.emit(failing())
        await told_without(m, hits)
        (incident,) = m.store.list_incidents()
        if meanwhile == "recovered":  # before the hold-down told of it
            await m.emit(Signal(source="probe", subject="finance", status=SignalStatus.OK))
        elif meanwhile == "muted":
            m.mute_until(incident.id, m.now() + timedelta(hours=1), "me")
        await settle(m)
        assert len(hits.bodies) == 1


async def test_what_only_the_summary_named_gets_no_message(tmp_path: Path, hits: Hits) -> None:
    async with running(config(tmp_path), hits) as app:
        m = mon(app)
        slow(m)
        booted = m.now() - timedelta(minutes=12)
        quiet = Settle(SettleConfig(), m.store, [Once(boot_at(booted))])
        quiet.poll(m.now())
        m.settle = m.engine.settle = quiet
        await m.emit(failing().model_copy(update={"ts": booted + timedelta(minutes=1)}))
        assert m.engine.sweep(m.now()) == []  # held back
        for event in m.engine.sweep(booted + timedelta(seconds=quiet.cfg.boot_s)):
            m.dispatch(event)
        await settle(m)
        assert m.store.latest_diagnosis(m.store.list_incidents()[0].id) is not None
        assert [b["event"] for b in hits.bodies] == ["baseline"]


async def test_a_message_that_never_got_through_goes_once_with_the_answer(
    tmp_path: Path, hits: Hits
) -> None:
    down = [True]

    def ntfy(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503) if down[0] else hits(request)

    async with running(config(tmp_path, wait=0.05, kind="ntfy"), ntfy) as app:  # type: ignore[arg-type]
        m = mon(app)
        slow(m)
        await m.emit(failing())
        await told_without(m, hits, 0)
        down[0] = False
        await until(lambda: not m._running)
        await m.outbox.deliver_pending(m.now() + timedelta(minutes=10))
        (only,) = hits.bodies
        assert not only["title"].startswith("Explained") and "Cause:" in only["message"]
        assert only["priority"] != 2 and LOOKING not in only["message"]


async def test_a_person_who_asks_gets_no_message(tmp_path: Path, hits: Hits) -> None:
    async with running(config(tmp_path, wait=0.05), hits) as app:
        m = mon(app)
        slow(m, "ERROR", GOOD, delay=0)
        await m.emit(failing())
        await settle(m)
        (incident,) = m.store.list_incidents()
        assert m.start_investigation(incident.id, tier=1)
        await settle(m)
        assert m.store.latest_diagnosis(incident.id) is not None and len(hits.bodies) == 1


async def test_the_second_ai_explains_what_the_first_was_not_sure_of(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(config(tmp_path, wait=0.05, escalation=True), hits) as app:
        m = mon(app)
        # Both name the same cause, but only the second is sure: nobody has heard it yet.
        slow(m, GOOD | {"confidence": 0.3})
        m.diagnoser.tiers[2] = FakeProvider("anthropic", [json.dumps(GOOD)])
        await m.emit(failing())
        await told_without(m, hits)
        await settle(m)
        assert [b["title"].split(":")[0] for b in hits.bodies[1:]] == ["Explained"]


async def test_a_question_that_a_restart_cut_off_is_asked_once_more(
    tmp_path: Path, hits: Hits
) -> None:
    def cfg() -> Any:
        return config(tmp_path, wait=0.05)

    def db() -> Store:
        return Store(tmp_path / "db.sqlite")

    async with running(cfg(), hits, db()) as app:
        m = mon(app)
        slow(m, delay=10)
        await m.emit(failing())
        await told_without(m, hits)
    async with running(cfg(), hits, db()) as app:
        m = mon(app)
        slow(m)
        m.ask_unanswered(m.now())
        await settle(m)
        assert [b["title"].split(":")[0] for b in hits.bodies[1:]] == ["Explained"]
    hits.bodies.clear()
    # Cut off twice: the question may be what ends monaitoring.
    async with running(cfg(), hits, db()) as app:
        m = mon(app)
        slow(m, delay=10)
        await m.emit(failing("other"))
        await until(lambda: bool(m.store.diagnoses_for(2)))
    async with running(cfg(), hits, db()) as app:
        m = mon(app)
        slow(m, delay=10)
        m.ask_unanswered(m.now())
        await until(lambda: len(m.store.diagnoses_for(2)) == 2)
    async with running(cfg(), hits, db()) as app:
        m = mon(app)
        slow(m)
        m.ask_unanswered(m.now())
        assert not m._running


async def test_after_a_start_only_what_a_model_would_be_asked_about(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(config(tmp_path), hits) as app:
        m = mon(app)
        m.diagnoser.tiers.clear()  # as when no model was set up: nobody was asked
        for name in ("plain", "noise", "muted", "old"):
            signal = failing(name)
            if name == "noise":
                signal = signal.model_copy(update={"severity": Severity.INFO})
            if name == "old":
                signal = signal.model_copy(update={"ts": m.now() - timedelta(hours=25)})
            await m.emit(signal)
        by_name = {i.affected[0]: i for i in m.store.list_incidents()}
        m.mute_until(by_name["muted"].id, m.now() + timedelta(hours=1), "me")
        model = slow(m, delay=0)
        m.ask_unanswered(m.now())
        await settle(m)
        assert len(model.calls) == 1
        assert m.store.latest_diagnosis(by_name["plain"].id) is not None


async def test_each_channel_is_told_what_is_news_to_it(tmp_path: Path, hits: Hits) -> None:
    async with running(config(tmp_path, wait=0.05), hits) as app:
        m = mon(app)
        slow(m)
        await m.emit(failing())
        await told_without(m, hits)
        (incident,) = m.store.list_incidents()
        # Another channel has the cause already: that is no news about this one.
        m.store.enqueue_notification(
            incident_id=incident.id,
            ts=m.now(),
            kind="opened",
            priority="default",
            notifier="another",
            title="t",
            body="b",
            payload={"diagnosis": GOOD},
        )
        await settle(m)
        assert [b["title"].split(":")[0] for b in hits.bodies[1:]] == ["Explained"]


async def test_after_a_summary_a_worse_message_is_followed_by_the_explanation(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(config(tmp_path), hits) as app:
        m = mon(app)
        m.diagnoser.tiers.clear()
        await m.emit(failing())
        (incident,) = m.store.list_incidents()
        with m.store._tx() as c:  # as if only a summary had named it
            c.execute("UPDATE notifications SET kind='baseline', state='sent'")
        assert not m.store.had_own_message(incident.id, "webhook")
        await m.emit(failing().model_copy(update={"severity": Severity.CRITICAL}))
        await m.outbox.deliver_pending()
        slow(m, delay=0)
        m.ask_unanswered(m.now())
        await settle(m)
        assert [b["title"].split(":")[0] for b in hits.bodies] == ["Worse", "Explained"]
