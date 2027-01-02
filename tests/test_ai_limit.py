"""The daily limit of the first AI, and what the AI uses (aiuse.py)."""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from monaitoring import aiuse, together
from monaitoring.app import Monitor, create_app
from monaitoring.config import Config, ModelConfig, ProviderConfig
from monaitoring.diagnosis import ask_fitted
from monaitoring.evidence import Fitted
from monaitoring.models import IncidentState, Severity
from monaitoring.providers import Completion, OpenAIProvider, ProviderError
from monaitoring.references import check_references
from monaitoring.store import MIGRATIONS, Store
from tests.test_diagnosis import GOOD, Hits, config, failing, mon, settle

PAID = "https://models.example.net/v1"
HOME = "http://127.0.0.1:11434/v1"
NOON = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)


class Model:
    """A model that answers, fails or hangs; it counts how often it was asked."""

    name = "openai"

    def __init__(
        self,
        model: str = "paid-model",
        *,
        fails: bool = False,
        kinds: dict[str, int] | None = None,
        tokens: int | None = 100,
        hang: asyncio.Event | None = None,
    ) -> None:
        self.model = model
        self.asked = 0
        self.fails = fails
        self.kinds = kinds
        self.tokens = tokens
        self.hang = hang

    async def complete(
        self, system: str, messages: list[dict[str, str]], *, json_output: bool
    ) -> Completion:
        self.asked += 1
        if self.hang is not None:
            await self.hang.wait()
        if self.fails:
            failed = ProviderError("the model is out of order")
            failed.tokens = self.tokens
            raise failed
        return Completion(text=json.dumps(GOOD), tokens=self.tokens, kinds=self.kinds)


def paid(tmp_path: Path, **model: Any) -> Config:
    cfg = config(tmp_path, wait=model.pop("wait", 60), escalation=model.pop("escalation", False))
    cfg.models.default = ModelConfig(**({"url": PAID} | model))
    return cfg


@asynccontextmanager
async def running(cfg: Config, hits: Hits, store: Store | None = None) -> AsyncIterator[FastAPI]:
    app = create_app(
        cfg,
        start_background=False,
        store=store or Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with app.router.lifespan_context(app):

        async def collect(incident: Any, now: Any = None) -> dict[str, str]:
            # Not from this computer: 100 readers of its system log need gigabytes.
            return {"signals": "Name or service not known"}

        mon(app).collector.collect = collect  # type: ignore[method-assign]
        yield app


def bodies(hits: Hits) -> list[str]:
    return [b["body"] for b in hits.bodies]


async def many(m: Monitor, count: int, first: int = 0) -> None:
    for i in range(first, first + count):
        await m.emit(failing(f"service{i}"))
    await settle(m)


async def until(true: Callable[[], bool]) -> None:
    for _ in range(500):
        if true():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("did not happen within 5 s")


def used(m: Monitor, day: datetime | None = None) -> tuple[int, int]:
    return m.store.ai_runs_counted(aiuse.day_of(day or m.now()))


@pytest.fixture
def hits() -> Hits:
    return Hits()


LINE = "No AI explanation: the limit of {} for today is used up."


@pytest.fixture(autouse=True)
def one_by_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are about one question for each problem. The common question about many,
    and what it takes of the limit, is tested in test_together.py."""
    monkeypatch.setattr(together, "AT_LEAST", 1000)


async def test_a_paid_model_is_asked_at_most_50_times_a_day(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 100)
        assert model.asked == 50 and used(m) == (50, 50)
        # Every problem is told, the second half says why it has no explanation.
        told = bodies(hits)
        assert len(told) == 100
        assert sum(LINE.format(50) in b for b in told) == 50
        assert sum("Cause:" in b for b in told) == 50


async def test_a_model_at_home_has_no_limit(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, url=HOME), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 60)
        assert model.asked == 60
        assert m.diagnoser.daily_limit(m.now()) is None


async def test_used_up_the_message_goes_out_at_once_and_the_page_says_why(
    tmp_path: Path, hits: Hits, caplog: pytest.LogCaptureFixture
) -> None:
    cfg = paid(tmp_path, daily_budget=1, url=HOME, wait=3600, escalation=True)
    async with running(cfg, hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        second = m.diagnoser.tiers[2] = Model("second")
        await many(m, 1, first=0)
        hits.bodies.clear()
        second.asked = 0  # a confident answer about one problem may still escalate
        with caplog.at_level(logging.WARNING):
            await m.emit(failing("other"))
            await m.outbox.deliver_pending()  # at once: not after notify_wait_s
            assert LINE.format(1) in bodies(hits)[0]
            await m.emit(failing("third"))
            await settle(m)
        assert model.asked == 1
        assert second.asked == 0  # no second AI in place of the first one
        assert sum("daily limit of 1 AI runs" in r.message for r in caplog.records) == 1
        [row] = m.store.diagnoses_for(2)
        assert row.status == "limit" and row.result == {"limit": 1}
        assert m.store.latest_diagnosis(2) is None
        assert m.store.get_incident(2).state == "open"


async def test_a_message_that_waits_in_the_queue_gets_the_line(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, daily_budget=2), hits) as app:
        m = mon(app)
        gate = asyncio.Event()
        model = m.diagnoser.tiers[1] = Model(hang=gate)
        for i in range(5):
            await m.emit(failing(f"service{i}"))
        await m.outbox.deliver_pending()
        for _ in range(500):
            if len(m._running) == 2:
                break
            await asyncio.sleep(0.01)
        # The two that are asked still wait; the others need not wait for them.
        await m.outbox.deliver_pending()
        assert [LINE.format(2) in b for b in bodies(hits)] == [True] * 3
        gate.set()
        await settle(m)
        assert model.asked == 2 and len(hits.bodies) == 5


async def test_a_person_may_always_ask_and_uses_none_of_the_limit(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(paid(tmp_path, daily_budget=1), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 2)
        assert model.asked == 1
        assert m.start_investigation(2, tier=1)
        await settle(m)
        assert model.asked == 2 and used(m) == (1, 1)
        assert m.store.latest_diagnosis(2) is not None
        m.store.add_message(2, "user", "why?", m.now())
        await m.ask(2, "why?")
        assert model.asked == 3 and used(m) == (1, 1)
        [use] = aiuse.models_used(m.store, aiuse.configured_models(m.diagnoser), m.now())[:1]
        assert use.provider == "openai" and use.today.runs == 3 and use.today.input == 0
        assert use.today.unsplit == 300


async def test_with_0_only_a_person_asks(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, daily_budget=0, url=HOME), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 3)
        assert model.asked == 0
        assert all("only on request" in b for b in bodies(hits))
        assert m.start_investigation(1, tier=1)
        await settle(m)
        assert model.asked == 1


async def test_a_run_with_a_fallback_counts_once(tmp_path: Path, hits: Hits) -> None:
    cfg = paid(tmp_path, daily_budget=2, fallbacks=[ProviderConfig(url=PAID, model="other")])
    async with running(cfg, hits) as app:
        m = mon(app)
        first = m.diagnoser.tiers[1] = Model(fails=True)
        m.diagnoser.fallbacks[1] = [other := Model("other")]
        await many(m, 3)
        assert first.asked == 2 and other.asked == 2
        assert used(m) == (2, 2)


@pytest.mark.parametrize("home_first", [True, False])
async def test_the_model_at_home_stays_when_the_paid_one_is_used_up(
    tmp_path: Path, hits: Hits, home_first: bool
) -> None:
    urls = [HOME, PAID] if home_first else [PAID, HOME]
    cfg = paid(tmp_path, url=urls[0], fallbacks=[ProviderConfig(url=urls[1], model="b")])
    async with running(cfg, hits) as app:
        m = mon(app)
        m.store.add_ai_use(aiuse.day_of(m.now()), 1, "x", "y", "auto", runs=50, counted_paid=50)
        a = m.diagnoser.tiers[1] = Model("a")
        m.diagnoser.fallbacks[1] = [b := Model("b")]
        await many(m, 1)
        home, other = (a, b) if home_first else (b, a)
        assert home.asked == 1 and other.asked == 0
        assert "Cause:" in bodies(hits)[0]
        assert m.diagnoser.left_out_now(m.now()) is None


async def test_the_one_at_home_fails_and_the_paid_one_may_not_be_asked(
    tmp_path: Path, hits: Hits
) -> None:
    cfg = paid(tmp_path, url=HOME, fallbacks=[ProviderConfig(url=PAID, model="b")])
    async with running(cfg, hits) as app:
        m = mon(app)
        m.store.add_ai_use(aiuse.day_of(m.now()), 1, "x", "y", "auto", runs=50, counted_paid=50)
        m.diagnoser.tiers[1] = Model("a", fails=True)
        m.diagnoser.fallbacks[1] = [b := Model("b")]
        await many(m, 1)
        assert b.asked == 0
        assert LINE.format(50) in bodies(hits)[0]
        assert [r.status for r in m.store.diagnoses_for(1)] == ["failed", "limit"]


async def test_a_new_utc_day_has_a_new_limit(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, daily_budget=1), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 1)
        incident = m.store.get_incident(1)
        now = m.now()
        assert await m.diagnoser.diagnose(incident, {}, 1, now, auto=True) is None
        tomorrow = aiuse.next_day(now)
        assert m.diagnoser.left_out_now(tomorrow) is None
        assert await m.diagnoser.diagnose(incident, {}, 1, tomorrow, auto=True) is not None
        # A clock that jumps back finds that day's count again.
        assert await m.diagnoser.diagnose(incident, {}, 1, now, auto=True) is None
        assert model.asked == 2


async def test_the_count_survives_a_restart_and_deleted_incidents(
    tmp_path: Path, hits: Hits
) -> None:
    path = tmp_path / "db" / "monaitoring.db"
    async with running(paid(tmp_path, daily_budget=2), hits, Store(path)) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model()
        await many(m, 2)
        m.store.set_state(1, IncidentState.RESOLVED, m.now())
        m.store.prune(
            m.now() + timedelta(days=2), probe_days=1, probe_hourly_days=1, incident_days=1
        )
    async with running(paid(tmp_path, daily_budget=2), hits, Store(path)) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 1, first=10)
        assert model.asked == 0
    # A higher number, read at the next start, lets it ask again.
    async with running(paid(tmp_path, daily_budget=3), hits, Store(path)) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model()
        await many(m, 2, first=20)
        assert model.asked == 1


async def test_a_run_counts_before_the_model_answers(tmp_path: Path, hits: Hits) -> None:
    """What `kill -9` in the middle of a request leaves behind."""
    path = tmp_path / "db" / "monaitoring.db"
    async with running(paid(tmp_path), hits, Store(path)) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Model(hang=asyncio.Event())
        await m.emit(failing())
        for _ in range(500):
            if model.asked:
                break
            await asyncio.sleep(0.01)
        other = Store(path)
        assert other.ai_runs_counted(aiuse.day_of(m.now())) == (1, 1)
        other.close()


async def test_a_reopened_incident_is_marked_once(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, daily_budget=0), hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model()
        await many(m, 1)
        for _ in range(2):
            assert m.start_investigation(1)
            await settle(m)
        assert [r.status for r in m.store.diagnoses_for(1)] == ["limit"]


async def test_no_model_is_asked_about_info_and_so_nothing_is_left_out(
    tmp_path: Path, hits: Hits
) -> None:
    async with running(paid(tmp_path, daily_budget=0), hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model()
        await m.emit(failing().model_copy(update={"severity": Severity.INFO}))
        await settle(m)
        assert m.store.diagnoses_for(1) == []


# -- many problems at once --------------------------------------------------------------------


async def test_a_burst_stays_inside_the_budget_of_the_second_ai(tmp_path: Path, hits: Hits) -> None:
    cfg = paid(tmp_path, url=HOME, escalation=True)
    assert cfg.models.escalation is not None
    cfg.models.escalation.daily_budget = 3
    cfg.models.escalation.min_confidence = 1.0  # every answer of the first one goes on
    async with running(cfg, hits) as app:
        m = mon(app)
        first, second = Model(), Model("second")
        m.diagnoser.tiers.update({1: first, 2: second})
        await many(m, 20)
        # All 20 got in line while the budget was untouched; it counts who starts.
        assert first.asked == 20 and second.asked == 3
        assert m.diagnoser.budget_left(m.now()) == 0
        assert len(hits.bodies) == 20  # and everybody is told what the first one said


async def test_a_person_does_not_wait_behind_a_burst(tmp_path: Path, hits: Hits) -> None:
    class Slow(Model):
        """Answers one question each time it is let go; it notes who asked."""

        def __init__(self) -> None:
            super().__init__()
            self.go = asyncio.Semaphore(0)
            self.by_itself: list[bool] = []

        async def complete(
            self, system: str, messages: list[dict[str, str]], *, json_output: bool
        ) -> Completion:
            self.by_itself.append(json_output)  # the chat takes plain text
            await self.go.acquire()
            return Completion(text=json.dumps(GOOD), tokens=1)

    async with running(paid(tmp_path, url=HOME), hits) as app:
        m = mon(app)
        model = m.diagnoser.tiers[1] = Slow()
        for i in range(10):
            await m.emit(failing(f"service{i}"))
        await until(lambda: len(model.by_itself) == 2)
        m.store.add_message(1, "user", "why?", m.now())
        chat = asyncio.create_task(m.ask(1, "why?"))
        await asyncio.sleep(0.05)
        assert model.by_itself == [True, True]  # never more than two at a time
        model.go.release()
        await until(lambda: len(model.by_itself) == 3)
        assert model.by_itself[2] is False  # not the third of the eight that wait
        for _ in range(20):
            model.go.release()
        await chat
        await settle(m)
        assert model.by_itself.count(True) == 10


async def test_the_evidence_of_four_problems_at_a_time(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, url=HOME), hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model()
        gate = asyncio.Event()
        reading: list[int] = []

        async def collect(incident: Any, now: Any = None) -> dict[str, str]:
            reading.append(incident.id)
            await gate.wait()
            return {"signals": "Name or service not known"}

        m.collector.collect = collect  # type: ignore[method-assign]
        for i in range(12):
            await m.emit(failing(f"service{i}"))
        await m.emit(failing("small").model_copy(update={"severity": Severity.INFO}))
        await asyncio.sleep(0.05)
        assert len(reading) == 4
        assert m.start_investigation(13, tier=1)  # a person asks: at once
        await until(lambda: 13 in reading)
        assert len(reading) == 5
        gate.set()
        await settle(m)
        assert sorted(reading) == list(range(1, 14))
        assert all(m.store.latest_diagnosis(i) for i in range(1, 14))


# -- what was used ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "usage, kinds, total",
    [
        (
            {
                "prompt_tokens": 1000,
                "completion_tokens": 50,
                "total_tokens": 1050,
                "prompt_tokens_details": {"cached_tokens": 400},
            },
            {"input": 600, "cache_write": 0, "cache_read": 400, "output": 50},
            1050,
        ),
        (
            {"prompt_tokens": 10, "completion_tokens": 5},
            {"input": 10, "cache_write": 0, "cache_read": 0, "output": 5},
            None,
        ),
        ({"total_tokens": 80}, None, 80),
        (None, None, None),
    ],
)
async def test_the_openai_provider_tells_the_tokens_by_kind(
    usage: dict[str, Any] | None, kinds: dict[str, int] | None, total: int | None
) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(404)
        choice = {"message": {"content": "ok"}, "finish_reason": "stop"}
        return httpx.Response(200, json={"choices": [choice], "usage": usage})

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        provider = OpenAIProvider(ModelConfig(context_tokens=100_000), client)
        got = await provider.complete("s", [{"role": "user", "content": "q"}], json_output=False)
    assert got.kinds == kinds and got.tokens == total


async def test_a_failed_run_keeps_what_its_answers_cost() -> None:
    """Cut off twice: both answers are paid for, though there is no result."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(404)
        choice = {"message": {"content": "{"}, "finish_reason": "length"}
        usage = {"prompt_tokens": 100, "completion_tokens": 10, "total_tokens": 110}
        return httpx.Response(200, json={"choices": [choice], "usage": usage})

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        cfg = ModelConfig(context_tokens=100_000)
        with pytest.raises(ProviderError) as failed:
            await ask_fitted(
                OpenAIProvider(cfg, client),
                cfg,
                "s",
                lambda room: ([{"role": "user", "content": "q"}], Fitted({}, False)),
                json_output=True,
                session=None,
            )
    assert failed.value.tokens == 220
    assert failed.value.kinds == {"input": 200, "cache_write": 0, "cache_read": 0, "output": 20}


async def test_a_left_out_run_does_not_wait_for_a_slot(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path, daily_budget=2), hits) as app:
        m = mon(app)
        gate = asyncio.Event()
        m.diagnoser.tiers[1] = Model(hang=gate)
        for i in range(2):  # both slots, and the whole limit
            await m.emit(failing(f"service{i}"))
        await asyncio.sleep(0)
        for _ in range(500):
            if used(m)[0] == 2:
                break
            await asyncio.sleep(0.01)
        await m.emit(failing("third"))
        for _ in range(500):
            if m.store.diagnoses_for(3):
                break
            await asyncio.sleep(0.01)
        assert [r.status for r in m.store.diagnoses_for(3)] == ["limit"]
        gate.set()
        await settle(m)


async def test_tokens_are_added_up_also_of_failed_runs(tmp_path: Path, hits: Hits) -> None:
    split = {"input": 600, "cache_write": 100, "cache_read": 300, "output": 50}
    cfg = paid(tmp_path, fallbacks=[ProviderConfig(url=PAID, model="b")])
    async with running(cfg, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model("a", fails=True, tokens=70)
        m.diagnoser.fallbacks[1] = [Model("b", kinds=split, tokens=1050)]
        await many(m, 1)
        m.diagnoser.fallbacks[1] = [Model("b", tokens=None)]
        await many(m, 1, first=1)
        shown = aiuse.models_used(m.store, aiuse.configured_models(m.diagnoser), m.now())
        uses = {u.model: u.today for u in shown}
    assert uses["a"].runs == uses["a"].failed == 2 and uses["a"].unsplit == 140
    b = uses["b"]
    assert (b.runs, b.input, b.cached, b.output, b.untold) == (2, 1000, 300, 50, 1)


def use_of_one_day(store: Store, day: datetime, **counts: int) -> None:
    counts = {"runs": 1, "done": 1, **counts}
    store.add_ai_use(aiuse.day_of(day), 1, "openai", "m", "auto", **counts)


def test_money_only_with_a_price_and_never_for_a_subscription() -> None:
    store = Store(":memory:")
    use_of_one_day(store, NOON, input=1_000_000, cache_read=500_000, output=100_000)
    price = {"input": 4, "output": 20, "cache_read": 0.2}
    cfg = ModelConfig(url=PAID, price_per_million=price)

    def amount(model: ProviderConfig | None) -> float | None:
        [use] = aiuse.models_used(store, {(1, "openai", "m"): model}, NOON)
        return use.today.amount

    assert amount(cfg) == pytest.approx(4 + 0.1 + 2)
    # Without prices for the cache: that of the input, so never too low.
    plain = ModelConfig(url=PAID, price_per_million={"input": 4, "output": 20})
    assert amount(plain) == pytest.approx(4 + 2 + 2)
    assert amount(ModelConfig(url=PAID)) is None
    assert amount(ModelConfig(provider="claude-code", price_per_million=price)) is None
    assert amount(None) is None
    # No longer in the config: still shown, marked, without an amount.
    [gone] = aiuse.models_used(store, {}, NOON)
    assert not gone.configured and gone.today.amount is None
    assert aiuse.models_used(store, {}, NOON + timedelta(days=30)) == []


def test_the_summary_line_is_about_the_last_full_day() -> None:
    store = Store(":memory:")
    assert aiuse.digest_line(store, {}, NOON) == ""
    yesterday = NOON - timedelta(days=1)
    use_of_one_day(store, yesterday, runs=12, done=12, input=340_000, output=8_000)
    use_of_one_day(store, NOON, input=5)  # today: in tomorrow's summary
    said = "AI yesterday (UTC): 12 explanations, 340,000 tokens read, 8,000 written."
    assert aiuse.digest_line(store, {}, NOON) == said
    cfg = ModelConfig(url=PAID, price_per_million={"input": 4, "output": 20})
    priced = aiuse.digest_line(store, {(1, "openai", "m"): cfg}, NOON)
    assert priced == said + " Estimate: 1.52 in the currency of your prices."
    silent = Store(":memory:")
    use_of_one_day(silent, yesterday, untold=1)
    assert aiuse.digest_line(silent, {}, NOON).endswith("1 explanation; no token counts were told.")


async def test_the_summary_carries_the_line(tmp_path: Path, hits: Hits) -> None:
    async with running(paid(tmp_path), hits) as app:
        m = mon(app)
        use_of_one_day(m.store, m.now() - timedelta(days=1), input=9, output=2)
        m.send_digest(m.now())
        assert "AI yesterday (UTC): 1 explanation" in m.store.list_digests()[0]["body"]


async def test_settings_and_metrics_tell_the_limit_and_the_use(tmp_path: Path, hits: Hits) -> None:
    cfg = paid(tmp_path, daily_budget=1, price_per_million={"input": 4, "output": 20})
    cfg.metrics.enabled = True
    async with running(cfg, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Model(kinds={"input": 1000, "output": 100}, tokens=1100)
        await many(m, 3)
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as api:
            assert (await api.get("/api/settings")).json()["ai"] is None  # not for strangers
            token = (cfg.server.state_dir / "admin-token").read_text().strip()
            owner = {"Authorization": f"Bearer {token}"}
            ai = (await api.get("/api/settings", headers=owner)).json()["ai"]
            text = (await api.get("/metrics")).text
            areas = (await api.get("/api/coverage")).json()["areas"]
    assert ai["limit"]["limit"] == 1 and ai["limit"]["used"] == 1 and ai["limit"]["reached"]
    assert ai["limit"]["until"]
    use = next(u for u in ai["models"] if u["today"]["runs"])
    assert use["today"]["input"] == 1000 and use["today"]["output"] == 100
    assert use["month"]["amount"] == pytest.approx(0.006)
    assert "monaitoring_diagnosis_daily_limit 1.0" in text
    assert "monaitoring_diagnosis_daily_limit_remaining 0.0" in text
    assert "monaitoring_diagnosis_left_out_total 2.0" in text
    area = next(a for a in areas if a["id"] == "ai")
    assert area["reason"].startswith("The limit of 1 for today is used up") and area["until"]


def test_the_use_is_kept_400_days() -> None:
    store = Store(":memory:")
    for age in (399, 401):
        use_of_one_day(store, NOON - timedelta(days=age))
    store.prune(NOON, probe_days=None, probe_hourly_days=None, incident_days=None)
    assert len(store.ai_use_since("2000-01-01")) == 1


def test_an_older_database_gets_the_table(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    store = Store(path)
    with store._tx() as c:
        c.execute("DROP TABLE dashboard_check_changes")  # v25
        c.execute("DROP TABLE dashboard_checks")  # v25
        c.execute("DROP TABLE ai_use")
        c.execute("DROP TABLE job_runs")
        c.execute("DROP TABLE jobs")
        c.execute("DROP TABLE host_samples")
        c.execute("DROP TABLE pull_requests")
        c.execute("DROP TABLE image_dates")
        for column in ("told_at", "ack_at", "reminded_until"):
            c.execute(f"ALTER TABLE incidents DROP COLUMN {column}")
        c.execute("ALTER TABLE incident_subjects DROP COLUMN drive")
        c.execute("ALTER TABLE host_events DROP COLUMN until")
        c.execute("DROP TABLE owner_notes")
        c.execute("DROP INDEX diagnoses_verdict")
        c.execute("ALTER TABLE diagnoses DROP COLUMN verdict")
        c.execute("ALTER TABLE incidents DROP COLUMN muted_severity")  # v24
        c.execute("ALTER TABLE mutes DROP COLUMN severity")  # v24
        c.execute("PRAGMA user_version=14")
    store.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS)
    assert store.ai_runs_counted("2026-12-22") == (0, 0)


def test_the_config_takes_a_limit_and_a_price() -> None:
    assert ModelConfig().daily_budget is None
    for wrong in ({"daily_budget": -1}, {"price_per_million": {"input": 1}}):
        with pytest.raises(ValueError):
            ModelConfig(**wrong)
    price = {"input": 1, "output": 2}
    cfg = Config.model_validate(
        {"models": {"default": {"provider": "claude-code", "price_per_million": price}}}
    )
    said = [p.text for p in check_references(cfg, files=False)]
    assert any("not used for claude-code" in text for text in said)
