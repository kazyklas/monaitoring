"""Issue #4: several AI providers per tier, tried in order, and keys from the environment."""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from monaitoring.app import create_app
from monaitoring.config import ConfigError, EscalationConfig, ModelConfig, parse_config
from monaitoring.models import IncidentState
from monaitoring.providers import Completion, OpenAIProvider, ProviderError
from monaitoring.store import Store

from .test_dashboard import client
from .test_diagnosis import GOOD, FakeProvider, Hits, config, failing, mon, settle, start


@pytest.fixture
def hits() -> Hits:
    return Hits()


# -- config ------------------------------------------------------------------------------


def test_fallbacks_parse_and_inherit_the_tier_limits() -> None:
    cfg = parse_config(
        {
            "models": {
                "escalation": {
                    "provider": "claude-code",
                    "max_tool_calls": 8,
                    "fallbacks": [
                        {
                            "provider": "openai",
                            "url": "https://api.openai.com/v1",
                            "model": "gpt-5",
                            "api_key_env": "OPENAI_API_KEY",
                        },
                        {"provider": "anthropic", "timeout_s": 60},
                        {"provider": "openai"},  # a local Ollama as the last resort
                    ],
                }
            }
        }
    )
    esc = cfg.models.escalation
    assert esc is not None
    first, openai, anthropic, local = esc.chain()
    assert first is esc and first.provider == "claude-code"
    assert openai.model == "gpt-5" and openai.api_key_env == "OPENAI_API_KEY"
    # Unset limits come from the tier (tier 2's 300 s run), set ones are kept.
    assert openai.timeout_s == 300 and openai.max_tool_calls == 8
    assert anthropic.timeout_s == 60 and anthropic.model == "claude-opus-5-6"
    assert str(local.url) == "http://127.0.0.1:11434/v1" and local.model == "qwen4"


def test_a_tier_without_fallbacks_is_unchanged() -> None:
    m = ModelConfig()
    assert m.fallbacks == [] and m.chain() == [m]
    assert EscalationConfig(provider="claude-code").chain()[0].provider == "claude-code"


@pytest.mark.parametrize("name", ["OPENAI KEY", "1KEY", "KEY=x", ""])
def test_api_key_env_must_be_a_variable_name(name: str) -> None:
    with pytest.raises(ConfigError) as err:
        parse_config({"models": {"default": {"api_key_env": name}}})
    assert "api_key_env" in str(err.value)


def test_fallbacks_cannot_nest() -> None:
    # A fallback is one provider, not a tier: a nested `fallbacks` is an ignored unknown key.
    cfg = parse_config(
        {"models": {"default": {"fallbacks": [{"provider": "openai", "fallbacks": [{}]}]}}}
    )
    assert cfg.models.default is not None
    assert not hasattr(cfg.models.default.fallbacks[0], "fallbacks")


# -- keys from the environment -----------------------------------------------------------


def _echo_auth(seen: list[str | None]) -> httpx.AsyncClient:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":  # not the questions about the window (issue #70)
            seen.append(req.headers.get("authorization"))
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_openai_key_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MONAITORING_TEST_KEY", "sk-from-env\n")
    seen: list[str | None] = []
    cfg = ModelConfig(url="https://api.openai.invalid/v1", api_key_env="MONAITORING_TEST_KEY")
    p = OpenAIProvider(cfg, _echo_auth(seen))
    assert await p.complete("s", [], json_output=False) == Completion("{}", None)
    assert seen == ["Bearer sk-from-env"]


async def test_key_file_wins_over_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MONAITORING_TEST_KEY", "sk-from-env")
    key = tmp_path / "key"
    key.write_text("sk-from-file\n")
    seen: list[str | None] = []
    cfg = ModelConfig(api_key_file=key, api_key_env="MONAITORING_TEST_KEY")
    await OpenAIProvider(cfg, _echo_auth(seen)).complete("s", [], json_output=False)
    assert seen == ["Bearer sk-from-file"]


async def test_a_missing_variable_is_a_provider_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MONAITORING_TEST_KEY", raising=False)
    seen: list[str | None] = []
    p = OpenAIProvider(ModelConfig(api_key_env="MONAITORING_TEST_KEY"), _echo_auth(seen))
    with pytest.raises(ProviderError) as err:
        await p.complete("s", [], json_output=False)
    assert str(err.value) == "environment variable MONAITORING_TEST_KEY is not set"
    assert seen == []  # never sent without the key it was told to use


# -- the chain at work -------------------------------------------------------------------


async def test_a_failed_provider_falls_back_to_the_next(tmp_path: Path, hits: Hits) -> None:
    async with start(tmp_path, hits) as app:
        m = mon(app)
        claude = FakeProvider("claude-code", ["ERROR"])
        openai = FakeProvider("openai", [json.dumps(GOOD)])
        m.diagnoser.tiers[1] = claude
        m.diagnoser.fallbacks[1] = [openai]
        await m.emit(failing())
        await settle(m)
        inc = m.store.list_incidents()[0]
        runs = m.store.diagnoses_for(inc.id)
        assert [(d.provider, d.status, d.fallback) for d in runs] == [
            ("claude-code", "failed", False),
            ("openai", "done", True),
        ]
        assert runs[0].error == "HTTP 500"
        # The same evidence went to both.
        assert claude.calls[0][1] == openai.calls[0][1]
        assert inc.state is IncidentState.DIAGNOSED
        assert hits.bodies[0]["incident"]["diagnosis"]["confidence"] == 0.85


async def test_an_unusable_reply_also_falls_back(tmp_path: Path, hits: Hits) -> None:
    async with start(tmp_path, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = FakeProvider("openai", ["not json at all"])
        m.diagnoser.fallbacks[1] = [FakeProvider("anthropic", [json.dumps(GOOD)])]
        await m.emit(failing())
        await settle(m)
        runs = m.store.diagnoses_for(m.store.list_incidents()[0].id)
        assert [d.status for d in runs] == ["failed", "done"]


async def test_when_every_provider_fails_the_plain_alert_goes_out(
    tmp_path: Path, hits: Hits
) -> None:
    async with start(tmp_path, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = FakeProvider("claude-code", ["ERROR"])
        m.diagnoser.fallbacks[1] = [FakeProvider("openai", ["ERROR"])]
        await m.emit(failing())
        await settle(m)
        runs = m.store.diagnoses_for(m.store.list_incidents()[0].id)
        assert [(d.status, d.fallback) for d in runs] == [("failed", False), ("failed", True)]
        assert [b["event"] for b in hits.bodies] == ["opened"]
        assert hits.bodies[0]["incident"]["diagnosis"] is None


async def test_fallbacks_do_not_spend_the_tier2_budget(tmp_path: Path, hits: Hits) -> None:
    async with start(tmp_path, hits, escalation=True) as app:
        m = mon(app)
        assert m.config.models.escalation is not None
        m.config.models.escalation.daily_budget = 2
        unsure = GOOD | {"confidence": 0.3, "probable_cause": "unclear"}
        m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(unsure)])
        m.diagnoser.tiers[2] = FakeProvider("claude-code", ["ERROR"])
        m.diagnoser.fallbacks[2] = [FakeProvider("openai", [json.dumps(GOOD)])]
        await m.emit(failing())
        await settle(m)
        runs = m.store.diagnoses_for(m.store.list_incidents()[0].id)
        assert [(d.tier, d.provider, d.status) for d in runs] == [
            (1, "openai", "done"),
            (2, "claude-code", "failed"),
            (2, "openai", "done"),
        ]
        assert m.diagnoser.budget_left(datetime.now(UTC)) == 1  # one run, not two
        assert [b["event"] for b in hits.bodies] == ["opened", "improved"]


async def test_follow_up_questions_fall_back_too(tmp_path: Path, hits: Hits) -> None:
    async with start(tmp_path, hits) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = FakeProvider("openai", [json.dumps(GOOD)])
        await m.emit(failing())
        await settle(m)
        inc = m.store.list_incidents()[0]
        m.diagnoser.tiers[1] = FakeProvider("claude-code", ["ERROR"])
        m.diagnoser.fallbacks[1] = [FakeProvider("openai", ["Restart the resolver."])]
        assert await m.diagnoser.answer(inc, "what now?") == "Restart the resolver."
        m.diagnoser.fallbacks[1] = [FakeProvider("openai", ["ERROR"])]
        with pytest.raises(ProviderError):
            await m.diagnoser.answer(inc, "and now?")


async def test_the_app_builds_the_chain_and_shows_it(tmp_path: Path, hits: Hits) -> None:
    cfg = config(tmp_path, escalation=True)
    cfg.models.escalation = EscalationConfig(
        provider="claude-code",
        config_dir=tmp_path / "claude",
        command=str(tmp_path / "no-claude"),
        fallbacks=[
            {
                "provider": "openai",
                "url": "https://api.openai.com/v1",
                "model": "gpt-5",
                "api_key_env": "OPENAI_API_KEY",
            },
            {"provider": "anthropic"},
        ],
    )
    app = create_app(
        cfg,
        start_background=False,
        store=Store(":memory:"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(hits)),
    )
    async with app.router.lifespan_context(app):
        d = mon(app).diagnoser
        assert [p.name for _, p in d.chain(2)] == ["claude-code", "openai", "anthropic"]
        assert [c.provider for c, _ in d.chain(2) if c] == ["claude-code", "openai", "anthropic"]
        assert 1 not in d.fallbacks
        token = (tmp_path / "admin-token").read_text().strip()
        async with client(app) as c:
            headers = {"Authorization": f"Bearer {token}"}
            data = (await c.get("/api/settings", headers=headers)).json()
    status = data["models"]["escalation"].pop("status")
    assert status["cli"] is None and status["copy"] == "missing" and status["seed"] is None
    assert status["problems"] == [
        "the `claude` CLI is not installed or not on PATH",
        "config_dir has no login yet",
    ]
    assert "install Claude Code" in status["hint"]
    assert "status" not in data["models"]["escalation"]["fallbacks"][0]  # claude-code only
    assert data["models"]["escalation"] == {
        "provider": "claude-code",
        "model": None,
        "credentials": f"config folder {tmp_path / 'claude'}",  # where, never what
        "fallbacks": [
            {
                "provider": "openai",
                "model": "gpt-5",
                "credentials": "environment variable OPENAI_API_KEY",
                "context": {"tokens": 128_000, "source": "assumed"},
            },
            {
                "provider": "anthropic",
                "model": "claude-opus-5-6",
                "credentials": "ANTHROPIC_API_KEY or an ant profile",
            },
        ],
    }
