"""The daily limit of the first AI, and what the AI uses.

A model that can cost money (`ProviderConfig.hosted()`) is asked by itself at most 50 times
a UTC day, unless `models.default.daily_budget` says otherwise. Everything is added up in the
table `ai_use`; Settings and the daily summary read it here. Amounts of money are worked out
when they are shown, from the prices in the config of now.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel

from .config import ModelConfig, ProviderConfig
from .store import Store

PAID_DAILY_BUDGET = 50
SHOWN_DAYS = 30
TOKEN_COLUMNS = ("input", "cache_write", "cache_read", "output", "unsplit")


def day_of(now: datetime) -> str:
    return now.astimezone(UTC).date().isoformat()


def next_day(now: datetime) -> datetime:
    """When the limit starts anew."""
    start = now.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    return start + timedelta(days=1)


@dataclass(frozen=True)
class DailyLimit:
    number: int
    # True: every run counts (the number is from the config). False: only runs that ask a
    # paid model, and only paid models are left out.
    every: bool
    used: int

    @property
    def reached(self) -> bool:
        return self.used >= self.number


def daily_limit(
    store: Store,
    model: ModelConfig | None,
    chain: Sequence[ProviderConfig | None],
    now: datetime,
) -> DailyLimit | None:
    """The limit of the first AI and how much of it is used today; None: there is none."""
    if model is None:
        return None
    every = model.daily_budget is not None
    if not every and not any(cfg is not None and cfg.hosted() for cfg in chain):
        return None
    all_runs, paid_runs = store.ai_runs_counted(day_of(now))
    number = model.daily_budget if model.daily_budget is not None else PAID_DAILY_BUDGET
    return DailyLimit(number, every, all_runs if every else paid_runs)


def left_out_text(number: int) -> str:
    """The line at the end of a message that goes out without an explanation."""
    if number == 0:
        return "No AI explanation: the limit is 0, so the AI is asked only on request."
    return f"No AI explanation: the limit of {number} for today is used up."


# -- what was used ---------------------------------------------------------------------------


class Use(BaseModel):
    runs: int = 0  # how often the model was asked
    failed: int = 0
    input: int = 0  # all tokens read, those from and for the cache too
    cached: int = 0  # the part of `input` that was read from the cache
    output: int = 0
    unsplit: int = 0  # tokens the server did not say were read or written
    untold: int = 0  # answers without any token count
    amount: float | None = None  # an estimate, in the currency of the prices


class ModelUse(BaseModel):
    tier: int
    provider: str
    model: str
    configured: bool  # False: used in the last 30 days and no longer in the config
    subscription: bool  # claude-code: not paid by the token
    today: Use
    month: Use  # the last 30 days, today included
    # The owner's answers to "Was this right?", of all explanations that are still kept.
    right: int = 0
    wrong: int = 0


class LimitInfo(BaseModel):
    limit: int
    used: int
    reached: bool
    every: bool  # False: only models that cost money count and are left out
    until: datetime  # when it starts anew


class AiUse(BaseModel):
    limit: LimitInfo | None = None
    models: list[ModelUse] = []


Configured = dict[tuple[int, str, str], ProviderConfig | None]


def configured_models(diagnoser: Any) -> Configured:
    """(tier, provider, model) -> config, of every provider that can be asked."""
    found: Configured = {}
    for tier in (1, 2):
        for cfg, provider in diagnoser.chain(tier):
            found.setdefault((tier, provider.name, provider.model), cfg)
    return found


def _amount(cfg: ProviderConfig | None, row: dict[str, int]) -> float | None:
    if cfg is None or cfg.price_per_million is None or cfg.provider == "claude-code":
        return None
    price = cfg.price_per_million
    cache_read = price.input if price.cache_read is None else price.cache_read
    cache_write = price.input if price.cache_write is None else price.cache_write
    total = (
        row["input"] * price.input
        + row["cache_write"] * cache_write
        + row["cache_read"] * cache_read
        + row["output"] * price.output
        + row["unsplit"] * max(price.input, price.output)
    )
    return total / 1_000_000


def _use(rows: Sequence[sqlite3.Row], cfg: ProviderConfig | None) -> Use:
    names = ("runs", "failed", "untold", *TOKEN_COLUMNS)
    total = {name: sum(int(r[name]) for r in rows) for name in names}
    return Use(
        runs=total["runs"],
        failed=total["failed"],
        input=total["input"] + total["cache_write"] + total["cache_read"],
        cached=total["cache_read"],
        output=total["output"],
        unsplit=total["unsplit"],
        untold=total["untold"],
        amount=_amount(cfg, total),
    )


def models_used(store: Store, configured: Configured, now: datetime) -> list[ModelUse]:
    """Every model that was used in the last 30 days or is configured."""
    today = day_of(now)
    rows: dict[tuple[int, str, str], list[sqlite3.Row]] = {key: [] for key in configured}
    for row in store.ai_use_since(day_of(now - timedelta(days=SHOWN_DAYS - 1))):
        rows.setdefault((row["tier"], row["provider"], row["model"]), []).append(row)
    answers = {
        (r["tier"], r["provider"], r["model"], r["verdict"]): r["n"] for r in store.verdict_counts()
    }
    out = []
    for key, found in sorted(rows.items(), key=lambda item: (item[0] not in configured, item[0])):
        tier, provider, model = key
        cfg = configured.get(key)
        out.append(
            ModelUse(
                tier=tier,
                provider=provider,
                model=model,
                configured=key in configured,
                subscription=provider == "claude-code",
                today=_use([r for r in found if r["day"] == today], cfg),
                month=_use(found, cfg),
                right=answers.get((*key, "right"), 0),
                wrong=answers.get((*key, "wrong"), 0),
            )
        )
    return out


def summary(store: Store, model: ModelConfig | None, diagnoser: Any, now: datetime) -> AiUse:
    """For `GET /api/settings`."""
    chain = [cfg for cfg, _ in diagnoser.chain(1)]
    limit = daily_limit(store, model, chain, now) if chain else None
    return AiUse(
        limit=LimitInfo(
            limit=limit.number,
            used=limit.used,
            reached=limit.reached,
            every=limit.every,
            until=next_day(now),
        )
        if limit
        else None,
        models=models_used(store, configured_models(diagnoser), now),
    )


def digest_line(store: Store, configured: Configured, now: datetime) -> str:
    """One line about the last full UTC day, empty when the AI was not used. A full day, so
    that two summaries never count the same use, and none is lost between them."""
    day = day_of(now - timedelta(days=1))
    rows = [r for r in store.ai_use_since(day) if r["day"] == day]
    if not sum(r["runs"] for r in rows):
        return ""
    explained = sum(r["done"] for r in rows if r["purpose"] != "chat")
    read = sum(r["input"] + r["cache_write"] + r["cache_read"] for r in rows)
    written = sum(r["output"] for r in rows)
    unsplit = sum(r["unsplit"] for r in rows)
    line = f"AI yesterday (UTC): {explained:,} explanation{'' if explained == 1 else 's'}"
    if read or written:
        line += f", {read:,} tokens read, {written:,} written"
        if unsplit:
            line += f", {unsplit:,} not split"
        line += "."
    elif unsplit:
        line += f", {unsplit:,} tokens."
    else:
        line += "; no token counts were told."
    amounts = []
    priced = True
    for row in rows:
        cfg = configured.get((row["tier"], row["provider"], row["model"]))
        amount = _amount(cfg, {name: row[name] for name in TOKEN_COLUMNS})
        if amount is None:
            priced = False
        else:
            amounts.append(amount)
    if amounts:
        part = "" if priced else " for the models with a price"
        line += f" Estimate{part}: {sum(amounts):.2f} in the currency of your prices."
    return line
