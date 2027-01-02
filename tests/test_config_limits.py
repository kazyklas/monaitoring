"""Every number in the config has limits (#60): a value that would delete the history or
switch alerts off is refused with a readable sentence."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_args

import annotated_types
import pytest
from pydantic import BaseModel

from monaitoring.config import Config, ConfigError, load_config
from monaitoring.config_errors import is_model, plain_types
from monaitoring.references import check_references

TOKEN = "t" * 20


def load(tmp_path: Path, text: str) -> Config:
    path = tmp_path / "config.yaml"
    path.write_text(text)
    path.chmod(0o640)
    return load_config(path)


def error_of(tmp_path: Path, text: str) -> str:
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, text)
    return str(caught.value)


def nested(key: str, value: str) -> str:
    """`a.b` and a value as YAML; `apps.x` is a key of the one app."""
    *sections, last = key.split(".")
    if sections == ["apps"]:
        return f"apps:\n  - name: a\n    token: {TOKEN}\n    {last}: {value}\n"
    text = f"{last}: {value}"
    for section in reversed(sections):
        text = f"{section}: {{{text}}}"
    return text + "\n"


# -- the values of the issue ------------------------------------------------------------------

DAYS = "write a number of days from 1 to 3650, or use `forever` to keep everything."
TABLE = [
    ("retention.incident_days", "0", DAYS),
    ("retention.probe_days", "-1", DAYS),
    (
        "notify_rules.reopen_window_s",
        "-5",
        "write 0 or more. Allowed: 0 to 7 days.",
    ),
    (
        "notify_rules.flap_threshold",
        "0",
        "the smallest number allowed is 1. Write a larger one. Allowed: 1 to 100.",
    ),
    ("notify_rules.delivery_ttl_s", "0", "write at least 1 minute. Allowed: 1 minute to 30 days."),
    ("notify_rules.recovery_holddown_s", "-1", "write 0 or more. Allowed: 0 to 1 day."),
    (
        "apps.expire_after_s",
        "0",
        "write at least 1 minute. Allowed: 1 minute to 3650 days. "
        "Or write null: then the report never closes on its own.",
    ),
    # Limits that the code keeps as 200.0 and 1.0.
    (
        "detectors.resources.gpu_temp_c",
        "500",
        "the largest number allowed is 200. Write a smaller one. "
        "Allowed: more than 0, at most 200.",
    ),
    (
        "models.escalation.min_confidence",
        "60",
        "the largest number allowed is 1. Write a smaller one. Allowed: 0 to 1.",
    ),
]


@pytest.mark.parametrize(("key", "value", "sentence"), TABLE, ids=[row[0] for row in TABLE])
def test_each_value_of_the_issue_is_refused(
    key: str, value: str, sentence: str, tmp_path: Path
) -> None:
    message = error_of(tmp_path, nested(key, value))
    shown = key.replace("apps.", "apps[0].")
    assert message.endswith(f"{shown}: {sentence}")
    assert "line " in message


@pytest.mark.parametrize("key", ["probe_days", "probe_hourly_days", "incident_days"])
def test_forever_keeps_everything(key: str, tmp_path: Path) -> None:
    for written in ("forever", "Forever", "' forever '"):
        config = load(tmp_path, nested(f"retention.{key}", written))
        assert getattr(config.retention, key) is None
        assert config.retention.model_dump(mode="json")[key] == "forever"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("probe_days", "0"),
        ("probe_hourly_days", "0d"),
        ("incident_days", "3651"),
        ("probe_days", "-7"),
    ],
)
def test_days_out_of_range_say_how_to_keep_everything(key: str, value: str, tmp_path: Path) -> None:
    assert DAYS in error_of(tmp_path, nested(f"retention.{key}", value))


def test_a_key_with_nothing_behind_it_is_not_forever(tmp_path: Path) -> None:
    message = error_of(tmp_path, "retention:\n  incident_days:\n")
    assert "nothing is written here" in message


def test_a_word_that_is_not_forever(tmp_path: Path) -> None:
    message = error_of(tmp_path, nested("retention.incident_days", "never"))
    assert "write a number of days, for example 14 or 14d, or forever." in message


@pytest.mark.parametrize("value", ["yes", "on", "true", "no"])
def test_yes_is_not_one_day(value: str, tmp_path: Path) -> None:
    message = error_of(tmp_path, nested("retention.incident_days", value))
    assert "write a number of days, for example 14 or 14d, or forever." in message


def test_an_app_report_may_never_expire(tmp_path: Path) -> None:
    config = load(tmp_path, nested("apps.expire_after_s", "null"))
    assert config.apps[0].expire_after_s is None


@pytest.mark.parametrize("value", [".nan", ".inf", "-.inf"])
@pytest.mark.parametrize("key", ["detectors.probes.timeout_s", "detectors.resources.disk_percent"])
def test_not_a_number_is_refused(key: str, value: str, tmp_path: Path) -> None:
    assert "write" in error_of(tmp_path, nested(key, value))


# -- every number has limits ------------------------------------------------------------------

# A number that really needs no limit would stand here, with the reason.
NO_LIMIT: dict[str, str] = {}


def _numbers(annotation: Any, metadata: list[Any]) -> Iterator[list[Any]]:
    """The metadata of every number inside this type, also in lists, dicts and unions."""
    for kind in plain_types(annotation):
        if kind in (int, float):
            yield metadata
        elif not is_model(kind):
            for arg in get_args(kind):
                # `list[Annotated[int, Field(...)]]` carries its limits with the item.
                inner = [m for a in get_args(arg) if hasattr(a, "metadata") for m in a.metadata]
                yield from _numbers(arg, inner)


def _sections(model: type[BaseModel], seen: set[type[BaseModel]]) -> Iterator[type[BaseModel]]:
    if model in seen:
        return
    seen.add(model)
    yield model
    todo = [field.annotation for field in model.model_fields.values()]
    while todo:
        for kind in plain_types(todo.pop()):
            if is_model(kind):
                yield from _sections(kind, seen)
            else:
                todo.extend(get_args(kind))


def test_every_number_in_the_config_has_a_lower_and_an_upper_limit() -> None:
    without = []
    checked = 0
    for model in _sections(Config, set()):
        for name, field in model.model_fields.items():
            for metadata in _numbers(field.annotation, list(field.metadata)):
                checked += 1
                low = any(isinstance(m, annotated_types.Ge | annotated_types.Gt) for m in metadata)
                high = any(isinstance(m, annotated_types.Le | annotated_types.Lt) for m in metadata)
                key = f"{model.__name__}.{name}"
                if not (low and high) and key not in NO_LIMIT:
                    without.append(key)
    assert checked > 60  # the walk found the config
    assert without == []


# -- windows that do not fit together ---------------------------------------------------------

PAIRS = [
    (
        "detectors: {systemd: {interval_s: 15m, restart_window_s: 10m}}",
        "detectors.systemd.restart_window_s",
    ),
    (
        "detectors: {containers: {interval_s: 600, restart_window_s: 600}}",
        "detectors.containers.restart_window_s",
    ),
    ("detectors: {journal: {interval_s: 15m, window_s: 5m}}", "detectors.journal.window_s"),
    ("detectors: {tls: {interval_s: 2d, warn_days: 1}}", "detectors.tls.interval_s"),
    (
        "detectors: {pressure: {memory_percent: 50}}",
        "detectors.pressure.memory_critical_percent",
    ),
    ("notify_rules: {reopen_window_s: 0}", "notify_rules.recovery_holddown_s"),
    ("retention: {probe_days: 90}", "retention.probe_hourly_days"),
    (
        "retention: {probe_days: forever, probe_hourly_days: 30}",
        "retention.probe_hourly_days",
    ),
]


@pytest.mark.parametrize(("text", "key"), PAIRS, ids=[f"{p[1]}-{i}" for i, p in enumerate(PAIRS)])
def test_keys_that_do_not_fit_together_are_a_warning(text: str, key: str, tmp_path: Path) -> None:
    config = load(tmp_path, text)
    found = [p for p in check_references(config, files=False) if p.level == "warning"]
    assert [p.key for p in found] == [key]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "retention: {probe_days: forever}",
        "retention: {probe_days: forever, probe_hourly_days: forever, incident_days: forever}",
        "retention: {probe_hourly_days: forever}",
        "notify_rules: {reopen_window_s: 2m}",
        "notify_rules: {reopen_window_s: 0, recovery_holddown_s: 0}",
        "detectors: {journal: {interval_s: 5m, window_s: 5m}}",
        "detectors: {systemd: {enabled: false, interval_s: 15m}}",
        "detectors: {journal: {enabled: false, interval_s: 15m}}",
        "detectors: {tls: {enabled: false, interval_s: 2d, warn_days: 1}}",
        "detectors: {pressure: {enabled: false, memory_percent: 50}}",
    ],
)
def test_keys_that_fit_are_not_a_warning(text: str, tmp_path: Path) -> None:
    found = check_references(load(tmp_path, text), files=False)
    assert [p.key for p in found if p.level == "warning"] == []
