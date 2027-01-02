"""Your own checks (checks.py): the config, result files and values of exporters."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from monaitoring.config import ChecksConfig, parse_config
from monaitoring.promtext import FormatError, parse_selector, read_samples, select

WATCH = {
    "name": "water tank",
    "prometheus": "http://ntfy.test:9100/metrics",
    "metric": 'tank_level_percent{tank="roof"}',
}


def _watch(**extra: object) -> dict[str, object]:
    return {**WATCH, **extra}


def test_watch_reads_time_and_severity_defaults() -> None:
    config = parse_config({"checks": {"watch": [_watch(below=20, **{"for": "10m"})]}})
    entry = config.checks.watch[0]
    assert (entry.hold_s, entry.severity, entry.below) == (600, "major", 20)
    assert parse_config({}).checks == ChecksConfig()


def test_watch_needs_exactly_one_comparison() -> None:
    with pytest.raises(ValidationError, match="exactly one of above, below or equals"):
        ChecksConfig.model_validate({"watch": [_watch(below=20, above=30)]})


def test_watch_refuses_a_broken_metric_and_a_password() -> None:
    with pytest.raises(ValidationError, match="one metric with its labels"):
        ChecksConfig.model_validate({"watch": [_watch(metric="tank{level=20}", below=1)]})
    with pytest.raises(ValidationError, match="without a user name or password"):
        url = "http://user:secret@ntfy.test:9100/metrics"
        ChecksConfig.model_validate({"watch": [_watch(prometheus=url, below=1)]})


def test_names_are_one_short_line_and_unique() -> None:
    with pytest.raises(ValidationError, match="at most 80 characters"):
        ChecksConfig.model_validate({"watch": [_watch(name="x" * 81, below=1)]})
    with pytest.raises(ValidationError, match="control characters"):
        ChecksConfig.model_validate({"watch": [_watch(name="a\nb", below=1)]})
    with pytest.raises(ValidationError, match="duplicate check name"):
        ChecksConfig.model_validate({"watch": [_watch(below=1), _watch(below=2)]})


def test_dir_must_be_absolute() -> None:
    with pytest.raises(ValidationError, match="absolute path"):
        ChecksConfig.model_validate({"dir": "checks.d"})


def test_selector_reads_name_and_labels() -> None:
    selector = parse_selector('tank_level_percent{tank="roof", zone="a\\"b"}')
    assert selector.name == "tank_level_percent"
    assert dict(selector.labels) == {"tank": "roof", "zone": 'a"b'}
    with pytest.raises(FormatError):
        parse_selector("tank{tank=roof}")


def test_page_values_nan_inf_and_labels_in_any_order() -> None:
    page = (
        "# HELP tank_level_percent level\n"
        "# TYPE tank_level_percent gauge\n"
        'tank_level_percent{zone="a", tank="roof"} 17.5 1700000000000\n'
        'tank_level_percent{tank="cellar"} NaN\n'
        'tank_level_percent{tank="pool"} +Inf\n'
    )
    samples = read_samples(page)
    roof = select(samples, parse_selector('tank_level_percent{tank="roof"}'))
    assert [s.value for s in roof] == [17.5]
    assert len(select(samples, parse_selector("tank_level_percent"))) == 3
    with pytest.raises(FormatError, match="not a number"):
        read_samples("tank_level_percent abc\n")
