"""Short ways of writing a value are read as the long way, silently (#61)."""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_args, get_origin

import pytest
import yaml
from pydantic import BaseModel, ValidationError

from monaitoring.config import Config, ConfigError, load_config, load_server_address


def load(tmp_path: Path, text: str) -> Config:
    path = tmp_path / "config.yaml"
    path.write_text(text)
    path.chmod(0o640)
    return load_config(path)


def error_of(tmp_path: Path, text: str) -> str:
    with pytest.raises(ConfigError) as caught:
        load(tmp_path, text)
    return str(caught.value)


def same(tmp_path: Path, short: str, long: str, caplog: pytest.LogCaptureFixture) -> None:
    expected = load(tmp_path, long)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="monaitoring"):
        got = load(tmp_path, short)
    assert got == expected
    assert got.model_dump() == expected.model_dump()
    assert not caplog.records  # a short form is not a mistake


TOKEN = "t" * 20
NTFY = "url: 'https://ntfy.test/" + TOKEN + "'"

# -- the two files of the issue ---------------------------------------------------------------

COMMENTED_OUT = """\
probes:                      # everything below is commented out
#  - name: nextcloud
notify:
  - type: telegram
    token_file: /etc/monaitoring/telegram-bot
    chat_id: -1001234567890  # a number, exactly as Telegram shows it
"""
ONE_VALUES = """\
notify:                      # one entry, without the dash
  type: ntfy
  url_file: /etc/monaitoring/ntfy-url
detectors:
  dns: { names: nas.lan }
  resources: { disk_percent: "90%" }
"""


def test_the_first_file_of_the_issue_loads(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = load(tmp_path, COMMENTED_OUT)
    assert config.probes == [] and config.notify[0].chat_id == "-1001234567890"
    assert not caplog.records


def test_the_second_file_of_the_issue_loads(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = load(tmp_path, ONE_VALUES)
    assert [n.type for n in config.notify] == ["ntfy"]
    assert config.detectors.dns.names == ["nas.lan"]
    assert config.detectors.resources.disk_percent == 90
    assert not caplog.records


# -- every field of one kind, found by code ----------------------------------------------------

ENTRIES: dict[str, dict[str, Any]] = {
    "ProbeConfig": {"name": "a", "url": "http://a.test/"},
    "NotifierConfig": {"type": "ntfy", "url": "https://ntfy.test/" + TOKEN},
    "AppConfig": {"name": "a", "token": TOKEN},
    "JobConfig": {"name": "a"},
    "WatchedValue": {"name": "a", "prometheus": "http://a.test/m", "metric": "t", "below": 1},
    "CommandCheck": {"name": "a", "command": ["/usr/bin/true"]},
    "ProviderConfig": {"model": "a"},
    "PlannedPause": {"time": "03:00-04:30"},
}
# A good entry for every list of single values; a new list needs one here.
ITEMS: dict[str, Any] = {
    "days": "sun",
    "allowed_hosts": "nas.lan",
    "frame_ancestors": "http://nas.lan:7575",
    "trusted_proxies": "192.0.2.1",
    "names": "nas.lan",
    "public_resolvers": "192.0.2.1",
    "ignore_units": "a*.service",
    "disks": "/srv",
    "disks_ignore": "/mnt/scratch*",
    "vpn_interfaces": "wg0",
    "internet_addresses": "192.0.2.1",
    "public_names": "home.example.org",
    "patterns": "disk, full",
    "sockets": "/run/a.sock",
    "ignore": "a*",
    "known": "192.0.2.0/24",
    "fans": "nct6798/fan2",
    "urls": "json://nas.lan/?to=a,b",
    "to": "a@nas.lan",
    "pr_tiers": 1,
    "files": "/etc/a",
    "remind_critical": "1h",
    "remind_major": "1d",
}


def fields(
    model: type[BaseModel], at: tuple[Any, ...] = ()
) -> Iterator[tuple[tuple[Any, ...], str, Any]]:
    """(path to the section, key, annotation) of every field, written apart from the code under
    test. A path step is (key, entry class or None, is a list)."""
    for name, field in model.model_fields.items():
        yield at, name, field.annotation
        todo = [(field.annotation, False)]
        while todo:
            kind, listed = todo.pop()
            if isinstance(kind, type) and issubclass(kind, BaseModel):
                yield from fields(kind, (*at, (name, kind.__name__, listed)))
            else:
                todo += [(a, listed or get_origin(kind) is list) for a in get_args(kind)]


def around(at: tuple[Any, ...], key: str, value: Any) -> dict[str, Any]:
    """A config that holds `key: value` in the section at `at`, everything else minimal."""
    data: Any = {key: value}
    for i in range(len(at) - 1, -1, -1):
        name, model, listed = at[i]
        data = ENTRIES.get(model, {}) | data
        if model == "NotifierConfig" and key == "urls" and value is not None:
            data["type"] = "apprise"
        data = {name: [data] if listed else data}
    return data


def is_list(annotation: Any) -> bool:
    return get_origin(annotation) is list


# A program's `command` is a list that never takes a text: no shell, no split into words.
LISTS = [(at, key, a) for at, key, a in fields(Config) if is_list(a) and key != "command"]
SECONDS = [(at, key) for at, key, _ in fields(Config) if key.endswith("_s")]
DAYS = [(at, key) for at, key, _ in fields(Config) if key.endswith("_days")]
PERCENTS = [(at, key) for at, key, _ in fields(Config) if key.endswith("_percent")]


def ids(found: list[Any]) -> list[str]:
    return [".".join([*(step[0] for step in item[0]), item[1]]) for item in found]


def test_the_walk_over_the_fields_finds_the_deep_ones() -> None:
    assert "models.default.fallbacks.timeout_s" in ids(SECONDS)
    assert "notify.to" in ids(LISTS) and "probes" in ids(LISTS)
    assert "retention.incident_days" in ids(DAYS)
    assert "detectors.pressure.swap_percent" in ids(PERCENTS)


@pytest.mark.parametrize(("at", "key", "annotation"), LISTS, ids=ids(LISTS))
def test_one_value_is_a_list_with_one_entry(
    at: tuple[Any, ...],
    key: str,
    annotation: Any,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    [item] = get_args(annotation)
    if isinstance(item, type) and issubclass(item, BaseModel):
        one: Any = ENTRIES[item.__name__]
    else:
        one = ITEMS[key]
    long = around(at, key, [one])
    same(tmp_path, yaml.safe_dump(around(at, key, one)), yaml.safe_dump(long), caplog)


BELOW_A_KEY = [
    (at, key, a)
    for at, key, a in fields(Config)
    if key != "command"
    and (
        get_origin(a) in (list, dict)
        or any(isinstance(k, type) and issubclass(k, BaseModel) for k in (a, *get_args(a)))
    )
]


@pytest.mark.parametrize(("at", "key", "annotation"), BELOW_A_KEY, ids=ids(BELOW_A_KEY))
def test_a_section_list_or_table_with_nothing_below_it_is_not_there(
    at: tuple[Any, ...],
    key: str,
    annotation: Any,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    long = around(at, key, None)
    section: Any = long
    for name, _, listed in at:
        section = section[name][0] if listed else section[name]
    del section[key]
    same(tmp_path, yaml.safe_dump(around(at, key, None)), yaml.safe_dump(long), caplog)


@pytest.mark.parametrize(("at", "key"), SECONDS, ids=ids(SECONDS))
def test_every_duration_key_takes_units(
    at: tuple[Any, ...], key: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # A number inside the limits of this key.
    for seconds, texts in [
        (60, ["60s", "1m", "1 m", "1min", "1 minute", "60 sec", "60 seconds", "60000ms"]),
        (300, ["5m", "5 min", "5 Minutes", "4m60s", "4min 60sec"]),
        (3600, ["1h", "1 hr", "1 hour", "60m"]),
        (43200, ["12h", "0.5d"]),
    ]:
        try:
            load(tmp_path, yaml.safe_dump(around(at, key, seconds)))
        except ConfigError:
            continue
        for text in texts:
            short = yaml.safe_dump(around(at, key, text))
            same(tmp_path, short, yaml.safe_dump(around(at, key, seconds)), caplog)
        return
    pytest.fail(f"no number fits {key}")


@pytest.mark.parametrize(("at", "key"), DAYS, ids=ids(DAYS))
def test_every_days_key_takes_d(
    at: tuple[Any, ...], key: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    long = yaml.safe_dump(around(at, key, 14))
    for text in ("14d", "14 d", "14 days"):
        same(tmp_path, yaml.safe_dump(around(at, key, text)), long, caplog)
    assert "number of days" in error_of(tmp_path, yaml.safe_dump(around(at, key, "14h")))


@pytest.mark.parametrize(("at", "key"), PERCENTS, ids=ids(PERCENTS))
def test_every_percent_key_takes_the_sign(
    at: tuple[Any, ...], key: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    long = yaml.safe_dump(around(at, key, 90))
    for text in ("90%", "90 %"):
        same(tmp_path, yaml.safe_dump(around(at, key, text)), long, caplog)


# -- single cases -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("short", "long"),
    [
        ("probes:\n", "{}"),
        ("server:\n#  port: 1\n", "{}"),
        ("detectors:\n  dns:\n  resources:\n    disks:\n", "{}"),
        ("models:\n  default:\n  escalation:\n", "{}"),
        ("links:\n", "{}"),
        ("links:\n  nas:\n  tv: http://tv.test\n", "links: {tv: ['http://tv.test']}"),
        ("discovery:\n  caddy:\n    paths:\n", "{}"),
        ("nixos:\n  pr_tiers:\n", "{}"),
        ("notify_rules: {delivery_ttl_s: 1d}\n", "notify_rules: {delivery_ttl_s: 86400}"),
        ("notify_rules: {delivery_ttl_s: 1h30m}\n", "notify_rules: {delivery_ttl_s: 5400}"),
        ("notify_rules: {delivery_ttl_s: 1d 2h 3m 4s}\n", "notify_rules: {delivery_ttl_s: 93784}"),
        ("detectors: {probes: {timeout_s: 500ms}}\n", "detectors: {probes: {timeout_s: 0.5}}"),
        ("detectors: {probes: {timeout_s: 1.5s}}\n", "detectors: {probes: {timeout_s: 1.5}}"),
        # YAML reads 1:30 as 90; that stays.
        ("detectors: {probes: {interval_s: 1:30}}\n", "detectors: {probes: {interval_s: 90}}"),
    ],
)
def test_a_short_form_is_the_long_form(
    short: str, long: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    same(tmp_path, short, long, caplog)


def test_null_keeps_the_meaning_it_has(tmp_path: Path) -> None:
    config = load(tmp_path, f"apps:\n  - name: a\n    token: {TOKEN}\n    expire_after_s:\n")
    assert config.apps[0].expire_after_s is None  # never expires


def test_the_failure_hook_reads_an_empty_server_section(tmp_path: Path) -> None:
    path = tmp_path / "config.yaml"
    path.write_text("server:\n#  port: 1\n")
    assert load_server_address(path).port == 9130


@pytest.mark.parametrize(
    ("text", "where", "words"),
    [
        ("detectors:\n  resources:\n    disk_percent:\n", "disk_percent", "nothing is written"),
        ("server:\n  listen:\n", "server.listen", "nothing is written"),
        ("probes:\n  -\n", "probes[0]", "nothing is written"),
        ("server:\n  port: '9%'\n", "server.port", "Write only the number"),
        ("notify:\n  - {type: ntfy, url: https://ntfy.test/t, name: 5}\n", "name", "quotes"),
    ],
)
def test_a_single_value_is_not_guessed(text: str, where: str, words: str, tmp_path: Path) -> None:
    message = error_of(tmp_path, text)
    assert where in message and words in message


@pytest.mark.parametrize(
    "text",
    [
        "detectors: {dns: {names: 'a.lan, b.lan'}}\n",
        "detectors: {dns: {public_resolvers: '192.0.2.1,192.0.2.2'}}\n",
        "auth: {trusted_proxies: '192.0.2.1, 192.0.2.2'}\n",
        "detectors: {journal: {ignore_units: 'a.service, b.service'}}\n",
        "nixos:\n  pr_tiers: 1, 2\n",
        "notify:\n  type: email\n  to: a@nas.lan, b@nas.lan\n",
        # As systemd writes its lists, and with other marks between the values.
        "detectors:\n  systemd:\n    ignore_units: a.service b.service\n",
        "detectors:\n  dns:\n    names: a.lan; b.lan\n",
        "nixos:\n  pr_tiers: 1 2\n",
        # Also where a value may hold a space or a comma: a path or an address after another.
        "detectors:\n  resources:\n    disks: /, /srv\n",
        "redact:\n  files: /etc/a.env /etc/b.env\n",
        "detectors:\n  containers:\n    sockets: unix:///run/a.sock unix:///run/b.sock\n",
        "links:\n  nas: https://a.test, https://b.test\n",
    ],
)
def test_several_values_in_one_text_are_not_split(text: str, tmp_path: Path) -> None:
    assert "looks like several values" in error_of(tmp_path, text)


@pytest.mark.parametrize(
    "text",
    [
        "detectors:\n  dns:\n    names:\n      a.lan\n      b.lan\n",
        "detectors:\n  dns:\n    names:\n      -a.lan\n      -b.lan\n",
        "detectors:\n  dns:\n    names: -a.lan\n",
        "detectors:\n  journal:\n    patterns:\n      Out of memory\n      I/O error\n",
        "detectors:\n  journal:\n    patterns:\n      -Out of memory\n",
        "detectors:\n  journal:\n    patterns: |\n      Out of memory\n      I/O error\n",
        "redact:\n  files:\n    /etc/a.env\n    /etc/b.env\n",
    ],
)
def test_lines_without_their_dashes_are_not_one_value(text: str, tmp_path: Path) -> None:
    """YAML joins such lines to one text. Taken as one entry, it would match nothing ever."""
    message = error_of(tmp_path, text)
    assert 'Put each entry on its own line, starting with "- " (a dash and a space).' in message
    assert "line 3" in message or "line 2" in message


@pytest.mark.parametrize(
    ("text", "read", "values"),
    [
        ("resources: {disks: '/mnt/a,b'}", "resources.disks", ["/mnt/a,b"]),
        ("resources: {disks: /mnt/My Disk}", "resources.disks", ["/mnt/My Disk"]),
        ("journal: {patterns: Out of memory}", "journal.patterns", ["Out of memory"]),
        ("journal: {patterns: open /dev/sda}", "journal.patterns", ["open /dev/sda"]),
        ("journal: {patterns: ['a\\nb', -c]}", "journal.patterns", ["a\\nb", "-c"]),
    ],
)
def test_a_space_or_comma_that_may_be_part_of_a_value_is_kept(
    text: str, read: str, values: list[str], tmp_path: Path
) -> None:
    section, key = read.split(".")
    config = load(tmp_path, f"detectors:\n  {text}\n")
    assert getattr(getattr(config.detectors, section), key) == values


@pytest.mark.parametrize(
    "text",
    [
        "probes:\n  nextcloud:\n    url: http://a.test\n",
        "probes:\n  nextcloud: http://a.test\n",
        "probes:\n  link:\n    url: http://a.test\n",
        "apps:\n  ha:\n    token: " + TOKEN + "\n",
    ],
)
def test_a_table_of_named_entries_says_how_to_write_a_list(text: str, tmp_path: Path) -> None:
    message = error_of(tmp_path, text)
    assert 'Start each entry with "- "' in message and '"name: ..."' in message
    assert len(message.splitlines()) == 1


@pytest.mark.parametrize("value", ["''", "yes", "{a: b}"])
def test_no_entry_is_made_of_something_unclear(value: str, tmp_path: Path) -> None:
    assert "must be a list" in error_of(tmp_path, f"detectors:\n  dns:\n    names: {value}\n")


def test_one_wrong_value_is_named_like_an_entry(tmp_path: Path) -> None:
    text = "notify:\n  type: email\n  smtp_host: mail.lan\n  from_address: a@nas.lan\n  to: me\n"
    assert "line 5, notify.to: write one e-mail address per entry" in error_of(tmp_path, text)


def test_lines_are_right_in_one_entry_without_a_dash(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    load(tmp_path, f"notify:\n  type: ntfy\n  {NTFY}\n  min_severty: major\n")
    [text] = [r.getMessage() for r in caplog.records]
    assert ", line 4, notify.min_severty: unknown key, ignored." in text
    message = error_of(tmp_path, "notify:\n  type: ntfy\n  url: nas.lan\n")
    assert ", line 3, notify.url: this is not a full address" in message
    assert ", line 1, notify: slack needs `url`" in error_of(tmp_path, "notify:\n  type: slack\n")


# Every wrong text on one key; the very long ones on two more keys; one on a second duration key.
WRONG_TEXTS = [
    "90 percent of", "5 parsecs", "-5m", "1e3s", "5m5m", "30m1h", "5M", "5H", "5mi",
    "1h30", "١٥m", "", " ", "%", "1" * 100_000, "1" * 100_000 + "s", "1" + " " * 100_000 + "x",
    "1h" * 30_000,
]  # fmt: skip
SECONDS_WORDS = "write seconds, or for example 5m, 2h or 1d"
LONG = [v for v in WRONG_TEXTS if len(v) > 1000]


CASES = (
    [("detectors.probes.interval_s", SECONDS_WORDS, v) for v in WRONG_TEXTS]
    + [("detectors.resources.disk_percent", "for example 90", v) for v in LONG]
    + [("retention.probe_days", "number of days", v) for v in LONG]
    + [("notify_rules.delivery_ttl_s", SECONDS_WORDS, "30m1h")]
)


@pytest.mark.parametrize(
    ("key", "words", "value"),
    CASES,
    ids=[f"{key.rsplit('.', 1)[-1]}-{value[:12]!r}" for key, _, value in CASES],
)
def test_a_wrong_text_gets_a_message_quickly(
    key: str, words: str, value: str, tmp_path: Path
) -> None:
    data: Any = value
    for part in reversed(key.split(".")):
        data = {part: data}
    text = yaml.safe_dump(data, allow_unicode=True, width=1_000_000)
    started = time.monotonic()
    message = error_of(tmp_path, text)
    assert time.monotonic() - started < 10
    assert key in message and words in message
    if len(value.strip()) > 1:
        assert value not in message


@pytest.mark.parametrize(
    ("text", "words"),
    [
        ("detectors: {tls: {interval_s: 30s}}", "write at least 1 minute."),
        ("detectors: {tls: {interval_s: 30}}", "write at least 1 minute."),
        ("detectors: {pressure: {interval_s: 1h}}", "write at most 5 minutes."),
        ("images: {check_interval_s: 8d}", "write at most 7 days."),
        ("settle: {boot_s: 1d}", "write at most 6 hours."),
        ("detectors: {probes: {timeout_s: 0s}}", "write a time longer than 0"),
        ("detectors: {pressure: {clear_s: -1}}", "write 0 or more."),
        ("notify_rules: {reopen_window_s: 500ms}", "write whole seconds"),
        ("notify_rules: {reopen_window_s: 1.5}", "write whole seconds"),
        ("detectors: {tls: {warn_days: 0d}}", "smallest number allowed is 1"),
        ("detectors: {resources: {disk_percent: '101%'}}", "largest number allowed is 100"),
    ],
)
def test_limits_are_checked_after_the_conversion(text: str, words: str, tmp_path: Path) -> None:
    assert words in error_of(tmp_path, text)


@pytest.mark.parametrize(
    "value", ["123456789012345678901", "1.5", "yes", "'abc'", "0x" + "f" * 9999]
)
def test_a_chat_id_that_is_none_says_what_to_write(value: str, tmp_path: Path) -> None:
    text = f"notify:\n  - type: telegram\n    token: {TOKEN}\n    chat_id: {value}\n"
    assert "write the number of the chat, such as" in error_of(tmp_path, text)


@pytest.mark.parametrize("value", [", " * 200_000, "/" + "," * 400_000, "/a " * 200_000])
@pytest.mark.parametrize("key", ["names", "disks", "patterns"])
def test_a_very_long_text_in_a_list_is_read_quickly(key: str, value: str) -> None:
    section = {"names": "dns", "disks": "resources", "patterns": "journal"}[key]
    started = time.monotonic()
    with contextlib.suppress(ValidationError):
        Config.model_validate({"detectors": {section: {key: value}}})
    assert time.monotonic() - started < 2


def test_other_text_keys_still_want_quotes(tmp_path: Path) -> None:
    text = f"notify:\n  - type: ntfy\n    {NTFY}\n    source: 0123\n"
    assert "Put the value in quotes" in error_of(tmp_path, text)


@pytest.mark.parametrize(
    "text",
    [
        "detectors: {{resources: {{interval_s: {s}}}}}\n",
        "detectors: {{resources: {{disk_percent: {s}}}}}\n",
        "detectors: {{tls: {{warn_days: {s}}}}}\n",
    ],
)
def test_no_value_is_echoed_by_a_percent_or_duration_message(text: str, tmp_path: Path) -> None:
    sentinel = "Zq7" * 8
    assert sentinel not in error_of(tmp_path, text.format(s=sentinel))
