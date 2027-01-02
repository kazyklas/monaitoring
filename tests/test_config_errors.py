"""A mistake in the config file says where it is and what to do (#56, #57)."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any, get_args, get_origin

import pytest
import yaml
from pydantic import BaseModel

from monaitoring.cli import main
from monaitoring.config import Config, ConfigError, load_config, load_server_address

# Looks like no real token, but has the digits and capitals that tokens have.
SENTINEL = "Zq7" * 8
ACTIONS = (
    "Add", "Change", "Check", "Compare", "Correct", "Delete", "Did you mean", "Give", "Move",
    "Put", "Remove", "Save", "Start", "Use", "Write", "add", "give", "make", "needs", "put",
    "remove", "use", "write",
)  # fmt: skip


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text)
    path.chmod(0o640)
    return path


def error_of(tmp_path: Path, text: str) -> str:
    with pytest.raises(ConfigError) as caught:
        load_config(write(tmp_path, text))
    return str(caught.value)


def warnings_of(tmp_path: Path, text: str, caplog: pytest.LogCaptureFixture) -> list[str]:
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="monaitoring"):
        load_config(write(tmp_path, text))
    return [r.getMessage() for r in caplog.records]


# -- unknown keys -----------------------------------------------------------------------------

MINIMAL: dict[str, dict[str, Any]] = {
    "ProbeConfig": {"name": "a", "url": "http://a.test/"},
    "NotifierConfig": {"type": "ntfy", "url": "https://ntfy.test/" + "t" * 20},
    "AppConfig": {"name": "a", "token": "t" * 20},
    "JobConfig": {"name": "a"},
    "WatchedValue": {"name": "a", "prometheus": "http://a.test/m", "metric": "t", "below": 1},
    "CommandCheck": {"name": "a", "command": ["/usr/bin/true"]},
    "PriceConfig": {"input": 1, "output": 2},
    "PlannedPause": {"time": "03:00-04:30"},
}


def sections(model: type[BaseModel], path: str = "") -> Iterator[tuple[str, Any]]:
    """Every class below `model` with the data that leads to it. Written apart from the code
    under test, so that it cannot forget the same section."""
    for name, field in model.model_fields.items():
        where = f"{path}.{name}" if path else name
        todo: list[tuple[Any, str]] = [(field.annotation, "")]
        while todo:
            kind, shape = todo.pop()
            if isinstance(kind, type) and issubclass(kind, BaseModel):
                leaf = {**MINIMAL.get(kind.__name__, {}), "zzz_unknown": 1}
                suffix, data = {
                    "": ("", leaf),
                    "list": ("[0]", [leaf]),
                    "dict": (".one", {"one": leaf}),
                }[shape]
                yield f"{where}{suffix}.zzz_unknown", {name: data}
                for below, inner in sections(kind, where + suffix):
                    value = {**MINIMAL.get(kind.__name__, {}), **inner}
                    wrapped = {"": value, "list": [value], "dict": {"one": value}}[shape]
                    yield below, {name: wrapped}
            elif get_origin(kind) is list:
                todo.append((get_args(kind)[0], "list"))
            elif get_origin(kind) is dict:
                todo.append((get_args(kind)[1], "dict"))
            else:
                todo += [(arg, shape) for arg in get_args(kind)]


SECTIONS = list(sections(Config))


def test_the_walk_over_the_sections_finds_the_deep_ones() -> None:
    paths = {path for path, _ in SECTIONS}
    assert "models.default.fallbacks[0].zzz_unknown" in paths
    assert "models.escalation.zzz_unknown" in paths
    assert "detectors.dns.zzz_unknown" in paths


@pytest.mark.parametrize(("path", "data"), SECTIONS, ids=[p for p, _ in SECTIONS])
def test_an_unknown_key_is_reported_in_every_section(
    path: str, data: Any, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    found = warnings_of(tmp_path, yaml.safe_dump(data), caplog)
    assert any(f", {path}: unknown key, ignored." in text for text in found), found


def test_the_example_of_the_issue_gives_three_hints(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    found = warnings_of(
        tmp_path,
        "models:\n"
        "  default: { provider: openai, modle: llama3, api_key_fil: /etc/key }\n"
        "  escalation: { provider: anthropic, dailybudget: 5 }\n",
        caplog,
    )
    where = str(tmp_path / "config.yaml")
    assert found == [
        f'{where}, line 2, models.default.modle: unknown key, ignored. Did you mean "model"?',
        f"{where}, line 2, models.default.api_key_fil: unknown key, ignored. "
        'Did you mean "api_key_file"?',
        f"{where}, line 3, models.escalation.dailybudget: unknown key, ignored. "
        'Did you mean "daily_budget"?',
    ]


def test_a_key_in_the_wrong_section_says_where_it_belongs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    [text] = warnings_of(tmp_path, "port: 9000\n", caplog)
    assert text.endswith('Did you mean "server.port"?')


def test_a_special_space_from_a_web_page_is_named(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    [text] = warnings_of(tmp_path, "server:\n  \u200bport: 1\n", caplog)
    assert ", line 2, server.(not shown): " in text and "special space" in text
    message = error_of(tmp_path, "server:\n  port:\u00a01\n")
    assert ", line 1, server: this section has a special space" in message


def test_the_second_half_of_a_value_with_a_comma_is_not_printed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    text = "notify:\n  - {type: gotify, url: https://g.test, token: horse,battery}\n"
    [found] = warnings_of(tmp_path, text, caplog)
    assert ", line 2, notify[0]: there is a word without a value" in found
    assert "a comma in quotes" in found and "battery" not in found
    # Written as a key of its own, it is a normal typo.
    [found] = warnings_of(tmp_path, "server:\n  port: 1\n  prot:\n", caplog)
    assert ", line 3, server.prot: " in found


def test_anchors_and_merge_keys_have_lines(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    text = (
        "probes:\n"
        "  - &p\n"
        "    name: a\n"
        "    url: http://a.test/\n"
        "    sevrity: major\n"
        "  - <<: *p\n"
        "    name: b\n"
        "  - *p\n"
    )
    with pytest.raises(ConfigError, match="line 1, probes: duplicate probe name"):
        load_config(write(tmp_path, text))
    caplog.clear()
    found = warnings_of(tmp_path, text.replace("  - *p\n", ""), caplog)
    assert [t.split(", ", 1)[1].split(":")[0] for t in found] == [
        "line 5, probes[0].sevrity",
        "line 5, probes[1].sevrity",
    ]


def test_a_key_written_twice_is_a_warning_with_both_lines(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    text = (
        "server:\n  port: 1\n  port: 2\nnotify: []\nx: &x {a: 1}\ny: {<<: *x, a: 2}\nnotify: []\n"
    )
    found = [t for t in warnings_of(tmp_path, text, caplog) if ": written twice" in t]
    assert [t.split(", ", 1)[1] for t in found] == [
        "line 3, server.port: written twice (first on line 2). Only the one on line 3 counts. "
        "Put both into one.",
        "line 7, notify: written twice (first on line 4). Only the one on line 7 counts. "
        "Put both into one.",
    ]


def test_thousands_of_mistakes_give_a_short_list(tmp_path: Path) -> None:
    text = "probes:\n" + "".join(f"  - {{name: p{i}, url: x}}\n" for i in range(2000))
    shown = error_of(tmp_path, text).splitlines()
    assert len(shown) == 51 and shown[-1] == "and 1950 more: correct these first."


# -- the file and YAML ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "line", "words"),
    [
        ("probes:\n\t- name: a\n", 2, "starts with a tab"),
        ("server:\n  port:\t1\n\tlisten: x\n", 2, "has a tab"),
        ("server:\n  port: 1\n   listen: x\n", 3, "indent of this line is wrong"),
        ("server:\n    port: 1\n  listen: x\n", 3, "indent of this line is wrong"),
        ("server\n  port: 1\n", 1, "colon, or the space after it, is missing"),
        ("server:\n  port:1\n  listen: x\n", 2, "colon, or the space after it, is missing"),
        ("server:\n  port: 1\nlisten\n", 3, "a colon is missing"),
        ('server:\n  listen: "abc\n  port: 1\n', 2, "quote opened on this line is never closed"),
        ("server:\n  listen: 'abc\n\n  port: 1\n", 2, "is never closed"),
        ('server:\n  listen: "a" b\n', 2, "there is text where the line should end"),
        ('site_notes: "C:\\Users"\n', 1, "single quotes"),
        ("site_notes: *abc\n", 1, "Put the whole value in quotes"),
        ("site_notes: &\n", 1, "Put the whole value in quotes"),
        ("site_notes: !abc x\n", 1, "Put the whole value in quotes"),
        ("site_notes: %abc\n", 1, "cannot start with @, % or a backtick"),
        ("site_notes: @abc\n", 1, "cannot start with @, % or a backtick"),
        ("site_notes: `abc\n", 1, "cannot start with @, % or a backtick"),
        ("site_notes: |abc\n", 1, "Put the whole value in quotes"),
        ("site_notes: a: b\n", 1, 'the value holds ": "'),
        ("probes: [a, b\nserver: {}\n", 1, "not closed properly"),
        ("server: {}\n]\n", 2, "never opened"),
        ("server: {}\n---\nprobes: []\n", 2, "Remove that line"),
        ("server:\n  port: 2026-02-30\n", 2, "cannot read this value"),
        ("server:\n  port: !!int abc\n", 2, "cannot read this value"),
        ("server:\n  port: \x01\n", 2, "hidden control character"),
        ("a: {{x}}\n", 1, "Put the whole value in quotes"),
        ("a:\n  <<: 5\n", 2, "needs the *name"),
        ("a: &x 1\nb: &x 2\n", 2, "one &name"),
        ("a: ,x\n", 1, "Check the indent"),
        ("# x\n  server:\n    port: 1\n\nprobes: []\n", 5, "further left than line 2"),
        ("probes:\n  -name: a\n   url: x\n", 2, 'a space is missing behind the "-"'),
        ("probes:\n  - name: a\n  -name: b\n", 3, 'a space is missing behind the "-"'),
        ("a:\n  - b\n  -c\nd: 1\n", 3, 'a space is missing behind the "-"'),
        ("server:\n  port: 1\n \u00a0 listen: x\n", 3, "special space"),
        ("server:\n  port:\u00a01\n  listen: x\n", 2, "special space"),
        ("probes:\n  -\u00a0name: a\n    url: x\n", 2, "special space"),
        ("a: Caf\u00e9\u00a0: b\n", 1, 'the value holds ": "'),
    ],
)
def test_a_yaml_mistake_says_the_line_and_what_to_do(
    text: str, line: int, words: str, tmp_path: Path
) -> None:
    message = error_of(tmp_path, text)
    first = message.splitlines()[0]
    assert first.startswith(f"{tmp_path / 'config.yaml'}, line {line}: "), message
    assert words in first
    assert any(action in first for action in ACTIONS), first
    assert message.splitlines()[-1].strip().endswith("^")


def test_a_yaml_mistake_shows_the_lines_without_their_values(tmp_path: Path) -> None:
    message = error_of(tmp_path, f"apps:\n  - name: a\n\t  token: {SENTINEL}\n")
    assert message.splitlines()[2:] == ["  2 |   - name: ...", "  3 |    token: ...", "    | ^"]


BROKEN = [
    "{s}\n",
    "{s}: 1\n  x\n",
    "apps:\n  - name: a\n    token: {s}\n\tx: 1\n",
    "apps:\n  - name: a\n    token:{s}\n    x: 1\n",
    'apps:\n  - token: "{s}\n',
    'apps:\n  - token: "{s}" {s}\n',
    "apps:\n  - token: *{s}\n",
    "apps:\n  - token: !{s} x\n",
    "apps:\n  - token: &{s} a\n    x: &{s} b\n",
    "apps:\n  - token: @{s}\n",
    "apps:\n  - token: |{s}\n",
    "apps:\n  - token: {s}: {s}\n",
    "apps:\n  - token: [{s}, {s}\n",
    "apps:\n  - {{token: {s}, {s}\n",
    "apps:\n  - token: {s}\n   {s}\n  {s}: 1\n",
    "apps:\n  - token\n    {s}: 1\n",
    "apps:\n  - {s}\n  x: 1\n",
    "x: |\n  {s}\n\t{s}\n",
    "notify:\n  - url: https://ntfy.test/{s}\n   type: ntfy\n",
    "apps:\n  - token:{s}: 1\n\t\n",
    "apps:\n  - {s}: [\n",
    "user:{s}: x\n  y: 1\n",
    "server:\n  port: !!int {s}\n",
    "server:\n  port: !!bool {s}\n",
    "server:\n  port: !!timestamp {s}\n",
]


@pytest.mark.parametrize("template", BROKEN)
def test_a_token_in_a_broken_file_is_never_printed(
    template: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = write(tmp_path, template.format(s=SENTINEL))
    for load in (load_config, load_server_address):
        try:
            load(path)
        except ConfigError as exc:
            assert SENTINEL not in str(exc) + exc.short
    assert SENTINEL not in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        "apps:\n  - {{name: a, token:{s}}}\n",
        "apps:\n  - {{name: a, {s}}}\n",
        "{s}: 1\n",
        "links:\n  {s}: nonsense\n",
        "links:\n  {s}: []\n  {s}: []\n",
        "notify:\n  - {{type: {s}, url: {s}}}\n",
        "server:\n  port: {s}\n",
        "detectors:\n  journal:\n    container_stderr: {s}\n",
    ],
)
def test_a_token_in_a_wrong_place_is_never_printed(
    text: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    try:
        load_config(write(tmp_path, text.format(s=SENTINEL)))
    except ConfigError as exc:
        assert SENTINEL not in str(exc)
    assert SENTINEL not in caplog.text


def test_a_file_that_cannot_be_read_says_why(tmp_path: Path) -> None:
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00\x9c")
    for path, words in [
        (tmp_path / "missing.yaml", "there is no such file"),
        (tmp_path, "this is a folder"),
        (binary, "not a text file"),
    ]:
        for load in (load_config, load_server_address):
            with pytest.raises(ConfigError, match=words) as caught:
                load(path)
            assert "\n" not in str(caught.value)
            assert any(action in str(caught.value) for action in ACTIONS)


def test_a_file_without_read_right_says_as_which_user(tmp_path: Path) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can read any file")
    path = write(tmp_path, "server: {}\n")
    path.chmod(0)
    with pytest.raises(ConfigError, match=r"the user \S+ is not allowed to read it"):
        load_config(path)


def test_a_list_at_the_top_is_refused_and_an_empty_file_is_fine(tmp_path: Path) -> None:
    assert "line 2: the file must be a YAML mapping" in error_of(tmp_path, "# x\n- a\n")
    assert load_config(write(tmp_path, "")).server.port == 9130


# -- the values ---------------------------------------------------------------------------------

NTFY = "notify:\n  - type: ntfy\n"


@pytest.mark.parametrize(
    ("text", "where", "words"),
    [
        (NTFY + "    url: ntfy.sh/abc\n", "line 3, notify[0].url", "https://ntfy.sh/your-topic"),
        (NTFY + "    url: https://ntfy.test:99999/t\n", "line 3, notify[0].url", "the port"),
        (NTFY + "    url: ftp://ntfy.test/t\n", "line 3, notify[0].url", "Change its beginning"),
        (
            "notify:\n  - type: apprise\n    url: tgram://SECRET/1\n",
            "line 3, notify[0].url",
            "Write `urls: [ ... ]`, not `url`",
        ),
        ("site_notes: a\nnixos:\n  branch: [a]\n", "line 3, nixos.branch", "not a list"),
        ("detectors:\n  dns:\n    names: yes\n", "line 3, detectors.dns.names", "a list"),
        (
            "detectors:\n  resources:\n    disk_percent: lots\n",
            "line 3, detectors.resources.disk_percent",
            "for example 90",
        ),
        (
            "detectors:\n  journal:\n    container_stderr: no\n",
            "line 3, detectors.journal.container_stderr",
            "level, count, ignore. Without quotes",
        ),
        ("probes:\n  - url: http://a.test\n", "line 2, probes[0].name", 'Add a line "name:'),
        ("notify:\n  - type: slak\n", "line 2, notify[0].type", 'Did you mean "slack"?'),
        ("notify:\n  - type: zzz\n", "line 2, notify[0].type", 'section "Notifiers"'),
        ("notify:\n  - type: [a]\n", "line 2, notify[0].type", "does not exist"),
        ("models:\n  default:\n    tools: maybe\n", "line 3, models.default.tools", "or auto"),
        ("notify_rules:\n  flap_threshold:\n", "line 2, notify_rules.flap_threshold", "nothing is"),
        ("server: 5\n", "line 1, server", '"key: value"'),
        ("server:\n  port: 0\n", "line 2, server.port", "smallest number allowed is 1"),
        ("server:\n  port: 1.5\n", "line 2, server.port", "whole number"),
        ("digest:\n  at: 8:00\n", "line 2, digest.at", "08:00"),
        ("apps:\n  - name: a\n    token: short\n", "line 3, apps[0].token", "gen-token"),
        ("apps:\n  - {name: a, token: 12345678901234567890}\n", "line 2, apps[0].token", "quotes"),
        ("links:\n  nas: ftp://nas.test\n", "line 2, links.nas", "https://"),
        ("probes:\n  - {name: a}\n  - {name: a}\n", "line 2, probes[0].url", "Add a line"),
    ],
)
def test_a_wrong_value_says_the_line_the_path_and_what_to_do(
    text: str, where: str, words: str, tmp_path: Path
) -> None:
    message = error_of(tmp_path, text)
    [line] = [t for t in message.splitlines() if f", {where}: " in t]
    assert line.startswith(f"{tmp_path / 'config.yaml'}, {where}: ") and words in line
    assert all(any(action in t for action in ACTIONS) for t in message.splitlines()), message


def test_all_mistakes_come_together_sorted_by_line(tmp_path: Path) -> None:
    message = error_of(tmp_path, "server:\n  port: x\nprobes: 1\nnotify: 2\n")
    assert [t.split(", ")[1] for t in message.splitlines()] == ["line 2", "line 3", "line 4"]


# -- the commands ---------------------------------------------------------------------------------


def test_check_config_prints_warnings_and_counts_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "server:\n  prot: 1\nfrom_the_future: 1\n")
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path)])
    out = capsys.readouterr()
    assert exc.value.code == 0
    assert out.out == "config ok, but 2 warnings (see above)\n"
    assert f"monaitoring: warning: {path}, line 2, server.prot: unknown key" in out.err
    assert not logging.getLogger("monaitoring").handlers


def test_check_config_shows_the_warnings_before_the_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "notify:\n  - type: slack\n    urll: x\n")
    with pytest.raises(SystemExit) as exc:
        main(["check-config", str(path)])
    out = capsys.readouterr()
    assert exc.value.code == 2 and out.out == ""
    assert out.err.index('Did you mean "url"?') < out.err.index("slack needs `url`")


def test_the_failure_hook_gets_one_line(tmp_path: Path) -> None:
    path = write(tmp_path, "server:\n  port: 9130\nprobes:\n\t- x\n")
    with pytest.raises(ConfigError) as caught:
        load_server_address(path)
    assert str(caught.value) == (
        f"{path}, line 4: this line starts with a tab. YAML only allows spaces. Put spaces there."
    )
    path = write(tmp_path, "server:\n  port: 9130\nnotify: nonsense\n")
    assert load_server_address(path).port == 9130
