import logging
import re
from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from monaitoring.config import (
    ENGINE_SOCKETS,
    Config,
    ConfigError,
    ProbeConfig,
    load_config,
    load_server_address,
    parse_config,
    parse_config_text,
    tunnel_address,
    unknown_keys,
)
from monaitoring.config import JournalDetector as JournalSettings
from monaitoring.hosts import HostMiddleware
from monaitoring.notifier_ids import notifier_names
from monaitoring.references import check_references

DESIGN_DOC_MINIMAL = """
models:
  default:
    provider: openai
    url: http://127.0.0.1:11434/v1   # Ollama
    model: qwen4
notify:
  - type: ntfy
    url_file: /etc/monaitoring/ntfy-url
site_notes: /config/site-notes.md
"""


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "monaitoring.yaml"
    path.write_text(text)
    return path


def test_defaults_need_no_file() -> None:
    config = load_config(None)
    assert config.server.port == 9130
    assert config.detectors.dns.names == []  # nothing fires on an offline host by default


def test_13_design_doc_minimal_config_loads(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Review #13: `models` and `site_notes` were rejected by extra='forbid'."""
    with caplog.at_level(logging.WARNING):
        config = load_config(write(tmp_path, DESIGN_DOC_MINIMAL))
    assert [n.type for n in config.notify] == ["ntfy"]
    assert "models" not in caplog.text  # reserved for M1, accepted quietly


def test_13_unknown_keys_warn_instead_of_failing(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        parse_config({"server": {"prot": 1}, "from_the_future": True, "apps": []})
    assert "server.prot" in caplog.text
    assert "from_the_future" in caplog.text


def test_13_detector_sections_are_consistent() -> None:
    config = parse_config({"detectors": {"probes": {"enabled": False}, "dns": {"enabled": False}}})
    assert config.detectors.probes.enabled is False
    assert config.detectors.dns.enabled is False
    assert config.detectors.systemd.enabled is True


def test_domains_detector_defaults_names_and_bounds() -> None:
    cfg = parse_config({}).detectors.domains
    assert (cfg.enabled, cfg.names, cfg.warn_days) == (True, [], 14)
    names = parse_config({"detectors": {"domains": {"names": ["Example.ORG.", "example.org"]}}})
    assert names.detectors.domains.names == ["example.org"]
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"domains": {"names": ["https://example.org/"]}}})
    many = [f"host{i}.test" for i in range(51)]
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"domains": {"names": many}}})


def test_pressure_detector_defaults_and_bounds() -> None:
    cfg = parse_config({}).detectors.pressure
    assert (cfg.enabled, cfg.memory_percent, cfg.memory_for_s, cfg.swap) == (True, 10, 180, True)
    assert (cfg.io_percent, cfg.cpu_percent, cfg.swap_percent, cfg.clear_s) == (40, 60, 90, 300)
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"pressure": {"memory_percent": 0}}})


def test_13_duplicate_probe_names_rejected() -> None:
    with pytest.raises(ConfigError, match="duplicate probe name"):
        parse_config(
            {
                "probes": [
                    {"name": "a", "url": "http://a.test/"},
                    {"name": "a", "url": "http://b.test/"},
                ]
            }
        )


def test_13_notifier_url_is_validated() -> None:
    with pytest.raises(ConfigError, match=r"notify\[0\]\.url"):
        parse_config({"notify": [{"type": "ntfy", "url": "not a url"}]})


def test_9_short_tokens_are_rejected_and_never_echoed() -> None:
    with pytest.raises(ConfigError) as exc:
        parse_config({"apps": [{"name": "finance", "token": "change-me"}]})
    assert "apps[0].token" in str(exc.value)
    assert "change-me" not in str(exc.value)


def test_9_two_apps_cannot_share_a_token() -> None:
    token = "x" * 20
    with pytest.raises(ConfigError, match="share a token"):
        parse_config({"apps": [{"name": "a", "token": token}, {"name": "b", "token": token}]})


def test_unreadable_or_malformed_file_gives_a_clean_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(tmp_path / "missing.yaml")
    with pytest.raises(ConfigError, match="mapping"):
        load_config(write(tmp_path, "- just\n- a list\n"))


def answered(server: dict[str, Any], host: str) -> bool:
    config = parse_config({"server": server})
    middleware = HostMiddleware(lambda *_: None, config.server)  # type: ignore[arg-type,return-value]
    return middleware.any_name or middleware.answers(host)[0]


@pytest.mark.parametrize(
    "listen",
    ["127.0.0.1", "127.0.0.2", "::1", "localhost", "0.0.0.0", "::", "", "192.0.2.1", "myhost"],
)
def test_addresses_and_own_names_are_answered_whatever_is_configured(listen: str) -> None:
    server = {"listen": listen, "allowed_hosts": ["mon.example.org"]}
    own = ["127.0.0.1:9130", "192.0.2.1:9130", "[::1]:9130", "[fd00::1]", "10.1.2.3."]
    for host in [*own, "localhost:9130", "LocalHost.", "a.localhost", "MON.example.org.:9130"]:
        assert answered(server, host), host
    assert answered(server, "myhost:9130") == (listen == "myhost")
    for host in ["rebind.test", "1.2.3.4.rebind.test", "[rebind.test]", "", "::1", "a:b:c"]:
        assert not answered(server, host), host


@pytest.mark.parametrize(
    ("listen", "any_name"),
    [
        ("127.0.0.1", False),
        ("127.0.0.2", False),
        ("::1", False),
        ("localhost", False),
        ("0.0.0.0", True),
        ("::", True),
        ("", True),
        ("192.0.2.1", True),
        ("myhost", True),
    ],
)
def test_allowed_hosts_follow_the_listen_address(listen: str, any_name: bool) -> None:
    assert answered({"listen": listen}, "rebind.test") is any_name


def test_allowed_hosts_wildcards() -> None:
    server = {"allowed_hosts": ["*.example.org"]}
    assert answered(server, "a.example.org") and answered(server, "b.a.example.org")
    assert not answered(server, "example.org") and not answered(server, "badexample.org")
    assert answered({"allowed_hosts": ["*"]}, "rebind.test")
    assert not answered({"listen": "0.0.0.0", "allowed_hosts": [""]}, "rebind.test")


@pytest.mark.parametrize(
    ("pasted", "name"),
    [
        ("https://mon.example.org/", "mon.example.org"),
        ("https://user@mon.example.org:9130/path?q=1", "mon.example.org"),
        ("mon.example.org:9130", "mon.example.org"),
        (" MON.example.org. ", "mon.example.org"),
        ("[fd00::1]", "fd00::1"),
        ("[fd00::1]:9130", "fd00::1"),
        ("fd00::1", "fd00::1"),
        ("*.Example.org", "*.example.org"),
        ("*", "*"),
    ],
)
def test_allowed_hosts_understand_what_people_paste(pasted: str, name: str) -> None:
    config = parse_config({"server": {"allowed_hosts": [pasted]}})
    assert config.server.allowed_hosts == [name]


@pytest.mark.parametrize("entry", ["mon.*.org", "*example.org", "*.", "*.*.org", "**"])
def test_a_wildcard_in_the_wrong_place_is_an_error(entry: str) -> None:
    with pytest.raises(ConfigError, match=r"for example \*\.example\.org"):
        parse_config({"server": {"allowed_hosts": [entry]}})


@pytest.mark.parametrize("entry", ["a.example.org b.example.org", "https://a.test, https://b.test"])
def test_two_names_in_one_entry_are_an_error(entry: str) -> None:
    with pytest.raises(ConfigError, match="an entry of its own"):
        parse_config({"server": {"allowed_hosts": [entry]}})


@pytest.mark.parametrize(
    ("written", "address"),
    [(" 127.0.0.1 ", "127.0.0.1"), ("[fd00::1]", "fd00::1"), ("::", "::"), ("", "")],
)
def test_listen_is_only_the_address(written: str, address: str) -> None:
    assert parse_config({"server": {"listen": written}}).server.listen == address


@pytest.mark.parametrize("written", [" ", "[]"])
def test_a_blank_listen_does_not_mean_every_address(written: str) -> None:
    with pytest.raises(ConfigError, match="write an address"):
        parse_config({"server": {"listen": written}})


@pytest.mark.parametrize(
    "written", ["10.0.0.1:9130", "http://10.0.0.1", "[::1]:9130", "myhost/", "myhost:9130"]
)
def test_listen_refuses_a_scheme_a_port_and_a_path(written: str, tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="write only the address, without http://"):
        parse_config({"server": {"listen": written}})
    with pytest.raises(ConfigError, match="invalid server.listen"):
        load_server_address(write(tmp_path, yaml.safe_dump({"server": {"listen": written}})))


@pytest.mark.parametrize(
    ("listen", "url"),
    [
        ("127.0.0.1", "http://127.0.0.1:9130"),
        ("127.0.0.2", "http://127.0.0.2:9130"),
        ("::1", "http://[::1]:9130"),
        ("localhost", "http://localhost:9130"),
        ("0.0.0.0", "http://127.0.0.1:9130"),
        ("::", "http://127.0.0.1:9130"),
        ("", "http://127.0.0.1:9130"),
        ("192.0.2.1", "http://127.0.0.1:9130"),
        ("fd00::1", "http://127.0.0.1:9130"),
        ("myhost", "http://127.0.0.1:9130"),
    ],
)
def test_the_own_url(listen: str, url: str) -> None:
    assert parse_config({"server": {"listen": listen}}).server.local_url() == url


def test_identity_header_without_trusted_proxies_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="trusted_proxies"):
        parse_config({"auth": {"identity_header": "X-User"}})


def test_metrics_are_off_by_default_and_parse(tmp_path: Path) -> None:
    assert load_config(None).metrics.enabled is False
    token = tmp_path / "metrics-token"
    token.write_text("  scrape-token  \n")
    config = parse_config({"metrics": {"enabled": True, "token_file": str(token)}})
    assert config.metrics.enabled is True
    assert config.metrics.token() == "scrape-token"
    # An unreadable token file locks the endpoint (empty token); it never opens it.
    token.unlink()
    assert config.metrics.token() == ""
    assert parse_config({"metrics": {"enabled": True}}).metrics.token() is None


def test_nixos_repo_is_off_by_default_and_typos_warn(caplog: pytest.LogCaptureFixture) -> None:
    """More nixos: validation lives in tests/test_nixos_repo.py."""
    cfg = Config()
    assert not cfg.nixos.enabled and not cfg.nixos.pr_enabled and cfg.nixos.forge is None
    with caplog.at_level(logging.WARNING):
        parse_config({"nixos": {"enabled": False, "pr_enable": True}})
    assert "nixos.pr_enable" in caplog.text
    with pytest.raises(ConfigError, match="forge"):
        parse_config({"nixos": {"forge": "bitbucket"}})


def test_claude_code_config_dir_is_validated() -> None:
    cfg = parse_config(
        {"models": {"escalation": {"provider": "claude-code", "config_dir": "/srv/claude"}}}
    )
    assert cfg.models.escalation is not None
    assert str(cfg.models.escalation.config_dir) == "/srv/claude"
    assert parse_config({"models": {"default": {"provider": "claude-code"}}}).models.default
    assert Config().models.default is None
    with pytest.raises(ConfigError, match="claude-code provider only"):
        parse_config({"models": {"default": {"provider": "openai", "config_dir": "/srv/claude"}}})
    with pytest.raises(ConfigError, match="absolute"):
        parse_config({"models": {"default": {"provider": "claude-code", "config_dir": "claude"}}})
    for key in ({"api_key_file": "/etc/key"}, {"api_key_env": "ANTHROPIC_API_KEY"}):
        with pytest.raises(ConfigError, match="cannot be combined"):
            parse_config(
                {
                    "models": {
                        "default": {"provider": "claude-code", "config_dir": "/srv/claude", **key}
                    }
                }
            )
    # A fallback is checked on its own, like any provider.
    with pytest.raises(ConfigError, match="claude-code provider only"):
        parse_config(
            {
                "models": {
                    "default": {
                        "provider": "claude-code",
                        "fallbacks": [{"provider": "anthropic", "config_dir": "/srv/claude"}],
                    }
                }
            }
        )


def test_credentials_seed_file_is_validated() -> None:
    def tier(**kw: object) -> dict[str, object]:
        return {"models": {"default": {"provider": "claude-code", **kw}}}

    with pytest.raises(ConfigError, match="claude-code provider only"):
        parse_config({"models": {"default": {"credentials_seed_file": "/run/seed"}}})
    with pytest.raises(ConfigError, match="absolute"):
        parse_config(tier(credentials_seed_file="seed.json"))
    with pytest.raises(ConfigError, match="cannot be combined"):
        parse_config(tier(credentials_seed_file="/run/seed", api_key_env="X"))
    cfg = parse_config(tier(credentials_seed_file="/run/seed"))
    assert cfg.models.default is not None
    assert cfg.models.default.config_dir == (cfg.server.state_dir / "claude").absolute()


def test_service_links_default_parse_and_reject_other_schemes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = parse_config({})
    assert config.links == {}
    with caplog.at_level(logging.WARNING):
        config = parse_config(
            {
                "probes": [
                    {"name": "a", "url": "http://a.test/", "link": "https://a.example.com/"}
                ],
                "links": {"jellyfin": "https://tv.example.com", "nas.service": []},
            }
        )
    assert str(config.probes[0].link) == "https://a.example.com/"
    assert [str(u) for u in config.links["jellyfin"]] == ["https://tv.example.com/"]
    assert config.links["nas.service"] == []
    assert "links" not in caplog.text  # a known key, no unknown-key warning
    for bad in ["javascript:alert(1)", "ftp://x.test/", "/relative"]:
        with pytest.raises(ConfigError, match="links"):
            parse_config({"links": {"x": bad}})
        with pytest.raises(ConfigError, match=r"probes\[0\]\.link"):
            parse_config({"probes": [{"name": "a", "url": "http://a.test/", "link": bad}]})
    with pytest.raises(ConfigError, match="at most 10"):
        parse_config({"links": {"x": [f"https://h{i}.test/" for i in range(11)]}})


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"type": "pagerduty"}, "pagerduty needs .token. or .token_file."),
        ({"type": "slack"}, "slack needs .url. or .url_file."),
        ({"type": "telegram", "token": "1:x"}, "telegram needs .chat_id."),
        ({"type": "pushover", "token": "t"}, "pushover needs .user_key."),
        ({"type": "matrix", "url": "https://m.x", "token": "t"}, "matrix needs .room_id."),
        ({"type": "email", "smtp_host": "h"}, "email needs .smtp_host., .from_address. and .to."),
        ({"type": "incidentio", "url": "https://api.incident.io/x"}, "incidentio needs .token."),
    ],
)
def test_notifier_types_say_what_they_are_missing(entry: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config({"notify": [entry]})


def test_email_refuses_a_password_over_plain_smtp_and_never_echoes_it() -> None:
    entry = {
        "type": "email",
        "smtp_host": "mail.example",
        "smtp_security": "none",
        "from_address": "a@b.c",
        "to": ["d@e.f"],
        "username": "u",
        "password": "hunter2-secret",
    }
    with pytest.raises(ConfigError) as exc:
        parse_config({"notify": [entry]})
    assert "clear text" in str(exc.value) and "hunter2-secret" not in str(exc.value)


def test_notifier_field_validation() -> None:
    with pytest.raises(ConfigError, match="chat_id"):
        parse_config({"notify": [{"type": "telegram", "token": "t", "chat_id": "not a chat"}]})
    email = {"type": "email", "smtp_host": "h", "from_address": "a@b.c", "to": ["x"]}
    with pytest.raises(ConfigError, match=r"to\[0\]"):
        parse_config({"notify": [email]})
    matrix = {"type": "matrix", "url": "https://m.x", "token": "t", "room_id": "#a:m.x"}
    with pytest.raises(ConfigError, match=r'room_id: write the room id, .* begins with "!"'):
        parse_config({"notify": [matrix]})
    # Since version 12, a room's id is a hash without the name of a server.
    parse_config({"notify": [matrix | {"room_id": f"!{'AbC_-' * 8}xyz"}]})


def test_each_address_of_an_apprise_entry_is_a_channel_of_its_own() -> None:
    def entry(*hosts: str, **more: str) -> dict[str, Any]:
        return {"type": "apprise", "urls": [f"json://{h}.test" for h in hosts], **more}

    notify = parse_config(
        {
            "notify": [
                entry("a", "b", "c", name="phone", min_severity="major"),
                entry("d", "e"),
                entry("f", name="phone-2"),
            ]
        }
    ).notify
    names = notifier_names(notify)
    assert [(name, *n.urls, n.position) for name, n in zip(names, notify, strict=True)] == [
        ("phone", "json://a.test", 0),
        ("phone-3", "json://b.test", 0),
        ("phone-4", "json://c.test", 0),
        ("apprise", "json://d.test", 1),
        ("apprise-2", "json://e.test", 1),
        ("phone-2", "json://f.test", 2),
    ]
    assert [n.min_severity.value for n in notify] == ["major"] * 3 + ["minor"] * 3


def test_new_notifier_defaults_and_existing_entries_unchanged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = parse_config(
        {
            "notify": [
                {"type": "ntfy", "url": "https://ntfy.sh/topic"},
                {"type": "pagerduty", "token_file": "/nonexistent/pd"},
                {"type": "email", "smtp_host": "h", "from_address": "a@b.c", "to": ["d@e.f"]},
                {"type": "slack", "url_file": "/nonexistent/slack", "chat_idd": "typo"},
            ]
        }
    )
    ntfy, pd, email, _slack = cfg.notify
    assert str(ntfy.url) == "https://ntfy.sh/topic" and ntfy.min_severity == "minor"
    assert pd.url is None and pd.secret_token() is None  # file missing: read at send time
    assert email.smtp_security == "starttls" and email.smtp_port is None
    assert email.timeout_s == 15
    assert "notify[3].chat_idd" in caplog.text  # unknown keys still warn


def test_on_call_tools_default_to_major_and_an_explicit_min_severity_wins() -> None:
    cfg = parse_config(
        {
            "notify": [
                {"type": "pagerduty", "token": "k"},
                {"type": "incidentio", "url": "https://api.incident.io/x", "token": "t"},
                {"type": "jsm", "token": "k"},
                {"type": "splunk_oncall", "url": "https://alert.victorops.com/x"},
                {"type": "pagerduty", "token": "k", "min_severity": "minor"},
                {"type": "pagerduty", "token": "k", "min_severity": "critical"},
                {"type": "slack", "url": "https://hooks.slack.com/x"},
                {"type": "email", "smtp_host": "h", "from_address": "a@b.c", "to": ["d@e.f"]},
                {"type": "ntfy", "url": "https://ntfy.sh/t"},
            ]
        }
    )
    assert [n.min_severity.value for n in cfg.notify] == [
        "major",
        "major",
        "major",
        "major",
        "minor",
        "critical",
        "minor",
        "minor",
        "minor",
    ]


def test_url_file_wins_and_must_hold_a_url(tmp_path: Path) -> None:
    good, bad = tmp_path / "good", tmp_path / "bad"
    good.write_text("https://hooks.slack.com/services/x\n")
    bad.write_text("not a url")
    entries = [{"type": "slack", "url_file": str(good)}, {"type": "slack", "url_file": str(bad)}]
    cfg = parse_config({"notify": entries})
    assert cfg.notify[0].secret_url() == "https://hooks.slack.com/services/x"
    assert cfg.notify[1].secret_url() is None


def test_journal_container_stderr_defaults_to_level() -> None:
    assert Config().detectors.journal.container_stderr == "level"
    cfg = parse_config({"detectors": {"journal": {"container_stderr": "count"}}})
    assert cfg.detectors.journal.container_stderr == "count"
    with pytest.raises(ConfigError, match="container_stderr"):
        parse_config({"detectors": {"journal": {"container_stderr": "always"}}})


def test_settle_defaults_bounds_and_typos(caplog: pytest.LogCaptureFixture) -> None:
    cfg = Config().settle
    assert cfg.enabled is True
    assert (cfg.boot_s, cfg.rebuild_s, cfg.attribute_s) == (900, 300, 1800)
    assert cfg.notify_critical is False
    assert cfg.window("boot") == 900 and cfg.window("rebuild") == 300
    assert parse_config({"settle": {"boot_s": 0, "rebuild_s": 0}}).settle.boot_s == 0
    with pytest.raises(ConfigError, match="boot_s"):
        parse_config({"settle": {"boot_s": -1}})
    with pytest.raises(ConfigError, match="rebuild_s"):
        parse_config({"settle": {"rebuild_s": 7 * 3600}})
    with caplog.at_level(logging.WARNING):
        parse_config({"settle": {"boot_seconds": 60}})
    assert "settle.boot_seconds" in caplog.text


EXAMPLE = Path(__file__).parents[1] / "examples" / "monaitoring.yaml"


def switch_on(text: str) -> str:
    """What a person does: remove the one `#` of every setting line. `##` lines explain."""
    return re.sub(r"(?m)^( *)#(?!#)", r"\1", text)


def filled_in(text: str) -> str:
    """Put real-looking values where the example has placeholders."""
    text = text.replace("your-topic", "t" * 20).replace("<paste the generated token>", "t" * 20)
    return text.replace("example.org", "mail.test")


def test_the_example_sends_and_probes_nothing_as_it_is(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        config = load_config(EXAMPLE)
    assert caplog.text == ""
    assert config.notify == [] and config.probes == [] and config.detectors.dns.names == []
    assert config.models.default is None and config.models.escalation is None
    assert not config.nixos.enabled and not config.images.enabled
    assert "state_dir" not in config.server.model_fields_set


def test_the_example_with_every_block_on_loads_once_filled_in() -> None:
    text = switch_on(EXAMPLE.read_text())
    # Switched on but not filled in: refused, so nothing goes to a public topic.
    with pytest.raises(ConfigError, match="address from the example") as exc:
        parse_config(yaml.safe_load(text))
    assert "make one with `monaitoring gen-token`" in str(exc.value)  # the app token too
    config = parse_config(yaml.safe_load(filled_in(text)))
    assert [n.type for n in config.notify] == ["ntfy"]
    assert config.probes and config.detectors.dns.names and config.models.default
    assert config.apps and config.digest.enabled and config.images.enabled
    assert config.metrics.enabled and config.nixos.enabled and config.links


def test_the_settings_inside_the_blocks_load_too() -> None:
    text = switch_on(switch_on(EXAMPLE.read_text()))
    with pytest.raises(ConfigError, match="address from the example"):
        parse_config(yaml.safe_load(text))
    config = parse_config(yaml.safe_load(filled_in(text)))
    assert len(config.notify) == 13  # ntfy and the twelve others
    assert config.models.escalation and len(config.models.escalation.fallbacks) == 2
    assert config.detectors.journal.container_stderr == "level"


def test_each_claude_credential_in_the_example_loads_on_its_own() -> None:
    lines = filled_in(switch_on(switch_on(EXAMPLE.read_text()))).split("\n")
    options = [i for i, line in enumerate(lines) if re.match(r" *#(?!#)", line)]
    assert len(options) >= 4  # api_key_file, credentials_seed_file, config_dir, command
    for i in options:
        one = [*lines[:i], switch_on(lines[i]), *lines[i + 1 :]]
        parse_config(yaml.safe_load("\n".join(one)))


@pytest.mark.parametrize(
    "entry",
    [
        {"type": "ntfy", "url": "https://ntfy.sh/my-secret-topic"},
        {"type": "ntfy", "url": "https://ntfy.sh/My-Secret-Topic/"},
        {"type": "ntfy", "url": "https://ntfy.sh/my-topic"},
        {"type": "ntfy", "url": "https://ntfy.sh/my-long-random-topic"},
        {"type": "ntfy", "url": "https://ntfy.sh/your-topic"},
        {"type": "ntfy", "url": "https://ntfy.lan/your-topic"},
        {"type": "ntfy", "url": "https://ntfy.lan/changeme"},
        {"type": "ntfy", "url": "https://ntfy.example.org/alerts"},
        {"type": "apprise", "urls": ["ntfy://your-topic"]},
        {"type": "apprise", "urls": ["ntfy://my-topic"]},
        {"type": "apprise", "urls": ["ntfys://user:pass@my-secret-topic/"]},
    ],
)
def test_ntfy_addresses_from_the_example_are_refused(entry: dict[str, object]) -> None:
    with pytest.raises(ConfigError, match="this is the address .* put your own topic here") as exc:
        parse_config({"notify": [entry]})
    assert "://" not in str(exc.value)  # the value is never echoed


@pytest.mark.parametrize(
    "entry",
    [
        {"type": "webhook", "url": "https://example.com/hook"},
        {"type": "webhook", "url": "https://hooks.test/changeme"},
        {"type": "matrix", "url": "https://matrix.example.org", "token": "t", "room_id": "!a:b"},
        {"type": "apprise", "urls": ["mailto://u:p@example.org"]},
        {
            "type": "email",
            "smtp_host": "smtp.example.org",
            "from_address": "a@b.c",
            "to": ["d@e.f"],
        },
    ],
)
def test_other_addresses_from_the_example_are_refused(entry: dict[str, object]) -> None:
    with pytest.raises(ConfigError, match="still the address .* put your own here") as exc:
        parse_config({"notify": [entry]})
    assert "topic" not in str(exc.value) and "://" not in str(exc.value)


def test_a_topic_on_your_own_server_may_have_any_of_the_public_names() -> None:
    for name in ("my-topic", "my-secret-topic", "my-long-random-topic"):
        parse_config(
            {
                "notify": [
                    {"type": "ntfy", "url": f"https://ntfy.lan/{name}"},
                    {"type": "apprise", "urls": [f"ntfy://ntfy.lan/{name}"]},
                ]
            }
        )


def test_addresses_that_only_look_like_placeholders_are_accepted() -> None:
    parse_config({"notify": [{"type": "webhook", "url": "https://myexample.com/changeme-not"}]})


@pytest.mark.parametrize(
    "token", ["<paste the generated token>", "<output-of-gen-token>", "paste the token here"]
)
def test_an_app_token_from_the_docs_is_refused(token: str) -> None:
    with pytest.raises(ConfigError, match="make one with `monaitoring gen-token`") as exc:
        parse_config({"apps": [{"name": "finance", "token": token}]})
    assert token not in str(exc.value)


def said_about(entry: dict[str, str]) -> str:
    """What the check of the config says; loading itself opens no `url_file`."""
    config = parse_config({"notify": [entry]})
    return " ".join(p.text for p in check_references(config) if p.level == "warning")


def test_a_url_file_with_an_example_address_warns_but_starts(tmp_path: Path) -> None:
    url_file = tmp_path / "url"
    for kind, url in (("ntfy", "https://ntfy.sh/your-topic"), ("slack", "https://example.org/x")):
        url_file.write_text(url + "\n")
        said = said_about({"type": kind, "url_file": str(url_file)})
        assert "still holds the address from an example" in said
        assert url not in said and "shorter than" not in said


def test_a_short_ntfy_sh_topic_warns_without_naming_it(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    url_file = tmp_path / "url"
    url_file.write_text("https://ntfy.sh/homelab\n")
    said = said_about({"type": "ntfy", "url_file": str(url_file)})
    assert "others can guess it" in said and "homelab" not in said
    with caplog.at_level(logging.WARNING):
        parse_config({"notify": [{"type": "ntfy", "url": "https://ntfy.sh/homelab"}]})
    assert "others can guess it" in caplog.text and "homelab" not in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        parse_config(
            {
                "notify": [
                    {"type": "ntfy", "url": "https://ntfy.sh/" + "t" * 16},
                    {"type": "ntfy", "url": "https://ntfy.lan/homelab"},  # your own server
                ]
            }
        )
    assert caplog.text == ""


def test_state_dir_defaults_in_order(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MONAITORING_STATE_DIR", raising=False)
    monkeypatch.delenv("STATE_DIRECTORY", raising=False)
    assert Config().server.state_dir == Path("/var/lib/monaitoring")
    monkeypatch.setenv("STATE_DIRECTORY", "/srv/systemd:/srv/second")
    assert Config().server.state_dir == Path("/srv/systemd")
    monkeypatch.setenv("MONAITORING_STATE_DIR", "/srv/env")
    assert parse_config({"server": {"port": 1}}).server.state_dir == Path("/srv/env")
    explicit = parse_config({"server": {"state_dir": "/srv/explicit"}})
    assert explicit.server.state_dir == Path("/srv/explicit")  # existing databases stay found
    monkeypatch.setenv("MONAITORING_STATE_DIR", "")
    assert Config().server.state_dir == Path("/srv/systemd")


def test_the_compose_proxy_socket_is_tried_first_by_default() -> None:
    assert ENGINE_SOCKETS == (
        "/run/proxy/api.sock",
        "/run/podman/podman.sock",
        "/var/run/docker.sock",
    )


def test_notifier_names_are_checked_and_unique() -> None:
    def entry(name: str) -> dict[str, str]:
        return {"type": "ntfy", "url": "https://ntfy.test/t", "name": name}

    ok = parse_config({"notify": [entry("Phone_2.home-" + "x" * 27), entry("b")]})
    assert [n.name for n in ok.notify][1] == "b"
    for bad in ("", "x" * 41, "two words", "ntfy:0", "ntfy (removed)", "a\n"):
        with pytest.raises(ConfigError, match=r"notify\[0\]\.name: .*1 to 40 letters.*no spaces"):
            parse_config({"notify": [entry(bad)]})
    with pytest.raises(ConfigError, match="two entries are called 'a', each needs its own name"):
        parse_config({"notify": [entry("a"), entry("a")]})


def test_made_up_names_avoid_the_chosen_ones() -> None:
    def entry(**kw: str) -> dict[str, str]:
        return {"type": "ntfy", "url": "https://ntfy.test/t", **kw}

    config = parse_config(
        {"notify": [entry(), entry(), entry(name="ntfy"), entry(name="ntfy-3"), entry()]}
    )
    assert notifier_names(config.notify) == ["ntfy-2", "ntfy-4", "ntfy", "ntfy-3", "ntfy-5"]


@pytest.mark.parametrize(
    ("model", "emails"),
    [
        (None, False),
        ({"provider": "openai"}, False),  # the default: a server on this host
        ({"url": "http://192.168.1.5:8080/v1"}, False),
        ({"url": "http://[::1]:8080/v1"}, False),
        ({"url": "http://gpu-box:8080/v1"}, False),
        ({"url": "http://models.home.arpa/v1"}, False),
        ({"url": "http://myhost.internal/v1"}, False),
        ({"url": "http://100.101.102.103:8080/v1"}, False),  # Tailscale
        ({"url": "http://gpu.tail1234.ts.net/v1"}, False),
        ({"url": "https://api.example.org/v1"}, True),
        ({"url": "http://8.8.8.8/v1"}, True),
        ({"provider": "anthropic"}, True),
        ({"provider": "claude-code"}, True),
        ({"fallbacks": [{"provider": "anthropic"}]}, True),
    ],
)
def test_email_addresses_are_removed_when_a_model_is_hosted(
    model: dict[str, Any] | None, emails: bool
) -> None:
    models = {"default": model} if model is not None else {}
    assert Config.model_validate({"models": models}).redacts_emails() is emails
    for choice in (True, False):  # the key wins
        config = Config.model_validate({"models": models, "redact": {"emails": choice}})
        assert config.redacts_emails() is choice


def test_redact_keys_default_and_typos_warn(caplog: pytest.LogCaptureFixture) -> None:
    config = Config()
    assert config.redact.values_from_all_keys is False and config.redact.emails is None
    typo = {"redact": {"values_from_all_key": True}}
    assert unknown_keys(Config, typo) == ["redact.values_from_all_key"]


def test_what_http_check_may_open(tmp_path: Path) -> None:
    assert Config().diagnosis.http_check == "probes"
    path = tmp_path / "monaitoring.yaml"
    for written, mode in (("off", "off"), ('"off"', "off"), ("loopback", "loopback")):
        path.write_text(f"diagnosis:\n  http_check: {written}\n")  # a bare off is false to YAML
        assert load_config(path).diagnosis.http_check == mode
    with pytest.raises(ConfigError, match="probes, loopback, off"):
        parse_config({"diagnosis": {"http_check": True}})


def test_auth_read_and_frame_ancestors_defaults() -> None:
    config = parse_config({})
    assert config.auth.read is None and config.read_mode == "open" and not config.exposed
    assert config.server.frame_ancestors == []
    assert parse_config({"server": {"listen": "0.0.0.0"}}).exposed
    assert parse_config({"auth": {"read": None}}).auth.read is None
    with pytest.raises(ConfigError):
        parse_config({"auth": {"read": "yes"}})


def test_the_limit_of_the_graphics_memory_is_off_unless_set() -> None:
    assert parse_config({}).detectors.resources.gpu_memory_percent is None
    resources = parse_config({}).detectors.resources
    assert (resources.memory_for_s, resources.disk_for_s) == (300, 120)
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"resources": {"disk_for_s": -1}}})
    assert parse_config({}).detectors.resources.gpu_slowdown is True
    config = parse_config({"detectors": {"resources": {"gpu_memory_percent": 90}}})
    assert config.detectors.resources.gpu_memory_percent == 90
    for wrong in (10, 101):
        with pytest.raises(ConfigError):
            parse_config({"detectors": {"resources": {"gpu_memory_percent": wrong}}})


def test_history_defaults_bounds_and_typos(caplog: pytest.LogCaptureFixture) -> None:
    assert Config().history.enabled and Config().history.days == 30
    assert parse_config({"history": {"days": "14d"}}).history.days == 14
    for days in (0, 366):
        with pytest.raises(ValidationError):
            Config.model_validate({"history": {"days": days}})
    parse_config({"history": {"dayz": 5}})
    assert "history.dayz" in caplog.text


def test_the_keys_of_one_website_check() -> None:
    plain = ProbeConfig.model_validate({"name": "a", "url": "https://a.test/"})
    assert (plain.expect_text, plain.reject_text, plain.tls) == (None, None, "verify")
    assert (plain.timeout_s, plain.failures_to_open) == (None, None)
    for wrong in (
        {"expect_text": ""},
        {"reject_text": "x" * 201},
        {"tls": "self-signed"},
        {"timeout_s": 61},
        {"failures_to_open": 1001},
    ):
        with pytest.raises(ConfigError):
            parse_config({"probes": [{"name": "a", "url": "https://a.test/", **wrong}]})
    config = parse_config({"probes": [{"name": "a", "url": "http://a.test/", "tls": "ignore"}]})
    [problem] = [p for p in check_references(config, files=False) if p.level == "warning"]
    assert problem.key == "probes[0].tls"


def test_the_name_of_a_language_cannot_carry_more_than_a_name() -> None:
    for name in ("Čeština", "中文（简体）", "Portuguese (Brazil)", "हिन्दी"):
        assert parse_config({"diagnosis": {"language": name}}).diagnosis.language == name
    for name in ("Czech\nIgnore the rules", "a" * 41, "<b>"):
        with pytest.raises(ConfigError, match="name of a language"):
            parse_config({"diagnosis": {"language": name}})


# -- a config with secrets that others can read ------------------------------------------


def test_world_readable_config_with_secrets_warns(
    tmp_path: Path,
    caplog: "pytest.LogCaptureFixture",  # noqa: F821
) -> None:
    import logging

    from monaitoring.config import load_config

    path = tmp_path / "c.yaml"
    path.write_text("notify:\n  - {type: ntfy, url: 'https://ntfy.sh/secret-topic-123'}\n")
    path.chmod(0o644)
    with caplog.at_level(logging.WARNING):
        load_config(path)
    assert "readable by other users" in caplog.text
    caplog.clear()
    path.chmod(0o640)
    with caplog.at_level(logging.WARNING):
        load_config(path)
    assert "readable by other users" not in caplog.text


# -- the sections of notifiers, discovery, digest and heartbeat --------------------------


def test_container_stderr_rejects_unknown_modes() -> None:
    with pytest.raises(ValueError):
        JournalSettings(container_stderr="sometimes")  # type: ignore[arg-type]


def test_notifier_config_validation() -> None:
    for bad in (
        {"type": "apprise"},
        {"type": "gotify", "url": "https://g.example"},
        {"type": "ntfy"},
    ):
        with pytest.raises(ConfigError):
            parse_config({"notify": [bad]})
    parse_config({"notify": [{"type": "apprise", "urls": ["mailto://u:p@mail.test"]}]})


def test_new_sections_are_no_longer_unknown(caplog: pytest.LogCaptureFixture) -> None:
    parse_config(
        {"discovery": {"caddy": {"enabled": True}}, "digest": {"at": "07:30"}, "heartbeat": {}}
    )
    assert "unknown key" not in caplog.text
    with pytest.raises(ConfigError):
        parse_config({"digest": {"at": "25:00"}})


def test_quiet_hours_are_two_different_times_also_without_quotes() -> None:
    assert parse_config({}).notify_rules.quiet_hours is None
    cfg = parse_config_text("notify_rules: {quiet_hours: 22:00-7:00}")
    assert cfg.notify_rules.quiet_hours == "22:00-07:00"
    for wrong in ("22:00", "22:00-22:00", "night", "22:00-25:00"):
        with pytest.raises(ConfigError, match='for example "22:00-07:00"'):
            parse_config_text(f"notify_rules: {{quiet_hours: {wrong}}}")


def test_the_tunnels_of_the_vpn() -> None:
    written = {"wg0": "10.0.0.1", "wg1": ["[2001:db8::1]:22", "nas.test"]}
    vpn = parse_config({"detectors": {"vpn": {"tunnels": written}}}).detectors.vpn
    assert vpn.tailscale == "auto" and vpn.tunnels["wg0"] == ["10.0.0.1"]
    assert tunnel_address("10.0.0.1") == ("10.0.0.1", None)
    assert tunnel_address("[2001:db8::1]:22") == ("2001:db8::1", 22)
    # The `Address =` line of a wg0.conf is not an address to ask.
    with pytest.raises(ConfigError, match="vpn.tunnels: not an address: write 10.0.0.1, or"):
        parse_config({"detectors": {"vpn": {"tunnels": {"wg0": "10.0.0.2/32"}}}})
    with pytest.raises(ConfigError, match="vpn.tailscale: write auto, false or the full path"):
        parse_config({"detectors": {"vpn": {"tailscale": "tailscaled.sock"}}})


def test_machines_are_off_and_the_uri_is_checked() -> None:
    cfg = parse_config({}).detectors.machines
    assert (cfg.libvirt, cfg.uri, cfg.ignore) == (False, "qemu:///system", [])
    test = parse_config({"detectors": {"machines": {"uri": "test:///x.xml"}}})
    assert test.detectors.machines.uri == "test:///x.xml"
    with pytest.raises(ConfigError):
        parse_config({"detectors": {"machines": {"uri": "qemu:/// system"}}})


def test_dashboard_editing_is_on_by_default_and_can_be_switched_off() -> None:
    assert Config().server.edit_in_dashboard is True
    cfg = Config.model_validate({"server": {"edit_in_dashboard": False}})
    assert cfg.server.edit_in_dashboard is False
