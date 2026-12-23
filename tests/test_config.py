import logging
from pathlib import Path

import pytest

from monaitoring.config import Config, ConfigError, load_config, parse_config

DESIGN_DOC_MINIMAL = """
models:
  default:
    provider: openai
    url: http://127.0.0.1:11434/v1   # Ollama
    model: qwen4
notify:
  - type: ntfy
    url: https://ntfy.sh/my-secret-topic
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
    with pytest.raises(ConfigError, match="notify.0.url"):
        parse_config({"notify": [{"type": "ntfy", "url": "not a url"}]})


def test_9_short_tokens_are_rejected_and_never_echoed() -> None:
    with pytest.raises(ConfigError) as exc:
        parse_config({"apps": [{"name": "finance", "token": "change-me"}]})
    assert "apps.0.token" in str(exc.value)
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


def test_allowed_hosts_follow_the_listen_address() -> None:
    assert "localhost" in Config().server.effective_allowed_hosts()
    exposed = parse_config({"server": {"listen": "0.0.0.0"}})
    assert exposed.server.effective_allowed_hosts() == ["*"]
    pinned = parse_config({"server": {"listen": "0.0.0.0", "allowed_hosts": ["mon.example"]}})
    assert pinned.server.effective_allowed_hosts() == [
        "localhost",
        "127.0.0.1",
        "[::1]",
        "mon.example",
    ]  # the hook and local tools keep working


def test_r2_1_identity_header_without_trusted_proxies_is_a_config_error() -> None:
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
        with pytest.raises(ConfigError, match="probes.0.link"):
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
    with pytest.raises(ConfigError, match=r"to\.0"):
        parse_config({"notify": [email]})
    matrix = {"type": "matrix", "url": "https://m.x", "token": "t", "room_id": "#a"}
    with pytest.raises(ConfigError, match="room_id"):
        parse_config({"notify": [matrix]})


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
