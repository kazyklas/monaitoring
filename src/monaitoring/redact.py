"""Redaction: secrets never reach a prompt, the store or the dashboard.

Two layers. Values read from the files in `redact.files` are replaced wherever they appear
(`«redacted:NAME»`, NAME being the env key or the file name), which catches secrets with no
recognisable shape; values that are clearly harmless (`LOG_LEVEL=warning`) stay readable.
Patterns then catch the usual shapes: keys with a fixed beginning, addresses that are secrets,
passwords in URLs, private keys, `*_SECRET=` / `password: ...` style assignments, program
options such as `--password`, cookies and, for a hosted model, e-mail addresses.

Everything is cleaned at the entrance (`Monitor.emit()` for signals), before it is stored or
sent. The redactor is kept in memory (`RedactorCache`); the files are looked at again at most
every 60 s, so a rotated secret is picked up without a restart.

Watched things (`source`, `subject`) are never redacted: they are the identity of a problem.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config, ProbeConfig, headers_text
from .files import FileTooLarge, NotRegularFile, read_limited
from .webhook_auth import parse_headers

log = logging.getLogger(__name__)

# In files: shorter values ("true", "8080") would redact half the logs.
MIN_VALUE_LEN = 6
MAX_FILE_BYTES = 256 * 1024
RECHECK_S = 60  # how often the files are looked at for changes
MAX_DEPTH = 20  # deeper nesting is dropped, so a hostile payload cannot exhaust the stack
MAX_NAMES_SHOWN = 30  # names per file in the log and in check-config
MARK = "«redacted:"

# Every pattern runs in time proportional to the text: redaction runs on the event loop and a
# log line can be anything. So no pattern may scan the same characters from many starting
# points. Start at the key word or a literal, and consume a scanned run even when it turns out
# to be no secret (the replacement then puts it back unchanged).
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
# Starts at "://", not at the scheme. The password may contain "/" (base64 secrets do); a
# rare URL with "@" in its path then loses its port and path to the mark, which is the safe
# way to be wrong.
_URL_PASSWORD = re.compile(
    r"(?P<pre>(?<=[a-z0-9+.-])://(?:[^\s:/@«]++|«redacted:[^»\n]*+»|«(?!redacted:))++:)"
    r"(?P<val>[^\s@]++)(?P<at>@?)",
    re.I,
)
_BEARER = re.compile(r"(?P<pre>\b(?:bearer|token)\s++)[A-Za-z0-9._~+/=-]{12,}+", re.I)
_AUTH_HEADER = re.compile(
    r"(?P<pre>\bauthorization\s*+[:=]\s*+)(?:(?:basic|bearer)\s*+)?\S++", re.I
)

# Keys with a fixed beginning. The shapes follow the default rules of gitleaks
# (https://github.com/gitleaks/gitleaks, MIT licence), Tailscale's after its key format.
_KNOWN_TOKENS = re.compile(
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}+|gh[pousr]_[A-Za-z0-9]{30,}+"
    r"|github_pat_[A-Za-z0-9_]{30,}+|xox[abeoprs]-[A-Za-z0-9-]{10,}+|AKIA[0-9A-Z]{16}"
    r"|tk_[a-z0-9]{20,}+"
    # GitLab
    r"|gl(?:pat|dt|rt|ft|soat|agent|oas|imt|ffct)-[A-Za-z0-9_-]{20,}+(?:\.[0-9a-z]{9})?"
    r"|glptt-[0-9a-f]{40}|glcbt-[A-Za-z0-9]{1,5}_[A-Za-z0-9_-]{20,}+"
    r"|GR1348941[A-Za-z0-9_-]{20,}+"
    r"|AIza[A-Za-z0-9_-]{35,}+"  # Google
    r"|hf_[A-Za-z0-9]{30,}+|api_org_[A-Za-z]{34,}+"  # Hugging Face
    r"|(?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,}+"  # Stripe
    r"|npm_[A-Za-z0-9]{36,}+"
    r"|SG\.[A-Za-z0-9_-]{16,}+\.[A-Za-z0-9_-]{16,}+"  # SendGrid
    r"|tskey-[a-z]++-[A-Za-z0-9_-]{8,}+)"  # Tailscale
    r"|(?<![0-9])[0-9]{5,16}+:A[A-Za-z0-9_-]{32,}+"  # Telegram, also after "bot"
)
# Without `rest` it is not a JWT; the run is consumed all the same, so it is scanned once.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}+(?P<rest>\.[A-Za-z0-9_-]{10,}+\.[A-Za-z0-9_-]{10,}+)?")

# Addresses that are secrets as a whole. The host stays, to find the problem by.
_URL_SECRETS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (hint, mark, re.compile(pattern, re.I))
    for hint, mark, pattern in (
        (
            "hooks.slack.com",
            "webhook",
            r"(?P<pre>hooks\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9+/_-]{8,}+",
        ),
        (
            "/webhooks/",  # Discord, under any host name
            "webhook",
            r"(?P<pre>/api/(?:v[0-9]{1,3}+/)?webhooks/)[0-9]{5,}+/[A-Za-z0-9_-]{16,}+",
        ),
        ("telegram", "token", r"(?P<pre>api\.telegram\.org/(?:file/)?bot)(?!«)[^/\s\"'?]++"),
        ("/ping/", "token", r"(?P<pre>/ping/)[A-Za-z0-9._~-]{16,}+"),  # of jobs
        (
            "/a/",  # a link in a message, as a proxy in front writes it into its log
            "link",
            r"(?P<pre>/a/[0-9]{1,18}+\.(?:ack|mute8h)\.[0-9]{1,11}+\.)[A-Za-z0-9_-]{16,}+",
        ),
        ("hc-ping", "webhook", r"(?P<pre>hc-ping\.com/)[A-Za-z0-9_-]{16,}+"),
        (
            "ntfy.sh",
            "topic",
            r"(?P<pre>(?<![\w.-])ntfy\.sh/)"
            r"(?!(?:v1|docs|static|app|account|settings|config\.js)(?![\w-]))"
            r"[A-Za-z0-9_-]{1,64}+",
        ),
    )
)

# Words that make a name a secret wherever they stand in it.
_SECRET_WORDS = (
    r"(?:secret|password|passwd|pwd|token(?!i[sz])|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|credential|passphrase|preshared[_-]?key|encryption[_-]?key)"
)
# These are ordinary words too, so they count only as the last word of a name (`_weak_word`).
_WEAK_WORDS = r"(?:pass|psk|auth|session(?:[_-]?id)?|cookie)"
_WEAK = frozenset({"pass", "psk", "auth", "session", "sessionid", "cookie"})
# The same names as keys of structured data ({"password": "..."}), where no "=" shows it.
_SECRET_KEY = re.compile(_SECRET_WORDS + r"|authorization", re.I)
# A number is only a secret when the name ends with the word: "tokens: 512" is a useful count.
_SECRET_NUMBER_KEY = re.compile(r"(?:" + _SECRET_WORDS + r"|authorization)[_-]?\d*+\Z", re.I)
_NUMBER = re.compile(r"[+-]?\d++(?:\.\d++)?")
# A name with such a word, up to the value. The value is read on its own (`_VALUE`). The
# separator is optional here so that a name without one is consumed all the same.
_ASSIGN = re.compile(
    # The first letters of those words: a cheap test that skips most places in the text.
    r"(?=[aceptsſ])(?:" + _SECRET_WORDS + r"|" + _WEAK_WORDS + r")[\w.-]*+"
    r"(?P<sep>(?:\\?[\"'])?\s*+[:=]\s*+)?",
    re.I,
)
# Text without any of these (casefolded) cannot match `_ASSIGN`. None contains an "i", which
# Unicode case rules would make harder.
_ASSIGN_HINTS = ("secret", "pass", "pwd", "token", "key", "cred", "psk", "auth", "sess", "cook")
# A quoted value ends at its quote, or with the line when the quote never closes. So does one
# in escaped JSON (\"..\"), where a quote inside the value has three backslashes. An unquoted
# one ends at white space, a quote that closes something, or a separator before the next name.
_VALUE = re.compile(
    r'\\"(?:\\\\\\"|[^"\\\n]++|\\(?!")[^\n])*+(?:\\")?'
    r'|"(?:[^"\\\n]++|\\.)*+"?'
    r"|'(?:[^'\\\n]++|\\.)*+'?"
    r"|(?:[^\s\"',;&]++"
    r"|[\"'](?![\s,;&)}\]:]|\Z)"
    r"|[,;&](?=\S)(?!(?:\\?[\"'])?[\w.-]{1,64}+(?:\\?[\"'])?[:=]))++"
)
# Short words that follow "token:" in a sentence, and values that say nothing.
_SHORT_WORDS = frozenset(
    "no on off yes nil ok n/a not bad the for set new old is of to in at or and end eof".split()
)
# States of a secret, which nobody uses as one: "invalid token: expired".
_STATES = frozenset(
    "expired invalid incorrect wrong missing required rejected revoked denied failed empty "
    "none null nil true false unset undefined disabled enabled mismatch unknown".split()
)
_STATE_EDGES = "()<>[]{}.,;:!"
# What follows "auth=" or "pass=" without being a secret.
_WEAK_HARMLESS = (
    _SHORT_WORDS
    | _STATES
    | frozenset(
        "closed open opened failure fail success succeeded error errors ignored default anonymous "
        "basic plain login digest oauth oauth2 ldap sasl password publickey valid active inactive "
        "new done keyboard-interactive gssapi-with-mic".split()
    )
)

# `--password V`; `--password=V` is an assignment. The name decides.
_OPTION = re.compile(r"(?<![\w-])--(?P<name>[A-Za-z0-9_-]++)[ \t]++(?=[^-\s])")
_OPTION_NAME = re.compile(
    r"(?:password|passwd|passphrase|secret|token|api[_-]?key|(?<![a-z])pass)\Z", re.I
)
_OPTION_NOT = ("no-", "ask-", "skip-", "ask_", "no_")
_REQUIREPASS = re.compile(r"\b(?:requirepass|masterauth)[ \t]++", re.I)
_LINE_REST = re.compile(r"[ \t]*+(?:#[^\n]*+)?$", re.M)
_SQL = re.compile(
    r"\bidentified[ \t]++(?:with[ \t]++[\w'\"`]++[ \t]++)?by[ \t]++(?:password[ \t]++)?(?=[\"'])",
    re.I,
)
_SQL_VALUE = re.compile(r"'(?:[^'\n]++|'')*+'?|\"(?:[^\"\n]++|\"\")*+\"?")
_SSHPASS = re.compile(r"\bsshpass[ \t]++-p[ \t]*+")
# Programs whose short option holds a password: looked for after the program name, on its line.
_PROGRAMS: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = tuple(
    (hint, re.compile(rf"(?<![\w.-])(?:{program})(?![\w.-])"), re.compile(option))
    for hint, program, option in (
        ("mysql", "mysql|mysqldump|mysqladmin|mysqlimport", r"(?<=[ \t])-p(?![ \t\n])"),
        ("mariadb", "mariadb|mariadb-dump|mariadb-admin", r"(?<=[ \t])-p(?![ \t\n])"),
        ("redis-cli", "redis-cli", r"(?<=[ \t])-a[ \t]++"),
        (
            "curl",
            "curl",
            r"(?<=[ \t])(?:--user(?:[ \t]++|=)|-[A-Za-z]{0,8}u[ \t]*+)"
            r"(?P<quote>[\"']?)[^\s:\"']*+:",
        ),
    )
)
_COOKIE = re.compile(r"(?<![\w.-])(?:set-)?cookie:[ \t]*+", re.I)

# The part before "@". The lookbehind makes it one attempt per run of such characters.
_EMAIL = re.compile(
    r"(?<![\w.%+-])(?P<local>[\w.%+-]++)@"
    r"(?=(?P<domain>(?:[\w-]++\.)+(?:xn--[a-z0-9-]++|[a-z]{2,63}+))(?![\w-]))",
    re.I,
)
# "user@1000.service", "wg-quick@wg0.service": systemd units, not addresses.
_UNIT_ENDINGS = tuple(
    f".{s}"
    for s in "service socket device mount automount swap target path timer slice scope".split()
)
_NOT_A_DOMAIN = re.compile(r"\d++\.\d|\d++x\.")  # package@1.2.3-rc, logo@2x.png

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _mark(name: str) -> str:
    return f"{MARK}{name}»"


def _count(name: str, number: str) -> bool:
    """Is this number under a name with a secret word just a setting or a count? After a name
    that ends with "token", up to 5 digits are a token's id ("BOS token = 11"). After another
    name that ends with the word, never. Else: token counts, and numbers of up to 3 digits."""
    if name.casefold().endswith("token") and number.isdigit() and len(number) <= 5:
        return True
    if _SECRET_NUMBER_KEY.search(name):
        return False
    return len(number) < 4 or "token" in name.casefold()


def _words(name: str) -> list[str]:
    """The words of a name: "SMTP_PASS", "smtp-pass" and "smtpPass" all end in "pass"."""
    return [w.lower() for w in _WORDS.findall(name)]


def _weak_word(name: str) -> str | None:
    """The weak word that a name is about: its last one ("SMTP_PASS", but not "AUTH_URL"), or
    the one before "id", "key" or "salt" ("session_id", "AUTH_KEY")."""
    words = _words(name)
    while words and words[-1].isdigit():
        words.pop()
    if len(words) > 1 and words[-1] in ("id", "key", "salt"):
        words.pop()
    return words[-1] if words and words[-1] in _WEAK else None


def _weak_value(word: str, value: str) -> bool:
    """Is what stands under a weak word a secret? "auth", "session" and "cookie" name all
    kinds of things, so their value must also look like a secret."""
    bare = value.rstrip(".,;:)]}")
    if bare.lower() in _WEAK_HARMLESS or value.startswith(("(", "<none", "0/", "1/")):
        return False
    if word in ("pass", "psk"):
        return not (_NUMBER.fullmatch(bare) and len(bare) <= 4)
    return len(bare) >= 8 and not (
        any(p.fullmatch(bare) for p in (_WORD, _PATH, _URL, _HOST)) or _is_address(bare)
    )


def _path_stays(name: str, value: str) -> bool:
    """ "PWD=/home/x" and "password_file=/run/secrets/db" say where, not what."""
    low = name.casefold()
    says_where = low in ("pwd", "oldpwd") or low.endswith(("file", "path", "dir"))
    return says_where and _PATH.fullmatch(value) is not None


# -- values from files ---------------------------------------------------------------------

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*([=:])(\s*)(.*)$")
_WORD = re.compile(r"[a-z]{1,24}|[A-Z]{1,24}|[A-Z][a-z]{0,23}")
_AMOUNT = re.compile(r"[+-]?\d++(?:\.\d++)?(?:ms|s|m|h|d|[KMGT]i?B?|%)?")
_PATH = re.compile(r"(?:~|\.\.?)?/[\w.@%:-]*+(?:/[\w.@%:-]*+)*+")
_HOST = re.compile(r"(?:(?:[a-z0-9-]++\.)++[a-z]{2,24}+|localhost)(?::\d{1,5})?")
_ZONE_OR_LOCALE = re.compile(
    r"[A-Z][a-z]++(?:/[A-Z][A-Za-z_+-]*+\d{0,2})++"
    r"|[a-z]{2,3}_[A-Z]{2}(?:\.[A-Za-z0-9-]++)?(?:@[a-z]++)?|C\.UTF-?8"
)
_URL = re.compile(r"[a-z][a-z0-9+.-]*+://(?P<host>[^\s/?#]++)(?P<path>/[^\s?#]*+)?")
_PART = re.compile(r"[A-Za-z0-9_-]{16,}+")


def _is_address(value: str) -> bool:
    host, _, port = value.rpartition(":")
    for candidate in (value, host.strip("[]") if port.isdigit() else ""):
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        return True
    return False


def _harmless(value: str) -> bool:
    """Is this clearly no secret? Anything in doubt is one."""
    if any(p.fullmatch(value) for p in (_WORD, _AMOUNT, _PATH, _HOST, _ZONE_OR_LOCALE)):
        return True
    url = _URL.fullmatch(value)
    if url is None:
        return _is_address(value)
    userinfo, at, _ = url.group("host").rpartition("@")
    if at and ":" in userinfo:
        return False
    for part in _PART.findall(url.group("path") or ""):  # a random part of a webhook address
        if any(c.isdigit() for c in part) and any(c.isalpha() for c in part):
            return False
    return Redactor()(value) == value


def _secret_value(name: str, value: str) -> bool:
    """Is this value of an env-style file to be removed from all text?"""
    words = _words(name)
    if _path_stays(name, value):
        return False
    if _SECRET_KEY.search(name):
        # MAX_TOKENS=100000 is a setting, API_TOKEN=100000 is not.
        return not (_NUMBER.fullmatch(value) and _count(name, value))
    if {"pass", "psk", "salt", "webhook", "dsn"} & set(words) or words[-1:] == ["key"]:
        return True
    return not _harmless(value)


def _looks_bare(match: re.Match[str]) -> bool:
    name, sep, space, value = match.groups()
    if sep == ":":
        return not space
    if value:
        return not value.strip("=")  # base64 that ends "=="
    # "x=" is an empty setting, "aGVsbG8gd29ybGQ=" is not: variable names have one case.
    return match.string.endswith("=") and name != name.lower() and name != name.upper()


@dataclass
class FileValues:
    """What one file of `redact.files` holds. Names only are ever shown, never values."""

    pairs: list[tuple[str, str]] = field(default_factory=list)  # removed everywhere
    readable: list[str] = field(default_factory=list)  # harmless: not removed
    short: list[str] = field(default_factory=list)  # under MIN_VALUE_LEN: not removed
    problem: str | None = None  # why the file was not read

    def summary(self) -> str:
        n = len({value for _name, value in self.pairs})
        out = [f"{n} value{' is' if n == 1 else 's are'} removed everywhere"]
        if self.readable:
            out.append(
                f"not removed: {_names(self.readable)} "
                "(redact.values_from_all_keys removes them too)"
            )
        if self.short:
            out.append(
                f"not removed, shorter than {MIN_VALUE_LEN} characters: {_names(self.short)}"
            )
        return "; ".join(out)


def _names(names: list[str]) -> str:
    more = len(names) - MAX_NAMES_SHOWN
    shown = ", ".join(names[:MAX_NAMES_SHOWN])
    return f"{shown} and {more} more" if more > 0 else shown


def read_redact_file(path: Path, all_keys: bool = False) -> FileValues:
    """An env-style (or `name: value`) file value by value, any other file as one secret."""
    out = FileValues()
    try:
        text = read_limited(path, MAX_FILE_BYTES).decode(errors="replace")
    except FileTooLarge:
        out.problem = f"is larger than {MAX_FILE_BYTES} bytes, skipped"
        return out
    except NotRegularFile:
        out.problem = "is not a regular file, skipped"
        return out
    except OSError as exc:
        out.problem = f"cannot be read ({type(exc).__name__})"
        return out
    lines = [s for line in text.splitlines() if (s := line.strip()) and not s.startswith("#")]
    matches = [m for line in lines if (m := _ENV_LINE.match(line))]
    # One line that only looks like a setting: "https://...", "user:password", base64 "x==".
    bare_too = len(lines) == 1 and bool(matches) and _looks_bare(matches[0])
    for match in matches:
        name, value = match.group(1), match.group(4).strip().strip("'\"")
        if len(value) < MIN_VALUE_LEN:
            if value:
                out.short.append(name)
        elif all_keys or bare_too or _secret_value(name, value):
            out.pairs.append((name, value))
        else:
            out.readable.append(name)
    whole = text.strip()
    if (bare_too or not matches) and len(whole) >= MIN_VALUE_LEN:
        out.pairs.append((path.name, whole))
        out.pairs += [(path.name, s) for ln in whole.splitlines() if len(s := ln.strip()) >= 12]
    return out


# Header names whose values are no secrets: removing "application/json", the own address or the
# name of the website from every text would only spoil what the AI reads.
_PLAIN_HEADERS = frozenset(
    "accept accept-language cache-control content-type forwarded origin referer user-agent "
    "x-forwarded-for x-forwarded-host x-forwarded-port x-forwarded-proto x-real-ip "
    "x-requested-with".split()
)


def header_values(probes: Iterable[ProbeConfig]) -> list[tuple[str, str]]:
    """(name, value) of the headers of the website checks, the files read now: an app may
    write the token that it got into its log."""
    out: list[tuple[str, str]] = []
    for probe in probes:
        headers = list(probe.headers.items())
        if probe.headers_file is not None:
            text = headers_text(probe.headers_file) or ""
            headers += parse_headers(text, probe=True)[0]
        for name, value in headers:
            if name.lower() in _PLAIN_HEADERS:
                continue
            out.append((name, value))
            # The token of `Bearer <token>` or of a cookie, when it stands alone.
            out += [(name, part) for part in re.split(r"[\s;,=]+", value) if len(part) >= 12]
    return out


def read_secret_values(path: Path, all_keys: bool = False) -> list[tuple[str, str]]:
    """(name, value) pairs to remove, with a warning when the file cannot be read."""
    found = read_redact_file(path, all_keys)
    if found.problem:
        log.warning("redact: %s %s", path, found.problem)
    return found.pairs


# -- the redactor --------------------------------------------------------------------------


class Redactor:
    def __init__(self, values: Iterable[tuple[str, str]] = (), *, emails: bool = False) -> None:
        # Longest first, so a value that contains another is replaced whole.
        unique = {value: name for name, value in values if len(value) >= MIN_VALUE_LEN}
        self._values = sorted(unique.items(), key=lambda kv: -len(kv[0]))
        self.emails = emails

    @classmethod
    def from_files(
        cls,
        files: Iterable[Path],
        *,
        all_keys: bool = False,
        emails: bool = False,
        more: Iterable[tuple[str, str]] = (),
    ) -> Redactor:
        values = list(more)
        for path in files:
            values += read_secret_values(path, all_keys)
        return cls(values, emails=emails)

    @classmethod
    def from_config(cls, config: Config) -> Redactor:
        return cls.from_files(
            config.redact.files,
            all_keys=config.redact.values_from_all_keys,
            emails=config.redacts_emails(),
            more=header_values(config.probes),
        )

    def __call__(self, text: str) -> str:
        for value, name in self._values:
            if value in text:
                text = text.replace(value, _mark(name))
        if "PRIVATE KEY" in text:
            text = _PRIVATE_KEY.sub(_mark("private-key"), text)
        low = text.casefold()  # quick checks: most text holds none of the key words
        if "://" in text:
            text = _URL_PASSWORD.sub(_url_sub, text)
        if "author" in low:
            text = _AUTH_HEADER.sub(lambda m: m.group("pre") + _mark("authorization"), text)
        if "bearer" in low or "token" in low:
            text = _BEARER.sub(lambda m: m.group("pre") + _mark("token"), text)
        text = _known_tokens(text)
        for hint, mark, pattern in _URL_SECRETS:
            if hint in low:
                text = pattern.sub(rf"\g<pre>{_mark(mark)}", text)
        if "cookie:" in low:
            text = _cookies(text)
        text = _options(text, low)
        if any(hint in low for hint in _ASSIGN_HINTS):
            text = _assignments(text)
        if self.emails and "@" in text:
            text = _EMAIL.sub(_email_sub, text)
        return text

    def data(
        self,
        value: Any,
        *,
        secret: bool = False,
        number: bool = False,
        name: str = "",
        weak: str | None = None,
        depth: int = 0,
    ) -> Any:
        """A copy of JSON-like data with every string redacted, keys included. A string under
        a key such as `password` is replaced whole (the value alone has no shape), and so is a
        number under a key that ends with such a word."""
        if isinstance(value, str):
            if not value.startswith(MARK) and _hidden_field(value, name, secret, weak):
                return _mark("secret")
            return self(value)
        if isinstance(value, dict | list | tuple) and depth >= MAX_DEPTH:
            return "(nested too deeply)"
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                field_name = key if isinstance(key, str) else ""
                strong = bool(_SECRET_KEY.search(field_name))
                out[self(key) if isinstance(key, str) else key] = self.data(
                    item,
                    secret=secret or strong,
                    number=bool(_SECRET_NUMBER_KEY.search(field_name)),
                    name=field_name,
                    weak=None if strong else _weak_word(field_name),
                    depth=depth + 1,
                )
            return out
        if isinstance(value, list | tuple):
            return [
                self.data(
                    v,
                    secret=secret,
                    number=number,
                    name=name,
                    weak=weak,
                    depth=depth + 1,
                )
                for v in value
            ]
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int | float):
            return _mark("secret") if number and not _count(name, str(value)) else value
        return self(str(value))  # stored as its text, so clean that

    def around(self, text: str, subjects: Iterable[str]) -> str:
        """Redact a text composed as "... <subject>: <message>" without touching that prefix:
        in "ask-password.service: unit failed" the word after the colon is not a password."""
        # Only those in the text: a pattern of every subject ever seen takes seconds.
        found = {s for s in subjects if s and f"{s}: " in text}
        prefixes = [re.escape(f"{s}: ") for s in sorted(found, key=len, reverse=True)]
        if not prefixes:
            return self(text)
        parts = re.split(f"({'|'.join(prefixes)})", text)
        return "".join(part if i % 2 else self(part) for i, part in enumerate(parts))


class RedactorCache:
    """One `Redactor` for the whole monitor. Calling the cache returns it, built again only
    when a file has changed. The files are looked at no more than every `RECHECK_S`."""

    def __init__(
        self,
        files: list[Path],
        clock: Callable[[], float] = time.monotonic,
        *,
        all_keys: bool = False,
        emails: bool = False,
        told_at_start: bool = False,
        probes: Sequence[ProbeConfig] = (),
    ) -> None:
        # The checks with headers of their own: their values are removed too.
        self.probes = [p for p in probes if p.headers or p.headers_file]
        self.files = files
        self.clock = clock
        self.all_keys = all_keys
        self.emails = emails
        self._checked = clock()
        self._signature = self._stat()
        self._summaries: dict[Path, str] = {}
        self._redactor = self._build(warn=not told_at_start)

    @classmethod
    def from_config(cls, config: Config, *, told_at_start: bool = False) -> RedactorCache:
        """`told_at_start`: somebody else says which files cannot be used now."""
        return cls(
            config.redact.files,
            all_keys=config.redact.values_from_all_keys,
            emails=config.redacts_emails(),
            told_at_start=told_at_start,
            probes=config.probes,
        )

    def __call__(self) -> Redactor:
        now = self.clock()
        if now - self._checked >= RECHECK_S:
            self._checked = now
            signature = self._stat()
            if signature != self._signature:
                # Taken before reading: a write during the read is seen by the next check.
                self._signature = signature
                self._redactor = self._build()
        return self._redactor

    def _build(self, *, warn: bool = True) -> Redactor:
        """Says at the start, and again only when it changes, what each file does."""
        values: list[tuple[str, str]] = []
        for path in self.files:
            found = read_redact_file(path, self.all_keys)
            values += found.pairs
            summary = found.problem or found.summary()
            if self._summaries.get(path) != summary:
                self._summaries[path] = summary
                if found.problem and warn:
                    log.warning("redact: %s %s", path, summary)
                elif not found.problem:
                    log.info("redact: %s: %s", path.name, summary)
        return Redactor([*values, *header_values(self.probes)], emails=self.emails)

    def _stat(self) -> list[tuple[int, int, int, int] | None]:
        out: list[tuple[int, int, int, int] | None] = []
        for path in [*self.files, *(p.headers_file for p in self.probes if p.headers_file)]:
            try:
                st = path.stat()
            except OSError:
                out.append(None)
            else:  # ino and ctime: replaced files and changed permissions count too
                out.append((st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino))
        return out


def _url_sub(match: re.Match[str]) -> str:
    if not match.group("at"):
        return match.group(0)
    return match.group("pre") + _mark("url-password") + "@"


def _may_hold_token(text: str) -> bool:
    """Looking for plain text first is much faster than trying the pattern at every word.
    Every alternative of `_KNOWN_TOKENS` holds one of these."""
    return (
        "_" in text
        or ("-" in text and ("sk-" in text or "gl" in text or "xox" in text or "tskey" in text))
        or "AKIA" in text
        or "AIza" in text
        or "SG." in text
        or ":A" in text
        or "GR1348941" in text
    )


def _known_tokens(text: str) -> str:
    spans = []
    if _may_hold_token(text):
        spans = [m.span() for m in _KNOWN_TOKENS.finditer(text)]
    if "eyJ" in text:
        # Searched on their own and merged: one kind of token can lie inside another.
        spans += [m.span() for m in _JWT.finditer(text) if m.group("rest")]
    return _replace(text, [(start, end, "token") for start, end in sorted(spans)])


def _replace(text: str, spans: list[tuple[int, int, str]]) -> str:
    """The sorted spans marked; spans that overlap become one mark."""
    if not spans:
        return text
    out: list[str] = []
    done = 0
    for start, end, name in spans:
        if start >= done:
            out += [text[done:start], _mark(name)]
        done = max(done, end)
    return "".join(out) + text[done:]


def _content(value: re.Match[str]) -> tuple[int, int]:
    """Where the value itself is: without its quotes."""
    raw = value.group(0)
    start, end = value.span()
    if raw.startswith('\\"'):
        start += 2
        if len(raw) > 2 and raw.endswith('\\"'):
            end -= 2
    elif raw[:1] in ("'", '"'):
        start += 1
        if len(raw) > 1 and raw[-1] == raw[0]:
            end -= 1
    return start, end


def _value_span(text: str, at: int) -> tuple[int, int] | None:
    """The value at `at`, unless there is none or it is marked already."""
    value = _VALUE.match(text, at)
    if value is None:
        return None
    start, end = _content(value)
    if start >= end or text.startswith(MARK, start):
        return None
    # In 'msg="bad password:" user=bob' the quote closes the sentence, it opens no value.
    if start > at and text[start].isspace() and at and text[at - 1] in ":=":
        return None
    return start, end


def _assignments(text: str) -> str:
    spans: list[tuple[int, int, str]] = []
    done = 0
    for match in _ASSIGN.finditer(text):
        if match.group("sep") is None or match.start() < done:
            continue
        span = _assigned(text, match)
        if span is not None:
            spans.append((*span, "secret"))
            done = span[1]
    return _replace(text, spans)


def _assigned(text: str, match: re.Match[str]) -> tuple[int, int] | None:
    """The secret value behind this `name=` or `name:`, if it is one."""
    sep = match.group("sep")
    # The whole name, back from the key word. Only once per name: the match took its rest.
    begin = match.start()
    while begin and (text[begin - 1].isalnum() or text[begin - 1] in "_.-"):
        begin -= 1
    name = text[begin : match.start("sep")]
    strong = _SECRET_KEY.search(name) is not None
    word = None if strong else _weak_word(name)
    line_only = False
    if not strong:
        if word is None or "\n" in sep:
            return None
        # "auth: Error: ..." is a sentence. "=", a quoted key or a compound name is not; a
        # plain "name: value" must be all there is on its line.
        compound = "_" in name or re.search(r"[a-z][A-Z]", name) is not None
        if "=" not in sep and sep.lstrip("\\")[0] not in "\"'" and not compound:
            before = text[text.rfind("\n", 0, begin) + 1 : begin]
            if before.strip() not in ("", "-", "export"):
                return None
            line_only = True
    span = _value_span(text, match.end())
    if span is None:
        return None
    value = _VALUE.match(text, match.end())
    assert value is not None
    if line_only and _LINE_REST.match(text, value.end()) is None:
        return None
    content = text[span[0] : span[1]]
    if word is not None:
        return span if _weak_value(word, content) else None
    bare = content.rstrip(".,;:)]}")
    if _NUMBER.fullmatch(bare):
        return None if _count(name, bare) else span
    if not any(c.isalnum() for c in content) and len(content) < 4:
        return None
    if content.strip(_STATE_EDGES).lower() in _STATES or _path_stays(name, bare):
        return None
    return None if len(content) < 4 and content.lower() in _SHORT_WORDS else span


def _hidden_field(value: str, name: str, secret: bool, weak: str | None) -> bool:
    """Is this string of structured data replaced whole, going by its key?"""
    if not value:
        return False
    if secret:
        if _NUMBER.fullmatch(value) and _count(name, value):
            return False
        if value.strip(_STATE_EDGES).lower() in _STATES or _path_stays(name, value):
            return False
        return len(value) >= 4 or value.lower() not in _SHORT_WORDS
    if weak is None:
        return False
    # A cookie header is one whatever its length.
    return (weak == "cookie" and "=" in value) or _weak_value(weak, value)


def _cookies(text: str) -> str:
    """A `Cookie:` or `Set-Cookie:` header to the end of its line, or of its quotes."""
    spans: list[tuple[int, int, str]] = []
    done = 0
    for match in _COOKIE.finditer(text):
        start = match.end()
        if start < done:
            continue
        end = text.find("\n", start)
        end = len(text) if end < 0 else end
        quote = text[match.start() - 1] if match.start() else ""
        if quote in ("'", '"') and (close := text.find(quote, start, end)) >= 0:
            end = close
        done = end
        if "=" in text[start:end] and not text.startswith(MARK, start):
            spans.append((start, end, "cookie"))
    return _replace(text, spans)


def _options(text: str, low: str) -> str:
    """Passwords given to a program as an option."""
    spans: list[tuple[int, int, str]] = []

    def take(at: int) -> None:
        if span := _value_span(text, at):
            spans.append((*span, "secret"))

    if "--" in text:
        for m in _OPTION.finditer(text):
            name = m.group("name").lower()
            if not _OPTION_NAME.search(name) or name.startswith(_OPTION_NOT):
                continue
            if span := _value_span(text, m.end()):
                value = text[span[0] : span[1]]
                word = value.strip(_STATE_EDGES).lower()
                if word in _SHORT_WORDS or word in _STATES:
                    continue
                if not (value.isdigit() and _count(name, value)):
                    spans.append((*span, "secret"))
    if "sshpass" in low:
        for m in _SSHPASS.finditer(text):
            take(m.end())
    if "requirepass" in low or "masterauth" in low:
        for m in _REQUIREPASS.finditer(text):
            value_match = _VALUE.match(text, m.end())
            if value_match and _LINE_REST.match(text, value_match.end()):
                take(m.end())
    if "identified" in low:
        for m in _SQL.finditer(text):
            if value_match := _SQL_VALUE.match(text, m.end()):
                start, end = _content(value_match)
                if start < end and not text.startswith(MARK, start):
                    spans.append((start, end, "secret"))
    for hint, program, option in _PROGRAMS:
        if hint not in low:
            continue
        done = 0
        for command in program.finditer(text):
            if command.start() < done:
                continue  # the rest of this line is looked at already
            done = text.find("\n", command.end())
            done = len(text) if done < 0 else done
            for m in option.finditer(text, command.end(), done):
                quote = m.groupdict().get("quote")
                if not quote:
                    take(m.end())
                    continue
                close = text.find(quote, m.end(), done)
                close = done if close < 0 else close
                if close > m.end() and not text.startswith(MARK, m.end()):
                    spans.append((m.end(), close, "secret"))
    return _replace(text, sorted(spans))


def _email_sub(match: re.Match[str]) -> str:
    domain = match.group("domain").lower()
    if (
        match.group("local") == "git"  # git@github.com:org/repo.git names no person
        or domain.endswith(_UNIT_ENDINGS)
        or _NOT_A_DOMAIN.match(domain)
    ):
        return match.group(0)
    return _mark("email") + "@"
