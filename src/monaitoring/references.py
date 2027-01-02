"""What the config names outside itself: files, folders, programs and optional packages.

A config can be well written and still not able to send a single message. `check_references`
finds that: `check-config` prints it, `run` logs it once and Settings shows it until it is
fixed. It only looks: it writes nothing, sends nothing and asks no server.

A problem's `text` never holds a value of the config or the name of a person, so the dashboard
can show it and `doctor` can print it for a bug report. The path is kept apart, for the
terminal and the log. The content of a file is never printed.

`References` also says when the config file is not the one that was read at the start.
"""

from __future__ import annotations

import asyncio
import codecs
import difflib
import grp
import importlib.util
import ipaddress
import logging
import os
import pwd
import shutil
import stat
import threading
import time
from collections.abc import Collection
from concurrent.futures import Future
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import HttpUrl, TypeAdapter, ValidationError

from .config import (
    PING_TOKEN,
    SHORT_TOPIC,
    Config,
    ConfigError,
    NotifierConfig,
    ProbeConfig,
    ProviderConfig,
    chosen_by_environment,
    dashboard_url,
    headers_text,
    is_loopback,
    is_placeholder,
    short_topic,
)
from .config_errors import Document, _user, read_text
from .config_errors import checksum as checksum_of
from .crashrules import RULE_NAMES
from .detectors import netcheck
from .files import MAX_SECRET_BYTES, MAX_SITE_NOTES_BYTES
from .jobfiles import root
from .models import Severity
from .mounts import AUTO
from .providers import SEED_MAX_BYTES, SYSTEMD_CREDENTIALS
from .redact import MAX_FILE_BYTES
from .webhook_auth import (
    MAKE_KEY,
    MIN_KEY_BYTES,
    parse_headers,
    signing_key,
    usable_value,
)

log = logging.getLogger(__name__)

Level = Literal["error", "warning", "hint"]
_ORDER = {"error": 0, "warning": 1, "hint": 2}
SERVICE_USER = "monaitoring"  # data/systemd/, the NixOS module, the image
SERVICE_GROUPS = ("systemd-journal",)  # `SupplementaryGroups=` of the unit
AGAIN_S = 10.0  # Settings looks at the files again after this long
WAIT_S = 1.0  # and waits this long for the answer; a hung disk must not hang the page
_HEAD = MAX_SECRET_BYTES  # of a file is read, to see that it is text
NO_TOPIC = (
    "the ntfy address has no topic; put the name of your topic at its end "
    "(`monaitoring gen-token --topic` makes a safe one)."
)

# "Changed after the start" (`References`): `key` is CONFIG_FILE, and `doctor` knows the texts.
CONFIG_FILE = "the config file"
CHANGED = (
    "this file was changed after the start, so the change is not used yet; restart monaitoring."
)
GONE = (
    "this file cannot be read any more, so the next start will fail; check that it is there and "
    "that monaitoring may read it."
)
BAD_TOKEN = (
    "this is not a token that can be sent: it is empty or has characters other than plain "
    "ASCII; put the token of your receiver there."
)
BAD_LINES_SHOWN = 5  # of a `headers_file`; the rest shows up when these are right
MAX_CONFIG_BYTES = 16 * 1024 * 1024  # a larger one has certainly changed

# Which keys of a `notify` entry each type uses, besides those of every type. A key that is
# written and not listed is warned about, so that nobody thinks it does something.
_EVERY_TYPE = {"type", "name", "min_severity", "base_url", "timeout_s"}
_BUTTONS = {"action_links"}  # the channels of message_links.TYPES
_TOKEN = {"token", "token_file"}
_ADDRESS = {"url", "url_file"}
_ON_CALL = {*_ADDRESS, "source"}
NOTIFIER_KEYS: dict[str, set[str]] = {
    kind: _EVERY_TYPE | keys
    for kind, keys in {
        "ntfy": {*_ADDRESS, *_TOKEN, *_BUTTONS},
        "gotify": {*_ADDRESS, *_TOKEN, *_BUTTONS},
        "webhook": {*_ADDRESS, *_TOKEN, "secret_file", "headers_file"},
        "apprise": {*_BUTTONS, "urls"},
        "pagerduty": {*_ON_CALL, *_TOKEN},
        "incidentio": {*_ON_CALL, *_TOKEN},
        "jsm": {*_ON_CALL, *_TOKEN},
        "splunk_oncall": _ON_CALL,
        "slack": {*_ADDRESS, *_BUTTONS, "source"},
        "discord": {*_ADDRESS, *_BUTTONS, "source"},
        "teams": {*_ADDRESS, *_BUTTONS, "source"},
        "telegram": {*_ADDRESS, *_TOKEN, *_BUTTONS, "chat_id", "thread_id"},
        "pushover": {*_TOKEN, *_BUTTONS, "user_key", "user_key_file", "device"},
        "matrix": {*_ADDRESS, *_TOKEN, *_BUTTONS, "room_id"},
        "email": {
            *_BUTTONS,
            "source",
            "smtp_host",
            "smtp_port",
            "smtp_security",
            "username",
            "password",
            "password_file",
            "from_address",
            "to",
        },
    }.items()
}


@dataclass(frozen=True)
class Problem:
    level: Level
    key: str  # `notify[0].url_file`
    text: str  # what is wrong and what to do; never a value from the config
    path: str = ""  # the file, folder or program; for the terminal and the log only
    line: int | None = None  # in the config file
    loc: tuple[str | int, ...] = ()
    covered: bool = False  # Settings says it in "What is watched" (coverage.py)

    def shown(self, config_file: Path | None) -> str:
        """For the terminal and the log: with the place in the file and the path."""
        if self.level == "hint":
            return self.text
        where = [str(config_file)] if config_file else []
        if self.line is not None:
            where.append(f"line {self.line}")
        where.append(self.key)
        what = f"{self.path}: {self.text}" if self.path else self.text
        return f"{', '.join(where)}: {what}"


# -- looking at files -----------------------------------------------------------------------

State = Literal["ok", "missing", "folder", "special", "denied", "failed"]


@dataclass
class _Found:
    state: State
    size: int = 0
    head: bytes = b""
    why: str = ""


def _folder_answers(path: Path, seconds: float = 5.0) -> bool | None:
    """Whether `path` is a folder, or None when the disk does not answer in `seconds`. The
    look runs in a thread of its own: a dead network disk must not hold check-config up."""
    answer: list[bool] = []
    thread = threading.Thread(target=lambda: answer.append(path.is_dir()), daemon=True)
    thread.start()
    thread.join(seconds)
    return answer[0] if answer else None


def _look(path: Path, *, read: bool = True) -> _Found:
    """What is at `path`. Only a regular file is opened: a pipe would wait for ever."""
    try:
        info = os.stat(path)
        if stat.S_ISDIR(info.st_mode):
            return _Found("folder")
        if not stat.S_ISREG(info.st_mode):
            return _Found("special")
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            head = os.read(fd, _HEAD) if read else b""
        finally:
            os.close(fd)
    except (FileNotFoundError, NotADirectoryError):
        return _Found("missing")
    except PermissionError:
        return _Found("denied")
    except (OSError, ValueError) as exc:  # ValueError: a NUL character in the path
        return _Found("failed", why=getattr(exc, "strerror", None) or type(exc).__name__)
    return _Found("ok", info.st_size, head)


def _is_text(head: bytes) -> bool:
    try:  # not final: the cut may be in the middle of a character
        codecs.getincrementaldecoder("utf-8")().decode(head, final=False)
    except UnicodeError:
        return False
    return b"\0" not in head


def _creatable(folder: Path) -> Literal["yes", "denied", "blocked"]:
    """Whether a folder that is not there can be made."""
    for above in folder.absolute().parents:
        try:
            mode = os.stat(above).st_mode
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return "denied"
        if not stat.S_ISDIR(mode):
            return "blocked"
        return "yes" if os.access(above, os.W_OK | os.X_OK) else "denied"
    return "blocked"


def _installed(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except ValueError:  # already imported in an odd way: it is there
        return True


def _address(text: str) -> bool:
    """A full address, as the notifiers need it."""
    if not text.startswith(("https://", "http://")) or any(c.isspace() for c in text):
        return False
    try:
        TypeAdapter(HttpUrl).validate_python(text)
        # pydantic reads `https:///x` as the host `x`; the notifiers do not.
        return bool(urlsplit(text).hostname)
    except (ValueError, ValidationError):
        return False


class _Check:
    def __init__(self, config: Config, service: bool) -> None:
        self.config = config
        self.service = service  # run by the service itself, with its PATH
        self.found: list[Problem] = []

    def add(
        self,
        level: Level,
        loc: tuple[str | int, ...],
        text: str,
        path: object = "",
        covered: bool = False,
    ) -> None:
        key = ""
        for part in loc:
            key += f"[{part}]" if isinstance(part, int) else f".{part}" if key else part
        self.found.append(Problem(level, key, text, str(path), loc=loc, covered=covered))

    # -- the kinds of things ----------------------------------------------------------------

    def _relative(self, loc: tuple[str | int, ...], path: Path) -> None:
        if not path.is_absolute():
            self.add(
                "warning",
                loc,
                "this is a relative path, so it depends on the folder monaitoring is started "
                "in; write the full path.",
                path,
            )

    def _denied(self, loc: tuple[str | int, ...], path: object, what: str = "read") -> None:
        # No name of a person: this text goes into bug reports.
        user = _user()
        who = f"the user {user}" if user in (SERVICE_USER, "root") else "the user of this check"
        self.add(
            "warning",
            loc,
            f"{who} may not {what} it; if monaitoring runs as this user, change the owner or "
            "the rights of it and of the folders above it.",
            path,
        )

    def file(
        self, loc: tuple[str | int, ...], path: Path, *, empty: Level | None = "error"
    ) -> _Found | None:
        """A file that must be there, hold text and be readable. None when it is not so."""
        self._relative(loc, path)
        found = _look(path)
        if found.state == "missing":
            if str(path).startswith(SYSTEMD_CREDENTIALS) and not os.environ.get(
                "CREDENTIALS_DIRECTORY"
            ):
                self.add(
                    "warning",
                    loc,
                    "systemd hands this file only to the running service, so it cannot be "
                    "checked here; look at Settings in the dashboard.",
                    path,
                )
            else:
                self.add(
                    "error", loc, "this file does not exist; create it or correct the path.", path
                )
        elif found.state in ("folder", "special"):
            what = "a folder" if found.state == "folder" else "a pipe or a device"
            self.add("error", loc, f"this is {what}, not a file; write the path of a file.", path)
        elif found.state == "denied":
            self._denied(loc, path)
        elif found.state == "failed":
            self.add("error", loc, f"cannot read it ({found.why}); check the path.", path)
        elif not found.head and empty is not None:
            self.add(empty, loc, "this file is empty; write its content into it.", path)
        else:
            return found
        return None

    def text_file(self, loc: tuple[str | int, ...], path: Path) -> str | None:
        """The content of a small text file, stripped. It is never shown."""
        found = self.file(loc, path)
        if found is None:
            return None
        if found.size > MAX_SECRET_BYTES:  # read_secret_file refuses it
            self.add(
                "error",
                loc,
                f"this is larger than {MAX_SECRET_BYTES // 1024} KiB, so it cannot be read; "
                "correct the path.",
                path,
            )
            return None
        if not _is_text(found.head):
            self.add("error", loc, "this is not a text file; check the path.", path)
            return None
        value = found.head.decode(errors="replace").strip()
        if not value:
            self.add("error", loc, "this file is empty; write its content into it.", path)
            return None
        return value

    def folder(self, loc: tuple[str | int, ...], path: Path, missing: Level = "error") -> bool:
        self._relative(loc, path)
        found = _look(path, read=False)
        if found.state == "folder":
            if os.access(path, os.R_OK | os.X_OK):
                return True
            self._denied(loc, path)
        elif found.state == "missing":
            self.add(
                missing, loc, "this folder does not exist; create it or correct the path.", path
            )
        elif found.state == "denied":
            self._denied(loc, path)
        elif found.state == "failed":
            self.add("error", loc, f"cannot open it ({found.why}); check the path.", path)
        else:
            self.add("error", loc, "this is not a folder; write the path of a folder.", path)
        return False

    def own_folder(self, loc: tuple[str | int, ...], path: Path) -> None:
        """A folder monaitoring writes into and creates when it is not there."""
        found = _look(path, read=False)
        if found.state == "folder":
            if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
                self._denied(loc, path, "read and write")
        elif found.state == "missing" and not os.path.islink(path):
            can = _creatable(path)
            if can == "denied":
                self._denied(loc, path, "create")
            elif can == "blocked":
                self.add(
                    "error",
                    loc,
                    "this folder cannot be created, because a file is in the way; correct the "
                    "path.",
                    path,
                )
        elif found.state == "denied":
            self._denied(loc, path)
        else:
            self.add("error", loc, "this is not a folder; write the path of a folder.", path)

    # -- the sections -----------------------------------------------------------------------

    def server(self) -> None:
        server = self.config.server
        folder = server.state_dir
        chosen = "state_dir" in server.model_fields_set or bool(chosen_by_environment())
        # The default folder is made by systemd for the service: while it is not there
        # nothing is wrong, and others than the service say nothing about it.
        if chosen or (_user() == SERVICE_USER and os.path.exists(folder)):
            loc = ("server", "state_dir")
            self._relative(loc, folder)
            self.own_folder(loc, folder)
            database = folder / "monaitoring.db"
            if os.path.exists(database) and not os.access(database, os.R_OK | os.W_OK):
                self._denied(loc, database, "read and write")
        if server.themes_dir is not None:
            self.folder(("server", "themes_dir"), server.themes_dir)

    def own_checks(self) -> None:
        """A folder that is not there yet is normal: result files may come later."""
        folder = self.config.checks.dir
        if folder is not None:
            self.folder(("checks", "dir"), folder, missing="hint")

    def own_commands(self) -> None:
        """Programs in the config do nothing while `allow_commands` is off: say so here, where
        `check-config` and the terminal read it."""
        checks = self.config.checks
        if checks.commands and not checks.allow_commands:
            self.add(
                "warning",
                ("checks", "allow_commands"),
                "the checks.commands programs do not run: set checks.allow_commands: true to let "
                "monaitoring start them. Only this file can do it.",
            )

    def auth(self) -> None:
        auth = self.config.auth
        for field in type(auth).model_fields:
            if not field.endswith("_file"):
                continue
            path: Path | None = getattr(auth, field)
            unused = field.startswith("proxy_") and not auth.identity_header
            if path is None or unused:
                continue
            loc = ("auth", field)
            self._relative(loc, path)
            found = _look(path)
            if found.state == "missing":  # monaitoring writes it at its start
                self.own_folder(loc, path.parent)
            elif found.state in ("folder", "special"):
                self.add("error", loc, "this is not a file; write the path of a file.", path)
            elif found.state == "denied":
                self._denied(loc, path)
            elif found.state == "failed":
                self.add("error", loc, f"cannot read it ({found.why}); check the path.", path)
            elif not _is_text(found.head):
                self.add("error", loc, "this is not a text file; check the path.", path)

    def jobs(self) -> None:
        for i, job in enumerate(self.config.jobs):
            if job.files is not None:
                folder = Path(root(job.files))
                answer = _folder_answers(folder)
                if answer is None:
                    self.add(
                        "warning",
                        ("jobs", i, "files"),
                        "this folder did not answer in 5 s; check that its disk is on.",
                        folder,
                    )
                elif not answer:
                    self.add(
                        "warning",
                        ("jobs", i, "files"),
                        "this folder does not exist (yet); check the path and that its disk "
                        "is mounted.",
                        folder,
                    )
            if job.token_file is None:
                continue
            loc = ("jobs", i, "token_file")
            value = self.text_file(loc, job.token_file)
            if value is not None and not PING_TOKEN.match(value):
                self.add(
                    "error",
                    loc,
                    "this file does not hold a token; make one with `monaitoring gen-token`.",
                )

    def channels(self) -> dict[int, NotifierConfig]:
        """The entries of `notify` by their place in the file. One that became several
        channels (apprise with several `urls`) is there once."""
        found: dict[int, NotifierConfig] = {}
        for entry in self.config.notify:
            found.setdefault(entry.position, entry)
        return found

    def notifiers(self) -> None:
        for i, entry in self.channels().items():
            self.notifier(i, entry)
        apprise = [i for i, n in self.channels().items() if n.type == "apprise"]
        if apprise and not _installed("apprise"):
            self.add(
                "error",
                ("notify", apprise[0], "type"),
                "the package apprise is not installed; install monaitoring[apprise].",
            )

    def notifier(self, i: int, entry: NotifierConfig) -> None:
        for field in type(entry).model_fields:
            if not field.endswith("_file") or field not in NOTIFIER_KEYS[entry.type]:
                continue
            loc = ("notify", i, field)
            path: Path | None = getattr(entry, field)
            if path is None:
                continue
            if field == "headers_file":
                self.headers_file(loc, path, entry)
                continue
            value = self.text_file(loc, path)
            if value is not None and field == "url_file":
                if self.address(loc, path, value, ntfy=entry.type == "ntfy"):
                    self.weak_address(loc, path, value, entry.type)
            if value is not None and entry.type == "webhook":
                if field == "secret_file" and signing_key(value) is None:
                    self.add(
                        "error",
                        loc,
                        "this file does not hold a signing key (base64 of at least "
                        f"{MIN_KEY_BYTES} bytes); make one with `{MAKE_KEY}`.",
                        path,
                    )
                elif field == "token_file" and not usable_value(value):
                    self.add("error", loc, BAD_TOKEN, path)
        inline = entry.token if entry.token_file is None else None
        if entry.type == "webhook" and inline is not None and not usable_value(inline):
            self.add("error", ("notify", i, "token"), BAD_TOKEN)

    def headers_file(
        self,
        loc: tuple[str | int, ...],
        path: Path,
        entry: NotifierConfig | ProbeConfig,
    ) -> None:
        if self.file(loc, path) is None:
            return
        probe = isinstance(entry, ProbeConfig)
        then = "The page is not asked" if probe else "Nothing is sent"
        text = headers_text(path)
        if text is None:
            self.add(
                "error",
                loc,
                f"this must be a text file of at most {MAX_SECRET_BYTES // 1024} KiB; correct "
                "the path.",
                path,
            )
            return
        if not text.strip():  # the channel takes this for a file that is being written
            self.add("error", loc, "this file is empty; write its content into it.", path)
            return
        with_token = isinstance(entry, NotifierConfig) and (
            entry.token is not None or entry.token_file is not None
        )
        found, bad = parse_headers(text, with_token=with_token, probe=probe)
        if probe and not found and not bad:
            self.add("error", loc, "this file has no `Name: value` line; write one into it.", path)
        for number, why in bad[:BAD_LINES_SHOWN]:
            self.add(
                "error",
                loc,
                f"line {number} of this file cannot be used: {why}. {then} until it is corrected.",
                path,
            )

    def weak_address(
        self, loc: tuple[str | int, ...], path: Path, value: str, channel: str
    ) -> None:
        """What config.py says about an inline `url`, for the address in a file."""
        if is_placeholder(value):
            self.add(
                "warning",
                loc,
                "this file still holds the address from an example; put your own into it.",
                path,
            )
        elif short_topic(channel, value):
            self.add("warning", loc, f"{SHORT_TOPIC}.", path)

    def unused_keys(self) -> None:
        """A key that is written and that the type does not use (`NOTIFIER_KEYS`)."""
        for i, entry in self.channels().items():
            used = NOTIFIER_KEYS[entry.type]
            for field in type(entry).model_fields:
                if field in entry.model_fields_set and field not in used:
                    self.add(
                        "warning",
                        ("notify", i, field),
                        f"a `{entry.type}` channel does not use this; remove the line.",
                    )

    def topics(self) -> None:
        """An ntfy address without a topic, written in the config itself. An error here and
        not at load: a config that started before must still start."""
        for i, entry in self.channels().items():
            if entry.type == "ntfy" and entry.url_file is None and entry.url is not None:
                if not (entry.url.path or "").strip("/"):
                    self.add("error", ("notify", i, "url"), NO_TOPIC)

    def address(
        self, loc: tuple[str | int, ...], path: Path, value: str, *, ntfy: bool = False
    ) -> bool:
        """Whether the channel can send to it."""
        if not _address(value):
            self.add(
                "error",
                loc,
                "this file must hold one full address that starts with https:// or http://, "
                "and nothing else; correct it.",
                path,
            )
        elif ntfy and not urlsplit(value).path.strip("/"):
            self.add("error", loc, NO_TOPIC, path)
        else:
            return True
        return False

    def heartbeat(self) -> None:
        heartbeat = self.config.heartbeat
        for field in type(heartbeat).model_fields:
            if field.endswith("_file") and (path := getattr(heartbeat, field)) is not None:
                loc = ("heartbeat", field)
                if (value := self.text_file(loc, path)) is not None:
                    self.address(loc, path, value)

    def models(self) -> None:
        tiers = (("default", self.config.models.default),)
        for tier, model in (*tiers, ("escalation", self.config.models.escalation)):
            if model is None:
                continue
            self.provider(("models", tier), model)
            for i, fallback in enumerate(model.fallbacks):
                self.provider(("models", tier, "fallbacks", i), fallback)

    def provider(self, at: tuple[str | int, ...], cfg: ProviderConfig) -> None:
        for field in type(cfg).model_fields:
            # The seed has its own rules; see `seed()`.
            if field.endswith("_file") and not field.endswith("seed_file"):
                if (path := getattr(cfg, field)) is not None:
                    self.text_file((*at, field), path)
        if cfg.provider == "anthropic" and not _installed("anthropic"):
            self.add(
                "error",
                (*at, "provider"),
                "the package anthropic is not installed; install monaitoring[anthropic].",
            )
        if cfg.provider != "anthropic" and cfg.effort is not None:
            self.add(
                "warning",
                (*at, "effort"),
                "`effort` does nothing with this provider, only with `anthropic`; remove the line.",
            )
        if cfg.provider != "claude-code":
            return
        self.command(at, cfg.command or "claude")
        seeded = cfg.credentials_seed_file is not None
        if cfg.credentials_seed_file is not None:
            self.seed((*at, "credentials_seed_file"), cfg.credentials_seed_file)
        if cfg.config_dir is not None:
            self.config_dir((*at, "config_dir"), cfg.config_dir, seeded)

    def command(self, at: tuple[str | int, ...], command: str) -> None:
        loc = (*at, "command")
        if shutil.which(command) is not None:
            return
        if os.sep in command:
            if _look(Path(command), read=False).state == "denied":
                self._denied(loc, command, "run")
            else:
                self.add(
                    "error",
                    loc,
                    "there is no program here that can be run; install the `claude` CLI or "
                    "correct the path.",
                    command,
                )
        else:
            # The service can have another PATH than the shell of this check.
            self.add(
                "error" if self.service else "warning",
                loc,
                "the `claude` CLI is not on the PATH here; install it where monaitoring runs, "
                "or write its full path into `command`.",
                command,
            )

    def seed(self, loc: tuple[str | int, ...], path: Path) -> None:
        if os.path.islink(path) and not str(path).startswith(SYSTEMD_CREDENTIALS):
            self.add("error", loc, "this is a link, which is refused; write the real file.", path)
            return
        found = self.file(loc, path)
        if found is not None and found.size > SEED_MAX_BYTES:
            self.add(
                "error",
                loc,
                f"this is larger than {SEED_MAX_BYTES // 1024} KiB, so it is not a login; "
                "correct the path.",
                path,
            )

    def config_dir(self, loc: tuple[str | int, ...], path: Path, seeded: bool) -> None:
        found = _look(path, read=False)
        login = "run `claude auth login` with CLAUDE_CONFIG_DIR set to this folder."
        if found.state == "missing":
            if not seeded:
                self.add("error", loc, f"this folder does not exist; create it and {login}", path)
            elif os.path.isdir(path.parent):
                self.own_folder(loc, path)
            return
        if found.state == "denied":
            self._denied(loc, path)
        elif found.state != "folder":
            self.add("error", loc, "this is not a folder; write the path of a folder.", path)
        elif not os.access(path, os.R_OK | os.W_OK | os.X_OK):
            self._denied(loc, path, "read and write")
        elif not seeded:
            credentials = path / ".credentials.json"
            if os.path.islink(credentials):
                self.add(
                    "error", loc, f"the login in it is a link, which is refused; {login}", path
                )
            elif not os.path.isfile(credentials):
                self.add("error", loc, f"there is no login in it; {login}", path)

    def redact(self) -> None:
        nixos = self.config.nixos
        for i, path in enumerate(self.config.redact.files):
            loc: tuple[str | int, ...] = ("redact", "files", i)
            # config.py adds the repository's file to this list.
            if path == nixos.token_file:
                if nixos.enabled:
                    continue  # looked at there
                loc = ("nixos", "token_file")
            before = len(self.found)
            found = self.file(loc, path, empty=None)
            if found is None:
                # A warning, not an error: the rest works, this file just hides nothing.
                self.found[before:] = [replace(p, level="warning") for p in self.found[before:]]
                continue
            if found.size > MAX_FILE_BYTES:
                self.add(
                    "warning",
                    loc,
                    f"this is larger than {MAX_FILE_BYTES // 1024} KiB, so it is skipped; "
                    "list smaller files.",
                    path,
                )
            elif not found.head:
                self.add("warning", loc, "this file is empty, so it removes nothing.", path)

    def other(self) -> None:
        config = self.config
        if config.site_notes is not None:
            found = self.file(("site_notes",), config.site_notes)
            if found is not None and not _is_text(found.head):
                self.add(
                    "error",
                    ("site_notes",),
                    "this is not a text file in UTF-8; save it as text.",
                    config.site_notes,
                )
            elif found is not None and found.size > MAX_SITE_NOTES_BYTES:
                self.add(
                    "warning",
                    ("site_notes",),
                    f"this is larger than {MAX_SITE_NOTES_BYTES // 1024} KiB; the model reads "
                    "only the start, so shorten it.",
                    config.site_notes,
                )
        if config.metrics.enabled:
            for field in type(config.metrics).model_fields:
                if field.endswith("_file") and (path := getattr(config.metrics, field)):
                    self.text_file(("metrics", field), path)
        nixos = config.nixos
        if nixos.enabled:
            for field in type(nixos).model_fields:
                if field.endswith("_file") and (path := getattr(nixos, field)) is not None:
                    self.text_file(("nixos", field), path)
            repo = urlsplit(nixos.repo or "")
            if repo.scheme == "file":
                self.folder(("nixos", "repo"), Path(unquote(repo.path)))
        resources = config.detectors.resources
        if resources.enabled and not isinstance(resources.disks, str):
            for i, disk in enumerate(resources.disks):
                if disk != AUTO:
                    self.folder(("detectors", "resources", "disks", i), Path(disk), "warning")
        self.sockets()

    def sockets(self) -> None:
        containers = self.config.detectors.containers
        used = containers.enabled or self.config.images.enabled
        # The default list names sockets that most hosts do not have.
        if not used or "sockets" not in containers.model_fields_set or not containers.sockets:
            return
        for entry in containers.sockets:
            if entry.startswith(("http://", "https://")) or os.path.exists(entry):
                return
        self.add(
            "warning",
            ("detectors", "containers", "sockets"),
            "none of these sockets is there now; start the container engine, or correct the list.",
            ", ".join(containers.sockets),
        )

    def windows(self) -> None:
        """Values that are each allowed and together make one of them useless."""
        detectors = self.config.detectors
        for name in ("systemd", "containers"):
            cfg = getattr(detectors, name)
            if cfg.enabled and cfg.interval_s >= cfg.restart_window_s:
                self.add(
                    "warning",
                    ("detectors", name, "restart_window_s"),
                    "this is not longer than `interval_s`, so restarts cannot be counted and "
                    "crash loops are missed; make it longer, or `interval_s` shorter.",
                )
        journal = detectors.journal
        if journal.enabled and journal.window_s < journal.interval_s:
            self.add(
                "warning",
                ("detectors", "journal", "window_s"),
                "this is shorter than `interval_s`, so errors are counted over the time between "
                "two checks instead; make it at least as long as `interval_s`.",
            )
        tls = detectors.tls
        if tls.enabled and tls.interval_s >= tls.warn_days * 86400:
            self.add(
                "warning",
                ("detectors", "tls", "interval_s"),
                "this is not shorter than `warn_days`, so a certificate can run out before it "
                "is looked at; check more often, or raise `warn_days`.",
            )
        pressure = detectors.pressure
        if pressure.enabled and pressure.memory_critical_percent <= pressure.memory_percent:
            self.add(
                "warning",
                ("detectors", "pressure", "memory_critical_percent"),
                "this is not above `memory_percent`, so every memory pressure problem is "
                "critical; set it higher than `memory_percent`.",
            )
        rules = self.config.notify_rules
        if rules.recovery_holddown_s > rules.reopen_window_s:
            self.add(
                "warning",
                ("notify_rules", "recovery_holddown_s"),
                'this is longer than `reopen_window_s`, and "Recovered" never waits longer '
                "than that; make it shorter, or `reopen_window_s` longer.",
            )
        keep = self.config.retention
        if keep.probe_hourly_days is None:
            return
        if keep.probe_days is None:
            # Not for the default: somebody who keeps everything did not ask about this key.
            if "probe_hourly_days" in keep.model_fields_set:
                self.add(
                    "warning",
                    ("retention", "probe_hourly_days"),
                    "`probe_days` is forever, so no new hourly values are made and this only "
                    "deletes the ones made before; write forever here too to keep them.",
                )
        elif keep.probe_hourly_days <= keep.probe_days:
            self.add(
                "warning",
                ("retention", "probe_hourly_days"),
                "this is not longer than `probe_days`, so hourly values are deleted as soon as "
                "they are made; make it longer, or shorten `probe_days`.",
            )

    def _probe_place(
        self, i: int, probe: ProbeConfig, field: str
    ) -> tuple[tuple[str | int, ...], str]:
        """Where a problem of a website is: its line in the file, or its check in the
        dashboard (which has no line), and the words that say which one it is."""
        if probe._from_dashboard:
            return ("dashboard", probe.name, field), f"The check {probe.name} in the dashboard: "
        return ("probes", i, field), ""

    def probes(self) -> None:
        for i, probe in enumerate(self.config.probes):
            if probe.tls == "ignore" and probe.url.scheme == "http":
                loc, who = self._probe_place(i, probe, "tls")
                fix = (
                    "write the address with https://, or change the certificate setting of the "
                    "check."
                    if probe._from_dashboard
                    else "write the https:// address, or remove the line if the page does not "
                    "lead to https."
                )
                self.add(
                    "warning",
                    loc,
                    f"{who}`tls: ignore` is only about certificates, and an http:// address has "
                    f"none; {fix}",
                )

    def checks(self) -> None:
        """What a check needs from this computer."""
        for i, probe in enumerate(self.config.probes):
            if probe.headers_file is not None:
                self.headers_file(("probes", i, "headers_file"), probe.headers_file, probe)
            at = urlsplit(str(probe.url))
            if at.scheme == "tcp" and at.port == 3306 and not is_loopback(at.hostname or ""):
                loc, who = self._probe_place(i, probe, "url")
                self.add(
                    "warning",
                    loc,
                    f"{who}MySQL and MariaDB block a computer after 100 connections without a "
                    "login, and every check is one: then no program on this computer can reach "
                    "the database. Check that computer with ping://, or set `max_connect_errors` "
                    "on it to a very high number.",
                )
        pings = (i for i, p in enumerate(self.config.probes) if p.url.scheme == "ping")
        if (first := next(pings, None)) is not None and not netcheck.ping_allowed():
            loc, who = self._probe_place(first, self.config.probes[first], "url")
            self.add(
                "warning",
                loc,
                f"{who}pings are not allowed for monaitoring on this computer, so `ping://` "
                "checks do nothing and raise no alarm. Set the kernel setting "
                "net.ipv4.ping_group_range to `0 2147483647`, or use tcp://host:port with a "
                "port that the device has.",
            )

    def links(self) -> None:
        """The addresses of the dashboard for the links in messages."""
        server = self.config.server
        loc: tuple[str | int, ...] = ("server", "public_url")
        if server.example_public_url:
            self.add(
                "warning",
                loc,
                "this is still the address from the example, so it counts as not set; write "
                "your own.",
            )
        elif server.public_url and self.config.notify:
            if is_loopback(urlsplit(server.public_url).hostname or ""):
                self.add(
                    "hint",
                    loc,
                    "such a link opens only on this computer; write the address that you "
                    "type on your phone.",
                )
        for i, entry in self.channels().items():
            if entry.base_url:
                try:
                    dashboard_url(entry.base_url)
                except ValueError as exc:
                    self.add(
                        "warning",
                        ("notify", i, "base_url"),
                        f"used as it is written, but check it: {exc}.",
                    )

    def reading(self) -> None:
        """Who can read the dashboard (`auth.read`)."""
        config = self.config
        if config.exposed:
            self.add(
                "warning",
                ("server", "listen"),
                "`server.listen` is not an address of this computer alone, so everybody in your "
                "network can read the dashboard (names, addresses and log lines). Set "
                "`auth.read: login`, or `auth.read: open` if you want that.",
            )
        metrics = config.metrics
        if config.read_mode == "login" and metrics.enabled and metrics.token_file is None:
            self.add(
                "warning",
                ("metrics", "enabled"),
                "`/metrics` needs no login and holds names of your services; set "
                "`metrics.token_file` to close it.",
            )

    def crash_rules(self) -> None:
        for i, word in enumerate(self.config.detectors.crashes.ignore):
            if word in RULE_NAMES:
                continue
            close = difflib.get_close_matches(word.lower(), RULE_NAMES, n=1)
            hint = f'Did you mean "{close[0]}"?' if close else f"Known: {', '.join(RULE_NAMES)}."
            self.add(
                "warning",
                ("detectors", "crashes", "ignore", i),
                f"there is no rule of this name, so nothing is switched off. {hint}",
            )

    def login_networks(self) -> None:
        for i, word in enumerate(self.config.detectors.logins.known):
            try:
                ipaddress.ip_network(word, strict=False)
            except ValueError:
                self.add(
                    "warning",
                    ("detectors", "logins", "known", i),
                    "this is not an address or a network, so it is ignored. Write for example "
                    "192.0.2.0/24.",
                )

    def hints(self) -> None:
        config = self.config
        for i, job in enumerate(config.jobs):
            if job.every is None:
                self.add(
                    "hint",
                    ("jobs", i, "every"),
                    "without `every` only failures of this job are noticed; add it to hear "
                    "when the job does not run.",
                )
        if not config.notify:
            self.add(
                "hint",
                ("notify",),
                "no `notify`: problems are only shown on the dashboard; add a channel to get "
                "messages.",
                covered=True,
            )
        elif all(n.min_severity.rank >= Severity.MAJOR.rank for n in config.notify):
            self.add(
                "hint",
                ("notify",),
                "every channel starts at `major` or above: smaller problems are only shown on "
                "the dashboard; set `min_severity: minor` on a channel to get them too.",
            )
        if config.models.default is None:
            self.add(
                "hint",
                ("models", "default"),
                "no `models.default`: no explanations by AI; add a model to get them.",
                covered=True,
            )
        for tier, model in (
            ("default", config.models.default),
            ("escalation", config.models.escalation),
        ):
            for i, cfg in enumerate(model.chain() if model else []):
                if cfg.provider == "claude-code" and cfg.price_per_million is not None:
                    at: tuple[str | int, ...] = ("models", tier)
                    if i:
                        at = (*at, "fallbacks", i - 1)
                    self.add(
                        "hint",
                        (*at, "price_per_million"),
                        "`price_per_million` is not used for claude-code: a subscription is "
                        "not paid by the token; remove it.",
                    )
        if config.heartbeat.url is None and config.heartbeat.url_file is None:
            self.add(
                "hint",
                ("heartbeat",),
                "no `heartbeat`: nobody notices when this computer is off; add one to be told.",
                covered=True,
            )


def check_references(
    config: Config,
    *,
    files: bool = True,
    service: bool = False,
    document: Document | None = None,
    skip: Collection[str] = (),
) -> list[Problem]:
    """Errors, warnings and hints, in this order. Never raises.

    `files=False` leaves out everything about files, folders, programs and packages.
    `service`: called by the running monaitoring, whose PATH is the one that counts.
    `document` gives the lines in the config file. `skip`: keys not to report."""
    check = _Check(config, service)
    parts = [
        check.hints,
        check.reading,
        check.topics,
        check.unused_keys,
        check.links,
        check.probes,
        check.crash_rules,
        check.login_networks,
        check.windows,
        check.own_commands,
    ]  # these need no file
    if files:
        parts += [
            check.server,
            check.auth,
            check.jobs,
            check.notifiers,
            check.heartbeat,
            check.models,
            check.redact,
            check.other,
            check.own_checks,
            check.checks,
        ]
    for part in parts:
        try:
            part()
        except Exception:  # a bug of ours: said in the log, and the others still look
            log.exception("a check of the config failed")
            check.add(
                "warning",
                (part.__name__,),
                "this part could not be checked because of a bug; please report it.",
            )
    found = [p for p in check.found if p.key not in skip]
    if document is not None:
        found = [replace(p, line=document.line(p.loc)) for p in found]
    return sorted(found, key=lambda p: (_ORDER[p.level], p.line or 0))


class References:
    """The problems of the running monitor's config, looked at again when somebody asks.

    Each look has a thread of its own: a disk that does not answer must not stop the event
    loop, fill the shared threads or hold up the end of the program."""

    def __init__(
        self,
        config: Config,
        config_file: Path | None = None,
        document: Document | None = None,
        skip: Collection[str] = (),
        missing: Path | None = None,
    ) -> None:
        self.missing = missing  # the image started without this config file
        self.changed: list[Problem] = []
        self._comparing: Future[None] | None = None
        self.config = config
        self.config_file = config_file
        self.document = document
        self.skip = skip
        self.problems: list[Problem] = []
        self._running: Future[None] | None = None
        self._looked: float | None = None

    def start(self, *, tell: bool = False) -> None:
        """Look in the background. `tell`: log the errors and warnings when done."""
        running: Future[None] = Future()
        self._running = running
        self._looked = time.monotonic()

        def look() -> None:
            try:
                self.problems = check_references(
                    self.config, service=True, document=self.document, skip=self.skip
                )
                if tell:
                    self._log()
            finally:
                running.set_result(None)

        threading.Thread(target=look, name="check-config", daemon=True).start()

    def _compare(self) -> list[Problem]:
        """Whether the config file is still what was read at the start."""

        def problem(text: str, path: Path) -> list[Problem]:
            return [Problem("warning", CONFIG_FILE, text, str(path))]

        if self.missing is not None:
            return problem(CHANGED, self.missing) if os.path.exists(self.missing) else []
        path, document = self.config_file, self.document
        if path is None or document is None or document.digest is None:
            return []
        if str(path).startswith("/nix/store/"):  # never changes
            return []
        try:
            info = os.stat(path)
            if not stat.S_ISREG(info.st_mode):
                return problem(GONE, path)
            if info.st_size > MAX_CONFIG_BYTES:
                return problem(CHANGED, path)
            text = read_text(path)
        except (OSError, ConfigError):
            return problem(GONE, path)
        return [] if checksum_of(text) == document.digest else problem(CHANGED, path)

    def _start_compare(self) -> None:
        running: Future[None] = Future()
        self._comparing = running

        def look() -> None:
            try:
                self.changed = self._compare()
            finally:
                running.set_result(None)

        threading.Thread(target=look, name="compare-config", daemon=True).start()

    def _log(self) -> None:
        for problem in self.problems:
            if problem.level == "error":
                log.error("config: %s", problem.shown(self.config_file))
            elif problem.level == "warning":
                log.warning("config: %s", problem.shown(self.config_file))

    async def current(self, wait_s: float = WAIT_S) -> list[Problem]:
        """The newest answer: looked for again after AGAIN_S, never twice at once. Whether the
        config file changed is compared each time: that is one small file."""
        if self._comparing is None or self._comparing.done():
            self._start_compare()
        busy = self._running is not None and not self._running.done()
        if not busy and (self._looked is None or time.monotonic() - self._looked >= AGAIN_S):
            self.start()
        end = time.monotonic() + wait_s
        # Asked from the outside, not awaited: a thread that never ends must leave nothing
        # behind that the end of the event loop would trip over.
        while (  # noqa: ASYNC110
            any(f is not None and not f.done() for f in (self._running, self._comparing))
            and time.monotonic() < end
        ):
            await asyncio.sleep(0.01)
        return sorted(self.changed + self.problems, key=lambda p: _ORDER[p.level])


# -- the user whose rights count ------------------------------------------------------------


@dataclass(frozen=True)
class User:
    name: str
    uid: int
    gid: int
    home: str
    more_groups: tuple[int, ...] = ()  # besides those the system gives this user


def user_to_check_as(
    asked: str | None, *, os_mod: Any = os, pwd_mod: Any = pwd, grp_mod: Any = grp
) -> User | None:
    """Whom `check-config` has to become to see the files as monaitoring does: the user
    `asked` for (`--as-user`), else, for root, the service's user. None: stay who we are."""
    me = os_mod.geteuid()
    if asked is None and me != 0:
        return None
    try:
        entry = pwd_mod.getpwnam(asked or SERVICE_USER)
    except KeyError:
        if asked is None:
            return None
        raise ConfigError(
            f"--as-user {asked}: there is no user with this name; write the user that "
            "monaitoring runs as."
        ) from None
    if entry.pw_uid == me:
        return None
    if me != 0:
        raise ConfigError(
            f"--as-user {entry.pw_name}: only root can check as another user; run this with sudo."
        )
    more = []
    if entry.pw_name == SERVICE_USER:
        for name in SERVICE_GROUPS:
            try:
                more.append(grp_mod.getgrnam(name).gr_gid)
            except KeyError:
                pass  # no such group here: the unit would not get it either
    return User(entry.pw_name, entry.pw_uid, entry.pw_gid, entry.pw_dir, tuple(more))


class StillRoot(ConfigError):
    """This root may not become another user (in a container, for example). Nothing changed."""


def become(user: User, *, os_mod: Any = os) -> None:
    """Give up root for good: the groups first, the user last, or the rest is not allowed."""
    error: type[ConfigError] = StillRoot
    try:
        os_mod.initgroups(user.name, user.gid)
        error = ConfigError  # from here on neither root nor that user
        if user.more_groups:
            os_mod.setgroups(sorted({*os_mod.getgroups(), *user.more_groups}))
        os_mod.setgid(user.gid)
        os_mod.setuid(user.uid)
    except OSError as exc:
        raise error(
            f"cannot check as the user {user.name} ({exc.strerror or type(exc).__name__}), so "
            "nothing was checked; run check-config as that user, or with --as-user root."
        ) from None
    if os_mod.getuid() != user.uid or os_mod.geteuid() != user.uid:
        raise ConfigError(f"cannot check as the user {user.name}, so nothing was checked.")
