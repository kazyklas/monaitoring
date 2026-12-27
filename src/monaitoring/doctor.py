"""`monaitoring doctor`: look at an installation and say in plain words what is wrong.

It only looks. It writes nothing, starts nothing but `systemctl show`, and changes nothing in
the running service except with `--send-test`. The running service never imports this module.

Without `--details` the output goes into public bug reports, so it is put together only from
our own words: no name, path, address, log line or value of the config. Texts of the running
service are shown only when it says that it left the names out (`/api/coverage?names=0`).

The admin key is sent only to a program that could read the key file itself: while the
service is down, any user of the computer can open a program on its port.

Everything that needs root is read first; then root is given up for good, before the files of
the config are looked at and the network is used. Everything that can hang (a network drive
that is gone, a pipe, a server that says nothing) has a thread of its own and a time limit.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import logging
import os
import platform
import re
import stat
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, get_args
from urllib.parse import urlsplit

from . import __version__, cli, listener, listeners
from .clients import new_client
from .config import (
    RESERVED_KEYS,
    SHORT_TOPIC,
    SYSTEM_STATE_DIR,
    Config,
    ConfigError,
    ServerAddress,
    ServerOptions,
    is_loopback,
    load_config_document,
    load_server_address,
    server_options,
)
from .config_errors import Document, public_path, public_place, public_warnings
from .coverage import AREAS, State
from .detectors import publicname
from .files import MAX_SECRET_BYTES
from .host import in_image
from .nixos_repo import git_available
from .redact import Redactor
from .references import (
    CHANGED,
    CONFIG_FILE,
    GONE,
    Problem,
    StillRoot,
    User,
    become,
    check_references,
    user_to_check_as,
)
from .selfwatch import CANNOT
from .service_install import DOCS, SERVICE, USUAL_PROGRAM, Host, InstallError
from .usage import CGROUP_ROOT

BUDGET_S = 30.0  # doctor ends after this, whatever hangs
_PART_S = 8.0  # one file, one request, systemctl
_HEALTH_S = 5.0
_MAX_ANSWER = 4 * 1024 * 1024
_MAX_TEXT = 400  # of a text from the running service
USUAL_CONFIG = "/etc/monaitoring/config.yaml"
NIXOS_SYSTEMCTL = "/run/current-system/sw/bin/systemctl"
CGROUP = "system.slice/" + SERVICE  # below the root of the control groups
_PROPERTIES = (
    "LoadState,ActiveState,SubState,UnitFileState,NRestarts,Result,ExecStart,User,"
    "ActiveEnterTimestampMonotonic"
)
_RESULTS = frozenset(
    (
        "exit-code signal core-dump watchdog start-limit-hit oom-kill timeout resources protocol"
    ).split()
)
_RECENT_S = 600  # restarts by systemd are still worth a word this long after the last one
_STATES = frozenset(get_args(State))
_NOT_SET_UP = ("unset", "off", "missing")

SYMBOLS = {"ok": "ok", "warn": "warn", "FAIL": "FAIL", "skip": "skip", "off": "-"}


@dataclass
class Finding:
    id: str
    level: str  # ok, warn, FAIL, skip, or off (not set up)
    title: str
    text: str
    fix: str = ""
    docs: str = ""


@dataclass
class Report:
    version: str
    install: str  # container, nixos, systemd or manual
    system: str
    findings: list[Finding] = field(default_factory=list)
    details: bool = False

    @property
    def exit_code(self) -> int:
        return 1 if any(f.level == "FAIL" for f in self.findings) else 0


class _NotOurs(Exception):
    """Something answers that is not monaitoring."""


class _Untrusted(Exception):
    """The program on the port may not be able to read the key itself."""


def _within[T](seconds: float, what: Callable[[], T]) -> T:
    """`what()` in a thread of its own, given up after `seconds` (`TimeoutError`). The thread
    stays behind: it does not hold up the end of the program."""
    if seconds <= 0:
        raise TimeoutError
    done: Future[T] = Future()

    def run() -> None:
        try:
            done.set_result(what())
        except BaseException as exc:  # handed to the caller
            done.set_exception(exc)

    threading.Thread(target=run, name="doctor", daemon=True).start()
    return done.result(timeout=seconds)


def _clean(value: object, redact: Redactor | None = None) -> str:
    """A text from outside as one printable line."""
    text = str(value) if isinstance(value, str) else ""
    if redact is not None:
        text = redact(text)
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:_MAX_TEXT]


def _low(title: str) -> str:
    """ "Services (systemd)" as it reads in a line; "DNS" and "AI explanations" stay."""
    return title[:1].lower() + title[1:] if title[1:2].islower() else title


@dataclass
class _Unit:
    """What `systemctl show` says about the service."""

    load: str
    active: str
    sub: str
    enabled: str
    restarts: int
    result: str
    user: str
    argv: list[str]
    since_us: int

    @property
    def runs(self) -> bool:
        return self.active in ("active", "reloading")

    def option(self, name: str) -> str | None:
        for i, word in enumerate(self.argv):
            if word == name and i + 1 < len(self.argv):
                return self.argv[i + 1]
            if word.startswith(name + "="):
                return word[len(name) + 1 :]
        return None


def _parse_unit(text: str) -> _Unit | None:
    found = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    if found.get("LoadState", "not-found") == "not-found":
        return None
    start = re.search(r"argv\[\]=(.*?) ; ignore_errors=", found.get("ExecStart", ""))
    number = found.get("NRestarts", "0")
    since = found.get("ActiveEnterTimestampMonotonic", "0")
    return _Unit(
        load=found.get("LoadState", ""),
        active=found.get("ActiveState", ""),
        sub=found.get("SubState", ""),
        enabled=found.get("UnitFileState", ""),
        restarts=int(number) if number.isdigit() else 0,
        result=found.get("Result", ""),
        user=found.get("User", ""),
        argv=start[1].split() if start else [],
        since_us=int(since) if since.isdigit() else 0,
    )


class _Look:
    def __init__(
        self,
        host: Host,
        *,
        config: Path | None,
        send_test: bool,
        details: bool,
        budget: float,
        image: bool,
        sockets: Callable[[], list[listeners.Socket]],
        cgroup_root: Path,
        find_user: Callable[[str | None], User | None],
        give_up_root: Callable[[User], None],
    ) -> None:
        self.host = host
        self.asked_config = config
        self.send_test = send_test
        self.details = details
        self.deadline = time.monotonic() + budget
        self.image = image
        self.sockets = sockets
        self.cgroup_root = cgroup_root
        self.find_user = find_user
        self.give_up_root = give_up_root

        self.nixos = host.is_nixos()
        self.unit: _Unit | None = None
        self.unit_unknown = ""  # why systemd could not be asked
        self.path: Path | None = None  # the config file
        self.same_config = True  # the one the service starts with
        self.config: Config | None = None
        self.document: Document | None = None
        self.load_error: ConfigError | None = None
        self.load_warnings: list[logging.LogRecord] = []
        self.unreadable = False  # this user may not read the config
        self.stuck = False  # a file of the config did not answer: no other one is opened
        self.key_hangs = False  # the same for the file of the admin key
        self.can_see = True  # the files as the service sees them
        self.user_note = ""
        self.server = ServerAddress()
        self.port_guessed = False  # the config could not say where the service listens
        self.state_dir = SYSTEM_STATE_DIR
        self.key: str | None = None
        self.key_owner = -1
        self.key_problem = ""
        self.key_refused = False
        self.redact = Redactor()
        self.answer: dict[str, Any] | None = None  # of /api/health
        self.settings: dict[str, Any] | None = None
        self.coverage: dict[str, Any] | None = None
        self.held: dict[str, Any] | None = None  # of /api/settle: are messages held now?
        self.running_skip: Finding | None = None
        self.parts: dict[str, list[Finding]] = {
            name: [] for name in ("service", "dashboard", "config", "areas", "names", "send")
        }

    # -- helpers ------------------------------------------------------------------------------

    def left(self, most: float = _PART_S) -> float:
        return min(most, self.deadline - time.monotonic())

    @property
    def install(self) -> str:
        if self.image:
            return "container"
        if self.nixos:
            return "nixos"
        return "systemd" if self.unit else "manual"

    def add(
        self,
        part: str,
        ident: str,
        level: str,
        title: str,
        text: str,
        fix: str = "",
        docs: str = "",
    ) -> None:
        self.parts[part].append(
            Finding(ident, level, title, text, fix, f"{DOCS}#{docs}" if docs else "")
        )

    @property
    def sudo(self) -> str:
        return "" if self.image else "sudo "

    @property
    def restart(self) -> str:
        if self.install == "container":
            return (
                "In the folder of compose.yaml: sudo docker compose restart monaitoring "
                "(Podman: sudo podman compose restart monaitoring)"
            )
        if self.unit:
            return "sudo systemctl restart monaitoring"
        return "Stop monaitoring and start it again."

    @property
    def read_the_log(self) -> str:
        if self.install == "container":
            return "Read why: sudo docker compose logs monaitoring"
        if self.unit:
            return "Read why: sudo journalctl -u monaitoring -n 50"
        return "Read what monaitoring printed when it started."

    @property
    def program(self) -> str:
        # The docs' path, which `sudo` finds on every system. Any other path may name a home.
        return USUAL_PROGRAM if self.host.program == USUAL_PROGRAM else "monaitoring"

    @property
    def rerun(self) -> str:
        return f"{self.sudo}{self.program} doctor"

    def shown_path(self) -> str:
        """The path of the config, only when it says nothing about the owner."""
        if self.path is None:
            return ""
        if self.path == self.host.at(USUAL_CONFIG):
            return USUAL_CONFIG
        image = os.environ.get("MONAITORING_IMAGE_CONFIG", "") if self.image else ""
        if image and self.path == Path(image):
            return image
        return str(self.path) if self.details else ""

    # -- the steps ----------------------------------------------------------------------------

    def run(self) -> Report:
        steps = (
            self.ask_systemd,
            self.choose_config,
            self.load,
            self.read_key,
            self.leave_root,
            self.check_service,
            self.check_dashboard,
            self.ask_service,
            self.check_health,
            self.check_config,
            self.check_held,
            self.check_public_names,
            self.check_areas,
            self.check_send,
        )
        for step in steps:
            try:
                step()
            except Exception as exc:  # a bug of ours: the other steps still look
                if self.details:
                    traceback.print_exception(exc, file=sys.stderr)
                self.add(
                    "config",
                    "doctor",
                    "skip",
                    "doctor",
                    f"one step failed with {type(exc).__name__}, so it was left out.",
                    "Report this as a bug, with the output of doctor --details.",
                )
        if self.running_skip is not None:
            self.parts["areas"].insert(0, self.running_skip)
        order = ["service", "dashboard", "config", "areas", "names", "send"]
        # A mistake in the config is the reason why nothing runs: said first.
        if self.answer is None and any(f.level == "FAIL" for f in self.parts["config"]):
            order = ["config", "service", "dashboard", "areas", "names", "send"]
        findings = [f for name in order for f in self.parts[name]]
        return Report(__version__, self.install, self.system(), findings, self.details)

    def system(self) -> str:
        name = _clean(self.host.os_release().get("PRETTY_NAME"))[:60] or "Linux"
        kernel = ".".join(re.findall(r"\d+", platform.release())[:2])
        python = f"{sys.version_info.major}.{sys.version_info.minor}"
        return f"{name}, {platform.machine()}, Linux {kernel}, Python {python}"

    def ask_systemd(self) -> None:
        if self.image or not self.host.at("/run/systemd/system").is_dir():
            return
        program = NIXOS_SYSTEMCTL if self.nixos else "systemctl"
        args = [program, "show", f"--property={_PROPERTIES}", SERVICE]
        try:
            result = _within(self.left(), lambda: self.host.run(args, max(1.0, self.left())))
        except (InstallError, TimeoutError):
            self.unit_unknown = "systemctl gave no answer"
            return
        if result.code != 0:
            self.unit_unknown = "systemctl failed"
            return
        self.unit = _parse_unit(result.out)

    def choose_config(self) -> None:
        theirs = self.unit.option("--config") if self.unit else None
        if self.asked_config is not None:
            self.path = self.asked_config
            self.same_config = theirs is not None and self.is_file(theirs, self.asked_config)
        elif theirs is not None:
            self.path = self.host.at(theirs)
        elif self.unit is None:
            image = os.environ.get("MONAITORING_IMAGE_CONFIG", "") if self.image else ""
            path = Path(image) if image else self.host.at(USUAL_CONFIG)
            try:
                _within(self.left(), path.stat)
                self.path = path
            except FileNotFoundError:
                pass
            except TimeoutError:
                self.path, self.stuck = path, True
            except OSError:
                self.path = path

    def is_file(self, theirs: str, asked: Path) -> bool:
        path = self.host.at(theirs)
        if path == asked.absolute():
            return True
        try:  # typed in another way, or a link
            return _within(self.left(), lambda: os.path.samefile(path, asked))
        except (OSError, TimeoutError):
            return False

    def load(self) -> None:
        port = state = None
        if self.unit and self.same_config:
            number = self.unit.option("--port")
            port = int(number) if number and number.isdigit() else None
            folder = self.unit.option("--state-dir")
            state = self.host.at(folder) if folder else None
        path = self.path

        def read() -> tuple[Config, Document | None]:
            fallback = cli._own_folder(path) if self.unit is None else None
            options = ServerOptions(state_dir=state, port=port, fallback_state_dir=fallback)
            with server_options(options):
                return load_config_document(path)

        if not self.stuck:
            try:
                self.config, self.document = _within(self.left(), read)
            except TimeoutError:
                self.stuck = True
            except ConfigError as exc:
                self.load_error = exc
                self.unreadable = (
                    path is not None and self.host.euid != 0 and not os.access(path, os.R_OK)
                )
        if self.config is not None:
            self.server, self.state_dir = self.config.server, self.config.server.state_dir
            return
        self.state_dir = state or SYSTEM_STATE_DIR
        self.port_guessed = port is None
        if path is not None and not self.stuck:
            # The rest of the file is wrong: where it listens may still be readable.
            with contextlib.suppress(ConfigError, OSError, TimeoutError):
                self.server = _within(self.left(), lambda: load_server_address(path))
                self.port_guessed = False
        if port is not None:
            self.server = self.server.model_copy(update={"port": port})

    def read_key(self) -> None:
        own = self.config.auth.admin_token_file if self.config else None
        path = own or self.state_dir / "admin-token"

        def read() -> tuple[str, int]:
            link = os.lstat(path)
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                # A link that the service's user made could point at a file of root.
                if not stat.S_ISREG(info.st_mode) or (
                    stat.S_ISLNK(link.st_mode) and link.st_uid not in (0, info.st_uid)
                ):
                    raise ValueError
                text = os.read(fd, MAX_SECRET_BYTES).decode("ascii").strip()
            finally:
                os.close(fd)
            if not re.fullmatch(r"[!-~]+", text):
                raise ValueError
            return text, info.st_uid

        try:
            self.key, self.key_owner = _within(self.left(), read)
        except PermissionError:
            self.key_problem = "this user may not read the admin key"
        except TimeoutError:
            self.key_problem = "the file of the admin key did not answer"
            self.key_hangs = True
        except (OSError, ValueError):
            self.key_problem = "there is no file with an admin key that can be used"

    def leave_root(self) -> None:
        """Look at files and talk to the network with the rights of the service's user."""
        if self.stuck or self.key_hangs:  # a thread that hangs in a file keeps setuid() waiting
            self.can_see = False
            return
        asked = (self.unit.user or "root") if self.unit else None
        try:
            user = self.find_user(asked)
        except ConfigError:
            self.can_see = os.geteuid() == 0
            return
        if user is None:
            # Root stays root, and the service's own user is already who it has to be.
            return
        try:
            self.give_up_root(user)
        except StillRoot:
            self.user_note = "looked at the files as root, which may see more than monaitoring"
        except ConfigError:
            self.can_see = False
        else:
            os.environ["HOME"] = user.home

    # -- talking to the service ---------------------------------------------------------------

    @property
    def address(self) -> str:
        host = self.server.local_host()
        return "127.0.0.1" if host == "localhost" else host

    def trusted(self) -> bool:
        """Whether every socket that could take our connection belongs to a program that can
        read the key file itself."""
        ip, port = self.address, self.server.port
        found = [s for s in self.sockets() if s.port == port]
        chosen = [s for s in found if s.address == ip]
        if not chosen:
            chosen = [
                s
                for s in found
                if (s.address == "0.0.0.0" and ":" not in ip)
                or (s.address == "::" and (":" in ip or not s.v6only))
            ]
        group = None
        if self.unit:
            with contextlib.suppress(OSError):
                group = os.stat(self.cgroup_root / CGROUP).st_ino
        return bool(chosen) and all(
            s.uid == self.key_owner or (group is not None and s.cgroup == group) for s in chosen
        )

    def request(
        self, method: str, path: str, *, with_key: bool = False, most: float = _PART_S
    ) -> tuple[int, Any]:
        """One request to the service on this computer: no proxy, no redirect is followed.
        Raises `OSError` (nothing there), `TimeoutError` (no answer) or `_NotOurs`."""
        limit = self.left(most)

        def ask() -> tuple[int, Any]:
            connection = http.client.HTTPConnection(self.address, self.server.port, timeout=limit)
            try:
                headers = {}
                if with_key:
                    if not self.trusted():  # before the connection, and again after it
                        raise _Untrusted
                    connection.connect()
                    if not self.trusted():
                        raise _Untrusted
                    headers["Authorization"] = f"Bearer {self.key}"
                connection.request(method, path, headers=headers)
                answer = connection.getresponse()
                body = answer.read(_MAX_ANSWER)
                try:
                    return answer.status, json.loads(body)
                except (ValueError, RecursionError):
                    return answer.status, None
            except http.client.HTTPException:
                raise _NotOurs from None
            finally:
                connection.close()

        return _within(limit, ask)

    # -- service and dashboard ----------------------------------------------------------------

    def check_service(self) -> None:
        if self.image:
            return
        if self.unit_unknown:
            self.add(
                "service",
                "service",
                "skip",
                "service",
                f"{self.unit_unknown}, so whether it is installed is not known.",
                "Run: systemctl status monaitoring",
                "troubleshooting",
            )
            return
        unit = self.unit
        if unit is None:
            return  # said with the dashboard: whether it answers decides the words

        def say(level: str, text: str, fix: str = "") -> None:
            self.add("service", "service", level, "service", text, fix, "troubleshooting")

        enable = "sudo systemctl enable --now monaitoring"
        if self.nixos:
            enable = "Set services.monaitoring.enable = true, then: sudo nixos-rebuild switch"
        boots = unit.enabled not in ("disabled", "enabled-runtime")
        word = f" (systemd says: {unit.result})" if unit.result in _RESULTS else ""
        if unit.load == "masked":
            say("FAIL", "is masked, so it cannot start", "sudo systemctl unmask monaitoring")
        elif unit.load != "loaded":
            say("FAIL", "its unit file cannot be read", "Run: systemctl status monaitoring")
        elif unit.runs:
            up = time.monotonic() - unit.since_us / 1e6
            if unit.restarts and 0 <= up < _RECENT_S:
                say(
                    "warn",
                    f"runs, but systemd has started it again {unit.restarts} times",
                    self.read_the_log,
                )
            elif not boots:
                say("warn", "runs, but does not start with the computer", enable)
            else:
                say("ok", "runs, and starts with the computer")
        elif unit.sub == "auto-restart" or (unit.active == "activating" and unit.restarts):
            say(
                "FAIL",
                f"starts and ends again and again, {unit.restarts} times so far{word}",
                self.read_the_log,
            )
        elif unit.active == "activating":
            say("warn", "is starting", f"Wait a moment, then run: {self.rerun}")
        elif unit.active == "failed":
            say("FAIL", f"has failed and does not run{word}", self.read_the_log)
        else:
            text = "is installed, but stopped"
            start = "sudo systemctl start monaitoring"
            if not boots:
                text += ", and does not start with the computer"
                start = enable
            say("FAIL", text, start)
        if unit.runs and not self.same_config:
            say(
                "warn",
                "it uses another config file than the one named with --config, so the lines "
                "below may be about two different installations",
                "To look at the service, leave out --config.",
            )

    def check_dashboard(self) -> None:
        down = self.unit is not None and not self.unit.runs
        other = (
            "Stop the other program, or set another server.port in the config, then start "
            "monaitoring."
        )

        def say(level: str, text: str, fix: str = "") -> None:
            self.add("dashboard", "dashboard", level, "dashboard", text, fix, "troubleshooting")

        if self.left() <= 0:
            say("skip", "there was no time left to ask it", f"Run it again: {self.rerun}")
            return
        body = None
        try:
            _, body = self.request("GET", "/api/health", most=_HEALTH_S)
        except TimeoutError:
            what = "something on the port of monaitoring takes connections and says nothing"
            say("FAIL", what, other if down else self.restart)
        except _NotOurs:
            say("FAIL", "another program answers on the port of monaitoring", other)
        except OSError:
            if self.unit is not None and self.unit.runs:
                say("FAIL", "does not answer: nothing listens on its port", self.read_the_log)
            elif self.image:
                say("FAIL", "does not answer", self.read_the_log)
        else:
            if isinstance(body, dict) and isinstance(body.get("version"), str):
                if down:
                    say(
                        "warn",
                        "a monaitoring answers on the port, but it is not this service",
                        "Stop the one that was started by hand, then start the service.",
                    )
                else:
                    self.answer = body
            else:
                say("FAIL", "another program answers on the port of monaitoring", other)

        if self.unit is None and not self.image and not self.unit_unknown:
            self.check_not_installed()
        if down or self.answer is None:
            why = "monaitoring does not run" if down else "monaitoring does not answer"
            self.running_skip = Finding(
                "running",
                "skip",
                "watching",
                f"{why}, so what it watches and whether messages go out is not known.",
                f"Get it to run, then run: {self.rerun}",
                f"{DOCS}#troubleshooting",
            )
            return
        answered = _clean(self.answer.get("version"))
        if answered != __version__:
            number = answered if re.fullmatch(r"[0-9A-Za-z.+-]{1,40}", answered) else "another"
            say("warn", f"answers with version {number}, installed is {__version__}", self.restart)
        elif self.port_guessed:
            say(
                "warn",
                "something answers on the usual port, but the config could not say which port "
                "is right",
                "Correct the config, then run doctor again.",
            )
        else:
            say("ok", f"answers{self.who_can_open()}")

    def check_health(self) -> None:
        if self.answer is None or self.answer.get("status") != "degraded":
            return
        self.add(
            "dashboard",
            "health",
            "FAIL",
            "health",
            self.broken(),
            self.read_the_log,
            "troubleshooting",
        )

    def who_can_open(self) -> str:
        config = self.config
        if config is None:
            return ""
        if not is_loopback(config.server.listen):
            login = "with a login" if config.read_mode == "login" else "without a login"
            return f"; your network can open it, {login}"
        public = config.server.public_url
        if public and not is_loopback(urlsplit(public).hostname or ""):
            return "; it listens on this computer only, and a proxy may let others in"
        return "; only this computer can open it"

    def broken(self) -> str:
        """What the health answer says is wrong, in our own words."""
        assert self.answer is not None
        found = []
        reason = self.answer.get("reason")
        if isinstance(reason, str) and reason.startswith("cannot save to the database"):
            found.append("it cannot save to its database")
        if self.answer.get("failing"):
            found.append("messages do not arrive")
        elif self.answer.get("notifications_failed"):
            found.append("messages were given up on")
        checks = self.answer.get("checks")
        for check in checks if isinstance(checks, list) else []:
            name = check.get("check") if isinstance(check, dict) else None
            if isinstance(name, str) and name in CANNOT:
                found.append(f"it cannot {CANNOT[name]}")
        text = "; ".join(found) or "something of monaitoring itself is broken"
        if self.details and isinstance(reason, str):
            text = f"{text} ({_clean(reason, self.redact)})"
        return f"says that something is wrong: {text}"

    def check_not_installed(self) -> None:
        if self.nixos:
            fix = "Set services.monaitoring.enable = true, then: sudo nixos-rebuild switch"
        elif self.host.at("/run/systemd/system").is_dir():
            fix = f"sudo {self.program} install-service"
        else:
            fix = "Start it with: monaitoring run --config <your config>"
        if self.answer is not None:
            level, text = "warn", "runs, but not as a service, so it may not start again"
        else:
            level, text = "FAIL", "is not installed as a service, and none answers"
        self.add("service", "service", level, "service", text, fix, "quickstart")

    def ask_service(self) -> None:
        """Ask what only the running service knows."""
        if self.answer is None:
            return
        try:
            _, session = self.request("GET", "/api/session")
        except (OSError, _NotOurs):
            session = None
        login = isinstance(session, dict) and session.get("read") == "login"
        if login and self.answer.get("status") == "degraded":
            # Without the key the health answer says only that something is wrong.
            _, body, _, _ = self.with_key("GET", "/api/health")
            if isinstance(body, dict) and isinstance(body.get("version"), str):
                self.answer = body
        paths = ["/api/settings", "/api/coverage" + ("" if self.details else "?names=0")]
        answers: list[dict[str, Any] | None] = []
        for path in paths:
            body = self.read_route(path, login)
            answers.append(body)
            if body is None:
                return
        self.settings, self.coverage = answers
        # An older version that still runs may not know the question: then nothing is said.
        self.held = self.read_route("/api/settle", login, needed=False)

    def read_route(self, path: str, login: bool, needed: bool = True) -> dict[str, Any] | None:
        status, body = 0, None
        if login:
            status, body, why, fix = self.with_key("GET", path)
            if why:
                if needed:
                    self.skip_running(why, fix)
                return None
        else:
            with contextlib.suppress(OSError, _NotOurs):
                status, body = self.request("GET", path)
        if status == 200 and isinstance(body, dict):
            return body
        if needed:
            self.skip_running("the running service did not give an answer that can be read")
        return None

    def skip_running(self, why: str, fix: str = "") -> None:
        if self.running_skip is None:
            self.running_skip = Finding(
                "running",
                "skip",
                "watching",
                f"{why}, so what only the running service knows was not looked at.",
                fix or f"Run it again: {self.rerun}",
                f"{DOCS}#troubleshooting",
            )

    def with_key(self, method: str, path: str, most: float = _PART_S) -> tuple[int, Any, str, str]:
        """A request with the admin key: status and answer, or why not and what to do."""
        refused = "the running service refuses the admin key: its file was changed after the start"
        if self.key_refused:  # never a second try: ten wrong keys lock an address out
            return 0, None, refused, self.restart
        if self.key is None:
            root = self.host.euid != 0 and not self.image
            fix = f"Run it as root: {self.rerun}" if root else self.restart
            return 0, None, self.key_problem, fix
        again = f"Run it again: {self.rerun}"
        try:
            status, body = self.request(method, path, with_key=True, most=most)
        except _Untrusted:
            why = (
                "it is not certain that the program on the port is monaitoring, so it was not "
                "given the admin key"
            )
            return 0, None, why, again
        except TimeoutError:
            return 0, None, "the running service did not answer in time", again
        except (OSError, _NotOurs):
            return 0, None, "the running service did not answer", again
        if status in (401, 403):
            self.key_refused = True
            return 0, None, refused, self.restart
        if status == 429:
            self.key_refused = True
            why = "the service got too many wrong admin keys and takes none for a minute"
            return 0, None, why, f"Wait a minute, then run: {self.rerun}"
        return status, body, "", ""

    # -- the config ---------------------------------------------------------------------------

    def config_fix(self) -> str:
        if self.nixos and self.unit:
            return (
                "Change services.monaitoring.settings (or your configFile), then: "
                "sudo nixos-rebuild switch"
            )
        where = self.shown_path() or "the config file"
        if self.install == "container":
            return f"Correct {where}. {self.restart}"
        if self.unit:
            return f"Correct {where}, then run: {self.restart}"
        return f"Correct {where}, then stop monaitoring and start it again."

    def say_config(self, level: str, text: str, fix: str = "") -> None:
        self.add("config", "config", level, "config", text, fix, "check")

    def check_config(self) -> None:
        changed = self.changed_after_start()
        if self.stuck:
            self.say_config(
                "FAIL",
                "a file of the config does not answer (a network drive that is gone, or a pipe)",
                "Mount the drive again, or name another file.",
            )
            return
        if self.load_error is not None:
            if self.unreadable:
                self.say_config(
                    "skip", "this user may not read the config file", f"Run: {self.rerun}"
                )
            elif self.details:
                self.say_config("FAIL", str(self.load_error), self.config_fix())
            else:
                for text in self.load_error.public:
                    self.say_config("FAIL", text, self.config_fix())
            return
        config = self.config
        if config is None:
            return
        self.redact = self.load_redactor(config)
        problems = self.config_problems(config, changed)
        if self.user_note:
            self.say_config("skip", self.user_note, f"Run: {self.rerun}")
        if not self.can_see:
            self.say_config(
                "skip",
                "the files that the config names were not looked at: this user does not have "
                "the rights of monaitoring",
                f"Run it as root: {self.rerun}",
            )
        for level, text in problems:
            fix = "" if level == "ok" else self.config_fix()
            self.say_config(level, text, fix)
        if not any(level != "ok" for level, _ in problems) and not changed and self.can_see:
            if self.path is None:
                self.say_config("ok", "there is no config file, so the defaults are used")
            else:
                shown = self.shown_path()
                self.say_config("ok", f"no problems{f' in {shown}' if shown else ''}")

    def load_redactor(self, config: Config) -> Redactor:
        if not self.can_see:
            return self.redact
        try:
            return _within(self.left(), lambda: Redactor.from_config(config))
        except TimeoutError:
            self.stuck = True
            return self.redact

    def service_problems(self) -> list[dict[str, Any]] | None:
        """The problems as the running service sees them, with its rights and its PATH."""
        if self.settings is None or self.answer is None or not self.same_config:
            return None
        found = self.settings.get("problems")
        if self.answer.get("version") != __version__ or not isinstance(found, list):
            return None
        return [p for p in found if isinstance(p, dict)]

    def changed_after_start(self) -> bool:
        found = self.settings.get("problems") if self.settings else None
        for problem in found if isinstance(found, list) else []:
            if not isinstance(problem, dict) or problem.get("key") != CONFIG_FILE:
                continue
            if problem.get("text") == CHANGED:
                self.say_config(
                    "warn",
                    "changed after the start, so the change is not used yet",
                    self.restart,
                )
                return True
            if problem.get("text") == GONE:
                self.say_config(
                    "warn",
                    "the service cannot read it any more, so its next start will fail",
                    "Check that the file is there and that monaitoring may read it.",
                )
                return True
        return False

    def own_problems(self, config: Config) -> list[Problem]:
        document, files = self.document, self.can_see
        try:
            return _within(
                self.left(),
                lambda: check_references(config, files=files, document=document),
            )
        except TimeoutError:
            self.stuck = True
            self.say_config(
                "FAIL",
                "a file of the config does not answer (a network drive that is gone, or a pipe)",
                "Mount the drive again, or name another file.",
            )
            return []

    def config_problems(self, config: Config, changed: bool) -> list[tuple[str, str]]:
        """(level, text) of everything that is wrong, as `check-config` finds it."""
        levels = {"error": "FAIL", "warning": "warn", "hint": "ok"}
        theirs = self.service_problems()
        out: list[tuple[str, str]] = []
        # A changed file is looked at as it is now: that is what the next start will use.
        if theirs is None or changed:
            for p in self.own_problems(config):
                if p.covered:
                    continue  # said with what is watched
                out.append((levels[p.level], self.problem_text(p.key, p.text, p.line, p.path)))
        else:
            paths = {}
            if self.details:
                paths = {(p.key, p.text): p.path for p in self.own_problems(config)}
            for found in theirs:
                key, said = str(found.get("key", "")), _clean(found.get("text"), self.redact)
                level = levels.get(str(found.get("level")), "warn")
                line = self.document.line(_loc(key)) if self.document else None
                out.append((level, self.problem_text(key, said, line, paths.get((key, said), ""))))
        out += self.load_problems(config)
        if self.can_see:
            if config.nixos.enabled and not git_available() and theirs is None:
                out.append(("warn", "nixos.enabled: git was not found; install git."))
            if listener.problems(config.server):
                out.append(("warn", "server.listen: this computer does not have that address now."))
        return out

    def problem_text(self, key: str, text: str, line: int | None, path: str) -> str:
        if not self.details:
            return public_place(line, public_path(Config, _loc(key)), text)
        where = [w for w in (str(self.path or ""), f"line {line}" if line else "", key) if w]
        return f"{', '.join(where)}: {f'{path}: ' if path else ''}{text}"

    def load_problems(self, config: Config) -> list[tuple[str, str]]:
        """What loading the file warns about: unknown keys and the like."""
        if self.details:
            return [("warn", _clean(r.getMessage(), self.redact)) for r in self.load_warnings]
        if self.document is None or not self.load_warnings:
            return []
        keys = public_warnings(Config, self.document, RESERVED_KEYS)
        out = [("warn", text) for text in keys]
        other = 0
        unknown = len(keys)
        for record in self.load_warnings:
            if "is readable by other users" in str(record.msg):
                out.append(
                    (
                        "warn",
                        "the file is readable by other users but holds secrets; run chmod 0640 "
                        "on it.",
                    )
                )
            elif record.args == (SHORT_TOPIC,):
                out.append(("warn", SHORT_TOPIC + "."))
            elif unknown:
                unknown -= 1
            else:
                other += 1
        if other:
            out.append(("warn", f"{other} more warnings; --details shows them."))
        return out

    # -- what is watched ----------------------------------------------------------------------

    def check_held(self) -> None:
        """A pause, quiet hours or the quiet time after a boot: why no message comes."""
        if self.held is None or self.held.get("active") is not True:
            return
        cause = self.held.get("cause")
        kind = cause.get("kind") if isinstance(cause, dict) else None
        try:
            until = f"{datetime.fromisoformat(self.held['until']).astimezone():%H:%M}"
        except (KeyError, TypeError, ValueError):
            return
        if kind == "quiet_hours":
            text = f"only critical problems are sent until {until} (quiet hours)."
            fix = "Nothing to do. What still fails then comes in one message."
            self.add("areas", "held", "ok", "messages", text, fix, "settle")
            return
        if kind == "pause":
            why = "monaitoring is paused"
            fix = f"To end the pause now, run: {self.sudo}{self.program} resume"
        else:
            why = "the computer started" if kind == "boot" else "the system was rebuilt"
            why += " a short time ago"
            fix = "Nothing to do. What still fails then comes in one message."
        text = f"held until {until}, because {why}. Problems are recorded."
        try:
            night = f"{datetime.fromisoformat(self.held['quiet_until']).astimezone():%H:%M}"
            text += f" Quiet hours go on until {night}: only critical problems are sent."
        except (KeyError, TypeError, ValueError):
            pass
        self.add(
            "areas", "held", "warn", "messages", text, fix, "pause" if kind == "pause" else "settle"
        )

    def check_public_names(self) -> None:
        """One look at `detectors.network.public_names`, without the half hour of waiting."""
        cfg = self.config.detectors.network if self.config else None
        if cfg is None or self.stuck or not cfg.enabled or not cfg.public_names:
            return
        assert self.config is not None
        lookup = publicname.make_lookup(self.config.detectors.dns.public_resolvers)

        def look() -> dict[str, publicname.Look]:
            return asyncio.run(
                publicname.look_at(
                    cfg.public_names, lookup, lambda: publicname.ask_service(cfg.address_service)
                )
            )

        def say(level: str, text: str, fix: str = "") -> None:
            self.add("names", "public-names", level, "public names", text, fix, "public-name")

        try:
            found = _within(self.left(), look)
        except TimeoutError:
            say("skip", "they could not be checked in time", f"Run it again: {self.rerun}")
            return
        total = len(found)

        def said(names: list[str]) -> str:
            listed = f" ({', '.join(names)})" if self.details else ""
            return f"{len(names)} of {total}{listed}"

        by = {
            verdict: [n for n, f in found.items() if f.verdict == verdict]
            for verdict in ("right", "wrong", "unknown")
        }
        if wrong := by["wrong"]:
            say(
                "warn",
                f"{said(wrong)} {'does' if len(wrong) == 1 else 'do'} not point to this home",
                f"{publicname.ADVICE} A name behind a proxy or tunnel never points to your "
                "home: take it out of detectors.network.public_names.",
            )
        if unknown := by["unknown"]:
            why = " ".join(dict.fromkeys(found[n].why for n in unknown))
            say(
                "skip",
                f"{said(unknown)} could not be checked. {why}",
                f"Check the internet connection, then run: {self.rerun}",
            )
        if right := by["right"]:
            say("ok", f"{said(right)} {'points' if len(right) == 1 else 'point'} to this home")

    def check_areas(self) -> None:
        if self.coverage is None:
            return
        areas = self.coverage.get("areas")
        if not isinstance(areas, list):
            return
        # An older version that still runs does not leave names out: its texts are not shown.
        safe = self.details or self.coverage.get("names_left_out") is True
        found = {a.get("id"): a for a in areas if isinstance(a, dict)}
        not_set_up = []
        for ident, (title, anchor, _, _) in AREAS.items():
            area = found.get(ident)
            if area is None or area.get("state") not in _STATES:
                continue
            state = area["state"]
            detail = _clean(area.get("detail"), self.redact) if safe else ""
            reason = _clean(area.get("reason"), self.redact) if safe else ""
            fix = _clean(area.get("fix"), self.redact) if safe else ""
            if not fix:
                fix = "Look at Settings on the dashboard, under What is watched."
            if state in _NOT_SET_UP and ident not in ("messages", "heartbeat"):
                not_set_up.append(_low(title))
                continue
            if state in ("no_access", "failing"):
                level, text = "FAIL", reason or "does not work"
                if self.details and detail:
                    text = f"{text} ({detail})"
            elif state in _NOT_SET_UP:
                level, text = "warn", reason or "not set up"
            elif reason:
                level = "warn"
                text = f"{detail}. {reason}" if detail else reason
            else:
                level, text = "ok", detail or ("starting" if state == "starting" else "watched")
                if ident == "messages" and not self.send_test:
                    text += " (not tried now; --send-test sends a test message)"
            docs = anchor.lstrip("#")
            self.add("areas", ident, level, _low(title), text, "" if level == "ok" else fix, docs)
        if not_set_up:
            self.add(
                "areas",
                "not-set-up",
                "off",
                "not set up, fine if you do not need it",
                ", ".join(not_set_up),
            )

    # -- test messages ------------------------------------------------------------------------

    def check_send(self) -> None:
        if not self.send_test:
            return
        if self.answer is not None:
            self.send_messages()
        if self.config is not None and not self.stuck and self.can_see:
            self.ask_models(self.config)
        else:
            self.add(
                "send",
                "send-model",
                "skip",
                "AI",
                "no model was asked, because the config was not read as monaitoring reads it.",
                f"Correct the config, then run: {self.rerun} --send-test",
                "providers",
            )

    def send_messages(self) -> None:
        status, body, why, fix = self.with_key("POST", "/api/notify/test", most=BUDGET_S)
        if status != 200 or not isinstance(body, list):
            why = why or "the running service did not give an answer that can be read"
            self.add(
                "send",
                "send-message",
                "skip",
                "test message",
                f"{why}, so it is not known whether one was sent.",
                fix or f"Run it again: {self.rerun} --send-test",
                "notifiers",
            )
            return
        for number, result in enumerate((r for r in body if isinstance(r, dict)), 1):
            name = f"channel {number}"
            if self.details:
                name += f" ({_clean(result.get('notifier'), self.redact)})"
            if result.get("ok") is True:
                self.add("send", "send-message", "ok", name, "test message sent")
                continue
            text = "the test message was not sent"
            if self.details:
                text += f": {_clean(result.get('error'), self.redact)}"
            self.add(
                "send",
                "send-message",
                "FAIL",
                name,
                text,
                f"Check its address and key, then run: {self.rerun} --send-test --details",
                "notifiers",
            )

    def ask_models(self, config: Config) -> None:
        """The same tiny question as `check-config --send-test` asks."""
        models = list(cli._models(config))
        if not models:
            return
        home = os.environ.get("HOME", "")
        redact = self.redact
        for tier, i, cfg in models:
            name = f"AI {tier}" + (f" fallback {i}" if i else " model")
            if self.details:
                name += f" ({cfg.provider}, {cfg.model or 'default model'})"

            def skip(why: str, fix: str, name: str = name) -> None:
                self.add("send", "send-model", "skip", name, why, fix, "providers")

            if cfg.api_key_env and not os.environ.get(cfg.api_key_env):
                skip(
                    "its key is in an environment variable of the service, which this command "
                    "does not have.",
                    "Run Investigate on an incident to try it.",
                )
                continue
            if why := cli._not_asked(cfg, config, home):
                skip(why, "Run Investigate on an incident to try it.")
                continue
            limit = self.left(BUDGET_S)

            async def ask(cfg: Any = cfg, limit: float = limit) -> str | None:
                folder = cli._scratch_folder(config.server.state_dir)
                if folder is None:
                    return "there is no folder to write the test to"
                with folder as scratch:
                    async with new_client() as client:
                        return await asyncio.wait_for(
                            cli._ask(cfg, config, client, redact, scratch), limit
                        )

            try:
                error = _within(limit + 1, lambda ask=ask: asyncio.run(ask()))  # type: ignore[misc]
            except TimeoutError:
                skip("it did not answer in the time that was left.", f"Run: {self.rerun}")
                continue
            if error is None:
                self.add("send", "send-model", "ok", name, "answers")
                continue
            text = "did not answer as it should"
            if self.details:
                text += f": {_clean(error, redact)}"
            self.add(
                "send",
                "send-model",
                "FAIL",
                name,
                text,
                f"Check the model in the config; {self.rerun} --send-test --details says more.",
                "providers",
            )


def _loc(key: str) -> tuple[str | int, ...]:
    """`notify[0].url_file` as ("notify", 0, "url_file")."""
    return tuple(
        int(part[1:-1]) if part.startswith("[") else part
        for part in re.findall(r"\[\d+\]|[^.\[\]]+", key)
    )


class _Collect(logging.Handler):
    """Keeps what is logged, instead of printing it: log lines name paths and more."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.name == "monaitoring.config":
            self.records.append(record)


@contextlib.contextmanager
def _quiet(show: bool) -> Iterator[_Collect]:
    package = logging.getLogger(__package__)
    root = logging.getLogger()
    collect, silent = _Collect(), logging.NullHandler()
    before = package.propagate
    package.addHandler(collect)
    package.propagate = show
    root.addHandler(silent)
    try:
        yield collect
    finally:
        package.removeHandler(collect)
        package.propagate = before
        root.removeHandler(silent)


def look(
    host: Host,
    *,
    config: Path | None = None,
    send_test: bool = False,
    details: bool = False,
    budget: float = BUDGET_S,
    image: bool | None = None,
    sockets: Callable[[], list[listeners.Socket]] = listeners.ask_kernel,
    cgroup_root: Path = CGROUP_ROOT,
    find_user: Callable[[str | None], User | None] = user_to_check_as,
    give_up_root: Callable[[User], None] = become,
) -> Report:
    """Find out how this installation is. The arguments from `image` on are for tests."""
    looker = _Look(
        host,
        config=config,
        send_test=send_test,
        details=details,
        budget=budget,
        image=in_image() if image is None else image,
        sockets=sockets,
        cgroup_root=cgroup_root,
        find_user=find_user,
        give_up_root=give_up_root,
    )
    with _quiet(show=False) as logged:
        looker.load_warnings = logged.records
        return looker.run()


PUBLIC_NOTE = (
    "This text names no service, address or secret, so you can post it. With --details it\n"
    "also shows names and error texts: that is for your own eyes."
)
PRIVATE_NOTE = "This text holds names, paths and error texts of your computer: do not publish it."
_HOW = {
    "container": "in the container",
    "nixos": "",  # the name of the system says the rest
    "systemd": "as a systemd service",
    "manual": "started by hand",
}


def _count(number: int, one: str) -> str:
    return f"{number} {one}{'' if number == 1 else 's'}"


def text(report: Report) -> str:
    out = [
        " ".join(
            filter(None, ["monaitoring", report.version, _HOW[report.install], "on", report.system])
        ),
        "",
    ]
    for found in report.findings:
        first, *more = found.text.split("\n")
        out.append(f"{SYMBOLS[found.level]:<6}{found.title}: {first}")
        out += [f"      {line}" for line in more]
        if found.fix:
            out.append(f"      -> {found.fix}")
            if found.docs:
                out.append(f"         {found.docs}")
    levels = [f.level for f in report.findings]
    parts = []
    if problems := levels.count("FAIL"):
        parts.append(_count(problems, "problem"))
    if warnings := levels.count("warn"):
        parts.append(_count(warnings, "warning"))
    if skipped := levels.count("skip"):
        parts.append(f"{_count(skipped, 'check')} skipped")
    out += ["", f"{', '.join(parts) or 'No problems'}."]
    out.append(PRIVATE_NOTE if report.details else PUBLIC_NOTE)
    return "\n".join(out)


def as_json(report: Report) -> str:
    return json.dumps(
        {
            "version": report.version,
            "install": report.install,
            "system": report.system,
            "findings": [asdict(f) for f in report.findings],
        },
        indent=2,
    )


def command(*, config: Path | None, send_test: bool, details: bool, json_out: bool) -> int:
    program = os.path.abspath(sys.argv[0])
    report = look(Host(program=program), config=config, send_test=send_test, details=details)
    print(as_json(report) if json_out else text(report))
    return report.exit_code
