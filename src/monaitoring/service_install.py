"""`monaitoring install-service`: set monaitoring up as a systemd service, or remove it.

The only code of monaitoring that writes outside of its data folder. A person runs it as root
(the scripts of the .deb and .rpm do, at an update and a removal); the running service never
imports this module.

`plan_install` and `plan_uninstall` only read and give the list of steps; `apply` carries
them out. Every path here is the one on the real system; `Host.at` puts it below `Host.root`,
so that tests work in a scratch folder. A second run finds what is left to do, so a stop at
any moment is completed by running the command again.
"""

from __future__ import annotations

import contextlib
import grp
import hashlib
import http.client
import json
import os
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from . import __version__
from .config import SYSTEM_STATE_DIR, ConfigError, load_config, load_server_address
from .redact import Redactor

SERVICE_USER = "monaitoring"  # as in references.py
USUAL_PROGRAM = "/usr/local/bin/monaitoring"  # what the unit files name
PACKAGE_PROGRAM = "/usr/bin/monaitoring"  # of the .deb and .rpm (packaging/linux/)
PROGRAM_FOLDERS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")  # never PATH: we are root
DOCS = "https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/"
# The block `install-monaitoring` of the docs (a test compares them).
INSTALL_COMMANDS = (
    "sudo env UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python /usr/local/bin/uv python install "
    "--no-bin 3.14\n"
    "sudo env UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python UV_TOOL_DIR=/opt/monaitoring/tool \\\n"
    "  UV_TOOL_BIN_DIR=/usr/local/bin \\\n"
    "  /usr/local/bin/uv tool install --managed-python --python 3.14 monaitoring"
)

SYSUSERS = "/etc/sysusers.d/monaitoring.conf"
CONFIG = "/etc/monaitoring/config.yaml"
UNITS = "/etc/systemd/system"
SERVICE = "monaitoring.service"
UNIT = f"{UNITS}/{SERVICE}"
REPORT = f"{UNITS}/monaitoring-report@.service"
DROPIN = f"{UNITS}/service.d/10-monaitoring.conf"  # applies to every service of the system
MASK = f"{UNITS}/monaitoring.service.d/10-monaitoring.conf"  # same name: that masks it
REPORT_MASK = f"{UNITS}/monaitoring-report@.service.d/10-monaitoring.conf"
# Units changed, and the service was not restarted since. In /run: a boot restarts it anyway.
MARKER = "/run/monaitoring-install-restart"

WAIT_S = 60.0  # for the service to answer
STABLE_S = 2.0  # and to still be the same process this much later
_MAX_FILE = 1024 * 1024  # of a file that we compare
_CHECKSUM = re.compile(rb"# monaitoring-checksum: ([0-9a-f]{64})[^\n]*\n")


# What a person types, by kind of package: the tool and the file to download.
_PACKAGE_FILES = {"deb": ("apt", "monaitoring.deb"), "rpm": ("dnf", "monaitoring.rpm")}


class InstallError(Exception):
    """What stops the command, in words that say what to do."""


@dataclass(frozen=True)
class Result:
    code: int
    out: str
    err: str


@dataclass(frozen=True)
class Account:
    uid: int
    gid: int
    groups: frozenset[int]
    journal: bool  # a member of systemd-journal


def run_program(args: Sequence[str], timeout: float) -> Result:
    for folder in PROGRAM_FOLDERS:
        program = os.path.join(folder, args[0])
        if os.access(program, os.X_OK):
            break
    else:
        raise InstallError(f"there is no {args[0]} in {', '.join(PROGRAM_FOLDERS)}")
    try:
        done = subprocess.run(
            [program, *args[1:]],
            capture_output=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env={"PATH": ":".join(PROGRAM_FOLDERS), "LANG": "C.UTF-8"},
        )
    except subprocess.TimeoutExpired:
        raise InstallError(f"`{' '.join(args)}` did not end within {timeout:.0f} s") from None
    except OSError as exc:
        raise InstallError(f"cannot start {program}: {exc.strerror}") from None
    out, err = (t.decode(errors="replace") for t in (done.stdout, done.stderr))
    return Result(done.returncode, out, err)


def account() -> Account | None:
    """The service's user, or None while the user or its group is not there."""
    try:
        user = pwd.getpwnam(SERVICE_USER)
        grp.getgrnam(SERVICE_USER)
    except KeyError:
        return None
    groups = frozenset(os.getgrouplist(SERVICE_USER, user.pw_gid))
    try:
        journal = grp.getgrnam("systemd-journal").gr_gid in groups
    except KeyError:
        journal = False
    return Account(user.pw_uid, user.pw_gid, groups, journal)


def ask_health(base: str) -> dict[str, Any] | None:
    """What monaitoring at `base` says about itself, or None. `degraded` (503) is an answer."""
    # No proxy: this is our own computer.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        try:
            answer = opener.open(f"{base}/api/health", timeout=4)
        except urllib.error.HTTPError as exc:
            answer = exc
        with answer:
            body = json.loads(answer.read(64 * 1024))
    except (OSError, ValueError, http.client.HTTPException):
        return None
    return body if isinstance(body, dict) and "version" in body else None


@dataclass
class Host:
    """The system that is installed on, and the program that is installed."""

    program: str  # the path a person types; an update replaces what it points to
    root: Path = Path("/")
    run: Callable[[Sequence[str], float], Result] = run_program
    interpreter: str = sys.executable
    folders: tuple[str, ...] = (sys.base_prefix, sys.prefix)  # Python and its packages
    package: str = os.path.dirname(os.path.abspath(__file__))
    euid: int = field(default_factory=os.geteuid)
    account: Callable[[], Account | None] = account
    chown: Callable[[Path, int, int], None] = os.chown
    health: Callable[[str], dict[str, Any] | None] = ask_health
    sleep: Callable[[float], None] = time.sleep
    monotonic: Callable[[], float] = time.monotonic

    def __post_init__(self) -> None:
        # Always the same path, however it was typed (/usr/sbin/... on a merged /usr): the
        # units and the scripts of the package name this one.
        if self.package_kind():
            self.program = PACKAGE_PROGRAM

    def at(self, path: str) -> Path:
        return self.root / path.lstrip("/")

    def package_kind(self) -> str:
        """ "deb" or "rpm" when this copy came as a package, else "". The only place that
        finds out: the packages put a file of this name beside the code."""
        try:
            kind = (self.at(self.package) / "installed-by").read_text().strip()
        except (OSError, UnicodeError):
            return ""
        return kind if kind in _PACKAGE_FILES else ""

    def os_release(self) -> dict[str, str]:
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            with contextlib.suppress(OSError, UnicodeError):
                lines = self.at(path).read_text().splitlines()
                pairs = (line.partition("=") for line in lines)
                return {key: value.strip("\"'") for key, _, value in pairs}
        return {}

    def is_nixos(self) -> bool:
        # Not only /etc/NIXOS: there are NixOS systems without that file.
        return self.at("/etc/NIXOS").exists() or self.os_release().get("ID") == "nixos"


@dataclass
class Step:
    text: str
    do: Callable[[], None]
    units: bool = False  # changes what systemd has read


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, text: str, do: Callable[[], None], *, units: bool = False) -> None:
        self.steps.append(Step(text, do, units))


# -- looking first ----------------------------------------------------------------------------


def check_host(host: Host, *, need_root: bool, again: str) -> None:
    """Refuse where the command cannot work. `again` is the line that runs it as root."""
    if host.is_nixos():
        raise InstallError(
            "this is NixOS, so this command would be undone by the next rebuild; use the "
            f"module instead: {DOCS}#install-nixos"
        )
    if not host.at("/run/systemd/system").is_dir():
        raise InstallError(
            "systemd does not run this system (a container, or WSL without systemd); use the "
            f"container ({DOCS}#install-container) or start `monaitoring run` yourself"
        )
    if need_root and host.euid != 0:
        raise InstallError(f"install-service changes the system, so run it as root: {again}")


def closed_at(host: Host, path: str, need: int, who: Account | None) -> str | None:
    """The first folder or file on the way to `path` that the service's user cannot pass, or
    None. `need`: the rights for the last one (4 read, 1 enter or run)."""

    def allowed(info: os.stat_result, bits: int) -> bool:
        if who is not None and info.st_uid == who.uid:
            mode = info.st_mode >> 6
        elif who is not None and info.st_gid in who.groups:
            mode = info.st_mode >> 3
        else:  # a user that is not there yet is nobody special
            mode = info.st_mode
        return mode & bits == bits

    parts = [p for p in path.split("/") if p]
    current, links = "/", 0
    while True:
        try:
            info = os.lstat(host.at(current))
            if stat.S_ISLNK(info.st_mode):
                links += 1
                if links > 40:
                    return current
                target = os.readlink(host.at(current))
                # Start again at the top: the way to the target must be open too.
                target = os.path.normpath(os.path.join(os.path.dirname(current), target))
                parts = [p for p in target.split("/") if p] + parts
                current = "/"
                continue
        except OSError:
            return current
        if not parts:
            return None if allowed(info, need) else current
        if not allowed(info, 1):
            return current
        current = os.path.join(current, parts.pop(0))


def check_program(host: Host, *, again: str = "install-service") -> None:
    """The service's user must be able to run the program that the unit will name."""
    program = host.program
    if program.endswith(".py"):
        raise InstallError("start this as the program `monaitoring`, not with `python -m`")
    if re.search(r"[\s\"'\\%$;]", program):
        raise InstallError(
            f"a unit file cannot name the path {program!r}; install monaitoring to a path "
            "without spaces and special characters"
        )
    who = host.account()
    needed = [(program, 5), (host.interpreter, 5), *((f, 5) for f in host.folders)]
    needed.append((os.path.join(host.package, "__init__.py"), 4))
    for path, need in needed:
        real = "/" + os.path.relpath(os.path.realpath(host.at(path)), os.path.realpath(host.root))
        if real.startswith(("/tmp/", "/var/tmp/")):
            why = f"the service does not see the temporary folder that holds {path}"
        elif closed := closed_at(host, path, need, who):
            why = (
                f"the service's user {SERVICE_USER} cannot get into {closed}, so it cannot run "
                "this program"
            )
        else:
            continue
        if kind := host.package_kind():
            tool, file = _PACKAGE_FILES[kind]
            raise InstallError(
                f"{why}. The package gives every file the rights it needs, so something changed "
                f"them. Correct them, or install the package again (`sudo {tool} remove "
                f"monaitoring`, then `sudo {tool} install ./{file}`), then run {again} again."
            )
        raise InstallError(
            f"{why}. Install monaitoring to /opt/monaitoring with these commands, then run "
            f"{again} again:\n{INSTALL_COMMANDS}"
        )


def check_config(host: Host) -> None:
    """A restart into a version that refuses the config would leave no service at all, so this
    is asked before anything is changed."""
    path = host.at(CONFIG)
    if not path.is_file() or (host.euid != 0 and not os.access(path, os.R_OK)):
        return
    try:
        load_config(path)
    except ConfigError as exc:
        raise InstallError(
            f"{exc}\nNothing was changed; a service that runs goes on as it is. Correct this "
            f"with `sudoedit {CONFIG}`, then run the same command again."
        ) from None


def packaged(name: str) -> bytes:
    return (resources.files(__package__) / "data" / name).read_bytes()


def with_checksum(content: bytes) -> bytes:
    digest = hashlib.sha256(content).hexdigest()
    line = f"# monaitoring-checksum: {digest} (install-service replaces only an unchanged file)\n"
    return line.encode() + content


def _unit_file(host: Host, name: str) -> bytes:
    """A packaged file with the path of this program."""
    content = packaged(f"systemd/{name}")
    return content.replace(
        f"ExecStart={USUAL_PROGRAM} ".encode(), f"ExecStart={host.program} ".encode()
    )


def _read(path: Path) -> bytes | None:
    """The content of a regular file; None for anything else (a link, a pipe, a huge file)."""
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_FILE:
        return None
    return path.read_bytes()


def _through_links(path: Path) -> bytes:
    """What systemd would read at `path`; empty when that is no file."""
    if not path.is_file():
        return b""
    with path.open("rb") as file:
        return file.read(_MAX_FILE)


def _state(host: Host, path: str, content: bytes) -> str:
    """ "absent", "current", "old" (ours, may be replaced), or "changed" (leave it)."""
    real = host.at(path)
    if not os.path.lexists(real):
        return "absent"
    found = _read(real)
    if found is None:
        return "changed"
    if found == with_checksum(content):
        return "current"
    usual = content.replace(
        f"ExecStart={host.program} ".encode(), f"ExecStart={USUAL_PROGRAM} ".encode()
    )
    if found in (content, usual):  # installed by hand, as the docs said
        return "old"
    line = _CHECKSUM.match(found)
    if line and hashlib.sha256(found[line.end() :]).hexdigest().encode() == line[1]:
        return "old"
    return "changed"


def _is_ours(host: Host, path: str) -> bool:
    """Whether `path` is a file of ours that nobody changed, of whatever version."""
    if not os.path.lexists(host.at(path)):
        return False
    found = _read(host.at(path))
    line = _CHECKSUM.match(found or b"")
    return bool(
        found and line and hashlib.sha256(found[line.end() :]).hexdigest().encode() == line[1]
    )


def _is_null_link(path: Path) -> bool:
    return path.is_symlink() and os.readlink(path) == "/dev/null"


def _systemctl(host: Host, *args: str) -> Result:
    return host.run(["systemctl", *args], 15)


def _active(host: Host) -> bool:
    return _systemctl(host, "is-active", SERVICE).code == 0


def _enabled(host: Host) -> bool:
    return _systemctl(host, "is-enabled", SERVICE).code == 0


def _stopped(host: Host) -> bool:
    """Not `not _active()`: one that waits for its next automatic restart has to be stopped."""
    result = _systemctl(host, "is-active", SERVICE)
    return result.code != 0 and result.out.strip() not in ("activating", "deactivating")


def _pid(host: Host) -> str:
    return _systemctl(host, "show", "--property=MainPID", "--value", SERVICE).out.strip()


def _other_python(host: Host) -> bool:
    """Whether the running service is on another Python than this program, as after an update
    of Python alone. False when that cannot be seen."""
    try:
        used = os.readlink(host.at(f"/proc/{_pid(host)}/exe"))
    except OSError:
        return False
    return used != "/" + os.path.relpath(
        os.path.realpath(host.at(host.interpreter)), os.path.realpath(host.root)
    )


def base_url(host: Host) -> str:
    """Where the service answers: from its config, else the default."""
    path = host.at(CONFIG)
    try:
        if path.is_file():
            return load_server_address(path).local_url()
    except (ConfigError, OSError):
        pass
    return "http://127.0.0.1:9130"


def _admin_key(host: Host) -> str:
    """The file that holds the admin key with this config."""
    import yaml

    try:
        data = yaml.safe_load((_read(host.at(CONFIG)) or b"").decode(errors="replace"))
    except (OSError, yaml.YAMLError, RecursionError, ValueError):
        data = None

    def value(section: str, key: str) -> str | None:
        found = data.get(section) if isinstance(data, dict) else None
        text = found.get(key) if isinstance(found, dict) else None
        return text if isinstance(text, str) and text else None

    own = value("auth", "admin_token_file")
    return own or f"{value('server', 'state_dir') or SYSTEM_STATE_DIR}/admin-token"


# -- writing ----------------------------------------------------------------------------------


def _folder(path: Path) -> None:
    """Make `path` and what is missing above it, readable by all whatever the umask is."""
    missing = [p for p in (path, *path.parents) if not p.exists()]
    for folder in reversed(missing):
        folder.mkdir(exist_ok=True)
        folder.chmod(0o755)


def _put(
    host: Host,
    path: str,
    content: bytes,
    mode: int = 0o644,
    gid: int = 0,
    *,
    new_only: bool = False,
) -> None:
    """Write beside the target, with its final rights and owner, then give it its name, so
    that a half file never lies there. `new_only`: never over a file that is there."""
    target = host.at(path)
    _folder(target.parent)
    handle, temporary = tempfile.mkstemp(
        dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(handle, "wb") as out:
            out.write(content)
            os.fchmod(out.fileno(), mode)
            host.chown(Path(temporary), 0, gid)
            out.flush()
            os.fsync(out.fileno())
        if new_only:
            with contextlib.suppress(FileExistsError):
                os.link(temporary, target)
        else:
            os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def put_own_file(host: Host, path: str, content: bytes, mode: int, gid: int) -> None:
    """A secret file of `init`: new, or in place of one that holds the same (from a run that
    was stopped), so that its rights are right. Never in place of another one."""
    target = host.at(path)
    if os.path.lexists(target) and _read(target) != content:
        raise InstallError(f"there is another file at {path} now; run init again")
    _put(host, path, content, mode, gid)


def _remove(host: Host, path: str) -> None:
    host.at(path).unlink(missing_ok=True)


def _remove_in_folder(host: Host, path: str) -> None:
    """Remove a drop-in, and its folder when nobody else has a file in there."""
    _remove(host, path)
    with contextlib.suppress(OSError):
        host.at(path).parent.rmdir()


def _mask(host: Host, path: str) -> None:
    link = host.at(path)
    _folder(link.parent)
    os.symlink("/dev/null", link)


def _said(result: Result) -> str:
    lines = (result.err.strip() or result.out.strip()).splitlines()
    return Redactor()(lines[0])[:300] if lines else f"exit code {result.code}"


def _call(host: Host, *args: str, timeout: float = 60) -> Callable[[], None]:
    def do() -> None:
        result = host.run(list(args), timeout)
        if result.code != 0:
            raise InstallError(
                f"`{' '.join(args)}` failed: {_said(result)}. Correct this, then run the same "
                "command again."
            )

    return do


# -- install ----------------------------------------------------------------------------------


def _plan_file(host: Host, plan: Plan, path: str, content: bytes, *, hook: bool = False) -> bool:
    """A file of ours. False when something else stays in its place."""
    state = _state(host, path, content)
    new = f"{path}.new"
    if state in ("absent", "old"):
        over = " (in place of the one that is there)" if state == "old" else ""
        plan.add(
            f"write {path}{over}",
            lambda: _put(host, path, with_checksum(content)),
            units=path != SYSUSERS,
        )
    if state != "changed":
        if _is_ours(host, new):
            plan.add(f"remove {new}", lambda: _remove(host, new))
        return True
    again = "run this command again" + (" with --with-hook" if hook else "")
    if host.at(path).is_symlink():
        plan.notes.append(
            f"{path} is a link (a masked unit?), so it is left as it is. To have the file of "
            f"monaitoring, remove the link and {again}."
        )
        return False
    if _state(host, new, content) != "current":
        plan.add(f"write {new} (the new version)", lambda: _put(host, new, with_checksum(content)))
    own = " Put your own changes in with `sudo systemctl edit monaitoring`." if path == UNIT else ""
    plan.notes.append(
        f"{path} is not what monaitoring writes (you changed it, or it is from an older version "
        f"of the docs), so it is left as it is; the new version is in {new}.{own} To use the new "
        f"version, delete {path} and {again}."
    )
    return False


def _plan_mask(host: Host, plan: Plan, path: str) -> bool:
    link = host.at(path)
    if not os.path.lexists(link):
        plan.add(
            f"link {path} to /dev/null (so that monaitoring does not report itself)",
            lambda: _mask(host, path),
            units=True,
        )
        return True
    if _is_null_link(link):
        return True
    plan.notes.append(
        f"{path} is a file of yours, so the drop-in for all services is not installed: "
        "monaitoring would report itself. Rename your file and run this command again."
    )
    return False


def plan_install(
    host: Host,
    *,
    with_hook: bool,
    config: bytes | None = None,
    files: Sequence[tuple[str, bytes]] = (),
) -> Plan:
    """What is left to do. Reads only. `config` (from `init`) is written in place of the
    example, after `files`, its secret files; both 0640 and of the service's group."""
    plan = Plan()
    who = host.account()
    _plan_file(host, plan, SYSUSERS, packaged("systemd/monaitoring.sysusers.conf"))
    if who is None or not who.journal:
        plan.add(
            f"create the user and group {SERVICE_USER}, a reader of the system log",
            _call(host, "systemd-sysusers", SYSUSERS),
        )

    if config is not None:
        _plan_config(host, plan, config, files)
    elif not os.path.lexists(host.at(CONFIG)):

        def write_config() -> None:
            made = host.account()
            if made is None:
                raise InstallError(f"there is still no user {SERVICE_USER}")
            example = packaged("monaitoring.yaml")
            _put(host, CONFIG, example, 0o640, made.gid, new_only=True)

        plan.add(
            f"write {CONFIG} (the example: it sends nothing until you fill it in)", write_config
        )
    elif who is not None and (closed := closed_at(host, CONFIG, 4, who)):
        plan.notes.append(
            f"the user {SERVICE_USER} cannot read {closed}; run `sudo chgrp {SERVICE_USER} "
            f"{CONFIG}`, `sudo chmod 0640 {CONFIG}` and `sudo chmod 0755 /etc/monaitoring`."
        )

    _plan_file(host, plan, UNIT, _unit_file(host, SERVICE))
    masked = _plan_mask(host, plan, MASK)
    hooked = with_hook or os.path.lexists(host.at(DROPIN))
    if hooked or os.path.lexists(host.at(REPORT)):
        _plan_file(host, plan, REPORT, _unit_file(host, "monaitoring-report@.service"), hook=True)
    if hooked:
        masked = _plan_mask(host, plan, REPORT_MASK) and masked
        # A linked report unit is masked or gone (there is a note): nothing could report.
        usable = masked and not host.at(REPORT).is_symlink()
        if usable or os.path.lexists(host.at(DROPIN)):
            dropin = packaged("systemd/service.d/10-monaitoring.conf")
            _plan_file(host, plan, DROPIN, dropin, hook=True)

    _plan_start(host, plan, new_config=config is not None)
    return plan


def _plan_config(host: Host, plan: Plan, config: bytes, files: Sequence[tuple[str, bytes]]) -> None:
    def write() -> None:
        made = host.account()
        if made is None:
            raise InstallError(f"there is still no user {SERVICE_USER}")
        path = host.at(CONFIG)
        example = os.path.lexists(path) and _read(path) == packaged("monaitoring.yaml")
        if os.path.lexists(path) and not example:
            raise InstallError(f"there is a config at {CONFIG} now; it was not changed")
        for name, content in files:
            put_own_file(host, name, content, 0o640, made.gid)
        _put(host, CONFIG, config, 0o640, made.gid, new_only=not example)

    # `units`: the service has to be restarted, also by a later run when this one is stopped.
    plan.add(f"write {CONFIG}" + (" and its secrets" if files else ""), write, units=True)


def _plan_start(host: Host, plan: Plan, *, new_config: bool = False) -> None:
    changed = any(s.units for s in plan.steps) or os.path.lexists(host.at(MARKER))
    masked = _is_null_link(host.at(UNIT))  # it cannot be started
    if changed:
        reload = _call(host, "systemctl", "daemon-reload")

        def reload_only() -> None:
            reload()
            _remove(host, MARKER)  # no restart follows

        plan.add("reload systemd (daemon-reload)", reload_only if masked else reload)
    if masked:
        return
    if not _enabled(host):
        plan.add(
            "enable monaitoring, so that it starts with the computer",
            _call(host, "systemctl", "enable", SERVICE),
        )
    why = ""
    if not _active(host):
        verb = "start"
    else:
        verb = "restart"
        answer = host.health(base_url(host))
        if new_config:
            why = "your new config"
        elif changed:
            why = "the unit files changed"
        elif answer and answer["version"] != __version__:
            running = Redactor()(str(answer["version"]))[:40]
            why = f"it runs version {running}, installed is {__version__}"
        elif _is_ours(host, UNIT) and _other_python(host):
            why = "it still runs on the Python from before the update"
        else:
            return

    def restart() -> None:
        # A service that failed too often is not started again until this.
        _systemctl(host, "reset-failed", SERVICE)
        _call(host, "systemctl", "restart", SERVICE, timeout=90)()
        _remove(host, MARKER)

    plan.add(f"{verb} monaitoring" + (f" ({why})" if why else ""), restart)


# -- uninstall --------------------------------------------------------------------------------


def plan_uninstall(host: Host) -> Plan:
    """What there is to remove. Reads only."""
    plan = Plan()

    def remove(path: str, do: Callable[[Host, str], None] = _remove) -> None:
        plan.add(f"remove {path}", lambda: do(host, path), units=path != SYSUSERS)

    unit = host.at(UNIT)
    there = os.path.lexists(unit) and not _is_null_link(unit)
    if there and (_enabled(host) or not _stopped(host)):
        plan.add(
            "stop monaitoring, and no longer start it with the computer",
            _call(host, "systemctl", "disable", "--now", SERVICE, timeout=90),
        )
    elif not there and not _stopped(host):
        plan.add("stop monaitoring", _call(host, "systemctl", "stop", SERVICE, timeout=90))

    def ours(path: str, content: bytes) -> None:
        state = _state(host, path, content)
        if state in ("current", "old"):
            remove(path, _remove_in_folder if path == DROPIN else _remove)
        elif state == "changed":
            plan.notes.append(
                f"{path} is not what monaitoring writes (you changed it, or it is from an older "
                f"version of the docs), so it is left there; `sudo rm {path}` removes it."
            )
        if _is_ours(host, f"{path}.new"):
            remove(f"{path}.new")

    # First: without the report unit and the masks it would break other services.
    dropin = packaged("systemd/service.d/10-monaitoring.conf")
    changed = _state(host, DROPIN, dropin) == "changed"
    if changed and b"monaitoring-report@" in _through_links(host.at(DROPIN)):
        old, number = f"{DROPIN}.old", 0
        while os.path.lexists(host.at(old)):  # one that was kept before stays too
            number += 1
            old = f"{DROPIN}.old.{number}"
        plan.add(
            f"rename {DROPIN} to {old} (you changed it; as it is, every service of this computer "
            "would try to report to monaitoring)",
            lambda: os.replace(host.at(DROPIN), host.at(old)),
            units=True,
        )
        plan.notes.append(f"your changed drop-in is kept as {old}; systemd does not read it.")
        if _is_ours(host, f"{DROPIN}.new"):
            remove(f"{DROPIN}.new")
    else:
        ours(DROPIN, dropin)
    ours(REPORT, _unit_file(host, "monaitoring-report@.service"))
    for mask in (REPORT_MASK, MASK):
        if _is_null_link(host.at(mask)):
            remove(mask, _remove_in_folder)
    ours(UNIT, _unit_file(host, SERVICE))
    ours(SYSUSERS, packaged("systemd/monaitoring.sysusers.conf"))

    if any(s.units for s in plan.steps) or os.path.lexists(host.at(MARKER)):

        def reload() -> None:
            _call(host, "systemctl", "daemon-reload")()
            _remove(host, MARKER)

        plan.add("reload systemd (daemon-reload)", reload)
    return plan


KEPT = f"""Never removed by this command: your config (/etc/monaitoring), the history of incidents
({SYSTEM_STATE_DIR}) and the user {SERVICE_USER}. To delete them too:
  sudo rm -rf /etc/monaitoring {SYSTEM_STATE_DIR}
  sudo userdel {SERVICE_USER}
"""
_REMOVE_PROGRAM = """To remove the program and its Python, if you installed it as the docs say:
  sudo env UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python UV_TOOL_DIR=/opt/monaitoring/tool \\
    UV_TOOL_BIN_DIR=/usr/local/bin /usr/local/bin/uv tool uninstall monaitoring
  sudo rm -rf /opt/monaitoring"""


def kept(host: Host) -> str:
    """What is left after a removal of the service, and how to remove that too."""
    # The removal of the package runs this, and `apt purge` deletes the rest afterwards.
    if os.environ.get("MONAITORING_PACKAGE_SCRIPT"):
        return f"This step keeps your config, the history of incidents and the user {SERVICE_USER}."
    match host.package_kind():
        case "deb":
            return f"{KEPT}To remove the program: sudo apt remove monaitoring"
        case "rpm":
            return f"{KEPT}To remove the program: sudo dnf remove monaitoring"
    return KEPT + _REMOVE_PROGRAM


# -- doing it ---------------------------------------------------------------------------------


def apply(host: Host, plan: Plan) -> None:
    marked = False
    for step in plan.steps:
        try:
            if step.units and not marked:
                _put(host, MARKER, b"")
                marked = True
            step.do()
        except OSError as exc:
            raise InstallError(
                f"could not {step.text}: {exc}. Correct this, then run the same command again."
            ) from None


def wait_until_it_answers(host: Host) -> str | None:
    """None when the service answers and stays; else what is wrong. At most `WAIT_S`."""
    base = base_url(host)
    deadline = host.monotonic() + WAIT_S
    while host.monotonic() < deadline:
        # Something else may answer on the port while the service fails: it must be active,
        # and still the same process a moment later.
        if host.health(base) is not None and _active(host):
            pid = _pid(host)
            host.sleep(STABLE_S)
            answer = host.health(base)
            if answer is not None and _active(host) and _pid(host) == pid:
                if answer.get("status") != "ok":
                    why = answer.get("reason") or "log in to the dashboard to see why"
                    reason = Redactor()(str(why))[:500]
                    print(f"monaitoring runs, but says that something is wrong: {reason}")
                return None
        host.sleep(1)
    return f"monaitoring did not answer at {base} within {WAIT_S:.0f} s"


def not_answering(host: Host, problem: str) -> str:
    return (
        f"monaitoring: {problem}. The last lines of its log:\n{_log_tail(host)}\n"
        f"Everything is left in place. Correct what the log says (the config is "
        f"{CONFIG}), then run `sudo systemctl restart monaitoring` and `sudo {host.program} "
        "install-service` again."
    )


def _log_tail(host: Host) -> str:
    try:
        result = host.run(["journalctl", "-u", "monaitoring", "-n", "20", "--no-pager"], 20)
    except InstallError as exc:
        return f"(the log cannot be read: {exc})"
    redact = Redactor()
    return "\n".join(redact(line)[:500] for line in result.out.splitlines()[-20:])


def _confirmed() -> bool:
    if sys.stdin is None or not sys.stdin.isatty():
        raise InstallError(
            "there is no terminal to ask you; add --yes to do it without a question, or "
            "--dry-run to only see the list"
        )
    print("Do this? [y/N] ", end="", flush=True)
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def command(host: Host, *, with_hook: bool, dry_run: bool, yes: bool, uninstall: bool) -> int:
    flags = "".join(
        f" {flag}"
        for flag, on in (("--with-hook", with_hook), ("--yes", yes), ("--uninstall", uninstall))
        if on
    )
    try:
        check_host(host, need_root=not dry_run, again=f"sudo {host.program} install-service{flags}")
        if not uninstall:
            check_program(host)
            check_config(host)
        plan = plan_uninstall(host) if uninstall else plan_install(host, with_hook=with_hook)
        if plan.steps:
            print("This is what will be done:")
            for step in plan.steps:
                print(f"  - {step.text}")
        else:
            print("nothing to do")
        for note in plan.notes:
            print(f"note: {note}")
        if dry_run:
            return 0
        if plan.steps:
            if not yes and not _confirmed():
                print("nothing was changed")
                return 1
            apply(host, plan)
        if uninstall:
            print(kept(host))
            return 0
        if _is_null_link(host.at(UNIT)):
            return 0
        sys.stdout.flush()
        if problem := wait_until_it_answers(host):
            print(not_answering(host, problem), file=sys.stderr)
            return 1
    except InstallError as exc:
        print(f"monaitoring: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:  # while looking: a folder that may not be read, a broken disk
        then = "run it with sudo" if host.euid != 0 else "correct this and run it again"
        print(
            f"monaitoring: cannot look at {exc.filename}: {exc.strerror}; {then}",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("\nmonaitoring: stopped; run the command again to finish", file=sys.stderr)
        return 130
    print(
        f"Dashboard: {base_url(host)} (from another computer: {DOCS}#home-network)\n"
        f"Admin key: sudo cat {_admin_key(host)}\n"
        f"Test message: sudo {host.program} check-config --send-test {CONFIG}\n"
        f"Config: {CONFIG}; after a change: sudo systemctl restart monaitoring\n"
        f"Check it at any time: sudo {host.program} doctor"
    )
    example = os.path.lexists(host.at(CONFIG)) and _through_links(host.at(CONFIG)) == packaged(
        "monaitoring.yaml"
    )
    if example:
        print(f"Or let it ask you the questions: sudo {host.program} init")
    return 0
