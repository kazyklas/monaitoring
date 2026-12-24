"""Command line: `monaitoring run|demo|check-config|health|report|gen-token` and `--version`."""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import logging
import os
import re
import secrets
import signal
import string
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .config import (
    SYSTEM_STATE_DIR,
    Config,
    ConfigError,
    ServerOptions,
    load_config,
    load_server_address,
    server_options,
)

DEFAULT_URL = "http://127.0.0.1:9130"
MAX_REASON = 300  # characters of the server's answer in the error of `report`
SERVICE_CONFIG = Path("/etc/monaitoring")  # a config in here belongs to an installed service
STOPPED_BY_HAND = 130  # Ctrl+C, as the shell says it

log = logging.getLogger(__name__)


def server_config(app: Any, config: Config, *, port: int | None = None) -> Any:
    """The one place that decides how uvicorn is run, so tests exercise the real settings."""
    import uvicorn

    return uvicorn.Config(
        app,
        host=config.server.listen,
        port=config.server.port if port is None else port,
        log_level="info",
        # Never let X-Forwarded-For replace the peer address: auth.trusted_proxies must be
        # checked against the real TCP peer (see auth.py).
        proxy_headers=False,
        # Open dashboards hold a live-update stream (SSE) forever; without a limit a stop
        # would wait for every browser tab to go away.
        timeout_graceful_shutdown=3,
    )


def configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    from .notifiers import silence_http_request_logs  # lazy: `report` must stay light

    silence_http_request_logs()


def _can_use(folder: Path) -> bool:
    """Whether we can keep the data in `folder`: it is ours to write, or we can make it."""
    database = folder / "monaitoring.db"
    try:
        if folder.is_dir():
            return os.access(folder, os.R_OK | os.W_OK | os.X_OK) and (
                not database.exists() or os.access(database, os.R_OK | os.W_OK)
            )
        if folder.exists() or folder.is_symlink():
            return False
        above = next(p for p in folder.parents if p.exists())
        return above.is_dir() and os.access(above, os.W_OK | os.X_OK)
    except OSError:
        return False


def _own_folder(config: Path | None) -> Path | None:
    """Where a normal user who tries `monaitoring run` can keep the data, when the system's
    folder cannot be used. None for root and for the config of an installed service: there
    the reason has to be shown."""
    if os.geteuid() == 0 or _can_use(SYSTEM_STATE_DIR):
        return None
    if config is not None and Path(os.path.abspath(config)).is_relative_to(SERVICE_CONFIG):
        return None
    base = os.environ.get("XDG_STATE_HOME", "")
    if not os.path.isabs(base):  # the XDG rule: a relative path counts as not set
        home = os.path.expanduser("~")
        if not os.path.isabs(home):
            return None
        base = os.path.join(home, ".local", "state")
    folder = Path(base) / "monaitoring"
    return folder if _can_use(folder) else None


def missing_image_config(path: Path | None) -> bool:
    """Whether `path` is the config of the container image and nobody has written it: the
    image starts with the defaults then. Any other path, and a config that is there but
    cannot be used, is an error as ever."""
    expected = os.environ.get("MONAITORING_IMAGE_CONFIG")
    if path is None or not expected or path != Path(expected):
        return False
    try:
        path.lstat()  # not stat: a link to nothing is a mistake of somebody
    except FileNotFoundError:
        return True
    except OSError:
        pass
    return False


def _load_for_run(args: argparse.Namespace) -> Config:
    options = ServerOptions(
        state_dir=args.state_dir, port=args.port, fallback_state_dir=_own_folder(args.config)
    )
    with server_options(options):
        config = load_config(args.config)
    if options.fell_back:
        folder = config.server.state_dir
        with contextlib.suppress(OSError):  # the start says what is wrong with it
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        log.warning(
            "this user cannot use %s; keeping the data in %s (choose with --state-dir)",
            SYSTEM_STATE_DIR,
            folder,
        )
    return config


def _serve(server: Any, app: Any, sockets: Any) -> int:
    """Run until SIGTERM or Ctrl+C, and say which it was with the exit code.

    In place of uvicorn's own handler: that one sends itself the signal again after the stop,
    which ends in a trace (Ctrl+C) or in a death by SIGTERM. And at a second Ctrl+C it skips
    the shutdown, with another trace and the database left open. A stop takes seconds anyway.
    """
    stopped_by: list[int] = []

    def stop(sig: int, frame: object = None) -> None:
        stopped_by.append(sig)
        server.should_exit = True

    server.handle_exit = stop
    shutdown = server.shutdown

    async def end_live_streams_first(sockets: Any = None) -> None:
        # An open dashboard holds a stream for ever; cut off, it is logged with a trace.
        app.state.monitor.bus.close()
        await shutdown(sockets=sockets)

    server.shutdown = end_live_streams_first
    before = signal.signal(signal.SIGTERM, stop)  # until uvicorn takes the signals over
    try:
        server.run(sockets=sockets)
    finally:
        signal.signal(signal.SIGTERM, before)
    return STOPPED_BY_HAND if signal.SIGINT in stopped_by else 0


def _run(args: argparse.Namespace) -> int:
    import asyncio
    import faulthandler

    from .watchdog import Watchdog

    faulthandler.enable()  # systemd's watchdog ends a hanging program with SIGABRT
    # First of all: a start that takes long must not look like a hang.
    watchdog = Watchdog.from_environment()
    if watchdog is not None:
        watchdog.start()

    import uvicorn

    from . import listener
    from .app import create_app
    from .storage_alarm import open_store

    configure_logging()
    missing = args.config if missing_image_config(args.config) else None
    if missing is not None:
        log.warning(
            "there is no config file %s; starting with the defaults, which send no messages. "
            "Put config.yaml into the mounted folder and restart the container",
            missing,
        )
        args.config = None
    config = _load_for_run(args)
    try:
        # Before the database and the monitor: a port that is taken ends the start at once.
        sockets = listener.open_sockets(config.server)
        try:
            stopped_by: list[signal.Signals] = []
            try:
                store, told = asyncio.run(open_store(config, stopped_by=stopped_by))
            except asyncio.CancelledError:  # stopped while waiting for the database
                return STOPPED_BY_HAND if signal.SIGINT in stopped_by else 0
            try:
                listener.start_listening(sockets)
            except listener.ListenError:
                store.close()
                raise
            log.info("dashboard and API: %s", " and ".join(listener.urls(sockets)))
            app = create_app(
                config, store=store, told=told, watchdog=watchdog, missing_config=missing
            )
            return _serve(uvicorn.Server(server_config(app, config)), app, sockets)
        finally:
            listener.close(sockets)
    except listener.ListenError as exc:
        print(f"monaitoring: {exc}", file=sys.stderr)
        return 1
    return 0


def _demo(args: argparse.Namespace) -> int:
    from .demo import run  # lazy: `report` must stay light

    configure_logging()
    return run(args.listen, args.port, args.at)


def _check_config(args: argparse.Namespace) -> int:
    from . import listener
    from .nixos_repo import NO_GIT, git_available  # lazy: `report` must stay light

    warned = _Warnings()
    package = logging.getLogger(__package__)
    package.addHandler(warned)  # what loading the config warns about
    try:
        config = load_config(args.config)
        if config.nixos.enabled and not git_available():
            # A warning, not a failure: check-config may run where the service does not (a CI
            # job, a shell without the unit's PATH), and the config itself is valid.
            package.warning("nixos.enabled: %s", NO_GIT)
        _report_redact_files(config)
        for problem in listener.problems(config.server):
            package.warning("%s", problem)
    finally:
        package.removeHandler(warned)
    count = warned.count
    plural = "" if count == 1 else "s"
    print(f"config ok, but {count} warning{plural} (see above)" if count else "config ok")
    return 0


class _Warnings(logging.Handler):
    """Prints each warning to standard error and counts them, for check-config."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.count = 0

    def emit(self, record: logging.LogRecord) -> None:
        self.count += 1
        print(f"monaitoring: warning: {record.getMessage()}", file=sys.stderr)


def _report_redact_files(config: Config) -> None:
    """What each file of `redact.files` removes, so that nobody trusts a file that does
    nothing. Names only, never values."""
    from .redact import read_redact_file

    for path in config.redact.files:
        found = read_redact_file(path, config.redact.values_from_all_keys)
        if found.problem:
            # Not an error: check-config may run as a user who cannot read the service's files.
            log.warning(
                "redact.files: %s %s; run check-config as the service's user to check this file",
                path,
                found.problem,
            )
        else:
            print(f"redact: {path.name}: {found.summary()}")


def _read_hook_token(args: argparse.Namespace) -> str:
    # `dest="hook_file"`: it holds a path, and error texts may name it.
    if args.hook_file:
        path = Path(args.hook_file)
        next_step = "check that monaitoring runs, and run this command as its user"
    elif credentials := os.environ.get("CREDENTIALS_DIRECTORY"):
        # A report unit from before --token-file: systemd was to put a copy there.
        path = Path(credentials) / "monaitoring-hook"
        next_step = "copy the current monaitoring-report@.service, which reads the file itself"
    else:
        raise ConfigError("no hook token: pass --token-file or run under LoadCredential=")
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError) as exc:
        why = exc.strerror if isinstance(exc, OSError) else "it is not text"
        raise ConfigError(
            f"cannot read the hook token {path}: {why}. monaitoring creates the token at its "
            f"first start; {next_step}."
        ) from exc


def _base_url(args: argparse.Namespace) -> str:
    """Where to reach monaitoring: --url, $MONAITORING_URL, config listen/port, or default.

    Only `server.listen` and `server.port` are read. A config that cannot be read or has a
    bad `server:` section is not fatal: the report still goes to the default address, with
    a warning, because a lost failure report is worse than a wrong guess (which fails loudly).
    """
    if args.url:
        return str(args.url)
    if os.environ.get("MONAITORING_URL"):
        return os.environ["MONAITORING_URL"]
    if args.config:
        return _config_url(Path(args.config), "report")
    return DEFAULT_URL


def _config_url(path: Path, command: str) -> str:
    """The local address of the monitor that runs with this config."""
    if missing_image_config(path):
        return DEFAULT_URL
    try:
        server = load_server_address(path)
    except ConfigError as exc:
        why = exc.short.rstrip(".")
        print(f"monaitoring {command}: {why}; trying {DEFAULT_URL}", file=sys.stderr)
        return DEFAULT_URL
    return server.local_url()


def _health(args: argparse.Namespace) -> int:
    """Exit 0 when the local monitor answers `ok`: the container image's HEALTHCHECK."""
    base = _config_url(args.config, "health") if args.config else DEFAULT_URL
    request = urllib.request.Request(f"{base}/api/health")
    # No proxy: Podman passes the host's http_proxy into containers.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=4):
            return 0
    except urllib.error.HTTPError as exc:  # 503: degraded, and the answer says why
        print(f"monaitoring health: {_reason(exc) or exc}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as exc:
        print(f"monaitoring health: {exc}", file=sys.stderr)
        return 1


def _reason(answer: urllib.error.HTTPError) -> str | None:
    """The `reason` of a degraded health answer, if it is one of ours."""
    try:
        reason = json.loads(answer.read(64 * 1024)).get("reason")
    except (OSError, ValueError, AttributeError):
        return None
    return " ".join(reason.split()) if isinstance(reason, str) else None


def _report(args: argparse.Namespace) -> int:
    """Called by `OnFailure=`: tell the running monaitoring that a unit failed.

    Standard library only, so it works on hosts without curl (NixOS, minimal images).
    """
    token = _read_hook_token(args)
    base = _base_url(args).rstrip("/")
    unit = urllib.parse.quote(args.unit, safe="")
    # How it ended: systemd (251 and newer) tells the unit that OnFailure= starts.
    ended = {
        name: value
        for name, variable in (
            ("result", "MONITOR_SERVICE_RESULT"),
            ("exit_code", "MONITOR_EXIT_CODE"),
            ("exit_status", "MONITOR_EXIT_STATUS"),
        )
        if (value := os.environ.get(variable))
    }
    query = f"?{urllib.parse.urlencode(ended)}" if ended else ""
    shown = re.sub(r"//[^/@]*@", "//", base)  # never a password of --url
    try:
        request = urllib.request.Request(
            f"{base}/internal/unit-failed/{unit}{query}",
            method="POST",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(request, timeout=10) as resp:  # noqa: S310 (http, by design)
            return 0 if resp.status < 300 else 1
    except urllib.error.HTTPError as exc:
        why = _refusal(exc, token)
        print(f"monaitoring report: {shown} answered {exc.code}: {why}", file=sys.stderr)
    except (OSError, http.client.HTTPException) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        print(
            f"monaitoring report: cannot reach {shown}: {reason}; is monaitoring running?",
            file=sys.stderr,
        )
    except ValueError:  # its text can quote the header, and with it the token
        print(
            f"monaitoring report: cannot send to {shown}: check that the address starts with "
            "http:// or https:// and that the token file holds only the token",
            file=sys.stderr,
        )
    return 1


def _refusal(answer: urllib.error.HTTPError, token: str) -> str:
    """What the server said, as one short line without secrets."""
    from .redact import Redactor

    try:
        text = answer.read(64 * 1024).decode(errors="replace")
    except (OSError, http.client.HTTPException):
        return str(answer.reason)
    with contextlib.suppress(ValueError, KeyError, TypeError, RecursionError):
        text = str(json.loads(text)["detail"])
    if token:
        text = text.replace(token, "[redacted]")
    text = "".join(c if c.isprintable() else " " for c in Redactor()(text))
    return " ".join(text.split())[:MAX_REASON] or str(answer.reason)


def _gen_token(args: argparse.Namespace) -> int:
    if args.topic:
        # 12 characters of a-z0-9 (62 bits). Anyone who knows an ntfy.sh topic can read it.
        alphabet = string.ascii_lowercase + string.digits
        print("https://ntfy.sh/mon-" + "".join(secrets.choice(alphabet) for _ in range(12)))
    else:
        print(secrets.token_urlsafe(32))
    return 0


def _port(text: str) -> int:
    if not (text.isascii() and text.isdigit() and 1 <= int(text) <= 65535):
        raise argparse.ArgumentTypeError(f"{text!r} is not a port; write a number from 1 to 65535")
    return int(text)


def _folder(text: str) -> Path:
    if not text:  # Path("") would be the folder we happen to be in
        raise argparse.ArgumentTypeError("write the path of a folder")
    return Path(text)


def _time(text: str) -> datetime:
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a time") from None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="monaitoring")
    parser.add_argument("--version", action="version", version=f"monaitoring {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    run = sub.add_parser("run", help="run the monitor")
    run.add_argument("--config", type=Path, default=None, help="path to the YAML config")
    run.add_argument(
        "--state-dir", type=_folder, default=None, help="folder for the data (wins over the config)"
    )
    run.add_argument(
        "--port", type=_port, default=None, help="port of the dashboard (wins over the config)"
    )
    run.set_defaults(func=_run)

    demo = sub.add_parser(
        "demo", help="show the dashboard with made-up data; watches and sends nothing"
    )
    demo.add_argument("--listen", default="127.0.0.1", help="address (default: 127.0.0.1)")
    demo.add_argument("--port", type=_port, default=9131, help="port (default: 9131)")
    # For scripts/screenshots.mjs: the clock stands at this time, and nothing new happens.
    demo.add_argument("--at", type=_time, default=None, help=argparse.SUPPRESS)
    demo.set_defaults(func=_demo)

    check = sub.add_parser("check-config", help="validate a config file and exit")
    check.add_argument("config", type=Path)
    check.set_defaults(func=_check_config)

    health = sub.add_parser("health", help="exit 0 if the running monitor answers ok")
    health.add_argument("--config", type=Path, default=None, help="its config (for listen/port)")
    health.set_defaults(func=_health)

    report = sub.add_parser("report", help="report a failed unit (used by OnFailure=)")
    report.add_argument("unit")
    report.add_argument("--url", default=None, help=f"monaitoring base URL (default {DEFAULT_URL})")
    report.add_argument("--config", default=None, help="monaitoring config (for listen/port)")
    report.add_argument(
        "--token-file", dest="hook_file", default=None, help="file holding the hook token"
    )
    report.set_defaults(func=_report)

    token = sub.add_parser("gen-token", help="print a random token for an app")
    token.add_argument("--topic", action="store_true", help="print a random ntfy.sh topic URL")
    token.set_defaults(func=_gen_token)

    args = parser.parse_args(argv)
    if args.cmd is None:
        parser.print_help(sys.stderr)
        sys.exit(2)
    try:
        code = args.func(args)
    except KeyboardInterrupt:  # Ctrl+C, also during the start: no trace
        code = STOPPED_BY_HAND
    except ConfigError as exc:
        print(f"monaitoring: {exc}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
