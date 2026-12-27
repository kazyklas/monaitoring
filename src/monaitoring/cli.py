"""Command line: `monaitoring run|demo|check-config|eval|health|report|job|backup|restore|
pause|resume|gen-token|init|install-service|doctor` and `--version`."""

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
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import __version__
from .config import (
    JOB_NAME,
    SYSTEM_STATE_DIR,
    Config,
    ConfigError,
    ProviderConfig,
    ServerConfig,
    ServerOptions,
    default_state_dir,
    job_duration,
    load_admin_file,
    load_config_document,
    load_hook_file,
    load_server_address,
    server_options,
)
from .files import read_secret_file

if TYPE_CHECKING:
    import httpx

    from .config_errors import Document
    from .evaluate import Run
    from .redact import Redactor
    from .references import Problem, References

SERVICE_USER = "monaitoring"  # as in references.py, which is imported late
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


def _load_for_run(args: argparse.Namespace) -> tuple[Config, Document | None]:
    options = ServerOptions(
        state_dir=args.state_dir, port=args.port, fallback_state_dir=_own_folder(args.config)
    )
    with server_options(options):
        config, document = load_config_document(args.config)
    if options.fell_back:
        folder = config.server.state_dir
        with contextlib.suppress(OSError):  # the start says what is wrong with it
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        log.warning(
            "this user cannot use %s; keeping the data in %s (choose with --state-dir)",
            SYSTEM_STATE_DIR,
            folder,
        )
    return config, document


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
    from .hostzone import HostZone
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
    config, document = _load_for_run(args)
    # Before the first message, also one about the database. A bus that does not answer
    # holds the start for a second; it is asked again when the program runs.
    zone = HostZone()
    asyncio.run(zone.apply(wait_s=1))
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
                config,
                store=store,
                told=told,
                watchdog=watchdog,
                missing_config=missing,
                zone=zone,
                references=_references(args, config, document, missing),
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


def _references(
    args: argparse.Namespace, config: Config, document: Document | None, missing: Path | None
) -> References:
    from .references import References

    # A relative folder from the command line is meant relative to where it was typed.
    skip = ("server.state_dir",) if args.state_dir else ()
    return References(config, args.config, document, skip, missing)


def _check_config(args: argparse.Namespace) -> int:
    warned = _Warnings()
    package = logging.getLogger(__package__)
    package.addHandler(warned)  # what loading the config warns about
    try:
        config, document = load_config_document(args.config, check_rights=not args.no_files)
        problems = _problems(args, config, document)
    except ConfigError:
        for level, text in warned.lines:  # an unknown key may be the reason
            print(f"monaitoring: {level}: {text}", file=sys.stderr)
        raise
    finally:
        package.removeHandler(warned)
    found: dict[str, list[str]] = {"error": [], "warning": [], "hint": []}
    for level, text in warned.lines:
        found[level].append(text)
    for problem in problems:
        found[problem.level].append(problem.shown(args.config))
    for level, texts in found.items():
        for text in texts:
            print(f"monaitoring: {level}: {text}", file=sys.stderr)
    sys.stderr.flush()
    _report_links(config, open_files=not args.no_files)
    sys.stdout.flush()
    failed = _send_tests(config) if args.send_test else 0

    wrong, warnings = len(found["error"]), len(found["warning"])
    parts = []
    if wrong:
        parts.append(f"{wrong} thing{'' if wrong == 1 else 's'} in it cannot work")
    if failed:
        parts.append(f"{failed} test{'' if failed == 1 else 's'} failed")
    if parts:
        print(f"the config can be read, but {' and '.join(parts)} (see above)")
        return 1
    if not warnings:
        print("config ok")
        return 0
    strict = "; with --strict this is a failure" if args.strict else ""
    print(f"config ok, but {warnings} warning{'' if warnings == 1 else 's'} (see above){strict}")
    return 1 if args.strict else 0


def _problems(args: argparse.Namespace, config: Config, document: Document | None) -> list[Problem]:
    """Becomes the user whose rights count, then looks at what the config names."""
    # Imported before root is given up: that user may not be able to read this program.
    from . import clients, listener, notifiers, providers, redact  # noqa: F401
    from .nixos_repo import NO_GIT, git_available  # lazy: `report` must stay light
    from .references import Problem, StillRoot, become, check_references, user_to_check_as

    package = logging.getLogger(__package__)
    path = Path(os.path.abspath(args.config))
    found: list[Problem] = []
    if not args.no_files:
        regular = os.path.isfile(path)  # asked as who we are now; a pipe has no such rights
        user = user_to_check_as(args.as_user)
        if user is not None:
            try:
                become(user)
            except StillRoot:
                if args.as_user is not None:
                    raise
                print(
                    f"checking the files as root: it may not become the user {user.name} here. "
                    "That user may not be able to read them.",
                    flush=True,
                )
            else:
                os.environ["HOME"] = user.home
                print(f"checking the files with the rights of the user {user.name}", flush=True)
                if regular and not os.access(path, os.R_OK):
                    text = (
                        f"the user {user.name} may not read it, so monaitoring cannot start with "
                        "it; change its owner or rights, and those of the folders above it."
                    )
                    found.append(Problem("warning", "the config file", text))
        elif os.geteuid() == 0 and args.as_user is None:
            print(
                f"checking the files as root: there is no user {SERVICE_USER}. The service's "
                "user may not be able to read them; name it with --as-user.",
                flush=True,
            )
    found += check_references(config, files=not args.no_files, document=document)
    if not args.no_files:
        if config.nixos.enabled and not git_available():
            # A warning, not a failure: check-config may run where the service does not (a CI
            # job, a shell without the unit's PATH), and the config itself is valid.
            package.warning("nixos.enabled: %s", NO_GIT)
        _report_redact_files(config)
        # About the computer that runs the check, so not with --no-files either.
        for problem in listener.problems(config.server):
            package.warning("%s", problem)
    return found


def _send_tests(config: Config) -> int:
    """A test message through every channel and a tiny question to every model. Prints a
    line for each; returns how many failed."""
    import asyncio

    return asyncio.run(_tests(config))


async def _tests(config: Config) -> int:
    from .clients import new_client
    from .containers import own_addresses
    from .discovery import Discovery, dashboard_address
    from .notifiers import build_notifiers, send_test
    from .redact import Redactor

    folder = _scratch_folder(config.server.state_dir)
    if folder is None:
        print(
            "nothing was sent: the test needs a folder it can write to, and neither the "
            f"temporary folder of this computer nor {config.server.state_dir} is one"
        )
        return 1
    redact = Redactor.from_config(config)
    failed = 0
    home = os.environ.get("HOME", "")
    with folder as scratch:
        async with new_client() as send, new_client() as ai:
            os.environ["HOME"] = scratch
            try:
                notifiers = build_notifiers(config.notify, send)
                # The same address as the running monitor puts into its messages.
                discovery = Discovery(config.discovery, send)
                if config.server.public_url is None and discovery.enabled and notifiers:
                    try:
                        await discovery.refresh(config.probes)
                    except Exception as exc:  # an answer we do not understand: no link then
                        log.warning("the reverse proxy could not be read: %s", type(exc).__name__)
                url, _ = dashboard_address(config.server, discovery, own_addresses)
                results = await send_test(notifiers, "by check-config --send-test", redact, url)
            finally:
                os.environ["HOME"] = home
            for notifier, error in results:
                print(f"{notifier.name}: {error or 'ok'}", flush=True)
                failed += error is not None
            if not results:
                print("no channel to test: notify is empty")
            for tier, i, cfg in _models(config):
                name = f"AI {tier}" + (f" fallback {i}" if i else "")
                name += f" ({cfg.provider}, {cfg.model or 'default model'})"
                if why := _not_asked(cfg, config, home):
                    print(f"{name}: not asked: {why}", flush=True)
                    continue
                error = await _ask(cfg, config, ai, redact, scratch)
                print(f"{name}: {error or 'ok'}", flush=True)
                failed += error is not None
    return failed


def _models(config: Config) -> Iterator[tuple[str, int, ProviderConfig]]:
    """Every model of the config: the tier, 0 or the number of the fallback, the provider."""
    for tier, model in (
        ("default", config.models.default),
        ("escalation", config.models.escalation),
    ):
        for i, cfg in enumerate(model.chain() if model else []):
            yield tier, i, cfg


def _scratch_folder(state_dir: Path) -> tempfile.TemporaryDirectory[str] | None:
    """A folder for whatever a library keeps (Apprise, the claude CLI), removed after the
    test: nothing may be written among the files of the running service. In our container
    Docker has no writable /tmp, so there it is a folder of its own inside the data folder."""
    for place in (None, state_dir):
        with contextlib.suppress(OSError):
            return tempfile.TemporaryDirectory(prefix="monaitoring-test-", dir=place)
    return None


def _not_asked(cfg: ProviderConfig, config: Config, home: str) -> str | None:
    """Why a claude-code provider cannot be tried without writing where the service writes."""
    if cfg.provider != "claude-code" or cfg.api_key_file or cfg.api_key_env:
        return None
    folder = cfg.config_dir or (Path(home) / ".claude" if home else None)
    if folder is None:
        return None
    if folder.resolve().is_relative_to(config.server.state_dir.resolve()):
        return (
            "its login is in the data folder of monaitoring, and asking would write there; "
            "the first diagnosis shows whether it works."
        )
    with contextlib.suppress(OSError):
        if cfg.config_dir is not None and cfg.config_dir.stat().st_uid != os.geteuid():
            return "its config folder belongs to another user; run this as that user."
    return None


@contextlib.contextmanager
def _as_a_test(
    cfg: ProviderConfig, config: Config, scratch: str
) -> Iterator[tuple[ProviderConfig, ServerConfig]]:
    """A provider and server for a question outside the running service: nothing of it is
    written into the service's data folder."""
    server = config.server.model_copy(update={"state_dir": Path(scratch)})
    # The seed is not copied: that would write into the folder of the login.
    cfg = cfg.model_copy(update={"credentials_seed_file": None})
    home = os.environ.get("HOME", "")
    if cfg.api_key_file or cfg.api_key_env:
        os.environ["HOME"] = scratch
    try:
        yield cfg, server
    finally:
        os.environ["HOME"] = home


async def _ask(
    cfg: ProviderConfig,
    config: Config,
    client: httpx.AsyncClient,
    redact: Redactor,
    scratch: str,
) -> str | None:
    """One tiny question, with the provider's own time limit. What went wrong, or None."""
    from .providers import ProviderError, ask_for_a_word, build_provider

    try:
        with _as_a_test(cfg, config, scratch) as (cfg, server):
            await ask_for_a_word(build_provider(cfg, client, server=server, redact=redact))
    except ProviderError as exc:
        return redact(str(exc))
    except Exception as exc:  # the other providers are still to be asked
        log.error("the test of a model failed unexpectedly: %s", type(exc).__name__)
        return f"failed ({type(exc).__name__}); please report this as a bug"
    return None


def _eval(args: argparse.Namespace) -> int:
    import asyncio

    from .casefile import CaseError, read_case
    from .evaluate import Run, load_cases, preamble, report_json, report_text
    from .redact import Redactor

    config, _ = load_config_document(args.config)
    tier = 2 if args.escalation else 1
    name = "models.escalation" if args.escalation else "models.default"
    model = config.models.escalation if args.escalation else config.models.default
    if model is None:
        print(f"monaitoring: the config has no {name}; set one and try again", file=sys.stderr)
        return 1
    cases = load_cases()
    known = [c.name for c in cases]
    if args.case:
        if missing := [repr(name) for name in args.case if name not in known]:
            print(
                f"monaitoring: there is no case {', '.join(missing)}; "
                f"choose from: {', '.join(known)}",
                file=sys.stderr,
            )
            return 2
        cases = [c for c in cases if c.name in args.case]
    elif args.file:
        cases = []
    for path in args.file or ():
        # The path is the name in the report, so two files are two lines there.
        label, number = str(path), 1
        while label in known:
            number += 1
            label = f"{path} ({number})"
        known.append(label)
        try:
            cases.append(read_case(path, label))
        except CaseError as exc:
            print(f"monaitoring: {path}: {exc}", file=sys.stderr)
            return 2
    if why := _not_asked(model, config, os.environ.get("HOME", "")):
        print(
            f"monaitoring: cannot ask this model: {why.rstrip('.')}. To test it, use a copy "
            "of the config with `api_key_file` instead.",
            file=sys.stderr,
        )
        return 1
    redact = Redactor.from_config(config)
    run = Run(model, tier, cases, args.runs, redact, config.diagnosis, real=bool(args.file))
    print(preamble(run), file=sys.stderr, flush=True)
    if model.hosted() and not args.yes:
        if sys.stdin is None or not sys.stdin.isatty():
            print(
                "monaitoring: this model can cost money, and there is no terminal to ask you; "
                "start with --yes to go on",
                file=sys.stderr,
            )
            return 1
        print("Go on? [y/N] ", end="", file=sys.stderr, flush=True)
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            print("nothing was asked", file=sys.stderr)
            return 1

    stopped: str | None = None
    interrupted = False
    try:
        stopped = asyncio.run(_evaluate(run, config, redact))
    except KeyboardInterrupt:  # what is there so far is printed
        interrupted = True
    if stopped is not None:
        print(f"monaitoring: stopped, the model cannot be asked: {stopped}", file=sys.stderr)
    if run.answers:
        print(report_json(run) if args.json else report_text(run))
    if interrupted:
        return STOPPED_BY_HAND
    return 1 if stopped is not None else 0


async def _evaluate(run: Run, config: Config, redact: Redactor) -> str | None:
    """Ask every question of `run`. Why it had to stop, or None."""
    from .clients import new_client
    from .providers import build_provider

    cfg: ProviderConfig = run.model
    folder: contextlib.AbstractContextManager[str] = contextlib.nullcontext("")
    if cfg.provider == "claude-code":  # the CLI writes files of its own
        scratch_folder = _scratch_folder(config.server.state_dir)
        if scratch_folder is None:
            return (
                "it needs a folder it can write to, and neither the temporary folder nor "
                f"{config.server.state_dir} is one"
            )
        folder = scratch_folder
    with folder as scratch:
        server = config.server
        test: contextlib.AbstractContextManager[tuple[ProviderConfig, ServerConfig]]
        test = contextlib.nullcontext((cfg, server))
        if scratch:
            test = _as_a_test(cfg, config, scratch)
        with test as (cfg, server):
            async with new_client() as client:
                provider = build_provider(cfg, client, server=server, redact=redact)
                return await run.ask(
                    provider, lambda line: print(line, file=sys.stderr, flush=True)
                )


class _Warnings(logging.Handler):
    """Collects what is warned about, so that check-config can print it in order."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.lines: list[tuple[str, str]] = []

    def emit(self, record: logging.LogRecord) -> None:
        level = "error" if record.levelno >= logging.ERROR else "warning"
        self.lines.append((level, record.getMessage()))


def _report_links(config: Config, *, open_files: bool = True) -> None:
    """Where the links in messages lead. What is wrong with an address is said by
    references.py."""
    from .message_links import why_none  # lazy: `report` must stay light
    from .notifier_ids import notifier_names

    if not config.notify:
        return
    names = notifier_names(config.notify)
    for entry, name in zip(config.notify, names, strict=True):
        if entry.type == "ntfy" and entry.url_file and not open_files:
            continue  # whether it gets buttons depends on the address in the file
        why = why_none(entry, config.notify_rules)
        address = entry.base_url or config.server.public_url
        if why is None and not address:
            why = "the config names no address that people can open; set server.public_url"
        print(f"{name}: " + (f"no buttons: {why}" if why else "buttons Seen and Mute 8 h"))
    own = [name for n, name in zip(config.notify, names, strict=True) if n.base_url]
    but = f" (except {', '.join(own)}: own base_url)" if own else ""
    if url := config.server.public_url:
        print(f"messages link to {url}{but}")
    elif len(own) == len(names):
        print("messages link to the base_url of each channel")
    else:
        found = config.discovery
        proxies = [
            name
            for name, on in (("Caddy", found.caddy.enabled), ("Traefik", found.traefik.enabled))
            if on
        ]
        unless = (
            f", unless the settings of {' or '.join(proxies)} have exactly one address for "
            "monaitoring"
            if proxies
            else ""
        )
        print(f"messages have no link{but}{unless}: set server.public_url")


def _report_redact_files(config: Config) -> None:
    """What each file of `redact.files` removes, so that nobody trusts a file that does
    nothing. Names only, never values. What is wrong with a file is said by references.py."""
    from .redact import read_redact_file

    for path in config.redact.files:
        if not os.path.isfile(path) or not os.access(path, os.R_OK):  # never raises
            continue
        found = read_redact_file(path, config.redact.values_from_all_keys)
        if not found.problem:
            print(f"redact: {path.name}: {found.summary()}")


def _read_hook_token(args: argparse.Namespace) -> str:
    # `dest="hook_file"`: it holds a path, and error texts may name it.
    if args.hook_file:
        path = Path(args.hook_file)
        next_step = "check that monaitoring runs, and run this command as its user"
    elif credentials := os.environ.get("CREDENTIALS_DIRECTORY"):
        # A report unit from before --token-file: systemd was to put a copy there.
        path = Path(credentials) / "monaitoring-hook"
        next_step = (
            "run `monaitoring install-service --with-hook` as root: it writes the current "
            "report unit, or says what to do"
        )
    else:
        raise ConfigError("no hook token: pass --token-file or run under LoadCredential=")
    try:
        return read_secret_file(path)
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
        body = json.loads(answer.read(64 * 1024))
        status, reason = body.get("status"), body.get("reason")
    except (OSError, ValueError, AttributeError):
        return None
    if isinstance(reason, str):
        return " ".join(reason.split())
    # With `auth.read: login` the answer names no services.
    return "degraded; log in to the dashboard to see why" if status == "degraded" else None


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


def _pause_settings(args: argparse.Namespace) -> tuple[str, Path]:
    """(address of monaitoring, the file of the admin token) for `pause` and `resume`."""
    config: Path | None = args.config
    if config is None:
        image = os.environ.get("MONAITORING_IMAGE_CONFIG")
        config = Path(image) if image else SERVICE_CONFIG / "config.yaml"
        if not os.access(config, os.R_OK):
            config = None
    base = args.url or os.environ.get("MONAITORING_URL")
    admin_file = Path(args.admin_file) if args.admin_file else None
    if config is not None and not missing_image_config(config):
        base = base or _config_url(config, args.cmd)
        try:
            admin_file = admin_file or load_admin_file(config)
        except (ConfigError, OSError) as exc:
            why = getattr(exc, "short", exc)
            print(f"monaitoring {args.cmd}: cannot use {config}: {why}", file=sys.stderr)
    if admin_file is None:
        admin_file = default_state_dir() / "admin-token"
        own = _own_folder(args.config)
        if own is not None and (own / "admin-token").is_file():
            admin_file = own / "admin-token"
    return str(base or DEFAULT_URL).rstrip("/"), admin_file


def _ask_pause(args: argparse.Namespace, method: str, body: dict[str, Any] | None) -> Any:
    """The answer of `/api/pause`, or None with one line that says what to do."""
    from .jobwrap import NoRedirect  # lazy: `report` must stay light

    base, admin_file = _pause_settings(args)
    again = "resume" if args.cmd == "resume" else f"pause {args.minutes}"

    def say(text: str) -> None:
        print(f"monaitoring {args.cmd}: {text}", file=sys.stderr)

    try:
        admin_key = read_secret_file(admin_file)
    except (OSError, UnicodeError) as exc:
        why = exc.strerror if isinstance(exc, OSError) else "it is not text"
        # The full path: sudo's own PATH has no /usr/local/bin on RHEL and its clones.
        program = sys.argv[0] if os.path.isabs(sys.argv[0]) else "monaitoring"
        advice = "give the file with the admin token with --token-file"
        if isinstance(exc, PermissionError):
            advice = f"run it as root or as the user of the service: sudo {program} {again}"
        say(f"cannot read {admin_file}: {why}; {advice}")
        return None
    shown = re.sub(r"//[^/@]*@", "//", base)  # never a password of --url
    try:
        request = urllib.request.Request(
            f"{base}/api/pause",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {admin_key}",
                "Content-Type": "application/json",
            },
        )
        # The admin token is for this address alone: no proxy, no redirect is followed.
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=10) as resp:
            return json.loads(resp.read(64 * 1024))
    except urllib.error.HTTPError as exc:
        if method == "DELETE" and exc.code == 404:
            return {}
        if exc.code in (301, 302, 303, 307, 308):
            say(f"{shown} points to another address; give that one with --url")
            return None
        say(f"{shown} answered {exc.code}: {_refusal(exc, admin_key)}")
    except (OSError, http.client.HTTPException) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        say(f"cannot reach {shown}: {reason}; is monaitoring running?")
    except ValueError:  # its text can quote the header, and with it the token
        say(
            f"cannot use the answer of {shown}: check that --url is the address of monaitoring "
            "and that the token file holds only the token"
        )
    return None


def _pause(args: argparse.Namespace) -> int:
    """Exit 0 only when the pause runs, so that `monaitoring pause 30 && apt upgrade` is
    right."""
    # Cut, not refused: a long reason must not keep a script from its pause.
    answer = _ask_pause(args, "POST", {"minutes": args.minutes, "reason": args.reason[:200]})
    if answer is None:
        return 1
    try:
        cause = answer["cause"]
        assert cause["kind"] == "pause"
        until = datetime.fromisoformat(cause["until"]).astimezone()
    except (AssertionError, KeyError, TypeError, ValueError):
        print("monaitoring pause: monaitoring did not start the pause", file=sys.stderr)
        return 1
    print(
        f"monaitoring is paused until {until:%H:%M}. Problems are recorded, no messages are "
        "sent. `monaitoring resume` ends it."
    )
    return 0


def _resume(args: argparse.Namespace) -> int:
    answer = _ask_pause(args, "DELETE", None)
    if answer is None:
        return 1
    cause = answer.get("cause") if answer else None
    if isinstance(cause, dict) and cause.get("kind") == "quiet_hours":
        print("The pause is over. It is quiet hours: what is not critical is sent after them.")
    elif answer:
        print("The pause is over. What is still broken is sent in one message.")
    else:
        print("monaitoring was not paused.")
    return 0


def _minutes(text: str) -> int:
    if not text.isdigit() or not 1 <= int(text) <= 1440:
        raise argparse.ArgumentTypeError("write 1 to 1440 minutes")
    return int(text)


def _add_pause_commands(sub: Any) -> None:
    pause = sub.add_parser("pause", help="send no messages for a while; all is still recorded")
    pause.add_argument(
        "minutes", nargs="?", type=_minutes, default=60, help="1 to 1440 (default: 60)"
    )
    pause.add_argument("--reason", default="", help="shown on the dashboard, one line")
    pause.set_defaults(func=_pause)
    resume = sub.add_parser("resume", help="end a pause now")
    resume.set_defaults(func=_resume)
    for command in (pause, resume):
        command.add_argument("--url", help=f"monaitoring base URL (default {DEFAULT_URL})")
        command.add_argument("--config", type=Path, help="monaitoring config, for port and token")
        command.add_argument("--token-file", dest="admin_file", help="file with the admin token")


def _job_settings(args: argparse.Namespace) -> tuple[str, Path]:
    """(address of monaitoring, the file of the hook token) for `monaitoring job`."""
    config = args.config or (SERVICE_CONFIG / "config.yaml")
    with contextlib.suppress(OSError):
        if not args.config and not config.is_file():
            config = None
    base = args.url or os.environ.get("MONAITORING_URL")
    hook_file = Path(args.hook_file) if args.hook_file else None
    if config is not None and not missing_image_config(Path(config)):
        try:
            base = base or load_server_address(Path(config)).local_url()
            hook_file = hook_file or load_hook_file(Path(config))
        except (ConfigError, OSError) as exc:
            # The one we looked for ourselves is often only for the service to read.
            if args.config:
                jobwrap_say(f"cannot use {config}: {getattr(exc, 'short', exc)}")
    if hook_file is None:
        hook_file = SYSTEM_STATE_DIR / "hook-token"
        # Somebody who runs monaitoring as their own user has the data in their folder.
        own = _own_folder(args.config)
        if own is not None and (own / "hook-token").is_file():
            hook_file = own / "hook-token"
    return str(base or DEFAULT_URL), hook_file


def jobwrap_say(text: str) -> None:
    from .jobwrap import say  # lazy: only for `monaitoring job`

    say(text)


def _job_reporter(args: argparse.Namespace) -> Any:
    """What tells monaitoring about the run, or None with one line that says what to do.
    Never an error: the command runs either way."""
    from . import jobwrap

    name = str(args.name)
    if not JOB_NAME.match(name):
        jobwrap.say(
            "the name may hold letters, digits, spaces and . _ - (at most 64); running "
            "without reporting"
        )
        return None
    fields: dict[str, Any] = {"name": name, "run": jobwrap.new_run_id()}
    if unit := jobwrap.own_unit():
        fields["unit"] = unit
    for option, key in (
        ("every", "every_s"),
        ("grace", "grace_s"),
        ("max_runtime", "max_runtime_s"),
    ):
        if (value := getattr(args, option)) is not None:
            try:
                fields[key] = job_duration(option, value)
            except ValueError as exc:
                jobwrap.say(f"--{option.replace('_', '-')} {value!r} is ignored: {exc}")
    if args.severity is not None:
        if args.severity in ("info", "minor", "major", "critical"):
            fields["severity"] = args.severity
        else:
            jobwrap.say("--severity is ignored: write info, minor, major or critical")
    base, hook_file = _job_settings(args)
    try:
        hook_key = read_secret_file(hook_file)
    except (OSError, UnicodeError) as exc:
        why = exc.strerror if isinstance(exc, OSError) else "it is not text"
        advice = (
            "run this as root, or pass --token-file"
            if isinstance(exc, PermissionError)
            else "start monaitoring first, or pass --token-file"
        )
        jobwrap.say(f"not reported: cannot read {hook_file}: {why}; {advice}")
        return None
    return jobwrap.Reporter(base, hook_key, fields)


def _job(args: argparse.Namespace) -> int:
    from . import jobwrap

    try:
        reporter = _job_reporter(args)
    except Exception as exc:  # the command comes first, whatever goes wrong here
        jobwrap.say(f"not reported: {type(exc).__name__}: {exc}")
        reporter = None
    return jobwrap.run(args.command, reporter)


def _add_job_command(sub: Any) -> None:
    command = sub.add_parser(
        "job",
        help="run a command and report it, to hear when it fails, hangs or does not run",
        usage="monaitoring job NAME [options] -- COMMAND [ARGUMENT ...]",
    )
    command.add_argument("name", help="what the job is called, for example 'nightly backup'")
    command.add_argument("--every", help="how often it should run, for example 1d or 6h")
    command.add_argument("--grace", help="how late it may be (default: a quarter of --every)")
    command.add_argument("--max-runtime", help="report a run that takes longer than this")
    command.add_argument("--severity", help="info, minor, major (default) or critical")
    command.add_argument("--url", help=f"monaitoring base URL (default {DEFAULT_URL})")
    command.add_argument("--config", type=Path, help="monaitoring config, for port and token")
    command.add_argument("--token-file", dest="hook_file", help="file with the hook token")
    command.set_defaults(func=_job)


def _parse_job(parser: argparse.ArgumentParser, argv: list[str]) -> argparse.Namespace | None:
    """The options before `--` and the command behind it. A wrong option must not keep the
    command from running: it is said, and the command runs."""
    split = argv.index("--") if "--" in argv else len(argv)
    options, command = argv[:split], argv[split + 1 :]
    try:
        args, unknown = parser.parse_known_args(options)
    except SystemExit:
        if not command or {"-h", "--help"} & set(options):
            raise
        jobwrap_say("running the command without reporting it")
        args = argparse.Namespace(cmd="job", command=command, func=_job_unreported)
        return args
    if not command:
        parser.error("write `--` and then the command: monaitoring job NAME -- COMMAND")
    if unknown:
        jobwrap_say(f"ignored: {' '.join(unknown)}")
    args.command = command
    return args


def _job_unreported(args: argparse.Namespace) -> int:
    from . import jobwrap

    return jobwrap.run(args.command, None)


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


def new_topic() -> str:
    """12 characters of a-z0-9 (62 bits). Anyone who knows an ntfy.sh topic can read it."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(12))


def _gen_token(args: argparse.Namespace) -> int:
    if args.topic:
        print(f"https://ntfy.sh/mon-{new_topic()}")
    else:
        print(secrets.token_urlsafe(32))
    return 0


def _data_folder(args: argparse.Namespace) -> Path:
    """The data folder that `run` with the same --config and --state-dir would use."""
    path = None if missing_image_config(args.config) else args.config
    options = ServerOptions(state_dir=args.state_dir, fallback_state_dir=_own_folder(args.config))
    with server_options(options):
        return load_config_document(path)[0].server.state_dir


def _backup_or_restore(args: argparse.Namespace) -> int:
    from . import backup  # lazy: `report` must stay light

    def stop(sig: int, frame: object) -> None:
        raise KeyboardInterrupt  # so that unfinished files are removed

    folder = _data_folder(args)
    action = backup.backup if args.cmd == "backup" else backup.restore
    before = signal.signal(signal.SIGTERM, stop)
    try:
        said = action(folder, args.file)
    except backup.BackupError as exc:
        print(f"monaitoring: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, before)
    # With `backup -` the standard output is the backup itself.
    print(said, file=sys.stderr if args.file == "-" else sys.stdout)
    return 0


def _add_backup_commands(sub: Any) -> None:
    for name, what, stream in (
        ("backup", "save the database and the key files into one file", "output"),
        ("restore", "put a backup back; monaitoring must be stopped", "input"),
    ):
        command = sub.add_parser(name, help=what)
        command.add_argument("file", help=f"the .tar.gz file, or - for standard {stream}")
        command.add_argument("--config", type=Path, default=None, help="path to the YAML config")
        command.add_argument(
            "--state-dir", type=_folder, default=None, help="folder of the data (as for run)"
        )
        command.set_defaults(func=_backup_or_restore)


def _init(args: argparse.Namespace) -> int:
    from . import setup_guide  # lazy, and only here: the service must never load it

    return setup_guide.command(config=args.config)


def _add_init_command(sub: Any) -> None:
    command = sub.add_parser("init", help="set monaitoring up by answering a few questions")
    command.add_argument(
        "--config", type=Path, default=None, help="write only this config and its secret files"
    )
    command.set_defaults(func=_init)


def _install_service(args: argparse.Namespace) -> int:
    from . import service_install  # lazy, and only here: the service must never load it

    # The path as it was typed, not where its link leads: an update replaces the target.
    host = service_install.Host(program=os.path.abspath(sys.argv[0]))
    return service_install.command(
        host,
        with_hook=args.with_hook,
        dry_run=args.dry_run,
        yes=args.yes,
        uninstall=args.uninstall,
    )


def _doctor(args: argparse.Namespace) -> int:
    from . import doctor  # lazy, and only here: the service must never load it

    return doctor.command(
        config=args.config, send_test=args.send_test, details=args.details, json_out=args.json
    )


def _add_doctor_command(sub: Any) -> None:
    command = sub.add_parser("doctor", help="look at this installation and say what is wrong")
    command.add_argument(
        "--config", type=Path, default=None, help="its config (default: that of the service)"
    )
    command.add_argument(
        "--send-test",
        action="store_true",
        help="send a test message through every channel and ask every model",
    )
    command.add_argument(
        "--details",
        action="store_true",
        help="also show names, paths and error texts (not for publishing)",
    )
    command.add_argument("--json", action="store_true", help="print the findings as JSON")
    command.set_defaults(func=_doctor)


def _add_install_command(sub: Any) -> None:
    command = sub.add_parser(
        "install-service", help="set monaitoring up as a systemd service (needs root)"
    )
    command.add_argument("--dry-run", action="store_true", help="only show what would be done")
    command.add_argument("--yes", action="store_true", help="do not ask before doing it")
    what = command.add_mutually_exclusive_group()
    what.add_argument(
        "--with-hook",
        action="store_true",
        help="also report failed units the moment they fail (OnFailure=)",
    )
    what.add_argument(
        "--uninstall", action="store_true", help="remove the service; keeps config and data"
    )
    command.set_defaults(func=_install_service)


def _runs(text: str) -> int:
    if not text.isdecimal() or not 1 <= int(text) <= 100:
        raise argparse.ArgumentTypeError("write a number from 1 to 100")
    return int(text)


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
    check.add_argument("--strict", action="store_true", help="exit 1 also for warnings")
    check.add_argument(
        "--as-user",
        metavar="NAME",
        help="check the files with the rights of this user (root's default: monaitoring)",
    )
    what = check.add_mutually_exclusive_group()
    what.add_argument(
        "--no-files", action="store_true", help="do not look at files, programs and packages"
    )
    what.add_argument(
        "--send-test",
        action="store_true",
        help="send a test message through every channel and ask every model",
    )
    check.set_defaults(func=_check_config)

    test_set = sub.add_parser(
        "eval", help="ask a model about made-up problems with known answers and count"
    )
    test_set.add_argument("config", type=Path, help="the config that names the model")
    test_set.add_argument(
        "--case",
        metavar="NAME",
        action="append",
        help="ask about this case only (give it again for more cases)",
    )
    test_set.add_argument(
        "--file",
        metavar="FILE",
        type=Path,
        action="append",
        help="ask about a problem that its page saved as a test case (give it again for more)",
    )
    test_set.add_argument("--runs", type=_runs, default=1, help="ask every case N times")
    test_set.add_argument(
        "--escalation", action="store_true", help="test models.escalation, not models.default"
    )
    test_set.add_argument("--json", action="store_true", help="print everything as JSON")
    test_set.add_argument(
        "--yes", action="store_true", help="do not ask before a model that can cost money"
    )
    test_set.set_defaults(func=_eval)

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

    _add_job_command(sub)
    _add_pause_commands(sub)
    _add_backup_commands(sub)
    _add_init_command(sub)
    _add_install_command(sub)
    _add_doctor_command(sub)

    argv = sys.argv[1:] if argv is None else argv
    args = (_parse_job(parser, argv) if argv[:1] == ["job"] else None) or parser.parse_args(argv)
    if args.cmd is None:
        parser.print_help(sys.stderr)
        sys.exit(2)
    # Not a group of argparse: --as-user goes with --send-test, --no-files with neither.
    if args.cmd == "check-config" and args.no_files and args.as_user is not None:
        check.error("argument --as-user: not allowed with argument --no-files")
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
