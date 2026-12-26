"""`monaitoring init`: a few questions, then a config that works.

For a person who can copy a command but knows nothing about YAML, systemd or ports. It looks
around first (read only, at most 5 seconds), asks where messages go, what to check, which AI
explains problems and whether other devices may open the dashboard, tries every answer at
once, and writes nothing before one last question. The running service never imports this
module.

Where it runs decides the end: a systemd service is set up with the steps of
`install-service`; `--config` writes only that file and its secret files; NixOS and our
container image write nothing and print what to copy.

Everything that comes from outside (names of containers, models and chats, answers of
servers) is shown cleaned and cut short. A secret is read without showing it and is never
printed again; it goes into a file of its own, never into the config.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import getpass
import importlib.util
import ipaddress
import logging
import os
import re
import shlex
import socket
import sys
import textwrap
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import HttpUrl, ValidationError

from . import cli, service_install
from .clients import new_client
from .config import (
    _EMAIL,
    ConfigError,
    ContainersDetector,
    DiscoveryConfig,
    NotifierConfig,
    ProbeConfig,
    ProviderConfig,
    is_loopback,
    is_placeholder,
    parse_config_text,
)
from .containers import ContainerInfo, Engines, own_addresses
from .detectors import netcheck
from .discovery import Discovery
from .fetch import fetch
from .host import in_image
from .notifiers import build_notifiers, send_test
from .notifiers.chat import TELEGRAM_API
from .redact import Redactor
from .references import check_references
from .service_install import CONFIG, DOCS, Host, InstallError
from .trust import refusal

LOOK_S = 5.0  # for everything that is looked at before the first question
LOCAL_S = 3.0  # a request to this computer
REMOTE_S = 15.0  # a request to the internet
SLOW_AI_S = 30.0
NAME_MAX = 60  # characters of a name from outside
REASON_MAX = 200  # characters of an error
MODELS_SHOWN = 8
PORTS_ASKED = 40
MODEL_PORTS = (11434, 8080, 8000, 1234, 8081)
# What a list of models names besides those that can answer a question.
NOT_CHAT = re.compile(
    r"embed|bge|rerank|whisper|tts|diffusion|image|audio|realtime|transcribe|moderation|"
    r"dall-e|sora|search-api|computer-use|davinci|babbage",
    re.IGNORECASE,
)
_DATED = re.compile(r"-\d{4}-\d{2}-\d{2}$")  # one version of a model that has a plain name too
# Ports of databases, mail and the like. A web request there finds nothing, and some of
# them (Redis) write a warning about an attack into their log.
NOT_WEB = frozenset(
    {21, 22, 25, 53, 110, 139, 143, 389, 445, 465, 587, 636, 853, 993, 995, 1433, 1521}
    | {1883, 3306, 3389, 5432, 5672, 6379, 8883, 9042, 9092, 11211, 27017}
)
HEADER = "# Written by `monaitoring init`."
STOPPED = "Stopped. Nothing was changed."
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_BOT_TOKEN = re.compile(r"[0-9]{3,20}:[A-Za-z0-9_-]{20,100}")
_CHAT_ID = re.compile(r"-?[0-9]{1,20}|@[A-Za-z0-9_]{4,32}")
_EMAIL_RE = re.compile(_EMAIL)


class T:
    """Every text that asks or explains, in one place, so that it can be read in one go."""

    NO_TERMINAL = "monaitoring init asks questions, so it needs a terminal."
    NO_TERMINAL_IMAGE = (
        "monaitoring init asks questions, so it needs a terminal: add -it, for example "
        "`sudo docker exec -it monaitoring monaitoring init`."
    )
    WELCOME = (
        "This sets up monaitoring with four questions. Nothing is written until you say yes at "
        "the end. Ctrl+C stops at any time. Where a value stands in [ ], Enter takes it."
    )
    LOOKING = "Looking at this computer..."

    CHANNEL_Q = "Question 1 of 4: where should problems be sent?"
    CHANNELS = (
        "ntfy (a free app on your phone, no account needed)",
        "Telegram",
        "Discord",
        "Slack",
        "email",
        "something else",
        "nowhere for now",
    )
    OTHER_CHANNEL = (
        "Other ways (Teams, Matrix, PagerDuty, ...) are set up in the config file by hand: "
        f"{DOCS}#notifiers. For now nothing is sent."
    )
    NTFY_SERVER = "Enter for ntfy.sh, or the address of your own ntfy server"
    NTFY_STEPS = (
        "On your phone:",
        "  1. Install the app 'ntfy' (App Store, Google Play or F-Droid).",
        "  2. Open it and tap +.",
        "  3. Type exactly this name, then subscribe:",
    )
    NTFY_OWN = "     (also switch on 'Use another server' and write {server})"
    NTFY_PRIVATE = "Who knows the name can read your messages, so keep it to yourself."
    PRESS_ENTER = "Press Enter when you have done that"
    TELEGRAM_STEPS = (
        "In Telegram:",
        "  1. Open a chat with @BotFather and send /newbot.",
        "  2. Answer its two questions (a name, and a name that ends in bot).",
        "  3. It answers with a token: a long line of digits, a colon and letters.",
    )
    TELEGRAM_PASTE = "Paste the token here (it stays hidden)"
    TELEGRAM_BAD = "That does not look like a token from BotFather (digits, a colon, letters)."
    TELEGRAM_START = (
        "Now open https://t.me/{name} in Telegram, press Start, then press Enter here. For a "
        "group, add the bot to the group and write a message there."
    )
    PRESS_ENTER_ONLY = "Press Enter"
    TRY_AGAIN_ENTER = "Press Enter to try again"
    OTHER_CHAT = "Send a message from the right chat, then press Enter"
    KEY_AGAIN = "Type the key again?"
    TELEGRAM_NO_MESSAGE = "I see no message yet. Send one to the bot, then press Enter"
    TELEGRAM_IS_YOU = "I found a message from: {chat}. Is this you (or your group)?"
    TELEGRAM_WHICH = "Which of these chats should get the messages?"
    TELEGRAM_NONE = "none of these, look again"
    TELEGRAM_WEBHOOK = (
        "Another program already reads the messages of this bot, so the chat cannot be found "
        "here. Write its number (a chat number, such as 123456789 or -100123456789)."
    )
    TELEGRAM_NUMBER = "Chat number"
    DISCORD_STEPS = (
        "In Discord:",
        "  1. Open the settings of your channel (the gear), then Integrations.",
        "  2. Create Webhook (or View Webhooks, then New Webhook).",
        "  3. Copy Webhook URL.",
    )
    SLACK_STEPS = (
        "In Slack:",
        "  1. Open https://api.slack.com/apps and create an app (From scratch).",
        "  2. Open Incoming Webhooks and switch them on.",
        "  3. Add New Webhook to Workspace, choose a channel, then Allow.",
        "  4. Copy the Webhook URL.",
    )
    WEBHOOK_ASK = "Paste the webhook address here (it stays hidden)"
    WEBHOOK_UNLIKE = "That does not look like a {name} webhook address. Use it anyway?"
    NOT_AN_ADDRESS = "That is not a web address. It starts with https://."
    EMAIL_ADDRESS = "Your e-mail address"
    EMAIL_BAD = "That is not an e-mail address."
    SMTP_SERVER = "Mail server (SMTP) that sends the message"
    SMTP_PORT = "Its port"
    SMTP_SECURITY = "How is the connection protected?"
    SMTP_SECURITIES = ("STARTTLS (port 587)", "TLS (port 465)", "no protection (no password)")
    SMTP_NAME = "Name to log in with (write - for no login)"
    SMTP_LOGIN_WORD = "Password (it stays hidden; Enter for none)"
    GMAIL = (
        "Gmail does not take your normal password here: make an 'app password' at "
        "https://myaccount.google.com/apppasswords and paste that."
    )
    SENDING = "Sending a test message..."
    ARRIVED = "Did it arrive?"
    NOT_SENT = "It could not be sent: {why}"
    NOT_ARRIVED = "Then check that the app or chat is the one you named."
    WHAT_NOW = "What now?"
    WHAT_NOW_CHOICES = (
        "try again",
        "type it again",
        "another way",
        "go on with it",
        "go on without",
    )

    CHECKS_Q = "Question 2 of 4: which websites and programs should be checked?"
    PROXY_ADDRESSES = (
        "{proxy} answers here. Its routes ({count}) are checked by themselves, new ones too."
    )
    PORTS = "These programs answer on this computer:"
    PORTS_WHICH = "Which ones? (Enter = all, for example 1 3, or 0 = none)"
    FIRST = "An address to check, for example https://myhost.lan:8096? (Enter = none)"
    ANOTHER = "Another address to check? (Enter = no more)"
    BAD_ADDRESS = "That is not a web address. Write for example https://myhost.lan:8096"
    NO_LOGIN_IN_URL = "Write the address without a user name and password."
    NO_PINGS = (
        "This computer may not send pings yet: the check does nothing until it may "
        "(net.ipv4.ping_group_range, see the docs)."
    )
    DUPLICATE = "That address is already on the list."
    KEEP_ANYWAY = "Keep it anyway?"

    AI_Q = "Question 3 of 4: which AI should explain problems?"
    AI_OPENAI = "OpenAI, with an API key"
    AI_CLAUDE = "Claude, with an API key"
    AI_ADDRESS = "another address"
    AI_NONE = "none for now"
    AI_MORE_MODELS = "another one"
    AI_WARNING = (
        "With a service on the internet, lines of your logs leave this computer (known secrets "
        "are removed). It costs money: at most 50 questions a day unless you change that "
        f"({DOCS}#ai-cost)."
    )
    AI_KEY = "API key (it stays hidden)"
    AI_KEY_OPTIONAL = "API key (it stays hidden; Enter for none)"
    AI_URL = "Address of the server (for example http://myhost.lan:11434)"
    AI_MODEL = "Which model?"
    AI_MODEL_NAME = "Number, or the name of a model"
    AI_NO_LIST = "The list of models could not be read: {why}"
    AI_TYPE_MODEL = "Name of the model"
    AI_NEEDS_SDK = "Claude needs one more package. Install it with:"
    AI_ASKING = "Asking the model a tiny question..."
    AI_ANSWERED = "It answered in {seconds} s."
    AI_SLOW = "That is slow, so explanations will take a while."
    AI_FAILED = "It did not answer: {why}"
    AI_OTHERS = (
        "A Claude subscription (claude-code) or a second, stronger model are set up by hand: "
        f"{DOCS}#providers"
    )

    LAN_Q = "Question 4 of 4: should other devices in your network open the dashboard?"
    LAN_PUBLIC = (
        "Question 4 of 4: this computer has a public address, so the dashboard stays closed to "
        f"others; see {DOCS}#home-network"
    )
    LAN_NO_NETWORK = (
        "Question 4 of 4: no address of a home network was found, so the dashboard stays on "
        f"this computer; see {DOCS}#home-network"
    )
    LAN_YES = (
        "It answers at http://{address}:9130 and asks for the admin key on each device. A "
        f"firewall may block it, see {DOCS}#home-network. If your router gives this computer "
        "another address later, other devices no longer reach it: give this computer a fixed "
        "address in the router (often called DHCP reservation)."
    )

    SUMMARY = "So this is what you chose:"
    CHANGE = "Enter = all right, or the number of what you want to change"
    DO_IT = "Do this?"

    HEARTBEAT = f"Nobody notices when this computer is off. A 'heartbeat' tells you: {DOCS}#digest"
    EXISTS = "There is a config already: {path}. `init` is for the first time only."
    NEEDS_ROOT = "init sets up a service, so run it as root: sudo {program} init"
    NEEDS_CONFIG = (
        "systemd does not run this computer, so say where the config goes: "
        "monaitoring init --config config.yaml"
    )


@dataclass
class World:
    """Where `init` looks and what it talks to. The defaults are the real ones; tests point
    them at small servers of their own."""

    host: Host
    image: bool = False
    sockets: list[str] = field(default_factory=lambda: ContainersDetector().sockets)
    caddy: str = "http://127.0.0.1:2019"
    traefik: str = "http://127.0.0.1:8080"
    model_ports: tuple[int, ...] = MODEL_PORTS
    ntfy: str = "https://ntfy.sh"
    telegram: str = TELEGRAM_API
    openai: str = "https://api.openai.com/v1"
    anthropic: str = "https://api.anthropic.com"
    address: Callable[[], str | None] = lambda: route_address()
    addresses: Callable[[], list[str]] = own_addresses
    mounts: Path = Path("/proc/self/mounts")
    doctor: Callable[[], int] = lambda: _run_doctor()
    has_anthropic: Callable[[], bool] = lambda: importlib.util.find_spec("anthropic") is not None


def real_world() -> World:
    image = in_image()
    program = os.path.abspath(sys.argv[0])
    return World(host=Host(program=program), image=image)


def _run_doctor() -> int:
    from . import doctor

    return doctor.command(config=None, send_test=False, details=False, json_out=False)


def route_address() -> str | None:
    """The address this computer uses towards the network. Nothing is sent: connecting a UDP
    socket only chooses the route."""
    for family, far in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
        with contextlib.suppress(OSError):
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.connect((far, 9))
                return str(sock.getsockname()[0])
    return None


def network_of(address: str | None) -> str:
    """ "home" (ask), "public" (stay closed) or "none"."""
    try:
        ip = ipaddress.ip_address(address or "")
    except ValueError:
        return "none"
    if any(ip in network for network in _PRIVATE_NETWORKS):
        return "home"
    return "public" if ip.is_global else "none"


# -- text from outside ------------------------------------------------------------------------


def clean(value: object, limit: int = NAME_MAX) -> str:
    """A text from outside as one short line without control characters."""
    text = value if isinstance(value, str) else ""
    text = "".join(c if c.isprintable() else " " for c in text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def stripped(text: str) -> str:
    """What was typed or pasted: without the spaces, quotes and line breaks around it."""
    text = text.replace("\x1b[200~", "").replace("\x1b[201~", "")
    text = text.encode("utf-8", "replace").decode("utf-8").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1].strip()
    return "".join(c for c in text if c.isprintable())


def mask(topic: str) -> str:
    return f"{topic[:4]}...{topic[-3:]}"


# -- writing YAML and Nix ---------------------------------------------------------------------


def yaml_text(text: str) -> str:
    """`text` as a double-quoted YAML scalar, so that nothing in it changes the structure."""
    out = ['"']
    for c in text:
        code = ord(c)
        if c in '"\\':
            out.append("\\" + c)
        elif c.isprintable():
            out.append(c)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    out.append('"')
    return "".join(out)


def nix_text(text: str) -> str:
    """`text` as a Nix string. Every `$` is escaped, so there is never a `${`."""
    for plain, escaped in (
        ("\\", "\\\\"),
        ('"', '\\"'),
        ("$", "\\$"),
        ("\n", "\\n"),
        ("\r", "\\r"),
        ("\t", "\\t"),
        ("\0", ""),
    ):
        text = text.replace(plain, escaped)
    return f'"{text}"'


def to_yaml(value: Any, indent: int = 0) -> list[str]:
    """The lines of a mapping or list of texts, numbers and booleans. Keys are ours."""
    pad = "  " * indent
    lines: list[str] = []
    items = value.items() if isinstance(value, dict) else [(None, v) for v in value]
    for key, entry in items:
        lead = f"{pad}{key}:" if key is not None else f"{pad}-"
        if isinstance(entry, dict | list) and entry:
            below = to_yaml(entry, indent + 1)
            if key is None:  # the first key of a list entry stands behind the dash
                lines.append(f"{lead} {below[0].lstrip()}")
                lines += below[1:]
            else:
                lines.append(lead)
                lines += below
        else:
            lines.append(f"{lead} {_scalar(entry)}")
    return lines


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return yaml_text(value)
    return "[]" if isinstance(value, list) else "{}"


def to_nix(value: Any, indent: int = 0) -> str:
    pad = "  " * (indent + 1)
    end = "  " * indent
    if isinstance(value, dict):
        if not value:
            return "{ }"
        body = "".join(f"{pad}{key} = {to_nix(v, indent + 1)};\n" for key, v in value.items())
        return f"{{\n{body}{end}}}"
    if isinstance(value, list):
        if not value:
            return "[ ]"
        body = "".join(f"{pad}{to_nix(v, indent + 1)}\n" for v in value)
        return f"[\n{body}{end}]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return nix_text(str(value))


_COMMENTS = {
    "notify": "Where problems are sent.",
    "probes": "Web pages and programs that are checked.",
    "discovery": "The addresses of your reverse proxy are checked by themselves.",
    "models": "The AI that explains problems.",
    "server": "Other devices in your network reach the dashboard here.",
    "auth": "They must enter the admin key before they see anything.",
}


def config_text(data: dict[str, Any]) -> str:
    lines = [
        HEADER,
        f"# All keys are explained in {DOCS}#configuration",
        "",
    ]
    for key, value in data.items():
        lines.append(f"# {_COMMENTS[key]}")
        lines += to_yaml({key: value})
        lines.append("")
    return "\n".join(lines)


def check_text(text: str) -> None:
    """Load the text as monaitoring will. A warning or error here is a bug of ours."""
    found: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            if record.levelno >= logging.WARNING:
                found.append(record.getMessage())

    package = logging.getLogger(__package__)
    handler = Collect()
    package.addHandler(handler)
    try:
        config = parse_config_text(text)
        found += [
            f"{p.key}: {p.text}" for p in check_references(config, files=False) if p.level != "hint"
        ]
    except ConfigError as exc:
        found.append(str(exc))
    finally:
        package.removeHandler(handler)
    if found:
        raise InstallError(
            "the config that init made is not right, so nothing was written. This is a bug; "
            f"please report it: {clean(found[0], REASON_MAX)}"
        )


# -- asking -----------------------------------------------------------------------------------


def say(text: str = "") -> None:
    """A paragraph, wrapped to the 80 columns of a small window."""
    if not text:
        print(flush=True)
        return
    for line in text.split("\n"):
        indent = len(line) - len(line.lstrip(" "))
        print(
            textwrap.fill(
                line,
                width=79,
                subsequent_indent=" " * indent,
                break_long_words=False,
                break_on_hyphens=False,
            ),
            flush=True,
        )


def code(text: str) -> None:
    """A command or a file, as it is, never wrapped."""
    print(text, flush=True)


def ask(question: str, default: str = "") -> str:
    say(f"{question} [{default}]:" if default else f"{question}:")
    return stripped(input("> ")) or default


def hidden(question: str) -> str:
    say(f"{question}:")
    return stripped(getpass.getpass("> "))


def wait(question: str) -> None:
    say(f"{question}:")
    input("> ")


def yes(question: str, default: bool) -> bool:
    while True:
        say(f"{question} [{'Y/n' if default else 'y/N'}]")
        answer = stripped(input("> ")).lower()
        if not answer:
            return default
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")
        say("Please type y or n, then Enter.")


def choose(question: str, options: Sequence[str], default: int | None = 0, note: str = "") -> int:
    """The index of the chosen entry. Asks until the answer is one of them."""
    say(question)
    for number, option in enumerate(options, 1):
        say(f"  {number}  {option}")
    if note:
        say(note)
    shown = f" [{default + 1}]" if default is not None else ""
    while True:
        say(f"Your number{shown}:")
        answer = stripped(input("> "))
        if not answer and default is not None:
            return default
        if answer.isascii() and answer.isdigit() and 1 <= int(answer) <= len(options):
            return int(answer) - 1
        say(f"Please type a number from 1 to {len(options)}, then Enter.")


# -- looking around ---------------------------------------------------------------------------


@dataclass
class PortAnswer:
    name: str  # the container
    url: str
    status: int


@dataclass
class Looked:
    system: str = ""
    services: tuple[int, int] | None = None  # running, failed
    log: bool = False
    engine: str = ""
    containers: int = 0
    ports: list[PortAnswer] = field(default_factory=list)
    proxies: list[tuple[str, int, list[str]]] = field(default_factory=list)  # name, count, urls
    models: list[tuple[str, int]] = field(default_factory=list)  # name, port
    disks: int = 0


async def _in_thread[R](what: Callable[[], R]) -> R:
    """`what()` in a daemon thread, so that one that hangs does not hold up the end."""
    future: concurrent.futures.Future[R] = concurrent.futures.Future()

    def run() -> None:
        try:
            future.set_result(what())
        except BaseException as exc:  # handed to the caller
            future.set_exception(exc)

    future.set_running_or_notify_cancel()
    threading.Thread(target=run, name="init", daemon=True).start()
    return await asyncio.wrap_future(future)


async def _get_json(
    url: str,
    *,
    deadline_s: float,
    headers: dict[str, str] | None = None,
    local: bool = False,
) -> tuple[int, Any]:
    """One GET without redirects. Raises httpx.HTTPError, httpx.InvalidURL or ValueError;
    none of them is shown as it is, their text can hold the address with its key."""
    options: dict[str, Any] = {"trust_env": False} if local else {}
    async with new_client(**options) as client:
        response = await fetch(
            client, "GET", url, deadline_s=deadline_s, max_bytes=4 * 1024 * 1024, headers=headers
        )
    try:
        return response.status_code, response.json()
    except (ValueError, RecursionError):
        return response.status_code, None


def why_not(exc: BaseException) -> str:
    """A short reason without the address."""
    if isinstance(exc, httpx.TimeoutException):
        return "it did not answer in time"
    if found := refusal(exc):
        return found
    if isinstance(exc, httpx.ConnectError):
        return "cannot connect (is the address right, and is it running?)"
    return type(exc).__name__


def model_ids(body: Any) -> list[str]:
    """The names in the answer of `/v1/models`, the newest first."""
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, list):
        return []
    entries = [e for e in data if isinstance(e, dict) and isinstance(e.get("id"), str)]
    entries.sort(
        key=lambda e: e["created"] if isinstance(e.get("created"), int) else 0, reverse=True
    )
    found = []
    for entry in entries:
        name = entry["id"]
        if 0 < len(name) <= 200 and name.isprintable() and not NOT_CHAT.search(name):
            found.append(name)
    # The same model under its plain name and with a date is one choice.
    plain = set(found)
    return [
        name
        for name in dict.fromkeys(found)
        if not (_DATED.search(name) and _DATED.sub("", name) in plain)
    ]


async def _probe_status(url: str, deadline_s: float, local: bool) -> int:
    """What a probe of ours sees: redirects followed, the body not read."""
    options: dict[str, Any] = {"trust_env": False} if local else {}
    async with new_client(**options) as client:
        response = await fetch(
            client,
            "GET",
            url,
            deadline_s=deadline_s,
            max_bytes=0,
            truncate=True,
            follow_redirects=True,
        )
    return response.status_code


def _port_url(address: str, port: int) -> str:
    if address in ("", "0.0.0.0", "::") or address.startswith("127."):
        host = "127.0.0.1"
    else:
        host = f"[{address}]" if ":" in address else address
    return f"http://{host}:{port}/"


async def _published(containers: list[ContainerInfo]) -> list[PortAnswer]:
    wanted: dict[int, tuple[str, str]] = {}  # port -> container, URL
    for container in containers:
        if container.state != "running":
            continue
        for address, port in container.ports:
            # 9130: our own dashboard
            if port != 9130 and port not in NOT_WEB and port not in wanted:
                wanted[port] = (clean(container.name), _port_url(address, port))

    async def one(name: str, url: str) -> PortAnswer | None:
        try:
            status = await _probe_status(url, LOCAL_S, True)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError):
            return None
        # 400: it did not understand plain HTTP (a port for HTTPS); 500 and up: broken.
        return PortAnswer(name, url, status) if status < 500 and status != 400 else None

    found = await asyncio.gather(*(one(*w) for w in list(wanted.values())[:PORTS_ASKED]))
    return sorted((f for f in found if f is not None), key=lambda f: f.name)


async def _containers(world: World, looked: Looked) -> None:
    engines = Engines(world.sockets, timeout_s=LOCAL_S)
    try:
        said = [x for x in await engines.listings() if x.containers is not None]
        if said:
            found = [c for x in said for c in x.containers or []]
            kinds = dict.fromkeys(x.kind or x.client.engine for x in said)
            looked.engine = " and ".join(kinds)
            looked.containers = sum(c.state == "running" for c in found)
            looked.ports = await _published(found)
    except (httpx.HTTPError, ValueError, OSError, AttributeError, TypeError, RecursionError):
        pass  # no engine, or something on its socket that answers in its own way
    finally:
        await engines.aclose()


async def _proxy(world: World, looked: Looked, name: str) -> None:
    url = world.caddy if name == "Caddy" else world.traefik
    key = "admin_url" if name == "Caddy" else "api_url"
    cfg = DiscoveryConfig.model_validate({name.lower(): {"enabled": True, key: url}})
    async with new_client(trust_env=False) as client:
        discovery = Discovery(cfg, client)
        try:
            probes = await discovery.refresh([])
        except (AttributeError, TypeError, KeyError, RecursionError):
            return  # another program on that port, with an answer of its own shape
    if not discovery.errors and probes:
        looked.proxies.append((name, len(probes), [str(p.url) for p in probes]))


async def _models_at(port: int, looked: Looked) -> None:
    try:
        status, body = await _get_json(
            f"http://127.0.0.1:{port}/v1/models", deadline_s=LOCAL_S, local=True
        )
    except (httpx.HTTPError, httpx.InvalidURL, ValueError):
        return
    if status == 200:
        looked.models += [(name, port) for name in model_ids(body)]


async def _systemd(world: World, looked: Looked) -> None:
    args = ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain"]
    try:
        result = await _in_thread(lambda: world.host.run(args, LOOK_S - 1))
    except (InstallError, OSError):
        return
    if result.code != 0:
        return
    rows = [line.split() for line in result.out.splitlines()]
    running = sum(1 for r in rows if len(r) > 3 and r[3] == "running")
    failed = sum(1 for r in rows if len(r) > 2 and r[2] == "failed")
    looked.services = (running, failed)


async def _files(world: World, looked: Looked) -> None:
    def read() -> tuple[str, bool, int]:
        name = clean(world.host.os_release().get("PRETTY_NAME")) or "Linux"
        log_folder = any(
            world.host.at(p).is_dir() for p in ("/var/log/journal", "/run/log/journal")
        )
        devices = set()
        with contextlib.suppress(OSError):
            for line in world.mounts.read_text(errors="replace").splitlines():
                device = line.split(" ", 1)[0]
                if device.startswith("/dev/") and not device.startswith("/dev/loop"):
                    devices.add(device)
        return name, log_folder, len(devices)

    looked.system, looked.log, looked.disks = await _in_thread(read)


async def look_around(world: World) -> Looked:
    """Everything at once, and never more than `LOOK_S`: what hangs is not found."""
    looked = Looked()
    jobs: list[Awaitable[None]] = [
        _files(world, looked),
        _containers(world, looked),
        _proxy(world, looked, "Caddy"),
        _proxy(world, looked, "Traefik"),
        *(_models_at(port, looked) for port in world.model_ports),
    ]
    if not world.image:
        jobs.append(_systemd(world, looked))
    tasks = [asyncio.ensure_future(job) for job in jobs]
    done, late = await asyncio.wait(tasks, timeout=LOOK_S)
    for task in late:
        task.cancel()
    await asyncio.gather(*late, return_exceptions=True)
    for task in done:
        task.result()  # a bug of ours is not hidden
    order = {port: i for i, port in enumerate(world.model_ports)}
    looked.models.sort(key=lambda m: order[m[1]])
    return looked


def count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def program_of(port: int) -> str:
    return {11434: "Ollama", 1234: "LM Studio"}.get(port, f"port {port}")


def report(world: World, looked: Looked) -> None:
    def line(name: str, text: str) -> None:
        say(f"  {name + ':':<12}{text}")

    say()
    say("Found on this computer:")
    line("System", "our container" if world.image else looked.system or "Linux")
    if not world.image:
        if looked.services is None:
            line("Services", "systemd did not answer")
        else:
            running, failed = looked.services
            line("Services", f"{running} running, {failed} failed")
    line("Log", "the system log" if looked.log else "no system log was found")
    if looked.engine:
        line(looked.engine, count(looked.containers, "running container"))
    for name, number, _ in looked.proxies:
        line(name, count(number, "address", "addresses"))
    if looked.models:
        line("AI", f"{count(len(looked.models), 'model')} on this computer")
    if looked.disks:
        line("Disks", str(looked.disks))


# -- question 1: where messages go ------------------------------------------------------------


@dataclass
class Channel:
    kind: str
    entry: dict[str, Any]  # the notifier without its secrets
    own_files: list[tuple[str, str, str]]  # (key such as "url_file", file name, value)
    summary: str

    def inline(self) -> dict[str, Any]:
        """The entry with the values themselves: for the test, and for the container."""
        return {**self.entry, **{key.removesuffix("_file"): v for key, _, v in self.own_files}}


def _web_address(text: str) -> str | None:
    """`text` as a web address, https:// added when nothing is written; None when it is none."""
    if not text:
        return None
    if "://" not in text:
        text = f"https://{text}"
    try:
        url = HttpUrl(text)
    except ValidationError:
        return None
    return str(url) if url.host and not url.username and not url.password else None


class _Ntfy:
    def __init__(self) -> None:
        self.topic = f"mon-{cli.new_topic()}"

    def ask(self, world: World) -> Channel:
        while True:
            own = ask(T.NTFY_SERVER)
            if not own:
                server = world.ntfy
                break
            found = _web_address(own)
            if found and not is_placeholder(found):
                server = found.rstrip("/")
                break
            say(T.NOT_AN_ADDRESS)
        say()
        for text in T.NTFY_STEPS:
            say(text)
        say(f"       {self.topic}")
        if server != world.ntfy:
            say(T.NTFY_OWN.format(server=server))
        say(T.NTFY_PRIVATE)
        wait(T.PRESS_ENTER)
        return Channel(
            "ntfy",
            {"type": "ntfy"},
            [("url_file", "ntfy-url", f"{server.rstrip('/')}/{self.topic}")],
            f"ntfy, topic {mask(self.topic)}",
        )


class _Telegram:
    def ask(self, world: World) -> Channel:
        say()
        for text in T.TELEGRAM_STEPS:
            say(text)
        while True:
            bot = hidden(T.TELEGRAM_PASTE)
            if not _BOT_TOKEN.fullmatch(bot):
                say(T.TELEGRAM_BAD)
                continue
            body, why = self._call(world, bot, "getMe")
            result = body.get("result") if isinstance(body, dict) else None
            name = result.get("username") if isinstance(result, dict) else None
            if not why and isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]{1,64}", name):
                break
            say(f"Telegram did not accept it: {why or 'an answer that makes no sense'}. Check it.")
        say(f"The bot is called {clean(name)}.")
        chat = self._chat(world, bot, str(name))
        return Channel(
            "telegram",
            {"type": "telegram", "chat_id": chat[0]},
            [("token_file", "telegram-token", bot)],
            f"Telegram, chat {chat[1]}",
        )

    def _call(self, world: World, bot: str, method: str) -> tuple[Any, str]:
        """The answer, and why it is none (never with the address: it holds the token)."""
        url = f"{world.telegram.rstrip('/')}/bot{bot}/{method}"
        try:
            status, body = asyncio.run(_get_json(url, deadline_s=REMOTE_S))
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            return None, why_not(exc)
        if status == 200 and isinstance(body, dict) and body.get("ok"):
            return body, ""
        said = body.get("description") if isinstance(body, dict) else None
        return body if status == 409 else None, (
            "409" if status == 409 else f"HTTP {status} {clean(said)}".strip()
        )

    def _chat(self, world: World, bot: str, name: str) -> tuple[str, str]:
        say(T.TELEGRAM_START.format(name=name))
        wait(T.PRESS_ENTER_ONLY)
        while True:
            body, why = self._call(world, bot, "getUpdates")
            if why == "409":
                say(T.TELEGRAM_WEBHOOK)
                while True:
                    number = ask(T.TELEGRAM_NUMBER)
                    if _CHAT_ID.fullmatch(number):
                        return number, number
                    say("That is not a chat number.")
            if why:
                say(f"Telegram did not answer: {why}.")
                wait(T.TRY_AGAIN_ENTER)
                continue
            chats = self._chats(body)
            if not chats:
                wait(T.TELEGRAM_NO_MESSAGE)
                continue
            if len(chats) == 1:
                number, title = chats[0]
                if yes(T.TELEGRAM_IS_YOU.format(chat=title), True):
                    return number, title
            else:
                options = [title for _, title in chats] + [T.TELEGRAM_NONE]
                chosen = choose(T.TELEGRAM_WHICH, options, None)
                if chosen < len(chats):
                    return chats[chosen]
            wait(T.OTHER_CHAT)

    @staticmethod
    def _chats(body: Any) -> list[tuple[str, str]]:
        found: dict[str, str] = {}
        updates = body.get("result") if isinstance(body, dict) else None
        for update in updates if isinstance(updates, list) else []:
            for value in update.values() if isinstance(update, dict) else []:
                chat = value.get("chat") if isinstance(value, dict) else None
                if not isinstance(chat, dict) or not isinstance(chat.get("id"), int):
                    continue
                words = [chat.get("title")] if chat.get("title") else []
                if not words:
                    words = [chat.get("first_name"), chat.get("last_name")]
                title = clean(" ".join(w for w in words if isinstance(w, str)))
                if isinstance(chat.get("username"), str):
                    title = clean(f"{title} (@{chat['username']})")
                found[str(chat["id"])] = title or "a chat without a name"
        return list(found.items())[-MODELS_SHOWN:]


_WEBHOOKS = {
    "discord": (
        "Discord",
        T.DISCORD_STEPS,
        ("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"),
    ),
    "slack": ("Slack", T.SLACK_STEPS, ("https://hooks.slack.com/",)),
}


class _Webhook:
    def __init__(self, kind: str) -> None:
        self.kind = kind

    def ask(self, world: World) -> Channel:
        name, steps, prefixes = _WEBHOOKS[self.kind]
        say()
        for text in steps:
            say(text)
        while True:
            typed = hidden(T.WEBHOOK_ASK)
            url = typed if "://" in typed and _web_address(typed) else None
            if url is None or is_placeholder(url):
                say(T.NOT_AN_ADDRESS)
                continue
            if url.startswith(prefixes) or yes(T.WEBHOOK_UNLIKE.format(name=name), False):
                break
        return Channel(
            self.kind,
            {"type": self.kind},
            [("url_file", f"{self.kind}-webhook", url)],
            name,
        )


class _Email:
    def ask(self, world: World) -> Channel:
        while not _EMAIL_RE.match(address := ask(T.EMAIL_ADDRESS)):
            say(T.EMAIL_BAD)
        domain = address.rpartition("@")[2].lower()
        google = domain in ("gmail.com", "googlemail.com")
        server = "smtp.gmail.com" if google else f"smtp.{domain}"
        while True:
            host = ask(T.SMTP_SERVER, server)
            if re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", host) and not is_placeholder(
                f"smtp://{host}"
            ):
                break
            say("That is not a server name.")
        while True:
            port = ask(T.SMTP_PORT, "587")
            if port.isascii() and port.isdigit() and 0 < int(port) <= 65535:
                break
            say("Please type a number from 1 to 65535.")
        guess = {"465": 1, "25": 2}.get(port, 0)
        security = ("starttls", "tls", "none")[choose(T.SMTP_SECURITY, T.SMTP_SECURITIES, guess)]
        entry: dict[str, Any] = {"type": "email", "smtp_host": host}
        if int(port) != {"starttls": 587, "tls": 465, "none": 25}[security]:
            entry["smtp_port"] = int(port)
        if security != "starttls":
            entry["smtp_security"] = security
        files = []
        if security != "none":
            if google:
                say(T.GMAIL)
            name = ask(T.SMTP_NAME, address)
            # A login needs both: without the second one there is no login.
            if name != "-" and (typed := hidden(T.SMTP_LOGIN_WORD)):
                entry["username"] = name
                # Google shows an app password in four groups; the spaces are not in it.
                if google:
                    typed = typed.replace(" ", "")
                files.append(("password_file", "smtp-password", typed))
        entry["from_address"] = address
        entry["to"] = [address]
        return Channel("email", entry, files, f"email to {clean(address)}")


async def _send(world: World, channel: Channel) -> str | None:
    """The test message of `check-config --send-test`. None, or why it could not be sent."""
    entry = channel.inline()
    if channel.kind == "telegram" and world.telegram != TELEGRAM_API:
        entry["url"] = world.telegram
    cfg = NotifierConfig.model_validate(entry)
    values = [v for _, _, v in channel.own_files]
    # A server may name the topic or the last part of a webhook on its own.
    values += [v.rsplit("/", 1)[1] for v in values if "://" in v and len(v.rsplit("/", 1)[1]) > 5]

    def redact(text: str) -> str:
        for value in values:
            text = text.replace(value, "***")
        return Redactor()(text)

    async with new_client() as client:
        results = await send_test(
            build_notifiers([cfg], client), "by monaitoring init", redact, None
        )
    error = results[0][1]
    return None if error is None else clean(error, REASON_MAX)


def ask_channel(world: World, ntfy: _Ntfy) -> Channel | None:
    """Question 1, with the test message. None: nothing is sent."""
    askers: list[Any] = [ntfy, _Telegram(), _Webhook("discord"), _Webhook("slack"), _Email()]
    while True:
        say()
        chosen = choose(T.CHANNEL_Q, T.CHANNELS, 0)
        if chosen >= len(askers):
            if chosen == len(askers):
                say(T.OTHER_CHANNEL)
            return None
        asker = askers[chosen]
        channel: Channel = asker.ask(world)
        while True:
            say(T.SENDING)
            error = asyncio.run(_send(world, channel))
            if error is None and yes(T.ARRIVED, True):
                return channel
            say(T.NOT_SENT.format(why=error) if error else T.NOT_ARRIVED)
            action = choose(T.WHAT_NOW, T.WHAT_NOW_CHOICES, 0)
            if action == 1:
                channel = asker.ask(world)
            elif action == 2:
                break
            elif action == 3:
                return channel
            elif action == 4:
                return None


# -- question 2: what to check ----------------------------------------------------------------


@dataclass
class Checks:
    proxies: list[tuple[str, int, list[str]]] = field(default_factory=list)
    probes: list[dict[str, Any]] = field(default_factory=list)

    def summary(self) -> str:
        parts = [f"all of {name} ({number})" for name, number, _ in self.proxies]
        parts += [p["name"] for p in self.probes]
        return clean(", ".join(parts), 200) if parts else "nothing more"


def _netloc(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if is_loopback(host):
        host = "127.0.0.1"
    return f"{host}:{parts.port or (443 if parts.scheme == 'https' else 80)}"


def _add_probe(checks: Checks, name: str, url: str, status: int | None) -> None:
    base = clean(name) or "website"
    taken = {p["name"] for p in checks.probes}
    name, number = base, 1
    while name in taken:
        number += 1
        name = f"{base[: NAME_MAX - 4]}-{number}"
    probe: dict[str, Any] = {"name": name, "url": url}
    # Like a discovered address: a password page or a missing page at / means it runs.
    if status is not None and 400 <= status < 500:
        probe["max_ok_status"] = 499
    checks.probes.append(probe)


def _answered(status: int) -> str:
    if status in (401, 403):
        return f"answers with {status} (asks for a password)"
    if status == 404:
        return "answers with 404 (no page at /, but it runs)"
    return f"answers with {status}"


def _typed_url(text: str) -> list[str]:
    """What to try for what was typed, or nothing when it is no address."""
    if not re.fullmatch(r"\S{1,2000}", text):
        return []
    if text.lower().startswith(("tcp://", "ping://")):
        with contextlib.suppress(ValidationError):
            return [str(ProbeConfig(name="typed", url=text).url)]
        return []
    tries = [text] if "://" in text else [f"https://{text}", f"http://{text}"]
    found = []
    for one in tries:
        with contextlib.suppress(ValidationError):
            url = HttpUrl(one)
            if url.host:
                found.append(str(url))
    return found


def _is_near(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if is_loopback(host):
        return True
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return "." not in host or host.endswith((".local", ".lan", ".internal", ".home.arpa"))


async def _try_address(urls: list[str]) -> tuple[str, int | None, str]:
    """(the address that answered or the first one, status, why not). A port or a ping has
    no status."""
    if urls[0].startswith(("tcp://", "ping://")):
        parts = urlsplit(urls[0])
        host = parts.hostname or ""
        try:
            answer = (
                await netcheck.tcp(host, parts.port or 0, REMOTE_S)
                if parts.scheme == "tcp"
                else await netcheck.ping(host, REMOTE_S)
            )
        except netcheck.PingNotAllowed:  # said already; kept without a question
            return urls[0], None, ""
        return urls[0], None, answer.error or ""
    first_why = ""
    for url in urls:
        near = _is_near(url)
        try:
            status = await _probe_status(url, LOCAL_S if near else REMOTE_S, near)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
            first_why = first_why or why_not(exc)
            continue
        if status < 500:
            return url, status, ""
        return url, status, f"it answers with {status} (an error of the server)"
    return urls[0], None, first_why


def ask_checks(world: World, looked: Looked) -> Checks:
    checks = Checks(proxies=list(looked.proxies))
    say()
    say(T.CHECKS_Q)
    for name, number, _ in looked.proxies:
        say(T.PROXY_ADDRESSES.format(proxy=name, count=count(number, "address", "addresses")))
    covered = {_netloc(u) for _, _, urls in looked.proxies for u in urls}
    ports = [p for p in looked.ports if _netloc(p.url) not in covered]
    if ports:
        say(T.PORTS)
        width = max(len(p.name) for p in ports)
        for number, p in enumerate(ports, 1):
            say(f"  {number}  {p.name:<{width}}  {p.url}  {_answered(p.status)}")
        while True:
            say(f"{T.PORTS_WHICH}:")
            answer = stripped(input("> "))
            words = re.split(r"[\s,]+", answer) if answer else []
            if answer == "0":
                break
            if all(w.isascii() and w.isdigit() and 1 <= int(w) <= len(ports) for w in words):
                for i in sorted({int(w) - 1 for w in words}) if words else range(len(ports)):
                    _add_probe(checks, ports[i].name, ports[i].url, ports[i].status)
                break
            say(f"Please type numbers from 1 to {len(ports)}, or 0 for none.")
    while True:
        say(T.ANOTHER if checks.proxies or checks.probes or ports else T.FIRST)
        typed = stripped(input("> "))
        if not typed:
            return checks
        urls = _typed_url(typed)
        if not urls:
            say(T.BAD_ADDRESS)
            continue
        if urlsplit(urls[0]).username or urlsplit(urls[0]).password:
            say(T.NO_LOGIN_IN_URL)
            continue
        if urls[0].startswith("ping://") and not netcheck.ping_allowed():
            say(T.NO_PINGS)
        url, status, why = asyncio.run(_try_address(urls))
        if any(p["url"] == url for p in checks.probes):
            say(T.DUPLICATE)
            continue
        if why:
            say(f"It does not answer well: {why}.")
            if not yes(T.KEEP_ANYWAY, False):
                continue
        elif status is not None:
            say(f"It {_answered(status)}.")
        elif not url.startswith("ping://") or netcheck.ping_allowed():
            say("It answers.")
        parts = urlsplit(url)
        name = parts.hostname or "website"
        if parts.port:
            name = f"{name}-{parts.port}"
        _add_probe(checks, name, url, status)


# -- question 3: the AI -----------------------------------------------------------------------


@dataclass
class Model:
    entry: dict[str, Any]  # of models.default, without the key
    key: str = ""  # the API key, "" for none
    summary: str = ""
    names: list[str] = field(default_factory=list)  # what else there is with this key


def _provider(model: Model, extra: dict[str, Any]) -> ProviderConfig:
    return ProviderConfig.model_validate({**model.entry, **extra})


async def _ask_model(world: World, model: Model) -> str | None:
    """The tiny question of `check-config --send-test`. None, or why there was no answer."""
    from .config import Config

    extra: dict[str, Any] = {}
    variable = "MONAITORING_INIT_KEY"
    if model.key:
        os.environ[variable] = model.key
        extra["api_key_env"] = variable
    if model.entry.get("provider") == "anthropic" and world.anthropic != World.anthropic:
        extra["url"] = world.anthropic
    redact = Redactor([("API key", model.key)] if model.key else [])
    try:
        async with new_client() as client:
            error = await cli._ask(
                _provider(model, extra), Config(), client, redact, "/nonexistent"
            )
    finally:
        os.environ.pop(variable, None)
    return None if error is None else clean(error, REASON_MAX)


def _list_models(url: str, headers: dict[str, str]) -> tuple[list[str], str]:
    local = is_loopback(urlsplit(url).hostname or "")
    try:
        status, body = asyncio.run(
            _get_json(
                f"{url.rstrip('/')}/models", deadline_s=REMOTE_S, headers=headers, local=local
            )
        )
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        return [], why_not(exc)
    if status in (401, 403):
        return [], f"HTTP {status}: the key was not accepted"
    if status != 200:
        return [], f"HTTP {status}"
    found = model_ids(body)
    return found, "" if found else "it names no model that can answer"


def _pick_model(names: list[str]) -> str:
    say()
    options = [clean(n) for n in names[:MODELS_SHOWN]]
    if len(names) > MODELS_SHOWN:
        options.append(T.AI_MORE_MODELS)
    chosen = choose(T.AI_MODEL, options, 0)
    if chosen < MODELS_SHOWN:
        return names[chosen]
    for number, name in enumerate(names, 1):
        say(f"  {number}  {clean(name)}")
    while True:
        answer = ask(T.AI_MODEL_NAME)
        if answer.isascii() and answer.isdigit() and 1 <= int(answer) <= len(names):
            return names[int(answer) - 1]
        if answer in names:
            return answer
        say("That is not on the list.")


def _openai_entry(url: str, model: str) -> dict[str, Any]:
    return {"url": url.rstrip("/"), "model": model}


def _with_key(world: World, kind: str) -> Model | None:
    """OpenAI or Claude: the warning, the key, the list of models."""
    if kind == "claude" and not world.has_anthropic():
        say(T.AI_NEEDS_SDK)
        program = world.host.program
        if program == service_install.USUAL_PROGRAM:
            code(f"  {service_install.INSTALL_COMMANDS.splitlines()[1]} \\")
            code("    'monaitoring[anthropic]'")
        else:
            code("  uv sync --extra anthropic   # or: pip install 'monaitoring[anthropic]'")
        return None
    say(T.AI_WARNING)
    while True:
        key = hidden(T.AI_KEY)
        if not key:
            say("A key is needed for this one.")
            continue
        if kind == "openai":
            names, why = _list_models(world.openai, {"Authorization": f"Bearer {key}"})
        else:
            names, why = _list_models(
                f"{world.anthropic.rstrip('/')}/v1",
                {"x-api-key": key, "anthropic-version": "2023-06-01"},
            )
        if names:
            break
        say(T.AI_NO_LIST.format(why=why))
        if not yes(T.KEY_AGAIN, True):
            return None
    return _keyed(world, kind, key, names)


def _keyed(world: World, kind: str, key: str, names: list[str]) -> Model:
    name = _pick_model(names)
    if kind == "openai":
        entry = _openai_entry(world.openai, name)
        return Model(entry, key, f"{clean(name)} (OpenAI)", names)
    entry = {"provider": "anthropic", "model": name}
    return Model(entry, key, f"{clean(name)} (Claude)", names)


def _another_address() -> Model:
    while True:
        url = _web_address_or_http(ask(T.AI_URL))
        if url:
            break
        say(T.BAD_ADDRESS)
    key = hidden(T.AI_KEY_OPTIONAL)
    names, why = _list_models(url, {"Authorization": f"Bearer {key}"} if key else {})
    if names:
        model = _pick_model(names)
    else:
        say(T.AI_NO_LIST.format(why=why))
        while not 0 < len(model := ask(T.AI_TYPE_MODEL)) <= 200:
            pass
    return Model(_openai_entry(url, model), key, f"{clean(model)} at {clean(url)}")


def _web_address_or_http(text: str) -> str | None:
    """The `/v1` base of an OpenAI-compatible server; http:// for one without a scheme."""
    if not text:
        return None
    found = _web_address(text if "://" in text else f"http://{text}")
    if found is None:
        return None
    return found.rstrip("/") + ("/v1" if urlsplit(found).path in ("", "/") else "")


def ask_ai(world: World, looked: Looked) -> Model | None:
    """Question 3, with the test question. None: no AI."""
    own = looked.models
    while True:
        say()
        shown = own[:MODELS_SHOWN]
        options = [f"{clean(name)} (on this computer, {program_of(port)})" for name, port in shown]
        if len(own) > MODELS_SHOWN:
            options.append(T.AI_MORE_MODELS)
        rest = len(options)
        options += [T.AI_OPENAI, T.AI_CLAUDE, T.AI_ADDRESS, T.AI_NONE]
        chosen = choose(T.AI_Q, options, 0 if own else len(options) - 1, T.AI_OTHERS)
        if chosen == len(options) - 1:
            return None
        if chosen < len(shown):
            model = _local_model(*shown[chosen])
        elif chosen < rest:
            names = [f"{clean(name)} ({program_of(port)})" for name, port in own]
            model = _local_model(*own[choose(T.AI_MODEL, names, None)])
        elif chosen - rest == 2:
            model = _another_address()
        else:
            found = _with_key(world, "openai" if chosen == rest else "claude")
            if found is None:
                continue
            model = found
        while True:
            say(T.AI_ASKING)
            started = time.monotonic()
            error = asyncio.run(_ask_model(world, model))
            seconds = time.monotonic() - started
            if error is None:
                say(T.AI_ANSWERED.format(seconds=round(seconds)))
                if seconds > SLOW_AI_S:
                    say(T.AI_SLOW)
                return model
            say(T.AI_FAILED.format(why=error))
            action = choose(T.WHAT_NOW, T.WHAT_NOW_CHOICES, 0)
            if action == 1:
                if chosen - rest == 2:
                    model = _another_address()
                elif chosen >= rest:
                    kind = "openai" if chosen == rest else "claude"
                    model = _keyed(world, kind, model.key, model.names)
                else:
                    break  # a model found here: typed again means choosing again
            elif action == 2:
                break
            elif action == 3:
                return model
            elif action == 4:
                return None


def _local_model(name: str, port: int) -> Model:
    url = f"http://127.0.0.1:{port}/v1"
    return Model(_openai_entry(url, name), "", f"{clean(name)} (on this computer)")


# -- question 4: the home network -------------------------------------------------------------


def ask_lan(world: World) -> str | None:
    """Question 4: the address to listen on, or None for this computer only."""
    address = world.address()
    kind = network_of(address)
    say()
    if kind != "home" or address is None:
        say(T.LAN_PUBLIC if kind == "public" else T.LAN_NO_NETWORK)
        return None
    if not yes(T.LAN_Q, False):
        return None
    say(T.LAN_YES.format(address=f"[{address}]" if ":" in address else address))
    return address


# -- the end ----------------------------------------------------------------------------------


@dataclass
class Answers:
    channel: Channel | None = None
    checks: Checks = field(default_factory=Checks)
    model: Model | None = None
    lan: str | None = None

    def files(self) -> list[tuple[str, str]]:
        """(file name, value) of everything that gets a file of its own."""
        found = [
            (name, value) for _, name, value in (self.channel.own_files if self.channel else [])
        ]
        if self.model and self.model.key:
            found.append(("ai-key", self.model.key))
        return found

    def data(self, paths: dict[str, str], *, inline: bool = False) -> dict[str, Any]:
        """The config. `paths`: the path for each file name. `inline`: the values of the
        notifier stand in the file itself (our container)."""
        data: dict[str, Any] = {}
        if self.channel:
            entry = self.channel.inline() if inline else dict(self.channel.entry)
            if not inline:
                for key, name, _ in self.channel.own_files:
                    entry[key] = paths[name]
            data["notify"] = [entry]
        if self.checks.probes:
            data["probes"] = self.checks.probes
        if self.checks.proxies:
            data["discovery"] = {
                name.lower(): {"enabled": True} for name, _, _ in self.checks.proxies
            }
        if self.model:
            entry = dict(self.model.entry)
            if self.model.key:
                entry["api_key_file"] = paths["ai-key"]
            data["models"] = {"default": entry}
        if self.lan:
            host = f"[{self.lan}]" if ":" in self.lan else self.lan
            data["server"] = {"listen": self.lan, "public_url": f"http://{host}:9130"}
            data["auth"] = {"read": "login"}
        return data

    def lines(self) -> list[str]:
        where = f"http://{self.lan}:9130, with login" if self.lan else "only on this computer"
        return [
            f"Messages: {self.channel.summary if self.channel else 'none are sent'}",
            f"Checked: {self.checks.summary()}",
            f"AI: {self.model.summary if self.model else 'none'}",
            f"Dashboard: {where}",
        ]


class Guide:
    def __init__(self, world: World, config: Path | None) -> None:
        self.world = world
        self.host = world.host
        self.config = config
        if config is not None:
            self.mode = "file"
        elif world.image:
            self.mode = "image"
        elif self.host.is_nixos():
            self.mode = "nixos"
        else:
            self.mode = "systemd"
        self.committed = False  # the one yes was given
        self.done = False  # everything is set up
        self.text = ""  # the config that is written

    # -- where the config goes ------------------------------------------------------------

    @property
    def target(self) -> Path | None:
        if self.mode == "file":
            assert self.config is not None
            return Path(os.path.abspath(self.config))
        if self.mode == "image":
            return Path(os.environ.get("MONAITORING_IMAGE_CONFIG", "/config/config.yaml"))
        if self.mode == "systemd":
            return self.host.at(CONFIG)
        return None

    def shown_target(self) -> str:
        return CONFIG if self.mode == "systemd" else str(self.target)

    def is_untouched(self, path: Path) -> bool:
        """Our example, or the file that comes with the image: it counts as no config."""
        try:
            if not path.is_file() or path.is_symlink():
                return False
            content = path.read_bytes()
        except OSError:
            return False
        if content == service_install.packaged("monaitoring.yaml"):
            return True
        if self.mode != "image":
            return False
        import yaml

        try:
            return bool(yaml.safe_load(content) == {"server": {"listen": "127.0.0.1"}})
        except (yaml.YAMLError, ValueError, RecursionError):
            return False

    def refuse(self) -> str | None:
        """What stops the command before the first question, or None."""
        if self.mode == "systemd":
            if not self.host.at("/run/systemd/system").is_dir():
                return T.NEEDS_CONFIG
            if self.host.euid != 0:
                return T.NEEDS_ROOT.format(program=self.host.program)
            service_install.check_program(self.host, again="init")
        target = self.target
        if target is None or not os.path.lexists(target) or self.is_untouched(target):
            if self.mode == "file" and target is not None:
                return self.not_writable(target)
            return None
        return self.exists_text(target)

    def not_writable(self, target: Path) -> str | None:
        folder = target.parent
        while not folder.exists():
            folder = folder.parent
        if folder.is_dir() and os.access(folder, os.W_OK | os.X_OK):
            return None
        return f"cannot write {target}: {folder} is not a folder that you may write into."

    def exists_text(self, target: Path) -> str:
        shown = self.shown_target()
        if self.mode == "image":
            return "\n".join(
                [
                    T.EXISTS.format(path=shown),
                    "Edit it: change config/config.yaml on your computer, then restart "
                    "monaitoring.",
                    "Start again: move config/config.yaml away, then run init again.",
                    "Check it: sudo docker exec monaitoring monaitoring doctor",
                ]
            )
        sudo = "sudo " if self.mode == "systemd" else ""
        program = self.host.program if self.mode == "systemd" else "monaitoring"
        edit = "sudoedit" if sudo else "nano"
        lines = [
            T.EXISTS.format(path=shown),
            f"Edit it:     {edit} {shown}"
            + (", then sudo systemctl restart monaitoring" if sudo else ""),
            f"Start again: {sudo}mv {shown} {shown}.old, then {sudo}{program} init"
            + ("" if sudo else f" --config {shown}"),
            f"Check it:    {sudo}{program} doctor" + ("" if sudo else f" --config {shown}"),
        ]
        with contextlib.suppress(OSError, UnicodeError):
            if self.mode == "systemd" and target.read_text().startswith(HEADER):
                lines.append(
                    f"If an earlier init was stopped, finish with: sudo {program} install-service"
                )
        return "\n".join(lines)

    # -- the run ----------------------------------------------------------------------------

    def run(self) -> int:
        if problem := self.refuse():
            code(problem)
            return 1
        say(T.WELCOME)
        say()
        say(T.LOOKING)
        looked = asyncio.run(look_around(self.world))
        report(self.world, looked)
        answers = Answers()
        ntfy = _Ntfy()
        questions: list[Callable[[], None]] = [
            lambda: setattr(answers, "channel", ask_channel(self.world, ntfy)),
            lambda: setattr(answers, "checks", ask_checks(self.world, looked)),
            lambda: setattr(answers, "model", ask_ai(self.world, looked)),
            lambda: setattr(answers, "lan", ask_lan(self.world)),
        ]
        for question in questions:
            question()
        while True:
            say()
            say(T.SUMMARY)
            for number, line in enumerate(answers.lines(), 1):
                say(f"  {number}  {line}")
            say(f"{T.CHANGE}:")
            answer = stripped(input("> "))
            if not answer:
                break
            if answer in ("1", "2", "3", "4"):
                questions[int(answer) - 1]()
            else:
                say("Please type a number from 1 to 4, or only Enter.")
        return self.finish(answers)

    def finish(self, answers: Answers) -> int:
        if self.mode == "nixos":
            return self.finish_nixos(answers)
        if self.mode == "image":
            return self.finish_image(answers)
        return self.finish_files(answers)

    def names_in(self, folder: Path, wanted: list[tuple[str, str]]) -> dict[str, str]:
        """For each secret file a name in `folder` that holds nothing else yet."""
        found: dict[str, str] = {}
        for name, value in wanted:
            free, number = name, 1
            while True:
                path = folder / free
                if not os.path.lexists(path):
                    break
                with contextlib.suppress(OSError):
                    if not path.is_symlink() and path.read_bytes() == f"{value}\n".encode():
                        break
                number += 1
                free = f"{name}-{number}"
            found[name] = free
        return found

    def finish_files(self, answers: Answers) -> int:
        target = self.target
        assert target is not None
        folder = target.parent
        own = answers.files()
        names = self.names_in(folder, own)
        real = Path(CONFIG).parent if self.mode == "systemd" else folder
        paths = {name: str(real / names[name]) for name, _ in own}
        self.text = config_text(answers.data(paths))
        check_text(self.text)
        files = [(paths[name], f"{value}\n".encode()) for name, value in own]

        say()
        say("This is the config (secrets are not in it):")
        code(textwrap.indent(self.text.rstrip("\n"), "    "))
        say()
        rights = "0640, root and monaitoring" if self.mode == "systemd" else "0600"
        for path, _ in files:
            say(f"A secret goes into {path} ({rights}).")

        if self.mode == "file":
            say(f"The config goes into {target}.")
            if not yes(T.DO_IT, True):
                say(STOPPED)
                return 1
            self.committed = True
            self.write_files(target, files)
            return self.finished_file(target)

        plan = service_install.plan_install(
            self.host, with_hook=False, config=self.text.encode(), files=files
        )
        say("Then:")
        for step in plan.steps:
            say(f"  - {step.text}")
        for note in plan.notes:
            say(f"note: {note}")
        if not yes(T.DO_IT, True):
            say(STOPPED)
            return 1
        self.committed = True
        service_install.apply(self.host, plan)
        sys.stdout.flush()
        if problem := service_install.wait_until_it_answers(self.host):
            code(service_install.not_answering(self.host, problem))
            return 1
        return self.finished_service(answers)

    def write_files(self, target: Path, files: list[tuple[str, bytes]]) -> None:
        """`--config`: the secrets first, so that the config is never without them."""
        here = replace(self.host, root=Path("/"), chown=lambda *args: None)
        for path, content in files:
            service_install.put_own_file(here, path, content, 0o600, 0)
        untouched = self.is_untouched(target)
        service_install._put(here, str(target), self.text.encode(), 0o600, new_only=not untouched)
        if target.read_bytes() != self.text.encode():
            raise InstallError(f"there is a config at {target} now; it was not changed")

    def finished_file(self, target: Path) -> int:
        say()
        say("Written. Start monaitoring with:")
        code(f"  {self.host.program} run --config {shlex.quote(str(target))}")
        say(
            "Then open http://127.0.0.1:9130. The admin key is asked there; monaitoring says in "
            "its log where the file with it is."
        )
        say(f"Change the config in {target}, then start monaitoring again.")
        say(T.HEARTBEAT)
        return 0

    def finished_service(self, answers: Answers) -> int:
        self.done = True
        base = service_install.base_url(self.host)
        say()
        say("monaitoring runs.")
        code(f"  Dashboard:  {base}")
        if answers.lan:
            code(f"  From another device: http://{answers.lan}:9130")
        code(f"  Admin key:  sudo cat {service_install._admin_key(self.host)}")
        code(f"  Change it:  sudoedit {CONFIG}")
        code("  then:       sudo systemctl restart monaitoring")
        say(T.HEARTBEAT)
        say()
        say("This is what `monaitoring doctor` says:")
        sys.stdout.flush()
        self.world.doctor()  # last: it gives up root for good
        return 0

    def finish_nixos(self, answers: Answers) -> int:
        own = answers.files()
        paths = {name: f"/etc/monaitoring/{name}" for name, _ in own}
        data = answers.data(paths)
        check_text(config_text(data))
        say()
        say("NixOS builds its services from your configuration, so nothing was written.")
        say("Add this to configuration.nix (the module: see #install-nixos in the docs):")
        code("")
        code("services.monaitoring = {")
        code("  enable = true;")
        code("  settings = " + to_nix(data, 1) + ";")
        code("};")
        code("")
        say("Then run: sudo nixos-rebuild switch")
        if own:
            say("After that, write each secret into its file. Each command waits for one")
            say("line: paste it and press Enter. It is not shown.")
            for name, _ in own:
                if name == "ntfy-url":
                    say("For ntfy-url paste the server address, a /, and the name you gave")
                    say("the app above.")
                code(
                    "sudo bash -c 'mkdir -p /etc/monaitoring; chmod 0755 /etc/monaitoring; "
                    "umask 027; read -rs v; "
                    f'printf "%s\\n" "$v" > {paths[name]}; '
                    f"chgrp monaitoring {paths[name]}'"
                )
        say(T.HEARTBEAT)
        return 0

    def finish_image(self, answers: Answers) -> int:
        folder = self.target.parent if self.target else Path("/config")
        paths = {name: str(folder / name) for name, _ in answers.files()}
        text = config_text(answers.data(paths, inline=True))
        check_text(text)
        say()
        say("Our container cannot write its own config, so nothing was written.")
        say("Put this into config/config.yaml on your computer. It holds your secrets:")
        code("----- config/config.yaml -----")
        code(text.rstrip("\n"))
        code("----- end -----")
        say("Only root and the container may read it:")
        code("sudo chown root:9130 config/config.yaml && sudo chmod 0640 config/config.yaml")
        if answers.model and answers.model.key:
            say("The AI key goes into a file of its own. In the folder of compose.yaml, run")
            say("this, paste the key and press Enter:")
            code(
                'sudo bash -c \'umask 027; read -rs k; printf "%s\\n" "$k" > config/ai-key; '
                "chown root:9130 config/ai-key'"
            )
        say("Then restart: sudo docker compose restart monaitoring (Podman: sudo podman ...)")
        say(T.HEARTBEAT)
        return 0

    def stopped(self) -> str:
        if self.done:
            return f"Stopped. monaitoring is set up; check it with: sudo {self.host.program} doctor"
        if not self.committed:
            return STOPPED
        target = self.target
        written = False
        if target is not None:
            with contextlib.suppress(OSError):
                written = target.read_bytes() == self.text.encode()
        sudo = "sudo " if self.mode == "systemd" else ""
        if not written:
            return f"Stopped. Run {sudo}{self.host.program} init again."
        if self.mode == "file":
            return f"Stopped. The config is written: {self.host.program} run --config {target}"
        return (
            f"Stopped. The config is written; finish with: sudo {self.host.program} install-service"
        )


def command(*, config: Path | None, world: World | None = None) -> int:
    world = world or real_world()
    if not (sys.stdin and sys.stdout and sys.stdin.isatty() and sys.stdout.isatty()):
        print(T.NO_TERMINAL_IMAGE if world.image else T.NO_TERMINAL, file=sys.stderr)
        return 2
    # A terminal that cannot show a character of a name must not end the program.
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]
    logging.getLogger().addHandler(logging.NullHandler())  # no log line between questions
    guide = Guide(world, config)
    try:
        return guide.run()
    except (KeyboardInterrupt, EOFError):
        print()
        say(guide.stopped())
        return 130
    except InstallError as exc:
        say(f"monaitoring: {exc}")
    except OSError as exc:
        say(
            f"monaitoring: could not write or read {exc.filename}: {exc.strerror}. Correct "
            "this, then run init again."
        )
    if guide.committed:  # `init` itself would now find a config
        say(guide.stopped())
    return 1
