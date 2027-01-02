"""Virtual machines (libvirt): crashed, paused by a disk error, failed, or not started with the
computer. Only reads.

Every 60 s `virsh --readonly` lists the machines by UUID (a name may begin with "-" or hold
spaces), then asks each one for its name and autostart (`dominfo`) and for its state and the
reason of it (`domstate --reason`). A machine that runs, or that a person paused or stopped, is
no problem. Everything is one short call with a time limit: a libvirt that does not answer
counts as failed after `LOOKS_TO_DOWN` looks in a row, and then its machines are not asked.

`meta` keeps what ran at the last look, what ran since the computer started and what is open,
so that a restart of monaitoring neither loses a crash nor says that a stopped machine did
not start. The computer's start is told by the kernel's boot id and its boot time (which
counts the time it slept), never by the clock.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import logging
import os
import re
import shutil
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from .. import settle
from ..config import MachinesDetector as MachinesSettings
from ..disks import FULL_MARKER
from ..models import Severity, Signal, SignalStatus, one_line, utcnow
from ..store import Store, is_storage_error
from . import CHECK_OFF

log = logging.getLogger(__name__)

SOURCE = "machines"
META = "machines"
IN_IGNORE_MACHINES = "not watched any more: it is in detectors.machines.ignore"
INTERVAL_S = 60.0
MAX_MACHINES = 200  # the first 200 of the list are watched
LOOKS_TO_DOWN = 3  # looks in a row without an answer before libvirt is a problem
AUTOSTART_WAIT_S = 300  # after the start of the computer
CALL_LIMIT_S = 20.0  # one virsh call
ALL_LIMIT_S = 40.0  # all the machines of one look
OUTPUT_LIMIT = 256 * 1024  # bytes of one answer; more is a failed call
PARALLEL = 3
# virsh is told the language, so that its words are the ones read here.
ENV = {"LC_ALL": "C", "LANG": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
LOG_DIR = "/var/log/libvirt/qemu/"
# libvirt's read-only sockets, as its own daemon names them (monolithic, or virtqemud).
READ_ONLY_SOCKETS = ("/run/libvirt/libvirt-sock-ro", "/run/libvirt/virtqemud-sock-ro")
MAX_SAID = 8  # machines in the lines for the AI

# Kinds of problem (the `open` ones are kept in meta).
CRASHED = "crashed"  # the machine stopped after a crash of its system, or of its program
FAILED = "failed"  # its program did not start the machine
PAUSED_IO = "paused-io"  # paused because its disk gave an error: usually a full disk
AUTOSTART = "autostart"  # it starts with the computer, and it did not
LIBVIRT = "libvirt"  # libvirt itself does not answer
# A shut-off machine with one of these reasons may have been meant to start with the computer.
# libvirt gives "shutdown" and "destroyed" only for a machine that ran since libvirt began:
# a person stopped it, so it is not asked about. "unknown" is what libvirt says after a start
# of the computer. Reasons such as migrated, saved or from snapshot are a person's or another
# host's.
AUTOSTART_REASONS = ("", "unknown", "failed", "crashed")
# A problem that stays while the machine is off with one of these: libvirt was restarted.
FORGETTING_REASONS = ("", "unknown")
# States in which a machine is up (also paused by a person or a migration, or in shutdown).
UP_STATES = ("running", "blocked", "idle", "pmsuspended", "in shutdown", "paused")
# A computer that is up longer than this when the check first looks: the start was not seen,
# so no machine can be told to have failed to start with it.
SEEN_START_S = 900

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
STATE = re.compile(r"([a-z ]+?)(?: \(([^()]*)\))?")
# virsh prints this reason with a space and capitals; the API calls it "ioerror".
REASON_SPELLING = {"i/o error": "ioerror"}

MARKERS = {
    CRASHED: f"{SOURCE}:crashed",
    FAILED: f"{SOURCE}:failed",
    AUTOSTART: f"{SOURCE}:autostart",
}


@dataclass(frozen=True)
class Info:
    name: str
    state: str  # "running", "paused", "shut off", "crashed", ...
    reason: str  # "" when libvirt gives none: "shutdown", "ioerror", "crashed", ...
    autostart: bool


def parse_uuids(text: str) -> list[str]:
    """The UUIDs of `virsh list --all --uuid`, at most MAX_MACHINES; other lines are skipped."""
    found = [line.strip() for line in text.splitlines()]
    return [u for u in dict.fromkeys(found) if UUID.fullmatch(u)][:MAX_MACHINES]


def parse_dominfo(text: str) -> tuple[str, bool] | None:
    """(name, autostart) of `virsh dominfo`. The name may hold spaces and colons."""
    name: str | None = None
    autostart: str | None = None
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key == "Name":
            name = value.strip()
        elif key == "Autostart":
            autostart = value.strip()
    if name is None or autostart not in ("enable", "disable"):
        return None
    return name, autostart == "enable"


def parse_state(text: str) -> tuple[str, str] | None:
    """(state, reason) of `virsh domstate --reason`, such as ("shut off", "destroyed")."""
    line = next((s.strip() for s in text.splitlines() if s.strip()), "")
    found = STATE.fullmatch(line)
    if found is None:
        return None
    reason = (found.group(2) or "").strip().lower()
    return found.group(1), REASON_SPELLING.get(reason, reason)


def verdict(
    info: Info, *, ran: bool, open_kind: str | None, started: bool, uptime: float
) -> str | None:
    """The kind of problem of one machine, or None. `ran`: it ran at the last look.
    `open_kind`: the problem it had before, so that a stop after a crash stays one."""
    if info.state == "crashed":
        return CRASHED
    if info.state == "paused" and info.reason == "crashed":  # on_crash=preserve
        return CRASHED
    if info.state == "paused" and info.reason == "ioerror":
        return PAUSED_IO
    if info.state != "shut off":
        return None
    if open_kind in (CRASHED, FAILED) and info.reason in FORGETTING_REASONS:
        return open_kind
    if info.reason == "crashed" and (ran or open_kind == CRASHED):
        return CRASHED
    if info.reason == "failed" and (ran or open_kind == FAILED):
        return FAILED
    if (
        info.autostart
        and info.reason in AUTOSTART_REASONS
        and not started
        and uptime >= AUTOSTART_WAIT_S
    ):
        return AUTOSTART
    return None


def problem_text(kind: str, name: str) -> tuple[str, str, Severity, str | None]:
    """(title, message, severity, marker) of a problem. Each text says one thing, and the
    message says what to do next."""
    if kind == CRASHED:
        return (
            f"{name}: crashed",
            "Look at its console, then start it again.",
            Severity.CRITICAL,
            MARKERS[CRASHED],
        )
    if kind == PAUSED_IO:
        return (
            f"{name}: paused by a disk error",
            "Usually the disk is full: free some space, then resume it with virsh resume.",
            Severity.CRITICAL,
            FULL_MARKER,
        )
    if kind == FAILED:
        return (
            f"{name}: failed to start",
            f"Look at its log in {LOG_DIR}, then start it again.",
            Severity.MAJOR,
            MARKERS[FAILED],
        )
    if kind == AUTOSTART:
        return (
            f"{name}: did not start with the computer",
            "It is set to start with the computer. Start it, or switch autostart off if it "
            "should stay off.",
            Severity.MAJOR,
            MARKERS[AUTOSTART],
        )
    return (
        "libvirt: does not answer",
        f"No answer for {LOOKS_TO_DOWN} minutes, so its machines are not checked. Check that "
        "libvirt runs on this computer.",
        Severity.MAJOR,
        None,
    )


def _uuids(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    return [u for u in value if isinstance(u, str) and UUID.fullmatch(u)][:MAX_MACHINES]


def socket_exists() -> bool:
    """Whether libvirt runs here: its read-only socket is there (for the coverage page)."""
    return any(os.path.exists(path) for path in READ_ONLY_SOCKETS)


def since_boot() -> float:
    """Seconds since the start of the computer, with the time it slept."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


@dataclass
class _Memory:
    boot: str | None = None
    up: list[str] = field(default_factory=list)  # running at the last look
    started: list[str] = field(default_factory=list)  # running at some look since the boot
    opened: dict[str, list[str]] = field(default_factory=dict)  # uuid -> [kind, name]

    @classmethod
    def load(cls, text: str | None) -> _Memory:
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            return cls()
        if not isinstance(data, dict):
            return cls()
        memory = cls(
            boot=data["boot"] if isinstance(data.get("boot"), str) else None,
            up=_uuids(data.get("up")),
            started=_uuids(data.get("started")),
        )
        for uuid, pair in (data.get("opened") or {}).items():
            if isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) for x in pair):
                memory.opened[str(uuid)] = [str(pair[0]), str(pair[1])]
        return memory

    def dump(self) -> str:
        return json.dumps(
            {
                "boot": self.boot,
                "up": self.up,
                "started": self.started,
                "opened": self.opened,
            },
            sort_keys=True,
        )


class MachineDetector:
    name = "machines"
    sources = (f"{SOURCE}:",)
    interval_s = INTERVAL_S

    def __init__(
        self,
        cfg: MachinesSettings,
        store: Store,
        *,
        redact: Callable[[str], str] = str,
        virsh: Callable[[], str | None] = lambda: shutil.which("virsh"),
        boot: Callable[[], str | None] = settle.boot_id,
        clock: Callable[[], float] = since_boot,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.redact = redact
        self.virsh = virsh
        self.boot = boot
        self.clock = clock
        self.now = now
        self.checked = False  # one look is done
        self.state = ""  # "", "no virsh", "answers", "late" or "down"
        self.machines = 0  # machines of the last look that answered
        self._fails = 0  # looks in a row without an answer of libvirt
        self._libvirt_open: bool | None = None  # None: not known yet, since the start
        self._lines: list[str] = []
        try:
            text = store.meta(META)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            text = None
        self.memory = _Memory.load(text)
        self._saved = self.memory.dump()

    def not_watched(self, key: str) -> str | None:
        if not self.cfg.libvirt:
            return CHECK_OFF
        subject = key.removeprefix(f"{SOURCE}:")
        if any(fnmatch.fnmatchcase(subject, pattern) for pattern in self.cfg.ignore):
            return IN_IGNORE_MACHINES
        return None

    async def check(self) -> list[Signal]:
        if not self.cfg.libvirt:
            return []
        binary = self.virsh()
        if binary is None:
            self.state = "no virsh"
            self.checked = True
            return []
        listed = await self._virsh(binary, "list", "--all", "--uuid")
        if listed is None:
            return self._no_answer()
        self._fails = 0
        out: list[Signal] = []
        if self._libvirt_open is not False:  # the first answer since the start, or after a down
            out.append(self._libvirt_ok())
        self.state = "answers"
        self.checked = True
        uuids = parse_uuids(listed)
        self.machines = len(uuids)
        infos: dict[str, Info] = {}
        await self._ask_all(binary, uuids, infos)
        out += self._judge(uuids, infos)
        self._save()
        self._lines = self._summary(infos)
        return out

    def lines(self) -> list[str]:
        """For the evidence of an incident: the machines not running at the last look."""
        return list(self._lines)

    def _summary(self, infos: dict[str, Info]) -> list[str]:
        if not infos:
            return []
        said = [f"Virtual machines (libvirt): {self.machines} seen, {len(infos)} answered."]
        off = sorted((i for i in infos.values() if i.state not in UP_STATES), key=lambda i: i.name)
        for info in off[:MAX_SAID]:
            reason = f" ({info.reason})" if info.reason else ""
            autostart = "starts with the computer" if info.autostart else "not autostarted"
            said.append(f"{self.redact(info.name)}: {info.state}{reason}, {autostart}.")
        return said

    def _no_answer(self) -> list[Signal]:
        self._fails += 1
        self.state = "down" if self._fails >= LOOKS_TO_DOWN else "late"
        self._lines = []  # what the last look said is not news now
        self.checked = True
        if self._fails < LOOKS_TO_DOWN:
            return []
        self._libvirt_open = True
        title, message, severity, marker = problem_text(LIBVIRT, LIBVIRT)
        return [
            self._signal(
                LIBVIRT,
                title,
                SignalStatus.FAILING,
                message=message,
                severity=severity,
                marker=marker,
            )
        ]

    def _libvirt_ok(self) -> Signal:
        self._libvirt_open = False
        return self._signal(LIBVIRT, LIBVIRT, SignalStatus.OK)

    async def _ask_all(self, binary: str, uuids: list[str], infos: dict[str, Info]) -> None:
        """Every machine of the list, a few at a time. The ones not answered by the time
        limit are left out of this look: nothing is said about them."""
        slots = asyncio.Semaphore(PARALLEL)

        async def one(uuid: str) -> None:
            async with slots:
                info = await self._info(binary, uuid)
            if info is not None:
                infos[uuid] = info

        try:
            async with asyncio.timeout(ALL_LIMIT_S):
                await asyncio.gather(*(one(u) for u in uuids))
        except TimeoutError:
            log.debug("virsh: not all machines answered within %s s", ALL_LIMIT_S)

    async def _info(self, binary: str, uuid: str) -> Info | None:
        dominfo = await self._virsh(binary, "dominfo", "--domain", uuid)
        state = await self._virsh(binary, "domstate", "--reason", "--domain", uuid)
        if dominfo is None or state is None:
            return None
        named = parse_dominfo(dominfo)
        parsed = parse_state(state)
        if named is None or parsed is None:
            return None
        name, autostart = named
        return Info(name or uuid, parsed[0], parsed[1], autostart)

    def _judge(self, uuids: list[str], infos: dict[str, Info]) -> list[Signal]:
        memory = self.memory
        boot = self.boot()
        uptime = self.clock()
        if boot != memory.boot:  # a new start of the computer
            # Not seen (no memory, or the check came late): every listed machine counts as
            # started, so that a machine a person stopped long ago is not told.
            unseen = memory.boot is None or uptime > SEEN_START_S
            memory.boot = boot
            memory.started = sorted(uuids) if unseen else []
        out: list[Signal] = []
        answered = set(infos)
        up = {u for u, i in infos.items() if i.state in UP_STATES}
        started = set(memory.started) | up
        ignored = {u for u in answered if self.not_watched(f"{SOURCE}:{infos[u].name}")}
        for uuid, info in infos.items():
            if uuid in ignored:
                continue
            name = self.redact(info.name)
            open_kind = None
            if uuid in memory.opened:
                open_kind, was = memory.opened[uuid]
                if was != name:  # renamed: the old name ends, the problem goes on
                    del memory.opened[uuid]
                    out.append(self._signal(was, was, SignalStatus.OK))
            kind = verdict(
                info,
                ran=uuid in memory.up,
                open_kind=open_kind,
                started=uuid in started,
                uptime=uptime,
            )
            if kind is not None:
                memory.opened[uuid] = [kind, name]
                out.append(self._problem(kind, name))
            elif uuid in memory.opened:
                _, shown = memory.opened.pop(uuid)
                out.append(self._signal(shown, shown, SignalStatus.OK))
        # A machine that is gone, or is ignored now, is no problem any more. One that was
        # not answered this time keeps what it had.
        for uuid in list(memory.opened):
            if uuid in ignored or (uuid not in answered and uuid not in uuids):
                _, shown = memory.opened.pop(uuid)
                out.append(self._signal(shown, shown, SignalStatus.OK))
        memory.up = sorted(up | {u for u in memory.up if u not in answered and u in uuids})
        # Only machines that are still listed: the list stays at most MAX_MACHINES long.
        memory.started = sorted(u for u in started if u in uuids)
        return out

    def _problem(self, kind: str, name: str) -> Signal:
        title, message, severity, marker = problem_text(kind, name)
        return self._signal(
            name,
            title,
            SignalStatus.FAILING,
            message=message,
            severity=severity,
            marker=marker,
        )

    def _signal(
        self,
        subject: str,
        title: str,
        status: SignalStatus,
        *,
        message: str = "",
        severity: Severity = Severity.MAJOR,
        marker: str | None = None,
    ) -> Signal:
        """The subject of a machine is its name, the one of libvirt is "libvirt". The caller
        gives names already redacted; the texts are redacted here, before they are cut."""
        advice = self.redact(message)
        return Signal(
            source=SOURCE,
            subject=subject,
            status=status,
            message=advice,
            title=one_line(self.redact(title), 200),
            severity=severity,
            ts=self.now(),
            cause_marker=marker,
            details={"what_to_do": advice, "more": advice},
        )

    async def _virsh(self, binary: str, *args: str) -> str | None:
        """One read-only call of virsh. None when it fails, times out, or prints too much."""
        argv = [binary, "--readonly", "-c", self.cfg.uri, *args]
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=ENV,
            )
        except OSError as exc:
            log.debug("virsh cannot start: %s", exc)
            return None
        out = bytearray()
        try:
            async with asyncio.timeout(CALL_LIMIT_S):
                assert proc.stdout is not None
                while chunk := await proc.stdout.read(4096):
                    out += chunk
                    if len(out) > OUTPUT_LIMIT:
                        return None
                await proc.wait()
        except TimeoutError:
            return None
        finally:  # also when the check is cancelled: no virsh is left running
            if proc.returncode is None:
                await _stop(proc)
        if proc.returncode != 0:
            return None
        return out.decode(errors="replace")

    def _save(self) -> None:
        """Only when it changed."""
        text = self.memory.dump()
        if text == self._saved:
            return
        try:
            self.store.set_meta(META, text)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            return  # again at the next look
        self._saved = text


async def _stop(proc: asyncio.subprocess.Process) -> None:
    try:
        proc.kill()
    except ProcessLookupError:
        pass
    try:
        async with asyncio.timeout(5):
            await proc.wait()
    except TimeoutError:
        log.warning("virsh (pid %s) did not end after it was killed", proc.pid)
