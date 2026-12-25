"""Whether a restart is needed to use what was installed. Files only, nothing is run except
`rpm` on systems whose package log cannot be read.

`/lib/modules` is not looked at: the unit's `ProtectKernelModules=yes` hides it.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import host
from .host import NIX_PROFILES, Changes

RPM_AFTER_S = 600.0  # `rpm` is never asked in the first 10 minutes
RPM_EVERY_S = 86400.0  # and at most once a day
_PKGS_BYTES = 64 * 1024
# The boot time is worked out from the clock, so it moves a little while the clock is set.
SAME_BOOT = timedelta(minutes=5)
# apt and others log local time without a zone, and the container does not know the zone of
# its host: only what is this long after the boot is after it in every zone.
ZONES = timedelta(hours=14)
NOTIFY_REBOOT = Path("/usr/share/update-notifier/notify-reboot-required")
_SHOWN = 3  # package names in one reason
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,100}")
_NEW = ("installed", "updated", "installed or updated")  # not removed, reinstalled, downgraded

_DEB_KERNEL = re.compile(r"(linux-image-|proxmox-kernel-|pve-kernel-).+|raspberrypi-kernel")
_RPM_KERNEL = re.compile(r"kernel(-core|-rt-core|-uek-core|-default|-longterm)?")
_ARCH_KERNEL = re.compile(r"linux(-(?!firmware$|headers$|docs$|tools|api)[a-z0-9]+)?")
_LIBRARIES = (
    ("the C library", re.compile(r"libc6|glibc")),
    ("systemd", re.compile(r"systemd")),
    ("OpenSSL", re.compile(r"openssl|openssl-libs|libssl3.*|libopenssl3")),
)


@dataclass(frozen=True)
class Reason:
    text: str  # "a new kernel is installed"
    since: datetime
    names: tuple[str, ...] = ()
    kernel: bool = False


@dataclass(frozen=True)
class Found:
    reasons: list[Reason] = field(default_factory=list)  # a kernel first
    # Every source answered, so no reason means: no restart is needed.
    known: bool = False


def is_kernel(source: str, name: str) -> bool:
    """`source`: the kind of log ("apt", "dnf", "dnf5", "pacman", "zypp", "rpm")."""
    if name.endswith(("-dbg", "-dbgsym", "-devel")):
        return False
    pattern = {"apt": _DEB_KERNEL, "pacman": _ARCH_KERNEL}.get(source, _RPM_KERNEL)
    return pattern.fullmatch(name) is not None


def _library(name: str) -> str | None:
    return next((what for what, pattern in _LIBRARIES if pattern.fullmatch(name)), None)


def _shown(names: list[str]) -> tuple[str, ...]:
    more = [f"and {len(names) - _SHOWN} more"] if len(names) > _SHOWN else []
    return (*names[:_SHOWN], *more)


def _kernel_names(found: dict[str, str]) -> tuple[str, ...]:
    """A name that has the version in it says more than the package that pulls it in."""
    versioned = [n for n in found if re.search(r"\d\.\d", n)]
    names = versioned or [f"{n} {v}".rstrip() for n, v in found.items()]
    return _shown(sorted(names))


def reasons_of(transactions: list[tuple[str, datetime, list[host._Change]]]) -> list[Reason]:
    """What the package logs since the boot say."""
    kernels: dict[str, str] = {}
    libraries: dict[str, datetime] = {}
    kernel_since: datetime | None = None
    for source, when, changes in transactions:
        for change in changes:
            if change.verb not in _NEW or not _NAME.fullmatch(change.name):
                continue
            if is_kernel(source, change.name):
                kernels[change.name] = change.new[:100]
                kernel_since = min(kernel_since or when, when)
            elif what := _library(change.name):
                libraries[what] = min(libraries.get(what, when), when)
    reasons = []
    if kernel_since is not None:
        reasons.append(
            Reason("a new kernel is installed", kernel_since, _kernel_names(kernels), kernel=True)
        )
    if libraries:
        names = [what for what, _ in _LIBRARIES if what in libraries]
        listed = " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)
        verb = "were" if len(names) > 1 else "was"
        reasons.append(Reason(f"{listed} {verb} updated", min(libraries.values())))
    return reasons


def _mtime(path: Path) -> datetime | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, UTC)
    except (OSError, ValueError, OverflowError):
        return None


class RestartReader:
    def __init__(
        self,
        *,
        run: Path = Path("/run"),
        logs: dict[str, Path] | None = None,
        profiles: Path = NIX_PROFILES,
        rpm: Callable[[], str | None] = lambda: shutil.which("rpm"),
        monotonic: Callable[[], float] = time.monotonic,
        notify: Path = NOTIFY_REBOOT,  # Ubuntu's packages ask for a restart with this
        image: bool = False,  # in the container: its time zone may not be the host's
    ) -> None:
        self.run = run
        self.logs = host.PACKAGE_LOGS if logs is None else logs
        self.profiles = profiles
        self.rpm = rpm
        self.monotonic = monotonic
        self.notify = notify
        self.image = image
        self._started = monotonic()
        # what the logs said, for the files as they were
        self._logged: (
            tuple[tuple[datetime, list[tuple[str, int, int]]], list[Reason], Changes] | None
        ) = None
        self._rpm: tuple[datetime, float, list[Reason] | None, bool] | None = None

    @property
    def after(self) -> timedelta:
        """How long after the boot a log entry counts. With `TZ` set the zone is known."""
        return ZONES if self.image and not os.environ.get("TZ") else timedelta()

    async def read(self, booted: datetime) -> Found:
        reasons, complete, ostree = await asyncio.to_thread(self._markers)
        if complete:
            return Found(reasons, known=True)
        logged, out = await asyncio.to_thread(self._package_logs, booted)
        reasons += logged
        known = bool(out.looked) and not out.unreadable
        if ostree:  # updated as a whole image: the database has the times of the build
            known = True
        elif not out.looked and (exe := self.rpm()):
            found = await self._ask_rpm(exe, booted)
            if found is not None:
                reasons += found
                known = not out.unreadable
        reasons.sort(key=lambda r: not r.kernel)
        return Found(reasons, known=known)

    def _markers(self) -> tuple[list[Reason], bool, bool]:
        """(reasons of the marker files, whether that is the whole answer, image based)."""
        reasons: list[Reason] = []
        complete = False
        if (since := _mtime(self.run / "reboot-required")) is not None:
            reasons.append(self._debian(since))
            complete = True
        if (since := _mtime(self.run / "reboot-needed")) is not None:
            reasons.append(Reason("openSUSE asks for a restart", since))
            complete = True
        if (since := _mtime(self.run / "ostree/staged-deployment")) is not None:
            reasons.append(Reason("an update is ready and starts with the next restart", since))
            complete = True
        # Where the packages ask themselves, no file means that no restart is needed.
        if self.notify.exists():
            complete = True
        old, new = (self.run / f"{d}-system/kernel" for d in ("booted", "current"))
        if old.exists() and new.exists():
            complete = True
            if (was := os.path.realpath(old)) != (now := os.path.realpath(new)):
                reasons.append(self._nixos(was, now))
        return reasons, complete, (self.run / "ostree-booted").exists()

    def _debian(self, since: datetime) -> Reason:
        names: dict[str, None] = {}
        with suppress(OSError), host._open(self.run / "reboot-required.pkgs") as f:
            for line in f.read(_PKGS_BYTES).decode(errors="replace").split("\n"):
                if _NAME.fullmatch(name := line.strip().partition(":")[0]):
                    names[name] = None
        kernels = [n for n in names if is_kernel("apt", n)]
        if kernels:
            found = _kernel_names(dict.fromkeys(kernels, ""))
            return Reason("a new kernel is installed", since, found, kernel=True)
        if names:
            return Reason("updates ask for a restart", since, _shown(sorted(names)))
        return Reason("the system asks for a restart", since)

    def _nixos(self, was: str, now: str) -> Reason:
        def name(target: str) -> str:
            found = re.search(r"-(linux[^/]{0,60})$", os.path.dirname(target))
            return found[1] if found else ""

        switched = host.last_nixos_switch(self.profiles)
        since = switched or _mtime(self.run / "current-system") or datetime.now(UTC)
        text = (
            "a new kernel is installed" if name(was) != name(now) else "the kernel was built anew"
        )
        return Reason(text, since, tuple(filter(None, [name(now)])), kernel=True)

    def _package_logs(self, booted: datetime) -> tuple[list[Reason], Changes]:
        """Read again only when one of the logs, or the boot, is another."""
        files = []
        for path in self.logs.values():
            try:
                found = path.stat()
                files.append((str(path), found.st_mtime_ns, found.st_size))
            except OSError:
                files.append((str(path), 0, 0))
        files.append((os.environ.get("TZ", ""), 0, 0))  # times without a zone change with it
        last = self._logged
        if last is None or abs(last[0][0] - booted) > SAME_BOOT or last[0][1] != files:
            out = Changes()
            transactions = host.logged_transactions(booted, self.logs, out)
            recent = [t for t in transactions if t[1] >= booted + self.after]
            self._logged = last = ((booted, files), reasons_of(recent), out)
        return list(last[1]), last[2]

    async def _ask_rpm(self, exe: str, booted: datetime) -> list[Reason] | None:
        """None: not known. An empty database (rpm as a tool only) says nothing either."""
        now = self.monotonic()
        last = self._rpm
        if last is None or abs(last[0] - booted) > SAME_BOOT or now - last[1] >= RPM_EVERY_S:
            if now - self._started < RPM_AFTER_S:
                return None
            out = Changes()
            got = await host.rpm_transactions(exe, booted, out)
            found = None if got is None else reasons_of([("rpm", w, c) for w, c in got])
            self._rpm = last = (booted, now, found, not out.unreadable)
        return last[2] if last[3] else None
