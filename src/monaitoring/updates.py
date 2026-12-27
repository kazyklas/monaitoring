"""Which updates wait to be installed, and when the system last looked for them.

It only looks: `apt-get -s` simulates (no lock, nothing written) and `dnf -C` never asks the
network. Nothing is refreshed or installed. NixOS has no list of updates, only the date of
its packages.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from .journaloutput import LongLine, run_bounded
from .restart import _NAME

TIMEOUT_S = 60.0  # for each question
_MAX_LINES = 20_000
_HEAD_BYTES = 8 * 1024  # of a list file: what it is stands at its start
_FILES = 500  # of lists, at most
_SUITES = 4  # security archives that are asked about, at most
_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
# `Inst name [installed] (new origin, origin [arch])`. Without `[installed]` it is a new package.
# No part can take what the next one needs, so a strange line costs no time.
_INST = re.compile(r"Inst (\S+) \[[^\]]*\] \(\S+ ([^\[\]]*) \[[^\]]*\]\)")
_SUITE = re.compile(r"^Suite: ([A-Za-z0-9][A-Za-z0-9._-]{0,60}-security)\s*$", re.M)
_DNF = re.compile(
    r"(\S+)\.(?:noarch|x86_64|aarch64|i686|armv7hl|ppc64le|s390x|riscv64)\s+\S+\s+\S+\s*"
)
_NIXOS = re.compile(r"\d\d\.\d\d\.(\d{4})(\d\d)(\d\d)\.")
_INVALID_SUITE = "is invalid for APT::Default-Release"


class NoAnswer(Exception):
    """apt or dnf did not answer. The text says what happened, not yet redacted."""


@dataclass(frozen=True)
class Seen:
    """What the files say, without running anything."""

    system: str | None = None  # "apt", "dnf", "nixos"; None: another system
    stamps: tuple[int, ...] = ()  # other ones: ask again
    looked: datetime | None = None  # when the system last looked for updates
    built: date | None = None  # NixOS: the date of the packages
    why: str = ""  # why nothing can be asked
    cache: Path | None = None  # dnf
    suites: tuple[str, ...] = ()  # apt: the security archives


@dataclass(frozen=True)
class Waiting:
    names: tuple[str, ...]  # of every waiting update
    security: tuple[str, ...] | None  # None: the system does not say which these are


def _head(path: Path, size: int = _HEAD_BYTES) -> str:
    """The start of a regular file, or "". Never blocks on a pipe."""
    try:
        if not path.is_file():
            return ""
        with path.open("rb") as f:
            return f.read(size).decode(errors="replace")
    except OSError:
        return ""


def os_release(*paths: Path) -> dict[str, str]:
    """The values of the first of these files that says something."""
    text = next(filter(None, (_head(p, 64 * 1024) for p in paths)), "")
    return {
        key: value.strip().strip("\"'")
        for key, sep, value in (line.partition("=") for line in text.splitlines())
        if sep
    }


def _stamp(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def _time(stamp: int) -> datetime | None:
    try:
        return datetime.fromtimestamp(stamp / 1e9, UTC) if stamp else None
    except (ValueError, OverflowError, OSError):
        return None


class UpdatesReader:
    def __init__(
        self,
        home: Path,  # for apt and dnf to write what they must: below the state folder
        *,
        root: Path = Path("/"),
        apt: str | None = None,
        dnf: str | None = None,
        timeout_s: float = TIMEOUT_S,
    ) -> None:
        self.home = home
        self.root = root
        self.apt = apt or shutil.which("apt-get")
        self.dnf = dnf or shutil.which("dnf")
        self.nice = shutil.which("nice")
        self.timeout_s = timeout_s

    # -- files -----------------------------------------------------------------------

    def look(self) -> Seen:
        """Reads files only. Slow drives: run it in a thread."""
        values = os_release(self.root / "etc/os-release", self.root / "usr/lib/os-release")
        like = {values.get("ID", ""), *values.get("ID_LIKE", "").split()}
        if values.get("ID") == "nixos":
            return self._nixos()
        if like & {"debian", "ubuntu"} and (self.root / "var/lib/dpkg/status").is_file():
            return self._apt()
        if like & {"fedora", "rhel"} and not (self.root / "run/ostree-booted").exists():
            databases = ["usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"]
            databases.append("var/lib/rpm/Packages")  # RHEL 8 and its relatives
            if found := next((p for d in databases if (p := self.root / d).is_file()), None):
                return self._dnf(found)
        return Seen()

    def _nixos(self) -> Seen:
        found = _NIXOS.match(_head(self.root / "run/current-system/nixos-version", 200))
        try:
            built = date(*map(int, found.groups())) if found else None
        except ValueError:
            built = None
        why = "" if built else "The version of this NixOS system does not say how old it is."
        return Seen("nixos", built=built, why=why)

    def _apt(self) -> Seen:
        lists = self.root / "var/lib/apt/lists"
        try:
            files = sorted(p for p in lists.iterdir() if p.name.endswith(("InRelease", "_Release")))
        except OSError:
            files = []
        if not files:
            return Seen("apt", why="apt has no lists of packages yet.")
        if not self.apt:
            return Seen("apt", why="There is no apt-get.")
        suites = {m[1] for p in files[:_FILES] if (m := _SUITE.search(_head(p)))}
        success = self.root / "var/lib/apt/periodic/update-success-stamp"
        looked = max(_stamp(lists), _stamp(success))
        stamps = (_stamp(self.root / "var/lib/dpkg/status"), _stamp(lists))
        return Seen("apt", stamps, _time(looked), suites=tuple(sorted(suites))[:_SUITES])

    def _dnf(self, database: Path) -> Seen:
        if not self.dnf:
            return Seen("dnf", why="There is no dnf.")
        # dnf 5 and dnf 4 keep their lists in other folders, and an old one may be left.
        folders = ["var/cache/libdnf5", "var/cache/dnf"]
        if not os.path.basename(os.path.realpath(self.dnf)).startswith("dnf5"):
            folders.reverse()
        for folder in folders:
            cache = self.root / folder
            lists = list(cache.glob("*/repodata/repomd.xml"))[:_FILES]
            if lists:
                break
        else:
            return Seen("dnf", why="dnf has no lists of packages yet.")
        times = [_stamp(p) for p in [*lists, *list(cache.glob("*/metalink.xml"))[:_FILES]]]
        separates = any('type="updateinfo"' in _head(p, 64 * 1024) for p in lists)
        return Seen(
            "dnf",
            (_stamp(database), max(map(_stamp, lists))),
            _time(max(times)),
            cache=cache,
            suites=("security",) if separates else (),
        )

    # -- questions -------------------------------------------------------------------

    async def ask(self, seen: Seen) -> Waiting:
        """One question at a time. Raises NoAnswer."""
        try:
            await asyncio.to_thread(self.home.mkdir, parents=True, exist_ok=True)
        except OSError as exc:
            raise NoAnswer(f"cannot make the folder {self.home}: {exc.strerror}") from exc
        return await (self._ask_apt(seen) if seen.system == "apt" else self._ask_dnf(seen))

    async def _run(self, argv: list[str], name: str) -> tuple[int, str, list[str]]:
        if self.nice:
            argv = [self.nice, "-n", "19", *argv]
        env = {"LC_ALL": "C", "PATH": _PATH, "HOME": str(self.home), "COLUMNS": "1000"}
        try:
            got = await run_bounded(
                argv, timeout_s=self.timeout_s, max_line=4096, max_lines=_MAX_LINES, env=env
            )
        except TimeoutError:
            raise NoAnswer(f"no answer from {name} in {self.timeout_s:g} s") from None
        except OSError as exc:
            raise NoAnswer(f"cannot run {name}: {exc.strerror}") from exc
        if got.truncated:
            raise NoAnswer(f"{name} printed too much")
        lines = [x.decode(errors="replace") for x in got.lines if not isinstance(x, LongLine)]
        return got.returncode, got.errors, lines

    async def _ask_apt(self, seen: Seen) -> Waiting:
        assert self.apt is not None
        base = [self.apt, "-s", "-q", "-o", "Dir::Cache::pkgcache="]
        base += ["-o", "Dir::Cache::srcpkgcache="]
        names: dict[str, None] = {}
        security: dict[str, None] = {}
        asked = 0
        # When a newer normal update exists too, apt names only that one and the security fix
        # below it is not seen. With `-t <security archive>` apt prefers that archive.
        for suite in ("", *seen.suites):
            target = ["-t", suite] if suite else []
            code, errors, lines = await self._run([*base, *target, "dist-upgrade"], "apt-get")
            if code and suite and _INVALID_SUITE in errors:
                continue  # a list that is left over from a source that was removed
            if code:
                raise NoAnswer(f"apt-get: {errors or f'returned {code}'}")
            asked += bool(suite)
            for line in lines:
                if not (found := _INST.match(line)):
                    continue
                name = found[1].partition(":")[0]
                if not _NAME.fullmatch(name):
                    continue
                secure = any(o.strip().endswith("-security") for o in found[2].split(","))
                if secure:
                    security[name] = None
                if secure or not suite:
                    names[name] = None
        if seen.suites and not asked:
            raise NoAnswer("apt-get knows none of the security archives of its lists")
        return Waiting(tuple(sorted(names)), tuple(sorted(security)) if asked else None)

    async def _ask_dnf(self, seen: Seen) -> Waiting:
        assert self.dnf is not None
        base = [self.dnf, "-C", f"--setopt=cachedir={seen.cache}"]
        # Without this option dnf 4 answers nothing when one source has no list yet.
        base += [f"--setopt=logdir={self.home / 'log'}", "--setopt=*.skip_if_unavailable=1"]
        base += ["check-update"]
        every = await self._dnf_names(base)
        if not seen.suites:
            return Waiting(every, None)
        security = await self._dnf_names([*base, "--security"])
        return Waiting(tuple(sorted({*every, *security})), security)

    async def _dnf_names(self, argv: list[str]) -> tuple[str, ...]:
        code, errors, lines = await self._run(argv, "dnf")
        if code not in (0, 100):
            raise NoAnswer(f"dnf: {errors or f'returned {code}'}")
        names: dict[str, None] = {}
        held = ""  # dnf 4 breaks a long line in two
        for line in lines:
            if line.lower().startswith("obsoleting"):
                break
            if held and line[:1].isspace():
                line = f"{held} {line.strip()}"
            held = line.strip() if len(line.split()) == 1 else ""
            if (found := _DNF.fullmatch(line)) and _NAME.fullmatch(found[1]):
                names[found[1]] = None
        return tuple(sorted(names))
