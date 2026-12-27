"""Updates that wait to be installed (issue #96, step 2). apt and dnf are scripts that print
what the real ones print; the computer's own are never run."""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from monaitoring.config import Config, NotifyRules
from monaitoring.config import UpkeepDetector as Settings
from monaitoring.detectors.upkeep import UPDATES_META, UpdatesDetector
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import IncidentState
from monaitoring.store import Store
from monaitoring.updates import UpdatesReader

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)

# Debian 12. Without -t apt names only the newer normal update of libgcrypt20.
PLAIN = """NOTE: This is only a simulation!
Inst libgcrypt20 [1.10.1-3] (1.10.1-3+deb12u9 Debian:12.15/oldstable [amd64])
Inst bash [5.2.15-2+b2] (5.2.15-2+b13 Debian:12.15/oldstable [amd64])
Inst gcc-12-base [12.2.0-14] (12.2.0-14+deb12u1 Debian:12.15/oldstable [amd64]) [libstdc++6:amd64 ]
Inst linux-image-6.1.0-9-amd64 (6.1.27-1 Debian-Security:12/oldstable-security [amd64])
Conf bash (5.2.15-2+b13 Debian:12.15/oldstable [amd64])
"""
TARGET = """Inst libgcrypt20 [1.10.1-3] (1.10.1-3+deb12u1 Debian:12.15/oldstable, \
Debian-Security:12/oldstable-security [amd64])
Inst libc6:i386 [2.36-9+deb12u7] (2.36-9+deb12u15 Debian-Security:12/oldstable-security [i386])
"""
DNF = """Last metadata expiration check: 0:01:02 ago on Fri Dec 25 2026.

curl.x86_64                          8.21.0-13.fc45                updates
a-package-with-a-very-long-name-that-dnf4-breaks.noarch
                                     1:4.0.4-1.fc45                updates
openssl-libs.x86_64                  1:4.0.4-1.fc45                updates
Obsoleting Packages
grub2.x86_64                         1:2.12-1.fc45                 updates
"""
DNF_SECURITY = "curl.x86_64   8.21.0-13.fc45   updates\n"


class World:
    """A system of its own below tmp_path: its files, and an apt-get and dnf that print."""

    def __init__(self, tmp_path: Path, system: str = "apt", **settings: object) -> None:
        self.root = tmp_path / "root"
        self.out = tmp_path / "out"
        self.out.mkdir(parents=True)
        self.now = NOW
        self.cfg = Settings(**settings)  # type: ignore[arg-type]
        self.offset: float | None = None  # of the clock
        self.image = False
        self.store = Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        ids = {"apt": "ID=debian", "dnf": 'ID=fedora\nID_LIKE=""', "nixos": "ID=nixos"}
        self.write("etc/os-release", ids.get(system, f"ID={system}") + "\n")
        if system == "apt":
            self.write("var/lib/dpkg/status", "")
            self.write("var/lib/apt/lists/deb_InRelease", "Origin: Debian\nSuite: stable\n")
            self.security_list = self.write(
                "var/lib/apt/lists/sec_InRelease", "Origin: Debian\nSuite: oldstable-security\n"
            )
            self.stamp("var/lib/apt/lists", NOW)
        elif system == "dnf":
            self.write("usr/lib/sysimage/rpm/rpmdb.sqlite", "")
            self.repomd = self.write(
                "var/cache/libdnf5/updates-1/repodata/repomd.xml", '<data type="updateinfo">'
            )
            self.stamp(self.repomd, NOW)
        self.program = tmp_path / "program"
        self.program.write_text(
            f"#!{sys.executable}\n"
            "import pathlib, sys\n"
            f"out = pathlib.Path({str(self.out)!r})\n"
            "args = sys.argv[1:]\n"
            "with (out / 'asked').open('a') as f: f.write(' '.join(args) + '\\n')\n"
            "if (out / 'fail').exists():\n"
            "    sys.exit((out / 'fail').read_text())\n"
            "name = 'security' if '-t' in args or '--security' in args else 'all'\n"
            "text = (out / name).read_text() if (out / name).exists() else ''\n"
            "print(text, end='')\n"
            "sys.exit(100 if 'check-update' in args and text else 0)\n"
        )
        self.program.chmod(0o755)
        self.home = tmp_path / "state"
        self.restart()

    def write(self, path: str, text: str) -> Path:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)
        return file

    def stamp(self, path: str | Path, when: datetime) -> None:
        os.utime(self.root / path, (when.timestamp(), when.timestamp()))

    def answers(self, every: str, security: str = "") -> None:
        (self.out / "all").write_text(every)
        (self.out / "security").write_text(security)

    def asked(self) -> list[str]:
        path = self.out / "asked"
        return path.read_text().splitlines() if path.exists() else []

    def restart(self) -> None:
        reader = UpdatesReader(
            self.home, root=self.root, apt=str(self.program), dnf=str(self.program)
        )
        self.detector = UpdatesDetector(
            self.cfg,
            self.store,
            close=self._close,
            reader=reader,
            offset=lambda: self.offset,
            image=self.image,
            now=lambda: self.now,
        )

    def _close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.engine.close_without_recovery(incident_id, key, subject, note, self.now)

    async def look(self, days: float = 0, searched: bool = True) -> list[Event]:
        """`searched`: the system has looked for updates itself in the meantime."""
        self.now += timedelta(days=days, hours=1)
        if searched and (self.root / "var/lib/dpkg/status").exists():
            self.stamp(self.write("var/lib/apt/periodic/update-success-stamp", ""), self.now)
        events = []
        for signal in await self.detector.check():
            events += self.engine.process(signal)
        return events

    def open(self) -> list[str]:
        states = [IncidentState.OPEN, IncidentState.DIAGNOSED]
        return [i.title for i in self.store.list_incidents(states)]

    def line(self) -> str:
        return self.detector.line(self.now)


async def test_a_security_update_below_a_newer_normal_one_is_found(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.answers(PLAIN, TARGET)
    await world.look()
    assert world.line() == (
        "2 security updates are waiting (libc6, libgcrypt20), and 2 other updates."
    )
    plain, target = world.asked()
    assert target.endswith("-t oldstable-security dist-upgrade")
    assert "Dir::Cache::pkgcache=" in plain and "-t" not in plain.split()


async def test_a_problem_on_the_14th_day_and_recovered_after_the_update(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.answers(PLAIN, TARGET)
    await world.look()
    await world.look(days=12)
    assert world.open() == []
    world.restart()  # the day each was first seen is kept
    [event] = [e for e in await world.look(days=2) if e.notify]
    assert event.incident.title == (
        "updates: 2 security updates have been waiting for 14 days or longer"
    )
    assert "sudo apt install unattended-upgrades" in (event.more or "")
    world.answers("")
    world.stamp("var/lib/dpkg/status", world.now)
    await world.look()
    assert world.open() == []


async def test_a_newer_fix_does_not_start_again_and_an_installed_one_is_forgotten(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    world.answers(PLAIN, TARGET)
    await world.look()
    newer = TARGET.replace("2.36-9+deb12u15", "2.36-9+deb12u16")
    world.answers(PLAIN.replace("libgcrypt20", "other"), newer.replace("libgcrypt20", "zlib1g"))
    await world.look(days=5)
    assert world.detector.ages == {"libc6": 5, "zlib1g": 0}
    assert sorted(json.loads(world.store.meta(UPDATES_META) or "")) == ["libc6", "zlib1g"]
    assert ", the oldest for at least 5 days (libc6, zlib1g)" in world.line()


async def test_a_clock_that_is_days_wrong_is_no_reason_and_writes_no_day(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.answers(PLAIN, TARGET)
    world.offset = 40 * 86400
    await world.look(days=40, searched=False)
    assert world.open() == [] and "looked" not in world.line()
    assert world.store.meta(UPDATES_META) is None
    world.offset = 40  # seconds change no day
    world.now = NOW
    world.store.set_meta(UPDATES_META, '{"libc6": "2099-01-01"}')  # seen with a wrong clock
    await world.look()
    assert world.detector.ages == {"libc6": 0, "libgcrypt20": 0}
    assert "2099" not in (world.store.meta(UPDATES_META) or "")


async def test_a_system_that_no_longer_looks_for_updates(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.answers("")
    world.stamp("var/lib/apt/lists", NOW - timedelta(days=14))
    await world.look(searched=False)
    assert world.line() == "This computer has not looked for updates for 14 days."
    assert world.open() == []
    await world.look(days=16, searched=False)
    assert world.open() == ["updates: not looked for in 30 days"]
    # It looks again, but apt gives no answer: that is not yet all right.
    (world.out / "fail").write_text("E: Could not get lock")
    world.stamp("var/lib/dpkg/status", world.now)
    await world.look()
    assert len(world.open()) == 1
    (world.out / "fail").unlink()
    # Ubuntu's stamp of every successful look counts, although nothing new came.
    await world.look()
    assert world.open() == []


async def test_a_system_that_does_not_say_which_are_security_updates(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.security_list.unlink()
    world.stamp("var/lib/apt/lists", NOW)
    world.answers(PLAIN)
    await world.look()
    await world.look(days=14)
    assert world.line().startswith(
        "3 updates are waiting, the oldest for at least 14 days. This system does"
    )
    assert world.open() == ["updates: 3 updates have been waiting for 14 days or longer"]
    assert world.detector.security_waiting is None


async def test_dnf(tmp_path: Path) -> None:
    world = World(tmp_path, "dnf")
    world.answers(DNF, DNF_SECURITY)
    await world.look()
    assert world.line() == "1 security update is waiting (curl), and 2 other updates."
    assert f"cachedir={world.root}/var/cache/libdnf5 " in world.asked()[0]
    assert {"-C", "--setopt=*.skip_if_unavailable=1"} <= set(world.asked()[0].split())

    stream = World(tmp_path / "stream", "dnf")  # lists without "updateinfo"
    stream.repomd.write_text("<data>")
    stream.stamp(stream.repomd, NOW)
    stream.answers(DNF)
    await stream.look()
    assert stream.line().startswith("3 updates are waiting")
    assert not any("--security" in call for call in stream.asked())


async def test_it_is_asked_again_only_after_a_change_or_a_day(tmp_path: Path) -> None:
    world = World(tmp_path)
    assert world.detector.first_delay_s == 600
    world.answers("")
    await world.look()
    await world.look()
    assert len(world.asked()) == 2
    world.stamp("var/lib/dpkg/status", world.now)
    await world.look()
    assert len(world.asked()) == 4
    await world.look(days=1)
    assert len(world.asked()) == 6


async def test_no_answer_keeps_the_last_one_and_is_not_recovered(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.answers(PLAIN, TARGET)
    await world.look()
    await world.look(days=14)
    (world.out / "fail").write_text("E: Could not get lock")
    world.stamp("var/lib/dpkg/status", world.now)
    events = [e for _ in range(3) for e in await world.look()]
    assert not [e for e in events if e.kind is EventKind.RECOVERED]
    assert len(world.open()) == 1
    assert "Could not get lock" in world.detector.why
    tried = len(world.asked())
    await world.look()  # three times in a row: only once a day now
    assert len(world.asked()) == tried
    await world.look(days=1)
    assert len(world.asked()) == tried + 1

    world.restart()  # nothing is known yet, and that is no all-clear
    await world.look()
    assert len(world.open()) == 1


async def test_a_program_that_hangs_is_given_up(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.program.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(3600)\n")
    world.detector.reader.timeout_s = 0.5
    await world.look()
    assert "no answer from apt-get" in world.detector.why
    assert world.open() == []


async def test_nixos_goes_by_the_date_of_the_packages(tmp_path: Path) -> None:
    world = World(tmp_path, "nixos")
    version = world.write("run/current-system/nixos-version", "26.05.20261126.1a2b3c4")
    await world.look()  # 29 days
    assert world.line() == ""
    await world.look(days=1)
    assert world.line() == ("The packages of this system are from 26 November 2026 (30 days old).")
    assert world.open() == ["updates: the packages are 30 days old"]
    version.write_text("26.05pre-git")  # no date: nothing is said, and no all-clear
    await world.look()
    assert world.line() == ""
    assert len(world.open()) == 1
    assert world.asked() == []


async def test_in_a_container_and_on_another_system_nothing_is_asked(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.image = True
    world.restart()
    await world.look()
    assert world.asked() == [] and "container" in world.detector.why
    arch = World(tmp_path / "arch", "arch")
    await arch.look()
    silverblue = World(tmp_path / "silverblue", "dnf")
    silverblue.write("run/ostree-booted", "")
    await silverblue.look()
    for other in (arch, silverblue):
        assert other.asked() == [] and "kind of system" in other.detector.why


async def test_zero_days_and_off_close_without_a_message(tmp_path: Path) -> None:
    for name, settings in (("zero", {"updates_after_days": 0}), ("off", {"updates": False})):
        world = World(tmp_path / name)
        world.answers(PLAIN, TARGET)
        await world.look()
        await world.look(days=14)
        world.cfg = Settings(**settings)  # type: ignore[arg-type]
        world.restart()
        assert [e for e in await world.look() if e.notify] == []
        assert world.open() == []
        assert bool(world.line()) == (name == "zero")


def test_the_config_has_both_switches() -> None:
    upkeep = Config().detectors.upkeep
    assert (upkeep.updates, upkeep.updates_after_days) == (True, 14)
