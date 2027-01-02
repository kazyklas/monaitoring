"""A wrong clock, a needed restart and the end of support (issue #96, step 1)."""

from __future__ import annotations

import os
from datetime import UTC, date, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path

import httpx
import pytest

from monaitoring import clock, coverage, digest
from monaitoring.clients import new_client
from monaitoring.clock import Measurements, Timedate
from monaitoring.config import Config, NotifyRules
from monaitoring.config import UpkeepDetector as Settings
from monaitoring.detectors.upkeep import Release, UpkeepDetector, read_release
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import IncidentState, Severity
from monaitoring.restart import Found, Reason, RestartReader, is_kernel
from monaitoring.store import Store

NOW = datetime(2026, 12, 25, 12, tzinfo=UTC)
BOOTED = NOW - timedelta(days=40)
PUBLIC = "93.184.216.34"
OTHER = "1.1.1.1"


class Time:
    def __init__(self) -> None:
        self.wall = NOW.timestamp()
        self.mono = 1000.0


def answer(
    seen: Measurements,
    t: Time,
    host: str,
    address: str,
    ahead: float,
    age: str = "",
) -> None:
    """One answer of a server that is right, while this clock is `ahead` seconds ahead."""
    server = datetime.fromtimestamp(t.wall - ahead, UTC)
    stamp = (t.wall, t.mono)
    seen.add(host, address, format_datetime(server, usegmt=True), age, stamp, stamp)


def measurements() -> tuple[Measurements, Time]:
    t = Time()
    return Measurements(wall=lambda: t.wall, monotonic=lambda: t.mono), t


def test_two_hosts_that_agree_give_the_offset_and_one_alone_does_not() -> None:
    seen, t = measurements()
    answer(seen, t, "a.test", PUBLIC, 100)
    assert seen.offset(True) is None
    assert seen.offset(None) is None
    assert seen.offset(False) == pytest.approx(100, abs=1)  # the kernel says it too
    answer(seen, t, "b.test", OTHER, 100)
    assert seen.offset(True) == pytest.approx(100, abs=1)
    answer(seen, t, "b.test", OTHER, -400)  # now they disagree
    assert seen.offset(False) is None


def test_names_behind_one_machine_are_one_source() -> None:
    seen, t = measurements()
    answer(seen, t, "a.test", PUBLIC, 100)
    answer(seen, t, "b.test", PUBLIC, 100)
    assert seen.offset(True) is None


def test_a_cached_answer_and_a_device_at_home_do_not_count() -> None:
    seen, t = measurements()
    answer(seen, t, "a.test", PUBLIC, 100, age="120")
    answer(seen, t, "nas.test", "192.168.1.5", 100)
    answer(seen, t, "me.test", "127.0.0.1", 100)
    assert not seen.any()


def test_a_clock_that_was_set_in_between_forgets_what_was_measured() -> None:
    seen, t = measurements()
    answer(seen, t, "a.test", PUBLIC, 100)
    answer(seen, t, "b.test", OTHER, 100)
    t.mono += 60
    t.wall += 60 - 100  # somebody set it right
    assert seen.offset(True) is None
    assert not seen.any()


async def test_every_client_hands_the_date_of_its_answers_to_the_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stream:
        def get_extra_info(self, name: str) -> tuple[str, int]:
            return PUBLIC, 443

    def serve(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Date": format_datetime(datetime.now(UTC) - timedelta(hours=1), usegmt=True)},
            extensions={"network_stream": Stream()},
        )

    seen = Measurements()
    monkeypatch.setattr(clock, "MEASUREMENTS", seen)
    async with new_client(transport=httpx.MockTransport(serve)) as client:
        await client.get("https://a.test/")
    assert seen.offset(False) == pytest.approx(3600, abs=3)


class World:
    """The detector with a clock, a bus and files of its own."""

    def __init__(self, tmp_path: Path, **settings: object) -> None:
        self.tmp = tmp_path
        self.run = tmp_path / "run"
        self.run.mkdir()
        self.log = tmp_path / "history.log"
        self.time = Time()
        self.seen = Measurements(wall=lambda: self.time.wall, monotonic=lambda: self.time.mono)
        self.sync: Timedate | None = Timedate(True, True, True)
        self.state = "ok"
        self.release: Release | None = None
        self.booted = BOOTED
        self.now = NOW
        self.image = False
        self.cfg = Settings(**settings)  # type: ignore[arg-type]
        self.store = Store(":memory:")
        self.engine = Engine(self.store, NotifyRules())
        self.restart()

    def restart(self) -> None:
        async def timedate() -> Timedate | None:
            return self.sync

        self.detector = UpkeepDetector(
            self.cfg,
            self.store,
            close=self._close,
            clock=self.seen,
            timedate=timedate,
            restart=RestartReader(
                run=self.run,
                logs={"apt": self.log},
                rpm=lambda: None,
                notify=self.tmp / "notify",
            ),
            release=lambda: self.release,
            booted=lambda: self.booted,
            connection=lambda: self.state,
            image=self.image,
            now=lambda: self.now,
        )

    def _close(self, incident_id: int, key: str, subject: str, note: str) -> None:
        self.engine.close_without_recovery(incident_id, key, subject, note, self.now)

    async def look(self) -> list[Event]:
        self.now += timedelta(hours=1)
        self.time.wall += 3600
        self.time.mono += 3600
        events = []
        for signal in await self.detector.check():
            events += self.engine.process(signal)
        return events

    def open(self) -> list[tuple[str, Severity]]:
        return [
            (i.title, i.severity)
            for i in self.store.list_incidents([IncidentState.OPEN, IncidentState.DIAGNOSED])
        ]

    async def measured_look(self, ahead: float) -> list[Event]:
        self.time.wall += 3600
        self.time.mono += 3600
        answer(self.seen, self.time, "a.test", PUBLIC, ahead)
        answer(self.seen, self.time, "b.test", OTHER, ahead)
        self.time.wall -= 3600
        self.time.mono -= 3600
        return await self.look()


async def test_a_wrong_clock_is_told_once_after_two_checks(tmp_path: Path) -> None:
    world = World(tmp_path)
    assert await world.measured_look(-192) == []
    assert world.detector.interval_s == 300  # looked at again soon
    [event] = [e for e in await world.measured_look(-192) if e.notify]
    assert world.detector.interval_s == 3600
    assert event.incident.title == "clock: 3 min 12 s behind"
    assert event.incident.severity is Severity.MAJOR
    assert "set-ntp" not in (event.more or "")  # it is synchronized: the server is wrong
    assert [e for e in await world.measured_look(-192) if e.notify] == []
    await world.measured_look(0)
    assert world.store.active_failing_keys("upkeep:clock") == []


async def test_synchronization_that_is_lost_is_a_small_problem(tmp_path: Path) -> None:
    world = World(tmp_path)
    await world.look()  # synchronized once
    world.sync = Timedate(False, True, True)
    world.state = "down"
    await world.look()
    await world.look()
    assert world.open() == []  # no internet, no news
    world.state = "ok"
    world.booted = world.now + timedelta(minutes=90)  # not yet an hour up
    await world.look()
    assert world.open() == []
    world.booted = BOOTED
    await world.look()
    assert world.open() == []
    await world.look()
    assert world.open() == [("clock: not synchronized any more", Severity.MINOR)]
    world.sync = Timedate(True, True, True)
    await world.look()
    assert world.store.active_failing_keys("upkeep:clock") == []


async def test_a_clock_that_was_never_synchronized_is_only_named(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.sync = Timedate(False, False, True)
    for _ in range(3):
        await world.look()
    assert world.open() == []
    said = coverage._upkeep(
        _monitor(world.detector)  # type: ignore[arg-type]
    )
    assert "not synchronized" in said["reason"]
    assert "set-ntp true" in said["fix"]


def _monitor(upkeep: UpkeepDetector) -> object:
    said = {
        "config": Config(),
        "upkeep": upkeep,
        "updates": None,
        "newversion": None,
        "selfwatch": NoFailures(),
    }
    return type("M", (), said)()


class NoFailures:
    def failing(self, name: str) -> bool:
        return False


async def test_without_a_bus_only_what_is_measured_counts(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.sync = None
    for _ in range(3):
        await world.look()
    assert world.open() == []
    await world.measured_look(100)
    await world.measured_look(100)
    assert world.open() == [("clock: 1 min 40 s ahead", Severity.MAJOR)]
    for _ in range(4):  # no bus and no answer from outside any more: it must not stay
        await world.look()
    assert world.open() == []


async def test_a_clock_wrong_while_synchronized_is_right_only_when_measured(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)  # synchronized all the time: its time server is wrong
    await world.measured_look(100)
    await world.measured_look(100)
    for restarted in (False, True):
        if restarted:
            world.restart()  # and nothing is measured for hours
        await world.look()
        await world.look()
        assert world.open() == [("clock: 1 min 40 s ahead", Severity.MAJOR)]
    await world.measured_look(0)
    assert world.store.active_failing_keys("upkeep:clock") == []


def apt(path: Path, when: datetime, what: str) -> None:
    stamp = when.astimezone().strftime("%Y-%m-%d  %H:%M:%S")
    path.write_text(f"Start-Date: {stamp}\n{what}\nEnd-Date: {stamp}\n")


@pytest.mark.parametrize(
    ("system", "text", "detail"),
    [
        ("debian", "a new kernel is installed", "linux-image-6.12.9-amd64"),
        ("suse", "openSUSE asks for a restart", ""),
        ("ostree", "an update is ready and starts with the next restart", ""),
        ("nixos", "a new kernel is installed", "linux-6.12.9"),
        ("logs", "a new kernel is installed", "linux-image-6.12.9-amd64"),
    ],
)
async def test_every_system_says_that_a_restart_is_needed(
    tmp_path: Path, system: str, text: str, detail: str
) -> None:
    run = tmp_path / "run"
    run.mkdir()
    log = tmp_path / "history.log"
    logs = {"apt": log}
    if system == "debian":
        (run / "reboot-required").write_text("*** System restart required ***\n")
        (run / "reboot-required.pkgs").write_text("linux-image-6.12.9-amd64\nlibc6\nlibc6\n")
    elif system == "suse":
        (run / "reboot-needed").write_text("")
    elif system == "ostree":
        (run / "ostree").mkdir()
        (run / "ostree/staged-deployment").write_text("")
    elif system == "nixos":
        for name, version in (("booted", "6.12.8"), ("current", "6.12.9")):
            kernel = tmp_path / f"abc-linux-{version}" / "bzImage"
            kernel.parent.mkdir()
            kernel.write_text("")
            (run / f"{name}-system").mkdir()
            (run / f"{name}-system/kernel").symlink_to(kernel)
    else:
        apt(
            log,
            NOW - timedelta(days=2),
            "Install: linux-image-6.12.9-amd64:amd64 (6.12.9-1)\n"
            "Upgrade: linux-image-amd64:amd64 (6.12.8-1, 6.12.9-1)\n"
            "Remove: linux-image-6.1.0-amd64:amd64 (6.1-1)",
        )
    reader = RestartReader(
        run=run,
        logs=logs,
        profiles=tmp_path / "no-nix",
        rpm=lambda: None,
        notify=tmp_path / "notify",
    )
    [reason] = (await reader.read(BOOTED)).reasons
    assert reason.text == text
    assert ", ".join(reason.names) == detail


@pytest.mark.parametrize(
    ("image", "notify", "hours", "needed"),
    [
        (True, False, 13, False),  # a log without a zone, read as UTC, may be from before
        (True, False, 15, True),
        (False, True, 15, False),  # Ubuntu asks itself: no file, no restart
    ],
)
async def test_when_the_package_log_does_not_count(
    tmp_path: Path, image: bool, notify: bool, hours: int, needed: bool
) -> None:
    log = tmp_path / "history.log"
    apt(log, BOOTED + timedelta(hours=hours), "Upgrade: libc6:amd64 (2.36-1, 2.36-2)")
    program = tmp_path / "notify-reboot-required"
    if notify:
        program.write_text("")
    reader = RestartReader(
        run=tmp_path, logs={"apt": log}, rpm=lambda: None, notify=program, image=image
    )
    found = await reader.read(BOOTED)
    assert bool(found.reasons) is needed
    assert found.known


def test_which_packages_are_a_kernel() -> None:
    kernels = [
        ("apt", "linux-image-6.12.9-amd64"),
        ("apt", "proxmox-kernel-6.8.12-4-pve-signed"),
        ("apt", "raspberrypi-kernel"),
        ("dnf", "kernel-core"),
        ("rpm", "kernel-uek-core"),
        ("zypp", "kernel-default"),
        ("pacman", "linux"),
        ("pacman", "linux-lts"),
    ]
    others = [
        ("apt", "linux-image-6.12.9-amd64-dbg"),
        ("apt", "linux-base"),
        ("dnf", "kernel-devel"),
        ("dnf", "kernel-headers"),
        ("pacman", "linux-firmware"),
        ("pacman", "linux-headers"),
        ("pacman", "linux-lts-headers"),
        ("pacman", "linux-api-headers"),
        ("pacman", "linux-docs"),
        ("pacman", "linux-tools"),
    ]
    assert [n for s, n in kernels if not is_kernel(s, n)] == []
    assert [n for s, n in others if is_kernel(s, n)] == []


async def test_rpm_is_asked_late_and_once_a_day(tmp_path: Path) -> None:
    exe = tmp_path / "rpm"
    asked = tmp_path / "asked"
    exe.write_text(f'#!/bin/sh\necho x >> "{asked}"\necho "{int(NOW.timestamp())}|glibc|2.40-1"\n')
    exe.chmod(0o755)
    mono = [0.0]
    reader = RestartReader(
        run=tmp_path,
        logs={},
        rpm=lambda: str(exe),
        monotonic=lambda: mono[0],
        notify=tmp_path / "notify",
    )
    assert (await reader.read(BOOTED)) == Found([], known=False)  # not in the first 10 minutes
    assert not asked.exists()
    for mono[0] in (600, 4200, 80000):
        [reason] = (await reader.read(BOOTED)).reasons
        assert reason.text == "the C library was updated"
    assert asked.read_text().count("x") == 1
    mono[0] = 600 + 86400
    await reader.read(BOOTED)
    assert asked.read_text().count("x") == 2


async def test_a_restart_is_a_problem_after_30_days_and_ends_with_the_restart(
    tmp_path: Path,
) -> None:
    world = World(tmp_path)
    marker = world.run / "reboot-required"
    marker.write_text("")

    def written(days: float) -> None:
        stamp = (world.now + timedelta(hours=1) - timedelta(days=days)).timestamp()
        os.utime(marker, (stamp, stamp))

    written(29)
    await world.look()
    assert world.open() == []
    assert "for 29 days" in world.detector.restart_line(world.now)
    world.restart()  # an update writes the file again, and monaitoring starts again
    written(0)
    world.now += timedelta(days=1)
    await world.look()
    [(title, severity)] = world.open()
    assert title == "restart: needed for 30 days, the system asks for a restart"
    assert severity is Severity.MINOR

    marker.unlink()  # restarted: the file is gone and the boot is new
    world.now += timedelta(hours=1)
    world.booted = world.now
    events = await world.look()
    assert world.store.active_failing_keys("upkeep:restart") == []
    assert world.detector.restart_line(world.now) == ""
    assert all(e.kind is not EventKind.OPENED for e in events)


@pytest.mark.parametrize(
    ("os_release", "expected"),
    [
        (
            'NAME="Fedora Linux"\nVERSION_ID=43\nID=fedora\nSUPPORT_END=2027-12-08\n',
            Release("Fedora 43", date(2027, 12, 8)),
        ),
        (
            'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
            Release("Debian 12", date(2028, 6, 30)),
        ),
        (
            'NAME="Ubuntu"\nVERSION_ID="25.10"\nID=ubuntu\n',
            Release("Ubuntu 25.10", date(2026, 7, 9)),
        ),
        ('NAME="Arch Linux"\nID=arch\n', None),
    ],
)
def test_the_end_of_support_is_read(
    tmp_path: Path, os_release: str, expected: Release | None
) -> None:
    (tmp_path / "os-release").write_text(os_release)
    (tmp_path / "debian.csv").write_text(
        "version,codename,series,created,release,eol,eol-lts,eol-elts\n"
        "1.2,Old,old,1996-01-01,1996-01-02,1997-01-01\n"
        "12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30\n"
    )
    (tmp_path / "ubuntu.csv").write_text(
        "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy\n"
        "25.10,Questing Quokka,questing,2025-04-17,2025-10-09,2026-07-09\n"
    )
    paths = (tmp_path / "missing", tmp_path / "os-release")
    assert read_release(paths, tmp_path) == expected


async def test_the_end_of_support_is_one_problem_after_the_day(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.release = Release("Fedora 43", (NOW + timedelta(days=58)).date())
    await world.look()
    assert world.open() == []
    assert world.detector.support_line(NOW) == (
        "Fedora 43 gets no security updates after 21 February 2027 (in 58 days)"
    )
    world.release = Release("Fedora 43", (NOW - timedelta(days=1)).date())
    await world.look()
    assert world.open() == [
        ("support: Fedora 43 gets no security updates any more", Severity.MINOR)
    ]
    world.image = True  # in the container /etc/os-release is the image's
    world.restart()
    await world.look()
    assert world.open() == []
    assert world.detector.support_line(world.now) == ""


def test_the_daily_summary_names_clock_restart_and_support(tmp_path: Path) -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    world = World(tmp_path)
    detector = world.detector
    detector.since = NOW - timedelta(days=12)
    reason = Reason("a new kernel is installed", detector.since, ("linux-image-6.12.9",), True)
    detector.found = Found([reason], known=True)
    detector.release = Release("Fedora 43", (NOW + timedelta(days=58)).date())
    engine.process(detector._signal("clock", "3 min 12 s behind", Severity.MAJOR))
    _, body, data = digest.build(
        store,
        NOW,
        vitals=None,
        certs={},
        cert_warn_days=14,
        disk_warn_percent=90,
        restart_line=detector.restart_line(NOW),
        support_line=detector.support_line(NOW),
    )
    assert "clock: 3 min 12 s behind" in body
    release = os.uname().release
    assert data["warnings"] == []  # ordinary lines: they do not end a quiet day
    assert (
        "Restart needed for 12 days: a new kernel is installed (linux-image-6.12.9), "
        f"{release} is running.\nFedora 43 gets no security updates after 21 February 2027 "
        "(in 58 days)"
    ) in body
