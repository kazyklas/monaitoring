"""What an update of containers leaves behind, and containers near their memory limit
(issue #98). The engines are the fake ones of `test_container_engines.py`."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from monaitoring import usage
from monaitoring.detectors import container_memory, container_names
from monaitoring.detectors import containers as detector_module
from monaitoring.models import Severity, Signal, SignalStatus, utcnow

from .test_container_engines import Boot, Box, Fake, Watch, boot, folder, running

__all__ = ["boot", "folder"]  # fixtures

MIB = 2**20
OLD = "0" * 64
NEW = "1" * 64


class Clock:
    """The monotonic clock of the waits, and the time of day of the detector."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.passed = 0.0
        fake = SimpleNamespace(monotonic=lambda: time.monotonic() + self.passed)
        monkeypatch.setattr(container_names, "time", fake)
        monkeypatch.setattr(container_memory, "time", fake)
        monkeypatch.setattr(detector_module, "utcnow", self.now)

    def now(self) -> datetime:
        return utcnow() + timedelta(seconds=self.passed)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    return Clock(monkeypatch)


def box(ident: str = OLD, age_days: float = 3, project: str = "", **more: object) -> Box:
    labels = {"com.docker.compose.project": project} if project else {}
    if project:
        labels["com.docker.compose.service"] = str(more.pop("service", ident[:8]))
    made = int(time.time() - age_days * 86_400)
    return Box(ident=ident, made=made, labels=labels, **more)  # type: ignore[arg-type]


def engine(folder: Path, **boxes: Box) -> Fake:
    return Fake(folder / "docker.sock", **boxes)


def moved(fake: Fake) -> None:
    """The tag `img:1` points to another image now."""
    fake.image = "sha256:" + "b" * 64


async def later(watch: Watch, clock: Clock, seconds: float, checks: int = 1) -> None:
    clock.passed += seconds
    await watch.check(checks)


async def test_a_new_container_that_cannot_be_started(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = engine(folder, web=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = box(NEW, 0, state="created", error="port is already allocated")
        await watch.check()
        assert watch.open() == {}  # an update may be in the middle of it
        await watch.check(3)
        said = "container could not be started: port is already allocated"
        assert watch.events == [("opened", f"web: {said}")]
        fake.boxes["web"] = box(NEW, 0)
        await watch.check()
        assert watch.open() == {}
        assert watch.events[-1][0] == "recovered"


async def test_those_that_cannot_be_started_in_one_update_are_one_incident(
    tmp_path: Path, folder: Path, boot: Boot
) -> None:
    fake = engine(folder, web=box(), db=box(NEW))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = box("2" * 64, 0, state="created", error="port taken")
        await watch.check()
        fake.boxes["db"] = box("3" * 64, 0, state="created", error="port taken")
        await watch.check(2)
        said = "web: container could not be started: port taken (also db)"
        assert watch.events == [("opened", said)]
        assert watch.incidents() == 1


async def test_one_that_is_never_started_also_under_composes_temporary_name(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        del fake.boxes["web"]
        fake.boxes[f"{OLD[:12]}_web"] = box(NEW, 0, state="created")
        await watch.check()
        await later(watch, clock, 9 * 60)  # waiting for another one to be healthy is normal
        assert watch.open() == {}
        await later(watch, clock, 2 * 60)
        assert watch.open() == {"container:web": "container was made again, but never started"}
        fake.boxes.clear()
        await watch.check()
        assert watch.open()  # one check without it may fall into an update
        await watch.check()
        assert watch.open() == {}
        assert [kind for kind, _title in watch.events] == ["opened"]  # no "Recovered"
        await later(watch, clock, 20 * 60)  # removed stays quiet, a failed retry does not
        assert watch.open() == {}
        fake.boxes["web"] = box("2" * 64, 0, state="created", error="no such folder")
        await watch.check(2)
        assert watch.open() == {"container:web": "container could not be started: no such folder"}


async def test_gone_since_an_update_of_its_image(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box(), db=box(NEW))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        moved(fake)
        # Watchtower: killed, seen in between (a stop on purpose), then removed.
        fake.boxes["web"] = box(
            state="exited",
            code=137,
            image="sha256:" + "a" * 64,
            events=[(1, "kill", "9"), (0, "die", "")],
        )
        await watch.check()
        del fake.boxes["web"]
        await watch.check()
        await later(watch, clock, 9 * 60)
        assert watch.open() == {}
        await later(watch, clock, 2 * 60, 2)
        assert watch.events == [("opened", "web: container is gone since an update of its image")]
        [incident] = watch.store.list_incidents()
        assert incident.severity is Severity.MAJOR
        fake.boxes["web"] = box(NEW[::-1], 0)
        await watch.check()
        assert watch.open() == {}
        assert watch.events[-1][0] == "recovered"


async def test_an_image_that_was_newer_for_hours_is_no_update_that_went_wrong(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box(), db=box(NEW))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        moved(fake)  # a tool that only pulls: Docker now lists the image by its id
        fake.boxes["web"].image = "sha256:" + "a" * 64
        await watch.check()
        await later(watch, clock, 7 * 3600)
        del fake.boxes["web"]
        await watch.check()
        await later(watch, clock, 11 * 60)
        assert watch.events == []


async def test_a_name_that_appears_later_is_not_as_old_as_its_container(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, watchtower=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        moved(fake)
        # Watchtower updates itself: it renames itself, the new one removes the old one.
        old = fake.boxes["watchtower"]
        fake.boxes = {"hGfDsA": old, "watchtower": box(NEW, 0)}
        await watch.check()
        del fake.boxes["hGfDsA"]
        await watch.check()
        await later(watch, clock, 11 * 60)
        assert watch.events == []


async def test_another_of_the_same_image_that_was_made_again_is_no_successor(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box(), worker=box(NEW))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        moved(fake)
        del fake.boxes["web"]
        fake.boxes["worker"] = box("2" * 64, -0.001)  # updated in the same run
        await watch.check()
        await later(watch, clock, 11 * 60)
        assert list(watch.open()) == ["container:web"]


async def test_one_that_somebody_stopped_long_before_is_not_missed(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = box(state="exited")
        await watch.check()
        await later(watch, clock, 2 * 3600)
        moved(fake)
        fake.boxes.clear()
        await watch.check()
        await later(watch, clock, 3600, 2)
        assert watch.events == []


async def test_the_new_one_of_a_crashed_container_that_cannot_start_is_no_recovery(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    fake = engine(folder, web=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes["web"] = box(state="exited", code=1, events=[(0, "die", "")])
        await watch.check()
        await later(watch, clock, 2 * 3600)  # fixed the next morning, or so one hopes
        fake.boxes["web"] = box(NEW, 0, state="created", error="port is already allocated")
        await watch.check(3)
        assert watch.open() == {
            "container:web": "container could not be started: port is already allocated"
        }
        assert [kind for kind, _title in watch.events] == ["opened"]


@pytest.mark.parametrize("between", ["created", "gone", "stopped"])
async def test_a_new_version_that_ends_at_once_whatever_the_check_before_saw(
    tmp_path: Path, folder: Path, boot: Boot, between: str
) -> None:
    fake = engine(folder, web=box(), db=box("2" * 64))
    seen = {
        "created": box(NEW, 0, state="created"),
        "stopped": box(state="exited", events=[(0, "die", ""), (-0.1, "stop", "")]),
    }
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        fake.boxes = {"db": fake.boxes["db"]} | ({"web": seen[between]} if between in seen else {})
        await watch.check()
        fake.boxes["web"] = box(NEW, 0, state="exited", code=3)
        await watch.check(2)
        assert watch.events == [("opened", "web: container exited with code 3")]
        [incident] = watch.store.list_incidents()
        watch.engine.resolve_by_hand(incident.id, utcnow())
        await watch.check(2)
        assert watch.open() == {}


async def test_what_is_gone_for_a_known_reason_says_nothing(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    ids = [c * 64 for c in "abcdefgh"]
    fake = engine(
        folder,
        renamed=box(ids[0]),
        service=box(ids[1], project="shop", service="api"),
        replaced=box(ids[2], image="app:1"),
        rm=box(ids[3], removed_after=True),
        blue=box("9" * 64, image="blue:1"),
        young=box(ids[4], 0.5),
        ignored=box(ids[5]),
    )
    fake.boxes["unit"] = box(ids[6])
    fake.boxes["unit"].labels = {"PODMAN_SYSTEMD_UNIT": "x.service"}
    fake.boxes["swarm"] = box(ids[7])
    fake.boxes["swarm"].labels = {"com.docker.swarm.task.id": "t1"}
    async with running(fake):
        watch = Watch(tmp_path, fake)
        watch.detector.cfg.ignore = ["ignored"]
        fake.tags += ["app:1", "blue:1"]
        await watch.check()
        moved(fake)
        fake.boxes["green"] = box("8" * 64, 0, image="blue:2")  # tried before blue goes
        await watch.check()
        green = fake.boxes["green"]
        kept = fake.boxes["renamed"]
        fake.boxes.clear()
        fake.boxes["new-name"] = kept
        fake.boxes["green"] = green
        fake.boxes["service-2"] = box(NEW, 0, project="shop", service="api")
        fake.boxes["replaced-2"] = box(OLD, -0.001, image="app:2")
        await watch.check()
        await later(watch, clock, 11 * 60, 2)
        assert watch.open() == {}


async def test_gone_without_a_newer_image_is_only_noted_for_a_project_that_runs(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    ids = [c * 64 for c in "abc"]
    fake = engine(
        folder,
        web=box(ids[0], project="shop"),
        db=box(ids[1], project="shop"),
        alone=box(ids[2]),
    )
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        del fake.boxes["web"], fake.boxes["alone"]
        await watch.check()
        await later(watch, clock, 11 * 60)
        assert watch.open() == {"container:web": "container is gone (removed or renamed?)"}
        [incident] = watch.store.list_incidents()
        assert incident.severity is Severity.INFO
        await later(watch, clock, 86_400)
        assert watch.open() == {}
        assert [kind for kind, _title in watch.events] == ["opened"]


async def test_several_at_once_are_one_incident_told_once_and_resolve_forgets(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock
) -> None:
    ids = [c * 64 for c in "abcd"]
    fake = engine(folder, web=box(ids[0]), db=box(ids[1]), mail=box(ids[2]), dns=box(ids[3]))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        moved(fake)
        del fake.boxes["web"], fake.boxes["db"]
        await watch.check()
        # A restart of monaitoring, or `kill -9`: the wait starts again.
        watch = Watch(tmp_path, fake, store=watch.store)
        await watch.check()
        await later(watch, clock, 60)
        del fake.boxes["mail"]  # one after the other: still one update
        await watch.check()
        await later(watch, clock, 5 * 60)
        del fake.boxes["dns"]  # much later
        await watch.check()
        await later(watch, clock, 3 * 60)
        assert watch.open() == {}
        await later(watch, clock, 70)
        told = "db: container is gone since an update of its image (also web, mail)"
        assert watch.events == [("opened", told)]
        await later(watch, clock, 6 * 60)  # a message of its own, never a silent addition
        assert watch.incidents() == 2
        assert len(watch.events) == 2
        again = Watch(tmp_path, fake, store=watch.store)
        await again.check()
        await later(again, clock, 11 * 60, 2)
        assert again.events == []  # nothing is told twice
        for incident in again.store.list_incidents():
            again.engine.resolve_by_hand(incident.id, clock.now())
        await again.check()
        await later(again, clock, 11 * 60, 2)
        assert again.open() == {}
        saved = json.loads(again.store.meta("containers") or "")["engines"][str(fake.path)]
        assert list(saved["known"]) == []


@pytest.mark.parametrize("after", ["a boot", "it was away"])
async def test_an_engine_that_lists_none_of_its_containers(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock, after: str
) -> None:
    fake = engine(folder, web=box(), db=box(NEW))
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        boxes, fake.boxes = fake.boxes, {}
        if after == "a boot":
            boot.start("second", 60)
            watch = Watch(tmp_path, fake, store=watch.store)
            await watch.check()
            assert watch.open() == {}  # containers start one after the other
            boot.after(600)
        else:
            await fake.stop()
            await watch.check(3)
            await fake.start()
            watch.events.clear()
        await watch.check(2)
        said = "Docker lists none of the 2 containers that ran before (db, web)"
        assert watch.open() == {f"container-none:{fake.path}": said}
        await later(watch, clock, 3600, 2)
        assert watch.incidents() == 1
        fake.boxes = boxes
        await watch.check(2)
        assert watch.open() == {}
        assert watch.events[-1] == ("recovered", said)


def memory_group(root: Path, ident: str, used: int, limit: int | str = 512 * MIB) -> None:
    group = root / "system.slice" / f"docker-{ident}.scope"
    group.mkdir(parents=True, exist_ok=True)
    (root / "cgroup.controllers").write_text("memory\n")
    (root / "system.slice" / "memory.max").write_text("1000\n")  # a slice's is not its own
    (group / "memory.current").write_text(f"{used * MIB}\n")
    (group / "memory.stat").write_text("file 0\n")
    (group / "memory.max").write_text(f"{limit}\n")


@pytest.fixture
def cgroups(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "cgroup"
    monkeypatch.setattr(usage, "CGROUP_ROOT", root)
    return root


async def test_near_its_memory_limit_for_five_minutes(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock, cgroups: Path
) -> None:
    fake = engine(folder, web=box(), free=box(NEW))
    memory_group(cgroups, OLD, 497)
    memory_group(cgroups, NEW, 4000, "max")
    said = "uses 97 % of its memory limit (497 of 512 MiB)"
    async with running(fake):
        watch = Watch(tmp_path, fake)
        for _ in range(5):
            await later(watch, clock, 60)
        assert watch.open() == {}
        await later(watch, clock, 60)
        assert watch.events == [("opened", f"web: {said}")]
        [incident] = watch.store.list_incidents()
        assert incident.severity is Severity.MINOR
        lines = len(watch.store.signals_for(incident.id))
        memory_group(cgroups, OLD, 470)  # 91 %: not yet over
        watch = Watch(tmp_path, fake, store=watch.store)
        for _ in range(3):
            await later(watch, clock, 60)
        assert watch.open() == {"container:web": said}
        assert len(watch.store.signals_for(incident.id)) == lines
        memory_group(cgroups, OLD, 100)
        await later(watch, clock, 60)
        assert watch.open()  # one look: a kill that freed it is read first
        await later(watch, clock, 60)
        assert watch.open() == {}


async def test_resolve_at_the_memory_limit_means_i_know(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock, cgroups: Path
) -> None:
    fake = engine(folder, game=box())
    memory_group(cgroups, OLD, 500)
    async with running(fake):
        watch = Watch(tmp_path, fake)
        for _ in range(20):
            await later(watch, clock, 60)
        [incident] = watch.store.list_incidents()
        watch.engine.resolve_by_hand(incident.id, clock.now())
        for _ in range(8):
            await later(watch, clock, 60)
        assert watch.open() == {}
        watch = Watch(tmp_path, fake, store=watch.store)
        for _ in range(8):
            await later(watch, clock, 60)
        assert watch.open() == {}
        memory_group(cgroups, OLD, 100)
        for _ in range(2):
            await later(watch, clock, 60)
        memory_group(cgroups, OLD, 500)
        for _ in range(8):
            await later(watch, clock, 60)
        assert list(watch.open()) == ["container:game"]


async def test_a_kill_for_lack_of_memory_is_the_same_incident(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock, cgroups: Path
) -> None:
    fake = engine(folder, web=box())
    memory_group(cgroups, OLD, 500)
    async with running(fake):
        watch = Watch(tmp_path, fake)
        for _ in range(7):
            await later(watch, clock, 60)
        kill = Signal(
            source="oom",
            subject="python",
            status=SignalStatus.FAILING,
            message="out of memory: the kernel killed python of container web",
            cause_marker="oom",
            ts=clock.now(),
            details={"of": "web", "of_kind": "container"},
        )
        watch.engine.process(kill)
        assert watch.incidents() == 1
        memory_group(cgroups, OLD, 100)
        for _ in range(3):
            await later(watch, clock, 60)
        assert watch.open() == {}  # the kill is over with the container's problem
        # One that is read late, before "Recovered" went out, is no new problem either.
        [event] = watch.engine.process(kill.model_copy(update={"ts": clock.now()}))
        assert not event.notify
        assert watch.open() == {}


async def test_without_control_groups_it_says_so_and_0_switches_it_off(
    tmp_path: Path, folder: Path, boot: Boot, clock: Clock, cgroups: Path
) -> None:
    fake = engine(folder, web=box())
    async with running(fake):
        watch = Watch(tmp_path, fake)
        await watch.check()
        assert watch.detector.memory.reason == usage.NO_CGROUP2
        assert watch.open() == {}
        off = Watch(tmp_path / "off", fake)
        off.detector.memory.percent = 0
        await off.check()
        assert off.detector.memory.reason == ""
