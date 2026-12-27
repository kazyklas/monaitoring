"""What containers do to a disk besides their images: volumes that no container uses, files
written inside containers and logs without a limit."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import diskusage, enginedisk, images
from monaitoring.config import ImagesConfig, ResourcesDetector
from monaitoring.containers import ContainerInfo
from monaitoring.detectors.resources import ASK_AGAIN_S
from monaitoring.detectors.resources import ResourcesDetector as ResourcesDet
from monaitoring.diskusage import DiskWalker
from monaitoring.images import DiskUse, Images
from monaitoring.models import utcnow
from monaitoring.store import Store

from .conftest import FakeClient, engines_of
from .test_detectors import FakeReader

GIB = 1024**3
ANONYMOUS = "4f1c9a0b7d2e" + "0" * 52
# Docker up to API 1.51 sends lists, 1.52 both, its next version only the sums. Podman 6.2.1
# sends both, without "/" before a name and without SizeRw for a container that never ran.
VOLUMES = [
    {
        "Name": "photos",
        "Labels": {"com.docker.compose.project": "immich"},
        "UsageData": {"RefCount": 0, "Size": 3 * GIB},
    },
    {"Name": ANONYMOUS, "Labels": None, "UsageData": {"RefCount": 0, "Size": GIB}},
    {"Name": "in-use", "UsageData": {"RefCount": 2, "Size": 9 * GIB}},
    {"Name": "not-known", "UsageData": {"RefCount": 0, "Size": -1}},
]
WRITERS = [
    {"Id": "a" * 64, "Names": ["/web"], "State": "exited", "SizeRw": 2 * GIB},
    {"Id": "b" * 64, "Names": ["never"], "State": "created"},
]


@pytest.mark.parametrize(
    "answer",
    [
        {"Volumes": VOLUMES, "Containers": WRITERS},
        {"VolumeUsage": {"Items": VOLUMES}, "ContainerUsage": {"Items": WRITERS}},
    ],
    ids=["lists", "sums"],
)
def test_the_volumes_nobody_has_and_what_was_written_inside(answer: dict[str, Any]) -> None:
    assert enginedisk.unused_volumes(answer) == [
        ("photos", 3 * GIB, "immich"),
        ("4f1c9a0b7d2e", GIB, ""),
        ("not-known", 0, ""),
    ]
    assert enginedisk.written(answer) == [("web", 2 * GIB, False), ("never", 0, False)]


def test_only_what_is_worth_it_is_on_the_page() -> None:
    small = images._AddedUp(volumes=(("a", GIB - 1, ""),), written=(("w", GIB - 1, True),)).into(
        DiskUse(engine="Docker")
    )
    assert small == DiskUse(engine="Docker")
    big = images._AddedUp(
        volumes=tuple((f"v{i}", GIB // 2, "") for i in range(4)),
        written=(("w", GIB, True),),
        logs=tuple("abcdefg"),
    ).into(DiskUse(engine="Docker"))
    assert (big.volumes_bytes, big.volumes_count, len(big.volumes)) == (2 * GIB, 4, 3)
    assert [w.name for w in big.written] == ["w"]
    assert (big.logs, big.logs_more) == (list("abcde"), 2)


async def test_the_lists_are_asked_for_also_when_they_are_not_sent_without() -> None:
    asked: list[httpx.URL] = []

    def engine(request: httpx.Request) -> httpx.Response:
        asked.append(request.url)
        return httpx.Response(200, json={"VolumeUsage": {"Items": VOLUMES}})

    client = FakeClient()
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(engine), base_url="http://fake.test"
    )
    found = enginedisk.unused_volumes(await client.volume_disk_use())
    await client.aclose()
    assert found and found[0][0] == "photos"
    assert asked[0].params["verbose"] == "1"


class Engine(FakeClient):
    """Docker or Podman: what it answers is set in the test."""

    def __init__(self, engine: str = "Docker", root: str = "/var/lib/docker") -> None:
        super().__init__()
        self.engine, self.root = engine, root
        self.logs: dict[str, tuple[Any, Any]] = {"web": ({"Type": "json-file"}, {})}
        self.df: Any = {"Volumes": VOLUMES, "Containers": WRITERS}
        self.image_df: Any = {"ImageUsage": {"TotalSize": 9 * GIB, "Reclaimable": 2 * GIB}}
        self.asked: list[str] = []

    async def ps(self, *_: object, **__: object) -> list[ContainerInfo]:
        return [ContainerInfo(n, n, "img", "running", "Up", None) for n in self.logs]

    async def inspect(self, name: str) -> dict[str, Any]:
        return {
            "HostConfig": {"LogConfig": self.logs[name][0]},
            "LogPath": f"{self.root}/containers/{'a' * 64}/x-json.log",
        }

    async def libpod_inspect(self, container_id: str) -> dict[str, Any]:
        return {
            "HostConfig": {"LogConfig": self.logs[container_id][1]},
            "StaticDir": f"{self.root}/overlay-containers/{'a' * 64}/userdata",
        }

    async def _answer(self, what: str, answer: Any) -> Any:
        self.asked.append(what)
        if answer == "hang":
            await asyncio.Event().wait()
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def image_disk_use(self) -> dict[str, Any]:
        return await self._answer("images", self.image_df)  # type: ignore[no-any-return]

    async def volume_disk_use(self) -> dict[str, Any]:
        return await self._answer("volumes", self.df)  # type: ignore[no-any-return]


@pytest.mark.parametrize(
    ("engine", "said", "own", "unlimited"),
    [
        ("Docker", {"Type": "json-file", "Config": {}}, {}, True),
        ("Docker", {"Type": "json-file", "Config": None}, {}, True),
        ("Docker", {"Type": "json-file", "Config": {"max-size": "10m"}}, {}, False),
        ("Docker", {"Type": "local", "Config": {}}, {}, False),
        # Podman's Docker form says "json-file" for k8s-file and leaves the limit out.
        ("Podman", {"Type": "json-file"}, {"Type": "k8s-file", "Size": "-1B"}, True),
        ("Podman", {"Type": "json-file"}, {"Type": "k8s-file", "Size": "10MB"}, False),
        ("Podman", {"Type": "journald"}, {}, False),
    ],
)
async def test_which_log_has_no_limit(
    engine: str, said: dict[str, Any], own: dict[str, Any], unlimited: bool
) -> None:
    client = Engine(engine)
    client.logs = {"web": (said, own)}
    found = await enginedisk.unlimited_logs(client, await client.ps(), 5)
    assert found == (["web"] if unlimited else [])


async def _until(true: Any) -> None:
    async with asyncio.timeout(10):
        while not true():  # noqa: ASYNC110
            await asyncio.sleep(0.01)


async def test_a_slow_second_question_holds_nothing_up_and_is_asked_one_at_a_time() -> None:
    first, second = Engine(), Engine()
    first.df = second.df = "hang"
    second.entry = "http://second.test"
    page = Images(ImagesConfig(enabled=True), engines_of(), None, Store(":memory:"))  # type: ignore[arg-type]
    page.engines = {"first": first, "second": second}
    page.count_disk_use()
    await _until(lambda: "volumes" in first.asked and len(page._counting) == 0)
    got = page.report().disk
    # The images and the logs are there already.
    assert [(d.unused_bytes, d.logs, d.adding) for d in got][0] == (2 * GIB, ["web"], True)
    assert second.asked == ["images"]
    await asyncio.wait_for(page.aclose(), 10)


async def test_too_slow_is_said_and_not_asked_again_for_hours() -> None:
    client = Engine()
    client.df = httpx.ReadTimeout("slow")
    page = Images(ImagesConfig(enabled=True), engines_of(), None, Store(":memory:"))  # type: ignore[arg-type]
    page.engines = {"one": client}
    for _ in range(2):
        page.count_disk_use()
        await _until(lambda: not page._adding and not page._counting)
        [got] = page.report().disk
        assert got.too_slow and not got.adding and got.command == "sudo docker"
    assert client.asked.count("volumes") == 1
    page._added_at["one"] = utcnow() - timedelta(hours=7)
    page.count_disk_use()
    await _until(lambda: not page._adding)
    assert client.asked.count("volumes") == 2


def _walker(tmp_path: Path, client: Engine) -> DiskWalker:
    return DiskWalker(
        [str(tmp_path)], engines_of(client), journalctl="/bin/false", root=lambda path: path
    )


async def test_a_full_disk_says_what_the_engine_on_it_holds(tmp_path: Path) -> None:
    here = _walker(tmp_path, Engine(root=str(tmp_path / "docker")))
    assert await here.engine_lines(str(tmp_path)) == [
        "Docker: images 9.0 GiB (2.0 GiB not in use), containers 2.0 GiB, "
        "volumes 13.0 GiB (4.0 GiB not in use)",
        # The biggest first, also one that a database is using.
        "Docker: biggest volumes (they hold data, remove one only by name): in-use 9.0 GiB, "
        "photos 3.0 GiB (no container uses it), 4f1c9a0b7d2e 1.0 GiB (no container uses it)",
        "Docker: written inside containers: web 2.0 GiB",
        "Docker: logs without a size limit: web",
    ]
    # /proc is another file system than the folder of the tests.
    elsewhere = _walker(tmp_path, Engine(root="/proc"))
    assert await elsewhere.engine_lines(str(tmp_path)) == []
    assert await elsewhere.freeable(str(tmp_path)) == (0, "")


async def test_what_the_engine_does_not_say_in_time_is_one_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diskusage, "ENGINE_S", 0.3)
    client = Engine(root=str(tmp_path / "docker"))
    client.df = "hang"
    lines = await asyncio.wait_for(_walker(tmp_path, client).engine_lines(str(tmp_path)), 10)
    assert lines[-1] == "(not answered in time: Docker volumes and containers)"
    assert "Docker: images 9.0 GiB (2.0 GiB not in use)" in lines


@pytest.mark.parametrize(("free", "said"), [(38 * GIB, True), (GIB - 1, False)])
async def test_the_message_of_a_full_disk_says_what_can_be_freed(free: int, said: bool) -> None:
    asked: list[str] = []
    frees = [free, 2 * GIB]

    async def freeable(disk: str) -> tuple[int, str]:
        asked.append(disk)
        return frees.pop(0), "Docker"

    cfg = ResourcesDetector(oom=False, disk_for_s=60)
    skew = [0.0]
    det = ResourcesDet(cfg, ["/"], reader=FakeReader(91), freeable=freeable, clock=lambda: skew[0])  # type: ignore[arg-type]
    assert not [s for s in await det.check() if s.source == "disk"]
    await _until(lambda: all(t.done() for _at, t in det._asked.values()))
    for skew[0] in (61.0, 91.0):
        [signal] = [s for s in await det.check() if s.source == "disk"]
        sentence = "Docker can free 38.0 GiB: look at Images in the dashboard."
        assert signal.details.get("more") == (sentence if said else None)
    assert asked == ["/"]
    # A disk that is full for days may get worse: the number of the first day is old then.
    later = 91.0 + ASK_AGAIN_S
    for skew[0] in (later, later + 45, later + 90):
        found = [s for s in await det.check() if s.source == "disk"]
        await _until(lambda: all(t.done() for _at, t in det._asked.values()))
    assert asked == ["/", "/"]
    assert found[0].details["more"] == "Docker can free 2.0 GiB: look at Images in the dashboard."
    await det.aclose()
