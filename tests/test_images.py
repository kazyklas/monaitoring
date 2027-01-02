"""The Images page: references, rows, registry checks, the API and the metrics."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from prometheus_client.parser import text_string_to_metric_families as parse_prometheus

from monaitoring.config import Config, ImagesConfig, MetricsConfig, ServerConfig, parse_config
from monaitoring.containers import ContainerClient, ContainerInfo, Engines
from monaitoring.images import (
    Check,
    DiskUse,
    Images,
    LocalImage,
    RegistryError,
    build_rows,
    disk_use,
    image_created,
    list_tags,
    newer_versions,
    parse_reference,
    parse_version,
    remote_digest,
    status_of,
)
from monaitoring.models import utcnow
from monaitoring.store import MIGRATIONS, Store

from .conftest import FakeClient as FakeEngineClient
from .conftest import engines_of, live_server, raw_client

INDEX = "sha256:" + "a" * 64  # multi-arch index digest
PLATFORM = "sha256:" + "b" * 64  # the amd64 manifest inside it
NEWER = "sha256:" + "c" * 64
OLD_ID = "sha256:" + "1" * 64
NEW_ID = "sha256:" + "2" * 64


def ctr(name: str, image: str, image_id: str, cid: str | None = None) -> ContainerInfo:
    return ContainerInfo(cid or name * 4, name, image, "running", "Up", None, image_id)


def img(image_id: str, tags: list[str], digests: list[str] | None = None) -> dict[str, Any]:
    return {
        "Id": image_id,
        "RepoTags": tags,
        "RepoDigests": digests or [],
        "Created": 1_766_000_000,
        "Size": 50_000_000,
    }


# -- references ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("nginx", "docker.io/library/nginx:latest"),
        ("nginx:1.27", "docker.io/library/nginx:1.27"),
        ("docker.io/library/nginx:1.27", "docker.io/library/nginx:1.27"),
        ("index.docker.io/grafana/grafana", "docker.io/grafana/grafana:latest"),
        ("ghcr.io/owner/app:v2", "ghcr.io/owner/app:v2"),
        ("localhost:5000/me/app:dev", "localhost:5000/me/app:dev"),
        ("quay.io/x/y@" + INDEX, "quay.io/x/y@" + INDEX),
    ],
)
def test_references_are_normalised_like_the_engines_do(text: str, key: str) -> None:
    ref = parse_reference(text)
    assert ref is not None and ref.key == key


@pytest.mark.parametrize(
    "text", ["", "<none>:<none>", "sha256:" + "f" * 64, "f" * 12, "UPPER/case", "a:b c"]
)
def test_image_ids_and_junk_are_not_references(text: str) -> None:
    assert parse_reference(text) is None


def test_docker_hub_is_asked_at_its_api_host_and_local_registries_are_local() -> None:
    hub = parse_reference("nginx")
    assert hub is not None and hub.api_host == "registry-1.docker.io" and not hub.local
    local = parse_reference("localhost:5000/me/app")
    assert local is not None and local.local


# -- rows ------------------------------------------------------------------------------


def test_rows_list_tags_with_their_containers_and_skip_untagged_unused_images() -> None:
    rows = build_rows(
        [img(NEW_ID, ["nginx:1.27"], ["nginx@" + INDEX]), img(OLD_ID, [])],
        [ctr("web", "nginx:1.27", NEW_ID)],
    )
    assert [(r.reference, r.containers, r.recreate) for r in rows] == [("nginx:1.27", ["web"], [])]
    assert rows[0].own_digests == {INDEX}


def test_a_container_on_an_older_image_than_its_tag_needs_a_recreate() -> None:
    """Podman reports the reference the container was created from; the tag was pulled
    again since, so it points at a newer image."""
    rows = build_rows(
        [img(NEW_ID, ["docker.io/library/nginx:latest"]), img(OLD_ID, [])],
        [ctr("web", "docker.io/library/nginx:latest", OLD_ID), ctr("ok", "nginx", NEW_ID)],
    )
    assert len(rows) == 1
    assert rows[0].containers == ["web", "ok"] and rows[0].recreate == ["web"]


def test_docker_reports_a_moved_tag_as_an_image_id_and_inspect_gives_the_reference() -> None:
    old = ctr("web", OLD_ID, OLD_ID, cid="c" * 64)
    without = build_rows([img(NEW_ID, ["nginx:latest"]), img(OLD_ID, [])], [old])
    assert {r.reference for r in without} == {"nginx:latest", OLD_ID.removeprefix("sha256:")[:12]}
    rows = build_rows(
        [img(NEW_ID, ["nginx:latest"]), img(OLD_ID, [])], [old], {"c" * 64: "nginx:latest"}
    )
    assert len(rows) == 1 and rows[0].recreate == ["web"]


def test_pinned_and_untagged_containers_get_rows_of_their_own() -> None:
    rows = build_rows(
        [img(NEW_ID, [], ["quay.io/x/y@" + INDEX])],
        [ctr("pinned", "quay.io/x/y@" + INDEX, NEW_ID), ctr("raw", OLD_ID, OLD_ID)],
    )
    by_name = {r.containers[0]: r for r in rows}
    assert status_of(by_name["pinned"], True, None)[0] == "pinned"
    assert status_of(by_name["raw"], True, None) == ("local", "untagged image")


# -- status ----------------------------------------------------------------------------


def _row(digests: list[str]) -> LocalImage:
    return build_rows([img(NEW_ID, ["nginx:1.27"], digests)], [])[0]


def test_a_remote_index_digest_matches_any_local_digest_of_the_repository() -> None:
    """The multi-arch trap: Podman keeps both the index and the platform digest."""
    row = _row(["docker.io/library/nginx@" + PLATFORM, "docker.io/library/nginx@" + INDEX])
    now = utcnow()
    assert status_of(row, True, Check(now, INDEX, None))[0] == "up_to_date"
    assert status_of(row, True, Check(now, PLATFORM, None))[0] == "up_to_date"
    assert status_of(row, True, Check(now, NEWER, None))[0] == "update_available"


def test_a_digest_of_another_repository_does_not_count() -> None:
    row = _row(["ghcr.io/someone/nginx@" + INDEX])
    assert status_of(row, True, Check(utcnow(), INDEX, None)) == (
        "local",
        "built or loaded here: no registry digest to compare",
    )


def test_podman_local_builds_and_local_registries_are_never_checked() -> None:
    built = build_rows([img(NEW_ID, ["localhost/app:latest"])], [])[0]
    assert status_of(built, True, None) == ("local", "built or loaded here")
    reg = build_rows([img(NEW_ID, ["localhost:5000/app:1"], ["localhost:5000/app@" + INDEX])], [])
    assert status_of(reg[0], True, None) == ("local", "from a registry on this host")


def test_status_without_the_registry_check_or_with_a_failed_one() -> None:
    row = _row(["nginx@" + INDEX])
    assert status_of(row, False, Check(utcnow(), NEWER, None)) == ("unchecked", None)
    assert status_of(row, True, None) == ("unchecked", "not checked yet")
    assert status_of(row, True, Check(utcnow(), None, "rate-limited by the registry")) == (
        "unknown",
        "rate-limited by the registry",
    )


# -- the registry ----------------------------------------------------------------------

CHALLENGE = (
    'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
    'scope="repository:library/nginx:pull"'
)


def _registry(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_registry_check_uses_an_anonymous_token_and_head_only() -> None:
    seen: list[tuple[str, str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), request.headers.get("authorization")))
        if request.url.host == "auth.docker.io":
            assert request.url.params["scope"] == "repository:library/nginx:pull"
            assert request.url.params["service"] == "registry.docker.io"
            return httpx.Response(200, json={"token": "tok"})
        assert "manifest.list.v2" in request.headers["accept"]
        assert "oci.image.index" in request.headers["accept"]
        if request.headers.get("authorization") != "Bearer tok":
            return httpx.Response(401, headers={"www-authenticate": CHALLENGE})
        return httpx.Response(200, headers={"docker-content-digest": INDEX})

    ref = parse_reference("nginx:1.27")
    assert ref is not None
    assert await remote_digest(_registry(handler), ref) == INDEX
    assert [m for m, _, _ in seen] == ["HEAD", "GET", "HEAD"]
    assert seen[0][1] == "https://registry-1.docker.io/v2/library/nginx/manifests/1.27"


async def test_registry_without_the_digest_header_gets_the_manifest_hashed() -> None:
    body = b'{"schemaVersion":2}'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"" if request.method == "HEAD" else body)

    ref = parse_reference("ghcr.io/o/app:v1")
    assert ref is not None
    digest = await remote_digest(_registry(handler), ref)
    assert digest == "sha256:" + hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (401, "needs credentials"),
        (403, "needs credentials"),
        (404, "not on the registry"),
        (429, "rate-limited"),
        (500, "HTTP 500"),
        (307, "HTTP 307"),
    ],
)
async def test_registry_errors_are_classified(status: int, message: str) -> None:
    ref = parse_reference("ghcr.io/o/app:v1")
    assert ref is not None
    with pytest.raises(RegistryError, match=message):
        await remote_digest(_registry(lambda r: httpx.Response(status)), ref)


async def test_a_plain_http_token_realm_is_never_followed() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(401, headers={"www-authenticate": 'Bearer realm="http://evil/t"'})

    ref = parse_reference("ghcr.io/o/app:v1")
    assert ref is not None
    with pytest.raises(RegistryError, match="credentials"):
        await remote_digest(_registry(handler), ref)
    assert all(c.startswith("https://ghcr.io/") for c in calls)


async def test_an_unreachable_registry_is_reported_without_details() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom with https://user:secret@ghcr.io")

    ref = parse_reference("ghcr.io/o/app:v1")
    assert ref is not None
    with pytest.raises(RegistryError) as info:
        await remote_digest(_registry(handler), ref)
    assert str(info.value) == "registry unreachable (ConnectError)"


# -- the service -----------------------------------------------------------------------


class FakeClient(FakeEngineClient):
    def __init__(
        self,
        images: list[dict[str, Any]],
        containers: list[ContainerInfo],
        fail: int | None = None,
    ) -> None:
        super().__init__()
        self._images = images
        self._containers = containers
        self.fail = fail
        self.inspected: list[str] = []

    async def images(self) -> list[dict[str, Any]]:
        if self.fail:
            req = httpx.Request("GET", "http://container-api/images/json")
            raise httpx.HTTPStatusError(
                "x", request=req, response=httpx.Response(self.fail, request=req)
            )
        return self._images

    async def ps(self) -> list[ContainerInfo]:
        return self._containers

    async def inspect(self, name: str) -> dict[str, Any]:
        self.inspected.append(name)
        return {"Config": {"Image": "nginx:latest"}}


def _service(
    client: FakeClient,
    handler: Any = None,
    store: Store | None = None,
    **cfg: Any,
) -> Images:
    http = _registry(
        handler or (lambda r: httpx.Response(200, headers={"docker-content-digest": INDEX}))
    )
    return Images(
        ImagesConfig(enabled=True, **cfg),
        engines_of(client),
        http,
        store or Store(":memory:"),
    )


async def test_a_socket_proxy_without_images_gets_a_hint() -> None:
    svc = _service(FakeClient([], [], fail=403))
    await svc.refresh()
    assert svc.error is not None and "IMAGES=1" in svc.error
    report = svc.report()
    assert report.error == svc.error and report.images == []


async def test_refresh_inspects_containers_reported_by_image_id() -> None:
    client = FakeClient(
        [img(NEW_ID, ["nginx:latest"]), img(OLD_ID, [])], [ctr("web", OLD_ID, OLD_ID, "c" * 64)]
    )
    svc = _service(client)
    await svc.refresh()
    assert client.inspected == ["c" * 64]
    report = svc.report()
    assert report.recreate_count == 1 and report.images[0].recreate == ["web"]


async def test_checks_are_spaced_cached_and_survive_a_restart(tmp_path: Path) -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/tags/list"):
            return httpx.Response(200, json={"tags": ["1", "1.27", "1.28", "2", "latest"]})
        return httpx.Response(200, headers={"docker-content-digest": NEWER})

    client = FakeClient(
        [
            img(NEW_ID, ["nginx:1.27"], ["nginx@" + INDEX]),
            img(OLD_ID, ["ghcr.io/o/unused:1"], ["ghcr.io/o/unused@" + INDEX]),
            img("sha256:" + "3" * 64, ["mine:dev"]),  # built here: no digest, never asked
        ],
        [ctr("web", "nginx:1.27", NEW_ID)],
    )
    store = Store(tmp_path / "s.db")
    svc = _service(client, handler, store, registry_check=True)
    await svc.refresh()
    now = utcnow()
    assert [r.key for r in svc.due(now)] == [
        "docker.io/library/nginx:1.27",  # in use, so first
        "ghcr.io/o/unused:1",
    ]
    assert await svc.check_due(now, pause_s=0) == 2
    assert await svc.check_due(utcnow(), pause_s=0) == 0  # not due again for 12 h
    assert calls == [  # a version tag also gets its repository's tag list
        "/v2/library/nginx/manifests/1.27",
        "/v2/library/nginx/tags/list",
        "/v2/library/nginx/manifests/2",  # when the newer major was built
        "/v2/o/unused/manifests/1",
        "/v2/o/unused/tags/list",
        "/v2/o/unused/manifests/2",
    ]
    report = svc.report()
    assert report.counts["update_available"] == 2 and report.counts["local"] == 1
    assert report.images[0].checked_at is not None

    again = _service(client, handler, Store(tmp_path / "s.db"), registry_check=True)
    await again.refresh()
    assert again.due(utcnow()) == []
    assert again.due(utcnow() + timedelta(hours=13)) != []


async def test_failed_checks_are_retried_after_an_hour_and_ignore_skips_images() -> None:
    client = FakeClient(
        [
            img(NEW_ID, ["nginx:1.27"], ["nginx@" + INDEX]),
            img(OLD_ID, ["redis:7"], ["redis@" + INDEX]),
        ],
        [],
    )
    svc = _service(client, lambda r: httpx.Response(429), registry_check=True, ignore=["*redis*"])
    await svc.refresh()
    assert await svc.check_due(utcnow(), pause_s=0) == 1
    report = svc.report()
    assert [i.reference for i in report.images] == ["nginx:1.27"]
    assert report.images[0].status == "unknown" and "rate-limited" in (
        report.images[0].detail or ""
    )
    assert svc.due(utcnow() + timedelta(minutes=59)) == []
    assert len(svc.due(utcnow() + timedelta(minutes=61))) == 1


# -- config, store, API, metrics -------------------------------------------------------


def test_images_are_off_by_default_and_typos_warn(caplog: pytest.LogCaptureFixture) -> None:
    cfg = Config().images
    assert not cfg.enabled and not cfg.registry_check and cfg.check_interval_s == 43200
    with caplog.at_level(logging.WARNING):
        parse_config({"images": {"enabled": True, "registry_chek": True}})
    assert "images.registry_chek" in caplog.text


def test_migration_v6_adds_the_image_check_table(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:5]:
        conn.executescript(step)
    conn.execute("PRAGMA user_version=5")
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS)
    store.save_image_check("docker.io/library/nginx:1", utcnow(), INDEX, None)
    store.save_image_check("docker.io/library/nginx:1", utcnow(), NEWER, None)
    assert store.image_checks()["docker.io/library/nginx:1"][1] == NEWER
    assert store.prune_image_checks(utcnow() + timedelta(seconds=1)) == 1


def _config(tmp_path: Path, **images: Any) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path),
        images=ImagesConfig(**images),
        metrics=MetricsConfig(enabled=True),
    )


async def test_api_says_when_images_are_off_or_have_no_socket(tmp_path: Path) -> None:
    async with live_server(_config(tmp_path)) as live, raw_client() as c:
        data = (await c.get(f"{live.url}/api/images")).json()
        assert data["enabled"] is False and data["images"] == []
    cfg = _config(tmp_path, enabled=True)
    cfg.detectors.containers.sockets = [str(tmp_path / "missing.sock")]
    async with live_server(cfg) as live, raw_client() as c:
        data = (await c.get(f"{live.url}/api/images")).json()
        assert data["enabled"] is True and "no usable container socket" in data["error"]


async def test_api_and_metrics_show_the_images(tmp_path: Path) -> None:
    async with live_server(_config(tmp_path, enabled=True)) as live, raw_client() as c:
        client = FakeClient(
            [img(NEW_ID, ["nginx:1.27"], ["nginx@" + INDEX]), img(OLD_ID, [])],
            [ctr("web", "nginx:1.27", OLD_ID)],
        )
        live.monitor.images = svc = _service(client, store=live.monitor.store)
        await svc.refresh()
        data = (await c.get(f"{live.url}/api/images")).json()
        assert data["enabled"] and data["available"] and not data["registry_check"]
        row = data["images"][0]
        assert row["reference"] == "nginx:1.27"
        assert row["repository"] == "docker.io/library/nginx" and row["tag"] == "1.27"
        assert row["image_id"] == NEW_ID.removeprefix("sha256:")[:12]
        assert row["containers"] == ["web"] and row["recreate"] == ["web"]
        assert row["status"] == "unchecked"
        assert data["counts"]["unchecked"] == 1 and data["recreate_count"] == 1

        text = (await c.get(f"{live.url}/metrics")).text
        values = {
            (s.name, tuple(sorted(s.labels.items()))): s.value
            for fam in parse_prometheus(text)
            for s in fam.samples
        }
        assert values[("monaitoring_images", (("status", "unchecked"),))] == 1
        assert values[("monaitoring_images", (("status", "update_available"),))] == 0
        assert values[("monaitoring_containers_recreate_needed", ())] == 1
        assert values[("monaitoring_images_newer_version", (("scope", "same_major"),))] == 0
        assert values[("monaitoring_images_newer_version", (("scope", "new_major"),))] == 0
        assert data["newer_count"] == 0 and data["majors"] is True
        assert row["newer"] is None and row["newer_major"] is None


# -- newer versions --------------------------------------------------------------------


def test_version_tags_are_parsed_and_prereleases_and_names_are_not() -> None:
    v = parse_version("v1.65.1-noble")
    assert v is not None and v.prefix == "v" and v.numbers == (1, 65, 1)
    assert v.kind == (3, ("v", "-noble", ""))
    alpine = parse_version("16-alpine3.20")
    assert alpine is not None and alpine.variant == "-alpine#.#"
    assert alpine.suffix_numbers == (3, 20)
    no_versions = ["latest", "stable", "alpine", "3f2a9c1", "17-rc1", "2.0.0-beta.2", "1.2-dev"]
    # A word that names a commit or a branch, a pre-release channel, an impossible date, a
    # year and month (the month would not count), and names that are no valid tag.
    no_versions += [
        "sha-1234567",
        "pr-123",
        "nightly",
        "nightly-4.0.1",
        "2025-13-45",
        "2025-04",
        "php8.2-1.0",
        "arm64v8-preview-3.0.5.1143",
    ]
    no_versions += ["1.2+3", "1.2-" + "x" * 130]
    no_versions += ["2026.12.0b5", "1.2.3.4.5"]  # a beta; five parts are not compared rightly
    for tag in no_versions:
        assert parse_version(tag) is None, tag


POSTGRES = [
    "15",
    "15.8",
    "16",
    "16.4",
    "16.5",
    "16.6",
    "17",
    "17.2",
    "18-rc1",
    "16-alpine",
    "17-alpine",
    "18-alpine",
    "16.6-bookworm",
    "16.6-alpine",
    "latest",
    "20240601",
]


@pytest.mark.parametrize(
    ("tag", "tags", "expected"),
    [
        ("16.4", POSTGRES, ("16.6", "17.2")),  # same precision: 16.6, not 16 or 16.6-alpine
        ("16", POSTGRES, (None, "17")),  # a major-only tag: only new majors; no date tags
        ("16-alpine", POSTGRES, (None, "18-alpine")),  # same variant, 18-rc1 skipped
        ("16.6", POSTGRES, (None, "17.2")),
        ("17.2", POSTGRES, (None, None)),
        ("latest", POSTGRES, (None, None)),
        (
            "3.12-slim",
            ["3.12-slim", "3.13-slim", "3.13.1-slim", "3.14-slim", "4.0a1-slim"],
            ("3.14-slim", None),
        ),
        (
            "v1.65.1-noble",
            [
                "v1.65.1-noble",
                "v1.66.0-noble",
                "v1.66.0-jammy",
                "1.67.0-noble",
                "v2.0.0-noble-beta",
            ],
            ("v1.66.0-noble", None),
        ),
        ("0.21.1", ["0.21.1", "0.21.3", "0.22.0", "1.0.0"], ("0.22.0", "1.0.0")),
        (
            "16-alpine3.20",
            ["16-alpine3.20", "16-alpine3.21", "17-alpine3.20", "17-alpine3.21"],
            (None, "17-alpine3.21"),
        ),
        (  # Plex (linuxserver.io): the commit differs from release to release
            "1.41.3.9314-a0bfb8370-ls250",
            [
                "1.41.4.9463-630c9f557-ls258",
                "version-1.41.5.9522-a96edc606",
                "amd64-1.41.5.9522-a96edc606-ls260",
                "latest",
            ],
            ("1.41.4.9463-630c9f557-ls258", None),
        ),
        (
            "version-v2.1.0",
            ["version-v2.2.0", "version-2.3.0", "v2.4.0", "amd64-version-v2.5.0"],
            ("version-v2.2.0", None),
        ),
        (  # an architecture is a word with digits
            "arm64v8-1.41.3",
            ["arm64v8-1.41.4", "amd64-1.41.5", "1.41.6"],
            ("arm64v8-1.41.4", None),
        ),
        (  # two words, as linuxserver.io writes most of its names
            "amd64-version-4.0.17.2952",
            ["amd64-version-4.0.20.3014", "version-4.0.21.1", "arm64v8-version-4.0.22.1"],
            ("amd64-version-4.0.20.3014", None),
        ),
        ("release-2.5.0", ["release-2.6.0", "Release-2.7.0", "2.8.0"], ("release-2.6.0", None)),
        ("alpine-3.20", ["alpine-3.21", "3.22"], ("alpine-3.21", None)),
        (  # MinIO: a later date is never a new major
            "RELEASE.2025-01-20T14-49-07Z",
            [
                "RELEASE.2025-04-22T22-12-26Z",
                "RELEASE.2025-04-22T22-12-26Z-cpuv1",
                "RELEASE.2026-01-02T00-00-00Z",
                "RELEASE.2027-01-02T99-00-00Z",
            ],
            ("RELEASE.2026-01-02T00-00-00Z", None),
        ),
        (
            "2025-01-20",
            ["2025-04-22", "2026-02-01", "2027-02-30", "20270101", "2028"],
            ("2026-02-01", None),
        ),
        (  # a commit of digits only is a commit too, and must not outrank a later build
            "1.0.0-a0bfb8370-ls1",
            ["1.1.0-123456789-ls2", "1.1.0-630c9f557-ls3"],
            ("1.1.0-630c9f557-ls3", None),
        ),
        ("v1.2.3-5-g1a2b3c4", ["v1.2.4-2-g9f8e7d6"], ("v1.2.4-2-g9f8e7d6", None)),  # git describe
        ("16.4-20240101", ["16.5-20240601", "16.5-20240701"], ("16.5-20240701", None)),
        (  # Jellyfin (linuxserver.io): letters right behind the number
            "10.9.11ubu2404-ls30",
            ["10.9.12ubu2404-ls31", "10.11.11ubu2604-ls47", "10.11.12"],
            ("10.11.11ubu2604-ls47", None),
        ),
        (  # a major that only has shorter names: 10.11 shows that they belong together
            "10.11.10",
            ["10.11", "10.11.11", "12.0", "12.4", "12.5-rc1"],
            ("10.11.11", "12.4"),
        ),
        ("4.0.11", ["4.0.20", "5.14"], ("4.0.20", None)),  # Sonarr: 5.14 is another numbering
        (  # TimescaleDB, pgvector: a database does not open with another PostgreSQL
            "2.17.2-pg16",
            ["2.18.0-pg16", "2.18.0-pg17", "2.19.0-pg17", "3.0.0-pg18"],
            ("2.18.0-pg16", None),
        ),
    ],
)
def test_newer_versions_compare_only_tags_of_the_same_kind(
    tag: str, tags: list[str], expected: tuple[str | None, str | None]
) -> None:
    same, majors = newer_versions(tag, tags)
    assert (same, majors[0] if majors else None) == expected


async def test_tag_lists_follow_pages_on_the_same_host_with_one_token() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.url.host}{request.url.path}?{request.url.query.decode()}")
        if request.url.host == "auth.docker.io":
            return httpx.Response(200, json={"token": "tok"})
        if request.headers.get("authorization") != "Bearer tok":
            return httpx.Response(401, headers={"www-authenticate": CHALLENGE})
        if "last=" not in str(request.url):
            link = '</v2/library/postgres/tags/list?last=16&n=1000>; rel="next"'
            return httpx.Response(200, json={"tags": ["15", "16"]}, headers={"link": link})
        evil = '<https://evil.example/v2/x/tags/list?last=x>; rel="next"'
        return httpx.Response(200, json={"tags": ["17", 5]}, headers={"link": evil})

    ref = parse_reference("postgres:16")
    assert ref is not None
    # The last page points to another host: the list is not complete.
    assert await list_tags(_registry(handler), ref) == (["15", "16", "17"], True)
    assert [u.split("?")[0] for u in seen] == [
        "registry-1.docker.io/v2/library/postgres/tags/list",
        "auth.docker.io/token",
        "registry-1.docker.io/v2/library/postgres/tags/list",
        "registry-1.docker.io/v2/library/postgres/tags/list",  # page 2, token reused
    ]


async def test_a_registry_that_sends_everybody_on_is_followed_once() -> None:
    """registry.k8s.io answers every question with an address on another host."""
    target = "https://eu.pkg.test/v2/mirror/pause"
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        if request.url.host == "registry.k8s.io":
            rest = request.url.path.removeprefix("/v2/pause")
            return httpx.Response(307, headers={"location": target + rest})
        if request.url.path == "/v2/mirror/pause/manifests/3.9":
            return httpx.Response(200, headers={"docker-content-digest": INDEX})
        if "last" in request.url.params:
            return httpx.Response(200, json={"tags": ["3.10"]})
        link = '</v2/mirror/pause/tags/list?last=3.9>; rel="next"'
        return httpx.Response(200, json={"tags": ["3.9"]}, headers={"link": link})

    ref = parse_reference("registry.k8s.io/pause:3.9")
    assert ref is not None
    assert await remote_digest(_registry(handler), ref) == INDEX
    assert await list_tags(_registry(handler), ref) == (["3.9", "3.10"], False)
    assert seen == ["registry.k8s.io", "eu.pkg.test"] * 2 + ["eu.pkg.test"]

    target = "https://192.0.2.1/v2/pause"  # an address of a home network, for example
    with pytest.raises(RegistryError, match="not followed"):
        await remote_digest(_registry(handler), ref)
    target = "https://registry.k8s.io/v2/pause"  # in a circle
    with pytest.raises(RegistryError, match="HTTP 307"):
        await list_tags(_registry(handler), ref)


async def test_an_unreadable_tag_list_is_an_error_not_a_crash() -> None:
    ref = parse_reference("ghcr.io/o/app:1.0")
    assert ref is not None
    with pytest.raises(RegistryError, match="invalid tag list"):
        await list_tags(_registry(lambda r: httpx.Response(200, content=b"<html>")), ref)
    with pytest.raises(RegistryError, match="repository is not on the registry"):
        await list_tags(_registry(lambda r: httpx.Response(404)), ref)


def _versioned_registry(tags: list[str], digest: str = INDEX) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/tags/list"):
            return httpx.Response(200, json={"tags": tags})
        # `{}`: a manifest that says nothing about the build date
        return httpx.Response(200, headers={"docker-content-digest": digest}, json={})

    return handler


async def test_a_version_pin_that_never_moves_still_learns_about_newer_versions() -> None:
    client = FakeClient(
        [img(NEW_ID, ["postgres:16.4"], ["postgres@" + INDEX])],
        [ctr("db", "postgres:16.4", NEW_ID)],
    )
    svc = _service(client, _versioned_registry(POSTGRES), registry_check=True)
    await svc.refresh()
    await svc.check_due(utcnow(), pause_s=0)
    report = svc.report()
    row = report.images[0]
    assert row.status == "up_to_date"  # the tag has not moved...
    assert (row.newer, row.newer_major) == ("16.6", "17.2")  # ...but there is newer
    assert report.newer_count == 1 and report.newer_major_count == 1 and report.majors
    assert row.versioned is True and row.versions_error is None

    svc.cfg = ImagesConfig(enabled=True, registry_check=True, majors=False)
    report = svc.report()
    assert report.images[0].newer_major is None and report.newer_major_count == 0
    assert report.images[0].newer == "16.6"

    svc.cfg = ImagesConfig(enabled=True, registry_check=False)
    assert svc.report().images[0].newer is None  # nothing remote without the check
    assert svc.report().images[0].versioned is None


async def test_tag_and_digest_pins_are_checked_against_their_tag() -> None:
    pin = f"docker.io/library/nginx:1.27@{INDEX}"
    client = FakeClient([img(NEW_ID, [], ["nginx@" + INDEX])], [ctr("web", pin, NEW_ID)])
    svc = _service(client, _versioned_registry(["1.27", "1.28", "2.0"]), registry_check=True)
    await svc.refresh()
    assert [r.key for r in svc.due(utcnow())] == ["docker.io/library/nginx:1.27"]
    await svc.check_due(utcnow(), pause_s=0)
    row = svc.report().images[0]
    assert row.status == "pinned" and row.detail == "the tag still points to the pinned digest"
    assert (row.newer, row.newer_major) == ("1.28", "2.0")

    moved = _service(client, _versioned_registry(["1.27"], digest=NEWER), registry_check=True)
    await moved.refresh()
    await moved.check_due(utcnow(), pause_s=0)
    row = moved.report().images[0]
    assert row.status == "update_available"
    assert row.detail == "the tag has moved on from the pinned digest"


async def test_one_tag_list_per_repository_and_its_failure_is_shown() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/tags/list"):
            return httpx.Response(429)
        return httpx.Response(200, headers={"docker-content-digest": INDEX})

    client = FakeClient(
        [
            img(NEW_ID, ["postgres:16.4"], ["postgres@" + INDEX]),
            img(OLD_ID, ["postgres:15.8"], ["postgres@" + INDEX]),
        ],
        [],
    )
    svc = _service(client, handler, registry_check=True)
    await svc.refresh()
    await svc.check_due(utcnow(), pause_s=0)
    assert calls.count("/v2/library/postgres/tags/list") == 1
    row = svc.report().images[0]
    assert row.status == "up_to_date" and row.detail is None
    assert row.versions_error == "rate-limited by the registry; tried again in about an hour"
    assert svc.due(utcnow() + timedelta(minutes=61)) != []  # retried after an hour


async def test_a_check_that_never_read_the_tag_list_is_redone_and_claims_nothing() -> None:
    """A check stored by an earlier version found nothing for `release-2.5.0` because it
    never asked: it must not show as "newest" until the list has been read."""
    client = FakeClient(
        [
            img(NEW_ID, ["app:release-2.5.0"], ["app@" + INDEX]),
            img(OLD_ID, ["web:latest"], ["web@" + INDEX]),
        ],
        [],
    )
    svc = _service(client, _versioned_registry(["release-2.5.0"]), registry_check=True)
    for ref in ["docker.io/library/app:release-2.5.0", "docker.io/library/web:latest"]:
        svc.checks[ref] = Check(utcnow(), INDEX, None)
    await svc.refresh()
    assert [r.versioned for r in svc.report().images] == [None, False]
    assert [r.tag for r in svc.due(utcnow())] == ["release-2.5.0"]
    await svc.check_due(utcnow(), pause_s=0)
    assert [r.versioned for r in svc.report().images] == [True, False]
    assert svc.due(utcnow()) == []


async def test_a_cut_off_tag_list_is_said_and_not_asked_for_again_every_hour() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/tags/list"):
            link = f'<{request.url.path}?last=x>; rel="next"'  # never ends
            return httpx.Response(200, json={"tags": ["1.0", "1.1"]}, headers={"link": link})
        return httpx.Response(200, headers={"docker-content-digest": INDEX})

    client = FakeClient([img(NEW_ID, ["app:1.0"], ["app@" + INDEX])], [])
    svc = _service(client, handler, registry_check=True)
    await svc.refresh()
    await svc.check_due(utcnow(), pause_s=0)
    row = svc.report().images[0]
    assert row.newer == "1.1"  # what was found is still shown
    assert row.versions_error is not None and "too long" in row.versions_error
    assert svc.due(utcnow() + timedelta(minutes=61)) == []


def test_migration_v7_keeps_v6_checks_and_adds_the_version_columns(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "v6.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:6]:
        conn.executescript(step)
    conn.execute(
        "INSERT INTO image_checks VALUES ('docker.io/library/nginx:1', "
        "'2026-12-22T00:00:00.000000+00:00', ?, NULL)",
        (INDEX,),
    )
    conn.execute("PRAGMA user_version=6")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS)
    assert store.image_checks()["docker.io/library/nginx:1"][1:] == (INDEX, None, None, None, None)
    store.save_image_check("docker.io/library/nginx:1", utcnow(), INDEX, None, newer="1.2")
    assert store.image_checks()["docker.io/library/nginx:1"][3] == "1.2"


def test_majors_are_shown_by_default() -> None:
    assert Config().images.majors is True
    assert parse_config({"images": {"majors": False}}).images.majors is False


# -- when a newer major was built ------------------------------------------------------

QBIT = ["5.0.1", "5.3.2", "14.3.9", "20.04.1"]
IN_USE = "lscr.io/linuxserver/qbittorrent:5.0.1"
NANOS = "2021-11-29T10:11:12.123456789Z"
BLOB_HOST = "cdn.ntfy.test"


class DatedRegistry:
    """A made-up registry: every tag is an index with an attestation and one platform,
    whose config blob is on another host, with `dates[tag]` as `created`."""

    def __init__(self, tags: list[str], dates: dict[str, Any], location: str = "") -> None:
        self.tags = tags
        self.dates = dates
        self.location = location or f"https://{BLOB_HOST}/blob/{{tag}}?sig=signed"
        self.seen: list[httpx.Request] = []

    def manifest_gets(self) -> list[str]:
        return [
            r.url.path.rsplit("/", 1)[1]
            for r in self.seen
            if r.method == "GET" and "/manifests/" in r.url.path
        ]

    def digest(self, tag: str) -> str:
        return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        path, last = request.url.path, request.url.path.rsplit("/", 1)[1]
        by_digest = {self.digest(t): t for t in self.tags}
        if request.url.host == BLOB_HOST:
            created = self.dates.get(last)
            return httpx.Response(200, json={"created": created} if created else {})
        if request.url.host == "auth.ntfy.test":
            return httpx.Response(200, json={"token": "t" * 20})
        if request.headers.get("authorization") is None:
            challenge = 'Bearer realm="https://auth.ntfy.test/token"'
            return httpx.Response(401, headers={"www-authenticate": challenge})
        if path.endswith("/tags/list"):
            return httpx.Response(200, json={"tags": self.tags})
        if "/blobs/" in path:
            tag = by_digest[last]
            return httpx.Response(307, headers={"location": self.location.format(tag=tag)})
        if request.method == "HEAD":
            return httpx.Response(200, headers={"docker-content-digest": INDEX})
        if last in by_digest:
            return httpx.Response(200, json={"config": {"digest": last}})
        if isinstance(self.dates.get(last), int):
            return httpx.Response(self.dates[last])
        unknown = {"os": "unknown", "architecture": "unknown"}
        linux = {"os": "linux", "architecture": "amd64"}
        entries = [
            {"digest": "sha256:" + "e" * 64, "platform": unknown},
            {"digest": self.digest(last), "platform": linux},
        ]
        return httpx.Response(200, json={"manifests": entries})


def _dated(registry: DatedRegistry, store: Store | None = None, *refs: str) -> Images:
    # `img()` says that the image in use was built in December 2025.
    images = [
        img("sha256:" + f"{i:064x}", [ref], [ref.rsplit(":", 1)[0] + "@" + INDEX])
        for i, ref in enumerate(refs or [IN_USE], 1)
    ]
    return _service(FakeClient(images, []), registry, store, registry_check=True)


async def _major(svc: Images) -> str | None:
    await svc.refresh()
    await svc.check_due(utcnow() + timedelta(days=1), pause_s=0)
    return svc.report().images[0].newer_major


async def test_a_major_built_before_the_image_in_use_is_left_out() -> None:
    dates = {"20.04.1": NANOS, "14.3.9": "2026-12-25T00:00:00Z"}
    registry = DatedRegistry(QBIT, dates)
    svc = _dated(registry)
    assert await _major(svc) == "14.3.9"
    assert svc.report().images[0].newer == "5.3.2"
    # HEAD (401, token, again) and the tag list; per candidate the index, the platform
    # manifest and the blob (two requests: the registry and the other host)
    assert len(registry.seen) == 4 + 2 * 4
    assert len(registry.manifest_gets()) == 4

    old = DatedRegistry(
        ["5.0.1", "6.0.0", "14.3.9", "18.0.0", "20.04.1"],
        {t: NANOS for t in ["14.3.9", "18.0.0", "20.04.1"]},
    )
    assert await _major(_dated(old)) is None  # at most three are tried, 6.0.0 is the fourth
    assert "6.0.0" not in old.manifest_gets()

    # In use twice with different dates: the older one counts.
    twice = _dated(DatedRegistry(QBIT, {"20.04.1": "2025-06-01T00:00:00Z"}))
    await twice.refresh()
    older = datetime(2025, 1, 1, tzinfo=UTC)
    twice.rows.append(LocalImage(IN_USE, parse_reference(IN_USE), OLD_ID, created=older))
    await twice.check_due(utcnow(), pause_s=0)
    assert twice.report().images[0].newer_major == "20.04.1"


async def test_a_major_that_is_only_some_months_older_is_shown() -> None:
    # Projects go on to repair an old major: mongo:9.0-noble was built 75 days before
    # 8.3-noble. `img()` says 17 December 2025 for the image in use.
    registry = DatedRegistry(QBIT, {"20.04.1": "2025-07-01T00:00:00Z"})
    assert await _major(_dated(registry)) == "20.04.1"


@pytest.mark.parametrize("created", [None, "1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z", 429])
async def test_without_a_useful_date_the_major_is_shown(created: Any) -> None:
    svc = _dated(DatedRegistry(QBIT, {"20.04.1": created}))
    assert await _major(svc) == "20.04.1"
    note = svc.report().images[0].versions_error or ""
    assert ("may be an old image" in note) == (created == 429)  # no answer: the page says so
    assert svc.due(utcnow() + timedelta(hours=2)) == []  # and it does not hurry


async def test_the_build_date_is_asked_once_also_after_a_restart(tmp_path: Path) -> None:
    registry = DatedRegistry(QBIT, {"20.04.1": NANOS, "14.3.9": 500})
    svc = _dated(registry, Store(tmp_path / "s.db"))
    assert await _major(svc) == "14.3.9"  # the registry does not answer for it
    svc.checks.clear()
    assert await _major(svc) == "14.3.9"
    again = _dated(registry, Store(tmp_path / "s.db"))
    again.checks.clear()
    assert await _major(again) == "14.3.9"
    assert registry.manifest_gets().count("20.04.1") == 1
    assert registry.manifest_gets().count("14.3.9") == 1  # a failure is not asked at once
    with again.store._tx() as c:  # ...but later
        c.execute("UPDATE image_dates SET asked_at='2026-01-01T00:00:00+00:00' WHERE failed=1")
    again.checks.clear()
    await _major(again)
    assert registry.manifest_gets().count("14.3.9") == 2


async def test_the_token_stays_with_the_registry_and_bad_redirects_are_not_followed() -> None:
    registry = DatedRegistry(QBIT, {})
    await _major(_dated(registry))
    other = [r for r in registry.seen if r.url.host == BLOB_HOST]
    assert other and all("authorization" not in r.headers for r in other)

    ref = parse_reference(IN_USE)
    assert ref is not None
    for location in [
        "http://cdn.ntfy.test/b?sig=signed",
        "https://192.0.2.1/b?sig=signed",
        "https://[2001:db8::1]/b?sig=signed",
        "https://2130706433/b?sig=signed",
    ]:
        registry = DatedRegistry(QBIT, {}, location)
        with pytest.raises(RegistryError) as info:
            await image_created(_registry(registry), ref)
        assert "signed" not in str(info.value)
        assert {r.url.host for r in registry.seen} == {"lscr.io", "auth.ntfy.test"}


async def test_only_so_many_build_dates_are_asked_and_the_rest_wait() -> None:
    refs = [f"lscr.io/x/app{i}:5.0.1" for i in range(12)]
    registry = DatedRegistry(QBIT, {"20.04.1": "2026-12-25T00:00:00Z"})
    svc = _dated(registry, None, *refs)
    await svc.refresh()
    await svc.check_due(utcnow(), pause_s=0)
    assert len(registry.manifest_gets()) == 20
    rows = svc.report().images
    assert [r.newer_major for r in rows].count("20.04.1") == 10
    waiting = [r for r in rows if r.newer_major is None]
    assert len(waiting) == 2  # not shown yet, and not called the newest
    assert all("not known yet" in (r.versions_error or "") for r in waiting)


def test_migration_v22_redoes_the_checks_that_named_a_new_major(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "v21.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:21]:
        conn.executescript(step)
    for name, major in [("a", "20.04.1"), ("b", None)]:
        conn.execute(
            "INSERT INTO image_checks(reference, checked_at, newer_major) VALUES (?,?,?)",
            (name, "2026-12-26T00:00:00+00:00", major),
        )
    conn.execute("PRAGMA user_version=21")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.schema_version() == len(MIGRATIONS) >= 22
    assert list(store.image_checks()) == ["b"]
    assert store.image_date("a") is None


# -- what can be freed -----------------------------------------------------------------

GIB = 1024**3


def used(identity: str, containers: int, size: int, shared: int) -> dict[str, Any]:
    return {
        "Id": identity,
        "Containers": containers,
        "Size": size * GIB,
        "SharedSize": shared * GIB,
    }


@pytest.mark.parametrize(
    "answer",
    [
        # Docker since API 1.52
        {
            "ImageUsage": {"TotalSize": 56 * GIB, "Reclaimable": 16 * GIB},
            "BuildCacheUsage": {"Reclaimable": 12 * GIB},
        },
        # Docker before, and Podman, which has a row for every tag. Two images share 30 GiB
        # with the one that a container uses: that part stays.
        {
            "LayersSize": 56 * GIB,
            "Images": [
                used("base", 0, 30, 30),
                used("one", 1, 40, 30),
                used("two", 0, 45, 30),
                used("two", 0, 45, 30),
                used("three", 0, 1, 0),
            ],
            "BuildCache": [
                {"Size": 12 * GIB},
                {"Size": 5 * GIB, "InUse": True},
                {"Size": 5 * GIB, "Shared": True},
            ],
        },
        # Podman, asked without a version as we ask: sums without `Reclaimable`.
        {
            "ImageUsage": {
                "TotalSize": 56 * GIB,
                "Items": [used("one", 1, 40, 30), used("two", 0, 46, 30), used("two", 0, 46, 30)],
            },
            "BuildCache": [{"Size": 12 * GIB}],
            "BuildCacheUsage": {},
        },
    ],
    ids=["sums", "lists", "sums of Podman"],
)
def test_what_can_be_freed(answer: dict[str, Any]) -> None:
    got = disk_use("Docker", False, answer)
    assert (got.images_bytes, got.unused_bytes) == (56 * GIB, 16 * GIB)
    assert got.build_cache_bytes == 12 * GIB
    assert got.prune_images == "sudo docker image prune -a"
    assert got.prune_cache == "sudo docker builder prune -a"


def test_no_number_instead_of_a_wrong_or_a_small_one() -> None:
    for row in (used("a", -1, 9, 0), used("a", 0, 9, -1), {"Id": "a", "Size": 9 * GIB}):
        got = disk_use("Podman", True, {"LayersSize": 9 * GIB, "Images": [row]})
        assert got.unused_bytes is None and got.prune_images is None
    small = {"LayersSize": GIB, "Images": [used("a", 0, 1, 1)], "BuildCache": [{"Size": 5}]}
    assert disk_use("Podman", True, small) == DiskUse(
        engine="Podman", own_user=True, command="podman"
    )
    own = disk_use("Podman", True, {"LayersSize": 9 * GIB, "Images": [used("a", 0, 9, 0)]})
    assert own.prune_images == "podman image prune -a"


async def no_listings(**_: object) -> list[Any]:
    return []


async def test_the_page_does_not_wait_for_the_disk_use() -> None:
    hangs = asyncio.Event()  # never set
    asked: list[str] = []

    async def engine(request: httpx.Request) -> httpx.Response:
        asked.append(f"{request.url.host} {request.url.query.decode()}")
        if request.url.host == "slow.test":
            await hangs.wait()
        if request.url.host == "proxy.test":
            return httpx.Response(403)
        if request.url.path == "/containers/json":
            return httpx.Response(200, json=[])
        return httpx.Response(
            200, json={"ImageUsage": {"TotalSize": 9 * GIB, "Reclaimable": 2 * GIB}}
        )

    store = Store(":memory:")
    async with httpx.AsyncClient(transport=httpx.MockTransport(engine)) as web:
        images = Images(ImagesConfig(enabled=True), Engines([]), web, store)
        for name in ("fine", "slow", "proxy"):
            client = ContainerClient(f"http://{name}.test")
            client._http = httpx.AsyncClient(
                transport=httpx.MockTransport(engine), base_url=f"http://{name}.test"
            )
            client.engine = "Docker"
            images.engines[name] = client
        others = dict(images.engines)
        images.count_disk_use()
        assert [d.counting for d in images.report().disk] == [True, True, True]
        done = [t for k, t in images._counting.items() if k != "slow"]
        await asyncio.wait_for(asyncio.gather(*done), 10)
        await asyncio.sleep(0)  # the callbacks
        images.count_disk_use()  # the slow one is still asked, the others are new enough
        got = {d.counting: d for d in images.report().disk if not d.refused}
        assert got[False].unused_bytes == 2 * GIB and True in got
        assert [d.refused for d in images.report().disk].count(True) == 1
        assert sorted(a for a in asked if "type=image" in a) == [
            f"{name}.test type=image&type=build-cache" for name in ("fine", "proxy", "slow")
        ]
        # An engine that was away for one list is asked again, not only after an hour.
        fine = images.engines["fine"]
        images.client = SimpleNamespace(available=True, listings=no_listings)  # type: ignore[assignment]
        await images.refresh()
        images.engines["fine"] = fine
        images.count_disk_use()
        assert "fine" in images._counting
        images.engines.update(others)
        await asyncio.wait_for(images.aclose(), 10)
        for client in images.engines.values():
            await client.aclose()
