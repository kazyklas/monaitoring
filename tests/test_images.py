"""The Images page: references, rows, registry checks, the API and the metrics."""

from __future__ import annotations

import hashlib
import logging
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from prometheus_client.parser import text_string_to_metric_families as parse_prometheus

from monaitoring.config import Config, ImagesConfig, MetricsConfig, ServerConfig, parse_config
from monaitoring.containers import ContainerInfo
from monaitoring.images import (
    Check,
    Images,
    LocalImage,
    RegistryError,
    build_rows,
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
        "/v2/o/unused/manifests/1",
        "/v2/o/unused/tags/list",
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
    assert newer_versions(tag, tags) == expected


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
        return httpx.Response(200, headers={"docker-content-digest": digest})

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
