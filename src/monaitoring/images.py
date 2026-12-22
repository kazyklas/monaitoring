"""The Images page: container images on this host, and whether their tags have moved on.

Two answers per image tag, from two places:

- Local, from the container API (GET only): which containers use the image, and which still
  run an older image than the tag now points to (pulled, never recreated).
- Remote and opt-in (`images.registry_check`): a HEAD request for the tag's manifest on its
  registry, compared with the image's local repo digests. Nothing is ever pulled.

The remote digest may be a multi-arch index or a single-platform manifest, depending on
the registry; Docker and Podman both keep the index digest of an image pulled by tag
(Podman keeps the platform one too), so a match against *any* local repo digest of that
repository counts as up to date. Comparing with one specific digest would mark every
multi-arch image "update available".
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from typing import Any, Literal

import httpx
from pydantic import BaseModel

from .config import ImagesConfig
from .containers import ContainerClient, ContainerInfo, valid_name
from .models import utcnow
from .store import Store

log = logging.getLogger(__name__)

ImageStatus = Literal["up_to_date", "update_available", "pinned", "local", "unchecked", "unknown"]
STATUSES: tuple[ImageStatus, ...] = (
    "up_to_date",
    "update_available",
    "pinned",
    "local",
    "unchecked",
    "unknown",
)

MANIFEST_TYPES = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)
REGISTRY_TIMEOUT_S = 15
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_CHECKS_PER_PASS = 20  # spreads a host with many images over several passes
CHECK_PAUSE_S = 1.0
ERROR_RETRY_S = 3600  # a failed check is retried sooner than a good one is repeated
CHECK_KEEP = timedelta(days=30)

_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPO_RE = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")
_REGISTRY_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253})(?::\d{1,5})?$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[0-9a-f]{32,}$")
_IMAGE_ID_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{12,64}$")
_AUTH_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')


@dataclass(frozen=True)
class Ref:
    """An image reference, normalised the way the engines do (docker.io/library/nginx)."""

    registry: str
    repository: str
    tag: str | None
    digest: str | None

    @property
    def name(self) -> str:
        return f"{self.registry}/{self.repository}"

    @property
    def key(self) -> str:
        return f"{self.name}@{self.digest}" if self.digest else f"{self.name}:{self.tag}"

    @property
    def api_host(self) -> str:
        return "registry-1.docker.io" if self.registry == "docker.io" else self.registry

    @property
    def local(self) -> bool:
        """A registry on this host: nothing to compare with on the internet."""
        host = self.registry.rsplit(":", 1)[0] if ":" in self.registry else self.registry
        return host in ("localhost", "::1") or host.startswith("127.")


def parse_reference(text: str) -> Ref | None:
    """`nginx`, `ghcr.io/o/app:1.2`, `quay.io/x/y@sha256:...`; None for image IDs,
    `<none>` and anything that is not a valid reference."""
    text = text.strip()
    if not text or "<none>" in text or _IMAGE_ID_RE.fullmatch(text):
        return None
    name, _, digest = text.partition("@")
    tag: str | None = None
    if ":" in name.rsplit("/", 1)[-1]:
        name, tag = name.rsplit(":", 1)
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, rest
    else:
        registry, repository = "docker.io", name
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = "docker.io"
    if registry == "docker.io" and "/" not in repository:
        repository = f"library/{repository}"
    if not tag and not digest:
        tag = "latest"
    if not (_REGISTRY_RE.fullmatch(registry) and _REPO_RE.fullmatch(repository)):
        return None
    if tag is not None and not _TAG_RE.fullmatch(tag):
        return None
    if digest and not _DIGEST_RE.fullmatch(digest):
        return None
    return Ref(registry, repository, tag, digest or None)


# -- the registry ----------------------------------------------------------------------


class RegistryError(Exception):
    """A check that did not give a digest. The text is shown on the page: no URLs with
    credentials, no tokens (there are none to leak: only anonymous tokens are used)."""


def _short_id(image_id: str) -> str:
    return image_id.removeprefix("sha256:")[:12]


async def _anonymous_token(
    http: httpx.AsyncClient, challenge: str, ref: Ref, timeout_s: float
) -> str | None:
    """The anonymous pull token a `Bearer realm=...` challenge offers (Docker Hub, GHCR,
    Quay all hand them out for public images)."""
    scheme, _, params_text = challenge.partition(" ")
    if scheme.lower() != "bearer":
        return None
    params = dict(_AUTH_PARAM_RE.findall(params_text))
    realm = params.get("realm", "")
    if not realm.startswith("https://"):
        return None  # never send a request the registry points at over plain http
    query = {"scope": params.get("scope") or f"repository:{ref.repository}:pull"}
    if params.get("service"):
        query["service"] = params["service"]
    try:
        resp = await http.get(realm, params=query, timeout=timeout_s, follow_redirects=False)
        data = resp.json() if resp.status_code == 200 else {}
    except (httpx.HTTPError, ValueError):
        return None
    token = data.get("token") or data.get("access_token") if isinstance(data, dict) else None
    return token if isinstance(token, str) and token else None


async def remote_digest(
    http: httpx.AsyncClient, ref: Ref, timeout_s: float = REGISTRY_TIMEOUT_S
) -> str:
    """The digest the registry has for `ref`'s tag now. HEAD only, unless the registry
    leaves out Docker-Content-Digest; then one GET of the (small) manifest is hashed."""
    assert ref.tag is not None
    url = f"https://{ref.api_host}/v2/{ref.repository}/manifests/{ref.tag}"
    headers = {"Accept": MANIFEST_TYPES}
    try:
        resp = await http.head(url, headers=headers, timeout=timeout_s, follow_redirects=False)
        if resp.status_code == 401:
            token = await _anonymous_token(
                http, resp.headers.get("www-authenticate", ""), ref, timeout_s
            )
            if token:
                headers["Authorization"] = f"Bearer {token}"
                resp = await http.head(
                    url, headers=headers, timeout=timeout_s, follow_redirects=False
                )
        _raise_for(resp)
        digest = str(resp.headers.get("docker-content-digest", "")).strip()
        if not digest:
            resp = await http.get(url, headers=headers, timeout=timeout_s, follow_redirects=False)
            _raise_for(resp)
            if len(resp.content) > MAX_MANIFEST_BYTES:
                raise RegistryError("the registry sent an oversized manifest")
            digest = "sha256:" + hashlib.sha256(resp.content).hexdigest()
    except httpx.HTTPError as exc:
        raise RegistryError(f"registry unreachable ({type(exc).__name__})") from None
    if not _DIGEST_RE.fullmatch(digest):
        raise RegistryError("the registry sent an invalid digest")
    return digest


def _raise_for(resp: httpx.Response) -> None:
    code = resp.status_code
    if code in (401, 403):
        raise RegistryError("the registry needs credentials (private image?)")
    if code == 404:
        raise RegistryError("the tag is not on the registry (any more)")
    if code == 429:
        raise RegistryError("rate-limited by the registry")
    if code >= 300:
        raise RegistryError(f"the registry answered HTTP {code}")


# -- the local picture -----------------------------------------------------------------


@dataclass
class LocalImage:
    """One row: an image tag (or a pinned digest, or an untagged image a container runs)."""

    reference: str  # as the engine names it
    ref: Ref | None
    image_id: str
    created: datetime | None = None
    size_bytes: int | None = None
    digests: set[tuple[str, str]] = field(default_factory=set)  # (registry/repo, digest)
    containers: list[str] = field(default_factory=list)
    recreate: list[str] = field(default_factory=list)

    @property
    def own_digests(self) -> set[str]:
        """The local digests of this row's repository (an image can carry several)."""
        if self.ref is None:
            return set()
        return {d for name, d in self.digests if name == self.ref.name}


def _image_fields(img: dict[str, Any] | None) -> dict[str, Any]:
    if not img:
        return {}
    created = img.get("Created")
    size = img.get("Size")
    digests: set[tuple[str, str]] = set()
    for text in img.get("RepoDigests") or []:
        ref = parse_reference(str(text))
        if ref is not None and ref.digest:
            digests.add((ref.name, ref.digest))
    return {
        "created": datetime.fromtimestamp(created, UTC) if isinstance(created, int) else None,
        "size_bytes": size if isinstance(size, int) else None,
        "digests": digests,
    }


def build_rows(
    images: list[dict[str, Any]],
    containers: list[ContainerInfo],
    configured: dict[str, str] | None = None,
) -> list[LocalImage]:
    """Rows from the raw image list and the containers. `configured` maps a container ID
    to the reference it was created from, for containers whose `Image` the API reports as
    an image ID (Docker does that once the tag has moved to a newer image)."""
    configured = configured or {}
    by_id = {str(i.get("Id", "")): i for i in images}
    rows: dict[str, LocalImage] = {}
    for img in images:
        image_id = str(img.get("Id", ""))
        for tag in img.get("RepoTags") or []:
            ref = parse_reference(str(tag))
            if ref is None:
                continue
            rows.setdefault(ref.key, LocalImage(str(tag), ref, image_id, **_image_fields(img)))
    for c in containers:
        text = configured.get(c.id, c.image)
        ref = parse_reference(text)
        key = ref.key if ref is not None else f"id:{c.image_id or text}"
        row = rows.get(key)
        if row is None:
            # The tag is gone locally (or the container runs a bare image ID): describe the
            # image the container actually runs.
            image_id = c.image_id or text
            label = text if ref is not None else _short_id(image_id)
            row = rows[key] = LocalImage(label, ref, image_id, **_image_fields(by_id.get(image_id)))
        row.containers.append(c.name)
        if c.image_id and row.image_id and c.image_id != row.image_id:
            row.recreate.append(c.name)
    return sorted(rows.values(), key=lambda r: r.reference)


# -- the API shape ---------------------------------------------------------------------


class ImageRow(BaseModel):
    reference: str
    repository: str | None  # registry/repository, normalised
    tag: str | None
    image_id: str  # short
    created: datetime | None
    size_bytes: int | None
    containers: list[str]
    recreate: list[str]  # containers still running an older image than this tag
    status: ImageStatus
    detail: str | None
    checked_at: datetime | None


class ImagesReport(BaseModel):
    enabled: bool
    available: bool  # a container socket answered
    registry_check: bool
    error: str | None
    refreshed_at: datetime | None
    counts: dict[str, int]
    recreate_count: int
    images: list[ImageRow]


Check = tuple[datetime, str | None, str | None]  # checked_at, digest, error


def status_of(
    row: LocalImage, registry_check: bool, check: Check | None
) -> tuple[ImageStatus, str | None]:
    if row.ref is None:
        return "local", "untagged image"
    if row.ref.digest:
        return "pinned", "referenced by digest, never changes"
    if row.ref.registry == "localhost":  # Podman names images built here localhost/...
        return "local", "built or loaded here"
    if row.ref.local:
        return "local", "from a registry on this host"
    own = row.own_digests
    if not own:
        return "local", "built or loaded here: no registry digest to compare"
    if not registry_check:
        return "unchecked", None
    if check is None:
        return "unchecked", "not checked yet"
    _, digest, error = check
    if error or not digest:
        return "unknown", error or "no digest"
    if digest in own:
        return "up_to_date", None
    return "update_available", "the registry has a newer image for this tag"


class Images:
    """Keeps the local image list fresh and, opt-in, the registry checks."""

    def __init__(
        self,
        cfg: ImagesConfig,
        client: ContainerClient,
        http: httpx.AsyncClient,
        store: Store,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.client = client
        self.http = http
        self.store = store
        self.on_change = on_change
        self.rows: list[LocalImage] = []
        self.error: str | None = None
        self.refreshed_at: datetime | None = None
        self.checks: dict[str, Check] = store.image_checks()

    def ignored(self, row: LocalImage) -> bool:
        names = [row.reference] + ([row.ref.key, row.ref.name] if row.ref else [])
        return any(fnmatch(n, pat) for pat in self.cfg.ignore for n in names)

    async def refresh(self) -> None:
        try:
            raw = await self.client.images()
            containers = await self.client.ps()
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            hint = "; a socket proxy needs IMAGES=1" if code == 403 else ""
            self.error = f"the container API refused the image list (HTTP {code}){hint}"
            return
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"container API unreachable ({type(exc).__name__})"
            return
        configured: dict[str, str] = {}
        for c in containers:
            if parse_reference(c.image) is None and valid_name(c.id):
                try:
                    info = await self.client.inspect(c.id)
                except (httpx.HTTPError, ValueError):
                    continue
                image = (info.get("Config") or {}).get("Image")
                if isinstance(image, str):
                    configured[c.id] = image
        self.rows = build_rows(raw, containers, configured)
        self.error = None
        self.refreshed_at = utcnow()

    def due(self, now: datetime) -> list[Ref]:
        """Tags to ask the registry about now; images in use first."""
        out: dict[str, tuple[bool, Ref]] = {}
        for row in self.rows:
            ref = row.ref
            if ref is None or ref.digest or ref.local or not row.own_digests:
                continue
            if self.ignored(row):
                continue
            check = self.checks.get(ref.key)
            if check is not None:
                at, _, error = check
                wait = min(self.cfg.check_interval_s, ERROR_RETRY_S) if error else None
                if now - at < timedelta(seconds=wait or self.cfg.check_interval_s):
                    continue
            used = bool(row.containers) or out.get(ref.key, (False, ref))[0]
            out[ref.key] = (used, ref)
        return [ref for _, ref in sorted(out.values(), key=lambda u: (not u[0], u[1].key))]

    async def check_due(
        self, now: datetime, limit: int = MAX_CHECKS_PER_PASS, pause_s: float = CHECK_PAUSE_S
    ) -> int:
        refs = self.due(now)[:limit]
        for i, ref in enumerate(refs):
            if i:
                await asyncio.sleep(pause_s)
            digest: str | None = None
            error: str | None = None
            try:
                digest = await remote_digest(self.http, ref)
            except RegistryError as exc:
                error = str(exc)
                log.info("images: %s: %s", ref.key, error)
            when = utcnow()
            self.store.save_image_check(ref.key, when, digest, error)
            self.checks[ref.key] = (when, digest, error)
        return len(refs)

    async def run_forever(self) -> None:
        while True:
            try:
                await self.refresh()
                if self.cfg.registry_check and self.error is None:
                    await self.check_due(utcnow())
                self.store.prune_image_checks(utcnow() - CHECK_KEEP)
                if self.on_change is not None:
                    self.on_change()
            except Exception:
                log.exception("images: refresh failed")
            await asyncio.sleep(self.cfg.interval_s)

    def report(self) -> ImagesReport:
        counts = dict.fromkeys(STATUSES, 0)
        rows: list[ImageRow] = []
        recreate = 0
        for row in self.rows:
            if self.ignored(row):
                continue
            check = self.checks.get(row.ref.key) if row.ref else None
            status, detail = status_of(row, self.cfg.registry_check, check)
            counts[status] += 1
            recreate += len(row.recreate)
            rows.append(
                ImageRow(
                    reference=row.reference,
                    repository=row.ref.name if row.ref else None,
                    tag=row.ref.tag if row.ref else None,
                    image_id=_short_id(row.image_id),
                    created=row.created,
                    size_bytes=row.size_bytes,
                    containers=row.containers,
                    recreate=row.recreate,
                    status=status,
                    detail=detail,
                    checked_at=check[0]
                    if check and status in ("up_to_date", "update_available", "unknown")
                    else None,
                )
            )
        return ImagesReport(
            enabled=True,
            available=self.client.available,
            registry_check=self.cfg.registry_check,
            error=self.error,
            refreshed_at=self.refreshed_at,
            counts=counts,
            recreate_count=recreate,
            images=rows,
        )


def disabled_report() -> ImagesReport:
    return ImagesReport(
        enabled=False,
        available=False,
        registry_check=False,
        error=None,
        refreshed_at=None,
        counts=dict.fromkeys(STATUSES, 0),
        recreate_count=0,
        images=[],
    )
