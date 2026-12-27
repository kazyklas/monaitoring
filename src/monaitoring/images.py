"""The Images page: container images on this host, and whether their tags have moved on.

Two answers per image tag, from two places:

- Local, from the container API (GET only): which containers use the image, and which still
  run an older image than the tag now points to (pulled, never recreated).
- Remote and opt-in (`images.registry_check`): a HEAD request for the tag's manifest on its
  registry, compared with the image's local repo digests. Nothing is ever pulled.

Also opt-in with the registry check: for a version tag (`postgres:16.4`, `v1.65.1-noble`),
the repository's tag list says whether a newer version exists, in the same major or a new
one. A version tag never moves, so the digest check alone calls it up to date forever. A
tag whose version cannot be read is reported as such, so that it never looks up to date.
A new major is not shown when its image was built more than half a year before the one in
use: some projects changed their way of counting, and an image of 2021 has a higher number
than today's.

The remote digest may be a multi-arch index or a single-platform manifest, depending on
the registry; Docker and Podman both keep the index digest of an image pulled by tag
(Podman keeps the platform one too), so a match against *any* local repo digest of that
repository counts as up to date. Comparing with one specific digest would mark every
multi-arch image "update available".
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from functools import partial
from typing import Any, Literal
from urllib.parse import urljoin

import httpx
from pydantic import BaseModel

from . import enginedisk
from .config import ImagesConfig
from .containers import (
    LOOK_AGAIN_S,
    ContainerClient,
    ContainerInfo,
    Engines,
    Listing,
    valid_name,
)
from .fetch import DeadlineExceeded, ResponseTooLarge, fetch
from .models import utcnow
from .store import Store
from .trust import refusal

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
MAX_REPLY_BYTES = 16 * 1024 * 1024  # any registry reply; a tag list page is far smaller
MAX_CHECKS_PER_PASS = 20  # spreads a host with many images over several passes
CHECK_PAUSE_S = 1.0
ERROR_RETRY_S = 3600  # a failed check is retried sooner than a good one is repeated
CHECK_KEEP = timedelta(days=30)
# When the image of a newer major was built (`image_created`). Every GET of a manifest counts
# as a pull on Docker Hub (100 in 6 hours per address), and the owner needs those.
MAJORS_TRIED = 3
DATE_KEEP = timedelta(days=30)  # then the tag is asked about again: it may be rebuilt
DATE_GETS = 20  # manifest GETs in DATE_WINDOW, for all images together
DATE_WINDOW = timedelta(hours=6)
DATE_GETS_KEY = "image_date_gets"  # in `meta`: when they were made, so a restart knows
OLDEST_DATE = 2013  # an image "of 1970" is a reproducible build, not an old one
# A newer major may be the older image: a project builds all its majors in one go, in any
# order (postgres:19 was built 46 s before postgres:16), or repairs an old one while the new
# one stands still (keycloak 25.0.6 was 152 days older than 24.0.5). The wrong ones are years
# older.
MUCH_OLDER = timedelta(days=180)
# Both are kept in `tags_error`. The first while the limit of requests holds a date back:
# the page must not say "newest". The second stands next to the major that is shown.
DATE_WAITS = "the build date of a newer major is not known yet, so that major is not shown"
DATE_FAILED = "the registry did not say when the newer major was built, so it may be an old image"
_REDIRECTS = (301, 302, 303, 307, 308)
# A name with a dot that ends in a word: no IPv4 address in any spelling, no IPv6 address.
_HOST_NAME_RE = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]*\.?")
NO_SOCKET = "no usable container socket (detectors.containers.sockets)"
TAGS_PAGE_SIZE = 1000
MAX_TAG_PAGES = 60  # 60,000 tags; a longer list is read that far and said to be cut off
# Kept in `tags_error`, where "" says that the list was read to its end.
TAGS_CUT_OFF = (
    "the tag list is too long to read to its end; look on the registry's page for newer versions"
)
LASTING = (TAGS_CUT_OFF, DATE_FAILED)  # not a reason to ask again in an hour

_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPO_RE = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT})*$")
_REGISTRY_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253})(?::\d{1,5})?$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_DIGEST_RE = re.compile(r"^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[0-9a-f]{32,}$")
_IMAGE_ID_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{12,64}$")
_AUTH_PARAM_RE = re.compile(r'(\w+)="([^"]*)"')
_NEXT_LINK_RE = re.compile(r'<([^>]+)>\s*;\s*rel="?next"?')
# Up to two words in front of the number, each with a separator (`release-`, `arm64v8-`,
# `RELEASE.`, linuxserver.io's `amd64-version-`). A word with digits needs `-` or `_` after
# it: in `php8.2` the dot is part of a number. `v2-` is version 2, not a word.
_WORD = r"(?:[A-Za-z]+(?=[-_.])|(?!v\d)[A-Za-z][A-Za-z0-9]*(?=[-_]))[-_.]"
_PREFIX = rf"(?P<words>(?:{_WORD}){{0,2}})"
_VERSION_RE = re.compile(
    rf"(?P<prefix>{_PREFIX}v?)(?P<numbers>\d{{1,9}}(?:\.\d{{1,9}}){{0,3}})"
    # Never a number that goes on: in `10.9.11ubu2404` the 11 belongs to the version.
    r"(?P<suffix>(?:(?!\.\d)[A-Za-z_+.-][A-Za-z0-9._+-]*)?)"
)
# 2025-01-20, 20250120, and MinIO's 2025-01-20T14-49-07Z. `20250120.1` is a version.
_DATE_RE = re.compile(
    rf"(?P<prefix>{_PREFIX}v?)"
    r"(?P<year>20\d\d)(?P<dash>-?)(?P<month>\d\d)(?P=dash)(?P<day>\d\d)"
    r"(?:T(?P<hour>\d\d)-(?P<minute>\d\d)-(?P<second>\d\d)Z)?"
    r"(?P<suffix>(?:(?!\.\d)[-_+.][A-Za-z0-9._+-]*)?)"
)
_NOT_VERSION_WORDS = frozenset({"sha", "commit", "git", "pr", "mr", "pull", "branch"})
# The numbers of a suffix that may differ from release to release. Not the 16 of `-pg16`:
# a PostgreSQL does not open the data of another major version, so that is no update.
_FREE_NUMBER_RE = re.compile(r"(?<!\d)(?<![-_.+]pg)\d+")
# A whole part of the suffix, between two separators, with at least one digit.
_COMMIT_RE = re.compile(r"(?<=[-_.+])g?(?=[a-f]*\d)[0-9a-f]{7,40}(?![^-_.+])")
_BETA_RE = re.compile(r"[ab]\d+(?![A-Za-z0-9])")
_PRERELEASE_RE = re.compile(
    r"(?:^|[-_.+])(?:rc|alpha|beta|dev|pre|preview|snapshot|nightly|canary|test|edge|next|"
    r"unstable|experimental)\d*(?:$|[-_.+])",
    re.IGNORECASE,
)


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
    def tag_key(self) -> str | None:
        """name:tag, also for `name:tag@digest`: what the registry checks are keyed by."""
        return f"{self.name}:{self.tag}" if self.tag else None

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
        resp = await fetch(
            http, "GET", realm, params=query, deadline_s=timeout_s, max_bytes=MAX_MANIFEST_BYTES
        )
        data = resp.json() if resp.status_code == 200 else {}
    except (httpx.HTTPError, ValueError):
        return None
    token = data.get("token") or data.get("access_token") if isinstance(data, dict) else None
    return token if isinstance(token, str) and token else None


class _Registry:
    """Requests about one repository. The anonymous token is fetched on the first 401 and
    reused, so a digest check and a paged tag list cost one token request.

    One redirect is followed (registry.k8s.io answers everything with one, others send blobs
    to a storage host). The token does not go to another host."""

    def __init__(self, http: httpx.AsyncClient, ref: Ref, timeout_s: float) -> None:
        self.http = http
        self.ref = ref
        self.host = httpx.URL(f"https://{ref.api_host}").netloc
        self.timeout_s = timeout_s
        self.token: str | None = None
        self.tried_token = False

    async def request(
        self, method: str, url: str, headers: dict[str, str], max_bytes: int = MAX_REPLY_BYTES
    ) -> httpx.Response:
        resp = await self._send(method, url, headers, max_bytes)
        if resp.status_code == 401 and not self.tried_token:
            self.tried_token = True
            self.token = await _anonymous_token(
                self.http, resp.headers.get("www-authenticate", ""), self.ref, self.timeout_s
            )
            if self.token:
                resp = await self._send(method, url, headers, max_bytes)
        if resp.status_code in _REDIRECTS:
            target = _redirect_target(url, resp.headers.get("location", ""))
            resp = await self._send(method, target, headers, max_bytes)
        return resp

    async def _send(
        self, method: str, url: str, headers: dict[str, str], max_bytes: int
    ) -> httpx.Response:
        h = dict(headers)
        if self.token and httpx.URL(url).netloc == self.host:
            h["Authorization"] = f"Bearer {self.token}"
        return await fetch(
            self.http,
            method,
            url,
            headers=h,
            deadline_s=self.timeout_s,
            max_bytes=max_bytes,
        )


async def remote_digest(
    http: httpx.AsyncClient,
    ref: Ref,
    timeout_s: float = REGISTRY_TIMEOUT_S,
    session: _Registry | None = None,
) -> str:
    """The digest the registry has for `ref`'s tag now. HEAD only, unless the registry
    leaves out Docker-Content-Digest; then one GET of the (small) manifest is hashed."""
    assert ref.tag is not None
    reg = session or _Registry(http, ref, timeout_s)
    url = f"https://{ref.api_host}/v2/{ref.repository}/manifests/{ref.tag}"
    headers = {"Accept": MANIFEST_TYPES}
    try:
        resp = await reg.request("HEAD", url, headers)
        _raise_for(resp, "the tag is not on the registry (any more)")
        digest = str(resp.headers.get("docker-content-digest", "")).strip()
        if not digest:
            resp = await reg.request("GET", url, headers)
            _raise_for(resp, "the tag is not on the registry (any more)")
            if len(resp.content) > MAX_MANIFEST_BYTES:
                raise RegistryError("the registry sent an oversized manifest")
            digest = "sha256:" + hashlib.sha256(resp.content).hexdigest()
    except (DeadlineExceeded, ResponseTooLarge) as exc:
        raise RegistryError(f"registry request failed: {exc}") from None
    except httpx.HTTPError as exc:
        raise RegistryError(
            f"registry unreachable ({refusal(exc) or type(exc).__name__})"
        ) from None
    if not _DIGEST_RE.fullmatch(digest):
        raise RegistryError("the registry sent an invalid digest")
    return digest


async def list_tags(
    http: httpx.AsyncClient,
    ref: Ref,
    timeout_s: float = REGISTRY_TIMEOUT_S,
    session: _Registry | None = None,
) -> tuple[list[str], bool]:
    """The tags of `ref`'s repository, following the registry's `Link: rel="next"` pages
    (only on the host that answered), and whether the list was cut off before its end."""
    reg = session or _Registry(http, ref, timeout_s)
    url = f"https://{ref.api_host}/v2/{ref.repository}/tags/list?n={TAGS_PAGE_SIZE}"
    tags: list[str] = []
    cut_off = False
    try:
        for _ in range(MAX_TAG_PAGES):
            resp = await reg.request("GET", url, {"Accept": "application/json"})
            _raise_for(resp, "the repository is not on the registry")
            data = resp.json()
            page = data.get("tags") if isinstance(data, dict) else None
            tags += [t for t in page or [] if isinstance(t, str)]
            link = resp.headers.get("link", "")
            next_url = _next_page(link, resp.url)
            # There is a next page that is not read: not followed, or one too many.
            cut_off = _NEXT_LINK_RE.search(link) is not None
            if next_url is None:
                break
            url = next_url
    except (DeadlineExceeded, ResponseTooLarge) as exc:
        raise RegistryError(f"registry request failed: {exc}") from None
    except httpx.HTTPError as exc:
        raise RegistryError(
            f"registry unreachable ({refusal(exc) or type(exc).__name__})"
        ) from None
    except ValueError:
        raise RegistryError("the registry sent an invalid tag list") from None
    return tags, cut_off


async def image_created(
    http: httpx.AsyncClient,
    ref: Ref,
    timeout_s: float = REGISTRY_TIMEOUT_S,
    session: _Registry | None = None,
    on_manifest: Callable[[], None] | None = None,
) -> datetime | None:
    """When the image behind `ref`'s tag was built, None when it does not say or says a date
    that means nothing. Reads the manifest (for an index also the one of one platform) and
    the image config; nothing is pulled. `on_manifest` is told of every manifest GET."""
    assert ref.tag is not None
    reg = session or _Registry(http, ref, timeout_s)
    base = f"https://{ref.api_host}/v2/{ref.repository}"

    async def manifest(name: str) -> dict[str, Any]:
        if on_manifest is not None:
            on_manifest()
        url = f"{base}/manifests/{name}"
        resp = await reg.request("GET", url, {"Accept": MANIFEST_TYPES}, MAX_MANIFEST_BYTES)
        _raise_for(resp, "the tag is not on the registry (any more)")
        return _json_object(resp)

    try:
        data = await manifest(ref.tag)
        if isinstance(entries := data.get("manifests"), list):
            digest = _one_platform(entries)
            if digest is None:
                return None
            data = await manifest(digest)
        config = data.get("config")
        digest = str(config.get("digest", "")) if isinstance(config, dict) else ""
        if not _DIGEST_RE.fullmatch(digest):
            return None  # an old kind of manifest without a config
        url = f"{base}/blobs/{digest}"
        resp = await reg.request("GET", url, {}, MAX_MANIFEST_BYTES)
        _raise_for(resp, "the image config is not on the registry")
        return _build_date(_json_object(resp).get("created"))
    except (DeadlineExceeded, ResponseTooLarge) as exc:
        raise RegistryError(f"registry request failed: {exc}") from None
    except httpx.HTTPError as exc:  # its text may hold the signed address: the type only
        raise RegistryError(
            f"registry unreachable ({refusal(exc) or type(exc).__name__})"
        ) from None


def _json_object(resp: httpx.Response) -> dict[str, Any]:
    try:
        data = resp.json()
    except (ValueError, RecursionError):  # RecursionError: thousands of nested brackets
        data = None
    if not isinstance(data, dict):
        raise RegistryError("the registry sent no readable answer")
    return data


def _one_platform(entries: list[Any]) -> str | None:
    """The digest of the first platform in an index. `unknown` ones are attestations."""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        platform = entry.get("platform")
        if isinstance(platform, dict) and "unknown" in (
            platform.get("os"),
            platform.get("architecture"),
        ):
            continue
        digest = str(entry.get("digest", ""))
        if _DIGEST_RE.fullmatch(digest):
            return digest
    return None


def _redirect_target(url: str, location: str) -> str:
    """Where a registry sends us: `https` and a host name only, so it cannot point us at an
    address of this network. The text of the error holds no address."""
    try:
        target = httpx.URL(urljoin(url, location))
    except (ValueError, httpx.InvalidURL):
        target = None
    if target is None or target.scheme != "https" or not _HOST_NAME_RE.fullmatch(target.host):
        raise RegistryError("the registry redirects to an address that is not followed")
    return str(target)


def _build_date(text: object) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        built = datetime.fromisoformat(text)  # more than six digits of a second are cut
    except ValueError:
        return None
    if built.year < OLDEST_DATE:  # before any time zone arithmetic: year 1 would overflow
        return None
    return built if built.tzinfo else built.replace(tzinfo=UTC)


TagList = tuple[list[str], bool] | RegistryError  # (names, cut off) or why there are none


def _next_page(link: str, current: httpx.URL) -> str | None:
    match = _NEXT_LINK_RE.search(link)
    if not match:
        return None
    try:
        url = httpx.URL(urljoin(str(current), match.group(1)))
    except (ValueError, httpx.InvalidURL):
        return None
    # The token goes with the request: never follow a page link to another host or to http.
    return str(url) if (url.scheme, url.netloc) == ("https", current.netloc) else None


def _raise_for(resp: httpx.Response, missing: str) -> None:
    code = resp.status_code
    if code in (401, 403):
        raise RegistryError("the registry needs credentials (private image?)")
    if code == 404:
        raise RegistryError(missing)
    if code == 429:
        raise RegistryError("rate-limited by the registry")
    if code >= 300:
        raise RegistryError(f"the registry answered HTTP {code}")


# -- versions --------------------------------------------------------------------------


@dataclass(frozen=True)
class Version:
    """A version tag split up: `v1.65.1-noble` is prefix `v`, numbers (1, 65, 1), variant
    `-noble`. Only tags of the same kind (prefix, precision, variant, form of date) are
    compared, so `16-alpine` is never "updated" to `16.6-bookworm`, nor `3.12-slim` to
    `3.13.1-slim`."""

    prefix: str  # what stands before the number: `v`, `release-`, `version-v`
    numbers: tuple[int, ...]
    variant: str  # the suffix with digits and commits masked: -alpine3.20, -alpine3.21 match
    suffix_numbers: tuple[int, ...]  # those digits, so the newest of equal versions wins
    date: str = ""  # the form of a date (then `numbers` is that one date), or ""

    @property
    def style(self) -> tuple[str, str, str]:
        return (self.prefix, self.variant, self.date)

    @property
    def kind(self) -> tuple[int, tuple[str, str, str]]:
        return (len(self.numbers), self.style)

    @property
    def rank(self) -> tuple[tuple[int, ...], tuple[int, ...]]:
        return (self.numbers, self.suffix_numbers)


def _suffix(suffix: str) -> tuple[str, tuple[int, ...]]:
    """(the suffix as a pattern, its numbers). A commit is different in every release, so
    it becomes one mark (`@`, which no tag holds). One of digits only may be a date: it
    still counts, but after the other numbers."""
    last: list[int] = []

    def mark(match: re.Match[str]) -> str:
        if match[0].isdigit():
            last.append(int(match[0]))
        return "@"

    masked = _COMMIT_RE.sub(mark, suffix)
    numbers = [int(n) for n in re.findall(r"\d+", masked)]
    return _FREE_NUMBER_RE.sub("#", masked.lower()), (*numbers, *last)


def _date(match: re.Match[str]) -> tuple[int, str] | None:
    """(the date as one number, its form), None when there is no such day or time."""
    clock = match["hour"] is not None
    parts = [match[n] for n in ("year", "month", "day")]
    if clock:
        parts += [match[n] for n in ("hour", "minute", "second")]
    try:
        datetime(*(int(p) for p in parts))  # type: ignore[arg-type]
    except ValueError:
        return None
    return int("".join(parts)), ("-" if match["dash"] else "8") + ("T" if clock else "")


def parse_version(tag: str) -> Version | None:
    """None for tags that are no version (`latest`, `stable`, a commit hash) and for
    pre-releases (`rc1`, `beta`, `dev`, ...)."""
    if not _TAG_RE.fullmatch(tag):  # also bounds the work for a name from a registry
        return None
    date = None
    match = _DATE_RE.fullmatch(tag)
    if match is not None:
        date = _date(match)
    if date is None:
        match = _VERSION_RE.fullmatch(tag)
    if match is None:
        return None
    words, suffix = match["words"], match["suffix"]
    # The words count like the suffix: `nightly-4.0.1` is a pre-release.
    pre_release = _PRERELEASE_RE.search(suffix) or _PRERELEASE_RE.search(words)
    if pre_release or _NOT_VERSION_WORDS.intersection(re.split(r"[-_.]", words.lower())):
        return None
    variant, suffix_numbers = _suffix(suffix)
    if date is not None:
        return Version(match["prefix"], (date[0],), variant, suffix_numbers, date[1])
    numbers = tuple(int(n) for n in match["numbers"].split("."))
    # Letters right behind the number: `10.9.11ubu2404`, but not the commit `3f2a9c1` and
    # not the pre-release `2026.12.0b5`.
    if suffix[:1].isalpha() and (len(numbers) == 1 or _BETA_RE.match(suffix)):
        return None
    # `2025-04` or `2025-13-45`: a year and something that is no day. As a version it
    # would be 2025 for ever, and look like the newest one.
    if len(numbers) == 1 and 2000 <= numbers[0] <= 2099 and re.match(r"-\d", suffix):
        return None
    return Version(match["prefix"], numbers, variant, suffix_numbers)


def newer_versions(tag: str, tags: Iterable[str]) -> tuple[str | None, tuple[str, ...]]:
    """(the newest version in the same major, None when there is none; the newest of each
    of the three highest newer majors, highest first). `tag` itself must be a version. A
    later date is never a new major."""
    current = parse_version(tag)
    if current is None:
        return None, ()
    same: tuple[Version, str] | None = None
    majors: dict[int, tuple[Version, str]] = {}  # by the number of the major
    # Higher majors with fewer parts, by (number of parts, major): Jellyfin went from
    # 10.11.11 to 12.0. They count when the list has a name of that length for the version in
    # use too (10.11), else they are another numbering.
    shorter: dict[tuple[int, int], tuple[Version, str]] = {}
    related: set[int] = set()
    width = len(str(current.numbers[0]))
    for candidate_tag in tags:
        cand = parse_version(candidate_tag)
        # A date written as a plain number that is no date (20241301) is no new major of
        # `16` either: it is another numbering.
        if cand is None or len(str(cand.numbers[0])) > width + 1:
            continue
        parts = len(cand.numbers)
        if cand.kind != current.kind:
            if parts < len(current.numbers) and cand.style == current.style:
                if cand.numbers == current.numbers[:parts]:
                    related.add(parts)
                elif cand.numbers[0] > current.numbers[0]:
                    key = (parts, cand.numbers[0])
                    shorter[key] = _later(shorter.get(key), cand, candidate_tag)
        elif cand.numbers <= current.numbers:
            continue
        elif current.date or cand.numbers[0] == current.numbers[0]:
            same = _later(same, cand, candidate_tag)
        else:
            number = cand.numbers[0]
            majors[number] = _later(majors.get(number), cand, candidate_tag)
    # For one major, the name with all its parts wins, then the longest of the shorter ones.
    for parts, number in sorted(shorter, reverse=True):
        if parts in related:
            majors.setdefault(number, shorter[parts, number])
    highest = sorted(majors, reverse=True)[:MAJORS_TRIED]
    return (same[1] if same else None), tuple(majors[n][1] for n in highest)


def _later(best: tuple[Version, str] | None, cand: Version, name: str) -> tuple[Version, str]:
    if best is None or cand.rank > best[0].rank:
        return cand, name
    return best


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
    engine: str = ""  # set when there is more than one engine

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
    engine: str = ""  # "Docker" or "Podman", when there is more than one engine
    recreate: list[str]  # containers still running an older image than this tag
    status: ImageStatus
    detail: str | None
    checked_at: datetime | None
    newer: str | None  # the newest version tag in the same major (version tags only)
    newer_major: str | None  # the newest in a higher major (with images.majors)
    # Whether the tag names a version; None when that was not asked, or for a version tag
    # whose tag list was never asked for.
    versioned: bool | None
    # Why the tag list was not read, or not to its end, or a new major's date is not known.
    versions_error: str | None


DISK_AGAIN = timedelta(hours=1)  # how old the answer may be when somebody looks
SMALL = 1024**3  # less than this is not worth a command
ADD_UP_AGAIN = timedelta(hours=6)  # volumes and containers: the engine reads all their files
LOGS_S = 15.0
BIGGEST_VOLUMES = 3
MOST_WRITERS = 10
MOST_LOGS = 5


class UnusedVolume(BaseModel):
    name: str
    size_bytes: int
    project: str  # of Compose, "" for none


class Writer(BaseModel):
    name: str
    size_bytes: int  # written inside it, and lost at its next update
    running: bool


class DiskUse(BaseModel):
    """What one engine's images take, and how to free what no container uses. A number is
    None when the engine does not say it, or when it is too small to matter."""

    engine: str  # "Docker" or "Podman"
    own_user: bool = False  # a normal user's engine: its commands need no sudo
    counting: bool = False
    refused: bool = False  # a socket proxy does not allow the question
    images_bytes: int | None = None
    unused_bytes: int | None = None
    build_cache_bytes: int | None = None
    prune_images: str | None = None
    prune_cache: str | None = None
    command: str = ""  # "sudo docker", "podman": how to ask this engine
    adding: bool = False  # volumes and containers are being added up
    too_slow: bool = False  # the engine took too long over that
    volumes_bytes: int | None = None  # of the volumes that no container has
    volumes_count: int = 0
    volumes: list[UnusedVolume] = []  # the biggest
    written: list[Writer] = []
    logs: list[str] = []  # containers whose log has no limit
    logs_more: int = 0


def _command(engine: str, own_user: bool) -> str:
    return engine.lower() if own_user else f"sudo {engine.lower()}"


@dataclass(frozen=True)
class _AddedUp:
    """The answer to the second question, as far as it has come."""

    volumes: tuple[tuple[str, int, str], ...] = ()
    written: tuple[tuple[str, int, bool], ...] = ()
    logs: tuple[str, ...] = ()
    too_slow: bool = False
    done: bool = False  # the engine was asked about containers and volumes

    def into(self, out: DiskUse) -> DiskUse:
        total = sum(size for _name, size, _project in self.volumes)
        big = self.volumes[:BIGGEST_VOLUMES] if total >= SMALL else ()
        return out.model_copy(
            update={
                "too_slow": self.too_slow,
                "volumes_bytes": total if big else None,
                "volumes_count": len(self.volumes) if big else 0,
                "volumes": [UnusedVolume(name=n, size_bytes=s, project=p) for n, s, p in big],
                "written": [
                    Writer(name=n, size_bytes=s, running=r)
                    for n, s, r in self.written[:MOST_WRITERS]
                    if s >= SMALL
                ],
                "logs": list(self.logs[:MOST_LOGS]),
                "logs_more": max(0, len(self.logs) - MOST_LOGS),
            }
        )


def _count(value: object) -> int | None:
    """A size or a count of the API, where -1 says "not calculated"."""
    return value if isinstance(value, int) and value >= 0 else None


def _unused(images: list[Any]) -> int | None:
    """What `image prune -a` frees: each unused image without what it shares with others
    (Docker's own formula). Layers that only unused images share are not in it, so it is
    never too high. `podman system df` also counts layers that a used image needs, so its
    number is higher."""
    # Podman has a row for every tag of an image.
    rows: dict[object, list[dict[str, Any]]] = {}
    for n, row in enumerate(images):
        if isinstance(row, dict):
            rows.setdefault(row.get("Id") or n, []).append(row)
    unused = 0
    for same in rows.values():
        used = [_count(r.get("Containers")) for r in same]
        if any(used):
            continue
        size, shared = _count(same[0].get("Size")), _count(same[0].get("SharedSize"))
        if None in used or size is None or shared is None:
            return None
        unused += max(size - shared, 0)
    return unused


def unused_images(data: dict[str, Any]) -> tuple[int | None, int | None]:
    """(all, unused) bytes of the images of one `/system/df` answer. Docker says both since
    API 1.52. Podman has the same form for a request without a version, but no sum of the
    unused; before 1.52 there are only the lists."""
    summed = data.get("ImageUsage")
    if isinstance(summed, dict):
        total = _count(summed.get("TotalSize", 0))
        if "Reclaimable" not in summed and isinstance(items := summed.get("Items"), list):
            return total, _unused(items)
        return total, _count(summed.get("Reclaimable", 0))  # Docker leaves a 0 out
    images = data.get("Images")
    if not isinstance(images, list):
        return None, None
    return _count(data.get("LayersSize")), _unused(images)


def build_cache(data: dict[str, Any]) -> int | None:
    """The bytes of the build cache that no build is using."""
    summed = data.get("BuildCacheUsage")
    if isinstance(summed, dict) and "Reclaimable" in summed:
        return _count(summed["Reclaimable"])
    rows = data.get("BuildCache")
    if not isinstance(rows, list):
        return 0 if isinstance(summed, dict) else None
    free = [r for r in rows if isinstance(r, dict) and not r.get("InUse") and not r.get("Shared")]
    return sum(_count(r.get("Size")) or 0 for r in free)


def disk_use(engine: str, own_user: bool, data: dict[str, Any]) -> DiskUse:
    command = _command(engine, own_user)
    out = DiskUse(engine=engine, own_user=own_user, command=command)
    total, unused = unused_images(data)
    if total is not None and unused is not None and unused >= SMALL:
        out.images_bytes, out.unused_bytes = total, unused
        out.prune_images = f"{command} image prune -a"
    cache = build_cache(data)
    if cache is not None and cache >= SMALL:
        # Without `-a` only a part of what was counted goes.
        out.build_cache_bytes = cache
        out.prune_cache = f"{command} builder prune -a"
    return out


class ImagesReport(BaseModel):
    enabled: bool
    available: bool  # a container socket answered
    registry_check: bool
    error: str | None
    refreshed_at: datetime | None
    counts: dict[str, int]
    recreate_count: int
    newer_count: int  # images with a newer version in the same major
    newer_major_count: int  # images with a newer major (0 without images.majors)
    majors: bool
    images: list[ImageRow]
    disk: list[DiskUse] = []  # one for each engine that has something to say


@dataclass(frozen=True)
class Check:
    at: datetime
    digest: str | None
    error: str | None
    newer: str | None = None
    newer_major: str | None = None
    tags_error: str | None = None  # None: never asked; "": all is known

    @property
    def failed(self) -> bool:
        """Worth another try soon. A list that is too long stays too long, and a registry that
        does not answer about a date must not use up the requests for the others."""
        return bool(self.error or (self.tags_error and self.tags_error not in LASTING))


def status_of(
    row: LocalImage, registry_check: bool, check: Check | None
) -> tuple[ImageStatus, str | None]:
    if row.ref is None:
        return "local", "untagged image"
    if row.ref.digest and not row.ref.tag:
        return "pinned", "referenced by digest only: no tag to compare"
    if row.ref.registry == "localhost":  # Podman names images built here localhost/...
        return "local", "built or loaded here"
    if row.ref.local:
        return "local", "from a registry on this host"
    pinned = row.ref.digest
    own = {pinned} if pinned else row.own_digests
    if not own:
        return "local", "built or loaded here: no registry digest to compare"
    if not registry_check:
        return ("pinned", "referenced by tag and digest") if pinned else ("unchecked", None)
    if check is None:
        return ("pinned", "not checked yet") if pinned else ("unchecked", "not checked yet")
    if check.error or not check.digest:
        return "unknown", check.error or "no digest"
    if check.digest in own:
        return (
            ("pinned", "the tag still points to the pinned digest")
            if pinned
            else (
                "up_to_date",
                None,
            )
        )
    if pinned:
        return "update_available", "the tag has moved on from the pinned digest"
    return "update_available", "the registry has a newer image for this tag"


def checkable(row: LocalImage) -> bool:
    """A tag on a registry elsewhere, with a digest to compare with."""
    ref = row.ref
    if ref is None or not ref.tag or ref.local:
        return False
    return bool(ref.digest or row.own_digests)


class Images:
    """Keeps the local image list fresh and, opt-in, the registry checks."""

    def __init__(
        self,
        cfg: ImagesConfig,
        client: Engines,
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
        # By engine (the key of its listing): the engines of the last list, the answers
        # about their disk use, when they came, and the questions under way.
        self.engines: dict[str, ContainerClient] = {}
        self.disk: dict[str, DiskUse] = {}
        self._disk_at: dict[str, datetime] = {}
        self._counting: dict[str, asyncio.Task[None]] = {}
        # The same for volumes, written files and logs, one engine at a time.
        self.added: dict[str, _AddedUp] = {}
        self._added_at: dict[str, datetime] = {}
        self._adding: dict[str, asyncio.Task[None]] = {}
        self._one_at_a_time = asyncio.Lock()
        self.checks: dict[str, Check] = {
            key: Check(*values) for key, values in store.image_checks().items()
        }

    def ignored(self, row: LocalImage) -> bool:
        names = [row.reference] + ([row.ref.key, row.ref.name] if row.ref else [])
        return any(fnmatch(n, pat) for pat in self.cfg.ignore for n in names)

    async def refresh(self) -> None:
        if not self.client.available:
            return  # no engine socket yet; `report` says so
        try:
            listings = await self.client.listings(wait_all=True)
        except (httpx.HTTPError, ValueError) as exc:
            self.error = f"container API unreachable ({type(exc).__name__})"
            return
        self.engines = {x.key: x.client for x in listings if x.containers is not None}
        self.disk = {k: v for k, v in self.disk.items() if k in self.engines}
        self._disk_at = {k: v for k, v in self._disk_at.items() if k in self.engines}
        self.added = {k: v for k, v in self.added.items() if k in self.engines}
        self._added_at = {k: v for k, v in self._added_at.items() if k in self.engines}
        done = await asyncio.gather(*(self._read(x) for x in listings))
        errors = [text for _rows, text in done if text]
        found = [
            (x.kind, rows)
            for x, (rows, _text) in zip(listings, done, strict=True)
            if rows is not None
        ]
        if len(listings) > 1:
            errors = [
                f"{x.kind or x.key}: {text}" if text else ""
                for x, (_rows, text) in zip(listings, done, strict=True)
            ]
        self.error = "; ".join(e for e in errors if e) or None
        if not found:
            return
        for kind, rows in found:
            # Two engines can have the same image: two rows, told apart by the engine.
            for row in rows:
                row.engine = kind if len(listings) > 1 else ""
        self.rows = sorted((r for _kind, rows in found for r in rows), key=lambda r: r.reference)
        self.refreshed_at = utcnow()

    async def _read(self, listing: Listing) -> tuple[list[LocalImage] | None, str]:
        """The rows of one engine, or why there are none."""
        containers, client = listing.containers, listing.client
        if containers is None:
            return None, f"container API unreachable ({type(listing.error).__name__})"
        try:
            raw = await client.images()
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            hint = "; a socket proxy needs IMAGES=1" if code == 403 else ""
            return None, f"the container API refused the image list (HTTP {code}){hint}"
        except (httpx.HTTPError, ValueError) as exc:
            return None, f"container API unreachable ({type(exc).__name__})"
        configured: dict[str, str] = {}
        for c in containers:
            if parse_reference(c.image) is None and valid_name(c.id):
                try:
                    info = await client.inspect(c.id)
                except (httpx.HTTPError, ValueError):
                    continue
                image = (info.get("Config") or {}).get("Image")
                if isinstance(image, str):
                    configured[c.id] = image
        return build_rows(raw, containers, configured), ""

    def count_disk_use(self) -> None:
        """Somebody looks at the page: ask each engine whose answer is old, in the background.
        The wall clock, so that the hours of a sleep count."""
        now = utcnow()
        for key, client in self.engines.items():
            if client.engine not in ("Docker", "Podman"):
                continue
            self._count_images(key, client, now)
            added = self._added_at.get(key)
            if key not in self._adding and (added is None or abs(now - added) >= ADD_UP_AGAIN):
                self._added_at[key] = now
                task = asyncio.create_task(self._add_up(key, client))
                self._adding[key] = task
                task.add_done_callback(partial(self._finished, self._adding, key))

    def _count_images(self, key: str, client: ContainerClient, now: datetime) -> None:
        at = self._disk_at.get(key)
        if key in self._counting or (at is not None and abs(now - at) < DISK_AGAIN):
            return
        self._disk_at[key] = now  # also when a bug of ours ends the question
        task = asyncio.create_task(self._count_one(key, client))
        self._counting[key] = task
        task.add_done_callback(partial(self._finished, self._counting, key))

    async def _add_up(self, key: str, client: ContainerClient) -> None:
        """The second question: log settings first, which is quick, then the sizes."""
        if first := self._counting.get(key):
            await asyncio.wait([first])
        async with self._one_at_a_time:
            before = self.added.get(key, _AddedUp())
            try:
                containers = await client.ps()
            except (httpx.HTTPError, ValueError) as exc:
                self._add_up_soon(key, exc)
                return
            logs = tuple(await enginedisk.unlimited_logs(client, containers, LOGS_S))
            self.added[key] = replace(before, logs=logs)
            answered = self.disk.get(key)
            if answered is not None and answered.refused:
                self.added[key] = _AddedUp(logs=logs, done=True)
                return
            if self.on_change is not None and logs != before.logs:
                self.on_change()
            try:
                data = await client.volume_disk_use()
            except (httpx.HTTPError, ValueError) as exc:
                status = getattr(getattr(exc, "response", None), "status_code", 0)
                # A socket proxy ends a question after the same time with 504.
                slow = isinstance(exc, httpx.TimeoutException) or status == 504
                self.added[key] = _AddedUp(logs=logs, too_slow=slow, done=True)
                if not slow and status != 403:
                    self._add_up_soon(key, exc)
                return
            self.added[key] = _AddedUp(
                volumes=tuple(enginedisk.unused_volumes(data) or ()),
                written=tuple(enginedisk.written(data) or ()),
                logs=logs,
                done=True,
            )

    def _add_up_soon(self, key: str, exc: Exception) -> None:
        """An engine that was stopped or restarted: ask again when the images are asked."""
        log.debug("images: no volumes or containers (%s)", type(exc).__name__)
        self._added_at[key] = utcnow() - ADD_UP_AGAIN + DISK_AGAIN

    async def _count_one(self, key: str, client: ContainerClient) -> None:
        own_user = client.entry.startswith("/run/user/")
        answer: DiskUse | None = None
        try:
            answer = disk_use(client.engine, own_user, await client.image_disk_use())
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 403:
                answer = DiskUse(engine=client.engine, own_user=own_user, refused=True)
            else:
                log.debug("images: no disk use (HTTP %s)", exc.response.status_code)
        except (httpx.HTTPError, ValueError) as exc:
            log.debug("images: no disk use (%s)", type(exc).__name__)
        if answer is None:
            self.disk.pop(key, None)  # no number is better than an old or a wrong one
        else:
            self.disk[key] = answer

    def _finished(
        self, tasks: dict[str, asyncio.Task[None]], key: str, task: asyncio.Task[None]
    ) -> None:
        del tasks[key]
        if task.cancelled():
            return
        if exc := task.exception():
            log.error("images: counting the disk use failed", exc_info=exc)
        if self.on_change is not None:
            self.on_change()

    async def aclose(self) -> None:
        tasks = [*self._counting.values(), *self._adding.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def _disk_report(self) -> list[DiskUse]:
        out = []
        for key in dict.fromkeys([*self.disk, *self._counting, *self.added, *self._adding]):
            client = self.engines.get(key)
            found = self.disk.get(key)
            if found is None:
                if client is None:
                    continue
                own_user = client.entry.startswith("/run/user/")
                found = DiskUse(
                    engine=client.engine,
                    own_user=own_user,
                    command=_command(client.engine, own_user),
                    counting=key in self._counting,
                )
            added = self.added.get(key)
            if added is not None:
                found = added.into(found)
            found.adding = key in self._adding and (added is None or not added.done)
            if any(
                (
                    found.counting,
                    found.refused,
                    found.adding,
                    found.too_slow,
                    found.prune_images,
                    found.prune_cache,
                    found.volumes,
                    found.written,
                    found.logs,
                )
            ):
                out.append(found)
        return out

    def due(self, now: datetime) -> list[Ref]:
        """Tags to ask the registry about now; images in use first."""
        out: dict[str, tuple[bool, Ref]] = {}
        for row in self.rows:
            if not checkable(row) or self.ignored(row):
                continue
            ref = row.ref
            assert ref is not None and ref.tag_key is not None
            key = ref.tag_key
            check = self.checks.get(key)
            # A check stored by an earlier version may not have known this tag as a
            # version: ask now instead of after the interval.
            never_listed = (
                check is not None
                and check.tags_error is None
                and ref.tag is not None
                and parse_version(ref.tag) is not None
            )
            if check is not None and not never_listed:
                wait = self.cfg.check_interval_s
                if check.failed:
                    wait = min(wait, ERROR_RETRY_S)
                if now - check.at < timedelta(seconds=wait):
                    continue
            # Check the tag itself, not the pin: name:tag@digest asks about name:tag.
            plain = Ref(ref.registry, ref.repository, ref.tag, None)
            used = bool(row.containers) or out.get(key, (False, plain))[0]
            out[key] = (used, plain)
        return [ref for _, ref in sorted(out.values(), key=lambda u: (not u[0], u[1].key))]

    async def check_due(
        self, now: datetime, limit: int = MAX_CHECKS_PER_PASS, pause_s: float = CHECK_PAUSE_S
    ) -> int:
        refs = self.due(now)[:limit]
        tag_lists: dict[str, TagList] = {}  # one listing per repository
        for i, ref in enumerate(refs):
            if i:
                await asyncio.sleep(pause_s)
            check = await self._check(ref, tag_lists)
            key = ref.key
            self.store.save_image_check(
                key,
                check.at,
                check.digest,
                check.error,
                newer=check.newer,
                newer_major=check.newer_major,
                tags_error=check.tags_error,
            )
            self.checks[key] = check
        return len(refs)

    async def _check(self, ref: Ref, tag_lists: dict[str, TagList]) -> Check:
        assert ref.tag is not None
        session = _Registry(self.http, ref, REGISTRY_TIMEOUT_S)
        digest: str | None = None
        error: str | None = None
        try:
            digest = await remote_digest(self.http, ref, session=session)
        except RegistryError as exc:
            error = str(exc)
            log.info("images: %s: %s", ref.key, error)
        newer = newer_major = tags_error = None
        if parse_version(ref.tag) is not None:
            tags = tag_lists.get(ref.name)
            if tags is None:
                try:
                    tags = await list_tags(self.http, ref, session=session)
                except RegistryError as exc:
                    tags = exc
                    log.info("images: tags of %s: %s", ref.name, exc)
                tag_lists[ref.name] = tags
            if isinstance(tags, RegistryError):
                tags_error = str(tags)
            else:
                names, cut_off = tags
                tags_error = TAGS_CUT_OFF if cut_off else ""
                # A list of many thousand names takes a while: not on the event loop.
                newer, majors = await asyncio.to_thread(newer_versions, ref.tag, names)
                if majors and self.cfg.majors:  # hidden ones cost no requests
                    newer_major, note = await self._new_major(ref, majors, session)
                    tags_error = note or tags_error
        return Check(utcnow(), digest, error, newer, newer_major, tags_error)

    async def _new_major(
        self, ref: Ref, candidates: tuple[str, ...], session: _Registry
    ) -> tuple[str | None, str]:
        """(the highest candidate that is not much older than the image in use, what the page
        must say about it: DATE_WAITS, DATE_FAILED or nothing)."""
        dates = [
            row.created
            for row in self.rows
            if row.ref and row.ref.tag_key == ref.key and row.created and not self.ignored(row)
        ]
        in_use = min(dates, default=None)  # the same tag twice: the older one
        for tag in candidates:
            if in_use is None or in_use.year < OLDEST_DATE:
                return tag, ""  # nothing to compare with: ask nobody
            built, note = await self._built(Ref(ref.registry, ref.repository, tag, None), session)
            if note == DATE_WAITS:
                return None, note
            if built is None or built >= in_use - MUCH_OLDER:
                return tag, note
        return None, ""

    async def _built(self, ref: Ref, session: _Registry) -> tuple[datetime | None, str]:
        """(the build date, why it is not known). An image without a useful date is (None, "")."""
        now = utcnow()
        stored = self.store.image_date(ref.key)
        known: tuple[datetime | None, str] | None = None
        if stored is not None:
            asked_at, built, failed = stored
            known = built, DATE_FAILED if failed and built is None else ""
            keep = timedelta(seconds=ERROR_RETRY_S) if failed else DATE_KEEP
            if abs(now - asked_at) < keep:  # abs: the clock may have been set back
                return known
        # An index needs two GETs: never start what may not be finished.
        if len(self._date_gets(now)) > DATE_GETS - 2:
            return known or (None, DATE_WAITS)
        try:
            built = await image_created(
                self.http, ref, session=session, on_manifest=self._count_date_get
            )
        except RegistryError as exc:
            log.info("images: build date of %s: %s", ref.key, exc)
            self.store.save_image_date(ref.key, now, None, failed=True)
            if stored and stored[1]:
                return stored[1], ""  # an earlier date still holds
            return None, DATE_FAILED
        self.store.save_image_date(ref.key, now, built)
        return built, ""

    def _date_gets(self, now: datetime) -> list[float]:
        window = DATE_WINDOW.total_seconds()
        times = json.loads(self.store.meta(DATE_GETS_KEY) or "[]")
        return [t for t in times if abs(now.timestamp() - t) < window]

    def _count_date_get(self) -> None:
        """Before the request: a crash must not give the request back."""
        now = utcnow()
        times = [*self._date_gets(now), now.timestamp()]
        self.store.set_meta(DATE_GETS_KEY, json.dumps(times))

    async def run_forever(self) -> None:
        while True:
            try:
                await self.refresh()
                if not self.client.available:
                    await asyncio.sleep(LOOK_AGAIN_S)
                    continue
                if self.cfg.registry_check and self.rows:
                    await self.check_due(utcnow())
                self.store.prune_image_checks(utcnow() - CHECK_KEEP)
                if self.on_change is not None:
                    self.on_change()
            except Exception:
                log.exception("images: refresh failed")
            # An engine that is still starting must not leave the page in error for long.
            wait = self.cfg.interval_s
            await asyncio.sleep(min(wait, LOOK_AGAIN_S) if self.error else wait)

    def report(self) -> ImagesReport:
        counts = dict.fromkeys(STATUSES, 0)
        rows: list[ImageRow] = []
        recreate = newer_count = major_count = 0
        majors = self.cfg.majors
        for row in self.rows:
            if self.ignored(row):
                continue
            check = None
            if checkable(row) and row.ref is not None and row.ref.tag_key:
                check = self.checks.get(row.ref.tag_key)
            status, detail = status_of(row, self.cfg.registry_check, check)
            counts[status] += 1
            recreate += len(row.recreate)
            on = self.cfg.registry_check and check is not None
            newer = check.newer if on and check else None
            newer_major = check.newer_major if on and check and majors else None
            newer_count += newer is not None
            major_count += newer_major is not None
            versioned = versions_error = None
            if on and check and row.ref and row.ref.tag:
                if parse_version(row.ref.tag) is None:
                    versioned = False
                elif check.tags_error is not None:
                    versioned = True
                    versions_error = check.tags_error or None
                    if versions_error and versions_error not in LASTING:
                        versions_error += "; tried again in about an hour"
            rows.append(
                ImageRow(
                    reference=row.reference,
                    repository=row.ref.name if row.ref else None,
                    tag=row.ref.tag if row.ref else None,
                    image_id=_short_id(row.image_id),
                    created=row.created,
                    size_bytes=row.size_bytes,
                    containers=row.containers,
                    engine=row.engine,
                    recreate=row.recreate,
                    status=status,
                    detail=detail,
                    checked_at=check.at if on and check else None,
                    newer=newer,
                    newer_major=newer_major,
                    versioned=versioned,
                    versions_error=versions_error,
                )
            )
        return ImagesReport(
            enabled=True,
            available=self.client.available,
            registry_check=self.cfg.registry_check,
            error=self.error if self.client.available else NO_SOCKET,
            refreshed_at=self.refreshed_at,
            counts=counts,
            recreate_count=recreate,
            newer_count=newer_count,
            newer_major_count=major_count,
            majors=majors,
            images=rows,
            disk=self._disk_report(),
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
        newer_count=0,
        newer_major_count=0,
        majors=False,
        images=[],
    )
