"""Is there a newer release of monaitoring? One question to GitHub a day, and only when the
owner turns it on (`detectors.upkeep.new_version`).

The answer is never an incident and never a message of its own. It is shown beside the
version on the Settings page, as one line in the daily summary, and in "What is watched".
The last good answer is kept in the `meta` table, so a restart within the day asks nothing.

Only the tag is read, and only when it looks like `v1.2.3`; the link is built from that tag.
A draft, a prerelease, a redirect, an error, a wrong or too big answer is silence, and the
question comes back the next day. A 404 means that there is no release yet. Versions are
compared as numbers: 0.10.0 is newer than 0.9.1. A version that is not plain (a run from
source) is never compared.
"""

from __future__ import annotations

import asyncio
import json
import random
import re
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from . import __version__
from .clients import new_client
from .fetch import fetch
from .models import utcnow
from .store import Store

# The docs of service_install.py, repeated here: that module stays out of `run`.
DOCS = "https://monaitoring.tkops.cloud/docs/"
URL = "https://api.github.com/repos/kazyklas/monaitoring/releases/latest"
PAGE = "https://github.com/kazyklas/monaitoring/releases/tag/{tag}"
META = "new_version"  # {"asked": ISO time, "tag": "v1.2.3" or null, "failing_since": day or null}
DEADLINE_S = 10.0
MAX_BYTES = 1024 * 1024
ASK_AGAIN = timedelta(days=1)
LOOK_S = 3600  # the day is looked at hourly, so a sleep of the computer does not add a day
FIRST_S = (300.0, 900.0)  # nothing is asked at the start: after 5 to 15 minutes
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "monaitoring"}
_PLAIN = re.compile(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})")
_TAG = re.compile(r"v" + _PLAIN.pattern)
Version = tuple[int, int, int]


@dataclass(frozen=True)
class Release:
    version: Version
    tag: str  # as checked by _TAG: "v1.2.3"


def plain(text: str) -> Version | None:
    """`1.2.3` as numbers, or None for anything else (a run from source, a pre-release)."""
    found = _PLAIN.fullmatch(text)
    if found is None:
        return None
    major, minor, patch = found.groups()
    return int(major), int(minor), int(patch)


def _release(tag: object) -> Release | None:
    if not isinstance(tag, str):
        return None
    found = _TAG.fullmatch(tag)
    if found is None:
        return None
    major, minor, patch = found.groups()
    return Release((int(major), int(minor), int(patch)), tag)


def read_answer(body: bytes) -> Release | None:
    """The release in GitHub's answer, or None when it is not one to show."""
    try:
        data = json.loads(body)
    except ValueError:  # not JSON, or not UTF-8: a wrong answer
        return None
    if not isinstance(data, dict) or data.get("draft") is True or data.get("prerelease") is True:
        return None
    return _release(data.get("tag_name"))


def _text(version: Version) -> str:
    return ".".join(str(part) for part in version)


def _how(image: bool, nixos: bool) -> str:
    if image:
        return "Update the image, then recreate the container."
    if nixos:
        return "Update the monaitoring input of your flake, then rebuild."
    return f"Read how to update in the docs: {DOCS}upkeep/#update"


class NewVersion:
    """The question, its last good answer, and when the question last went out."""

    def __init__(
        self,
        store: Store,
        *,
        url: str = URL,
        running: str = __version__,
        image: bool = False,  # in the container image
        nixos: bool | None = None,  # None: looked at the system
        now: Callable[[], datetime] = utcnow,
        first_s: Callable[[], float] = lambda: random.uniform(*FIRST_S),
    ) -> None:
        self.store = store
        self.url = url
        self.running = plain(running)
        self.now = now
        self.first_s = first_s
        if nixos is None:
            nixos = Path("/etc/NIXOS").exists()
        self.how = _how(image, nixos)
        self.found: Release | None = None  # the last good answer
        self.failing_since: date | None = None  # the first day without a good answer since
        self.asked: datetime | None = None
        self._load()

    def _load(self) -> None:
        try:
            stored = json.loads(self.store.meta(META) or "{}")
        except ValueError:
            stored = {}
        if not isinstance(stored, dict):
            stored = {}
        self.found = _release(stored.get("tag"))
        asked, failing = stored.get("asked"), stored.get("failing_since")
        # A value that is not a date is dropped: the question is then asked again.
        with suppress(TypeError, ValueError):
            self.asked = datetime.fromisoformat(asked) if isinstance(asked, str) else None
        with suppress(TypeError, ValueError):
            self.failing_since = date.fromisoformat(failing) if isinstance(failing, str) else None

    # -- what is shown ---------------------------------------------------------------

    @property
    def newer(self) -> Release | None:
        """The last good answer, when it is newer than the version that runs."""
        if self.found is None or self.running is None or self.found.version <= self.running:
            return None
        return self.found

    def notice(self) -> dict[str, Any] | None:
        """For the Settings page: the version, the release page and what to do."""
        release = self.newer
        if release is None:
            return None
        return {
            "version": _text(release.version),
            "url": PAGE.format(tag=release.tag),
            "how": self.how,
        }

    def line(self) -> str:
        """One line of the daily summary, or nothing."""
        release = self.newer
        if release is None:
            return ""
        return f"monaitoring {_text(release.version)} is available. {self.how}"

    def why(self) -> str:
        """For "What is watched": since when there was no answer."""
        if self.running is None or self.failing_since is None:
            return ""
        day = self.failing_since
        return f"No answer about a newer version of monaitoring since {day.day} {day:%B %Y}."

    # -- the question ----------------------------------------------------------------

    async def run_forever(self) -> None:
        await asyncio.sleep(self.first_s())
        while True:
            await self.ask_if_due()
            await asyncio.sleep(LOOK_S)

    async def ask_if_due(self) -> None:
        if self.running is None:
            return  # a version from source: there is nothing to compare with
        now = self.now()
        if self.asked is not None and timedelta() <= now - self.asked < ASK_AGAIN:
            return
        answered, release = await self._ask()
        if answered:
            self.found, self.failing_since = release, None
        elif self.failing_since is None:
            self.failing_since = now.astimezone().date()
        self.asked = now
        kept = {
            "asked": now.isoformat(),
            "tag": self.found.tag if self.found else None,
            "failing_since": self.failing_since.isoformat() if self.failing_since else None,
        }
        self.store.set_meta(META, json.dumps(kept, sort_keys=True))

    async def _ask(self) -> tuple[bool, Release | None]:
        """Whether GitHub gave a usable answer, and the release in it."""
        try:
            async with new_client() as client:
                response = await fetch(
                    client,
                    "GET",
                    self.url,
                    deadline_s=DEADLINE_S,
                    max_bytes=MAX_BYTES,
                    headers=HEADERS,
                )
        except httpx.HTTPError:  # no network, a limit, a redirect we do not follow: silence
            return False, None
        if response.status_code == 404:  # how GitHub says that there is no release yet
            return True, None
        if response.status_code != 200:  # 403 or 429 (limit), 3xx, 5xx
            return False, None
        release = read_answer(response.content)
        return release is not None, release
