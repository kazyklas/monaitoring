"""What is remembered about each container name, to tell of one that an update left behind.

A tool such as Compose or Watchtower removes a container and makes a new one of the same
name. So the name is what counts, not the id:

- A name that ran and is now `created` cannot be started (or never was).
- A name that ran for a day and is gone, while its image tag now points to another image,
  is gone since an update. An image that was newer for hours before that was only pulled.
  Without a newer image only a Compose service whose project still runs is noted, on the
  dashboard.
- A name that ran, whose new container has stopped already, ran between two checks: how it
  ended counts, as if it had been seen running.
- What one update leaves behind is found at different checks: once one is told, the others
  need only half the wait and are told with it.

A record holds `id`, `since` (when the name began), `ref` and `image` (what it runs),
`compose`, `checked` (the details were read, so `--rm` is ruled out), `stopped`, `bare`
(since when Docker lists its image by id only), `gone` (when it was last listed), `told` and
`at` (since when, where that matters). They are saved in the `meta` row of the detector.
Waits are counted with the monotonic clock and start again after a restart: a computer
that slept did not wait.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime
from typing import TYPE_CHECKING, Any

import httpx

from ..containers import ContainerInfo, as_dict
from ..images import parse_reference
from ..models import Severity, Signal, SignalStatus

if TYPE_CHECKING:
    from .containers import _EngineWatch

log = logging.getLogger(__name__)

SOURCE = "container"
MAX_NAMES = 500  # of each engine
DAY_S = 86_400
GONE_AFTER_S = 600
NEVER_STARTED_S = 600
STOPPED_LONG_S = 3600  # stopped this long and removed later: not by an update
TOGETHER_AFTER_S = GONE_AFTER_S / 2  # when another of the same check is told
PULLED_ONLY_S = 6 * 3600  # an image that was newer this long: no update that went wrong
MISSES_CREATED = 2  # an update removes and makes again: one check without it says nothing
INFO_FOR_S = DAY_S
RAN_STATES = {"running", "paused", "restarting"}
NOT_STARTED = "container could not be started"
NEVER_STARTED = "container was made again, but never started"
GONE = "container is gone since an update of its image"
GONE_QUIET = "container is gone (removed or renamed?)"
# Compose makes the new container beside the old one under this name.
_TEMPORARY = re.compile(r"([0-9a-f]{12})_(.+)")


def _project(compose: str) -> str:
    return compose.partition("/")[0]


def _hex(image_id: str) -> str:
    return image_id.removeprefix("sha256:")


class Names:
    def __init__(self, watch: _EngineWatch) -> None:
        self.watch = watch
        self.records: dict[str, dict[str, Any]] = {}
        self.held: set[str] = set()  # not "removed" and not "running again" in this check
        self._absent: dict[str, float] = {}  # since when it is in no list
        self._misses: dict[str, int] = {}
        self._created: dict[str, tuple[str, int, float]] = {}  # id, checks, since
        self._removable: set[str] = set()  # ids of `--rm` containers
        self._last_at: int | None = None  # when the engine last gave its list
        self._images: list[dict[str, Any]] | None = None  # asked once per check
        # Nothing was saved about this engine: only now does the age of a container count.
        self._first = True
        # Not yet due, and told with one that is due in this check.
        self._soon_gone: list[tuple[str, dict[str, Any]]] = []
        self._soon_unstartable: list[tuple[str, dict[str, Any], str]] = []

    def load(self, data: object) -> None:
        self._first = not isinstance(data, dict)
        for name, record in as_dict(data).items():
            if isinstance(record, dict) and isinstance(record.get("id"), str):
                if isinstance(record.get("since"), int):
                    self.records[str(name)] = dict(record)

    def saved(self) -> dict[str, Any]:
        first = sorted(self.records, key=lambda n: ("gone" in self.records[n], n))
        return {n: self.records[n] for n in first[:MAX_NAMES]}

    def engine_away(self) -> None:
        self._absent.clear()
        self._created.clear()

    def _listed_name(self, c: ContainerInfo) -> str:
        """The name a container counts as: of Compose's temporary one, the name behind it."""
        if c.state == "created" and (found := _TEMPORARY.fullmatch(c.name)):
            engines, key = self.watch.parent.engines, self.watch.key
            for name, record in self.records.items():
                if record["id"].startswith(found[1]) and engines.real_name(key, name) == found[2]:
                    return name
        return c.name

    def wants_details(self, c: ContainerInfo) -> bool:
        if c.state == "created":
            record = self.records.get(self._listed_name(c))
            return record is not None and record.get("told") != "create"
        if c.state not in RAN_STATES or c.unit or c.swarm or c.id in self._removable:
            return False
        record = self.records.get(c.name)
        return record is None or record["id"] != c.id or not record.get("checked")

    def _ran(self, c: ContainerInfo, now: int) -> None:
        details = self.watch.details
        info = details.get(c.name)
        if as_dict(as_dict(info).get("HostConfig")).get("AutoRemove") is True:
            self._removable.add(c.id)
        if c.unit or c.swarm or c.id in self._removable:
            self.records.pop(c.name, None)
            return
        record = self.records.get(c.name)
        if record is None:
            if len(self.records) >= MAX_NAMES:
                return  # not one in and another out at every check
            since = min(now, c.created) if self._first and c.created else now
            record = self.records[c.name] = {"id": c.id, "since": since}
        self._taken_over(record, c)
        record["image"] = c.image_id
        record["compose"] = c.compose
        # The list shows only an id once the tag has moved: the details keep the name.
        said = str(as_dict(as_dict(info).get("Config")).get("Image") or "")
        if ref := next((r for r in (said, c.image) if parse_reference(r)), ""):
            record.setdefault("ref", ref)
        # Docker shows the id from the moment the tag points elsewhere. Podman keeps the name.
        if c.image and not parse_reference(c.image):
            record.setdefault("bare", now)
        else:
            record.pop("bare", None)
        if c.name in details:
            record["checked"] = True
        for key in ("stopped", "gone", "told", "at"):
            record.pop(key, None)

    def _taken_over(self, record: dict[str, Any], c: ContainerInfo) -> bool:
        """Whether the name now belongs to another container than before."""
        if record["id"] == c.id:
            return False
        record.pop("checked", None)
        record.pop("ref", None)
        record["id"] = c.id
        return True

    def ended_unseen(self, stopped: list[ContainerInfo]) -> set[str]:
        """The names that ran, and whose new container has stopped before a check saw it
        run. Each is given once, so nothing comes again after a Resolve."""
        known = [(self.records[c.name], c) for c in stopped if c.name in self.records]
        return {c.name for record, c in known if self._taken_over(record, c)}

    async def check(
        self,
        containers: list[ContainerInfo],
        now: datetime,
        skip: set[str],
        failing: set[str],
        judge: bool,
    ) -> list[Signal]:
        """`skip`: names that other rules look after. `judge`: not just after a boot or an
        outage, so what is missing may be judged."""
        parent, at = self.watch.parent, int(now.timestamp())
        self.held, self._images = set(), None
        self._soon_gone, self._soon_unstartable = [], []
        present = {c.name: c for c in containers}
        for c in containers:
            if (name := self._listed_name(c)) != c.name:
                present.setdefault(name, c)
        self._removable &= {c.id for c in containers}
        for name in [n for n in self.records if parent.ignored(self.watch.key, n)]:
            del self.records[name]
        # Renamed: the same container under another name.
        ids = {c.id: c.name for c in containers}
        for name, record in list(self.records.items()):
            other = ids.get(record["id"])
            if other is not None and other != name and name not in present:
                if record.get("told"):
                    parent.close({name}, "renamed")
                self.records[other] = self.records.pop(name)
        for c in containers:
            if c.state in RAN_STATES:
                self._ran(c, at)
        signals: list[Signal] = []
        for name, record in list(self.records.items()):
            if name in skip:
                self._absent.pop(name, None)
                continue
            found = present.get(name)
            if found is None:
                signals += await self._missing(name, record, containers, at, now, failing, judge)
                continue
            self._absent.pop(name, None)
            self._misses.pop(name, None)
            record.pop("gone", None)
            if found.state == "created":
                signals += self._not_started(name, record, found, at, now, failing)
            elif found.state not in RAN_STATES:
                for key in ("told", "at"):
                    record.pop(key, None)
                long = at - record.setdefault("stopped", at) >= STOPPED_LONG_S
                # One with an open problem stays known: what replaces it must not read as
                # its recovery.
                if long and f"{SOURCE}:{name}" not in failing:
                    del self.records[name]
        for name in set(self._absent) | set(self._misses):
            if name not in self.records:
                self._absent.pop(name, None)
                self._misses.pop(name, None)
        for name in set(self._created) - set(present):
            del self._created[name]
        signals += await self._told_with(signals, now)
        self._last_at, self._first = at, False
        return signals

    async def _told_with(self, signals: list[Signal], now: datetime) -> list[Signal]:
        """What belongs to the same update as one that is told in this check. Of those that
        are gone, the one that is gone the longest ends up first: it gives the title."""
        more: list[Signal] = []
        if any(s.message.startswith(NOT_STARTED) for s in signals):
            more += [self._unstartable(*soon, now) for soon in self._soon_unstartable]
        if any(s.message == GONE for s in signals):
            for name, record in self._soon_gone:
                if await self._tag_moved(record):
                    more.append(self._gone(name, record, now))
            gone = [s for s in [*signals, *more] if s.message == GONE]
            gone.sort(key=lambda s: self._absent.get(s.subject, 0))
            signals[:] = [s for s in signals if s.message != GONE]
            more = gone + [s for s in more if s.message != GONE]
        return more

    def _resolved(self, name: str, record: dict[str, Any], failing: set[str]) -> bool:
        """Resolve on what was told here: it is wanted, and the name is forgotten."""
        if record.get("told") in (None, "removed") or f"{SOURCE}:{name}" in failing:
            return False
        del self.records[name]
        self.watch.remembered.discard(name)
        return True

    def _signal(
        self,
        name: str,
        message: str,
        now: datetime,
        more: str,
        severity: Severity = Severity.MAJOR,
        together: bool = True,
    ) -> Signal:
        marker = None
        if together:
            # Only those of one check are one incident: a later one would join it without
            # a word.
            marker = f"container-update:{self.watch.key}:{now.timestamp()}"
            self.watch.fresh.add(name)
        return Signal(
            source=SOURCE,
            subject=name,
            status=SignalStatus.FAILING,
            message=message,
            severity=severity,
            ts=now,
            cause_marker=marker,
            details={"more": more},
        )

    def _not_started(
        self,
        name: str,
        record: dict[str, Any],
        c: ContainerInfo,
        at: int,
        now: datetime,
        failing: set[str],
    ) -> list[Signal]:
        if c.id == record["id"] or self._resolved(name, record, failing):
            return []
        self.held.add(name)
        record.pop("stopped", None)
        if record.get("told") == "create":
            return []  # its incident is open
        if c.name not in self.watch.details:
            return []  # asked at a later check
        state = as_dict(as_dict(self.watch.details[c.name]).get("State"))
        error = self.watch._error(state)
        before = self._created.get(name)
        _, checks, since = before if before and before[0] == c.id else (c.id, 0, time.monotonic())
        self._created[name] = c.id, checks + 1, since
        if error and checks >= 1:
            return [self._unstartable(name, record, error, now)]
        if error:
            self._soon_unstartable.append((name, record, error))
        elif time.monotonic() - since >= NEVER_STARTED_S:
            return [self._unstartable(name, record, "", now)]
        return []

    def _unstartable(self, name: str, record: dict[str, Any], error: str, now: datetime) -> Signal:
        real = self.watch.parent.engines.real_name(self.watch.key, name)
        again = f"`{self._command} compose up -d` in its folder"
        if error:
            message = f"{NOT_STARTED}: {error}"
            more = f"Put right what the error names, then run {again} or "
        else:
            message = NEVER_STARTED
            more = f"See what it waits for, or start it with {again} or "
        record["told"] = "create"
        more += f"`{self._command} start {real}`. Press Resolve if you do not want it."
        return self._signal(name, message, now, more)

    def _gone(self, name: str, record: dict[str, Any], now: datetime) -> Signal:
        real = self.watch.parent.engines.real_name(self.watch.key, name)
        record["told"] = "gone"
        self.held.add(name)
        more = (
            f"Make it again (Compose: `{self._command} compose up -d` in its folder). The "
            "reason is in the log of the program that updates (Watchtower: "
            f"`{self._command} logs watchtower`). Press Resolve if you removed {real} on "
            "purpose."
        )
        return self._signal(name, GONE, now, more)

    @property
    def _command(self) -> str:
        return "podman" if self.watch.kind == "Podman" else "docker"

    async def _missing(
        self,
        name: str,
        record: dict[str, Any],
        containers: list[ContainerInfo],
        at: int,
        now: datetime,
        failing: set[str],
        judge: bool,
    ) -> list[Signal]:
        told = record.get("told")
        if told == "create":
            self._misses[name] = self._misses.get(name, 0) + 1
            if self._misses[name] < MISSES_CREATED:
                self.held.add(name)
            else:  # removed: somebody has dealt with it
                self.watch.parent.close({name}, "the container was removed")
                # Still known for a day: a new one that cannot start either is told.
                record["told"], record["at"] = "removed", at
            return []
        if told == "removed":
            if at - int(record.get("at") or at) >= DAY_S:
                del self.records[name]
            return []
        if self._resolved(name, record, failing):
            return []
        project = _project(str(record.get("compose") or ""))
        others = project and any(
            c.state in RAN_STATES and _project(c.compose) == project for c in containers
        )
        old_note = at - int(record.get("at") or at) >= INFO_FOR_S
        if told == "info" and (old_note or (judge and not others)):
            self.watch.parent.close({name}, "no longer noted")
            del self.records[name]
            return []
        if told:
            self.held.add(name)
            return []
        gone = record.setdefault("gone", self._last_at or at)
        if gone - int(record.get("stopped") or gone) >= STOPPED_LONG_S:
            del self.records[name]
            return []
        if self._replaced(record, containers):
            del self.records[name]
            return []
        since = self._absent.setdefault(name, time.monotonic())
        old_enough = bool(record.get("checked")) and gone - record["since"] >= DAY_S
        if old_enough:
            self.held.add(name)
        waited = time.monotonic() - since
        if waited < GONE_AFTER_S or not judge:
            if judge and old_enough and waited >= TOGETHER_AFTER_S:
                self._soon_gone.append((name, record))
            return []
        moved = await self._tag_moved(record) if old_enough else False
        if moved is None:
            return []  # the image list was not given: asked again
        if moved:
            return [self._gone(name, record, now)]
        if old_enough and others:
            record["told"], record["at"] = "info", at
            return [self._signal(name, GONE_QUIET, now, "", Severity.INFO, together=False)]
        del self.records[name]
        self.held.discard(name)
        return []

    def _replaced(self, record: dict[str, Any], containers: list[ContainerInfo]) -> bool:
        """Whether its successor runs under another name: one that began less than a day
        before it went (somebody tried the new one first)."""
        ref = parse_reference(str(record.get("ref") or ""))
        for c in containers:
            if record.get("compose") and c.compose == record["compose"]:
                return True
            # Both its name and itself are that new: a sibling that was there before, or one
            # that was made again under its name, is none.
            began = min(c.created, self.records.get(c.name, {}).get("since", c.created))
            if ref is not None and began > record["gone"] - DAY_S:
                other = parse_reference(c.image)
                if other is not None and other.name == ref.name:
                    return True
        return False

    async def _tag_moved(self, record: dict[str, Any]) -> bool | None:
        """Whether its image tag points to another image now. None: not known yet."""
        ref = parse_reference(str(record.get("ref") or ""))
        ran = _hex(str(record.get("image") or ""))
        if "bare" in record and record["gone"] - record["bare"] > PULLED_ONLY_S:
            return False
        client = self.watch.client
        if ref is None or ref.digest or not ran or client is None:
            return False
        if self._images is None:
            try:
                async with asyncio.timeout(10):
                    self._images = await client.images()
            except httpx.HTTPStatusError as exc:  # refused: asking again changes nothing
                log.warning(
                    "containers: the image list is refused (HTTP %s), so a container that an "
                    "update removed is not told. Allow GET /images/json in the socket proxy.",
                    exc.response.status_code,
                )
                self._images = []
            except (httpx.HTTPError, ValueError, TimeoutError) as exc:
                log.debug("containers: no image list (%s)", type(exc).__name__)
                return None
        for image in self._images:
            tags = image.get("RepoTags")
            for tag in tags if isinstance(tags, list) else []:
                other = parse_reference(str(tag))
                if other is not None and other.key == ref.key:
                    return _hex(str(image.get("Id") or "")) != ran
        return False
