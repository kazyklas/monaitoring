"""Your own checks: result files that scripts write into a folder (checkfiles.py).

Every result is a normal signal with the source `check` and the name of the check as its
subject, so incidents, muting and notifications work as for the other detectors. A file that
is broken is reported under the subject `file <name>.json`, as minor, after two looks in a
row: a half-written file does not alarm. A file that is older than its `valid_for` is
"no result": it is a failure, and it ends only when the file is written again.

A look that could not look (the folder is unreadable, a file cannot be opened, the look did
not answer) says nothing, and ends nothing. A deleted file or folder is "not watched any
more", which closes its incident without a "Recovered" message.

Nothing is said before the first look has finished after a start.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path

from ..config import ChecksConfig
from ..models import Severity, Signal, SignalStatus
from ..onethread import OneThread
from .checkfiles import Answer, Look, look

log = logging.getLogger(__name__)

SOURCE = "check"
WAIT_S = 5.0  # a look that takes longer is "did not answer": nothing is said
GONE_FILE = "not watched any more: its result file is gone"
GONE_CHECK = "not watched any more: its result file is gone or it has another name"
NO_TEXT = "reports a problem, with no text: look at what wrote the file"
MAX_LOGGED = 200


def age_words(seconds: float) -> str:
    """`3 h`, `2 days`, `25 min`: short, for the message of an incident."""
    if seconds >= 2 * 86400:
        return f"{int(seconds // 86400)} days"
    if seconds >= 3600:
        return f"{int(seconds // 3600)} h"
    return f"{max(1, int(seconds // 60))} min"


class ChecksDetector:
    name = "checks"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: ChecksConfig,
        state_dir: Path,
        *,
        redact: Callable[[str], str] = str,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.interval_s: float = 30.0
        self.folder = cfg.dir if cfg.dir is not None else state_dir / "checks.d"
        self.configured = frozenset(entry.name for entry in cfg.watch)
        self.redact = redact
        self.now = now
        self._reader: OneThread[Look] = OneThread("checks")
        self._looked = False  # a look has finished since the start
        self._blind = False  # the last look could not look at the folder
        self._unread = False  # the last look could not open a file
        self._names: set[str] = set()  # check names read at the last look
        self._files: set[str] = set()  # file names listed at the last look
        self._broken_looks: dict[str, int] = {}  # file -> looks in a row it was broken
        self._logged: set[str] = set()  # what was already written to the log once

    async def check(self) -> list[Signal]:
        try:
            found = await self._reader.run(
                partial(look, self.folder, self.now(), self.redact), WAIT_S
            )
        except TimeoutError:
            self._blind = True
            return []
        self._looked = True
        if found.state == "unreadable":
            self._once(f"the folder {self.folder} cannot be read")
            self._blind = True
            return []
        self._blind = False
        self._unread = found.unread
        self._files = set(found.listed)
        if found.state == "missing":
            self._names = set()
            self._broken_looks = {}
            return []
        signals: list[Signal] = []
        names: set[str] = set()
        for answer in sorted(found.answers, key=lambda item: item.file):
            if answer.name in self.configured or answer.name in names:
                self._once(f"{answer.file}: its name is another check's name; it is not used")
                continue
            names.add(answer.name)
            signals.append(self._result(answer))
            signals.append(self._file_ok(answer.file))
        counts: dict[str, int] = {}
        for item in found.broken:
            counts[item.file] = self._broken_looks.get(item.file, 0) + 1
            if counts[item.file] >= 2:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=f"file {item.file}",
                        status=SignalStatus.FAILING,
                        severity=Severity.MINOR,
                        message=f"cannot be read: {item.reason}; write it to a new name, then "
                        "move it into the folder",
                    )
                )
        self._broken_looks = counts
        self._names = names
        return signals

    def _result(self, answer: Answer) -> Signal:
        if answer.age_s > answer.valid_for_s:
            return Signal(
                source=SOURCE,
                subject=answer.name,
                status=SignalStatus.FAILING,
                severity=answer.severity,
                message=f"no result for {age_words(answer.age_s)}; check that what writes "
                f"{answer.file} still runs",
            )
        if answer.failing:
            return Signal(
                source=SOURCE,
                subject=answer.name,
                status=SignalStatus.FAILING,
                severity=answer.severity,
                message=answer.message or NO_TEXT,
            )
        return Signal(source=SOURCE, subject=answer.name, status=SignalStatus.OK)

    def _file_ok(self, file: str) -> Signal:
        # Ends an incident for a broken file once it reads again; ignored when there is none.
        return Signal(source=SOURCE, subject=f"file {file}", status=SignalStatus.OK)

    def not_watched(self, key: str) -> str | None:
        """Why a key of this check is not watched any more, or None when it is or when the
        last look could not say (a blind look ends nothing)."""
        if not self._looked or self._blind:
            return None
        subject = key.removeprefix(f"{SOURCE}:")
        if subject.startswith("file "):
            return None if subject[5:] in self._files or self._unread else GONE_FILE
        if subject in self.configured or subject in self._names or self._unread:
            return None
        return GONE_CHECK

    def _once(self, text: str) -> None:
        if text in self._logged or len(self._logged) >= MAX_LOGGED:
            return
        self._logged.add(text)
        log.warning("checks: %s", text)
