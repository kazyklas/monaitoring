"""Your own checks: result files that scripts write into a folder (checkfiles.py), and one
number from a Prometheus exporter that already runs (the `watch:` entries of the config).

Every result is a normal signal with the source `check` and the name of the check as its
subject, so incidents, muting and notifications work as for the other detectors.

Files. A file that is broken is reported under the subject `file <name>.json`, as minor,
after two looks in a row: a half-written file does not alarm. A file older than its
`valid_for` is "no result": it is a failure, and it ends only when the file is written again.

Exporters. A page is read once per look, however many checks use it. Three looks in a row
without the values make one incident for the address (`exporter host:port`); the checks of
that address say nothing meanwhile. A value must be out of range for its `for` before it is
told, and must be in range for the smaller of `for` and 5 minutes before "Recovered". A check
that is not known yet (the first looks after a start) says nothing until its value has been in
range that long:
a restart never gives a "Recovered" that nobody saw.

A look that could not look (the folder is unreadable, a file cannot be opened, the look did
not answer) says nothing, and ends nothing. A deleted file or folder is "not watched any
more", which closes its incident without a "Recovered" message.
"""

from __future__ import annotations

import asyncio
import logging
import math
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ..config import ChecksConfig, CommandCheck, WatchedValue
from ..fetch import fetch
from ..models import Severity, Signal, SignalStatus
from ..onethread import OneThread
from ..promtext import FormatError, Sample, parse_selector, read_samples, select
from ..store import Store, is_storage_error
from .checkfiles import Answer, Broken, Look, advice_for, look
from .programs import ProgramRun, message_of, run_program, why_not_trusted

log = logging.getLogger(__name__)

SOURCE = "check"
WAIT_S = 5.0  # a look of the folder that takes longer is "did not answer": nothing is said
EXPORTER_S = 10.0  # the whole request to one exporter
EXPORTER_BYTES = 4 * 1024 * 1024
EXPORTER_AT_ONCE = 4
DOWN_LOOKS = 3  # an address that does not answer this many looks in a row is a problem
PROBLEM_LOOKS = 3  # a value that is not one number this many looks in a row is a problem
# A value that is good again must stay good this long (at most) before "Recovered": a check
# with `for: 1d` would otherwise say "Recovered" a day late.
RECOVER_S = 300.0
GONE_FILE = "not watched any more: its result file is gone"
GONE_CHECK = "not watched any more: its result file is gone or it has another name"
NO_TEXT = "reports a problem, with no text: look at what wrote the file"
DOWN_TEXT = "does not give its values: check that the exporter runs at this address"
MAX_LOGGED = 200
WORDS = {"above": "above", "below": "below", "equals": "equal to"}


TIMED_OUT = "the folder did not answer within 5 s"
COMMANDS_AT_ONCE = 3  # programs that run at the same time
# A look starts a program that is due within this many seconds: the looks are 60 s apart, and
# a look that comes a few milliseconds early must not push every run to the next look.
DUE_SLACK_S = 2.0
COMMAND_STAGGER_S = 10.0  # the first runs of the programs are spread over this step
FAILS_TOLD = 2  # failing runs in a row before a program is told as failing
SILENT_TOLD = 3  # runs in a row without an answer before "gives no answer" is told
NO_TEXT_COMMAND = "exits with a problem and prints no text: run the program by hand to see why"
NOT_STARTED_ADVICE = "only root or monaitoring may be able to write to its folder"
NO_PROGRAM_ADVICE = "check its path under checks.commands"


def _result_note(answer: Answer) -> str:
    status = "failing" if answer.failing else "ok"
    return (
        f"result {status}: {answer.message or 'no text'}; written {age_words(answer.age_s)} ago, "
        f"valid for {age_words(answer.valid_for_s)}"
    )


def age_words(seconds: float) -> str:
    """`3 h`, `2 days`, `25 min`: short, for the message of an incident."""
    if seconds >= 2 * 86400:
        return f"{int(seconds // 86400)} days"
    if seconds >= 3600:
        return f"{int(seconds // 3600)} h"
    return f"{max(1, int(seconds // 60))} min"


def where(url: str) -> str:
    """`host:port` of an address: the subject of an exporter that does not answer. No path,
    because a path can hold a token."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return f"{parts.hostname or ''}:{port}"


@dataclass
class _Value:
    """What is known about one exporter value, between two looks."""

    state: str = "unknown"  # "unknown" (after a start), "ok" or "failing"
    bad_since: float | None = None
    good_since: float | None = None
    problem_looks: int = 0
    message: str = ""  # what the failing signal says while it lasts


@dataclass
class _Program:
    """What is known about one program of `checks.commands`, between two runs."""

    next_at: float = 0.0  # on the monotonic clock: the next start
    began: float = 0.0  # when the run in progress started
    task: asyncio.Task[ProgramRun] | None = None  # the run in progress
    fails: int = 0  # failing runs (exit 1 or 2) in a row
    silent: int = 0  # runs in a row without an answer


class ChecksDetector:
    name = "checks"
    sources = (f"{SOURCE}:",)

    def __init__(
        self,
        cfg: ChecksConfig,
        state_dir: Path,
        *,
        client: httpx.AsyncClient | None = None,
        redact: Callable[[str], str] = str,
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
        store: Store | None = None,
        close: Callable[[int, str, str, str], None] | None = None,
    ) -> None:
        self.interval_s: float = 60.0
        self.folder = cfg.dir if cfg.dir is not None else state_dir / "checks.d"
        self.watch: list[WatchedValue] = list(cfg.watch)
        # One problem per full address (its path can differ), named by host:port. Two
        # addresses with the same host:port are numbered in the order of the config.
        self.subject_of: dict[str, str] = {}
        per_host: dict[str, int] = {}
        for entry in self.watch:
            url = str(entry.prometheus)
            if url in self.subject_of:
                continue
            addr = where(url)
            per_host[addr] = per_host.get(addr, 0) + 1
            number = "" if per_host[addr] == 1 else f" ({per_host[addr]})"
            self.subject_of[url] = f"exporter {addr}{number}"
        # Programs run only when allowed; the names are known either way, so that a program
        # that is switched off is not taken for one that is gone.
        self.commands: list[CommandCheck] = list(cfg.commands) if cfg.allow_commands else []
        self._commands_off = bool(cfg.commands) and not cfg.allow_commands
        self.listed_off = len(cfg.commands) if self._commands_off else 0  # for "What is watched"
        self._untrusted: set[str] = set()  # programs whose rights were refused at the last start
        self.home = state_dir / "checks-home"  # the HOME of every program: empty, not shared
        self._program: dict[str, _Program] = {
            entry.name: _Program(next_at=clock() + i * COMMAND_STAGGER_S)
            for i, entry in enumerate(self.commands)
        }
        self.configured = frozenset(
            [entry.name for entry in self.watch]
            + list(self.subject_of.values())
            + [entry.name for entry in cfg.commands]
            + [f"program {entry.name}" for entry in cfg.commands]
        )
        self.client = client
        self.redact = redact
        self.store = store  # to end the problems of files that are gone
        self.close = close
        self._first = True  # the first look that could look, after a start
        self.now = now
        self.clock = clock
        self._reader: OneThread[Look] = OneThread("checks")
        self._looked = False  # a look has finished since the start
        self._blind = False  # the last look could not look at the folder
        self._unread = False  # the last look could not open a file
        self._names: set[str] = set()  # check names read at the last look
        self._files: set[str] = set()  # file names listed at the last look
        self._broken_looks: dict[str, int] = {}  # file -> looks in a row it was broken
        self._values: dict[str, _Value] = {}  # watched value name -> what is known
        self._down: dict[str, int] = {}  # address -> looks in a row without values
        self._logged: set[str] = set()  # what was already written to the log once
        # For "What is watched" and the evidence of an incident (coverage.py, evidence.py).
        self.folder_state = "starting"  # "starting", "missing", "ok" or "unreadable"
        self.folder_reason = ""  # why the folder cannot be read, in words
        self.answered = 0  # result files read at the last look
        self.broken_files: dict[str, str] = {}  # file -> why it is broken, at the last look
        self.down_subjects: list[str] = []  # exporter addresses that do not answer
        self._file_notes: dict[str, str] = {}  # check name -> what its last result says
        self._value_notes: dict[str, str] = {}  # check name -> what its last value says

    async def check(self) -> list[Signal]:
        signals = await self._look_files()
        if self.watch:
            signals += await self._exporters()
        if self._commands_off:
            self._once(
                "checks.commands lists programs, but checks.allow_commands is false: "
                "nothing is started"
            )
        if self.commands:
            signals += await self._programs()
        self._looked = True
        return signals

    async def _look_files(self) -> list[Signal]:
        try:
            found = await self._reader.run(
                partial(look, self.folder, self.now(), self.redact), WAIT_S
            )
        except TimeoutError:
            self._blind = True
            self.folder_state, self.folder_reason = "unreadable", TIMED_OUT
            return []
        if found.state == "unreadable":
            self._once(f"the folder {self.folder} cannot be read: {found.reason}")
            self._blind = True
            self.folder_state, self.folder_reason = "unreadable", found.reason
            return []
        self._blind = False
        self.folder_state, self.folder_reason = found.state, ""
        self._file_notes = {}
        first, self._first = self._first, False
        self._looked = True  # from here on the look can say what is gone (_reap)
        self._unread = found.unread
        gone = self._names | self._files
        self._files = set(found.listed)
        if found.state == "missing":
            self._names = set()
            self._broken_looks = {}
            self._reap(gone, first)
            return []
        signals: list[Signal] = []
        names: set[str] = set()
        broken = list(found.broken)
        for answer in sorted(found.answers, key=lambda item: item.file):
            if answer.name in self.configured:
                self._once(f"{answer.file}: its name is another check's name; it is not used")
                continue
            if answer.name in names:  # a second file with the name: broken, like any other
                broken.append(Broken(answer.file, "its name is the name of another check"))
                continue
            names.add(answer.name)
            self._file_notes[answer.name] = _result_note(answer)
            signals.append(self._result(answer))
            signals.append(self._file_ok(answer.file))
        counts: dict[str, int] = {}
        for item in broken:
            counts[item.file] = self._broken_looks.get(item.file, 0) + 1
            if counts[item.file] >= 2:
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=f"file {item.file}",
                        status=SignalStatus.FAILING,
                        severity=Severity.MINOR,
                        message=f"cannot be read: {item.reason}; {advice_for([item.reason])}",
                    )
                )
        self._broken_looks = counts
        self._names = names
        self.answered = len(found.answers)
        self.broken_files = {item.file: item.reason for item in broken}
        self._reap(gone - (names | self._files), first)
        return signals

    def evidence_for(self, subject: str) -> str | None:
        """What the evidence of an incident says about one subject of this check, or None."""
        if subject.startswith("file "):
            reason = self.broken_files.get(subject[5:])
            return f"cannot be read: {reason}; {advice_for([reason])}" if reason else None
        if subject.startswith("exporter "):
            return "the address does not give its values"
        if subject.startswith("program "):
            return self._value_notes.get(subject)
        return self._file_notes.get(subject) or self._value_notes.get(subject)

    def _reap(self, vanished: set[str], first: bool) -> None:
        """Ends the open problems of files that are gone, without \"Recovered\". After a start
        it also ends those that were open before it, as the monitor does for the other
        sources. A look that could not look ends nothing (not_watched says so)."""
        if not (vanished or first) or self.store is None or self.close is None:
            return
        try:
            for incident_id, key, subject in self.store.active_failing_keys(f"{SOURCE}:"):
                if why := self.not_watched(key):
                    self.close(incident_id, key, subject, why)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("checks: the problems of gone files could not be ended: %s", exc)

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

    async def _exporters(self) -> list[Signal]:
        urls = list(self.subject_of)  # in the order of the config
        gate = asyncio.Semaphore(EXPORTER_AT_ONCE)

        async def read(url: str) -> list[Sample] | None:
            async with gate:
                return await self._scrape(url)

        pages = dict(zip(urls, await asyncio.gather(*(read(url) for url in urls)), strict=True))
        signals: list[Signal] = []
        for url in urls:
            subject = self.subject_of[url]
            if pages[url] is None:
                self._down[url] = self._down.get(url, 0) + 1
                if self._down[url] >= DOWN_LOOKS:
                    signals.append(
                        Signal(
                            source=SOURCE,
                            subject=subject,
                            status=SignalStatus.FAILING,
                            severity=Severity.MAJOR,
                            message=DOWN_TEXT,
                        )
                    )
                continue  # the checks of this address say nothing while it is down
            self._down[url] = 0
            signals.append(Signal(source=SOURCE, subject=subject, status=SignalStatus.OK))
        self._down = {url: n for url, n in self._down.items() if url in self.subject_of}
        self.down_subjects = [
            self.subject_of[url] for url in urls if self._down.get(url, 0) >= DOWN_LOOKS
        ]
        for entry in self.watch:
            page = pages[str(entry.prometheus)]
            if page is None:
                continue
            signal = self._judge(entry, page)
            if signal is not None:
                signals.append(signal)
        return signals

    async def _scrape(self, url: str) -> list[Sample] | None:
        """The values of one page, or None when it does not answer with them. Its text is
        never kept or shown: only the numbers are read."""
        if self.client is None:
            return None
        try:
            resp = await fetch(
                self.client,
                "GET",
                url,
                deadline_s=EXPORTER_S,
                max_bytes=EXPORTER_BYTES,
                follow_redirects=False,
            )
        except httpx.HTTPError:
            return None
        if resp.status_code != 200:
            return None
        text = resp.content.decode("utf-8", "replace")
        try:
            return await asyncio.to_thread(read_samples, text)
        except FormatError:
            return None

    def _judge(self, entry: WatchedValue, samples: list[Sample]) -> Signal | None:
        state = self._values.setdefault(entry.name, _Value())
        found = select(samples, parse_selector(entry.metric))
        problem = ""
        if not found:
            problem = "the metric is not in the answer: check its name and its labels"
        elif len(found) > 1:
            problem = f"matches {len(found)} values, write more labels"
        elif math.isnan(found[0].value):
            problem = "has no value (NaN): check the exporter"
        if problem:
            state.bad_since = state.good_since = None
            state.problem_looks += 1
            if state.problem_looks < PROBLEM_LOOKS:
                return None
            state.state, state.message = "failing", problem
            return self._signal(entry, SignalStatus.FAILING, problem)
        state.problem_looks = 0
        value = found[0].value
        self._value_notes[entry.name] = f"value {value:g}"
        limit = entry.above if entry.above is not None else entry.below
        if entry.above is not None:
            bad, kind = value > entry.above, "above"
        elif entry.below is not None:
            bad, kind = value < entry.below, "below"
        else:
            limit = entry.equals
            bad, kind = value == entry.equals, "equals"
        self._value_notes[entry.name] = (
            f"value {value:g}; a problem when it is {WORDS[kind]} {limit:g}, "
            f"for {age_words(entry.hold_s)}"
        )
        now = self.clock()
        if bad:
            state.good_since = None
            state.bad_since = now if state.bad_since is None else state.bad_since
            if state.state == "failing" or now - state.bad_since >= entry.hold_s:
                state.state = "failing"
                state.message = (
                    f"is {value:g}, {WORDS[kind]} {limit:g} for {age_words(entry.hold_s)}; "
                    "check the value at its source"
                )
                return self._signal(entry, SignalStatus.FAILING, state.message)
            return None
        state.bad_since = None
        if state.state == "ok":
            return self._signal(entry, SignalStatus.OK, "")
        state.good_since = now if state.good_since is None else state.good_since
        if now - state.good_since >= min(entry.hold_s, RECOVER_S):
            state.state, state.good_since = "ok", None
            return self._signal(entry, SignalStatus.OK, "")
        if state.state == "failing":
            return self._signal(entry, SignalStatus.FAILING, state.message)
        return None

    def _signal(self, entry: WatchedValue, status: SignalStatus, message: str) -> Signal:
        return Signal(
            source=SOURCE,
            subject=entry.name,
            status=status,
            severity=entry.severity,
            message=message,
        )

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

    async def _programs(self) -> list[Signal]:
        """Starts the programs that are due, and tells the results of those that ended. A run
        is a task of its own: a program that hangs holds back nothing else."""
        signals: list[Signal] = []
        for entry in self.commands:
            state = self._program[entry.name]
            if state.task is not None and state.task.done():
                task, state.task = state.task, None
                signals += self._told(entry, state, task)
        now = self.clock()
        # The one that waited longest goes first: when four are due at once, the fourth must
        # not wait for ever behind the three of the config order.
        by_wait = sorted(self.commands, key=lambda e: self._program[e.name].next_at)
        for entry in by_wait:
            state = self._program[entry.name]
            running = sum(p.task is not None and not p.task.done() for p in self._program.values())
            if state.task is not None or now + DUE_SLACK_S < state.next_at:
                continue
            if running >= COMMANDS_AT_ONCE:
                continue
            state.next_at = now + entry.every_s
            # The rights are looked at before every start: a folder can change after one.
            why = await asyncio.to_thread(why_not_trusted, entry.command[0])
            if why is not None:
                self._untrusted.add(entry.name)
                self._once(f"{entry.name}: not started: {why}")
                advice = NOT_STARTED_ADVICE if "above it" in why else NO_PROGRAM_ADVICE
                signals.append(
                    Signal(
                        source=SOURCE,
                        subject=entry.name,
                        status=SignalStatus.FAILING,
                        severity=Severity.MINOR,
                        message=f"is not started: {why}; {advice}",
                    )
                )
                continue
            self._untrusted.discard(entry.name)
            state.began = now
            state.task = asyncio.create_task(
                run_program(entry.command, timeout_s=entry.timeout_s, home=self.home)
            )
        return signals

    def _told(
        self, entry: CommandCheck, state: _Program, task: asyncio.Task[ProgramRun]
    ) -> list[Signal]:
        """The signals of one finished run. Exit 0 is ok, 1 and 2 are failing after two runs
        in a row, and every other result is "no answer": not ok and not failing, except that
        three in a row are an incident of their own, which a result ends."""
        try:
            run = task.result()
        except Exception:  # a bug of ours: said in the log, and it counts as no answer
            log.exception("checks: a program of checks.commands failed inside monaitoring")
            run = ProgramRun(None, "", "failed inside monaitoring")
        subject = f"program {entry.name}"
        if run.code not in (0, 1, 2):
            state.silent += 1
            what = run.reason or f"exit code {run.code}"
            self._value_notes[subject] = f"no answer ({what}) in {state.silent} runs in a row"
            if state.silent < SILENT_TOLD:
                return []
            return [
                Signal(
                    source=SOURCE,
                    subject=subject,
                    status=SignalStatus.FAILING,
                    severity=Severity.MINOR,
                    message=f"gives no answer: {what}. Run the program by hand to see why.",
                )
            ]
        # An answer ends the incident of "no answer", and only that one.
        signals = []
        if state.silent >= SILENT_TOLD:
            signals.append(Signal(source=SOURCE, subject=subject, status=SignalStatus.OK))
        state.silent = 0
        text = message_of(run.line, self.redact) or NO_TEXT_COMMAND
        took = self.clock() - state.began
        when = time.strftime("%H:%M:%S", time.localtime(self.now()))
        # For the evidence: the exit code, the time and the length of the run, never the
        # arguments of the program.
        self._value_notes[entry.name] = (
            f"exit code {run.code}; last run at {when}, took {took:.1f} s; message: {text}"
        )
        if run.code == 0:
            state.fails = 0
            signals.append(Signal(source=SOURCE, subject=entry.name, status=SignalStatus.OK))
            return signals
        state.fails += 1
        if state.fails < FAILS_TOLD:
            return signals
        severity = Severity.MINOR if run.code == 1 else (entry.severity or Severity.CRITICAL)
        signals.append(
            Signal(
                source=SOURCE,
                subject=entry.name,
                status=SignalStatus.FAILING,
                severity=severity,
                message=text,
            )
        )
        return signals

    @property
    def untrusted_programs(self) -> list[str]:
        """Programs that are not started, because their rights are not safe (for the page)."""
        return sorted(self._untrusted)

    @property
    def silent_programs(self) -> list[str]:
        """Programs that gave no answer in a row, and are told so (for the page)."""
        return sorted(
            entry.name for entry in self.commands if self._program[entry.name].silent >= SILENT_TOLD
        )

    async def stop_programs(self) -> None:
        """At a stop: the programs that run are cancelled and awaited; each one ends its
        group, so nothing is left behind."""
        tasks = [p.task for p in self._program.values() if p.task is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def _once(self, text: str) -> None:
        if text in self._logged or len(self._logged) >= MAX_LOGGED:
            return
        self._logged.add(text)
        log.warning("checks: %s", text)
