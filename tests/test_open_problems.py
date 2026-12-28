"""A new notifier hears about the problems that are already open (issue #153), and a problem that
becomes worse is told whole to a channel that did not hear of it yet (#310)."""

import asyncio
import json
import sqlite3
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring import app as app_mod
from monaitoring.app import Monitor
from monaitoring.config import Config
from monaitoring.models import Severity, Signal, SignalStatus, utcnow
from monaitoring.store import MIGRATIONS, Store, _split

from .helpers import baseline_signal

SLACK: dict[str, Any] = {"type": "slack", "url": "https://slack.test/x"}
NTFY: dict[str, Any] = {"type": "ntfy", "url": "https://ntfy.test/topic"}
HOOK: dict[str, Any] = {"type": "webhook", "url": "https://hook.test/x"}
PAGER: dict[str, Any] = {"type": "pagerduty", "token": "t" * 32}
LIST = "open right now"


class World:
    """One state directory and database, fake services, and a clock the test moves. Each
    `start()` is a new run of monaitoring on them."""

    def __init__(self, tmp_path: Path, db: str = "m.db") -> None:
        self.path = tmp_path
        self.store = Store(tmp_path / db)
        self.code: dict[str, int] = {}  # by host; 200 without an entry
        self.got: list[tuple[str, dict[str, Any]]] = []  # accepted requests
        self.tried: list[str] = []  # the host of every request
        self.during: Callable[[], None] | None = None  # runs while a request is on its way
        self.t = utcnow()
        self.m: Monitor

    def handler(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        self.tried.append(host)
        if self.during is not None:
            during, self.during = self.during, None
            during()
        code = self.code.get(host, 200)
        if code < 300:
            self.got.append((host, json.loads(request.content)))
        return httpx.Response(202 if host == "events.pagerduty.com" and code == 200 else code)

    def start(self, *notify: dict[str, Any], **extra: Any) -> Monitor:
        config = Config.model_validate(
            {"server": {"state_dir": str(self.path)}, "notify": list(notify)} | extra
        )
        client = httpx.AsyncClient(transport=httpx.MockTransport(self.handler))
        self.m = Monitor(config, self.store, client)
        self.m.outbox.sync()
        self.store.release_waiting(self.t)
        return self.m

    async def signal(self, subject: str, ok: bool = False, severity: str = "major") -> None:
        await self.m.emit(
            Signal(
                source="probe",
                subject=subject,
                status=SignalStatus.OK if ok else SignalStatus.FAILING,
                message="it broke",
                severity=Severity(severity),
                ts=self.t,
            )
        )

    async def run(self, seconds: float = 120, step: float = 15) -> None:
        """What the sweep and the outbox do over this time, after the first minute."""
        self.m._lists_from = 0
        end = self.t + timedelta(seconds=seconds)
        while self.t < end:
            self.t += timedelta(seconds=step)
            for event in self.m.engine.sweep(self.t):
                self.m.dispatch(event)
            self.m.tell_new_notifiers(self.t)
            await self.m.outbox.deliver_pending(self.t)

    def titles(self, host: str) -> list[str]:
        return [str(body.get("title") or body.get("text")) for h, body in self.got if h == host]

    def pages(self) -> list[tuple[str, str]]:
        return [
            (body["event_action"], body["dedup_key"].rsplit(":", 2)[1])
            for h, body in self.got
            if h == "events.pagerduty.com"
        ]

    def unheard(self) -> int:
        return len(self.store._all("SELECT * FROM unheard"))


async def broken_slack(world: World, *subjects: str) -> None:
    world.code["slack.test"] = 404
    world.start(SLACK)
    for subject in subjects:
        await world.signal(subject)
    await world.run()


async def test_a_replaced_channel_gets_the_open_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Through the real sweep loop."""
    monkeypatch.setattr(app_mod, "SWEEP_INTERVAL_S", 0.01)
    monkeypatch.setattr(app_mod, "LIST_AFTER_S", 0)
    world = World(tmp_path)
    await broken_slack(world, "svc1")
    world.start(NTFY)
    sweep = asyncio.create_task(world.m.sweep_forever())
    try:
        async with asyncio.timeout(20):
            while not world.got:
                await asyncio.sleep(0.02)
                await world.m.outbox.deliver_pending()
    finally:
        sweep.cancel()
        await asyncio.gather(sweep, return_exceptions=True)
    assert world.titles("ntfy.test") == ["1 problem is open right now"]


async def test_one_list_then_nothing_then_one_recovery(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "svc1")
    world.start(NTFY)
    await world.run()
    assert world.titles("ntfy.test") == ["1 problem is open right now"]
    assert world.unheard() == 0
    body = world.got[0][1]["message"]
    assert body.splitlines()[-1] == (
        "You get this list because this channel is new, or its settings changed."
        " Details are in the dashboard."
    )
    assert "svc1" in body
    world.start(NTFY)
    await world.run(3600)
    assert len(world.got) == 1
    await world.signal("svc1", ok=True)
    await world.run(3600)
    assert [t.split(":")[0] for t in world.titles("ntfy.test")[1:]] == ["Recovered"]


async def test_the_first_entry_gets_all_open_problems(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start()
    await world.signal("a")
    await world.signal("b", severity="critical")
    await world.run()
    world.start(NTFY)
    await world.run()
    [(_, message)] = world.got
    assert message["title"] == "2 problems are open right now"
    assert message["priority"] == 5  # urgent: one is critical
    assert message["message"].splitlines()[:2] == ["b: it broke", "a: it broke"]


async def test_only_the_new_channels_are_told(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start(NTFY)
    await world.signal("a")
    await world.signal("b", severity="critical")
    await world.signal("c", severity="minor")
    await world.run()
    before = len(world.got)
    world.start(NTFY, HOOK, PAGER)
    await world.run()
    new = world.got[before:]
    assert [h for h, _ in new].count("hook.test") == 1
    assert not [h for h, _ in new if h == "ntfy.test"]
    hook = next(body for h, body in new if h == "hook.test")
    assert hook["event"] == "open_problems"
    assert [i["severity"] for i in hook["incident"]["incidents"]] == ["critical", "major", "minor"]
    assert sorted(world.pages()) == [("trigger", "1"), ("trigger", "2")]
    for subject in "abc":
        await world.signal(subject, ok=True)
    await world.run(3600)
    assert sorted(world.pages()) == [
        ("resolve", "1"),
        ("resolve", "2"),
        ("trigger", "1"),
        ("trigger", "2"),
    ]
    assert len([t for t in world.titles("hook.test") if t.startswith("Recovered")]) == 3


async def test_a_topic_with_a_typing_error(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start({"type": "ntfy", "url": "https://ntfy.test/tpyo"})
    await world.signal("a")
    await world.run()  # accepted, and nobody reads it
    world.start(NTFY)
    await world.run(3600)
    assert world.titles("ntfy.test")[1:] == ["1 problem is open right now"]


@pytest.mark.parametrize("wait", [0, 3600])
async def test_a_corrected_address_with_a_waiting_alert(tmp_path: Path, wait: int) -> None:
    world = World(tmp_path)
    world.code["wrong.test"] = 500
    world.start({"type": "ntfy", "url": "https://wrong.test/topic"})
    await world.signal("a")
    await world.run(60 + wait)
    world.start(NTFY)
    await world.run(3600)
    assert world.titles("ntfy.test") == ["a: it broke"]


async def test_a_waiting_start_up_summary_is_not_told_twice(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.code["wrong.test"] = 500
    world.start({"type": "ntfy", "url": "https://wrong.test/topic"})
    for subject in ("a.service", "b.service"):
        await world.m.emit(
            Signal(source="systemd", subject=subject, status=SignalStatus.FAILING, baseline=True)
        )
    await world.run()
    world.start(NTFY)
    await world.run(3600)
    assert world.titles("ntfy.test") == ["2 units were already failed when monaitoring started"]


async def test_the_same_channel_is_not_new(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start(NTFY, HOOK)
    await world.signal("a")
    await world.run()
    before = len(world.got)
    for notify in (
        (NTFY | {"name": "phone"}, HOOK),
        (HOOK, NTFY | {"name": "phone"}),
        (HOOK | {"timeout_s": 20}, NTFY | {"name": "phone", "min_severity": "critical"}),
        (HOOK, NTFY),
    ):
        world.start(*notify)
        await world.run(600)
    assert len(world.got) == before


async def test_without_the_key_file_nobody_is_called_new(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start(NTFY)
    await world.signal("a")
    await world.run()
    (tmp_path / "notifier-key").write_bytes(b"\xff\xfe")  # cannot be read as a key
    world.start(NTFY | {"url": "https://ntfy.test/other"})
    await world.run(600)
    assert len(world.got) == 1


async def test_it_ends_before_the_list_is_written(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.start(NTFY)
    await world.signal("a", ok=True)
    await world.run(3600)
    assert world.got == []


async def test_the_list_is_true_when_the_channel_comes_back(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a", "b")
    world.code["ntfy.test"] = 503
    world.start(NTFY)
    await world.run()
    await world.signal("a", ok=True)
    await world.run(3600)
    del world.code["ntfy.test"]
    await world.run(600)
    [(_, message)] = world.got
    assert message["title"] == "1 problem is open right now"
    assert "a: it" not in message["message"]
    await world.signal("b", ok=True)
    await world.run(3600)
    assert [t.split(":")[0] for t in world.titles("ntfy.test")[1:]] == ["Recovered"]


async def test_all_is_over_when_the_channel_comes_back(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.code["ntfy.test"] = 503
    world.start(NTFY)
    await world.run()
    await world.signal("a", ok=True)
    await world.run(3600)
    del world.code["ntfy.test"]
    await world.run(3600)
    assert world.got == []
    assert world.store.pending_count() == 0


@pytest.mark.parametrize("cannot_save", [False, True])
async def test_it_recovers_while_the_list_is_on_its_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cannot_save: bool
) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.start(HOOK)
    if cannot_save:
        real = world.store.mark_list_sent
        failures = [sqlite3.OperationalError("database or disk is full")]

        def mark(*args: Any) -> None:
            if failures:
                raise failures.pop()
            real(*args)

        monkeypatch.setattr(world.store, "mark_list_sent", mark)

    def recovers() -> None:
        # What the engine does while the request is out: recovered, and told to the others.
        world.store._conn.execute(
            "UPDATE incidents SET state='recovered', user_state='recovered', recovered_at=?",
            (world.t.isoformat(),),
        )

    world.during = recovers
    await world.run(600)
    assert [b["event"] for _, b in world.got] == ["open_problems", "recovered"]
    assert world.unheard() == 0


@pytest.mark.parametrize("moment", ["after the sync", "with the list waiting"])
async def test_a_crash_does_not_lose_the_list(tmp_path: Path, moment: str) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.start(NTFY)
    if moment == "with the list waiting":
        world.m.tell_new_notifiers(world.t + timedelta(hours=1))
        world.m._lists_from = 0
        world.m.tell_new_notifiers(world.t)
        assert world.store.pending_count() == 1
    world.start(NTFY)  # nothing was closed
    await world.run(3600)
    assert world.titles("ntfy.test") == ["1 problem is open right now"]


async def test_no_list_in_the_first_minute_or_while_settling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.start(NTFY)
    world.m.tell_new_notifiers(world.t)
    assert world.store.pending_count() == 0
    world.m._lists_from = 0
    monkeypatch.setattr(world.m.settle, "holding", lambda now: True)
    world.m.tell_new_notifiers(world.t)
    assert world.store.pending_count() == 0


async def test_a_muted_incident_is_listed_when_the_mute_ends(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.store.mute_incident(1, world.t + timedelta(hours=1))
    world.start(NTFY)
    await world.run(1800)
    assert world.got == []
    await world.run(3600)
    assert world.titles("ntfy.test") == ["1 problem is open right now"]


async def test_a_webhook_that_refuses_the_list(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.code["hook.test"] = 400
    world.start(HOOK, notify_rules={"remind_major": []})
    await world.run(3600)
    assert world.tried.count("hook.test") == 1
    del world.code["hook.test"]
    await world.signal("b")
    await world.run(3600)
    assert world.titles("hook.test") == ["b: it broke"]
    await world.run(86400, step=600)
    assert world.titles("hook.test")[1:] == ["1 problem is open right now"]


async def test_a_corrected_address_does_not_wait_a_day(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")
    world.code["hook.test"] = 400
    world.start(HOOK)
    await world.run()
    world.start(HOOK | {"url": "https://right.test/x"})
    await world.run()
    assert world.titles("right.test") == ["1 problem is open right now"]


async def test_many_open_problems(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start()
    for n in range(25):
        await world.signal(f"service-{n:02}-" + "long" * 60)
    world.start(NTFY, HOOK)
    await world.run()
    message = next(b for h, b in world.got if h == "ntfy.test")
    lines = message["message"].splitlines()
    assert message["title"] == "25 problems are open right now"
    assert len(lines) == 22 and lines[20] == "and 5 more"
    assert max(len(line) for line in lines[:21]) <= 90  # the incidents; then the reason
    hook = next(b for h, b in world.got if h == "hook.test")
    assert len(hook["incident"]["incidents"]) == 25


async def test_rows_follow_names_that_swap_and_go_with_a_removed_entry(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start()
    await world.signal("a")
    one = NTFY | {"name": "one", "min_severity": "critical"}
    two = HOOK | {"name": "two", "min_severity": "critical"}
    world.start(one, two)
    assert world.unheard() == 2
    world.start(one | {"name": "two"}, two | {"name": "one"})
    assert world.unheard() == 2
    world.start(one)
    assert world.unheard() == 1
    world.start()
    assert world.unheard() == 0


async def test_rows_of_closed_incidents_are_pruned(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start()
    await world.signal("a")
    world.start(NTFY | {"min_severity": "critical"})
    await world.signal("a", ok=True)
    await world.run(7200, step=60)
    assert world.unheard() == 1
    world.store.prune(world.t, probe_days=1, probe_hourly_days=1, incident_days=30)
    assert world.unheard() == 0


@pytest.mark.parametrize("version", [10, 11])
async def test_an_update_tells_nobody(tmp_path: Path, version: int) -> None:
    """Version 10 is older than the table `notifiers` (rows are called `ntfy:0`)."""
    world = World(tmp_path)
    world.start(NTFY)
    await world.signal("a")
    await world.run()
    world.store.close()
    old = sqlite3.connect(tmp_path / "old.db")
    for step in MIGRATIONS[:version]:
        for statement in _split(step):
            old.execute(statement)
    old.execute("ATTACH ? AS now", (str(tmp_path / "m.db"),))
    tables = ["incidents", "incident_subjects", "signals", "notifications"]
    for table in tables + (["notifiers"] if version == 11 else []):
        columns = ",".join(r[1] for r in old.execute(f"PRAGMA main.table_info({table})"))
        old.execute(f"INSERT INTO main.{table}({columns}) SELECT {columns} FROM now.{table}")
    if version == 10:
        old.execute("UPDATE notifications SET notifier='ntfy:0'")
    old.execute(f"PRAGMA main.user_version={version}")
    old.commit()
    old.close()
    later = World(tmp_path, "old.db")
    later.t = world.t
    later.start(NTFY)
    await later.run(3600)
    assert later.got == [] and later.unheard() == 0
    assert later.store.schema_version() == len(MIGRATIONS)


async def test_matrix_takes_a_changed_list_as_a_new_message(tmp_path: Path) -> None:
    """A try may arrive although no answer does: under the same transaction id the server
    would drop the new text of the next one."""
    world = World(tmp_path)
    await broken_slack(world, "a", "b")
    sent: list[tuple[str, str]] = []  # (transaction id, text)
    answer = [503]

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request.url.path.rsplit("/", 1)[1], json.loads(request.content)["body"]))
        return httpx.Response(answer[0], json={})

    world.handler = handler  # type: ignore[method-assign]
    world.start(
        {
            "type": "matrix",
            "url": "https://matrix.test",
            "token": "t" * 20,
            "room_id": "!room:matrix.test",
        }
    )
    await world.run(120)
    await world.signal("a", ok=True)
    answer[0] = 200
    await world.run(3600)
    ids_by_text: dict[str, set[str]] = {}
    for txn, text in sent:
        if "open right now" in text:
            ids_by_text.setdefault(text.split("\n")[0], set()).add(txn)
    two, one = ids_by_text.values()
    assert len(two) == 1 and len(one) == 1 and two != one


def list_row(world: World) -> sqlite3.Row:
    [row] = world.store._all(
        "SELECT * FROM notifications WHERE kind='open_problems' AND state='sent'"
    )
    return row


@pytest.mark.parametrize("cannot_save", [False, True])
async def test_the_stored_row_says_what_was_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cannot_save: bool
) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a", "b")
    world.code["ntfy.test"] = 503
    world.start(NTFY)
    await world.run()
    await world.signal("a", ok=True)
    if cannot_save:
        real = world.store.mark_list_sent
        failures = [sqlite3.OperationalError("database or disk is full")]

        def mark(*args: Any) -> None:
            if failures:
                raise failures.pop()
            real(*args)

        monkeypatch.setattr(world.store, "mark_list_sent", mark)
    del world.code["ntfy.test"]
    await world.run(3600)
    [(_, message)] = world.got
    row = list_row(world)
    assert (row["title"], row["body"]) == (message["title"], message["message"])
    assert row["title"] == "1 problem is open right now" and "a: it" not in row["body"]
    assert [i["title"] for i in json.loads(row["payload"])["incidents"]] == ["b: it broke"]


async def test_the_stored_row_has_the_short_form(tmp_path: Path) -> None:
    world = World(tmp_path)
    await broken_slack(world, "a")

    def handler(request: httpx.Request) -> httpx.Response:
        full = "open right now" in request.content.decode() and b"new, or" in request.content
        return httpx.Response(400 if full else 200)

    world.handler = handler  # type: ignore[method-assign]
    world.start(NTFY)
    await world.run()
    row = list_row(world)
    assert row["body"] == "The details are in monaitoring."
    assert world.unheard() == 0


async def test_the_list_has_the_title_of_the_moment_it_is_sent(tmp_path: Path) -> None:
    """A kill that names the program retitles an incident and sends no message of its own."""
    world = World(tmp_path)
    world.code["slack.test"] = 404
    world.start(SLACK)

    async def join(source: str, subject: str, message: str, headline: bool) -> None:
        await world.m.emit(
            Signal(
                source=source,
                subject=subject,
                status=SignalStatus.FAILING,
                message=message,
                cause_marker="oom",
                headline=headline,
                ts=world.t,
            )
        )

    await join("journal", "web.service", "Out of memory", False)
    await world.run()
    world.code["ntfy.test"] = 503
    world.start(NTFY)
    await world.run()
    await join("kernel", "worker", "killed for lack of memory", True)
    del world.code["ntfy.test"]
    await world.run(600)
    [(_, message)] = world.got
    assert message["message"].splitlines()[0] == "worker: killed for lack of memory"


@pytest.mark.parametrize("back", [False, True])
async def test_worse_is_said_whole_when_the_first_message_did_not_get_through(
    tmp_path: Path, back: bool
) -> None:
    """It was only "Worse: ...", in the place of the message that had failed."""
    world = World(tmp_path)
    world.start(NTFY, HOOK)
    if back:  # the last word was "Recovered"
        await world.signal("a")
        await world.run()
        await world.signal("a", ok=True)
        await world.run(300)
        world.got.clear()
    world.code = {"ntfy.test": 503, "hook.test": 503}
    await world.signal("a")
    await world.run(60)
    await world.signal("a", severity="critical")
    await world.run(30)
    world.code.clear()
    await world.run(600)
    [message] = [body for host, body in world.got if host == "ntfy.test"]
    assert message["title"] == ("Down again: " if back else "") + "a: it broke"
    assert message["priority"] == 5
    events = [body["event"] for host, body in world.got if host == "hook.test"]
    assert events == ["reopened" if back else "opened", "escalated"]  # a program gets both


async def test_a_channel_for_critical_problems_hears_all_of_it(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start(NTFY, HOOK | {"min_severity": "critical"})
    await world.signal("a")
    await world.run()
    await world.signal("a", severity="critical")
    await world.run()
    assert world.titles("ntfy.test") == ["a: it broke", "Worse: a: it broke"]
    assert [body["event"] for host, body in world.got if host == "hook.test"] == ["opened"]


@pytest.mark.parametrize("told", ["by the list", "at the start"])
async def test_a_problem_that_a_summary_named_is_known(tmp_path: Path, told: str) -> None:
    world = World(tmp_path)

    async def unit(name: str, **changed: Any) -> None:
        changed["ts"] = world.t
        await world.m.emit(baseline_signal(name).model_copy(update=changed))

    world.start(*[NTFY] if told == "at the start" else [])
    await unit("a.service")
    await unit("b.service")
    await world.run()
    world.start(NTFY)
    await world.run()
    assert len(world.got) == 1
    await unit("b.service", severity=Severity.CRITICAL, baseline=False)
    await world.run()
    assert len(world.got) == 2 and world.titles("ntfy.test")[1].startswith("Worse: b.service: ")


async def test_worse_while_the_first_message_is_on_its_way(tmp_path: Path) -> None:
    world = World(tmp_path)
    world.start(NTFY)

    def worse() -> None:
        [first] = world.m.engine.process(
            Signal(
                source="probe",
                subject="a",
                status=SignalStatus.FAILING,
                message="it broke",
                severity=Severity.CRITICAL,
                ts=world.t,
            )
        )
        world.m.dispatch(first)

    world.during = worse
    await world.signal("a")
    await world.run()
    assert world.titles("ntfy.test") == ["a: it broke", "Worse: a: it broke"]
