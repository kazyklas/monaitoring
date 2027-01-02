""" "Was this right?" and "What was it?" (owner.py): kept, and used the next time."""

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from monaitoring import owner
from monaitoring.config import Config
from monaitoring.context_window import LOG_CHARS
from monaitoring.engine import Event, EventKind
from monaitoring.evidence import bundle_text, fit
from monaitoring.models import Incident, Severity, fingerprint
from monaitoring.notifiers import render
from monaitoring.store import MIGRATIONS, Store, _split

from .conftest import live_server
from .test_ai_limit import bodies, many, running, until
from .test_diagnosis import Hits, config, failing, mon, settle
from .test_together import Common

T0 = datetime(2026, 1, 3, 12, tzinfo=UTC)
PASSWORD = "h" * 20


def problem(
    store: Store, subject: str = "nas", message: str = "no route", days: float = 0
) -> Incident:
    return store.create_incident(
        fingerprint=fingerprint("probe", subject, message),
        title=f"{subject}: {message}",
        severity=Severity.MAJOR,
        opened_at=T0 + timedelta(days=days),
        key=f"probe:{subject}",
        subject=subject,
        message=message,
        cause_marker=None,
        user_state=None,
    )


def explained(store: Store, incident: Incident, cause: str, verdict: str | None = None) -> int:
    ident = store.start_diagnosis(incident.id, 1, "openai", "home-model", incident.opened_at)
    store.finish_diagnosis(
        ident, status="done", duration_ms=1, result={"summary": "s", "probable_cause": cause}
    )
    store.set_verdict([ident], verdict)
    return ident


def test_an_older_database_gets_the_places_for_the_answers(tmp_path: Path) -> None:
    path = tmp_path / "m.db"
    conn = sqlite3.connect(path)
    for step in MIGRATIONS[:22]:
        for statement in _split(step):
            conn.execute(statement)
    conn.execute("PRAGMA user_version=22")
    conn.commit()
    conn.close()

    store = Store(path)
    incident = problem(store)
    explained(store, incident, "the plug", "right")
    store.set_owner_note([incident.id], "the plug was loose")
    assert store.diagnoses_for(incident.id)[0].verdict == "right"
    # Deleted with the incident.
    with store._tx() as c:
        c.execute("DELETE FROM incidents")
    assert store.owner_note(incident.id) == ""


async def test_answering_and_writing_down_what_it_was(tmp_path: Path) -> None:
    (tmp_path / "secret").write_text(PASSWORD)
    cfg = Config.model_validate(
        {"server": {"state_dir": str(tmp_path)}, "redact": {"files": [str(tmp_path / "secret")]}}
    )
    async with live_server(cfg) as live, httpx.AsyncClient(base_url=live.url) as c:
        store = live.monitor.store
        incident, other = problem(store), problem(store, "router")
        ident = explained(store, incident, "the disk is full")
        running_one = store.start_diagnosis(incident.id, 1, "openai", "home-model", T0)
        url = f"/api/incidents/{incident.id}"
        auth = {"Authorization": f"Bearer {live.token('admin-token')}"}

        async def answer(verdict: str | None, at: str = url, one: int = ident) -> httpx.Response:
            return await c.post(
                f"{at}/diagnoses/{one}/verdict", json={"verdict": verdict}, headers=auth
            )

        for verdict in ("right", "wrong", None):
            assert (await answer(verdict)).status_code == 204
            assert (await c.get(url)).json()["diagnoses"][0]["verdict"] == verdict
        refused = await answer("right", f"/api/incidents/{other.id}")
        assert refused.status_code == 404 and "no such explanation" in refused.json()["detail"]
        refused = await answer("right", one=running_one)
        assert refused.status_code == 409 and "finished" in refused.json()["detail"]
        for path, body in (
            (f"{url}/diagnoses/{ident}/verdict", {"verdict": "right"}),
            (f"{url}/note", {"text": "x"}),
        ):
            assert (await c.post(path, json=body)).status_code == 401

        text = f"The plug.\nThe password was {PASSWORD}"
        assert (await c.post(f"{url}/note", json={"text": text}, headers=auth)).status_code == 204
        note = (await c.get(url)).json()["owner_note"]
        assert note.startswith("The plug.\n") and PASSWORD not in note
        assert PASSWORD not in store.owner_note(incident.id)
        # Private: in the details of this problem only.
        assert "The plug" not in (await c.get("/api/incidents")).text
        assert "The plug" not in (await c.get("/metrics")).text
        too_long = await c.post(f"{url}/note", json={"text": "a" * 501}, headers=auth)
        assert too_long.status_code == 422
        await c.post(f"{url}/note", json={"text": "  "}, headers=auth)
        assert (await c.get(url)).json()["owner_note"] == ""


def test_last_time_is_the_newest_older_one_that_has_something_to_say() -> None:
    store = Store(":memory:")
    written = problem(store, days=0)
    store.set_owner_note([written.id], "the router's power supply")
    called_right = problem(store, days=1)
    explained(store, called_right, "the cable", "right")
    wrong = problem(store, days=2)
    explained(store, wrong, "a full disk", "wrong")
    problem(store, days=3)  # nothing said
    other = problem(store, message="timed out", days=4)
    store.set_owner_note([other.id], "another message, another problem")
    now = problem(store, days=5)

    found = owner.last_time(store, now)
    assert found is not None and (found.incident_id, found.text) == (called_right.id, "the cable")
    store.set_owner_note([called_right.id], "I tripped over the cable")
    found = owner.last_time(store, now)
    assert found is not None and found.text == "I tripped over the cable"
    assert owner.last_time(store, written) is None


def test_the_first_message_ends_with_last_time() -> None:
    store = Store(":memory:")
    old = problem(store)
    store.set_owner_note([old.id], "the power supply\nof the router " + "x" * 300)
    now = problem(store, days=1)
    line = owner.message_line(store, str, now, T0, again=False)
    assert line.startswith("Last time (3 January): the power supply of the router x")
    assert len(line.split(": ", 1)[1]) == 200
    assert "(3 January 2026)" in owner.message_line(
        store, str, now, T0 + timedelta(days=400), again=False
    )
    diagnosis = {"summary": "s", "pull_request": "https://git.example.org/x/y/pull/1"}
    opened = Event(EventKind.OPENED, now, notify=True, diagnosis=diagnosis, before=line)
    body = render(opened)[1].split("\n")
    assert body[-2] == line and body[-1].startswith("Proposed fix: ")
    assert render(Event(EventKind.OPENED, now, notify=True, more="Do this.", before=line))[
        1
    ].endswith(f"Do this.\n{line}")
    assert "Last time" not in render(Event(EventKind.ESCALATED, now, notify=True, before=line))[1]
    assert "Last time" not in render(Event(EventKind.OPENED, now, notify=True))[1]
    # Down again: what was written about this very problem counts.
    store.set_owner_note([now.id], "the same again")
    assert owner.message_line(store, str, now, T0, again=True).endswith(": the same again")
    assert "router" in owner.message_line(store, str, now, T0, again=False)


def test_the_ai_is_told_what_the_owner_answered() -> None:
    store = Store(":memory:")
    same = [problem(store, days=n) for n in range(3)]
    for n, incident in enumerate(same):
        explained(store, incident, f"cause {n} " + "c" * 300, "wrong" if n else "right")
    other_message = problem(store, message="timed out", days=3)
    store.set_owner_note([other_message.id], "note about the timeout")
    problem(store, "router", days=4)  # another subject: never
    silent = problem(store, days=5)
    explained(store, silent, "nobody answered this")
    now = problem(store, days=6)
    explained(store, now, "a full disk", "wrong")
    explained(store, now, "a guess without answer")
    store.set_owner_note([now.id], "not the\ndisk")

    text = owner.evidence_text(store, now, str)
    assert text.startswith(
        "## this problem\nan AI's answer that turned out wrong: a full disk\n"
        "what the owner wrote: not the disk\n\n## earlier problems like it\n"
    )
    # Three of them, the same message first; no explanation without an answer.
    assert [line.split()[0] for line in text.splitlines() if line.startswith("#")][2:] == [
        f"#{same[2].id}",
        f"#{same[1].id}",
        f"#{same[0].id}",
    ]
    assert "without answer" not in text and "nobody answered" not in text
    assert "note about the timeout" not in text
    assert max(map(len, text.splitlines())) < 280
    assert owner.evidence_text(store, problem(store, "printer"), str) == ""

    # Its place in a small model's window, however long the log is.
    log = "\n".join(f"2026-01-09T12:00:{n % 60:02d} myhost nas[1]: error {n}" for n in range(5000))
    room = int(8192 * LOG_CHARS / 2)
    fitted = fit({"owner_answers": text, "site_notes": "n" * 9000, "unit_logs": log}, room)
    assert fitted.parts["owner_answers"] == text
    assert len(bundle_text(fitted.parts)) <= room


async def test_one_answer_for_the_problems_of_one_common_question(tmp_path: Path) -> None:
    async with running(config(tmp_path), Hits()) as app:
        m = mon(app)
        m.diagnoser.tiers[1] = Common()
        await many(m, 6)
        store = m.store
        members = store.same_answer(store.diagnoses_for(3)[0])
        assert [problem for _, problem in members] == [1, 2, 3, 4, 5, 6]
        store.set_verdict([ident for ident, _ in members], "right")
        store.set_owner_note(store.explained_together(5), "the breaker")
        assert all(store.owner_note(i) == "the breaker" for i in range(1, 7))
        assert all(store.diagnoses_for(i)[0].verdict == "right" for i in range(1, 7))
        # One answer of the owner, not six.
        assert [(r["verdict"], r["n"]) for r in store.verdict_counts()] == [("right", 1)]
        # The second AI looked at the first one: its text is still about all of them.
        link = {"group": {"first": 1, "count": 6}}
        one = store.start_diagnosis(1, 2, "openai", "big-model", m.now())
        store.finish_diagnosis(one, status="done", duration_ms=1, result=link)
        assert store.explained_together(1) == store.explained_together(4) == [1, 2, 3, 4, 5, 6]
        assert store.same_answer(store.diagnoses_for(1)[-1]) == [(one, 1)]
        # Asked about again on its own, a problem has its own text, and keeps it.
        explained(store, store.get_incident(2), "its certificate")
        assert store.explained_together(2) == [2]
        assert store.explained_together(4) == [1, 3, 4, 5, 6]


async def test_the_problem_that_comes_back_brings_it_along(tmp_path: Path) -> None:
    hits = Hits()
    async with running(config(tmp_path, wait=0), hits) as app:
        m = mon(app)
        m.diagnoser.tiers.clear()
        old = problem(m.store, "finance", "Name or service not known")
        m.store.set_owner_note([old.id], "the router")
        m.engine.resolve_by_hand(old.id, T0)
        await m.emit(failing())
        await settle(m)
        await until(lambda: bool(hits.bodies))
        assert bodies(hits)[0].endswith("\nLast time (3 January 2026): the router")
