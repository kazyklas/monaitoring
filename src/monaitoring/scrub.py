"""Redact the rows an older version stored, with the rules of this one.

Runs once per migration that asks for it (v9, v13), which leaves two marks. "redact" is removed
when every table is done, "vacuum" when the file has been written anew without the old bytes.
Cleaning a clean row changes nothing, so a restart in the middle simply starts again; a failed
VACUUM (disk full) is retried alone.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from collections.abc import Callable, Iterator

from .models import fingerprint, incident_title
from .redact import Redactor
from .store import Store

log = logging.getLogger(__name__)

ROWS = "redact"
FILE = "vacuum"
BATCH = 100  # rows read at once
SLICE_S = 0.02  # work between two turns of the event loop
PAUSE_S = 0.01


def _json(redact: Redactor, raw: str) -> str:
    value = json.loads(raw)
    clean = redact.data(value)
    return raw if clean == value else json.dumps(clean)


def _incident(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    """Title and fingerprint are composed again from the first signal, as the engine did: the
    stored title is cut at 200 characters, possibly in the middle of a secret."""
    first = store.first_signal(row["id"])
    if first is None:
        return {"title": redact(row["title"]), "fingerprint": redact(row["fingerprint"])}
    message = redact(first["message"])
    title = incident_title(first["subject"], message)
    old = incident_title(first["subject"], first["message"])
    cut = row["title"].endswith("…")  # a cut title can end in the middle of a secret
    if message == first["message"] or (not cut and row["title"] != old):
        # Nothing to clean in the first signal (or a run before a restart already did it),
        # or the title has since followed another problem: go by the stored title itself.
        title = redact.around(row["title"], [first["subject"]])
        if message == first["message"] and title == row["title"]:
            return {}
    return {
        "title": title,
        "fingerprint": fingerprint(first["source"], first["subject"], message),
    }


def _signal(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    message = redact(row["message"])
    out = {"message": message, "details": _json(redact, row["details"])}
    if message != row["message"]:
        out["fingerprint"] = fingerprint(row["source"], row["subject"], message)
    return out


def _subject(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    return {"last_message": redact(row["last_message"])}


def _notification(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    payload = json.loads(row["payload"])
    subjects: list[str] = []
    clean = None
    if row["incident_id"] is not None:
        subjects = [s for _key, s, _failing in store.subjects_of(row["incident_id"])]
        clean = store.get_incident(row["incident_id"])
    new = {
        k: v if k == "affected" else redact.data(v)  # `affected` holds subjects
        for k, v in payload.items()
        if k not in ("title", "fingerprint")
    }
    if "title" in payload:
        new["title"] = redact.around(payload["title"], subjects)
    if "fingerprint" in payload and clean is not None:
        new["fingerprint"] = clean.fingerprint
    out = {
        "title": redact.around(row["title"], subjects),
        "body": redact.around(row["body"], subjects),
    }
    if new != payload:
        out["payload"] = json.dumps(new)
    if row["last_error"]:
        out["last_error"] = redact(row["last_error"])
    return out


def _digest(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    subjects = [subject for _key, subject in store.subject_keys()]
    return {
        "title": redact.around(row["title"], subjects),
        "body": redact.around(row["body"], subjects),
        "data": _json(redact, row["data"]),
    }


def _evidence(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    subjects = [s for _key, s, _failing in store.subjects_of(row["incident_id"])]
    return {"content": redact.around(row["content"], subjects)}


def _message(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    return {"text": redact(row["text"])}


def _note(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    return {"text": redact(row["text"])}


def _diagnosis(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    out = {"error": redact(row["error"])} if row["error"] else {}
    for column in ("result", "tool_calls", "quote_check"):
        if row[column]:
            value = json.loads(row[column])
            affected = value.get("affected") if isinstance(value, dict) else None
            clean = redact.data(value)
            if affected is not None:
                clean["affected"] = affected  # holds subjects
            out[column] = row[column] if clean == value else json.dumps(clean)
    return out


def _probe(store: Store, redact: Redactor, row: sqlite3.Row) -> dict[str, str]:
    return {"error": redact(row["error"])}


Clean = Callable[[Store, Redactor, sqlite3.Row], dict[str, str]]

# Incidents first: the notifications take their fingerprint from them.
TABLES: tuple[tuple[str, str, Clean], ...] = (
    ("incidents", "1", _incident),
    ("notifications", "1", _notification),
    ("signals", "1", _signal),
    ("incident_subjects", "1", _subject),
    ("digests", "1", _digest),
    ("evidence", "1", _evidence),
    ("messages", "1", _message),
    ("diagnoses", "1", _diagnosis),
    ("owner_notes", "1", _note),
    ("probe_results", "error IS NOT NULL", _probe),
)


def _batches(
    store: Store, redactor: Callable[[], Redactor], table: str, where: str, clean: Clean
) -> Iterator[None]:
    after = 0
    while rows := store.rows_after(table, after, BATCH, where):
        rewrites: list[tuple[int, dict[str, str]]] = []
        started = time.monotonic()
        for row in rows:
            after = row["row_id"]
            try:
                values = clean(store, redactor(), row)
                changed = {k: v for k, v in values.items() if v != row[k]}
                if changed:
                    rewrites.append((after, changed))
            except Exception as exc:  # one damaged row must not keep the others unclean
                log.warning("redact: %s row %d skipped (%s)", table, after, type(exc).__name__)
            if time.monotonic() - started >= SLICE_S:
                break  # the rest is read again, so no stale row is written after the pause
        store.rewrite_rows(table, rewrites)
        yield


def scrub_live(store: Store, redact: Redactor) -> None:
    """The part that cannot wait: incident titles go into new pushes, and waiting pushes are
    sent as soon as the outbox starts. Both are small."""
    if not store.cleanup_pending(ROWS):
        return
    store.overwrite_deleted()
    for table, where, clean in (
        ("incidents", "1", _incident),
        ("notifications", "state='pending'", _notification),
    ):
        for _ in _batches(store, lambda: redact, table, where, clean):
            pass


async def scrub_history(store: Store, redactor: Callable[[], Redactor]) -> None:
    """Everything else, a slice at a time, so detectors and the API keep running. The VACUUM at
    the end does hold them up, once."""
    try:
        if store.cleanup_pending(ROWS):
            store.overwrite_deleted()
            for table, where, clean in TABLES:
                for _ in _batches(store, redactor, table, where, clean):
                    await asyncio.sleep(PAUSE_S)
            store.finish_cleanup(ROWS)
            log.info("redact: stored rows of older versions are cleaned")
        if store.cleanup_pending(FILE):
            store.vacuum()
            store.finish_cleanup(FILE)
    except Exception:  # still marked, so the next start tries again
        log.exception("redact: cleaning old rows failed; old text may still be in the database")
