"""The notice of a newer release of monaitoring (issue #96, step 7). Asked over a real HTTP
server on this computer, never at GitHub."""

from __future__ import annotations

import json
import socket
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from monaitoring import coverage, digest
from monaitoring.config import Config
from monaitoring.newversion import META, NewVersion, plain, read_answer
from monaitoring.store import Store

NOW = datetime(2027, 1, 2, 12, tzinfo=UTC)
Route = tuple[int, bytes, dict[str, str]]


def release(tag: str, **extra: Any) -> bytes:
    return json.dumps({"tag_name": tag, "draft": False, "prerelease": False} | extra).encode()


@pytest.fixture
def server() -> Iterator[tuple[str, list[dict[str, str]], dict[str, Route]]]:
    """(address, the requests that came, the answer for each path)."""
    asked: list[dict[str, str]] = []
    routes: dict[str, Route] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            asked.append({name.lower(): value for name, value in self.headers.items()})
            status, body, headers = routes.get(self.path, (404, b"{}", {}))
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:  # the test output stays clean
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}", asked, routes
    finally:
        httpd.shutdown()
        httpd.server_close()


def closed_port() -> str:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return f"http://127.0.0.1:{port}/releases/latest"  # nothing listens there any more


def make(store: Store, url: str, running: str, clock: list[datetime], **options: Any) -> NewVersion:
    return NewVersion(
        store,
        url=url,
        running=running,
        now=lambda: clock[0],
        first_s=lambda: 600.0,
        **options,
    )


def test_only_a_tag_like_a_version_is_a_release() -> None:
    found = read_answer(release("v0.10.0"))
    assert found is not None and found.version == (0, 10, 0)
    for bad in ("<b>v0.10.0</b>", "0.10.0", "v0.10", "v0.10.0rc1", "v0.10.0-beta"):
        assert read_answer(release(bad)) is None, bad
    assert read_answer(b"<html>maintenance</html>") is None
    assert read_answer(b'{"tag_name": 3}') is None


def test_a_draft_or_a_prerelease_is_no_answer() -> None:
    assert read_answer(release("v0.4.0", draft=True)) is None
    assert read_answer(release("v0.4.0", prerelease=True)) is None


def test_versions_are_compared_as_numbers_and_only_when_plain(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    clock = [NOW]
    url = "http://127.0.0.1:9/releases/latest"  # never asked in this test
    newer = make(store, url, "0.9.1", clock)
    newer.found = read_answer(release("v0.10.0"))
    assert newer.newer is not None  # 0.10.0 is newer than 0.9.1, as text it is not
    same = make(store, url, "0.10.0", clock)
    same.found = read_answer(release("v0.10.0"))
    assert same.newer is None
    assert plain("0.3.1.dev5+g1a2b") is None
    source = make(store, url, "0.3.1.dev5+g1a2b", clock)
    source.found = read_answer(release("v0.9.0"))
    assert source.newer is None and source.notice() is None


async def test_the_question_is_plain_and_the_notice_links_to_the_tag(
    tmp_path: Path, server: tuple[str, list[dict[str, str]], dict[str, Route]]
) -> None:
    address, asked, routes = server
    routes["/releases/latest"] = (200, release("v0.3.1", html_url="https://x.test/"), {})
    store = Store(tmp_path / "m.db")
    clock = [NOW]
    probe = make(store, f"{address}/releases/latest", "0.3.0", clock)
    await probe.ask_if_due()
    assert len(asked) == 1
    assert asked[0]["accept"] == "application/vnd.github+json"
    assert asked[0]["user-agent"] == "monaitoring"  # no version, no host, no id
    assert probe.notice() == {
        "version": "0.3.1",
        "url": "https://github.com/kazyklas/monaitoring/releases/tag/v0.3.1",
        "how": probe.how,
    }
    assert "0.3.1 is available" in probe.line()


def test_the_notice_is_gone_at_once_after_the_update(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    clock = [NOW]
    url = "http://127.0.0.1:9/releases/latest"
    store.set_meta(META, json.dumps({"asked": NOW.isoformat(), "tag": "v0.3.1"}))
    assert make(store, url, "0.3.0", clock).notice() is not None
    updated = make(store, url, "0.3.1", clock)  # started again after the update
    assert updated.notice() is None and updated.line() == "" and updated.why() == ""


async def test_a_bad_answer_is_silent_and_asked_again_the_next_day(
    tmp_path: Path, server: tuple[str, list[dict[str, str]], dict[str, Route]]
) -> None:
    address, asked, routes = server
    routes["/403"] = (403, b"{}", {})
    routes["/redirect"] = (302, b"", {"Location": "http://127.0.0.1:9/"})
    routes["/html"] = (200, b"<html>busy</html>", {})
    routes["/huge"] = (200, b"x" * (2 * 1024 * 1024), {})
    clock = [NOW]
    for number, path in enumerate(("/403", "/redirect", "/html", "/huge")):
        probe = make(Store(tmp_path / f"{number}.db"), f"{address}{path}", "0.3.0", clock)
        await probe.ask_if_due()
        assert probe.notice() is None and probe.failing_since == NOW.date(), path
    failing = make(Store(tmp_path / "closed.db"), closed_port(), "0.3.0", clock)
    await failing.ask_if_due()  # no connection at all: silence, no exception
    assert failing.notice() is None and failing.failing_since == NOW.date()
    assert failing.why().endswith("since 2 January 2027.")

    store = Store(tmp_path / "again.db")
    await make(store, f"{address}/403", "0.3.0", clock).ask_if_due()
    before = len(asked)
    again = make(store, f"{address}/403", "0.3.0", clock)  # a restart on the same day
    await again.ask_if_due()
    assert len(asked) == before and again.failing_since == NOW.date()
    clock[0] = NOW + timedelta(days=1)
    await again.ask_if_due()
    assert len(asked) == before + 1  # tomorrow the question comes back, once


async def test_no_release_yet_is_an_answer(
    tmp_path: Path, server: tuple[str, list[dict[str, str]], dict[str, Route]]
) -> None:
    address, _, routes = server
    routes["/404"] = (404, b'{"message": "Not Found"}', {})
    probe = make(Store(tmp_path / "m.db"), f"{address}/404", "0.3.0", [NOW])
    await probe.ask_if_due()
    assert probe.notice() is None and probe.why() == ""


async def test_a_version_from_source_asks_nothing(
    tmp_path: Path, server: tuple[str, list[dict[str, str]], dict[str, Route]]
) -> None:
    address, asked, _ = server
    probe = make(Store(tmp_path / "m.db"), f"{address}/x", "0.3.1.dev5+g1a2b", [NOW])
    await probe.ask_if_due()
    assert asked == []


def test_the_question_is_off_by_default() -> None:
    assert Config().detectors.upkeep.new_version is False


def test_the_daily_summary_has_one_line_about_a_newer_release(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    store.set_meta(META, json.dumps({"asked": NOW.isoformat(), "tag": "v0.3.1"}))
    found = make(store, "http://127.0.0.1:9/x", "0.3.0", [NOW], nixos=False)
    _, body, _ = digest.build(
        store,
        NOW,
        vitals=None,
        certs={},
        cert_warn_days=14,
        disk_warn_percent=90,
        version_line=found.line(),
    )
    assert body.count("monaitoring 0.3.1 is available.") == 1
    assert found.line() in body


def test_what_is_watched_says_since_when_there_was_no_answer(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    store.set_meta(META, json.dumps({"asked": NOW.isoformat(), "failing_since": "2027-01-01"}))
    stale = make(store, "http://127.0.0.1:9/x", "0.3.0", [NOW])
    upkeep = SimpleNamespace(looked=True, sync=None, offset=None, restart_needed=None, release=None)
    monitor = SimpleNamespace(
        config=Config(),
        upkeep=upkeep,
        updates=None,
        newversion=stale,
        selfwatch=SimpleNamespace(failing=lambda name: False),
    )
    said = coverage._upkeep(monitor)
    assert "a newer version of monaitoring" in said["detail"]
    assert "since 1 January 2027." in said["reason"]
