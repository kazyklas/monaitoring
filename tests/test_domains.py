"""Domain names: the severity steps, the answers of a registry, and what is asked when.

The registries are a small server on 127.0.0.1 (never the real ones). Only `target_problem`
is patched, because it refuses everything that is not https; the address rule has its own test.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest

from monaitoring.config import DomainsDetector as DomainsSettings
from monaitoring.config import NotifyRules
from monaitoring.detectors import domains
from monaitoring.detectors.domains import DomainsDetector, get_json, judge, parse_date, read_answer
from monaitoring.engine import Engine, EventKind
from monaitoring.models import Severity, SignalStatus, asks_no_model
from monaitoring.store import Store

NOW = datetime(2027, 1, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("days", "stop", "renew", "after", "severity"),
    [
        (20, False, False, True, None),  # far away: fine
        (14, False, False, True, Severity.MINOR),  # the warning, 14 days before
        (3, False, False, True, Severity.MAJOR),
        (-1, False, False, True, Severity.CRITICAL),  # the date has passed, and it is answered
        (-1, False, False, False, Severity.MAJOR),  # no answer since the date: not "ran out"
        (-1, False, True, True, None),  # renewed by the registry, waiting for the payment
        (20, True, False, True, Severity.CRITICAL),  # being taken away whatever the date
    ],
)
def test_each_severity_step(
    days: int, stop: bool, renew: bool, after: bool, severity: Severity | None
) -> None:
    expires = NOW + timedelta(days=days)
    found, text = judge(expires, stop, renew, NOW, 14, after)
    assert found is severity
    assert (text == "") is (severity is None)


def test_dates_and_nonsense_from_outside_never_raise() -> None:
    assert parse_date("2027-01-11T04:00:00Z") == datetime(2027, 1, 11, 4, tzinfo=UTC)
    assert parse_date("2027-01-11T05:00:00.5+01:00") == datetime(2027, 1, 11, 4, 0, 0, 500000, UTC)
    assert parse_date("2027-01-11") == datetime(2027, 1, 11, tzinfo=UTC)  # no offset: UTC
    assert parse_date(["2027-01-11"]) is None
    far = judge(datetime(2031, 8, 30, tzinfo=UTC), False, False, NOW, 14, True)
    assert far == (None, "")  # far away: no text at all
    later = judge(
        NOW - timedelta(days=1), False, False, datetime(2031, 8, 30, tzinfo=UTC), 14, True
    )
    assert "ran out on 31 Dec 2026" in later[1]
    assert parse_date("2027-13-45T00:00:00Z") is None
    assert read_answer([1, 2]) == (None, False, False)
    assert read_answer({"events": "x", "status": 5}) == (None, False, False)
    deep = httpx.Response(200, content=b"[" * 100_000)  # nested too deep for json
    assert domains._parsed(deep) is None


async def test_target_problem_refuses_http_and_private_addresses_without_asking() -> None:
    plain = await domains.target_problem("http://rdap.example.org/")
    private = await domains.target_problem("https://127.0.0.1/rdap/")
    assert plain is not None and "https" in plain
    assert private is not None and "not public" in private


class _Registries(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        server: Any = self.server
        server.hits.append(self.path)
        status, body, headers = server.routes.get(self.path, (404, "{}", {}))
        data = body.encode()
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def registries(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Registries)
    server.routes, server.hits = {}, []  # type: ignore[attr-defined]
    base = f"http://127.0.0.1:{server.server_address[1]}/rdap/"
    server.routes["/rdap/dns.json"] = (  # type: ignore[attr-defined]
        200,
        json.dumps({"services": [[["org"], [base]], [["nl"], [base]]]}),
        {},
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(domains, "IANA_URL", f"{base}dns.json")
    monkeypatch.setattr(domains, "GAP_S", 0)
    monkeypatch.setattr(domains, "target_problem", _no_problem)
    yield server
    server.shutdown()
    server.server_close()


async def _no_problem(url: str) -> None:
    return None


def _answer(server: Any, name: str, date: str, status: list[str] | None = None) -> None:
    body = {"events": [{"eventAction": "expiration", "eventDate": date}], "status": status or []}
    server.routes[f"/rdap/domain/{name}"] = (200, json.dumps(body), {})


def _detector(names: list[str], store: Store, now: datetime = NOW) -> DomainsDetector:
    cfg = DomainsSettings(names=names)
    return DomainsDetector(cfg, store, get=get_json, now=lambda: now)


def _domain_hits(server: Any) -> list[str]:
    return [p for p in server.hits if "/domain/" in p]


async def test_a_name_is_asked_once_a_day_and_a_restart_asks_nothing(registries: Any) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-03-01T04:00:00Z")
    found = _detector(["example.org"], store)
    [signal] = await found.check()
    assert (signal.status, signal.subject) == (SignalStatus.OK, "example.org")
    await _detector(["example.org"], store, NOW + timedelta(hours=5)).check()  # same day
    await _detector(["example.org"], store, NOW + timedelta(hours=6)).check()  # a restart
    assert _domain_hits(registries) == ["/rdap/domain/example.org"]
    await _detector(["example.org"], store, NOW + timedelta(days=1, minutes=1)).check()
    assert len(_domain_hits(registries)) == 2


async def test_a_renewal_recovers_and_a_failed_question_keeps_the_last_answer(
    registries: Any,
) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-01-11T04:00:00Z")
    [warning] = await _detector(["example.org"], store).check()
    assert warning.status is SignalStatus.FAILING and warning.severity is Severity.MINOR
    registries.routes["/rdap/domain/example.org"] = (500, "{}", {})
    later = NOW + timedelta(days=1)
    [kept] = await _detector(["example.org"], store, later).check()
    assert kept.status is SignalStatus.FAILING  # a failed question is no renewal
    _answer(registries, "example.org", "2028-01-01T00:00:00Z")
    [renewed] = await _detector(["example.org"], store, later + timedelta(hours=2)).check()
    assert renewed.status is SignalStatus.OK


async def test_a_subdomain_is_asked_without_its_first_part(registries: Any) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-03-01T04:00:00Z")
    [signal] = await _detector(["www.example.org"], store).check()
    assert signal.subject == "www.example.org"
    assert _domain_hits(registries) == [
        "/rdap/domain/www.example.org",
        "/rdap/domain/example.org",
    ]


async def test_an_ending_without_a_server_is_never_asked(registries: Any) -> None:
    store = Store(":memory:")
    found = _detector(["example.de"], store)
    assert await found.check() == []
    assert _domain_hits(registries) == []
    assert "tells nobody" in found.why["example.de"]


async def test_an_answer_without_a_date_is_no_problem(registries: Any) -> None:
    store = Store(":memory:")
    registries.routes["/rdap/domain/example.nl"] = (200, json.dumps({"status": []}), {})
    found = _detector(["example.nl"], store)
    assert await found.check() == []
    assert "does not say" in found.why["example.nl"]


async def test_a_failing_registry_is_asked_after_an_hour_not_at_every_check(
    registries: Any,
) -> None:
    store = Store(":memory:")
    registries.routes["/rdap/domain/example.org"] = (500, "{}", {})
    assert await _detector(["example.org"], store).check() == []
    await _detector(["example.org"], store, NOW + timedelta(minutes=30)).check()
    assert len(_domain_hits(registries)) == 1
    await _detector(["example.org"], store, NOW + timedelta(hours=2)).check()
    assert len(_domain_hits(registries)) == 2


async def test_no_names_means_nothing_is_asked(registries: Any) -> None:
    store = Store(":memory:")
    assert await _detector([], store).check() == []
    assert registries.hits == []


async def test_redirects_end_after_three(registries: Any) -> None:
    registries.routes["/loop"] = (302, "", {"Location": "/loop"})
    url = f"http://127.0.0.1:{registries.server_address[1]}/loop"
    with pytest.raises(domains.Refused, match="too many redirects"):
        await get_json(url)
    assert registries.hits.count("/loop") == domains.MAX_REDIRECTS + 1


async def test_a_name_that_runs_out_is_one_incident_that_recovers(registries: Any) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-01-11T04:00:00Z")
    engine = Engine(store, NotifyRules())
    [warning] = await _detector(["example.org"], store).check()
    (event,) = engine.process(warning)
    assert event.kind is EventKind.OPENED and asks_no_model(event.incident)
    assert event.incident.title.startswith("example.org: runs out in 10 days (11 Jan).")
    _answer(registries, "example.org", "2028-01-01T00:00:00Z")
    [renewed] = await _detector(["example.org"], store, NOW + timedelta(days=1)).check()
    assert [e.kind for e in engine.process(renewed)] == [EventKind.RECOVERED]


def test_a_meta_row_that_is_not_what_we_wrote_is_dropped() -> None:
    text = json.dumps({"names": {"example.org": {"fails": "x"}}, "lists": 5})
    assert domains._load(text) == domains.State()
    assert domains._load("[" * 100_000) == domains.State()
    good = json.dumps({"names": {"example.org": {"expires": "2027-03-01T00:00:00+00:00"}}})
    assert domains._load(good).names["example.org"].expires == "2027-03-01T00:00:00+00:00"


async def test_a_name_past_its_date_is_asked_at_once_and_is_major_until_a_later_answer(
    registries: Any,
) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-01-01T06:00:00Z")
    [first] = await _detector(["example.org"], store, datetime(2026, 12, 28, tzinfo=UTC)).check()
    assert first.severity is Severity.MINOR
    # The date has passed and the answer is older than it: asked at once, and the registry fails.
    registries.routes["/rdap/domain/example.org"] = (500, "{}", {})
    [second] = await _detector(["example.org"], store, datetime(2027, 1, 1, 7, tzinfo=UTC)).check()
    assert len(_domain_hits(registries)) == 2
    assert second.status is SignalStatus.FAILING and second.severity is Severity.MAJOR
    assert "should have run out on 1 Jan" in second.message


async def test_a_name_the_registry_drops_keeps_its_date_and_runs_out(registries: Any) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-01-02T00:00:00Z")
    await _detector(["example.org"], store, NOW).check()
    registries.routes.pop("/rdap/domain/example.org")  # now the registry answers 404
    found = _detector(["example.org"], store, datetime(2027, 1, 2, 13, tzinfo=UTC))
    [dropped] = await found.check()
    assert dropped.status is SignalStatus.FAILING and dropped.severity is Severity.CRITICAL
    assert "ran out on 2 Jan" in dropped.message
    assert found.why["example.org"] == "the registry does not know this name any more"


async def test_a_name_never_answered_keeps_its_reason_until_an_answer(registries: Any) -> None:
    store = Store(":memory:")
    registries.routes["/rdap/domain/example.org"] = (500, "{}", {})
    await _detector(["example.org"], store).check()
    later = _detector(["example.org"], store, NOW + timedelta(minutes=30))
    assert await later.check() == []  # not asked again this soon
    assert later.why["example.org"] == "the registry did not answer: it is asked again later"


async def test_each_answer_is_kept_before_the_next_name_is_asked(registries: Any) -> None:
    store = Store(":memory:")
    _answer(registries, "example.org", "2027-03-01T04:00:00Z")
    names = ["example.org", "www.example.org"]

    async def stopped_on_the_second(url: str) -> tuple[int, object]:
        if "/domain/www.example.org" in url:
            raise asyncio.CancelledError()  # the monitor is stopped in the middle of a check
        return await get_json(url)

    first = DomainsDetector(
        DomainsSettings(names=names), store, get=stopped_on_the_second, now=lambda: NOW
    )
    with pytest.raises(asyncio.CancelledError):
        await first.check()
    await _detector(names, store).check()
    # the restart asks the name that was not answered yet, and does not ask the first one again
    assert _domain_hits(registries)[1:] == [
        "/rdap/domain/www.example.org",
        "/rdap/domain/example.org",
    ]
