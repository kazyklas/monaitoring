"""A job that is expected to report and does not: the alarm for it (jobs)."""

import logging
import os
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.config import Config, ConfigError, NotifyRules
from monaitoring.engine import Engine, Event
from monaitoring.joboutput import clean_output
from monaitoring.jobs import Jobs, default_grace
from monaitoring.limits import PING_TOKEN_KEY, PingPaths
from monaitoring.models import IncidentState, Severity
from monaitoring.redact import Redactor
from monaitoring.store import Store

from .conftest import Live, live_server, raw_client

T0 = datetime(2026, 12, 1, 2, 0, tzinfo=UTC)
TOKEN = "t" * 20
HOUR, DAY = 3600, 86400


def at(hours: float = 0, *, days: float = 0) -> datetime:
    return T0 + timedelta(days=days, hours=hours)


def job(name: str = "backup", **more: Any) -> dict[str, Any]:
    return {"name": name, "every": "1d", "token": TOKEN} | more


class World:
    """Jobs and the incident engine on one database, with a clock that the test turns."""

    def __init__(self, *jobs: dict[str, Any], path: str | Path = ":memory:") -> None:
        self.store = Store(path)
        self.config = Config.model_validate({"jobs": list(jobs)})
        self.booted: datetime | None = None
        self.jobs = Jobs(self.store, self.config, lambda: self.booted)
        self.engine = Engine(self.store, NotifyRules())
        self.told: list[str] = []
        self.last: datetime | None = None  # the last time `every_hour` looked

    def _process(self, signals: list[Any]) -> list[Event]:
        events = [e for s in signals for e in self.engine.process(s)]
        self.told += [e.kind.value for e in events if e.notify]
        return events

    def look(self, now: datetime) -> list[Event]:
        self.jobs.look(now)
        return self._process(self.jobs.signals(now))

    def start(self, now: datetime, run: str | None = None, name: str = "backup") -> None:
        self.jobs.look(now)
        self.store.start_job_run(name, run, now)
        self._tell(name, now)

    def end(
        self, now: datetime, code: int = 0, run: str | None = None, name: str = "backup"
    ) -> bool:
        self.jobs.look(now)
        new = self.store.end_job_run(
            name, run, now, exit_code=code, failed=code != 0, duration_s=None, output=""
        )
        self._tell(name, now)
        return new

    def _tell(self, name: str, now: datetime) -> None:
        row = self.store.job(name)
        assert row
        if signal := self.jobs.signal(row, now):
            self._process([signal])

    def every_hour(self, start: datetime, end: datetime) -> None:
        """Looks as the detector would while everything runs (every 4 minutes)."""
        step = timedelta(minutes=4)
        # A start right after the last look goes on from it: no gap by accident.
        now = start
        if self.last and timedelta(0) <= start - self.last < timedelta(hours=1):
            now = self.last + step
        while now < end:
            self.look(now)
            now += step
        self.look(end)
        self.last = end

    def state(self, now: datetime, name: str = "backup") -> str:
        return next(v.state for v in self.jobs.view(now) if v.name == name)

    def titles(self) -> list[str]:
        return [i.title for i in self.store.list_incidents()]

    def open(self) -> int:
        over = (IncidentState.RECOVERED, IncidentState.RESOLVED)
        return sum(1 for i in self.store.list_incidents() if i.state not in over)


# -- a run that did not happen -----------------------------------------------------------


def test_a_late_job_opens_one_incident_and_a_good_run_closes_it() -> None:
    w = World(job())
    w.every_hour(at(), at(30))  # 1 day + 6 h grace
    assert w.told == [] and w.state(at(30)) == "waiting"
    w.every_hour(at(30.1), at(40))
    assert w.told == ["opened"] and w.state(at(40)) == "late"
    assert "did not run: nothing has been reported" in w.titles()[0]
    w.end(at(41))
    assert w.open() == 0 and w.told == ["opened"]


def test_the_words_count_from_the_last_good_run_also_after_failures() -> None:
    w = World(job())
    w.end(at(1))
    w.every_hour(at(1), at(5))
    w.end(at(25), code=3)
    assert w.told == ["opened"] and "failed (exit code 3)" in w.titles()[0]
    w.every_hour(at(25), at(40))
    assert len(w.titles()) == 1 and w.open() == 1
    title = w.titles()[0]
    assert "failed (exit code 3), and the last good run was on" in title


def test_a_new_failure_next_day_is_the_same_incident() -> None:
    w = World(job())
    w.end(at(1), code=2)
    w.end(at(25), code=2)
    assert len(w.titles()) == 1 and w.told == ["opened"]


def test_after_a_success_the_next_failure_is_told_again() -> None:
    w = World(job())
    w.end(at(1), code=2)
    w.end(at(2))
    w.end(at(30), code=2)
    assert w.told[0] == "opened" and w.open() == 1


def test_a_job_without_every_only_tells_failures() -> None:
    w = World({"name": "backup", "token": TOKEN})
    w.every_hour(at(), at(24 * 9))
    assert w.titles() == []
    w.end(at(24 * 9), code=1)
    assert w.open() == 1


# -- started and never finished ------------------------------------------------------------


def test_a_run_longer_than_max_runtime_is_told_and_its_end_closes_it() -> None:
    w = World(job(max_runtime="6h"))
    w.start(at(1), "a")
    w.every_hour(at(1), at(6.9))
    assert w.told == [] and w.state(at(6.9)) == "running"
    w.every_hour(at(7), at(8))
    assert w.state(at(8)) == "overrun" and "longer than the 6 hours allowed" in w.titles()[0]
    w.end(at(9), run="a")
    assert w.open() == 0


def test_a_run_cut_off_by_a_restart_says_so() -> None:
    w = World(job(max_runtime="6h"))
    w.start(at(1), "a")
    w.booted = at(3)
    w.every_hour(at(8), at(9))
    assert "was cut off by a restart" in w.titles()[0]


def test_without_max_runtime_the_late_message_says_it_never_ended() -> None:
    w = World(job())
    w.start(at(1), "a")
    w.every_hour(at(1), at(31.1))
    assert "never reported an end" in w.titles()[0]


def test_a_late_run_that_is_within_max_runtime_is_waited_for() -> None:
    w = World(job(max_runtime="12h"))
    w.start(at(25), "a")  # late at 30, may run until 37
    w.every_hour(at(25), at(36))
    assert w.told == []
    w.end(at(36.5), run="a")
    assert w.told == []


def test_two_starts_without_an_end_and_one_end() -> None:
    w = World(job(max_runtime="6h"))
    w.start(at(1), "a")
    w.start(at(2), "b")
    w.start(at(2), "b")  # sent twice
    w.end(at(3), run="b")
    assert [r.result for r in w.store.job_runs("backup")] == ["ok", "lost"]
    w.every_hour(at(3), at(20))
    assert w.told == []  # the old run was given up


def test_a_success_without_a_start_and_an_end_sent_twice() -> None:
    w = World(job())
    assert w.end(at(1), run="a")
    assert not w.end(at(2), run="a")
    w.start(at(3), "a")  # the start that arrives after its end
    assert [r.result for r in w.store.job_runs("backup")] == ["ok"]


def test_only_30_runs_are_kept() -> None:
    w = World(job())
    for hour in range(40):
        w.end(at(hour), run=str(hour))
    assert len(w.store.job_runs("backup", limit=100)) == 30


# -- the computer off, asleep, monaitoring not running --------------------------------------


def test_a_deadline_while_everything_runs_gets_no_extra_time() -> None:
    w = World(job())
    w.every_hour(at(), at(30.2))
    assert w.open() == 1


@pytest.mark.parametrize("off", [True, False])
def test_a_deadline_in_an_unobserved_time_moves_once(off: bool) -> None:
    w = World(job())
    w.end(at(1))  # late at 31
    w.every_hour(at(1), at(20))
    w.booted = at(100) - timedelta(minutes=1) if off else None
    w.every_hour(at(100), at(129))  # one period and grace after the end of the gap: 130
    assert w.titles() == []
    w.every_hour(at(129.9), at(131))
    assert w.open() == 1
    said = "The computer was off" if off else "monaitoring could not check"
    assert said in w.titles()[0]


def test_a_second_gap_does_not_move_the_deadline_again() -> None:
    w = World(job())
    w.end(at(1))
    w.every_hour(at(1), at(20))
    w.every_hour(at(40), at(41))  # moved to 40 + 30 = 70
    w.every_hour(at(100), at(101))
    assert w.open() == 1
    w.end(at(102))
    assert w.open() == 0 and w.store.job("backup").moved_until is None  # type: ignore[union-attr]


def test_off_every_night_does_not_hide_a_job_that_stopped() -> None:
    """On from 08:00 to 22:00 every day: the job is found out within a few days."""
    w = World(job())
    w.end(at(10))
    for day in range(1, 6):
        w.booted = at(6, days=day)
        w.every_hour(at(6, days=day), at(20, days=day))
    assert w.open() == 1


def test_a_job_that_runs_on_a_computer_that_is_off_at_night_stays_quiet() -> None:
    w = World(job())
    for day in range(10):
        w.booted = at(6, days=day)
        w.every_hour(at(6, days=day), at(8, days=day))
        w.end(at(8, days=day))
        w.every_hour(at(8, days=day), at(20, days=day))
    assert w.titles() == []


def test_a_job_made_after_a_gap_gets_no_extra_time_from_it() -> None:
    w = World(job())
    w.every_hour(at(), at(1))
    w.every_hour(at(50), at(51))
    assert w.store.job("backup").moved_until is not None  # type: ignore[union-attr]


def test_a_restart_of_monaitoring_keeps_what_is_known(tmp_path: Path) -> None:
    path = tmp_path / "db"
    w = World(job(max_runtime="6h"), path=path)
    w.start(at(1), "a")  # then kill -9: nothing is closed
    w.store.close()
    again = World(job(max_runtime="6h"), path=path)
    again.look(at(1.02))
    assert again.state(at(1.02)) == "running"
    again.every_hour(at(1.02), at(8))
    assert again.open() == 1
    again.end(at(9), run="a")
    assert again.open() == 0


def test_a_restart_after_a_long_stop_reads_the_saved_time(tmp_path: Path) -> None:
    path = tmp_path / "db"
    w = World(job(), path=path)
    w.end(at(1))
    w.every_hour(at(1), at(2))
    w.store.close()
    again = World(job(), path=path)
    again.every_hour(at(100), at(101))
    assert again.titles() == []


# -- the clock ----------------------------------------------------------------------------


@pytest.fixture
def local_time(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("TZ", "Europe/London")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.mark.parametrize("day", [datetime(2027, 3, 27), datetime(2027, 10, 30)])
def test_a_day_is_24_hours_in_spring_and_autumn(day: datetime, local_time: None) -> None:
    start = day.replace(hour=12, tzinfo=UTC)
    w = World(job(grace="1h"))
    w.end(start)
    w.every_hour(start, start + timedelta(hours=24, minutes=59))
    assert w.titles() == []
    w.every_hour(start + timedelta(hours=25, minutes=1), start + timedelta(hours=26))
    assert w.open() == 1


def test_a_clock_set_back_does_not_hide_a_job() -> None:
    w = World(job())
    w.look(at(24 * 400))
    w.end(at(24 * 400))  # the clock was a year ahead
    w.every_hour(at(), at(31))
    assert w.open() == 1


@pytest.mark.parametrize(
    ("every", "grace"), [(60, 300), (3600, 900), (DAY, 6 * HOUR), (30 * DAY, 12 * HOUR)]
)
def test_the_default_grace(every: int, grace: int) -> None:
    assert default_grace(every) == grace


# -- which jobs there are -------------------------------------------------------------------


def test_the_config_wins_over_what_the_wrapper_says() -> None:
    w = World(job(every="2d", severity="critical"))
    w.jobs.look(at())
    w.jobs.declare(
        "backup", at(), every_s=60, grace_s=None, max_runtime_s=None, severity=Severity.INFO
    )
    row = w.store.job("backup")
    assert row
    numbers = w.jobs.numbers(row)
    assert (numbers.every_s, numbers.severity) == (2 * DAY, Severity.CRITICAL)


def test_a_run_without_every_does_not_switch_the_alarm_off() -> None:
    w = World()
    w.jobs.look(at())
    w.jobs.declare("x", at(), every_s=DAY, grace_s=None, max_runtime_s=None, severity=None)
    assert not w.jobs.declare(
        "x", at(), every_s=None, grace_s=None, max_runtime_s=None, severity=None
    )
    assert w.store.job("x").every_s == DAY  # type: ignore[union-attr]


def test_a_job_that_left_the_config_is_forgotten(tmp_path: Path) -> None:
    path = tmp_path / "db"
    w = World(job(), path=path)
    w.jobs.look(at())
    w.end(at(1))
    w.store.close()
    again = World(path=path)
    again.jobs.sync(at(2))
    assert again.store.jobs() == [] and again.store.job_runs("backup") == []


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "a/b"},
        {"name": "x" * 65},
        {"name": " x"},
        {"name": "x", "every": "30s"},
        {"name": "x", "every": "400d"},
        {"name": "x", "grace": "1m"},
        {"name": "x", "token": "short"},
        {"name": "x", "token": "has/slash" * 3},
    ],
)
def test_bad_jobs_are_refused(bad: dict[str, Any]) -> None:
    with pytest.raises((ValueError, ConfigError)):
        Config.model_validate({"jobs": [bad]})


def test_two_jobs_must_differ_in_name_and_token() -> None:
    with pytest.raises(ValueError):
        Config.model_validate({"jobs": [job("a"), job("a", token="u" * 20)]})
    with pytest.raises(ValueError):
        Config.model_validate({"jobs": [job("a"), job("b")]})
    config = Config.model_validate({"jobs": [{"name": "a b", "every": "1d", "grace": "2h"}]})
    assert (config.jobs[0].every, config.jobs[0].grace) == (DAY, 2 * HOUR)
    assert config.jobs[0].severity is Severity.MAJOR and config.jobs[0].max_runtime is None


def test_a_token_file_that_is_a_pipe_is_not_waited_for(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    w = World({"name": "a", "token_file": str(pipe)})
    assert w.jobs.job_of_token(TOKEN) is None and w.jobs.tokens() == []


def test_a_token_in_a_file_that_changes(tmp_path: Path) -> None:
    key = tmp_path / "key"
    key.write_text(TOKEN + "\n")
    w = World({"name": "a", "token_file": str(key)})
    assert w.jobs.job_of_token(TOKEN) == "a"
    assert w.jobs.job_of_token(TOKEN[:-1]) is None
    assert w.jobs.job_of_token(TOKEN + "t") is None
    key.write_text("u" * 24)
    assert w.jobs.job_of_token("u" * 24) == "a" and w.jobs.job_of_token(TOKEN) is None


def test_the_digest_line() -> None:
    w = World(job(), job("other", token="u" * 20))
    w.jobs.look(at())
    assert w.jobs.digest_line(at()) == "Jobs: 0 ran"
    w.every_hour(at(), at(31))
    w.end(at(31))
    assert w.jobs.digest_line(at(32)) == "Jobs: 1 ran, 1 is late"
    assert World().jobs.digest_line(at()) == ""


# -- the addresses /ping/TOKEN --------------------------------------------------------------


def make_config(tmp_path: Path, **more: Any) -> Config:
    return Config.model_validate(
        {"server": {"state_dir": str(tmp_path)}, "jobs": [job("nightly backup")], **more}
    )


@pytest.fixture
async def live(tmp_path: Path) -> AsyncIterator[Live]:
    async with live_server(make_config(tmp_path, metrics={"enabled": True})) as running:
        yield running


async def listed(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    found: dict[str, Any] = (await client.get(f"{url}/api/jobs")).json()[0]
    return found


async def test_every_address_and_method(live: Live) -> None:
    url = f"{live.url}/ping/{TOKEN}"
    async with raw_client() as c:
        for method, path, state in [
            ("GET", "/start?rid=1", "running"),
            ("POST", "/log?rid=1", "running"),
            ("HEAD", "?rid=1", "ok"),
            ("POST", "/fail", "failed"),
            ("GET", "/", "ok"),
            ("POST", "/7", "failed"),
            ("GET", "/0?create=1", "ok"),
        ]:
            answer = await c.request(method, url + path)
            assert answer.status_code == 200, (method, path)
            assert answer.text == ("" if method == "HEAD" else "OK")
            assert (await listed(c, live.url))["state"] == state, (method, path)
        assert (await c.get(f"{live.url}//ping//{TOKEN}//start/")).status_code == 200
        assert (await c.get(f"{url}/256")).status_code == 404
        assert (await c.get(f"{url}/nope")).status_code == 404
        assert (await c.put(url)).status_code == 405


async def test_wrong_tokens_are_refused_and_slowed(
    live: Live, caplog: pytest.LogCaptureFixture
) -> None:
    async with raw_client(base_url=live.url) as c:
        for wrong in (TOKEN[:-1], TOKEN + "t", "u" * 20, ""):
            assert (await c.get(f"/ping/{wrong}")).status_code == 404
        statuses = [(await c.get(f"/ping/{'u' * 20}")).status_code for _ in range(12)]
        assert statuses[-1] == 429 and set(statuses) == {404, 429}
        # One wrong line in a crontab does not silence the good ones.
        assert (await c.get(f"/ping/{TOKEN}")).status_code == 200
    assert "u" * 20 not in caplog.text


async def test_bodies(live: Live) -> None:
    url = f"{live.url}/ping/{TOKEN}"
    async with raw_client() as c:
        assert (await c.post(f"{url}/fail", content=b"x\n" * 50_000)).status_code == 200
        kept = live.monitor.store.job("nightly backup")
        assert kept and len(kept.failure_output.encode()) <= 10_000
        assert (await c.post(url, content=b"y" * 1_000_001)).status_code == 413

        async def pieces() -> AsyncIterator[bytes]:  # no Content-Length
            for i in range(30):
                yield f"line {i}\n".encode() * 100

        assert (await c.post(f"{url}/fail", content=pieces())).status_code == 200
        kept = live.monitor.store.job("nightly backup")
        assert kept and kept.failure_output.endswith("line 29")

        async def endless() -> AsyncIterator[bytes]:
            for _ in range(40):
                yield b"z" * 50_000

        try:
            assert (await c.post(url, content=endless())).status_code == 413
        except httpx.TransportError:
            pass  # refused while we were still sending


async def test_60_pings_a_minute_for_one_job(live: Live) -> None:
    async with raw_client(base_url=live.url) as c:
        statuses = [(await c.get(f"/ping/{TOKEN}")).status_code for _ in range(61)]
    assert statuses == [200] * 60 + [429]


async def test_a_secret_in_the_output_is_stored_and_shown_nowhere(
    live: Live, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    said = f"password=hunter2hunter2\nsee http://myhost/ping/{TOKEN}\nkey {TOKEN}\n"
    async with raw_client(base_url=live.url) as c:
        await c.post(f"/ping/{TOKEN}/fail", content=said)
        incident = (await c.get("/api/incidents")).json()[0]
        shown = (await c.get(f"/api/incidents/{incident['id']}")).text
        others = "".join(
            [(await c.get(p)).text for p in ("/api/jobs", "/api/settings", "/metrics")]
        )
    row = live.monitor.store.job("nightly backup")
    assert row and "«redacted" in row.failure_output
    assert "job_outputs" in shown and "«redacted" in shown
    for secret in (TOKEN, "hunter2hunter2"):
        for where in (row.failure_output, row.last_output, shown, others, caplog.text):
            assert secret not in where


async def test_the_token_is_not_in_the_path_that_gets_logged() -> None:
    seen: list[dict[str, Any]] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope)

    scope = {"type": "http", "path": f"//ping//{TOKEN}/fail/", "raw_path": b"x"}
    await PingPaths(inner)(scope, None, None)  # type: ignore[arg-type]
    assert scope["path"] == "/ping/fail" and scope["raw_path"] == b"/ping/fail"
    assert seen[0][PING_TOKEN_KEY] == TOKEN


def test_the_ping_address_is_redacted_in_any_text() -> None:
    assert TOKEN not in Redactor()(f"curl https://myhost/ping/{TOKEN}/start")


async def test_names_with_spaces_and_forgetting(live: Live) -> None:
    async with raw_client(base_url=live.url) as c:
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        await c.post(f"/ping/{TOKEN}/fail")
        metrics = (await c.get("/metrics")).text
        assert 'monaitoring_job_state{name="nightly backup"} 5.0' in metrics
        assert "nightly backup" in (await c.get("/api/incidents")).text
        muted = await c.post(
            "/api/mutes", json={"key": "job:nightly backup", "forever": True}, headers=admin
        )
        assert muted.status_code < 300
        cleared = await c.delete("/api/mutes/job:nightly%20backup", headers=admin)
        assert cleared.status_code == 204
        incident = (await c.get("/api/incidents")).json()[0]["id"]
        refused = await c.post(f"/api/incidents/{incident}/resolve", headers=admin)
        assert refused.status_code == 409
        kept = await c.delete("/api/jobs/nightly%20backup", headers=admin)
        assert kept.status_code == 409 and "config" in kept.text
        assert (await c.delete("/api/jobs/nothing", headers=admin)).status_code == 404
        assert (await c.delete("/api/jobs/nothing")).status_code == 401


async def test_reading_behind_a_login_still_takes_pings(tmp_path: Path) -> None:
    config = make_config(tmp_path, auth={"read": "login"})
    async with live_server(config) as live, raw_client(base_url=live.url) as c:
        assert (await c.get(f"/ping/{TOKEN}")).text == "OK"
        assert (await c.get("/api/jobs")).status_code == 401


async def test_the_hook_reports_and_200_jobs_are_the_most(live: Live) -> None:
    async with raw_client(base_url=live.url) as c:
        hook = {"Authorization": f"Bearer {live.token('hook-token')}"}
        report = {"name": "a b", "event": "end", "run": "r1", "exit_code": 1, "every_s": DAY}
        assert (await c.post("/internal/job", json=report)).status_code == 401
        answer = await c.post("/internal/job", json=report, headers=hook)
        assert answer.json() == {"new": True, "every_s": DAY}
        for number in range(2, 200):
            live.monitor.store.add_job(f"j{number}", "wrapper", datetime.now(UTC))
        full = await c.post("/internal/job", json=report | {"name": "one more"}, headers=hook)
        assert full.status_code == 409 and "200 jobs" in full.text
        assert (await c.post("/internal/job", json=report, headers=hook)).status_code == 200
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        assert (await c.delete("/api/jobs/a%20b", headers=admin)).status_code == 204
        open_ones = [i for i in (await c.get("/api/incidents")).json() if i["state"] != "resolved"]
        assert open_ones == []


async def test_a_job_that_is_a_systemd_service_is_one_alert(live: Live) -> None:
    """The wrapper reports, and then the service whose command it is fails too."""
    async with raw_client(base_url=live.url) as c:
        hook = {"Authorization": f"Bearer {live.token('hook-token')}"}
        report = {"name": "dump", "event": "end", "run": "r1", "exit_code": 3}
        of_unit = report | {"unit": "backup.service"}
        assert (await c.post("/internal/job", json=of_unit, headers=hook)).status_code == 200
        failed = "/internal/unit-failed/{}.service"
        assert (await c.post(failed.format("backup"), headers=hook)).status_code == 202
        [incident] = (await c.get("/api/incidents")).json()
        assert incident["affected"] == ["dump", "backup.service"]
        assert incident["title"].startswith("dump: failed (exit code 3)")
        # cron is a service too, but its other jobs have nothing to do with this one.
        await c.post("/internal/job", json=report | {"name": "other"}, headers=hook)
        await c.post(failed.format("cron"), headers=hook)
        assert len((await c.get("/api/incidents")).json()) == 3
        bad = await c.post("/internal/job", json=report | {"unit": "a b.service"}, headers=hook)
        assert bad.status_code == 422


async def test_the_detector_tells_a_late_job(live: Live, monkeypatch: pytest.MonkeyPatch) -> None:
    later = datetime.now(UTC) + timedelta(days=3)
    monkeypatch.setattr("monaitoring.detectors.jobs.utcnow", lambda: later)
    detector = next(d for d in live.monitor.detectors if d.name == "jobs")
    for signal in await detector.check():
        await live.monitor.emit(signal)
    async with raw_client(base_url=live.url) as c:
        titles = [i["title"] for i in (await c.get("/api/incidents")).json()]
    assert len(titles) == 1 and "did not run" in titles[0]


def test_the_output_of_a_job_cannot_turn_the_reading_direction() -> None:
    """The name would be shown as "report-exe.xml"."""
    data = "saved report-\u202elmx.exe\u202c\n\u2066done\u2069\n".encode()
    assert clean_output(data, str) == "saved report-lmx.exe\ndone"
