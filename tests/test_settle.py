"""Settle periods after a host boot or a NixOS rebuild (issue #22), and permanent mutes."""

import json
import os
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from monaitoring.app import Monitor
from monaitoring.config import Config, NotifyRules, SettleConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import FOREVER, IncidentState, Severity, Signal, SignalStatus, UserState
from monaitoring.notifiers import render
from monaitoring.settle import BootWatcher, Found, NixosWatcher, Settle
from monaitoring.store import Store

from .conftest import live_server, raw_client

T0 = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)
F, OK = SignalStatus.FAILING, SignalStatus.OK
BOOT_ID = "0f1e2d3c-4b5a-6978-8091-a2b3c4d5e6f7"


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def fake_proc(tmp: Path, booted: datetime, boot_id: str | None = BOOT_ID) -> Path:
    proc = tmp / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True, exist_ok=True)
    (proc / "stat").write_text(
        f"cpu  1 2 3 4 5 6 7 8\nintr 1\nctxt 2\nbtime {int(booted.timestamp())}\nprocesses 3\n"
    )
    if boot_id:
        (proc / "sys/kernel/random/boot_id").write_text(boot_id + "\n")
    return proc


class Once:
    """A watcher that reports the given events on its first poll."""

    name = "fake"

    def __init__(self, *found: Found) -> None:
        self.found = list(found)

    def poll(self, now: datetime, store: Store) -> list[Found]:
        out, self.found = self.found, []
        return out


def boot_at(t: datetime) -> Found:
    return Found("boot", t, "host boot", f"boot:{t.timestamp()}", "id")


def settled_engine(store: Store, *found: Found, **cfg: Any) -> tuple[Engine, Settle]:
    settle = Settle(SettleConfig(**cfg), store, [Once(*found)])
    settle.poll(found[0].ts if found else T0)
    return Engine(store, NotifyRules(), settle=settle), settle


def sig(subject: str, t: float, status: SignalStatus = F, **kw: Any) -> Signal:
    return Signal(source="probe", subject=subject, status=status, message="down", ts=at(t), **kw)


def pushes(events: list[Event]) -> list[EventKind]:
    return [e.kind for e in events if e.notify]


# -- detection ---------------------------------------------------------------------------


def test_boot_is_detected_once_and_a_restart_of_monaitoring_is_not_a_boot(tmp_path: Path) -> None:
    store = Store(tmp_path / "m.db")
    proc = fake_proc(tmp_path, booted=at(0))
    settle = Settle(SettleConfig(), store, [BootWatcher(proc)])
    [event] = settle.poll(at(30))
    assert (event.kind, event.ts, event.detail) == ("boot", at(0), "host boot")
    assert settle.status(at(60)).active
    assert settle.status(at(60)).until == at(900)
    assert settle.poll(at(45)) == []  # the boot time is read once

    # monaitoring restarts 5 min later: same boot id, nothing new, still the same period.
    again = Settle(SettleConfig(), store, [BootWatcher(proc)])
    assert again.poll(at(300)) == []
    assert again.status(at(300)).until == at(900)
    assert not again.active(at(901))


def test_restart_of_monaitoring_on_a_long_running_host_starts_no_quiet_period(
    tmp_path: Path,
) -> None:
    store = Store(":memory:")
    proc = fake_proc(tmp_path, booted=at(-3 * 86400))
    settle = Settle(SettleConfig(), store, [BootWatcher(proc)])
    settle.poll(at(0))  # recorded for the timeline ...
    assert [e.kind for e in store.host_events()] == ["boot"]
    assert not settle.active(at(0))  # ... but long over
    engine = Engine(store, NotifyRules(), settle=settle)
    assert pushes(engine.process(sig("jellyfin", 0))) == [EventKind.OPENED]
    # The start-up baseline still applies as before: one summary, no settle cause.
    engine.process(Signal(source="systemd", subject="a.service", status=F, ts=at(1), baseline=True))
    [summary] = engine.sweep(at(15))
    assert summary.kind is EventKind.BASELINE and summary.settle is None


def test_boot_without_a_boot_id_falls_back_to_the_boot_time(tmp_path: Path) -> None:
    store = Store(":memory:")
    proc = fake_proc(tmp_path, booted=at(0), boot_id=None)
    assert len(Settle(SettleConfig(), store, [BootWatcher(proc)]).poll(at(10))) == 1
    assert Settle(SettleConfig(), store, [BootWatcher(proc)]).poll(at(20)) == []


def test_no_proc_means_no_boot_detection(tmp_path: Path) -> None:
    settle = Settle(SettleConfig(), Store(":memory:"), [BootWatcher(tmp_path / "nothing")])
    assert settle.poll(at(0)) == []
    assert not settle.active(at(0))


class NixosHost:
    """A fake /nix/var/nix/profiles and /run/current-system in a temp dir."""

    def __init__(self, tmp: Path) -> None:
        self.profiles = tmp / "profiles"
        self.profiles.mkdir()
        self.current = tmp / "current-system"
        self.store_paths: dict[int, str] = {}

    def generation(self, n: int, when: datetime) -> str:
        path = f"/nix/store/{n:032d}-nixos-system-host-26.05"
        link = self.profiles / f"system-{n}-link"
        link.symlink_to(path)
        os.utime(link, (when.timestamp(), when.timestamp()), follow_symlinks=False)
        self.store_paths[n] = path
        return path

    def activate(self, target: str, when: datetime) -> None:
        tmp = self.current.with_name("current-system.tmp")
        tmp.symlink_to(target)
        os.utime(tmp, (when.timestamp(), when.timestamp()), follow_symlinks=False)
        tmp.replace(self.current)

    def watcher(self, proc: Path | None = None) -> NixosWatcher:
        return NixosWatcher(self.current, self.profiles, proc)


def test_nixos_switch_to_a_new_generation_is_a_rebuild(tmp_path: Path) -> None:
    host = NixosHost(tmp_path)
    old = host.generation(41, at(-86400))
    host.activate(old, at(-86400))
    store = Store(":memory:")
    settle = Settle(SettleConfig(), store, [host.watcher()])
    [first] = settle.poll(at(0))  # an old switch, recorded for the timeline
    assert first.detail == "NixOS rebuild to generation 41"
    assert not settle.active(at(0))
    assert settle.poll(at(15)) == []  # nothing changed

    new = host.generation(42, at(100))
    host.activate(new, at(100))
    [event] = settle.poll(at(110))
    assert (event.kind, event.ts, event.detail) == (
        "rebuild",
        at(100),
        "NixOS rebuild to generation 42",
    )
    assert settle.status(at(120)).until == at(100 + 300)
    assert settle.status(at(120)).cause == event


def test_nixos_rebuild_test_has_no_generation_and_still_counts(tmp_path: Path) -> None:
    host = NixosHost(tmp_path)
    host.activate(host.generation(41, at(-86400)), at(-86400))
    settle = Settle(SettleConfig(), Store(":memory:"), [host.watcher()])
    settle.poll(at(0))
    host.activate("/nix/store/" + "t" * 32 + "-nixos-system-host-test", at(50))
    [event] = settle.poll(at(60))
    assert event.detail == "NixOS switch without a new generation (nixos-rebuild test)"
    assert settle.active(at(60))


def test_nixos_activation_with_the_same_system_or_a_boot_generation_is_no_event(
    tmp_path: Path,
) -> None:
    host = NixosHost(tmp_path)
    gen = host.generation(41, at(-86400))
    host.activate(gen, at(-86400))
    settle = Settle(SettleConfig(), Store(":memory:"), [host.watcher()])
    settle.poll(at(0))
    host.activate(gen, at(30))  # `switch` with nothing changed: the link is only rewritten
    assert settle.poll(at(40)) == []
    host.generation(42, at(50))  # `nixos-rebuild boot`: a new generation, nothing activated
    assert settle.poll(at(60)) == []


def test_nixos_restart_of_monaitoring_after_a_switch_finds_it_once(tmp_path: Path) -> None:
    """The switch often restarts monaitoring itself; the first look must catch the switch,
    and a later restart must not record it again."""
    host = NixosHost(tmp_path)
    host.generation(41, at(-86400))
    host.activate(host.generation(42, at(-20)), at(-20))
    store = Store(":memory:")
    [event] = Settle(SettleConfig(), store, [host.watcher()]).poll(at(0))
    assert event.detail == "NixOS rebuild to generation 42"
    again = Settle(SettleConfig(), store, [host.watcher()])
    assert again.poll(at(60)) == []
    assert again.active(at(60))


def test_the_boot_activation_of_current_system_is_not_a_rebuild(tmp_path: Path) -> None:
    host = NixosHost(tmp_path)
    host.activate(host.generation(41, at(-86400)), at(5))  # /run is a tmpfs: made at boot
    proc = fake_proc(tmp_path, booted=at(0))
    store = Store(":memory:")
    found = Settle(SettleConfig(), store, [BootWatcher(proc), host.watcher(proc)]).poll(at(30))
    assert [e.kind for e in found] == ["boot"]


def test_in_a_container_the_system_profile_link_stands_in(tmp_path: Path) -> None:
    """A bind mount of /run/current-system resolves the link; with only the profiles
    mounted, the `system` profile link shows the switch."""
    host = NixosHost(tmp_path)  # host.current is never created
    host.generation(41, at(-86400))
    (host.profiles / "system").symlink_to("system-41-link")
    settle = Settle(SettleConfig(), Store(":memory:"), [host.watcher()])
    settle.poll(at(0))
    host.generation(42, at(100))
    (host.profiles / "system").unlink()
    (host.profiles / "system").symlink_to("system-42-link")
    [event] = settle.poll(at(110))
    assert event.detail == "NixOS rebuild to generation 42" and event.ts == at(100)


def test_not_nixos_means_no_rebuild_watching(tmp_path: Path) -> None:
    watcher = NixosWatcher(tmp_path / "no-current-system", tmp_path)
    assert watcher.poll(at(0), Store(":memory:")) == []


def test_disabled_settle_records_nothing_and_never_holds(tmp_path: Path) -> None:
    store = Store(":memory:")
    settle = Settle(SettleConfig(enabled=False), store, [Once(boot_at(at(0)))])
    assert settle.poll(at(1)) == []
    assert not settle.active(at(1))
    assert settle.status(at(1)).enabled is False


def test_a_watcher_that_crashes_does_not_stop_the_others() -> None:
    class Broken:
        name = "broken"

        def poll(self, now: datetime, store: Store) -> list[Found]:
            raise RuntimeError("boom")

    settle = Settle(SettleConfig(), Store(":memory:"), [Broken(), Once(boot_at(at(0)))])
    assert len(settle.poll(at(1))) == 1


# -- the engine during and after a settle period ------------------------------------------


def test_nothing_is_announced_while_settling_and_one_summary_lists_only_still_failing() -> None:
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    events = []
    events += engine.process(sig("jellyfin", 30))
    events += engine.process(sig("nextcloud", 40))
    events += engine.process(sig("grafana", 50))
    events += engine.process(sig("nextcloud", 200, OK))  # came up on its own
    for t in range(60, 900, 15):
        events += engine.sweep(at(t))
    assert pushes(events) == []
    assert all(e.quiet for e in events if e.kind is EventKind.OPENED)
    # Shown red on the dashboard all along: the incidents are open.
    assert {i.affected[0]: i.state for i in store.list_incidents()} == {
        "jellyfin": IncidentState.OPEN,
        "nextcloud": IncidentState.RECOVERED,
        "grafana": IncidentState.OPEN,
    }

    [summary] = engine.sweep(at(900))
    assert summary.kind is EventKind.BASELINE and summary.notify
    assert summary.subjects == ("jellyfin", "grafana")
    assert summary.settle is not None and summary.settle.kind == "boot"
    assert len(summary.incident_ids) == 2
    title, body, _ = render(summary)
    assert title.startswith("2 problems still failing after the host boot at ")
    assert "jellyfin: down\ngrafana: down\n" in body and "nextcloud" not in body
    # Exactly once; the recovered one never hears a word, the others count as told.
    assert pushes(engine.sweep(at(915)) + engine.sweep(at(1200))) == []
    states = {i.affected[0]: i.user_state for i in store.list_incidents()}
    assert states == {"jellyfin": UserState.DOWN, "nextcloud": None, "grafana": UserState.DOWN}
    # Normal behaviour resumes: a new failure is announced on its own.
    assert pushes(engine.process(sig("immich", 1300))) == [EventKind.OPENED]


def test_a_settle_period_where_everything_recovers_sends_nothing() -> None:
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(sig("jellyfin", 30))
    engine.process(sig("jellyfin", 120, OK))
    events = [e for t in range(15, 1200, 15) for e in engine.sweep(at(t))]
    assert pushes(events) == []


def test_reopen_and_flapping_during_settle_stay_quiet() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(sig("jellyfin", -600))  # announced before the rebuild
    engine.process(sig("jellyfin", -500, OK))
    assert pushes(engine.sweep(at(-200))) == [EventKind.RECOVERED]

    settle = Settle(SettleConfig(), store, [Once(Found("rebuild", at(0), "NixOS rebuild", "r"))])
    settle.poll(at(0))
    engine.settle = settle
    events = engine.process(sig("jellyfin", 10))  # reopens while the switch restarts it
    events += engine.process(sig("jellyfin", 20, OK))
    events += engine.process(sig("jellyfin", 30))  # and again: flapping
    assert pushes(events) == []
    [summary] = [e for t in range(15, 400, 15) for e in engine.sweep(at(t)) if e.notify]
    assert summary.subjects == ("jellyfin",)
    assert summary.settle is not None and summary.settle.kind == "rebuild"


def test_muted_incidents_stay_out_of_the_settle_summary() -> None:
    store = Store(":memory:")
    store.set_mute("probe:jellyfin", FOREVER)
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(sig("jellyfin", 30))
    engine.process(sig("grafana", 30))
    [summary] = [e for t in range(15, 1000, 15) for e in engine.sweep(at(t)) if e.notify]
    assert summary.subjects == ("grafana",)


def test_critical_waits_too_unless_notify_critical() -> None:
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    assert pushes(engine.process(sig("site", 30, severity=Severity.CRITICAL))) == []

    store2 = Store(":memory:")
    engine2, _ = settled_engine(store2, boot_at(at(0)), notify_critical=True)
    assert pushes(engine2.process(sig("site", 30, severity=Severity.CRITICAL))) == [
        EventKind.OPENED
    ]
    assert pushes(engine2.process(sig("other", 30))) == []  # major still waits


def test_escalation_during_settle_is_not_pushed() -> None:
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(sig("site", 30, severity=Severity.MINOR))
    assert pushes(engine.process(sig("site", 60, severity=Severity.MAJOR))) == []


def test_a_known_incident_that_gets_worse_while_settling_is_in_the_summary() -> None:
    """It was told before the boot. Nobody would hear that it is worse now."""
    store = Store(":memory:")
    earlier = Engine(store, NotifyRules())
    assert pushes(earlier.process(sig("md0", -3600))) == [EventKind.OPENED]
    assert pushes(earlier.process(sig("known", -3600))) == [EventKind.OPENED]
    engine, _ = settled_engine(store, boot_at(at(0)))
    assert pushes(engine.process(sig("md0", 60, severity=Severity.CRITICAL))) == []
    engine.process(sig("known", 60))
    events = [e for t in range(75, 1200, 15) for e in engine.sweep(at(t))]
    [summary] = [e for e in events if e.notify]
    assert summary.kind is EventKind.BASELINE and summary.subjects == ("md0",)


def test_one_that_got_worse_while_settling_and_recovered_is_only_recovered() -> None:
    store = Store(":memory:")
    Engine(store, NotifyRules()).process(sig("md0", -3600))
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(sig("md0", 60, severity=Severity.CRITICAL))
    engine.process(sig("md0", 90, SignalStatus.OK))
    events = [e for t in range(105, 1200, 15) for e in engine.sweep(at(t))]
    assert pushes(events) == [EventKind.RECOVERED]


def test_baseline_at_boot_joins_the_settle_summary() -> None:
    """monaitoring starts at boot: units already failed at its first scan wait for the end of
    the settle period too, and are listed in the same, single summary."""
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(
        Signal(source="systemd", subject="a.service", status=F, ts=at(20), baseline=True)
    )
    engine.process(sig("jellyfin", 40))
    events = [e for t in range(15, 1000, 15) for e in engine.sweep(at(t))]
    [summary] = [e for e in events if e.notify]
    assert set(summary.subjects) == {"a.service", "jellyfin"}
    assert summary.settle is not None


def test_a_restart_of_monaitoring_inside_the_settle_period_keeps_the_summary(
    tmp_path: Path,
) -> None:
    path = tmp_path / "m.db"
    store = Store(path)
    engine, _ = settled_engine(store, boot_at(at(0)))
    engine.process(sig("jellyfin", 30))
    engine.sweep(at(45))
    store.close()

    store = Store(path)  # a fresh process: nothing in memory, the boot is in the store
    engine = Engine(store, NotifyRules(), settle=Settle(SettleConfig(), store, []))
    assert pushes(engine.process(sig("jellyfin", 400))) == []  # still settling
    [summary] = [e for t in range(400, 1000, 15) for e in engine.sweep(at(t)) if e.notify]
    assert summary.subjects == ("jellyfin",)


def test_incidents_are_tagged_with_the_boot_or_rebuild_they_follow() -> None:
    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    [opened] = engine.process(sig("jellyfin", 120))
    assert opened.incident.host_event is not None
    assert opened.incident.host_event.detail == "host boot"
    # After the quiet period, still within attribute_s (30 min): tagged, and announced.
    [later] = engine.process(sig("grafana", 1500))
    assert later.notify and later.incident.host_event is not None
    # Long after: not tagged.
    [much_later] = engine.process(sig("immich", 4000))
    assert much_later.incident.host_event is None


async def test_the_host_event_reaches_the_evidence(tmp_path: Path) -> None:
    from monaitoring.evidence import Collector

    store = Store(":memory:")
    engine, _ = settled_engine(store, boot_at(at(0)))
    [opened] = engine.process(sig("jellyfin", 180))
    parts = await Collector(Config(), store).collect(opened.incident, at(200))
    assert "host event: opened 3 min after the host boot at " in parts["signals"]


def test_digest_lists_host_events() -> None:
    from monaitoring import digest

    store = Store(":memory:")
    store.add_host_event("rebuild", at(0), "NixOS rebuild to generation 42", "r42")
    _, body, data = digest.build(
        store, at(3600), vitals=None, certs={}, cert_warn_days=14, disk_warn_percent=90
    )
    assert "Host: NixOS rebuild to generation 42 at " in body
    assert data["host_events"][0]["detail"] == "NixOS rebuild to generation 42"


# -- the monitor: on-call pages and diagnosis ---------------------------------------------


class Recorder:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(202)

    def hosts(self) -> list[str]:
        return [r.url.host for r in self.requests]


def _monitor(tmp_path: Path, fake: Recorder) -> Monitor:
    from monaitoring.config import ModelConfig, NotifierConfig

    routing_key = "R" * 32  # built here: never a real integration key
    cfg = Config(
        server={"state_dir": tmp_path},  # type: ignore[arg-type]
        notify=[
            NotifierConfig(type="pagerduty", token=routing_key),  # type: ignore[call-arg]
            NotifierConfig(type="webhook", url="https://hook.example/x"),  # type: ignore[arg-type]
        ],
        models={"default": ModelConfig(url="http://llm.invalid/v1")},  # type: ignore[arg-type]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(fake))
    return Monitor(cfg, Store(":memory:"), client)


async def test_no_page_and_no_diagnosis_while_settling_then_page_and_diagnose(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = Recorder()
    m = _monitor(tmp_path, fake)
    started: list[int] = []
    monkeypatch.setattr(m, "start_investigation", lambda i, tier=None: started.append(i) or True)
    now = datetime.now(UTC)
    m.settle.watchers = [Once(boot_at(now - timedelta(seconds=60)))]
    m.poll_settle(now)
    assert m.settle.active(now)

    await m.emit(Signal(source="probe", subject="jellyfin", status=F, message="503", ts=now))
    await m.emit(Signal(source="probe", subject="grafana", status=F, message="503", ts=now))
    await m.emit(
        Signal(source="probe", subject="grafana", status=OK, ts=now + timedelta(seconds=5))
    )
    for event in m.engine.sweep(now + timedelta(seconds=15)):
        m.dispatch(event)
    await m.outbox.deliver_pending(now + timedelta(seconds=20))
    assert fake.requests == []  # no chat message, no page
    assert started == []  # no diagnosis

    end = now + timedelta(seconds=900)
    for event in m.engine.sweep(end):
        m.dispatch(event)
    await m.outbox.deliver_pending(end)
    assert sorted(fake.hosts()) == ["events.pagerduty.com", "hook.example"]
    summary = next(json.loads(r.content) for r in fake.requests if r.url.host == "hook.example")
    assert summary["event"] == "baseline"
    assert summary["title"].startswith("1 problem still failing after the host boot")
    page = next(json.loads(r.content) for r in fake.requests if r.url.host != "hook.example")
    assert page["event_action"] == "trigger" and "jellyfin" in page["payload"]["summary"]
    jellyfin = next(i for i in m.store.list_incidents() if i.affected == ["jellyfin"])
    assert started == [jellyfin.id]  # diagnosed now, the recovered one never


async def test_the_monitor_looks_for_a_boot_before_any_detector_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from monaitoring import settle as settle_mod

    now = datetime.now(UTC)
    monkeypatch.setattr(settle_mod, "PROC_DIR", fake_proc(tmp_path, now - timedelta(seconds=90)))
    m = _monitor(tmp_path, Recorder())
    assert m.settle.active(now)
    [event] = m.engine.process(Signal(source="probe", subject="a", status=F, ts=now))
    assert not event.notify and event.quiet


async def test_settle_api_and_host_events(tmp_path: Path) -> None:
    cfg = Config(server={"state_dir": tmp_path})  # type: ignore[arg-type]
    async with live_server(cfg) as live, raw_client(base_url=live.url) as c:
        assert (await c.get("/api/settle")).json()["active"] is False
        now = datetime.now(UTC)
        live.monitor.settle.watchers = [Once(boot_at(now - timedelta(seconds=30)))]
        live.monitor.poll_settle(now)
        data = (await c.get("/api/settle")).json()
        assert data["active"] is True and data["cause"]["kind"] == "boot"
        assert data["until"] is not None and data["notify_critical"] is False
        [event] = (await c.get("/api/host-events")).json()
        assert event["detail"] == "host boot"
        settings = (await c.get("/api/settings")).json()
        assert settings["settle"]["boot_s"] == 900


# -- permanent mutes ----------------------------------------------------------------------


async def test_mute_forever_from_an_incident_silences_the_thing_for_good(tmp_path: Path) -> None:
    cfg = Config(server={"state_dir": tmp_path})  # type: ignore[arg-type]
    async with live_server(cfg) as live:
        m = live.monitor
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        [opened] = m.engine.process(sig("jellyfin", 0))
        async with raw_client(base_url=live.url, headers=admin) as c:
            r = await c.post(f"/api/incidents/{opened.incident.id}/mute", json={"forever": True})
            assert r.status_code == 200 and r.json()["muted"] is True
            [mute] = (await c.get("/api/mutes")).json()
            assert mute["key"] == "probe:jellyfin" and mute["forever"] is True

            # Recovers, reopens, flaps, resolves, and fails again a day later: never a word.
            events: list[Event] = []
            for k in range(6):
                events += m.engine.process(sig("jellyfin", 60 * k + 30, OK))
                events += m.engine.process(sig("jellyfin", 60 * k + 60))
            events += m.engine.sweep(at(3 * 3600))
            events += m.engine.process(sig("jellyfin", 86400))
            events += m.engine.sweep(at(86400 + 60))
            assert pushes(events) == []
            # Retention never drops it.
            m.store.prune(at(400 * 86400), probe_days=7, probe_hourly_days=90, incident_days=365)
            assert [x.key for x in m.store.list_mutes(at(400 * 86400))] == ["probe:jellyfin"]

            # Unmute on the incident lifts the permanent mute again.
            r = await c.delete(f"/api/incidents/{opened.incident.id}/mute")
            assert r.status_code == 200
            assert (await c.get("/api/mutes")).json() == []


async def test_mute_forever_for_a_service_key_and_clear_it(tmp_path: Path) -> None:
    cfg = Config(server={"state_dir": tmp_path})  # type: ignore[arg-type]
    async with live_server(cfg) as live:
        admin = {"Authorization": f"Bearer {live.token('admin-token')}"}
        async with raw_client(base_url=live.url, headers=admin) as c:
            r = await c.post("/api/mutes", json={"key": "systemd:backup.service", "forever": True})
            assert r.status_code == 200 and r.json()["forever"] is True
            settings = (await c.get("/api/settings")).json()
            assert settings["mutes"][0]["forever"] is True
            assert (await c.delete("/api/mutes/systemd:backup.service")).status_code == 204
            assert (await c.get("/api/mutes")).json() == []
        # Without the admin token it is refused, like any other mute.
        async with raw_client(base_url=live.url) as c:
            r = await c.post("/api/mutes", json={"key": "probe:x", "forever": True})
            assert r.status_code == 401


# -- quiet hours ---------------------------------------------------------------------------


@pytest.fixture
def zone(monkeypatch: pytest.MonkeyPatch) -> Iterator[pytest.MonkeyPatch]:
    """The wall clock of the computer is UTC, unless the test says another zone."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    try:
        yield monkeypatch
    finally:
        monkeypatch.undo()
        time.tzset()


def clock(hour: int, minute: int = 0, day: int = 22) -> datetime:
    return datetime(2026, 12, day, hour, minute, tzinfo=UTC)


def night_engine(store: Store, *found: Found) -> tuple[Engine, Settle]:
    """A new start of monaitoring over `store`, with quiet hours from 22:00 to 07:00."""
    settle = Settle(
        SettleConfig(enabled=bool(found)), store, [Once(*found)], quiet_hours="22:00-07:00"
    )
    return Engine(store, NotifyRules(), settle=settle), settle


def report(
    subject: str, when: datetime, status: SignalStatus = F, severity: str = "major", **kw: Any
) -> Signal:
    return Signal(
        source=kw.pop("source", "probe"),
        subject=subject,
        status=status,
        message="down",
        ts=when,
        severity=Severity(severity),
        **kw,
    )


def told(events: list[Event]) -> list[tuple[str, str]]:
    """What a chat channel hears."""
    return [(e.kind.value, ",".join(e.subjects or e.incident.affected)) for e in events if e.notify]


def test_quiet_hours_hold_everything_below_critical_but_not_the_ai(
    zone: pytest.MonkeyPatch,
) -> None:
    engine, settle = night_engine(Store(":memory:"))  # settle.enabled is false here
    night = clock(23)
    for name, severity, extra in [
        ("web", "major", {}),
        ("someone", "major", {"source": "logins"}),
        ("UPS", "major", {"cause_marker": "power:ups"}),
        ("noise", "info", {}),
    ]:
        [event] = engine.process(report(name, night, severity=severity, **extra))
        assert not event.notify and not event.quiet, name  # the AI is asked at once
    [event] = engine.process(report("db", night, severity="critical"))
    assert event.notify
    status = settle.status(night)
    assert status.cause is not None and status.cause.kind == "quiet_hours"
    assert status.until == clock(7, day=23)
    assert not settle.active(clock(7, day=23))


def test_at_the_end_one_message_names_what_is_still_open(zone: pytest.MonkeyPatch) -> None:
    store = Store(":memory:")
    engine, _ = night_engine(store)
    [web] = engine.process(report("web", clock(23)))
    engine.process(report("mail", clock(23)))
    engine.process(report("mail", clock(23, 5), OK))
    run = store.start_diagnosis(web.incident.id, 1, "openai", "m", clock(23))
    store.finish_diagnosis(run, status="done", duration_ms=1, result={"summary": "Full."})
    assert told(engine.sweep(clock(6, 59, day=23))) == []
    [summary] = engine.sweep(clock(7, day=23))
    title, body, _ = render(summary)
    assert title == "Quiet since 22:00: 1 problem is still open"
    assert "web" in body and "Full." in body and "mail" not in body
    assert engine.sweep(clock(7, 1, day=23)) == []
    # A night in which everything came back says nothing.
    engine.process(report("mail", clock(23, day=23)))
    engine.process(report("mail", clock(23, 5, day=23), OK))
    assert told(engine.sweep(clock(7, day=24))) == []


def test_a_critical_problem_held_by_a_pause_goes_out_when_the_pause_ends(
    zone: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    engine, settle = night_engine(store)
    settle.pause(clock(21, 30), 60, "")
    engine.process(report("db", clock(21, 40), severity="critical"))
    engine.process(report("web", clock(21, 40)))
    assert told(engine.sweep(clock(22, 29))) == []
    assert told(engine.sweep(clock(22, 31))) == [("opened", "db")]
    assert told(engine.sweep(clock(7, day=23))) == [("baseline", "web")]


def test_the_ai_is_asked_when_the_quiet_time_after_a_boot_ends_at_night(
    zone: pytest.MonkeyPatch,
) -> None:
    engine, _ = night_engine(Store(":memory:"), boot_at(clock(3)))
    engine.settle.poll(clock(3))  # type: ignore[union-attr]
    [event] = engine.process(report("web", clock(3, 1)))
    assert event.quiet and not event.notify
    assert engine.sweep(clock(3, 10)) == []
    [ask] = engine.sweep(clock(3, 16))
    assert not ask.notify and ask.incident_ids == (event.incident.id,)


def test_recovered_waits_for_the_morning_unless_the_problem_is_critical(
    zone: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    engine, _ = night_engine(store)
    engine.process(report("web", clock(20)))
    engine.process(report("db", clock(20), severity="critical"))
    engine.process(report("web", clock(3, day=23), OK))
    engine.process(report("db", clock(3, day=23), OK))
    events = engine.sweep(clock(3, 10, day=23))
    assert told(events) == [("recovered", "db")]
    # On-call tools resolve now, or they wake somebody about what is over.
    assert [e.incident.affected for e in events if e.page_only] == [["web"]]
    engine.sweep(clock(4, day=23))  # closed for good: not lost by that
    assert store.list_incidents([IncidentState.RESOLVED])
    [late] = engine.sweep(clock(7, day=23))
    assert late.kind is EventKind.RECOVERED and late.chat_only and late.notify
    assert render(late)[1] == "Recovered at 03:00, after 7 h"  # it is old news by then
    assert engine.sweep(clock(7, 1, day=23)) == []


def test_what_fails_again_after_a_quiet_recovery_is_in_the_morning_message(
    zone: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    engine, _ = night_engine(store)
    engine.process(report("web", clock(21, 50)))
    engine.process(report("web", clock(22, 10), OK))
    assert [e.page_only for e in engine.sweep(clock(22, 15))] == [True]
    assert told(engine.process(report("web", clock(22, 20)))) == []
    [summary] = engine.sweep(clock(7, day=23))  # pages it again (app._settled)
    assert summary.kind is EventKind.BASELINE and summary.incident.affected == ["web"]


def test_a_held_problem_that_gets_critical_is_told_as_a_new_one(zone: pytest.MonkeyPatch) -> None:
    engine, _ = night_engine(Store(":memory:"))
    engine.process(report("old", clock(20)))
    engine.process(report("new", clock(23)))
    [new] = engine.process(report("new", clock(23, 10), severity="critical"))
    [old] = engine.process(report("old", clock(23, 10), severity="critical"))
    assert (new.kind, new.notify) == (EventKind.OPENED, True)
    assert (old.kind, old.notify) == (EventKind.ESCALATED, True)


def test_a_restart_and_a_sleep_over_the_end_lose_and_repeat_nothing(
    tmp_path: Path, zone: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "m.db")
    engine, _ = night_engine(store)
    engine.process(report("seen", clock(20), severity="minor"))
    engine.process(report("web", clock(23)))
    engine.process(report("seen", clock(23)))  # worse, and only the database knows
    engine, settle = night_engine(store)  # restarted
    settle.poll(clock(1, day=23))
    assert engine.sweep(clock(1, day=23)) == []
    settle.poll(clock(9, day=23))  # the computer slept
    assert engine.sweep(clock(9, day=23)) == []  # the checks first
    settle.poll(clock(9, 1, day=23))
    settle.poll(clock(9, 2, day=23))
    [summary] = engine.sweep(clock(9, 2, day=23))
    assert sorted(summary.subjects) == ["seen", "web"]
    engine, _ = night_engine(store)
    assert engine.sweep(clock(9, 3, day=23)) == []


def test_quiet_hours_taken_out_of_the_config_end_with_the_next_start(
    zone: pytest.MonkeyPatch,
) -> None:
    store = Store(":memory:")
    engine, _ = night_engine(store)
    engine.process(report("web", clock(23)))
    engine = Engine(store, NotifyRules(), settle=Settle(SettleConfig(enabled=False), store, []))
    [summary] = engine.sweep(clock(23, 30))
    assert "Quiet hours ended at 23:30." in render(summary)[1]  # not 07:00


@pytest.mark.parametrize(
    ("evening", "offset"),
    # the night in which the clocks go back, and the one in which they go forward
    [(datetime(2026, 10, 24, tzinfo=UTC), 6), (datetime(2026, 3, 28, tzinfo=UTC), 5)],
)
def test_quiet_hours_end_at_seven_on_the_wall_when_the_clock_changes(
    zone: pytest.MonkeyPatch, evening: datetime, offset: int
) -> None:
    zone.setenv("TZ", "Europe/Prague")
    time.tzset()
    engine, _ = night_engine(Store(":memory:"))
    engine.process(report("web", evening + timedelta(hours=23)))
    seven = evening + timedelta(days=1, hours=offset)  # 07:00 in Prague
    assert engine.sweep(seven - timedelta(seconds=1)) == []
    assert told(engine.sweep(seven)) == [("baseline", "web")]


def test_a_problem_that_comes_and_goes_at_night_says_nothing(zone: pytest.MonkeyPatch) -> None:
    engine, _ = night_engine(Store(":memory:"))
    events: list[Event] = []
    for minute in range(0, 40, 10):
        events += engine.process(report("web", clock(23, minute)))
        events += engine.process(report("web", clock(23, minute + 3), OK))
        events += engine.sweep(clock(23, minute + 9))
    events += engine.sweep(clock(7, day=23))
    assert told(events) == []


def _explained(m: Monitor, incident_id: int) -> None:
    run = m.store.start_diagnosis(incident_id, 1, "openai", "m", clock(23))
    m.store.finish_diagnosis(run, status="done", duration_ms=1, result={"summary": "Full disk."})


async def test_what_is_queued_when_the_night_begins_waits_too(tmp_path: Path) -> None:
    """A broken channel or a slow AI can hold a message until then."""
    fake = Recorder()
    m = _monitor(tmp_path, fake)
    for name, severity in (("web", "major"), ("handled", "major"), ("db", "critical")):
        for event in m.engine.process(report(name, clock(21), severity=severity)):
            m.outbox.enqueue(event, clock(21))
    web, handled, _ = sorted(m.store.list_incidents(), key=lambda i: i.id)
    m.outbox.hush = lambda _: True
    await m.outbox.deliver_pending(clock(23))
    _explained(m, web.id)
    m.outbox.rewrite_held(web.id, send=False)  # seen again: it keeps waiting
    m.outbox.drop_held(handled.id)
    await m.outbox.deliver_pending(clock(23, 1))
    texts = [r.content.decode() for r in fake.requests]
    assert len(texts) == 2 and all("db" in text for text in texts)  # the page and the chat
    m.outbox.hush = lambda _: False
    await m.outbox.deliver_pending(clock(7, day=23))
    texts = [r.content.decode() for r in fake.requests[2:]]
    assert len(texts) == 2 and all("web" in text and "Full disk." in text for text in texts)


async def test_a_held_problem_that_gets_critical_goes_out_with_what_the_ai_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = Recorder()
    m = _monitor(tmp_path, fake)
    m.settle.quiet_hours = "22:00-07:00"
    asked: list[int] = []
    monkeypatch.setattr(m, "start_investigation", lambda i, tier=None: asked.append(i) or True)
    for minute, severity in ((0, "major"), (10, "critical")):
        for event in m.engine.process(report("web", clock(23, minute), severity=severity)):
            m.dispatch(event)
        if severity == "major":
            _explained(m, event.incident.id)
    await m.outbox.deliver_pending()
    texts = [r.content.decode() for r in fake.requests]
    assert len(texts) == 2 and all("Full disk." in text for text in texts)
    assert asked == [event.incident.id]  # once, when it was new


async def test_at_night_only_critical_reminders_go_out_and_a_new_channel_waits(
    tmp_path: Path, zone: pytest.MonkeyPatch
) -> None:
    fake = Recorder()
    m = _monitor(tmp_path, fake)
    m.settle.quiet_hours = "22:00-07:00"
    m.engine.rules.remind_critical = m.engine.rules.remind_major = [3600]
    m._lists_from = 0
    for name, severity in (("web", "major"), ("db", "critical")):
        m.engine.process(report(name, clock(21), severity=severity))
    web, db = sorted(m.store.list_incidents(), key=lambda i: i.id)
    m.store.set_told([web.id], clock(20, 50))
    m.store.set_told([db.id], clock(21, 30))

    def reminded() -> list[list[int]]:
        return [listed for _, _, listed in m.store.pending_reminders("webhook")]

    m.tell_new_notifiers(clock(21, 55))
    assert reminded() == [[web.id]]  # still queued when the night begins: it waits
    # "A channel is not working" is no reason to wake anybody either.
    broken = m.outbox._state("pagerduty")
    for minute in (0, 3, 6):
        broken.note(clock(22, minute), "no answer")
    m.outbox._warn(broken, clock(22, 30), final=False)
    assert not m.store.has_channel_warning("pagerduty", clock(21))
    m.tell_new_notifiers(clock(23))
    assert reminded() == [[web.id], [db.id]]
    # A new diagnosis of the smaller problem stays on the page.
    m._announce_improved_from(web.id, {"summary": "x", "confidence": 0.9}, now=clock(23))
    assert m.store.held_notifications(clock(23)) == []
    listed: list[datetime] = []
    zone.setattr(m.outbox, "tell_unheard", listed.append)
    m.tell_new_notifiers(clock(3, day=23))
    assert listed == []
    m.tell_new_notifiers(clock(7, day=23))
    assert listed == [clock(7, day=23)] and web.id in sum(reminded(), [])


def test_the_banner_names_quiet_hours_that_outlast_a_pause(zone: pytest.MonkeyPatch) -> None:
    _, settle = night_engine(Store(":memory:"))
    settle.pause(clock(21, 30), 60, "")
    status = settle.status(clock(22, 10))
    assert status.cause is not None and status.cause.kind == "pause"
    assert status.quiet_until == clock(7, day=23)
