"""Settle periods after a host boot or a NixOS rebuild (issue #22), and permanent mutes."""

import json
import os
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
