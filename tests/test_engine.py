import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring.app import Monitor, create_app
from monaitoring.config import Config, NotifierConfig, NotifyRules, ServerConfig
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import (
    IncidentState,
    Severity,
    Signal,
    SignalStatus,
    UserState,
    fingerprint,
    normalise_message,
    one_line,
)
from monaitoring.store import Store

from .helpers import FailedUnits, baseline_signal, signal_at, systemd_detectors, unit_signal

T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)
FAIL, OK = SignalStatus.FAILING, SignalStatus.OK


@pytest.fixture
def store() -> Store:
    return Store(":memory:")


@pytest.fixture
def engine(store: Store) -> Engine:
    return Engine(store, NotifyRules())


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def sig(
    subject: str = "finance",
    status: SignalStatus = FAIL,
    *,
    t: float = 0,
    message: str = "boom",
    source: str = "probe",
    severity: Severity = Severity.MAJOR,
    marker: str | None = None,
) -> Signal:
    return Signal(
        source=source,
        subject=subject,
        status=status,
        message=message,
        severity=severity,
        ts=at(t),
        cause_marker=marker,
    )


def pushes(events: list) -> list[str]:  # type: ignore[type-arg]
    return [e.kind.value for e in events if e.notify]


# -- normalisation ------------------------------------------------------------------------


def test_normalise_strips_numbers_ids_and_timestamps() -> None:
    a = normalise_message("2026-12-22T11:42:01Z conn 4711 failed id deadbeef1234")
    b = normalise_message("2026-12-23T01:00:09Z conn 9 failed id cafebabe9999")
    assert a == b
    assert fingerprint("s", "x", "err 1") == fingerprint("s", "x", "err 2")


def test_normalise_keeps_interface_names_apart() -> None:
    """Review nit: stripping every digit merged eth0 and eth1."""
    assert normalise_message("link down on eth0") != normalise_message("link down on eth1")


def test_normalise_keeps_plain_words_that_look_like_hex() -> None:
    assert "defaced" in normalise_message("defaced page")


# -- titles -------------------------------------------------------------------------------


def test_multiline_message_titles_are_one_clean_line(engine: Engine, store: Store) -> None:
    """Issue #42: a trace as the message must not put a line break into the title, and for
    a traceback the last non-empty line says more than the first."""
    trace = (
        "Traceback (most recent call last):\n"
        '  File "/opt/job.py", line 10, in run\n'
        "ValueError: boom"
    )
    [event] = engine.process(sig(message=trace))
    assert event.incident.title == "finance: ValueError: boom"
    [record] = store.signals_for(1)
    assert record.message == trace  # the full text stays in the signal for the incident page


def test_plain_multiline_message_is_folded_into_one_line(engine: Engine) -> None:
    [event] = engine.process(sig(message="first line\nsecond\tline\r\nthird"))
    assert event.incident.title == "finance: first line second line third"


def test_one_line_folds_control_characters_and_cuts_with_an_ellipsis() -> None:
    assert one_line("  a\x00\x07  b\tc  ", 100) == "a b c"
    assert one_line("line one\n\nline  two", 100) == "line one line two"
    assert one_line("abcdefghij", 5) == "abcd…"


@pytest.mark.parametrize("turn", list("\u202a\u202b\u202d\u202e\u2066\u2067\u2068"))
def test_a_name_from_outside_cannot_turn_the_reading_direction(engine: Engine, turn: str) -> None:
    """ "report-" + RLO + "lmx.exe" would be shown as "report-exe.xml"."""
    end = "\u202c" if turn < "\u2066" else "\u2069"
    [event] = engine.process(sig(subject=f"report-{turn}lmx.exe{end}", message=f"is{turn}bad{end}"))
    assert event.incident.title == "report-lmx.exe: isbad"
    assert one_line(f"a{turn}b{end} c", 100) == "ab c"


def test_arabic_and_hebrew_stay_as_they_are() -> None:
    assert one_line("خطأ في القرص \u200f(sda)", 100) == "خطأ في القرص \u200f(sda)"
    assert one_line("שגיאה בדיסק", 100) == "שגיאה בדיסק"


def test_a_signal_without_a_message_is_titled_with_the_cleaned_subject(engine: Engine) -> None:
    """Issue #42: the subject alone is a title too — cleaned and cut like any other."""
    subject = "x\n" * 135  # 270 characters with line breaks
    [event] = engine.process(sig(subject=subject, message=""))
    assert event.incident.title == one_line(subject, 200)
    assert len(event.incident.title) <= 200


def test_a_message_that_folds_to_nothing_leaves_no_trailing_colon(engine: Engine) -> None:
    """Issue #42: a message of only white space or control characters (or only the
    traceback header) must not leave the joiner, or its colon, at the end of the title."""
    [event] = engine.process(sig(message=" "))
    assert event.incident.title == "finance"
    [event] = engine.process(sig(subject="other", message="\x00"))
    assert event.incident.title == "other"
    [event] = engine.process(sig(subject="third", message="Traceback (most recent call last):"))
    assert event.incident.title == "third: Traceback (most recent call last)"


# -- opening and joining ------------------------------------------------------------------


def test_new_failure_opens_and_notifies(engine: Engine, store: Store) -> None:
    [event] = engine.process(sig())
    assert event.kind is EventKind.OPENED
    assert event.notify
    assert event.incident.state is IncidentState.OPEN
    assert event.incident.user_state is UserState.DOWN


def test_repeated_failure_joins_without_notifying(engine: Engine, store: Store) -> None:
    engine.process(sig())
    [event] = engine.process(sig(t=60))
    assert event.kind is EventKind.UPDATED
    assert not event.notify
    assert len(store.list_incidents()) == 1


def test_4_changing_error_text_stays_one_incident(engine: Engine, store: Store) -> None:
    """Review #4: HTTP 503 -> Connection refused -> ReadTimeout was 3 incidents and 3 pushes."""
    events = []
    for i, msg in enumerate(["HTTP 503", "ConnectError: Connection refused", "ReadTimeout"]):
        events += engine.process(sig(message=msg, t=i * 60))
    assert len(store.list_incidents()) == 1
    assert pushes(events) == ["opened"]


def test_steady_failure_does_not_log_a_signal_every_cycle(engine: Engine, store: Store) -> None:
    """Review #14: a failing probe wrote a signal row per minute."""
    for i in range(120):
        engine.process(sig(t=i * 60))
    assert len(store.signals_for(1)) <= 4  # opened + hourly refreshes


def test_severity_rise_escalates_and_notifies(engine: Engine) -> None:
    engine.process(sig())
    [event] = engine.process(sig(t=30, severity=Severity.CRITICAL))
    assert event.kind is EventKind.ESCALATED
    assert event.notify
    assert event.incident.severity is Severity.CRITICAL


def test_worse_says_what_is_worse_now(engine: Engine) -> None:
    """ "Worse: memory pressure 12 %" would name the number that is not the problem any more."""
    engine.process(sig("memory", message="memory pressure 12 %"))
    engine.process(sig("memory", t=30, message="memory pressure 20 %"))
    [event] = engine.process(
        sig("memory", t=60, message="memory pressure 45 %", severity=Severity.CRITICAL)
    )
    assert event.incident.title == "memory: memory pressure 45 %"


def test_worse_through_another_subject_keeps_the_title(engine: Engine) -> None:
    engine.process(sig("example.com", source="dns", message="resolver fails", marker="dns"))
    [event] = engine.process(
        sig("finance", t=30, message="no name", marker="dns", severity=Severity.CRITICAL)
    )
    assert event.notify and event.incident.title == "example.com: resolver fails"


def test_worse_with_the_same_severity_is_told_once(engine: Engine) -> None:
    def said(t: float, message: str, worse: bool = False) -> Signal:
        signal = sig("md0", t=t, message=message, severity=Severity.CRITICAL)
        return signal.model_copy(update={"worse": worse})

    assert pushes(engine.process(said(0, "no protection now"))) == ["opened"]
    [event] = engine.process(said(60, "does not work", worse=True))
    assert event.kind is EventKind.ESCALATED and event.notify
    assert event.incident.title == "md0: does not work"
    assert pushes(engine.process(said(120, "does not work"))) == []


def test_the_title_stays_with_the_array_that_got_worse(engine: Engine, store: Store) -> None:
    """The array that opened the incident reports at every check. While the other one does not
    work at all, that must not hide it."""

    def array(t: float, name: str, message: str, worse: bool = False, ok: bool = False) -> None:
        status = OK if ok else FAIL
        signal = sig(name, status, source="storage", t=t, message=message, marker="drive-lost")
        engine.process(signal.model_copy(update={"retitle": True, "worse": worse}))

    def title() -> str:
        [incident] = store.list_incidents()
        return incident.title

    array(0, "RAID md0", "no protection now")
    array(1, "RAID md1", "no protection now")
    array(60, "RAID md1", "does not work", worse=True)
    array(61, "RAID md0", "no protection now")
    assert title() == "RAID md1: does not work"
    array(120, "RAID md1", "", ok=True)
    array(121, "RAID md0", "no protection now")
    assert title() == "RAID md0: no protection now"


# -- correlation --------------------------------------------------------------------------


def test_shared_cause_marker_folds_into_one_incident(engine: Engine, store: Store) -> None:
    """The router DNS case: bank sync, nix and a website all fail for one reason."""
    engine.process(sig("example.com", source="dns", message="resolver fails", marker="dns"))
    engine.process(sig("finance", message="Name or service not known", marker="dns", t=60))
    engine.process(sig("nix-daemon", source="systemd", message="fetch failed", marker="dns", t=90))
    [incident] = store.list_incidents()
    assert sorted(incident.affected) == ["example.com", "finance", "nix-daemon"]


def test_5_folded_symptom_keeps_joining_after_cause_window(engine: Engine, store: Store) -> None:
    """Review #5: finance joined at 60 s, then opened incident #2 (with a push) at 420 s."""
    events = []
    events += engine.process(sig("example.com", source="dns", message="fails", marker="dns"))
    events += engine.process(
        sig("finance", message="Name or service not known", marker="dns", t=60)
    )
    for t in range(120, 1200, 60):
        events += engine.process(
            sig("finance", message="Name or service not known", marker="dns", t=t)
        )
        events += engine.process(
            sig("example.com", source="dns", message="fails", marker="dns", t=t)
        )
    assert len(store.list_incidents()) == 1
    assert pushes(events) == ["opened"]


def test_cause_marker_without_recent_activity_opens_new_incident(
    engine: Engine, store: Store
) -> None:
    engine.process(sig("a", source="dns", message="x", marker="dns"))
    engine.process(sig("b", message="y", marker="dns", t=6 * 60))
    assert len(store.list_incidents()) == 2


def test_subjects_with_same_name_in_different_sources_stay_apart(
    engine: Engine, store: Store
) -> None:
    engine.process(sig("finance", source="probe"))
    engine.process(sig("finance", OK, source="systemd", t=10))
    assert store.list_incidents()[0].state is IncidentState.OPEN


# -- recovery -----------------------------------------------------------------------------


def test_recovery_only_after_every_symptom_clears(engine: Engine, store: Store) -> None:
    engine.process(sig("a", source="dns", message="x", marker="dns"))
    engine.process(sig("b", message="y", marker="dns", t=10))
    engine.process(sig("a", OK, source="dns", t=100))
    assert store.list_incidents()[0].state is IncidentState.OPEN
    engine.process(sig("b", OK, t=120))
    assert store.list_incidents()[0].state is IncidentState.RECOVERED


def test_ok_for_something_not_failing_is_ignored(engine: Engine, store: Store) -> None:
    assert engine.process(sig(status=OK)) == []
    assert store.list_incidents() == []


def test_recovery_push_waits_for_the_hold_down(engine: Engine) -> None:
    engine.process(sig())
    engine.process(sig(status=OK, t=60))
    assert engine.sweep(at(60 + 60)) == []
    [event] = engine.sweep(at(60 + 121))
    assert event.kind is EventKind.RECOVERED
    assert event.notify
    assert engine.sweep(at(60 + 200)) == []  # only once


def test_recovery_push_is_skipped_for_a_muted_subject(engine: Engine, store: Store) -> None:
    engine.process(sig())
    store.set_mute("probe:finance", at(10_000))
    engine.process(sig(status=OK, t=60))
    [event] = engine.sweep(at(300))
    assert not event.notify


def test_never_notified_incident_gets_no_recovery_push(engine: Engine, store: Store) -> None:
    store.set_mute("probe:finance", at(10_000))
    [opened] = engine.process(sig())
    assert not opened.notify
    engine.process(sig(status=OK, t=60))
    assert engine.sweep(at(300)) == []


def test_sweep_resolves_after_quiet_period(engine: Engine, store: Store) -> None:
    engine.process(sig())
    engine.process(sig(status=OK, t=60))
    engine.sweep(at(10 * 60))
    assert store.list_incidents()[0].state is IncidentState.RECOVERED
    engine.sweep(at(45 * 60))
    assert store.list_incidents()[0].state is IncidentState.RESOLVED


def test_recovery_duration_counts_from_the_latest_outage(engine: Engine) -> None:
    """Review nit: a reopened incident reported the time since the very first open."""
    engine.process(sig())
    engine.process(sig(status=OK, t=60))
    engine.sweep(at(200))  # recovery push goes out
    [reopened] = engine.process(sig(t=600))
    assert reopened.kind is EventKind.REOPENED
    assert reopened.notify  # last word to the user was "recovered"
    engine.process(sig(status=OK, t=660))
    [event] = engine.sweep(at(900))
    assert event.incident.down_since == at(600)


# -- reopening and flapping ---------------------------------------------------------------


def test_failure_within_holddown_reopens_silently(engine: Engine, store: Store) -> None:
    """The user's last word is still 'down', so nothing new to say."""
    [opened] = engine.process(sig())
    engine.process(sig(status=OK, t=60))
    [event] = engine.process(sig(t=90))
    assert event.kind is EventKind.REOPENED
    assert event.incident.id == opened.incident.id
    assert not event.notify


def test_failure_after_recovery_push_reopens_and_notifies(engine: Engine, store: Store) -> None:
    engine.process(sig())
    engine.process(sig(status=OK, t=60))
    engine.sweep(at(300))  # "Recovered" is pushed
    [event] = engine.process(sig(t=10 * 60))
    assert event.kind is EventKind.REOPENED
    assert event.notify
    assert len(store.list_incidents()) == 1


@pytest.mark.parametrize(
    ("bounces", "recovery_told", "kind"),
    [(0, True, "reopened"), (0, False, "escalated"), (3, False, "escalated")],
    ids=["after-recovered", "while-it-waits", "flapping"],
)
def test_back_and_worse_is_told_with_its_new_severity(
    engine: Engine, bounces: int, recovery_told: bool, kind: str
) -> None:
    """An app says it once, so no later look would correct the severity."""
    for n in range(bounces + 1):
        engine.process(sig(t=n * 200, severity=Severity.MINOR))
        engine.process(sig(t=n * 200 + 100, status=OK))
    end = bounces * 200 + 100
    if recovery_told:
        engine.sweep(at(end + 240))
    [event] = engine.process(sig(t=end + 300, severity=Severity.CRITICAL, message="all is lost"))
    assert (event.kind, event.notify) == (kind, True)
    assert event.incident.severity is Severity.CRITICAL
    assert event.incident.title == "finance: all is lost"


def test_3_flapping_never_leaves_a_recovered_push_as_the_last_word(
    engine: Engine, store: Store
) -> None:
    """Review #3: 4 up/down cycles produced 4 Recovered pushes and 0 'down' pushes."""
    events = []
    for cycle in range(6):
        base = cycle * 200
        events += engine.process(sig(t=base))
        events += engine.process(sig(status=OK, t=base + 100))
        events += engine.sweep(at(base + 150))
    kinds = pushes(events)
    assert kinds.count("recovered") == 0
    assert kinds[0] == "opened"
    assert kinds.count("flapping") == 1  # one notice when flapping starts, then silence
    assert len(store.list_incidents()) == 1


def test_flapping_recovers_after_the_longer_hold_down(engine: Engine) -> None:
    for cycle in range(4):
        base = cycle * 200
        engine.process(sig(t=base))
        engine.process(sig(status=OK, t=base + 100))
    last_ok = 3 * 200 + 100
    assert engine.sweep(at(last_ok + 300)) == []  # flapping: wait out the whole window
    [event] = engine.sweep(at(last_ok + 31 * 60))
    assert event.kind is EventKind.RECOVERED and event.notify


def test_failure_after_reopen_window_is_a_new_incident(engine: Engine, store: Store) -> None:
    engine.process(sig())
    engine.process(sig(status=OK, t=60))
    engine.process(sig(t=60 + 31 * 60))
    assert len(store.list_incidents()) == 2


# -- mutes --------------------------------------------------------------------------------


def test_muted_subject_records_but_stays_silent(engine: Engine, store: Store) -> None:
    store.set_mute("probe:finance", at(3600))
    [opened] = engine.process(sig())
    assert opened.kind is EventKind.OPENED and not opened.notify
    [escalated] = engine.process(sig(t=10, severity=Severity.CRITICAL))
    assert escalated.kind is EventKind.ESCALATED and not escalated.notify


def test_mute_expires(engine: Engine, store: Store) -> None:
    store.set_mute("probe:finance", at(60))
    [event] = engine.process(sig(t=120))
    assert event.notify


# -- push-style sources -------------------------------------------------------------------


def test_1_silent_push_sources_expire_so_later_failures_notify_again(store: Store) -> None:
    """Review #1: nginx failed on day 0 and was never cleared, so day 3 was 'updated, silent'."""
    engine = Engine(store, NotifyRules(), {"systemd:": 3600})
    [first] = engine.process(sig("nginx.service", source="systemd"))
    assert first.notify
    assert engine.sweep(at(1800)) == []
    assert store.list_incidents()[0].state is IncidentState.OPEN  # not yet
    assert pushes(engine.sweep(at(3700))) == []  # closes quietly: nothing recovered
    assert store.list_incidents()[0].state is IncidentState.RESOLVED
    [again] = engine.process(sig("nginx.service", source="systemd", t=3 * 86400))
    assert again.kind is EventKind.OPENED and again.notify


def test_an_expired_push_source_resolves_the_page_but_tells_no_one(store: Store) -> None:
    """Closed without a recovery: no push, but an on-call page must not stay open."""
    engine = Engine(store, NotifyRules(), {"app:finance:": 60})
    [first] = engine.process(sig("sync", source="app:finance"))
    assert first.notify
    [expired] = engine.sweep(at(120))
    assert expired.kind is EventKind.EXPIRED
    assert expired.page_only and not expired.notify
    assert expired.incident.id == first.incident.id
    assert expired.incident.state is IncidentState.RESOLVED


def test_an_expired_incident_nobody_was_told_about_emits_nothing(store: Store) -> None:
    engine = Engine(store, NotifyRules(), {"app:finance:": 60})
    store.set_mute("app:finance:sync", at(3600))
    [first] = engine.process(sig("sync", source="app:finance"))
    assert not first.notify
    assert engine.sweep(at(120)) == []


def test_ttl_only_applies_to_matching_prefixes(store: Store) -> None:
    engine = Engine(store, NotifyRules(), {"app:finance:": 60})
    engine.process(sig("sync", source="app:finance"))
    engine.process(sig("other", source="probe"))
    engine.sweep(at(120))
    states = {i.title: i.state for i in store.list_incidents()}
    assert states["sync: boom"] is IncidentState.RESOLVED
    assert states["other: boom"] is IncidentState.OPEN


# -- manual resolve -----------------------------------------------------------------------


def test_manual_resolve_while_still_failing_opens_a_new_incident(
    engine: Engine, store: Store
) -> None:
    """Decision (review nit): resolving means 'dealt with'; mute is the way to stay quiet."""
    [first] = engine.process(sig())
    engine.resolve_by_hand(first.incident.id, at(10))
    [second] = engine.process(sig(t=60))
    assert second.kind is EventKind.OPENED
    assert second.incident.id != first.incident.id


def test_repeated_ok_for_an_already_cleared_subject_is_a_no_op(
    engine: Engine, store: Store
) -> None:
    """Detectors report ok every cycle; that must not grow the history or keep the incident
    'active' for correlation."""
    engine.process(sig("a", source="dns", message="x", marker="dns"))
    engine.process(sig("b", message="y", marker="dns", t=10))
    engine.process(sig("a", OK, source="dns", t=60))
    before = len(store.signals_for(1))
    for t in range(120, 1200, 60):
        assert engine.process(sig("a", OK, source="dns", t=t)) == []
    assert len(store.signals_for(1)) == before
    # ...and a new, unrelated marker symptom well after the last real activity opens fresh.
    engine.process(sig("c", message="z", marker="dns", t=1300))
    assert len(store.list_incidents()) == 2


def test_incident_opened_while_muted_is_announced_when_the_mute_ends(
    engine: Engine, store: Store
) -> None:
    """Nit from review round 2: muted at open, mute expires while still down, user never hears."""
    store.set_mute("probe:finance", at(3600))
    [opened] = engine.process(sig())
    assert not opened.notify
    assert engine.sweep(at(1800)) == []  # still muted
    [event] = engine.sweep(at(3700))
    assert event.kind is EventKind.OPENED and event.notify
    assert engine.sweep(at(3800)) == []  # announced once
    # ...and it then follows the normal rules: a recovery push is due.
    engine.process(sig(status=OK, t=3900))
    [recovered] = engine.sweep(at(4100))
    assert recovered.kind is EventKind.RECOVERED and recovered.notify


def test_incident_mute_silences_that_incident_and_ends_with_it(
    engine: Engine, store: Store
) -> None:
    [opened] = engine.process(sig())
    store.mute_incident(opened.incident.id, at(10_000))
    [escalated] = engine.process(sig(t=10, severity=Severity.CRITICAL))
    assert escalated.notify  # muted at major: the mute ends when it becomes critical
    assert not store.get_incident(opened.incident.id, at(20)).muted
    store.unmute_incident(opened.incident.id)
    assert not store.get_incident(opened.incident.id, at(20)).muted


# -- bouncing services, quiet sources and mutes ------------------------------------------


def test_a_bouncing_service_gets_at_most_four_pushes() -> None:
    """Down 2 minutes, up 3 minutes, six times: used to be 7 pushes in 15 minutes."""
    engine = Engine(Store(":memory:"), NotifyRules())
    pushes: list[tuple[float, str]] = []
    t = 0.0
    for _cycle in range(6):
        for e in engine.process(signal_at("jellyfin", FAIL, t)):
            if e.notify:
                pushes.append((t, e.kind.value))
        for e in engine.process(signal_at("jellyfin", OK, t + 120)):
            if e.notify:
                pushes.append((t + 120, e.kind.value))
        for k in range(1, 12):
            now = T0 + timedelta(seconds=t + 120 + 15 * k)
            pushes += [(t + 120 + 15 * k, e.kind.value) for e in engine.sweep(now) if e.notify]
        t += 300
    kinds = [k for _, k in pushes]
    assert len(pushes) <= 4, kinds
    assert kinds[0] == "opened" and "flapping" in kinds
    assert kinds[-1] != "recovered"


def test_a_quiet_push_source_closes_without_a_recovered_push() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules(), {"app:backup:": 3600})
    [opened] = engine.process(
        signal_at("nightly", FAIL, 0, "backup failed: disk full", "app:backup")
    )
    assert opened.notify
    pushes = []
    for k in range(0, 4 * 3600, 15):
        pushes += [e for e in engine.sweep(T0 + timedelta(seconds=k)) if e.notify]
    assert pushes == []  # nothing recovered; nobody was told it had
    assert store.list_incidents()[0].state.value == "resolved"
    [again] = engine.process(
        signal_at("nightly", FAIL, 5 * 3600, "backup failed: disk full", "app:backup")
    )
    assert again.kind.value == "opened" and again.notify


def test_muting_an_incident_does_not_silence_later_unrelated_failures() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(signal_at("example.com", FAIL, 0, "fails", "dns", "dns"))
    engine.process(signal_at("finance", FAIL, 30, "Name or service not known", "probe", "dns"))
    store.mute_incident(1, T0 + timedelta(days=30))
    engine.process(signal_at("example.com", OK, 60, source="dns"))
    engine.process(signal_at("finance", OK, 60))
    engine.sweep(T0 + timedelta(hours=2))  # incident resolves
    [e] = engine.process(signal_at("finance", FAIL, 7 * 86400, "HTTP 500"))
    assert e.notify


# -- units that were already failed when monaitoring started -----------------------------


OLD = ("old-backup.service", "foo-migrate.service", "systemd-networkd-wait-online.service")


async def test_units_already_failed_at_start_send_one_summary_push(tmp_path: Path) -> None:
    """Used to be 3 pushes within 30 s of the first start, one per long-dead unit."""
    sent: list[dict[str, object]] = []

    def ntfy(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.read()))
        return httpx.Response(200)

    config = Config(
        server=ServerConfig(state_dir=tmp_path),
        notify=[NotifierConfig(type="ntfy", url="https://ntfy.example/t")],  # type: ignore[arg-type]
    )
    client = httpx.AsyncClient(transport=httpx.MockTransport(ntfy))
    units = FailedUnits(*OLD)
    app = create_app(
        config, start_background=False, store=Store(":memory:"), http_client=client, units=units
    )
    async with app.router.lifespan_context(app):
        m: Monitor = app.state.monitor
        for detector in systemd_detectors(m):
            for signal in await detector.check():
                await m.emit(signal)
        await m.outbox.deliver_pending()
        assert sent == []  # nothing per unit
        for event in m.engine.sweep(datetime.now(UTC)):
            m.outbox.enqueue(event)
        await m.outbox.deliver_pending()
        # The next scans and sweeps stay quiet.
        for _ in range(3):
            for detector in systemd_detectors(m):
                for signal in await detector.check():
                    await m.emit(signal)
            for event in m.engine.sweep(datetime.now(UTC)):
                m.outbox.enqueue(event)
        await m.outbox.deliver_pending()
        incidents = m.store.list_incidents()
    assert len(sent) == 1
    assert sent[0]["title"] == "3 units were already failed when monaitoring started"
    assert all(unit in str(sent[0]["message"]) for unit in OLD)
    # Each unit is still its own incident, and counts as told.
    assert sorted(i.affected[0] for i in incidents) == sorted(OLD)
    assert {i.user_state for i in incidents} == {UserState.DOWN}


def kinds_pushed(events: list[Event]) -> list[EventKind]:
    return [e.kind for e in events if e.notify]


def test_a_unit_that_fails_after_the_first_scan_pushes_normally() -> None:
    engine = Engine(Store(":memory:"), NotifyRules())
    assert kinds_pushed(engine.process(baseline_signal("old.service"))) == []
    assert kinds_pushed(engine.sweep(T0 + timedelta(seconds=15))) == [EventKind.BASELINE]
    assert kinds_pushed(engine.process(unit_signal("nginx.service", 30))) == [EventKind.OPENED]
    assert kinds_pushed(engine.sweep(T0 + timedelta(seconds=45))) == []


def test_a_baseline_unit_that_recovers_and_fails_again_pushes_normally() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    engine.process(baseline_signal("old.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    assert summary.subjects == ("old.service",)

    engine.process(unit_signal("old.service", 60, SignalStatus.OK))
    assert kinds_pushed(engine.sweep(T0 + timedelta(seconds=60 + 180))) == [EventKind.RECOVERED]
    # Fails again within the reopen window: "Down again", like any other incident.
    assert kinds_pushed(engine.process(unit_signal("old.service", 600))) == [EventKind.REOPENED]

    # And long after it was resolved: a new incident, announced on its own.
    engine.process(unit_signal("old.service", 700, SignalStatus.OK))
    engine.sweep(T0 + timedelta(seconds=700 + 180))
    engine.sweep(T0 + timedelta(hours=2))
    assert store.get_incident(1).state is IncidentState.RESOLVED
    assert kinds_pushed(engine.process(unit_signal("old.service", 3 * 3600))) == [EventKind.OPENED]


def test_a_muted_baseline_unit_is_left_out_of_the_summary() -> None:
    store = Store(":memory:")
    engine = Engine(store, NotifyRules())
    store.set_mute("systemd:muted.service", T0 + timedelta(days=1))
    engine.process(baseline_signal("muted.service"))
    engine.process(baseline_signal("old.service"))
    [summary] = engine.sweep(T0 + timedelta(seconds=15))
    assert summary.subjects == ("old.service",)


def test_two_folders_of_one_silent_server_are_one_problem_at_any_time() -> None:
    engine = Engine(Store(":memory:"), NotifyRules())
    for minutes, folder in ((0, "/mnt/a"), (600, "/mnt/b")):
        engine.process(
            Signal(
                source="disk",
                subject=folder,
                status=SignalStatus.FAILING,
                message=f"disk {folder} does not answer",
                cause_marker="device:192.0.2.20",
                ts=datetime.now(UTC) + timedelta(minutes=minutes),
            )
        )
    [incident] = engine.store.list_incidents()
    assert incident.affected == ["/mnt/a", "/mnt/b"]


def test_a_problem_that_comes_back_for_a_silent_device_takes_what_is_behind_it() -> None:
    engine = Engine(Store(":memory:"), NotifyRules())
    now = datetime.now(UTC)

    def check(name: str, minutes: int, marker: str | None, ok: bool = False) -> None:
        engine.process(
            Signal(
                source="probe",
                subject=name,
                status=SignalStatus.OK if ok else SignalStatus.FAILING,
                message="no answer within 10 s",
                cause_marker=marker,
                ts=now + timedelta(minutes=minutes),
            )
        )

    check("NAS", 0, None)  # only its pings were blocked
    check("NAS", 1, None, ok=True)
    for name in ("NAS", "photos"):
        check(name, 5, "device:192.0.2.20")
    [incident] = engine.store.list_incidents()
    assert incident.affected == ["NAS", "photos"]
