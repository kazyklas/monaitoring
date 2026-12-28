"""Every notifier is delivered to on its own: a slow or dead one delays no other (issue #37)."""

import asyncio
import gc
import logging
import socket
import sys
import threading
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from monaitoring.config import Config, NotifierConfig, NotifyRules
from monaitoring.engine import Engine, Event, EventKind
from monaitoring.models import Signal, SignalStatus
from monaitoring.notifiers import (
    AppriseNotifier,
    Message,
    NotifierError,
    Outbox,
    build_notifiers,
    channel,
)
from monaitoring.notifiers.thread import OneThread
from monaitoring.store import Store

from .helpers import until

DEAD = "https://dead.test/x"
GOOD = "https://good.test/x"
T0 = datetime(2026, 12, 22, 11, 42, tzinfo=UTC)


def cfg(kind: str, url: str, **kw: object) -> NotifierConfig:
    return NotifierConfig(type=kind, url=url, **kw)  # type: ignore[arg-type]


def opened(store: Store, subject: str) -> Event:
    signal = Signal(
        source="probe", subject=subject, status=SignalStatus.FAILING, message="HTTP 503", ts=T0
    )
    [event] = Engine(store, NotifyRules()).process(signal)
    return event


def outbox(store: Store, configs: list[NotifierConfig], handler, **rules) -> Outbox:  # type: ignore[no-untyped-def]
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return Outbox(store, build_notifiers(configs, client), NotifyRules(**rules))


def at(seconds: float):  # type: ignore[no-untyped-def]
    return T0 + timedelta(seconds=seconds)


def two(store: Store, handler, **rules) -> Outbox:  # type: ignore[no-untyped-def]
    return outbox(store, [cfg("webhook", DEAD), cfg("webhook", GOOD)], handler, **rules)


def rows(store: Store, notifier: str = "webhook") -> list[tuple[str, int, str | None]]:
    got = store._all(
        "SELECT state, attempts, last_error FROM notifications WHERE notifier=? ORDER BY id",
        (notifier,),
    )
    return [(r["state"], r["attempts"], r["last_error"]) for r in got]


def fill(store: Store, box: Outbox, n: int, ts=T0) -> list[Event]:  # type: ignore[no-untyped-def]
    events = [opened(store, f"svc-{i}") for i in range(n)]
    for event in events:
        box.enqueue(event, ts)
    return events


@asynccontextmanager
async def running(box: Outbox) -> AsyncIterator[None]:
    task = asyncio.create_task(box.run_forever(0.01))
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


async def test_a_hanging_channel_delays_nobody_and_new_alerts_still_go_out() -> None:
    good: list[str] = []
    tries: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "dead.test":
            tries.append(request.url.host)
            await asyncio.Event().wait()  # never answers
        good.append(request.url.host)
        return httpx.Response(200)

    store = Store(":memory:")
    box = two(store, handler)
    fill(store, box, 12, ts=None)
    async with running(box):
        await until(lambda: len(good) == 12)
        # The dead channel is still in its first try; the good one takes the next alert.
        box.enqueue(opened(store, "later"))
        await until(lambda: len(good) == 13)
    assert len(tries) == 1  # and the stop did not wait for it


async def test_a_dead_channel_is_tried_once_and_not_once_for_each_message() -> None:
    tries = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal tries
        if request.url.host == "dead.test":
            tries += 1
            raise httpx.ConnectTimeout("no", request=request)
        return httpx.Response(200)

    store = Store(":memory:")
    box = two(store, handler)
    fill(store, box, 12)
    assert await box.deliver_pending(T0) == 12
    assert await box.deliver_pending(at(5)) == 0
    assert tries == 1
    assert [a for _, a, _ in rows(store)] == [1] + [0] * 11


async def test_waiting_rows_of_a_dead_channel_end_after_the_ttl_without_a_try() -> None:
    store = Store(":memory:")
    box = two(store, lambda r: httpx.Response(500), delivery_ttl_s=60)
    fill(store, box, 3)
    await box.deliver_pending(T0)
    await box.deliver_pending(at(60))  # one is tried, the others are just too old
    got = rows(store)
    assert [state for state, _, _ in got] == ["failed"] * 3
    assert sum(attempts for _, attempts, _ in got) == 2
    assert any(e == "not sent within 60 s: HTTP 500" for _, _, e in got)


async def test_a_new_alert_is_tried_during_a_rest_and_the_rest_follows_at_once() -> None:
    up = False
    tried: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        tried.append(request.read().decode())
        return httpx.Response(200 if up else 503)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], handler)
    fill(store, box, 3)
    for second in (0, 20, 60, 140, 300, 600):  # rests of 20, 40, 80, 160, then 300 s
        await box.deliver_pending(at(second))
    assert len(tried) == 6
    await box.deliver_pending(at(899))
    assert len(tried) == 6

    new = opened(store, "fresh")
    box.enqueue(new, at(610))
    await box.deliver_pending(at(620))  # the last try is not 30 s old
    assert len(tried) == 6
    up = True
    assert await box.deliver_pending(at(631)) == 4
    assert "fresh" in tried[6]  # the new one first, then everything else
    assert [state for state, _, _ in rows(store)] == ["sent"] * 4


async def test_a_row_that_waits_for_something_else_keeps_its_time() -> None:
    up = False
    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], lambda r: httpx.Response(200 if up else 503))
    fill(store, box, 1)
    await box.deliver_pending(T0)
    box.enqueue(opened(store, "held"), at(3600))  # never tried, due later
    up = True
    assert await box.deliver_pending(at(20)) == 1
    assert [state for state, _, _ in rows(store)] == ["sent", "pending"]


async def test_retry_after_holds_back_the_whole_channel_also_new_alerts() -> None:
    tries = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal tries
        tries += 1
        return httpx.Response(429, headers={"Retry-After": "600"})

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], handler)
    fill(store, box, 2)
    await box.deliver_pending(T0)
    box.enqueue(opened(store, "fresh"), at(40))
    await box.deliver_pending(at(60))
    await box.deliver_pending(at(600))
    assert tries == 1
    await box.deliver_pending(at(602))
    assert tries == 2


async def test_a_message_that_always_fails_does_not_hold_up_the_others() -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.read().decode()
        if "poison" in body:
            return httpx.Response(500)
        sent.append(body)
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], handler)
    box.enqueue(opened(store, "poison"), T0)
    fill(store, box, 5)
    await box.deliver_pending(T0)
    await box.deliver_pending(at(20))
    assert len(sent) == 5


async def test_many_rows_of_a_dead_channel_do_not_starve_a_good_one() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503 if request.url.host == "dead.test" else 200)

    store = Store(":memory:")
    box = two(store, handler)
    fill(store, box, 80)
    assert await box.deliver_pending(T0) == 80


async def test_down_stays_before_recovered_through_an_outage() -> None:
    up = False
    kinds: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if not up:
            return httpx.Response(503)
        kinds.append(request.read().decode().split('"event":"')[1].split('"')[0])
        return httpx.Response(200)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], handler)
    [event] = fill(store, box, 1)
    await box.deliver_pending(T0)
    box.enqueue(Event(EventKind.RECOVERED, event.incident, notify=True), at(5))
    await box.deliver_pending(at(10))
    up = True
    await box.deliver_pending(at(60))
    assert kinds == ["opened", "recovered"]


async def test_the_log_says_it_once_and_again_after_an_hour(
    caplog: pytest.LogCaptureFixture,
) -> None:
    up = False
    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], lambda r: httpx.Response(200 if up else 500))
    fill(store, box, 12)
    with caplog.at_level(logging.WARNING):
        for second in range(0, 3700, 5):
            await box.deliver_pending(at(second))
        up = True
        await box.deliver_pending(at(4100))
    messages = [r.getMessage() for r in caplog.records]
    assert sum("are not getting through" in m for m in messages) == 2
    assert sum("work again" in m for m in messages) == 1
    assert len(messages) == 3


@pytest.mark.parametrize("answer", ["trickle", "hang up", "silence"])
async def test_the_limit_is_for_the_whole_send(  # type: ignore[no-untyped-def]
    answer: str, web_server, drip, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(channel, "SEND_LIMIT_S", 0)  # leaves the configured timeout_s
    got: list[str] = []

    async def handle(path: str, writer: asyncio.StreamWriter) -> None:
        if path == "/good":
            got.append(path)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            # Not closed: unread request bytes would turn the close into a reset.
            await asyncio.Event().wait()
        elif answer == "trickle":  # every byte restarts the read timeout of httpx
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
            await drip(writer)
        elif answer == "silence":
            await asyncio.Event().wait()

    store = Store(":memory:")
    async with web_server(handle) as base, httpx.AsyncClient(timeout=60) as client:
        configs = [cfg("webhook", f"{base}/bad", timeout_s=1), cfg("webhook", f"{base}/good")]
        box = Outbox(store, build_notifiers(configs, client), NotifyRules())
        fill(store, box, 1)
        assert await box.deliver_pending(T0) == 1
    assert got == ["/good"]
    [(state, attempts, error)] = rows(store)
    assert (state, attempts) == ("pending", 1)
    if answer == "hang up":  # which one depends on what was still unread
        assert error in ("RemoteProtocolError", "ReadError", "WriteError")
    else:
        assert error == "no complete answer within 1 s"


async def test_a_hung_thread_is_the_only_one_and_a_retry_does_not_send_twice() -> None:
    release = threading.Event()
    sent: list[str] = []

    def work(name: str) -> Callable[[], None]:
        def run() -> None:
            release.wait()
            sent.append(name)

        return run

    sender = OneThread("t")
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.05):
            await sender.run("a", work("a"))
    with pytest.raises(NotifierError, match="still hanging"):
        await sender.run("b", work("b"))
    release.set()
    await until(lambda: not any(t.name == "t" for t in threading.enumerate()))
    await sender.run("b", work("b"))  # another message goes first
    await sender.run("a", work("a again"))  # the retry learns that it went out
    assert sent == ["a", "b"]


@pytest.mark.parametrize("greeting", [b"", b"2"])
async def test_a_mail_server_that_hangs_leaves_no_thread_behind(
    greeting: bytes,
    drip,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,  # type: ignore[no-untyped-def]
) -> None:
    monkeypatch.setattr(channel, "SEND_LIMIT_S", 0)
    handlers: set[asyncio.Task[None]] = set()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        handlers.add(task)
        with suppress(ConnectionError, asyncio.CancelledError):
            if greeting:  # a greeting line that never ends
                await drip(writer, greeting)
            await reader.read()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    email = NotifierConfig(
        type="email",
        smtp_host="127.0.0.1",
        smtp_port=server.sockets[0].getsockname()[1],
        smtp_security="none",
        from_address="a@mail.test",
        to=["b@mail.test"],
        timeout_s=1,
    )
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        box = Outbox(store, build_notifiers([email], client), NotifyRules())
        fill(store, box, 1)
        try:
            await box.deliver_pending(T0)
            await until(lambda: not any(t.name == "email" for t in threading.enumerate()))
        finally:
            server.close()
            for task in handlers:
                task.cancel()
    assert rows(store, "email")[0][:2] == ("pending", 1)
    gc.collect()  # asyncio reports an error nobody looked at when the future is freed
    assert "never retrieved" not in caplog.text


async def test_a_broken_address_of_an_apprise_entry_does_not_disturb_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    got: list[str] = []

    class Fake:
        def __init__(self, asset: object) -> None:
            self.url = ""

        def add(self, url: str) -> None:
            self.url = url

        def __iter__(self) -> Iterator[object]:
            return iter(())

        def notify(self, body: str, title: str) -> bool:
            if self.url != GOOD:
                return False
            got.append(title)
            return True

    module = type("apprise", (), {"Apprise": Fake, "AppriseAsset": lambda **_: None})
    monkeypatch.setitem(sys.modules, "apprise", module)
    config = Config(notify=[NotifierConfig(type="apprise", urls=[DEAD, GOOD])])
    store = Store(":memory:")
    async with httpx.AsyncClient() as client:
        box = Outbox(store, build_notifiers(config.notify, client), NotifyRules())
        event = opened(store, "wiki")
        box.enqueue(event, T0)
        for seconds in (0, 300, 1800):
            await box.deliver_pending(at(seconds))
        box.enqueue(Event(EventKind.RECOVERED, event.incident, True), at(2000))
        await box.deliver_pending(at(2000))
    warning = "Alerts to apprise are not arriving"
    assert got == ["wiki: HTTP 503", warning, "Recovered: wiki: HTTP 503"]


async def test_apprise_sends_from_one_thread_that_does_not_hold_up_a_stop() -> None:
    pytest.importorskip("apprise")
    arrived = threading.Event()
    threads: list[tuple[str, bool]] = []

    def serve(listener: socket.socket) -> None:
        conn, _ = listener.accept()
        with conn:
            conn.recv(65536)
            threads.extend((t.name, t.daemon) for t in threading.enumerate())
            arrived.set()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    with socket.create_server(("127.0.0.1", 0)) as listener:
        server = threading.Thread(target=serve, args=(listener,), name="server", daemon=True)
        server.start()
        url = f"json://127.0.0.1:{listener.getsockname()[1]}/x"
        notifier = AppriseNotifier("apprise", NotifierConfig(type="apprise", urls=[url]))
        await notifier.send(Message("test", "t", "b", "low", 0, {}))
    assert arrived.is_set()
    assert ("apprise", True) in threads
    # A thread of a pool is not a daemon: the program could not stop while it hangs.
    assert not [name for name, daemon in threads if "ThreadPoolExecutor" in name]


# -- the end: nothing new is begun, what is on its way is waited for (issue #171) -------


async def test_after_close_no_message_is_begun_and_a_failure_is_written_down() -> None:
    started = asyncio.Event()
    answer = asyncio.Event()
    good: list[str] = []
    tries: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "dead.test":
            tries.append("slow")
            started.set()
            await answer.wait()
            return httpx.Response(503)
        good.append("good")
        return httpx.Response(200)

    store = Store(":memory:")
    box = two(store, handler)
    fill(store, box, 2, ts=None)
    task = asyncio.create_task(box.run_forever(0.01))
    await asyncio.wait_for(started.wait(), 10)
    await until(lambda: len(good) == 2)
    closing = asyncio.create_task(box.close(30))
    await asyncio.sleep(0)
    assert not closing.done()  # the slow channel is in the middle of a send
    box.enqueue(opened(store, "later"))
    answer.set()
    await asyncio.wait_for(closing, 10)
    assert rows(store)[0][:2] == ("pending", 1)  # the 503 is noted
    assert await box.deliver_pending() == 0
    assert (len(tries), len(good)) == (1, 2)
    task.cancel()
    with suppress(asyncio.CancelledError):
        await task


async def test_close_does_not_wait_for_a_channel_that_rests() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    store = Store(":memory:")
    box = outbox(store, [cfg("webhook", DEAD)], handler)
    fill(store, box, 2, ts=None)
    await box.deliver_pending()
    async with asyncio.timeout(5):
        await box.close(60)
