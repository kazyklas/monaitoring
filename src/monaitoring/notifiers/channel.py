"""How one notification channel is doing, and the hard limit around a single send.

Every channel is delivered to on its own. When a send fails in a way that says something
about the channel (no answer, no connection, 5xx, 429, or a refusal such as a 404), the
whole channel rests for a while, so that waiting messages do not each run into the same
failure. A channel with `FAILING_TRIES` failed tries over `FAILING_AFTER` or more, and no
success, is "not working". The state lives in memory: after a restart every channel is simply
tried again.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta

from .base import Message, Notifier, NotifierError

log = logging.getLogger(__name__)

# One send may take this long, or the configured `timeout_s` when that is longer. The
# timeouts of httpx, smtplib and Apprise restart with every byte that arrives.
SEND_LIMIT_S = 30.0
MAX_BACKOFF_S = 900  # the longest wait of one message, and the longest Retry-After we obey
MAX_PAUSE_S = 300  # the longest rest of a channel (unless the service asked for longer)
# The rests after refusals in a row. Slower: with a wrong key every try is a failed login,
# and tools such as fail2ban lock an address out after 5 of them in 10 minutes.
REFUSED_PAUSES_S = (30, 120, 300, 900)
# Not earlier: a restart of the notification service or of the router is not an outage.
FAILING_AFTER = timedelta(minutes=5)
# Time alone proves nothing: a computer that slept after one failed try wakes up hours later.
FAILING_TRIES = 3
NEW_ALERT_AFTER_S = 30  # a new alert is tried during a rest when the last try is this old
LOG_AGAIN = timedelta(hours=1)


async def send_within(notifier: Notifier, message: Message) -> None:
    """`notifier.send()` with a limit on the whole call."""
    cfg = getattr(notifier, "cfg", None)
    limit = max(SEND_LIMIT_S, cfg.timeout_s if cfg is not None else 0)
    try:
        async with asyncio.timeout(limit) as deadline:
            await notifier.send(message)
    except TimeoutError:
        if not deadline.expired():
            raise
        raise NotifierError(f"no complete answer within {limit:g} s", channel=True) from None


class ChannelState:
    def __init__(self, name: str) -> None:
        self.name = name
        self.lock = asyncio.Lock()  # one pass at a time, or a message would be sent twice
        self.failures = 0  # in a row, those that made the channel rest
        self.refusals = 0  # refusals since the last success
        self.since: datetime | None = None  # start of the first failed try since a success
        self.tries = 0  # failed tries since a success, of any kind
        self.error = ""  # the last one, already redacted
        self._until: datetime | None = None  # rest until then
        self._asked: datetime | None = None  # Retry-After: not even a new alert before then
        self._tried: datetime | None = None  # start of the last failed try
        self._worked = False  # something got through since the program started
        self._logged: datetime | None = None
        self._refused_logged: datetime | None = None
        self._reported = False  # "not getting through" was logged and not yet taken back

    def resting(self, now: datetime) -> bool:
        if self._until is None or now >= self._until:
            return False
        # The clock was set back: do not rest for hours because of that.
        return (self._until - now).total_seconds() <= MAX_BACKOFF_S + 1

    def new_alerts_since(self, now: datetime) -> datetime | None:
        """While resting: alerts that became due after this time may be tried now. None when
        it is too early for that."""
        if self._asked is not None and now < self._asked:
            return None
        if self._tried is None or (now - self._tried).total_seconds() < NEW_ALERT_AFTER_S:
            return None
        return self._tried

    def failing(self, now: datetime) -> bool:
        """Is the channel "not working": failed for a while, and nothing got through?"""
        if self.since is None or self.tries < FAILING_TRIES:
            return False
        return now - self.since >= FAILING_AFTER

    def note(self, started: datetime, error: str) -> None:
        """Note any failed try, also one that does not make the channel rest."""
        self.since = started if self.since is None else min(self.since, started)
        self.error = error
        self.tries += 1

    def failed(
        self,
        started: datetime,
        now: datetime,
        error: str,
        retry_after: float | None,
        *,
        refused: bool = False,
    ) -> datetime:
        """Note a failure of the channel. Returns when to try it again."""
        self.note(started, error)
        self.failures += 1
        self._tried = started
        wait: float
        if refused:
            self.refusals += 1
            wait = REFUSED_PAUSES_S[min(self.refusals, len(REFUSED_PAUSES_S)) - 1]
        else:
            wait = min(10 * 2 ** min(self.failures, 10), MAX_PAUSE_S)
        self._asked = None
        if retry_after is not None:
            asked = int(min(retry_after, MAX_BACKOFF_S)) + 1
            self._asked = now + timedelta(seconds=min(asked, MAX_BACKOFF_S))
            wait = min(max(wait, asked), MAX_BACKOFF_S)
        self._until = now + timedelta(seconds=wait)
        # One refusal is often a proxy whose backend restarts. It gets its own, smaller line,
        # so that the log does not say "not getting through" and "work again" for each.
        if refused and self.refusals < 2:
            if self._refused_logged is None or now - self._refused_logged >= LOG_AGAIN:
                log.warning(
                    "a notification via %s was refused (%s); it is kept and tried again in %ss",
                    self.name,
                    error,
                    int(wait),
                )
                self._refused_logged = now
        elif self._logged is None or now - self._logged >= LOG_AGAIN:
            log.warning(
                "notifications via %s are not getting through: the last try failed (%s); "
                "waiting ones are kept and it is tried again in %ss",
                self.name,
                error,
                int(wait),
            )
            self._logged, self._reported = now, True
        return self._until

    def succeeded(self) -> bool:
        """Note a message that got through. True when waiting retries should go out now."""
        release = self.since is not None or not self._worked
        if self._reported:
            log.warning("notifications via %s work again", self.name)
            self._reported = False
        self.failures = self.refusals = self.tries = 0
        self.since = self._until = self._asked = self._tried = None
        self.error = ""
        self._worked = True
        return release
