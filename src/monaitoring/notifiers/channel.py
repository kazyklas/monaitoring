"""How one notification channel is doing, and the hard limit around a single send.

Every channel is delivered to on its own. When a send fails in a way that says something
about the channel (no answer, no connection, 5xx, 429), the whole channel rests for a while,
so that waiting messages do not each run into the same time-out. The state lives in memory:
after a restart every channel is simply tried again.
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
        self.failures = 0  # in a row
        self.error = ""  # the last one, already redacted
        self._until: datetime | None = None  # rest until then
        self._asked: datetime | None = None  # Retry-After: not even a new alert before then
        self._tried: datetime | None = None  # start of the last failed try
        self._worked = False  # something got through since the program started
        self._logged: datetime | None = None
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

    def failed(
        self, started: datetime, now: datetime, error: str, retry_after: float | None
    ) -> datetime:
        """Note a failure of the channel. Returns when to try it again."""
        self.failures += 1
        self.error = error
        self._tried = started
        wait: float = min(10 * 2 ** min(self.failures, 10), MAX_PAUSE_S)
        self._asked = None
        if retry_after is not None:
            asked = int(min(retry_after, MAX_BACKOFF_S)) + 1
            self._asked = now + timedelta(seconds=min(asked, MAX_BACKOFF_S))
            wait = min(max(wait, asked), MAX_BACKOFF_S)
        self._until = now + timedelta(seconds=wait)
        if self._logged is None or now - self._logged >= LOG_AGAIN:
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
        release = self.failures > 0 or not self._worked
        if self._reported:
            log.warning("notifications via %s work again", self.name)
            self._reported = False
        self.failures = 0
        self._until = self._asked = self._tried = None
        self._worked = True
        return release
