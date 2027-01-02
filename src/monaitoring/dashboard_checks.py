"""Checks that a person adds in the dashboard: websites, ports, pings and DNS names.

The rows are in the database (`dashboard_checks`). The config file always wins: an entry
whose name the file has is not used, and the page says so. The other entries are merged
into `config.probes` and `config.detectors.dns.names` in memory, so that the detectors, the
references and the AI see them at once, with no restart. With
`server.edit_in_dashboard: false` the entries in the database are not used at all.
"""

from __future__ import annotations

import asyncio
import logging
import re
import sqlite3
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml
from pydantic import ValidationError

from .config import Config, DnsDetector, ProbeConfig, one_line_name
from .detectors.http_probe import HttpProbeDetector, is_web
from .detectors.tls import fetch_cert
from .models import DashboardChange, DashboardCheck
from .store import Store

log = logging.getLogger(__name__)

MAX_CHECKS = 200
TESTS_PER_MINUTE = 10
# What the dashboard may write. Everything else is a secret, a path or a program to start.
FIELDS = (
    "name",
    "url",
    "severity",
    "expect_status",
    "expect_text",
    "reject_text",
    "group",
    "link",
    "failures_to_open",
    "timeout_s",
    "tls",
)
REFUSED = {
    "headers": "Headers can hold secrets, so they are written in the config file.",
    "headers_file": "A file with headers is set in the config file, not in the dashboard.",
    "unit": "The service behind a check is set in the config file, not in the dashboard.",
    "container": "The container behind a check is set in the config file, not in the dashboard.",
}
# The words of the form for each field, used in the sentences that say what to write.
LABELS = {
    "url": "the address",
    "name": "the name",
    "severity": "the severity",
    "expect_status": "the expected status",
    "expect_text": "the text the page must have",
    "reject_text": "the text the page must not have",
    "group": "the group",
    "link": "the link for people",
    "failures_to_open": "the number of failed checks",
    "timeout_s": "the timeout",
    "tls": "the certificate setting",
}
FILE_WINS = "The config file has a check with this name, so this one is not used"
FILE_WINS_DNS = "The config file has this name, so this one is not used"
SWITCHED_OFF = "Editing in the dashboard is off (server.edit_in_dashboard), so this one is not used"
OFF_TEXT = (
    "Editing in the dashboard is off (server.edit_in_dashboard is false). "
    "Write the check in the config file."
)
_NAME_SHAPE = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")


class CheckError(ValueError):
    """A value or a request that cannot be used. `text` is for the person and says what to
    do next; `field` is the form field it is about (None: the whole check)."""

    def __init__(self, text: str, status: int = 400, field: str | None = None) -> None:
        super().__init__(text)
        self.text = text
        self.status = status
        self.field = field


@dataclass(frozen=True)
class Merged:
    """What a merge changed, for the monitor: website names that stopped, and names whose
    address changed."""

    gone: set[str]
    moved: set[str]


def _plain(label: str, error: Mapping[str, Any]) -> str:
    """pydantic's sentence in plain words, for the field `label`."""
    ctx = error.get("ctx") or {}
    kind = str(error.get("type", ""))
    if kind == "missing":
        return f"Write {label}."
    if kind == "value_error":
        return str(error["msg"]).removeprefix("Value error, ")
    if kind == "less_than_equal":
        return f"Write a number up to {ctx.get('le'):g}."
    if kind == "less_than":
        return f"Write a number below {ctx.get('lt')}."
    if kind == "greater_than_equal":
        return f"Write a number of at least {ctx.get('ge')}."
    if kind == "greater_than":
        return f"Write a number above {ctx.get('gt')}."
    if kind.startswith("int_") or kind == "int_type":
        return "Write a whole number."
    if kind.startswith("float_") or kind == "finite_number":
        return "Write a number."
    if kind == "string_too_long":
        return f"Write at most {ctx.get('max_length')} characters."
    if kind == "string_too_short":
        return f"Write {label}."
    if kind == "literal_error":
        return f"Choose {ctx.get('expected')}."
    if kind in ("url_scheme", "url_parsing", "url_type", "url_too_long"):
        return "Write a full address, for example https://example.org."
    return f"This is not right for {label}."


def _line(value: str, field: str) -> str:
    """A name or an address on one line, without the blanks at the ends."""
    text = value.strip()
    try:
        one_line_name(text)
    except ValueError:
        raise CheckError(
            f"Write {LABELS[field]} on one line, without control characters.", field=field
        ) from None
    return text


def complete_address(text: str) -> str:
    """The address as it is checked. Without a scheme: https:// for a name, and http:// for
    `host:port` (a port is usually a device's own web page), except port 443 (https). The
    page shows this completed address before the test, so what is tested is on screen."""
    if "://" in text or text.lower().startswith(("tcp:", "ping:")):
        return text
    host, sep, port = text.partition(":")
    if sep and port.isdigit() and int(port) == 443:
        return f"https://{text}"
    if sep and port.isdigit():
        return f"http://{text}"
    return f"https://{text}"


def probe_entry(data: Mapping[str, Any]) -> dict[str, Any]:
    """The stored form of a website, port or ping. The values are checked by ProbeConfig."""
    for key in data:
        if key in REFUSED:
            raise CheckError(REFUSED[key], field=key)
    unknown = sorted(set(data) - set(FIELDS) - {"kind"})
    if unknown:
        raise CheckError(
            f"`{unknown[0]}` is not a field of a check in the dashboard.", field=unknown[0]
        )
    url = data.get("url")
    if not isinstance(url, str) or not url.strip():
        raise CheckError("Write the address first, for example https://example.org.", field="url")
    text = complete_address(_line(url, "url"))
    try:
        parts = urlsplit(text)
    except ValueError:
        raise CheckError(
            "This address is not valid, for example https://example.org.", field="url"
        ) from None
    if parts.username or parts.password:
        # The address is not echoed: it holds the secret.
        raise CheckError(
            "The address has a user name or a password in it. Leave them out.", field="url"
        )
    given = {key: value for key, value in data.items() if key in FIELDS and value is not None}
    given["url"] = text
    if isinstance(given.get("name"), str):
        given["name"] = _line(str(given["name"]), "name")
    try:
        probe = ProbeConfig.model_validate(given)
    except ValidationError as exc:
        first = exc.errors()[0]
        field = str(first["loc"][0]) if first["loc"] else None
        label = LABELS.get(field or "", "this value")
        raise CheckError(_plain(label, first), field=field) from None
    return probe.model_dump(mode="json", include=set(given))


def dns_entry(data: Mapping[str, Any]) -> dict[str, Any]:
    """The stored form of a DNS name, checked by the rules of `detectors.dns.names`."""
    unknown = sorted(set(data) - {"name", "kind"})
    if unknown:
        raise CheckError(
            f"`{unknown[0]}` is not a field of a DNS name in the dashboard.", field=unknown[0]
        )
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise CheckError("Write the name first, for example example.org.", field="name")
    name = _line(name, "name")
    try:
        names = DnsDetector.model_validate({"names": [name]}).names
    except ValidationError as exc:
        raise CheckError(_plain(LABELS["name"], exc.errors()[0]), field="name") from None
    if len(names) != 1 or not _NAME_SHAPE.fullmatch(names[0]) or len(names[0]) > 253:
        raise CheckError(
            "Write one name, for example example.org, without a space or a slash.", field="name"
        )
    return {"name": names[0]}


class DashboardChecks:
    """The checks of the dashboard, as the monitor uses them now."""

    def __init__(self, config: Config, store: Store) -> None:
        self.config = config
        self.store = store
        self.editable = config.server.edit_in_dashboard
        # Before any merge: the names that the file has.
        self.file_probes = list(config.probes)
        self.file_dns = list(config.detectors.dns.names)
        self.rows: list[DashboardCheck] = []
        self.reasons: dict[int, str] = {}  # check id -> why it is not used; "" when it is
        self._testing = asyncio.Lock()
        self._test_times: deque[float] = deque()  # monotonic, the tests of the last minute

    def load(self) -> None:
        """At the start: the rows are read and used. Said once when editing is off."""
        try:
            self.refresh()
        except (sqlite3.Error, ValueError):
            # A damaged row must not keep the monitor from starting: the file still works.
            log.exception("the checks of the dashboard cannot be read, so none is used")
            self.rows = []
            self.apply()
        if self.rows and not self.editable:
            log.warning(
                "%d checks from the dashboard are not used: server.edit_in_dashboard is off",
                len(self.rows),
            )

    def refresh(self) -> Merged:
        """Read the rows again, after a change, and merge them."""
        self.rows = self.store.list_dashboard_checks()
        return self.apply()

    def reason(self, check_id: int) -> str:
        return self.reasons.get(check_id, "")

    def apply(self) -> Merged:
        """Merge the used checks into the config, and say what that changed."""
        before = {p.name: str(p.url) for p in self.config.probes}
        file_names = {p.name for p in self.file_probes}
        probes = list(self.file_probes)
        dns = list(self.file_dns)
        self.reasons = {}
        for row in self.rows:
            if not self.editable:
                self.reasons[row.id] = SWITCHED_OFF
            elif row.kind == "probe":
                if row.name in file_names:
                    self.reasons[row.id] = FILE_WINS
                    continue
                try:
                    probe = ProbeConfig.model_validate(row.entry)
                except ValidationError:
                    self.reasons[row.id] = "This check is not valid any more, change or remove it"
                    continue
                probe._from_dashboard = True  # the references say "the check in the dashboard"
                probes.append(probe)
                self.reasons[row.id] = ""
            elif row.name in self.file_dns:
                self.reasons[row.id] = FILE_WINS_DNS
            else:
                dns.append(row.name)
                self.reasons[row.id] = ""
        self.config.probes = probes
        self.config.detectors.dns.names = dns
        after = {p.name: str(p.url) for p in probes}
        return Merged(
            gone=set(before) - set(after),
            moved={name for name in before.keys() & after.keys() if before[name] != after[name]},
        )

    # -- what the API answers -------------------------------------------------------------

    def listing(self, redact: Callable[[str], str], limited: bool) -> dict[str, Any]:
        """Every check: from the file and from the dashboard, used or not and why. Without a
        login only the kind, the name, where it is from, whether it is used and why: no
        address, no value and no change. Headers are never shown, only that there are some."""
        checks = [self.describe(row, limited) for row in self.rows]  # the dashboard's first
        checks += [self._file_probe(p, redact, limited) for p in self.file_probes]
        checks += [
            {"kind": "dns", "name": n, "from": "file", "used": True, "why": ""}
            for n in self.file_dns
        ]
        out: dict[str, Any] = {
            "editable": self.editable,
            "limited": limited,
            "limit": MAX_CHECKS,
            "checks": checks,
        }
        if not limited:
            out["changes"] = [change_view(c) for c in self.store.list_dashboard_changes(20)]
        return out

    def _file_probe(
        self, probe: ProbeConfig, redact: Callable[[str], str], limited: bool
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": "probe",
            "name": probe.name,
            "from": "file",
            "used": True,
            "why": "",
        }
        if not limited:
            out |= {
                "url": redact(str(probe.url)),
                "has_headers": bool(probe.headers or probe.headers_file),
            }
        return out

    def describe(self, row: DashboardCheck, limited: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "kind": row.kind,
            "name": row.name,
            "from": "dashboard",
            "used": self.reason(row.id) == "",
            "why": self.reason(row.id),
        }
        if not limited:
            out |= {
                "id": row.id,
                "entry": row.entry,
                "by": row.by,
                "changed": row.changed.isoformat(),
            }
        return out

    def yaml_text(self) -> str:
        """The checks in use, in the form of the config file. Loaded back by the config code
        in the tests, so that the text is valid."""
        probes = [row.entry for row in self.rows if row.kind == "probe" and not self.reason(row.id)]
        dns = [row.name for row in self.rows if row.kind == "dns" and not self.reason(row.id)]
        data: dict[str, Any] = {}
        if probes:
            data["probes"] = probes
        if dns:
            data["detectors"] = {"dns": {"names": dns}}
        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)

    # -- writes (the admin key is checked by the route) ------------------------------------

    def _allowed(self) -> None:
        if not self.editable:
            raise CheckError(OFF_TEXT, 403)

    def _file_has(self, kind: str, name: str) -> bool:
        if kind == "probe":
            return name in {p.name for p in self.file_probes}
        return name in self.file_dns

    def _parse(self, body: Mapping[str, Any]) -> tuple[str, dict[str, Any], str]:
        kind = body.get("kind", "probe")
        if kind == "probe":
            entry = probe_entry(body)
        elif kind == "dns":
            entry = dns_entry(body)
        else:
            raise CheckError("`kind` is `probe` (a website, port or ping) or `dns` (a name).")
        name = str(entry["name"])
        if self._file_has(kind, name):
            raise CheckError(FILE_WINS if kind == "probe" else FILE_WINS_DNS, 409, field="name")
        return kind, entry, name

    def _row(self, check_id: int) -> DashboardCheck:
        for row in self.store.list_dashboard_checks():
            if row.id == check_id:
                return row
        raise CheckError("There is no such check; it may have been removed.", 404)

    def create(self, body: Mapping[str, Any], actor: str, now: datetime) -> DashboardCheck:
        self._allowed()
        if len(self.store.list_dashboard_checks()) >= MAX_CHECKS:
            raise CheckError(f"There are {MAX_CHECKS} checks already. Remove one first.", 409)
        kind, entry, name = self._parse(body)
        try:
            return self.store.add_dashboard_check(kind, name, entry, actor, now)
        except sqlite3.IntegrityError:
            raise CheckError(
                "A check with this name exists already. Choose another name.", 409, field="name"
            ) from None

    def change(
        self, check_id: int, body: Mapping[str, Any], actor: str, now: datetime
    ) -> DashboardCheck:
        self._allowed()
        current = self._row(check_id)
        kind, entry, name = self._parse(body)
        if kind != current.kind:
            raise CheckError("The kind cannot change. Remove the check and add it again.")
        try:
            changed = self.store.change_dashboard_check(check_id, name, entry, actor, now)
        except sqlite3.IntegrityError:
            raise CheckError(
                "A check with this name exists already. Choose another name.", 409, field="name"
            ) from None
        if changed is None:
            raise CheckError("There is no such check; it may have been removed.", 404)
        return changed

    def remove(self, check_id: int, actor: str, now: datetime) -> None:
        self._allowed()
        if not self.store.remove_dashboard_check(check_id, actor, now):
            raise CheckError("There is no such check; it may have been removed.", 404)

    def undo(self, actor: str, now: datetime) -> None:
        self._allowed()
        last = self.store.list_dashboard_changes(1)
        if last and not last[0].undone:
            # A rename gives back the old name, which the file may have taken since.
            names = {last[0].name, str((last[0].old or {}).get("name", ""))} - {""}
            if any(self._file_has(last[0].kind, name) for name in names):
                raise CheckError("The config file has this name now, so it cannot be undone.", 409)
        try:
            self.store.undo_dashboard_change(actor, now)
        except ValueError as exc:
            raise CheckError(str(exc), 409) from None

    async def test(
        self,
        body: Mapping[str, Any],
        *,
        client: httpx.AsyncClient,
        unverified: httpx.AsyncClient,
        redact: Callable[[str], str],
        timeout_s: float,
    ) -> dict[str, Any]:
        """One check with the code of the real check. Its result goes to a store of its own
        and is dropped: no incident, no history. One at a time, and a few a minute."""
        if body.get("kind", "probe") != "probe":
            raise CheckError("A DNS name is not tested here. Save it, and see the page for it.")
        probe = ProbeConfig.model_validate(probe_entry(body))
        if self._testing.locked():
            raise CheckError("Another test is running. Wait for it, then try again.", 429)
        async with self._testing:
            now = time.monotonic()
            while self._test_times and now - self._test_times[0] >= 60:
                self._test_times.popleft()
            if len(self._test_times) >= TESTS_PER_MINUTE:
                raise CheckError("At most 10 tests a minute. Wait a minute, then try again.", 429)
            self._test_times.append(now)
            return await test_now(
                probe, client=client, unverified=unverified, redact=redact, timeout_s=timeout_s
            )


def change_view(change: DashboardChange) -> dict[str, Any]:
    return {
        "id": change.id,
        "ts": change.ts.isoformat(),
        "by": change.by,
        "what": change.what,
        "kind": change.kind,
        "name": change.name,
        "old": change.old,
        "new": change.new,
        "undone": change.undone,
    }


async def test_now(
    probe: ProbeConfig,
    *,
    client: httpx.AsyncClient,
    unverified: httpx.AsyncClient,
    redact: Callable[[str], str],
    timeout_s: float,
) -> dict[str, Any]:
    """The answer of one check: works or not, status, time, reason (the words of an incident)
    and until when the certificate is valid."""
    store = Store(":memory:")
    try:
        detector = HttpProbeDetector(
            [probe],
            client,
            store,
            failures_to_open=1,
            timeout_s=timeout_s,
            redact=redact,
            unverified=unverified,
        )
        await detector.check()
        rows = store.probe_history(probe.name, limit=1)
    finally:
        store.close()
    row = rows[0] if rows else None
    until = None
    parts = urlsplit(str(probe.url))
    if is_web(probe) and parts.scheme == "https" and probe.tls == "verify":
        cert = await fetch_cert(parts.hostname or "", parts.port or 443, timeout_s)
        until = cert.expires.isoformat() if cert.expires else None
    return {
        "works": bool(row and row.ok),
        "status": row.status_code if row else None,
        "ms": round(row.latency_ms) if row and row.latency_ms is not None else None,
        "reason": (row.error or "") if row else "no answer was recorded",
        "certificate_until": until,
    }
