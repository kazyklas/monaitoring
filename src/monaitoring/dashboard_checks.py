"""Checks that a person adds in the dashboard: websites, ports, pings and DNS names.

The rows are in the database (`dashboard_checks`). The config file always wins: an entry
whose name the file has is not used, and the page says so. The other entries are merged
into `config.probes` and `config.detectors.dns.names` in memory, so that the detectors, the
references and the AI see them at once, with no restart. With
`server.edit_in_dashboard: false` the entries in the database are not used at all.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from .config import Config, DnsDetector, ProbeConfig
from .models import DashboardCheck
from .store import Store

log = logging.getLogger(__name__)

MAX_CHECKS = 200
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
FILE_WINS = "the config file has a check with this name, so this one is not used"
FILE_WINS_DNS = "the config file has this name, so this one is not used"
SWITCHED_OFF = "editing in the dashboard is off (server.edit_in_dashboard), so this one is not used"


class CheckError(ValueError):
    """A value that cannot be used. The text is for the person and says what to do."""


def probe_entry(data: Mapping[str, Any]) -> dict[str, Any]:
    """The stored form of a website, port or ping. The values are checked by ProbeConfig."""
    for key in data:
        if key in REFUSED:
            raise CheckError(REFUSED[key])
    unknown = sorted(set(data) - set(FIELDS) - {"kind"})
    if unknown:
        raise CheckError(f"`{unknown[0]}` is not a field of a check in the dashboard.")
    url = data.get("url")
    if not isinstance(url, str) or not url.strip():
        raise CheckError("Write the address first, for example https://example.org.")
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        raise CheckError("This address is not valid, for example https://example.org.") from None
    if parts.username or parts.password:
        # Never echo the address: it holds the secret.
        raise CheckError("The address has a user name or a password in it. Leave them out.")
    given = {key: value for key, value in data.items() if key in FIELDS and value is not None}
    try:
        probe = ProbeConfig.model_validate(given)
    except ValidationError as exc:
        first = exc.errors()[0]
        field = ".".join(str(part) for part in first["loc"])
        msg = str(first["msg"]).removeprefix("Value error, ")
        if msg == "Field required":
            raise CheckError(f"Write `{field}` too.") from None
        raise CheckError(f"`{field}`: {msg}" if field else msg) from None
    return probe.model_dump(mode="json", include=set(given))


def dns_entry(data: Mapping[str, Any]) -> dict[str, Any]:
    """The stored form of a DNS name, checked by the rules of `detectors.dns.names`."""
    unknown = sorted(set(data) - {"name", "kind"})
    if unknown:
        raise CheckError(f"`{unknown[0]}` is not a field of a DNS name in the dashboard.")
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        raise CheckError("Write the name first, for example example.org.")
    try:
        names = DnsDetector.model_validate({"names": [name]}).names
    except ValidationError as exc:
        raise CheckError(str(exc.errors()[0]["msg"]).removeprefix("Value error, ")) from None
    if len(names) != 1:
        raise CheckError("Write one name, for example example.org.")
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

    def refresh(self) -> set[str]:
        """Read the rows again, after a change, and merge them. Returns what stopped."""
        self.rows = self.store.list_dashboard_checks()
        return self.apply()

    def reason(self, check_id: int) -> str:
        return self.reasons.get(check_id, "")

    def apply(self) -> set[str]:
        """Merge the used checks into the config. Returns the website names that were
        watched before and are not any more."""
        before = {p.name for p in self.config.probes}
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
                    probes.append(ProbeConfig.model_validate(row.entry))
                except ValidationError:
                    self.reasons[row.id] = "this check is not valid any more, change or remove it"
                    continue
                self.reasons[row.id] = ""
            elif row.name in self.file_dns:
                self.reasons[row.id] = FILE_WINS_DNS
            else:
                dns.append(row.name)
                self.reasons[row.id] = ""
        self.config.probes = probes
        self.config.detectors.dns.names = dns
        return before - {p.name for p in probes}
