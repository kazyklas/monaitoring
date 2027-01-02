"""What is watched, what is not, why, and what to do about it (`GET /api/coverage`).

Every check switches itself off quietly when its source is missing, so a dashboard can be all
green while half of the computer is not looked at. One function for each area says how it is.
It only collects what the checks already know: no request, no process and no file, so it
answers at once. A detector that is left out could not answer for itself, which is why the
areas are listed here; a test fails when a detector has none.

`monaitoring doctor` asks with `names=0`: then no name of a disk, channel, interface or host
and no error text is put into any sentence, where the sentence is made.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from contextvars import ContextVar
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel

from . import gpu_sysfs
from .aiuse import next_day
from .containers import denied_advice
from .detectors.checkfiles import advice_for
from .detectors.machines import socket_exists
from .detectors.publicname import FIXES, OFFLINE
from .detectors.user_units import MOST_OPEN
from .gpu import GpuState, words
from .host import in_image
from .mounts import NETWORK_DRIVE, REMOVABLE_DRIVE
from .store import is_storage_error

if TYPE_CHECKING:
    from .app import Monitor
    from .containers import Engines

log = logging.getLogger(__name__)

State = Literal["watching", "starting", "unset", "off", "missing", "no_access", "failing"]
HIDDEN = "coverage_hidden"  # in `meta`: the ids of the suggestions that are not wanted
MAX_SUGGESTIONS = 3
_NAMES = 3  # names shown in a detail; a computer can have 60 disks
_NAME_CHARS = 40

# False while an answer without names is put together (`collect`).
_WITH_NAMES: ContextVar[bool] = ContextVar("coverage_with_names", default=True)

CHECK_FAILED = "The last check failed."
CHECK_FAILED_FIX = "Look at the log of monaitoring; if it stays, report it as a bug."


class Area(BaseModel):
    id: str
    title: str
    state: State
    detail: str = ""  # what exactly is watched, in a few words
    reason: str = ""  # one short sentence, for all that is not watched as it could be
    fix: str = ""  # what to do, in one sentence
    until: datetime | None = None  # until when `reason` holds, shown in the reader's time
    docs: str = ""  # an anchor of the docs page
    told: bool = False  # who is told: nothing is watched here, the area is set up or not


class Suggestion(BaseModel):
    id: str
    text: str
    docs: str


class Coverage(BaseModel):
    areas: list[Area]
    suggestions: list[Suggestion] = []
    hidden: list[Suggestion] = []  # hidden with "I do not need this"; can be shown again
    names_left_out: bool = False  # asked with names=0, and no name is in any text


SUGGESTIONS = {
    s.id: s
    for s in (
        Suggestion(
            id="websites",
            text="Containers publish ports, but no website is checked. Add their addresses under "
            "probes in the config to hear when one stops answering.",
            docs="#cfg-probes",
        ),
        Suggestion(
            id="discovery-caddy",
            text="Caddy runs here. Set discovery.caddy.enabled to true to check the websites it "
            "serves.",
            docs="#discovery",
        ),
        Suggestion(
            id="discovery-traefik",
            text="Traefik runs here. Set discovery.traefik.enabled to true to check the websites "
            "it serves.",
            docs="#discovery",
        ),
        Suggestion(
            id="certificates",
            text="Websites with https are checked, but their certificates are not. Set "
            "detectors.tls.enabled to true to be warned before one ends.",
            docs="#cfg-detectors",
        ),
    )
}


def _count(number: int, one: str, many: str = "") -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def _names(names: list[str], one: str, many: str = "") -> str:
    """The names, or only how many of `one` there are when names are left out."""
    if not _WITH_NAMES.get():
        return _count(len(names), one, many)
    shown = [n if len(n) <= _NAME_CHARS else n[: _NAME_CHARS - 3] + "..." for n in names[:_NAMES]]
    more = f" and {len(names) - _NAMES} more" if len(names) > _NAMES else ""
    return ", ".join(shown) + more


def _sentence(text: str) -> str:
    text = text.strip().replace("`", "")
    return text[:1].upper() + text[1:].rstrip(".") + "." if text else ""


def _detector(m: Monitor, name: str) -> Any:
    return next((d for d in m.detectors if d.name == name), None)


def _failed(m: Monitor, *checks: str) -> bool:
    return any(m.selfwatch.failing(c) for c in checks)


def _is(state: State, detail: str = "", reason: str = "", fix: str = "") -> dict[str, Any]:
    return {"state": state, "detail": detail, "reason": reason, "fix": fix}


def _broken() -> dict[str, Any]:
    return _is("failing", reason=CHECK_FAILED, fix=CHECK_FAILED_FIX)


def _off(key: str) -> dict[str, Any]:
    return _is("off", reason="The config switches this off.", fix=f"Set {key} to true.")


def _services(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.systemd.enabled:
        return _off("detectors.systemd.enabled")
    units, scan = m.units, m.unit_scan
    if units is None or scan is None:
        return _is("missing", reason="monaitoring has no connection to systemd.")
    if getattr(units, "error", ""):
        advice = getattr(units, "advice", "")
        denied = any(w in units.error for w in ("AccessDenied", "PermissionError"))  # type: ignore[attr-defined]
        if advice or denied:
            return _is(
                "no_access",
                reason="monaitoring may not ask systemd.",
                fix=advice or "Let the user of monaitoring use the system D-Bus.",
            )
        if getattr(units, "absent", False):
            fix = (
                "If this computer runs systemd, mount the D-Bus socket as compose.yaml does."
                if in_image()
                else ""
            )
            return _is("missing", reason="There is no systemd to ask here.", fix=fix)
        return _is(
            "failing",
            reason="systemd does not answer.",
            fix="Check that systemd and D-Bus run on this computer.",
        )
    if _failed(m, "systemd-scan", "systemd-recovery", "systemd-timers", "user-units"):
        return _broken()
    if scan.watched is None:
        return _is("starting")
    said = [_count(scan.watched, "service")]
    if scan.timers:
        said.append(_count(scan.timers, "timer"))
    if scan.drives:
        said.append("1 drive or share" if scan.drives == 1 else f"{scan.drives} drives and shares")
    return _of_users(m, ", ".join(said))


def _of_users(m: Monitor, said: str) -> dict[str, Any]:
    """What the row about services says about the services of normal users."""
    found = _detector(m, "user-units")
    if found is None:
        return _is("watching", said)
    switch = "set detectors.systemd.user_units to true"
    if not found.journal.available:
        reason = "The system log cannot be read, so services of users are not watched."
        return _is("watching", said, reason, "Let monaitoring read the system log.")
    if found.users is None:
        if not found.logind_silent:
            return _is("watching", said)  # not asked yet
        reason = "logind does not answer, so services of users are not watched."
        return _is("watching", said, reason, f"Check that systemd-logind runs, or {switch}.")
    if not found.users:
        if not found.unwatched:
            return _is("watching", said)
        who = _count(found.unwatched, "logged-in user")
        reason = f"The services of {who} are not watched: they stop at the logout."
        fix = f"To watch them, run sudo loginctl enable-linger NAME, or {switch}."
        return _is("watching", said, reason, fix)
    said += f", and the services of {_count(len(found.users), 'user')}"
    if found.left_out:
        reason = (
            f"{_count(found.left_out, 'more broken service')} of users without an incident: "
            f"each user can have at most {MOST_OPEN}."
        )
        fix = "Repair some, or list what you do not need in detectors.systemd.ignore_units."
        return _is("watching", said, reason, fix)
    return _is("watching", said)


def _log(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.journal.enabled:
        return _off("detectors.journal.enabled")
    found = _detector(m, "journal")
    if not m.journal.available or found is None:
        return _is(
            "missing",
            reason="This computer has no journalctl, so there is no system log to read.",
        )
    reads = found.reads
    bad = [r for r in reads if r.failures]
    if advice := next((r.advice for r in bad if r.advice), ""):
        return _is("no_access", reason="monaitoring may not read the system log.", fix=advice)
    if bad:
        return _is(
            "failing",
            reason="The system log cannot be read.",
            fix="Look at the log of monaitoring for what journalctl says.",
        )
    if _failed(m, "journal"):
        return _broken()
    if not all(r.good for r in reads):
        return _is("starting")
    return _is("watching", "errors and known problems")


def _no_socket(m: Monitor, engines: Engines) -> dict[str, Any]:
    """Why there is no container engine to talk to."""
    if not engines.sockets:
        return _is(
            "unset",
            reason="The list of container sockets is empty.",
            fix="Set detectors.containers.sockets.",
        )
    if denied := engines.denied():
        return _is(
            "no_access",
            reason="monaitoring may not use the container socket.",
            fix=_sentence(denied_advice(denied[0].entry)),
        )
    return _is(
        "missing",
        reason="No Podman or Docker socket was found.",
        fix="If you use containers, point detectors.containers.sockets at the socket.",
    )


def _engine_down(who: str = "The container engine", detail: str = "") -> dict[str, Any]:
    return _is(
        "failing",
        detail,
        reason=f"{who} does not answer.",
        fix="Check that Podman or Docker runs.",
    )


def _engine_incident(m: Monitor, engines: Engines) -> dict[str, Any] | None:
    """While an engine has an open incident, the card must not say that all is watched."""
    try:
        open_ones = m.store.active_failing_keys("container-engine:")
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        return None
    if not open_ones:
        return None
    subject = open_ones[0][2]
    who = engines.kind(subject) or "The container engine"
    others = ", ".join(
        f"{_count(n, 'container')} in {kind or 'another engine'} watched"
        for c, kind, n in engines.status()
        if c.problem is None and c.label != subject
    )
    return _is(
        "failing",
        others,
        reason=f"{who} does not answer.",
        fix="Start it, or press Resolve on its incident if you removed it.",
    )


def _containers(m: Monitor) -> dict[str, Any]:
    """With the containers of normal users, which are read from the log, not from an engine."""
    said = _engine_containers(m)
    found = _detector(m, "user-containers")
    if found is None or said["state"] == "off":
        return said
    if _failed(m, "user-containers"):
        return _broken()
    if not found.running:
        return said
    users = f"{_count(found.running, 'container')} of normal users"
    if said["state"] in ("missing", "unset"):  # no engine of the system: these are all
        return _is("watching", users)
    said["detail"] = f"{said['detail']}, {users}" if said["detail"] else users
    return said


def _engine_containers(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.containers.enabled or m.containers is None:
        return _off("detectors.containers.enabled")
    engines = m.containers
    if down := _engine_incident(m, engines):
        return down
    if not (found := engines.status()):
        return _no_socket(m, engines)
    # An entry that never answered beside a working one is a remark, not a fault.
    works = [c for c, _, _ in found if c.problem is None]
    broken = [(c, k) for c, k, _ in found if c.problem is not None and (c.answered or not works)]
    if broken:
        client, kind = broken[0]
        if client.problem == "no permission":
            return _is(
                "no_access",
                reason="monaitoring may not use the container socket.",
                fix=_sentence(denied_advice(client.entry)),
            )
        others = ", ".join(
            f"{_count(n, 'container')} in {k or 'another engine'} watched"
            for c, k, n in found
            if c.problem is None
        )
        return _engine_down(kind or "The container engine", others)
    if _failed(m, "containers"):
        return _broken()
    detector = _detector(m, "containers")
    if detector is None or detector.watched is None:
        return _is("starting")
    detail = _count(detector.watched, "container")
    if len(works) > 1:
        detail = ", ".join(
            f"{_count(n, 'container')} in {kind or 'an engine'}" for kind, n in detector.per_engine
        )
    if denied := engines.denied():
        which = denied[0].label if _WITH_NAMES.get() else "one of the sockets"
        return _is(
            "watching",
            detail,
            f"monaitoring may not use {which}, so containers of that engine are not seen.",
            _sentence(denied_advice(denied[0].entry)),
        )
    if silent := [c for c, _, _ in found if c.problem is not None]:
        which = silent[0].label if _WITH_NAMES.get() else "one of the sockets"
        return _is(
            "watching",
            detail,
            f"Nothing answers on {which}.",
            "Start that engine, or remove the entry from detectors.containers.sockets.",
        )
    if detector.memory.reason:
        return _is("watching", detail, "Memory limits are not watched.", detector.memory.reason)
    return _is("watching", detail)


def _images(m: Monitor) -> dict[str, Any]:
    if not m.config.images.enabled or m.images is None:
        return _off("images.enabled")
    images = m.images
    if not images.client.status():
        return _no_socket(m, images.client)
    if images.error:
        return _is(
            "failing",
            reason=_sentence(f"The image list could not be read: {images.error}")
            if _WITH_NAMES.get()
            else "The image list could not be read.",
            fix="Check that Podman or Docker answers.",
        )
    if _failed(m, "images"):
        return _broken()
    if images.refreshed_at is None:
        return _is("starting")
    asked = ", newer ones looked for" if m.config.images.registry_check else ""
    return _is("watching", _count(len(images.rows), "image") + asked)


def _websites(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.probes.enabled:
        return _off("detectors.probes.enabled")
    probes = m.all_probes()
    found = len(probes) - len(m.config.probes)
    noun = "website" if all(p.url.scheme in ("http", "https") for p in probes) else "check"
    detail = _count(len(probes), noun) if probes else ""
    if found > 0:
        detail += f", {found} of them found by discovery"
    if m.discovery.enabled and m.discovery.errors:
        return _is(
            "failing",
            detail,
            reason="The list of websites could not be read from the proxy.",
            fix="Check the address under discovery and that the proxy runs.",
        )
    if not probes:
        return _is(
            "unset",
            reason="No website is checked.",
            fix="Add addresses under probes, or turn on discovery.",
        )
    if _failed(m, "http-probe"):
        return _broken()
    detector = m.probe_detector
    if detector is not None and detector.pings_refused and not detector.last_ok:
        return _is(
            "failing",
            detail,
            reason="Pings are not allowed on this computer.",
            fix="Set net.ipv4.ping_group_range, or use tcp:// checks.",
        )
    if detector is None or not detector.last_ok:
        return _is("starting", detail)
    return _is("watching", detail)


def _certificates(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.tls.enabled:
        return _off("detectors.tls.enabled")
    if m.tls is None or not m.tls.targets():
        return _is(
            "unset",
            reason="No certificate of a website with https is checked.",
            fix="Add an https address under probes. One with `tls: ignore` does not count.",
        )
    if _failed(m, "tls"):
        return _broken()
    seen = m.tls.status.values()
    if not seen:
        return _is("starting")
    read = sum(1 for s in seen if s.expires or (s.error and "rejected" in s.error))
    if not read:
        return _is(
            "failing",
            reason="No certificate could be read at the last check.",
            fix="Check that the websites with https answer.",
        )
    unread = len(seen) - read
    more = f", {unread} could not be read" if unread else ""
    return _is("watching", _count(read, "certificate") + more)


def _dns(m: Monitor) -> dict[str, Any]:
    cfg = m.config.detectors.dns
    if not cfg.enabled:
        return _off("detectors.dns.enabled")
    if not cfg.names:
        return _is(
            "unset", reason="No name is looked up.", fix="Add names under detectors.dns.names."
        )
    if _failed(m, "dns"):
        return _broken()
    found = _detector(m, "dns")
    if found is None or not found.checked:
        return _is("starting")
    count = _count(len(cfg.names), "name")
    if _WITH_NAMES.get():
        return _is("watching", f"{count}: {_names(cfg.names, 'name')}")
    return _is("watching", count)


def _network(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.network.enabled:
        return _off("detectors.network.enabled")
    if _failed(m, "network"):
        return _broken()
    found = _detector(m, "network")
    if found is None or found.route_readable is None:
        return _is("starting")
    if not found.route_readable:
        return _is("missing", reason="The routing table of this computer cannot be read.")
    connection = found.connection
    if connection is None:
        return _is("watching", "the default route")
    if connection.memory.worked:
        used = connection.interface
        through = f" through {used}" if used and _WITH_NAMES.get() else ""
        return _is("watching", f"the default route and the internet{through}")
    if connection.answered is False:
        return _is(
            "watching",
            "the default route; no connection to the internet since monaitoring was "
            "installed; not watched",
        )
    return _is("watching", "the default route")


def _public_names(m: Monitor) -> dict[str, Any]:
    cfg = m.config.detectors.network
    if not cfg.enabled:
        return _off("detectors.network.enabled")
    if not cfg.public_names:
        return _is(
            "unset",
            reason="No name is compared with the address of this home.",
            fix="Add your dynamic DNS name under detectors.network.public_names.",
        )
    if _failed(m, "publicname"):
        return _broken()
    found = _detector(m, "publicname")
    if found is None or not found.checked:
        return _is("starting")
    count = _count(len(cfg.public_names), "name")
    detail = f"{count}: {_names(cfg.public_names, 'name')}" if _WITH_NAMES.get() else count
    if not found.why:
        return _is("watching", detail)
    reason = " ".join(dict.fromkeys(found.why.values()))
    fix = " ".join(FIXES[w] for w in dict.fromkeys(found.why.values()) if w in FIXES)
    none_judged = len(found.why) == len(cfg.public_names) and OFFLINE not in found.why.values()
    state: State = "failing" if none_judged else "watching"
    return _is(state, detail, reason=reason, fix=fix)


def _domains(m: Monitor) -> dict[str, Any]:
    cfg = m.config.detectors.domains
    if not cfg.enabled:
        return _off("detectors.domains.enabled")
    if not cfg.names:
        return _is(
            "unset",
            reason="No domain name is checked for its end date.",
            fix="Write your names under detectors.domains.names.",
        )
    if _failed(m, "domains"):
        return _broken()
    found = _detector(m, "domains")
    if found is None or not found.checked:
        return _is("starting")
    count = _count(len(cfg.names), "name")
    detail = f"{count}: {_names(cfg.names, 'name')}" if _WITH_NAMES.get() else count
    reasons = list(dict.fromkeys(found.why.values()))
    if found.silent:
        reasons.append("No answer from the registry for 7 days.")
    if not reasons:
        return _is("watching", detail)
    none_watched = len(found.why) == len(cfg.names) and not found.silent
    reason = " ".join(reasons)
    if (
        none_watched and set(found.why) <= found.undated
    ):  # no date from the registry: nothing is broken
        return _is(
            "unset",
            detail,
            reason,
            "Write the end date into your calendar: this registry tells it to nobody.",
        )
    fix = "Leave out the names that cannot be watched, or check the internet connection."
    return _is("failing" if none_watched else "watching", detail, reason, fix)


def _vpn(m: Monitor) -> dict[str, Any]:
    """Tailscale and the tunnels, with what is left to do about them."""
    det = m.config.detectors
    plain = det.network.vpn_interfaces if det.network.enabled else []
    enabled = det.vpn.enabled
    if not enabled and not plain:
        return _off("detectors.vpn.enabled")
    if (plain and _failed(m, "network")) or (enabled and _failed(m, "vpn")):
        return _broken()
    found = _detector(m, "vpn") if enabled else None
    network = _detector(m, "network")
    if enabled and (found is None or not found.checked):
        return _is("starting")
    if plain and (network is None or network.route_readable is None):
        return _is("starting")
    said = ["Tailscale"] if found and found.tailscale == "watched" else []
    tunnels = list(dict.fromkeys([*plain, *(det.vpn.tunnels if found else [])]))
    if tunnels:
        said.append(_names(tunnels, "tunnel"))
    detail = ", ".join(said)
    reason = fix = ""
    if found and found.tailscale == "silent":
        reason = "Tailscale does not answer."
        fix = "Check that it runs: systemctl status tailscaled."
    elif found and found.no_ping:
        which = _names(sorted(found.no_ping), "address", "addresses")
        reason = f"Pings are not allowed, so nothing asks {which}."
        fix = "Set net.ipv4.ping_group_range, or write a port, such as 10.0.0.1:22."
    elif found and found.own_addresses:
        which = _names(found.own_addresses, "tunnel address", "tunnel addresses")
        reason = f"This computer answers itself at {which}, so that check never fails."
        fix = "Write the address of the computer at the other end of the tunnel."
    elif found and found.unchecked:
        number = len(found.unchecked)
        which = _names(found.unchecked, "WireGuard interface")
        reason = f"{which} {'is' if number == 1 else 'are'} there, but nobody checks whether "
        reason += "the other side answers."
        fix = "Write an address of the other side under detectors.vpn.tunnels, such as "
        fix += "wg0: 10.0.0.1."
    elif found and found.tailscale == "off":
        reason = "Tailscale is switched off."
        fix = "Run sudo tailscale up, if you want it."
    elif found and found.tailscale == "gone":
        reason = "Tailscale is not running."
        fix = "Run sudo systemctl start tailscaled, if you want it."
    if detail:
        return _is("watching", detail, reason, fix)
    if found and found.tailscale == "silent":
        return _is("failing", reason=reason, fix=fix)
    if not reason:
        reason = "No VPN is checked."
        fix = "Write its interface and an address of the other side under detectors.vpn.tunnels."
    return _is("unset", reason=reason, fix=fix)


def _machines(m: Monitor) -> dict[str, Any]:
    """Virtual machines, asked from libvirt with virsh. Off until the config says so."""
    cfg = m.config.detectors.machines
    if not cfg.libvirt:
        if socket_exists():  # libvirt runs here, so say how to watch its machines
            return _is(
                "off",
                reason="libvirt runs on this computer, but its machines are not watched.",
                fix="Set detectors.machines.libvirt to true.",
            )
        return _off("detectors.machines.libvirt")
    found = _detector(m, "machines")
    if _failed(m, "machines"):
        return _broken()
    if found is None or not found.checked or found.state == "late":
        return _is("starting")
    if found.state == "no virsh":
        return _is(
            "missing",
            reason="virsh is not installed, so no machine is asked.",
            fix="Install libvirt's virsh, or set detectors.machines.libvirt to false.",
        )
    if found.state == "down":
        return _is(
            "failing",
            reason="libvirt does not answer, so its machines are not asked.",
            fix="Check that libvirt runs on this computer.",
        )
    return _is("watching", _count(found.machines, "machine"))


def _power(m: Monitor) -> dict[str, Any] | None:
    """None: no UPS, no battery and nothing that was asked for, so nothing to show."""
    cfg = m.config.detectors.power
    written = isinstance(cfg.nut, list) or isinstance(cfg.apcupsd, list) or cfg.battery is True
    if not cfg.enabled or not (cfg.nut or cfg.apcupsd or cfg.battery is not False):
        return _off("detectors.power.enabled")
    found = m.power
    if _failed(m, "power"):
        return _broken()
    laptop = None if found is None else found.laptop
    if laptop is not None and laptop.silent:
        return _silent_battery()
    if found is None or not found.checked:
        return _is("starting") if written else None
    views = [v for v in found.views() if not v.laptop]
    names = [v.name for v in views]
    detail = [_names(names, "UPS")] if views else []
    if laptop is not None and laptop.reading is not None:
        detail.append(f"laptop battery: {laptop.learning()}")
    lost = [v.name for v in views if v.state == "no connection"] + found.unanswered
    if lost:
        return _is(
            "failing",
            "; ".join(detail),
            reason=f"No answer about {_names(lost, 'UPS')}.",
            fix="Check that NUT or apcupsd runs there and lets this computer ask.",
        )
    if not detail:
        if cfg.battery is True:
            return _is("missing", reason="No battery was found in /sys/class/power_supply.")
        return _is("missing", reason="The UPS program lists no UPS.") if written else None
    return _is("watching", "; ".join(detail))


def _silent_battery() -> dict[str, Any]:
    return _is(
        "failing",
        reason="The files of the battery do not answer.",
        fix="Restart the computer, or set detectors.power.battery to false.",
    )


def _upkeep(m: Monitor) -> dict[str, Any]:
    cfg = m.config.detectors.upkeep
    if not cfg.enabled:
        return _off("detectors.upkeep.enabled")
    if _failed(m, "upkeep", "updates"):
        return _broken()
    found = m.upkeep
    if found is None or not found.looked:
        return _is("starting")
    said = []
    if cfg.clock and (found.sync is not None or found.offset is not None):
        said.append("the clock")
    if found.restart_needed is not None:
        said.append("a needed restart")
    if found.release is not None:
        end = found.release.end
        said.append(f"the end of support ({end.day} {end:%B %Y})")
    missing = ""
    if (updates := m.updates) is not None and cfg.updates:
        if updates.answer is not None:
            said.append("security updates" if updates.security_waiting is not None else "updates")
        elif updates.seen.built is not None:
            said.append("the age of the packages")
        missing = updates.why
        if missing and not _WITH_NAMES.get():  # what apt or dnf said may name packages
            missing = missing.partition(":")[0].rstrip(".") + "."
    if (newer := m.newversion) is not None:
        said.append("a newer version of monaitoring")
        missing = " ".join(filter(None, (missing, newer.why())))
    if not said:
        nothing = "Nothing about this computer's upkeep can be read here."
        return _is("missing", reason=missing or nothing)
    if found.sync is not None and not found.sync.synchronized and not found.synced_before():
        return _is(
            "watching",
            ", ".join(said),
            "The clock of this computer is not synchronized, and was not since monaitoring "
            "watches it. That is normal in some virtual machines.",
            "To synchronize it, run: sudo timedatectl set-ntp true",
        )
    return _is("watching", ", ".join(said), missing)


def _resources(m: Monitor) -> tuple[dict[str, Any] | None, Any]:
    """The answer that disks, memory and the graphics card share, or the detector."""
    if not m.config.detectors.resources.enabled:
        return _off("detectors.resources.enabled"), None
    if _failed(m, "resources"):
        return _broken(), None
    found = _detector(m, "resources")
    if found is None or found.last is None:
        return _is("starting"), None
    return None, found


def _disks(m: Monitor) -> dict[str, Any]:
    early, found = _resources(m)
    if early is not None:
        return early
    last = found.last
    if problems := [p for p in last.disk_problems if p.kind != "waiting"]:
        first = problems[0]
        which, said = f"Disk {_names([first.path], 'disk')}", first.reason.rstrip(".")
        if not _WITH_NAMES.get():
            which = "A disk"
            said = {"no-answer": "does not answer", "missing": "is not mounted"}.get(
                first.kind, "cannot be read"
            )
        return _is(
            "no_access" if "Permission denied" in first.reason else "failing",
            _names([p.path for p in problems], "disk"),
            reason=f"{which} {said}.",
            fix="Mount it again. If you took it out on purpose, press Resolve on its incident."
            if first.kind == "missing"
            else "Check that the disk is mounted and that monaitoring may read it.",
        )
    if not last.disks:
        return _is("starting")
    detail = _names([d.path for d in last.disks], "disk")
    if last.disks_hidden:
        hidden = _names(last.disks_hidden, "disk")
        it = "it" if len(last.disks_hidden) == 1 else "them"
        return _is(
            "watching",
            detail,
            f"monaitoring cannot see {hidden}: the settings of its service hide {it}.",
            "Set ProtectHome=read-only in the settings of the service and restart it.",
        )
    if m.disk_list.container_only:
        only = len(last.disks) == 1 and last.disks[0].path == "/"
        return _is(
            "watching",
            detail,
            "Only the disk of the containers is watched."
            if only
            else "Only the disks that are mounted into the container are watched.",
            "To watch all disks, add the line /:/host:ro,rslave to the volumes of monaitoring "
            "in compose.yaml and create the container again.",
        )
    for why, said in (
        (NETWORK_DRIVE, "Network drives are not watched by themselves"),
        (REMOVABLE_DRIVE, "Removable drives that are not in /etc/fstab are not watched"),
    ):
        if names := [name for name, reason in last.disks_left_out.items() if reason == why]:
            path = names[0] if _WITH_NAMES.get() else "/path"
            return _is(
                "watching",
                detail,
                f"{said}: {_names(names, 'drive')}.",
                f'To watch it too: detectors.resources.disks: [auto, "{path}"] in the config.',
            )
    return _is("watching", detail)


def _drives(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.drives.enabled:
        return _off("detectors.drives.enabled")
    if _failed(m, "drives"):
        return _broken()
    found = _detector(m, "drives")
    if found is None or found.reading is None:
        return _is("starting")
    reading = found.reading
    on_host = " on the computer" if in_image() else ""
    if reading.state == "no bus":
        fix = "Mount the D-Bus socket as compose.yaml does." if in_image() else ""
        return _is("missing", reason="There is no system D-Bus to ask udisks2 on.", fix=fix)
    if reading.state == "missing":
        fix = f"Install the package udisks2{on_host} (NixOS: services.udisks2.enable = true;)."
        return _is("missing", reason="udisks2 is not there to ask.", fix=fix)
    if reading.state == "denied":
        fix = "Let the user of monaitoring use udisks2 on the system D-Bus."
        return _is("no_access", reason="monaitoring may not ask udisks2.", fix=fix)
    if reading.state != "ok":
        fix = f"Check that udisks2 runs{on_host}: systemctl status udisks2."
        return _is("failing", reason="udisks2 does not answer.", fix=fix)
    watched = [v.name for v in found.views]
    detail = _count(len(watched), "drive") if watched else ""
    reasons, fix = [], ""
    if reading.silent:
        says = "says" if len(reading.silent) == 1 else "say"
        names = _names(list(reading.silent), "drive")
        reasons.append(f"{names} {says} nothing about health.")
    if reading.nvme_unread:
        reasons.append(f"{reading.nvme_unread}.")
        if "2.10" in reading.nvme_unread:
            fix = "Update the system to get a newer udisks2."
    if not watched:
        if reading.drives:
            reasons.insert(0, "The config ignores every drive that reports its health.")
        reasons = reasons or ["No drive here reports its health."]
        return _is("missing", reason=" ".join(reasons), fix=fix)
    return _is("watching", detail, " ".join(reasons), fix)


def _sensors(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.sensors.enabled:
        return _off("detectors.sensors.enabled")
    if _failed(m, "sensors"):
        return _broken()
    found = _detector(m, "sensors")
    if found is None or found.reading is None:
        return _is("starting")
    reading = found.reading
    if not reading.listed:
        fix = "Restart the computer if it stays so."
        return _is("failing", reason="The list of sensors does not answer.", fix=fix)
    groups = list(reading.units.values())
    parts = []
    if number := groups.count("processor"):
        parts.append("processor" if number == 1 else f"{number} processors")
    if number := groups.count("memory"):
        parts.append(_count(number, "memory module"))
    if number := groups.count("drive"):
        parts.append(_count(number, "drive"))
    if number := groups.count("other"):
        parts.append(_count(number, "other chip"))
    if found.fans:
        watched = sum(f.always for f in found.fans)
        learning = found.learning
        are = "is" if learning == 1 else "are"
        if watched:
            parts.append(_count(watched, "fan"))
            if learning:
                parts.append(f"{learning} more {are} being learned")
        elif learning:
            parts.append(f"{_count(learning, 'fan')} {are} being learned")
        else:
            parts.append(f"{_count(len(found.fans), 'fan')} not watched")
    remarks = list(found.remarks)
    if reading.hung:
        remarks.insert(0, f"No answer from {_names(sorted(set(reading.hung)), 'chip')}.")
    if not _WITH_NAMES.get() and remarks:
        remarks = ["A sensor or fan cannot be watched."]
    restart = "Restart the computer if it stays so."
    if not parts:
        if reading.hung:  # there are sensors, so not the words of a computer without them
            return _is("failing", reason=" ".join(remarks), fix=restart)
        reason = "This computer reports no temperatures. That is normal in a virtual machine."
        return _is("missing", reason=" ".join([reason, *remarks]))
    fix = restart if reading.hung else ""
    if found.remarks:
        fix = "Open the temperatures on the dashboard for the names."
    return _is("watching", ", ".join(parts), " ".join(remarks), fix)


def _memory(m: Monitor) -> dict[str, Any]:
    early, found = _resources(m)
    if early is not None:
        return early
    if found.last.memory_percent is None:
        return _is("missing", reason="The memory use of this computer cannot be read.")
    if not m.config.detectors.resources.oom:
        return _is("watching", "memory use")
    if found.names_kills:
        return _is("watching", "memory use and out-of-memory kills")
    if found.counts_kills:
        return _is("watching", "memory use; out-of-memory kills only as a number")
    return _is(
        "failing",
        "memory use",
        reason="Out-of-memory kills cannot be seen.",
        fix="Let monaitoring read the system log.",
    )


def _gpu(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.resources.enabled:
        return _off("detectors.resources.enabled")
    if _failed(m, "gpu"):
        return _broken()
    found = _detector(m, "gpu")
    if found is None or found.state is None:
        return _is("starting")
    state = found.state
    if found.problems:
        subject, (what, do) = next(iter(found.problems.items()))
        reason = f"{_names([subject], 'graphics card')}: {what}."
        if not _WITH_NAMES.get():
            reason = "A graphics card does not answer."
        names = _names(list(found.problems), "graphics card")
        return _is("failing", names, reason=reason, fix=_sentence(do))
    nvidia = _nvidia(state)
    others = state.others
    # What is wrong with NVIDIA's is said, unless there is no card of theirs to use.
    no_nvidia = state.state == "none" or (
        state.state in ("ok", "failed") and state.present == () and not state.cards
    )
    if nvidia is not None and not (no_nvidia and (others or state.unknown)):
        return nvidia
    if state.unknown:
        makers = " and ".join(gpu_sysfs.NAMES[m] for m in sorted(state.unknown))
        reason = f"The {makers} graphics card does not answer."
        return _is("failing", reason=reason, fix="Restart the computer.")
    asleep = [g for g in (*state.cards, *others) if g.asleep]
    if others and len(asleep) == len(state.every):
        return _is("watching", "asleep to save power; it is not woken for a check")
    hot = [g.name for g in state.every if g.temperature_c is not None and g.heat_alert]
    if hot:
        return _is("watching", f"temperature of {_names(hot, 'graphics card')}")
    if others:  # a chip in a processor, or a card without a temperature
        return _is("watching", _names([g.name for g in state.every], "graphics card"))
    return _is("missing", reason="The graphics card reports no temperature.")


def _nvidia(state: GpuState) -> dict[str, Any] | None:
    """What is to be said when the NVIDIA cards are not watched. None: they are."""
    if state.state == "asleep":
        if state.others:
            return None
        return _is("watching", "asleep to save power; it is not woken for a check")
    lent = state.lent or (state.others_lent and not state.others)
    if lent and state.state == "none":
        return _is("missing", reason="A virtual machine has the graphics card.")
    # A computer without a card can have `nvidia-smi`, which then fails: that is not a fault.
    if state.state == "none" or (state.state == "failed" and state.present == ()):
        reason = "No NVIDIA, AMD or Intel Arc graphics card was found."
        return _is("missing", reason=reason)
    if state.state == "no program":
        fix = "Install the NVIDIA driver with its tool nvidia-smi."
        if in_image():
            fix = "Give the card to the container, see the block in compose.yaml."
        reason = "An NVIDIA card is there, but nvidia-smi was not found."
        return _is("missing", reason=reason, fix=fix)
    if state.state != "ok":
        what, do = words(state, image=in_image())
        # What nvidia-smi said can be in `what`.
        reason = "The graphics card cannot be read" + (f": {what}." if _WITH_NAMES.get() else ".")
        return _is("failing", reason=reason, fix=_sentence(do))
    if not state.cards:
        return _is("missing", reason="nvidia-smi lists no graphics card.")
    return None


def _storage(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.storage.enabled:
        return _off("detectors.storage.enabled")
    if _failed(m, "storage"):
        return _broken()
    found = _detector(m, "storage")
    if found is None or found.found is None:
        return _is("starting")
    seen = found.found
    if seen.unknown:
        folder = {"md": "/sys/block", "zfs": "/proc/spl/kstat/zfs"}
        kind = sorted(seen.unknown)[0]
        return _is(
            "no_access",
            reason=f"{folder.get(kind, f'/sys/fs/{kind}')} cannot be read.",
            fix="Let the user that runs monaitoring read this folder.",
        )
    parts = []
    if arrays := [a for a in seen.arrays if not a.container]:
        parts.append(_count(len(arrays), "RAID array"))
    if seen.pools:
        parts.append(_count(len(seen.pools), "ZFS pool"))
    if seen.btrfs:
        parts.append(_count(len(seen.btrfs), "Btrfs file system"))
    log_readable = found.journal is not None and found.journal.available
    errors = len(seen.ext4) + (seen.others if log_readable else 0)
    if errors:
        parts.append(f"errors of {_count(errors, 'file system')}")
    if parts:
        return _is("watching", ", ".join(parts))
    if seen.others:
        reason = "Their errors are only in the system log, which monaitoring cannot read."
        return _is("missing", reason=reason, fix="Let monaitoring read the system log.")
    return _is("missing", reason="This computer has no RAID, ZFS or Btrfs.")


def _crashes(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.crashes.enabled:
        return _off("detectors.crashes.enabled")
    if _failed(m, "crashes"):
        return _broken()
    found = _detector(m, "crashes")
    if found is None or not found.checked:
        return _is("starting")
    if not found.journal.available:
        reason = "The system log cannot be read, so a crash goes unnoticed."
        return _is("missing", reason=reason, fix="Let monaitoring read the system log.")
    return _is("watching", "restarts, crashed programs, kernel and hardware errors")


def _logins(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.logins.enabled:
        return _off("detectors.logins.enabled")
    if _failed(m, "logins"):
        return _broken()
    found = _detector(m, "logins")
    if found is None or not found.checked:
        return _is("starting")
    if not found.journal.available:
        reason = "The system log cannot be read, so a login goes unnoticed."
        return _is("missing", reason=reason, fix="Let monaitoring read the system log.")
    if until := found.learning_until(m.now()):
        day = until.astimezone()
        return _is("watching", f"learning until {day.day} {day:%B}")
    return _is("watching", "logins over SSH from a new network")


def _accounts(m: Monitor) -> dict[str, Any]:
    if not m.config.detectors.accounts.enabled:
        return _off("detectors.accounts.enabled")
    if in_image():
        reason = "The users in the container are those of its image, not of your computer."
        return _is("missing", reason=reason, fix="Install monaitoring without a container.")
    if _failed(m, "accounts"):
        return _broken()
    found = _detector(m, "accounts")
    if found is None or not found.checked:
        return _is("starting")
    if found.error:
        reason = "The list of users cannot be read, so a new one goes unnoticed."
        return _is("missing", reason=reason, fix="Look at /etc/passwd and /etc/group.")
    return _is("watching", "new users and new administrators")


def _pressure(m: Monitor) -> dict[str, Any]:
    cfg = m.config.detectors.pressure
    if not cfg.enabled:
        return _off("detectors.pressure.enabled")
    if _failed(m, "pressure"):
        return _broken()
    found = _detector(m, "pressure")
    if found is None or found.has_pressure is None:
        return _is("starting")
    swap = cfg.swap and bool(found.swap_total)
    if found.has_pressure:
        return _is("watching", "memory, drive and processor pressure" + (", swap" if swap else ""))
    reason = "This kernel reports no pressure values (PSI)."
    fix = "If it was built with PSI, add psi=1 to the kernel command line."
    if swap:
        return _is("watching", "swap only", reason, fix)
    return _is("missing", reason=reason, fix=fix)


def _ai(m: Monitor) -> dict[str, Any]:
    models = m.config.models
    if models.default is None:
        return _is(
            "unset",
            reason="No AI model is set up, so incidents are not explained.",
            fix="Add a model under models.default.",
        )
    if m.diagnoser.failed:
        return _is(
            "failing",
            reason="The last AI explanation failed.",
            fix="Press Test in Settings to try the model, or open the incident to read why.",
        )
    if m.claude_problem:
        fix = "Open Settings on the dashboard, it says what is missing."
        if _WITH_NAMES.get():
            fix = _sentence(m.claude_problem)
        return _is("failing", reason="Claude Code is not ready.", fix=fix)
    second = " and a second model" if models.escalation else ""
    watching = _is("watching", "a model" + second)
    now = m.now()
    limit = m.diagnoser.daily_limit(now)
    if limit is None or not limit.reached:
        return watching
    if limit.number == 0:
        return _is("watching", "a model" + second + ", asked only on request")
    left_out = "new problems get no AI explanation"
    if not limit.every:
        left_out = "models that cost money are not asked"
    return watching | {
        "reason": f"The limit of {limit.number} for today is used up, so {left_out}.",
        "fix": "To ask more often, raise models.default.daily_budget.",
        "until": next_day(now),
    }


def _messages(m: Monitor) -> dict[str, Any]:
    if not m.config.notify:
        return _is(
            "unset",
            reason="No messages are sent: problems only show on this dashboard.",
            fix="Add a channel under notify.",
        )
    if failing := m.failing_notifiers():
        return _is(
            "failing",
            reason="Messages to "
            f"{_names([f.notifier for f in failing], 'channel')} are not arriving.",
            fix="Check that the service is running and that its address and key are right, "
            "then use Send test.",
        )
    try:
        given_up = m.store.given_up()
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        given_up = {}
    if given_up:
        return _is(
            "failing",
            reason=f"Some messages via {_names(list(given_up), 'channel')} were given up on.",
            fix="Fix the channel, then use Send test.",
        )
    if _failed(m, "outbox"):
        return _broken()
    names = list(m.outbox.notifiers)
    count = _count(len(names), "channel")
    if _WITH_NAMES.get():
        return _is("watching", f"{count}: {_names(names, 'channel')}")
    return _is("watching", count)


def _jobs(m: Monitor) -> dict[str, Any]:
    if _failed(m, "jobs"):
        return _broken()
    names = [row.name for row in m.store.jobs()]
    if not names:
        return _is(
            "unset",
            reason="Nobody notices when a backup or another job did not run.",
            fix="Put `monaitoring job NAME --every 1d --` in front of the command, or add `jobs:`.",
        )
    count = _count(len(names), "job")
    if _WITH_NAMES.get():
        return _is("watching", f"{count}: {_names(names, 'job')}")
    return _is("watching", count)


def _heartbeat(m: Monitor) -> dict[str, Any]:
    cfg = m.config.heartbeat
    if not (cfg.url or cfg.url_file):
        return _is(
            "unset",
            reason="Nobody notices when this computer is off.",
            fix="Add heartbeat.url or heartbeat.url_file.",
        )
    if _failed(m, "heartbeat"):
        return _broken()
    if m.heartbeat_last is None:
        return _is("starting")
    reason, fix = m.heartbeat_last
    if reason:
        return _is("failing", reason=reason, fix=fix)
    return _is("watching", f"a ping every {cfg.interval_s:g} s")


CHECKS_FIX = (
    "Make the checks folder a real folder, owned by root or this service, not writable by others."
)


def _checks(m: Monitor) -> dict[str, Any] | None:
    det = _detector(m, "checks")
    if det is None:
        return None
    if _failed(m, "checks"):
        return _broken()
    if det.folder_state == "starting":
        return _is("starting")
    if det.folder_state == "unreadable":
        return _is(
            "no_access",
            reason=f"The checks folder cannot be read: {det.folder_reason}.",
            fix=CHECKS_FIX,
        )
    down = det.down_subjects
    if down:
        names = _names(
            [s.removeprefix("exporter ") for s in down], "exporter address", "exporter addresses"
        )
        count = _count(len(down), "exporter address", "exporter addresses")
        verb = "does" if len(down) == 1 else "do"
        return _is(
            "failing",
            names,
            reason=f"{count} {verb} not give values.",
            fix="Check that the exporter runs at that address; its checks wait until it answers.",
        )
    broken = det.broken_files
    if broken:
        names = _names(list(broken), "result file")
        return _is(
            "failing",
            names,
            reason=f"{_count(len(broken), 'result file')} cannot be read.",
            fix=advice_for(broken.values()),
        )
    if det.listed_off:
        return _is(
            "unset",
            reason=f"{_count(det.listed_off, 'program')} listed in checks.commands, "
            "but they do not run.",
            fix="Set checks.allow_commands: true in the config file to let them run.",
        )
    untrusted = det.untrusted_programs
    if untrusted:
        return _is(
            "failing",
            _names(untrusted, "program", "programs"),
            reason=f"{_count(len(untrusted), 'program')} not started: its folder is not safe.",
            fix="Move the program to a folder that only root or this service can write to.",
        )
    silent = det.silent_programs
    if silent:
        return _is(
            "failing",
            _names(silent, "program", "programs"),
            reason=f"{_count(len(silent), 'program')} gives no answer.",
            fix="Run the program by hand as the service user to see why.",
        )
    if not det.watch and det.answered == 0 and not det.commands:
        return _is(
            "unset",
            reason="No results yet.",
            fix="Write a result file into the checks folder, or add checks to the config.",
        )
    results = _count(det.answered, "result file") if det.answered else "no results yet"
    values = _count(len(det.watch), "exporter value") if det.watch else ""
    programs = _count(len(det.commands), "program") if det.commands else ""
    return _is("watching", "; ".join(part for part in (results, values, programs) if part))


# id -> (title, docs anchor, who is told, how it is)
AREAS: dict[str, tuple[str, str, bool, Callable[[Monitor], dict[str, Any] | None]]] = {
    "services": ("Services (systemd)", "#detectors", False, _services),
    "log": ("System log", "#log-errors", False, _log),
    "containers": ("Containers", "#detectors", False, _containers),
    "images": ("Container images", "#images", False, _images),
    "websites": ("Websites", "#cfg-probes", False, _websites),
    "certificates": ("Certificates", "#cfg-detectors", False, _certificates),
    "dns": ("DNS", "#cfg-detectors", False, _dns),
    "network": ("Network", "#cfg-detectors", False, _network),
    "public_name": ("Public name", "#public-name", False, _public_names),
    "domains": ("Domain names", "#domain-names", False, _domains),
    "vpn": ("VPN", "#vpn", False, _vpn),
    "machines": ("Virtual machines", "#machines", False, _machines),
    "disks": ("Disks", "#cfg-detectors", False, _disks),
    "storage": ("RAID and file systems", "#raid", False, _storage),
    "drives": ("Drive health", "#drives", False, _drives),
    "crashes": ("Crashes and hardware errors", "#crashes", False, _crashes),
    "logins": ("Logins over SSH", "#logins", False, _logins),
    "accounts": ("Users and administrators", "#accounts", False, _accounts),
    "sensors": ("Temperatures", "#temperatures", False, _sensors),
    "memory": ("Memory", "#cfg-detectors", False, _memory),
    "pressure": ("Pressure and swap", "#pressure", False, _pressure),
    "gpu": ("Graphics card", "#detectors", False, _gpu),
    "power": ("Battery backup", "#ups", False, _power),
    "upkeep": ("Clock, restart and end of support", "#upkeep", False, _upkeep),
    "jobs": ("Backups and other jobs", "#jobs", False, _jobs),
    "checks": ("Your own checks", "#own-checks", False, _checks),
    "ai": ("AI explanations", "#providers", True, _ai),
    "messages": ("Messages", "#notifiers", True, _messages),
    "heartbeat": ("Heartbeat", "#cfg-other", True, _heartbeat),
}

# Which areas each section of `detectors` is shown in (a test: none is left out).
DETECTOR_AREAS = {
    "probes": ("websites",),
    "dns": ("dns",),
    "systemd": ("services",),
    "resources": ("disks", "memory", "gpu"),
    "storage": ("storage",),
    "crashes": ("crashes",),
    "logins": ("logins",),
    "accounts": ("accounts",),
    "pressure": ("pressure",),
    "drives": ("drives",),
    "sensors": ("sensors",),
    "tls": ("certificates",),
    "network": ("network", "public_name", "vpn"),
    "domains": ("domains",),
    "vpn": ("vpn",),
    "journal": ("log",),
    "containers": ("containers",),
    "upkeep": ("upkeep",),
    "power": ("power",),
    "machines": ("machines",),
}


def area(ident: str, **how: Any) -> Area:
    title, docs, told, _ = AREAS[ident]
    return Area(id=ident, title=title, docs=docs, told=told, **how)


def hidden_ids(m: Monitor) -> list[str]:
    try:
        found = json.loads(m.store.meta(HIDDEN) or "[]")
    except sqlite3.DatabaseError as exc:
        if not is_storage_error(exc):
            raise
        return []
    except (ValueError, RecursionError):
        return []
    return [i for i in SUGGESTIONS if i in found] if isinstance(found, list) else []


def set_hidden(m: Monitor, ident: str, hidden: bool) -> None:
    now = set(hidden_ids(m))
    now = now | {ident} if hidden else now - {ident}
    m.store.set_meta(HIDDEN, json.dumps(sorted(now)))


def _suggested(m: Monitor) -> list[str]:
    """From what the checks have seen already, the most useful first."""
    cfg = m.config
    containers = _detector(m, "containers")
    services = m.unit_scan
    proxies = set(containers.proxies if containers else ()) | set(
        services.proxies if services else ()
    )
    found = []
    probes_on = cfg.detectors.probes.enabled
    if probes_on and not m.all_probes() and containers and containers.published:
        found.append("websites")
    for name, proxy in (("caddy", cfg.discovery.caddy), ("traefik", cfg.discovery.traefik)):
        if probes_on and name in proxies and not proxy.enabled:
            found.append(f"discovery-{name}")
    https = any(
        urlsplit(str(p.url)).scheme == "https" and p.tls == "verify" for p in m.all_probes()
    )
    if probes_on and https and not cfg.detectors.tls.enabled:
        found.append("certificates")
    return found


def assemble(areas: list[Area], suggested: list[str], hidden: list[str]) -> Coverage:
    return Coverage(
        areas=areas,
        suggestions=[SUGGESTIONS[i] for i in suggested if i not in hidden][:MAX_SUGGESTIONS],
        hidden=[SUGGESTIONS[i] for i in hidden],
    )


def collect(m: Monitor, *, names: bool = True) -> Coverage:
    before = _WITH_NAMES.set(names)
    try:
        answers = ((ident, how(m)) for ident, (_, _, _, how) in AREAS.items())
        # An answer of None: the area is not there at all on this computer (no UPS, no battery).
        areas = [area(ident, **found) for ident, found in answers if found is not None]
    finally:
        _WITH_NAMES.reset(before)
    found = assemble(areas, _suggested(m), hidden_ids(m))
    found.names_left_out = not names
    return found
