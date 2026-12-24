"""Network: a default route exists, and the configured VPN interfaces are up."""

from __future__ import annotations

from pathlib import Path

from ..config import NetworkDetector as NetworkSettings
from ..models import Severity, Signal, SignalStatus, utcnow

IFF_UP = 0x1


def has_default_route(proc: Path = Path("/proc")) -> bool | None:
    """True/False, or None when the routing tables cannot be read (no /proc/net)."""
    found_table = False
    try:
        rows = (proc / "net" / "route").read_text().splitlines()[1:]
        found_table = True
        if any(len(f) > 1 and f[1] == "00000000" for f in (r.split() for r in rows)):
            return True
    except OSError:
        pass
    try:
        for row in (proc / "net" / "ipv6_route").read_text().splitlines():
            f = row.split()
            found_table = True
            if len(f) > 9 and f[0] == "0" * 32 and f[1] == "00" and f[9] != "lo":
                return True
    except OSError:
        pass
    return False if found_table else None


def interface_up(name: str, sys_net: Path = Path("/sys/class/net")) -> bool:
    base = sys_net / name
    try:
        flags = int((base / "flags").read_text().strip(), 16)
    except (OSError, ValueError):
        return False
    return bool(flags & IFF_UP)


class NetworkDetector:
    name = "network"

    def __init__(
        self,
        cfg: NetworkSettings,
        proc: Path = Path("/proc"),
        sys_net: Path = Path("/sys/class/net"),
    ) -> None:
        self.cfg = cfg
        self.interval_s = cfg.interval_s
        self.proc = proc
        self.sys_net = sys_net
        self.route_readable: bool | None = None  # None: not looked yet

    async def check(self) -> list[Signal]:
        now = utcnow()
        out: list[Signal] = []
        route = has_default_route(self.proc)
        self.route_readable = route is not None
        if route is not None:
            out.append(
                Signal(
                    source="network",
                    subject="default-route",
                    status=SignalStatus.OK if route else SignalStatus.FAILING,
                    message="default route present" if route else "no default route",
                    severity=Severity.CRITICAL,
                    ts=now,
                    cause_marker=None if route else "network",
                )
            )
        for name in self.cfg.vpn_interfaces:
            up = interface_up(name, self.sys_net)
            out.append(
                Signal(
                    source="network",
                    subject=f"vpn:{name}",
                    status=SignalStatus.OK if up else SignalStatus.FAILING,
                    message=f"{name} is up" if up else f"VPN interface {name} is down or missing",
                    severity=Severity.MAJOR,
                    ts=now,
                    cause_marker=None if up else f"vpn:{name}",
                )
            )
        return out
