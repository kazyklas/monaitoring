"""Runs `monaitoring init` for tests/test_setup_guide.py, in a terminal of its own.

The system is the scratch `FakeHost` of test_service_install.py and everything on the
network is what the test says in the JSON argument.
"""

from __future__ import annotations

import fcntl
import json
import os
import signal
import sys
import termios
from pathlib import Path
from typing import Any

from monaitoring import service_install, setup_guide
from tests.test_service_install import FakeHost


def main(spec: dict[str, Any]) -> int:
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)  # a terminal of its own, as getpass expects
    # A test run in the background of a shell has Ctrl+C switched off; a person's has not.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    fake = FakeHost.__new__(FakeHost)
    root = Path(spec["root"])
    if not (root / "run/systemd/system").exists():
        fake.__init__(root)  # type: ignore[misc]
    else:  # a second run over what the first one left
        fake.root, fake.calls, fake.owners, fake.version = root, [], {}, None
        fake.enabled = fake.active = False
        fake.pid, fake.answers, fake.fail, fake.clock = 100, True, "", 0.0
        fake.user = None
    if spec.get("nixos"):
        (root / "etc/NIXOS").write_text("")

    def run(args: Any, timeout: float) -> service_install.Result:
        if args[:2] == ["systemctl", "list-units"]:
            rows = "a.service loaded active running A\nb.service loaded failed failed B\n"
            return service_install.Result(0, rows, "")
        if spec.get("interrupt_at") and " ".join(args).startswith(spec["interrupt_at"]):
            raise KeyboardInterrupt  # Ctrl+C in the middle of the writing
        return fake.run(args, timeout)

    fake.fail = spec.get("fail", "")

    def doctor() -> int:
        print("DOCTOR RAN")
        return 0

    world = setup_guide.World(
        host=fake.host(run=run, euid=spec.get("euid", 0)),
        image=spec.get("image", False),
        sockets=spec["sockets"],
        caddy=spec["caddy"],
        traefik=spec["traefik"],
        model_ports=tuple(spec["model_ports"]),
        ntfy=spec["ntfy"],
        telegram=spec["telegram"],
        openai=spec["openai"],
        anthropic=spec["anthropic"],
        address=lambda: spec["address"],
        mounts=Path(spec["mounts"]),
        doctor=doctor,
        has_anthropic=lambda: spec.get("has_anthropic", True),
    )
    config = Path(spec["config"]) if spec.get("config") else None
    code = setup_guide.command(config=config, world=world)
    print(f"EXIT {code} OWNERS {json.dumps(fake.owners)} CALLS {len(fake.calls)}")
    return code


if __name__ == "__main__":
    os.umask(0o022)
    sys.exit(main(json.loads(sys.argv[1])))
