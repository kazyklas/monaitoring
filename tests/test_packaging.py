"""The ready-made compose file must not open the container API to anybody."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from monaitoring.config import ContainersDetector
from monaitoring.detectors import systemd

CONTAINER = Path(__file__).parents[1] / "packaging" / "container"


def test_the_socket_proxy_has_no_network_and_answers_on_a_shared_socket() -> None:
    compose = yaml.safe_load((CONTAINER / "compose.yaml").read_text())
    proxy = compose["services"]["socket-proxy"]
    # With host networking a misspelled listen setting opened port 2375 to the whole network.
    assert proxy["network_mode"] == "none"
    assert "ports" not in proxy
    assert "@sha256:" in proxy["image"]
    assert "proxy:/run/proxy" in proxy["volumes"]
    assert "proxy:/run/proxy:ro" in compose["services"]["monaitoring"]["volumes"]
    binds = [
        line.split()
        for line in (CONTAINER / "socket-proxy.cfg").read_text().splitlines()
        if line.split()[:1] == ["bind"]
    ]
    assert binds == [["bind", "unix@/run/proxy/api.sock", "mode", "660", "gid", "9130"]]


def test_the_compose_file_needs_no_setting_and_never_blocks_monaitoring() -> None:
    compose = yaml.safe_load((CONTAINER / "compose.yaml").read_text())
    assert ContainersDetector().sockets[0] == "/run/proxy/api.sock"
    # podman-compose waits for ever for a proxy that fails, whatever `required` says.
    assert "depends_on" not in compose["services"]["monaitoring"]
    assert (
        "${CONTAINER_SOCKET:-/var/run/docker.sock}:/var/run/docker.sock:ro"
        in (compose["services"]["socket-proxy"]["volumes"])
    )


def test_the_documented_steps_need_no_edit_of_the_compose_file() -> None:
    compose = yaml.safe_load((CONTAINER / "compose.yaml").read_text())
    monitor = compose["services"]["monaitoring"]
    # A folder that not every system has stops Podman, and Docker creates it.
    sources = [v.split(":")[0] if isinstance(v, str) else v["source"] for v in monitor["volumes"]]
    assert "/var/log" in sources and "/run/log" in sources and "/run/dbus" in sources
    assert not any(s.startswith(("/var/log/", "/run/log/", "/run/dbus/")) for s in sources)
    assert monitor["container_name"] == "monaitoring"
    assert monitor["group_add"][0].startswith("${JOURNAL_GID:?")
    assert "label=disable" in monitor["security_opt"]
    assert "label=disable" in compose["services"]["socket-proxy"]["security_opt"]
    assert "no-new-privileges:true" in monitor["security_opt"]


def test_the_setup_makes_the_user_of_the_image_known_to_the_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D-Bus on Debian and Ubuntu closes the connection of a user number it does not know."""
    root = CONTAINER.parents[1]
    [uid] = re.findall(r"useradd --system --uid (\d+)", (root / "Containerfile").read_text())
    monkeypatch.setenv("MONAITORING_IMAGE_CONFIG", "/config/config.yaml")
    monkeypatch.setattr(systemd.os, "getuid", lambda: int(uid))
    [command] = re.findall(r"sudo systemd-sysusers --inline '[^']+'", systemd.closed_advice())
    docs = (root / "website/docs/index.html").read_text()
    for block in ("container-docker-setup", "container-podman-setup"):
        [steps] = re.findall(rf'<pre id="{block}"[^>]*>(.*?)</pre>', docs, re.DOTALL)
        assert command in steps.splitlines()
    for path in ("README.md", "website/index.html"):
        assert command in (root / path).read_text()


def test_a_local_build_leaves_out_what_git_leaves_out() -> None:
    root = CONTAINER.parents[1]
    ignored = (root / ".dockerignore").read_text().split()
    for line in (root / ".gitignore").read_text().splitlines():
        if line and not line.startswith("#"):
            name = line.rstrip("/")
            assert name in ignored or f"**/{name}" in ignored, name
