"""The ready-made compose file must not open the container API to anybody."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from contextlib import suppress
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from monaitoring.config import ENGINE_SOCKETS
from monaitoring.containers import ContainerClient
from monaitoring.detectors import systemd

from .docs_pages import docs_text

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
    # Who stopped a container (Docker's events, Podman's details), and events only with an
    # end time: without one the answer never ends.
    text = (CONTAINER / "socket-proxy.cfg").read_text()
    [libpod] = re.findall(r"acl libpod path_reg (\S+)", text)
    assert re.search(libpod, "/v4.0.0/libpod/containers/web/json")
    assert not re.search(libpod, "/v4.0.0/libpod/containers/web/export")
    assert "http-request deny unless reads || container || libpod || events three ours past" in text


async def test_the_socket_proxy_passes_the_question_about_events_that_is_really_asked() -> None:
    """Without a filter /events shows the commands that run inside containers."""
    text = (CONTAINER / "socket-proxy.cfg").read_text()
    [query] = re.findall(r"acl three query -m reg '(.+)'", text)
    [filters] = re.findall(r"acl ours url_param\(filters\),url_dec -m reg '(.+)'", text)
    asked: list[httpx.URL] = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url)
        return httpx.Response(200)

    client = ContainerClient("http://docker.test")
    client._http = httpx.AsyncClient(
        transport=httpx.MockTransport(answer), base_url="http://docker.test"
    )
    with suppress(ValueError):  # an empty answer
        await client.image_disk_use()
    [allowed] = re.findall(r"acl reads path (.+)", text)
    assert asked.pop().path in allowed.split()  # `path` leaves the query out
    with suppress(ValueError):
        await client.volume_disk_use()
    assert asked.pop().path in allowed.split()
    await client.events("0123456789abcdef" * 4)
    await client.aclose()
    assert re.search(query, asked[0].query.decode())
    assert re.search(filters, asked[0].params["filters"])
    assert not re.search(filters, asked[0].params["filters"].replace("stop", "exec_create"))


def test_the_compose_file_needs_no_setting_and_never_blocks_monaitoring() -> None:
    compose = yaml.safe_load((CONTAINER / "compose.yaml").read_text())
    assert ENGINE_SOCKETS[0] == "/run/proxy/api.sock"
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
    docs = docs_text()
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


WORKFLOWS = CONTAINER.parents[1] / ".github" / "workflows"


def jobs_of(path: Path) -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(path.read_text())["jobs"]
    return loaded


def test_every_job_ends_by_itself() -> None:
    """GitHub ends a job that hangs after 6 hours. A called workflow cannot have a limit."""
    missing = [
        f"{path.name}: {name}"
        for path in sorted(WORKFLOWS.glob("*.y*ml"))
        for name, job in jobs_of(path).items()
        if "uses" not in job and "timeout-minutes" not in job
    ]
    assert not missing


def test_all_green_waits_for_every_job_of_ci() -> None:
    jobs = jobs_of(WORKFLOWS / "ci.yml")
    assert set(jobs["all-green"]["needs"]) == set(jobs) - {"all-green"}
    # Without it the job is skipped when another fails, and GitHub counts that as success.
    assert jobs["all-green"]["if"] == "always()"


@pytest.mark.parametrize(
    ("results", "green"),
    [
        (["success", "success"], True),
        (["success", "failure"], False),
        (["cancelled", "success"], False),
        (["success", "skipped"], False),
    ],
)
def test_all_green_fails_unless_every_job_succeeded(results: list[str], green: bool) -> None:
    if not shutil.which("jq") or not shutil.which("bash"):
        pytest.skip("needs bash and jq, as on the machines of GitHub")
    step = jobs_of(WORKFLOWS / "ci.yml")["all-green"]["steps"][0]
    needs = {f"job{i}": {"result": result} for i, result in enumerate(results)}
    env = {**os.environ, "NEEDS": json.dumps(needs)}
    done = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], env=env)
    assert (done.returncode == 0) is green


@pytest.mark.parametrize(("name", "job"), [("ci.yml", "test"), ("newest.yml", "python")])
def test_the_python_of_a_job_is_the_one_it_runs(name: str, job: str) -> None:
    """.python-version says 3.12, and `uv run` follows it, whatever `uv sync --python` did."""
    found = jobs_of(WORKFLOWS / name)[job]
    wanted = found.get("env", {}).get("UV_PYTHON")
    assert wanted == ("${{ matrix.python }}" if "strategy" in found else "3.15")
