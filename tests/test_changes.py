"""What was changed on the host, and its default routes: the facts for the evidence."""

from __future__ import annotations

import asyncio
import gzip
import json
import lzma
import os
import sys
import tempfile
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from monaitoring import app as app_module
from monaitoring import appchanges, host
from monaitoring.app import Monitor
from monaitoring.config import Config, ServerConfig
from monaitoring.detectors.network import has_default_route
from monaitoring.evidence import default_route
from monaitoring.host import (
    PACKAGE_LOGS,
    SYSTEM_IMAGE,
    Changes,
    Journal,
    recent_changes,
    system_image_version,
)
from monaitoring.store import Store

DATA = Path(__file__).parent / "data"
SINCE = datetime(2026, 12, 24, tzinfo=UTC)


@pytest.fixture(autouse=True)
def zone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """A zone with summer time, and no `rpm` of the machine that runs the tests."""
    bin_dir = tmp_path / "empty-bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("TZ", "Europe/Prague")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


async def changes(tmp_path: Path, since: datetime = SINCE, **logs: Path) -> Changes:
    return await recent_changes(since, tmp_path / "no-nix", logs, ostree=tmp_path / "no-ostree")


def fake_rpm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, body: str) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "rpm"
    exe.write_text(f"#!{sys.executable} -I\n{body}")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))


def fedora_rpm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    output = str(DATA / "rpm-qa-fedora45.txt")
    # The recorded output has the architecture too, which monaitoring does not ask for.
    body = f"for line in open({output!r}):\n    print(line.rsplit('|', 1)[0])\n"
    fake_rpm(monkeypatch, tmp_path, body)


def test_every_system_has_its_log() -> None:
    assert set(PACKAGE_LOGS) == {"apt", "dnf", "dnf5", "pacman", "zypp"}


async def test_dnf4_update_new_package_reinstall_and_removal(tmp_path: Path) -> None:
    lines = (await changes(tmp_path, dnf=DATA / "dnf.rpm-alma9.log")).lines
    assert lines[0] == "2026-12-24T09:59:03+01:00 dnf: installed nano 5.6.1-7.el9"
    assert lines[1] == "2026-12-24T09:59:04+01:00 dnf: reinstalled less 590-6.el9"
    assert "updated glibc 2.34-290.el9_9 -> 2.34-290.el9_9.3" in lines[2]
    assert "updated openssl 1:3.5.9-1.el9_9 -> 1:3.5.10-1.el9_9" in lines[2]
    assert lines[3] == "2026-12-24T09:59:10+01:00 dnf: removed nano 5.6.1-7.el9"


async def test_dnf5_installs_updates_downgrades_and_removals(tmp_path: Path) -> None:
    found = await changes(tmp_path, dnf5=DATA / "dnf5-fedora45.log")
    assert found.looked == ["dnf 5"]
    assert len(found.lines) == 4
    assert "installed expat 2.11.0-1.fc45" in found.lines[0]
    assert "installed nano 9.2-1.fc45" in found.lines[0]
    assert (
        found.lines[1] == "2026-12-24T09:59:06+01:00 dnf: downgraded less 710-2.fc45 -> 704-4.fc45"
    )
    assert found.lines[2] == "2026-12-24T09:59:08+01:00 dnf: updated less 704-4.fc45 -> 710-2.fc45"
    assert found.lines[3] == "2026-12-24T09:59:08+01:00 dnf: removed nano 9.2-1.fc45"


async def test_zypp_history(tmp_path: Path) -> None:
    log = tmp_path / "history"
    extra = "# 2026-12-24 08:59:00 a script said something\n"
    extra += "2026-12-24 08:59:30|command|root@myhost|'zypper' 'up'|\n"
    extra += "2026-12-24 08:59:30|install|tree|2.3.2-1.4|x86_64|root@myhost|repo|00|\n"
    extra += "2026-12-24 08:59:30|install|tree|2.3.2-2.1|x86_64|root@myhost|repo|00|\n"
    log.write_text((DATA / "zypp-history-leap.txt").read_text() + extra)
    lines = (await changes(tmp_path, zypp=log)).lines
    # zypp writes local time without a zone.
    assert lines[0] == (
        "2026-12-24T08:58:56+01:00 zypp: installed less 668-160100.2.1; "
        "installed tree 2.2.1-160100.2.1"
    )
    assert lines[1].endswith("zypp: reinstalled tree 2.2.1-160100.2.1")
    assert lines[3].endswith("zypp: removed tree 2.2.1-160100.2.1")
    assert lines[4].endswith("installed tree 2.3.2-1.4; updated tree 2.3.2-1.4 -> 2.3.2-2.1")


async def test_zypp_knows_the_old_version_from_before_the_window(tmp_path: Path) -> None:
    log = tmp_path / "history"
    log.write_text(
        "2026-01-01 10:00:00|install|less|668-1|x86_64|r|repo|\n"
        "2026-12-24 10:00:00|install|less|710-1|x86_64|r|repo|\n"
    )
    assert (await changes(tmp_path, zypp=log)).lines == [
        "2026-12-24T10:00:00+01:00 zypp: updated less 668-1 -> 710-1"
    ]


async def test_apt_and_pacman_keep_old_and_new_version(tmp_path: Path) -> None:
    apt = tmp_path / "history.log"
    apt.write_text(
        "\nStart-Date: 2026-12-24  10:00:00\nCommandline: apt upgrade\n"
        "Install: tree:amd64 (2.1, automatic)\nUpgrade: libc6:amd64 (2.36, 2.37)\n"
        "Purge: nano:amd64 (7.2)\nEnd-Date: 2026-12-24  10:01:00\n\n"
        "Start-Date: 2025-01-01  10:00:00\nInstall: old (1)\nEnd-Date: 2025-01-01  10:00:01\n"
    )
    pacman = tmp_path / "pacman.log"
    pacman.write_text(
        "[2026-12-24T09:00:00+0100] [PACMAN] Running 'pacman -Syu'\n"
        "[2026-12-24T09:00:01+0100] [ALPM] transaction started\n"
        "[2026-12-24T09:00:05+0100] [ALPM] upgraded glibc (2.40-1 -> 2.41-1)\n"
        "[2026-12-24T09:00:06+0100] [ALPM] removed vim (9.1-1)\n"
        "[2026-12-24T09:00:07+0100] [ALPM] transaction completed\n"
    )
    assert (await changes(tmp_path, apt=apt, pacman=pacman)).lines == [
        "2026-12-24T09:00:06+01:00 pacman: updated glibc 2.40-1 -> 2.41-1; removed vim 9.1-1",
        "2026-12-24T10:01:00+01:00 apt: installed tree 2.1; updated libc6 2.36 -> 2.37; "
        "removed nano 7.2",
    ]


async def test_summer_time(tmp_path: Path) -> None:
    apt = tmp_path / "history.log"
    apt.write_text(
        "Start-Date: 2026-03-28  12:00:00\nInstall: a (1)\n\n"
        "Start-Date: 2026-03-30  12:00:00\nInstall: b (1)\n"
    )
    lines = (await changes(tmp_path, datetime(2026, 3, 1, tzinfo=UTC), apt=apt)).lines
    assert [ln.split()[0] for ln in lines] == [
        "2026-03-28T12:00:00+01:00",
        "2026-03-30T12:00:00+02:00",
    ]


def apt_block(name: str, day: str = "24") -> str:
    return f"Start-Date: 2026-12-{day}  10:00:00\nInstall: {name} (1)\n\n"


@pytest.mark.parametrize(
    ("rotated", "pack"),
    [
        ("history.log.1.gz", gzip.compress),
        ("history.log-20261201.gz", gzip.compress),
        ("history.log.1.xz", lzma.compress),
        ("history.log.1", bytes),
    ],
)
async def test_rotated_file_is_read(tmp_path: Path, rotated: str, pack: object) -> None:
    """On the first of the month the log was just rotated and is empty."""
    current = tmp_path / "history.log"
    current.write_text("")
    (tmp_path / rotated).write_bytes(pack(apt_block("tree").encode()))  # type: ignore[operator]
    assert "installed tree" in (await changes(tmp_path, apt=current)).lines[0]
    current.unlink()  # not yet made again
    assert "installed tree" in (await changes(tmp_path, apt=current)).lines[0]


async def test_old_and_broken_rotated_files_are_left_alone(tmp_path: Path) -> None:
    current = tmp_path / "history.log"
    current.write_text(apt_block("here"))
    old = tmp_path / "history.log.4.gz"
    old.write_bytes(gzip.compress(apt_block("old").encode()))
    os.utime(old, (0, 0))
    half = gzip.compress(apt_block("half").encode())[:-12]
    (tmp_path / "history.log.1.gz").write_bytes(half)
    (tmp_path / "history.log.2.gz").write_bytes(b"not gzip at all")
    (tmp_path / "history.log.3.xz").write_bytes(b"not xz at all")
    found = await changes(tmp_path, apt=current)
    assert len(found.lines) == 1
    assert "here" in found.lines[0]
    assert not found.unreadable


async def test_a_file_that_unpacks_to_too_much(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(host, "_READ_BYTES", 2 * 1024 * 1024)
    current = tmp_path / "history.log"
    current.write_text("")
    (tmp_path / "history.log.1.gz").write_bytes(gzip.compress(b"x\n" * (4 * 1024 * 1024)))
    text = (await changes(tmp_path, apt=current)).text(24, 200)
    assert "cannot be read" in text
    assert "more than 2 MB unpacked" in text
    assert "no updates" not in text


async def test_a_long_log_is_read_back_to_the_start_of_the_window(tmp_path: Path) -> None:
    log = tmp_path / "dnf5.log"
    install = '{} [{}] INFO RPM callback install stop "{}-0:1-1.x86_64" amount 1 total 1\n'
    noise = "2026-12-24T10:00:00+0000 [2] DEBUG " + "x" * 200 + "\n"
    log.write_text(
        install.format("2025-01-01T10:00:00+0000", 1, "old") * 20000
        + install.format("2026-12-24T09:00:00+0000", 2, "first")
        + noise * 9000  # about 2 MB, more than one step
        + install.format("2026-12-24T11:00:00+0000", 3, "last")
    )
    lines = (await changes(tmp_path, dnf5=log)).lines
    assert [ln.rsplit(": ", 1)[1] for ln in lines] == ["installed first 1-1", "installed last 1-1"]


async def test_the_limit_of_one_log_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(host, "_READ_BYTES", 1024 * 1024)
    log = tmp_path / "dnf5.log"
    log.write_text(("2026-12-24T10:00:00+0000 [2] DEBUG " + "x" * 200 + "\n") * 9000)
    text = (await changes(tmp_path, dnf5=log)).text(24, 200)
    assert "before its last 1 MB" in text
    assert "no updates" not in text


async def test_500_packages_in_one_line(tmp_path: Path) -> None:
    apt = tmp_path / "history.log"
    names = ", ".join(f"package-number-{i}:amd64 (1.0-{i}, 1.1-{i})" for i in range(500))
    apt.write_text(f"Start-Date: 2026-12-24  10:00:00\nUpgrade: {names}\n")
    [line] = (await changes(tmp_path, apt=apt)).lines
    assert "updated package-number-39 1.0-39 -> 1.1-39;" in line
    assert "updated package-number-40;" in line
    assert len(line) <= 3100
    shown = line.count("updated ")
    assert line.endswith(f"; and {500 - shown} more")


async def test_no_updates_names_what_was_looked_at(tmp_path: Path) -> None:
    (tmp_path / "history.log").write_text(apt_block("x", "01"))
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    (profiles / "system-1-link").symlink_to("/nix/store/x")
    later = datetime.now(UTC) + timedelta(days=4000)
    found = await recent_changes(
        later, profiles, {"apt": tmp_path / "history.log"}, ostree=tmp_path / "no"
    )
    assert found.text(24, 200) == (
        "no updates in the last 24 hours (looked at: NixOS generations, apt)"
    )


async def test_no_source_at_all(tmp_path: Path) -> None:
    found = await changes(tmp_path, apt=tmp_path / "history.log", zypp=tmp_path / "zypp/history")
    assert found.text(24, 200) == (
        "this system keeps no history of updates that monaitoring can read; "
        "an update is still possible"
    )


async def test_image_based_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fedora_rpm(monkeypatch, tmp_path)
    booted = tmp_path / "ostree-booted"
    booted.write_text("")
    files = (DATA / "os-release-silverblue-43.txt",)
    found = await recent_changes(SINCE, tmp_path / "no", {}, ostree=booted, files=files)
    assert not found.lines
    assert found.text(24, 200) == (
        "no updates in the last 24 hours (looked at: system image)\n"
        "(packages added with rpm-ostree install are not read; they do not change the "
        "version of the system image)"
    )


IMAGES = {  # the OSTREE_VERSION in each real file, see the results of the task
    "silverblue-42": "42.20260527.1",
    "silverblue-43": "43.20261203.0",
    "kinoite-43": "43.20261203.0",
    "bazzite-45": "45.20261228",
    "coreos-45": "45.20261201.3.2",
}


@pytest.mark.parametrize("name", sorted(IMAGES))
def test_the_version_of_a_real_image_is_read(tmp_path: Path, name: str) -> None:
    booted = tmp_path / "ostree-booted"
    booted.write_text("")
    version = host.system_image_version(booted, (DATA / f"os-release-{name}.txt",))
    assert version == IMAGES[name]


async def test_an_image_without_a_version_is_said_in_the_evidence(tmp_path: Path) -> None:
    booted = tmp_path / "ostree-booted"
    booted.write_text("")
    release = tmp_path / "os-release"
    release.write_text('NAME="Fedora Linux"\nID=fedora\n')
    assert host.system_image_version(booted, (release,)) is None  # and nothing is read elsewhere
    found = await recent_changes(SINCE, tmp_path / "no", {}, ostree=booted, files=(release,))
    assert "the version of the system image could not be read" in found.text(24, 200)
    assert SYSTEM_IMAGE not in found.looked


async def test_a_restart_into_a_new_image_is_named_with_the_boot_time(tmp_path: Path) -> None:
    booted = tmp_path / "ostree-booted"
    booted.write_text("")
    release = tmp_path / "os-release"
    db = tmp_path / "m.db"
    boots = [  # each start of monaitoring in a new boot, with the image that boot runs
        (datetime(2026, 12, 10, 7, tzinfo=UTC), "43.20261203.0"),
        (datetime(2026, 12, 20, 7, tzinfo=UTC), "43.20261213.0"),  # before the window
        (datetime(2026, 12, 27, 7, 5, tzinfo=UTC), "43.20261227.0"),
    ]
    for number, (boot_at, version) in enumerate(boots):
        release.write_text(f"OSTREE_VERSION='{version}'\n")
        store = Store(db)  # a new process each time
        store.note_system_image(
            system_image_version(booted, (release,)) or "", f"boot-{number}", boot_at, boot_at
        )
        store.close()
    store = Store(db)
    found = await recent_changes(
        SINCE,
        tmp_path / "no",
        {},
        ostree=booted,
        files=(release,),
        images=store.system_image_changes(),
    )
    store.close()
    text = found.text(24, 200)
    when = boots[-1][0].astimezone().isoformat(timespec="seconds")
    assert text.splitlines()[0] == f"{when} system image: 43.20261213.0 -> 43.20261227.0"
    assert "43.20261203.0" not in text
    assert SYSTEM_IMAGE in found.looked


async def test_the_monitor_records_the_image_of_each_new_boot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"boot": "boot-a", "version": "4" * 300, "when": SINCE}  # a long text from outside
    monkeypatch.setattr(app_module, "boot_id", lambda: state["boot"])
    monkeypatch.setattr(app_module, "system_image_version", lambda: state["version"])
    monkeypatch.setattr(app_module, "boot_time", lambda: state["when"])
    store = Store(tmp_path / "m.db")
    config = Config(server=ServerConfig(state_dir=tmp_path))
    async with httpx.AsyncClient() as client:
        Monitor(config, store, client)  # the first start: only remembers
        later = SINCE + timedelta(days=3)
        state.update(boot="boot-b", version="43.20261227.0", when=later)
        Monitor(config, store, client)  # a start in a new boot: the change, at its boot time
        Monitor(config, store, client)  # another start in the same boot: nothing new
    assert store.system_image_changes() == [(later, "4" * 100, "43.20261227.0")]
    store.close()


def test_nothing_is_read_without_the_ostree_marker(tmp_path: Path) -> None:
    release = tmp_path / "os-release"
    release.write_text("OSTREE_VERSION='43.20261227.0'\n")
    assert host.system_image_version(tmp_path / "no-marker", (release,)) is None


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read everything")
async def test_history_without_permission(tmp_path: Path) -> None:
    folder = tmp_path / "zypp"
    folder.mkdir()
    (folder / "history").write_text("")
    folder.chmod(0)
    try:
        found = await changes(tmp_path, zypp=folder / "history")
    finally:
        folder.chmod(0o755)
    text = found.text(24, 200)
    assert text.startswith(f"the history of updates cannot be read: {folder} (no permission)")
    assert "no updates" not in text


@pytest.mark.skipif(os.geteuid() == 0, reason="root may read everything")
async def test_rpm_database_stands_in_for_a_log_without_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fedora_rpm(monkeypatch, tmp_path)
    history = tmp_path / "history"
    history.write_text("")
    history.chmod(0)
    found = await changes(tmp_path, zypp=history)
    text = found.text(24, 200)
    assert found.looked == ["RPM database"]
    assert "cannot be read" not in text
    assert "rpm: installed or updated libfido2 1.17.0-6.fc45; " in found.lines[0]
    assert "gpg-pubkey" not in text
    assert len(found.lines) == 2
    assert text.endswith("(the RPM database does not show removed packages or old versions)")


async def test_rpm_database_is_not_asked_when_an_rpm_log_was_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fedora_rpm(monkeypatch, tmp_path)
    found = await changes(tmp_path, dnf5=DATA / "dnf5-fedora45.log")
    assert found.looked == ["dnf 5"]


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ("import time\ntime.sleep(60)\n", "no answer in 0.5 s"),
        ("raise SystemExit(3)\n", "rpm returned 3"),
    ],
)
async def test_rpm_that_does_not_answer_or_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, said: str
) -> None:
    monkeypatch.setattr(host, "_RPM_TIMEOUT_S", 0.5 if "sleep" in body else 30.0)
    fake_rpm(monkeypatch, tmp_path, body)
    text = (await changes(tmp_path)).text(24, 200)
    assert f"cannot be read: the RPM database ({said})" in text


async def test_a_named_pipe_does_not_block(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / "history.log")
    found = await changes(tmp_path, apt=tmp_path / "history.log")
    assert "cannot be read" in found.text(24, 200)


# -- Snap and Flatpak --------------------------------------------------------------------


@asynccontextmanager
async def snapd(
    monkeypatch: pytest.MonkeyPatch, status: int, body: bytes | None
) -> AsyncIterator[list[bytes]]:
    """A snapd on a socket file, which answers this; with None it never answers."""
    asked: list[bytes] = []
    writers: list[asyncio.StreamWriter] = []

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writers.append(writer)
        asked.append(await reader.readuntil(b"\r\n\r\n"))
        if body is None:
            return
        head = f"HTTP/1.1 {status} x\r\nContent-Length: {len(body)}\r\n"
        writer.write(head.encode() + b"Connection: close\r\n\r\n" + body)
        writer.close()

    with tempfile.TemporaryDirectory() as folder:  # the path of a socket must be short
        path = Path(folder) / "s"
        server = await asyncio.start_unix_server(serve, path)
        monkeypatch.setattr(appchanges, "SNAPD_SOCKET", path)
        try:
            yield asked
        finally:
            server.close()
            for writer in writers:
                writer.close()


def fake_journalctl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Journal:
    exe = tmp_path / "journalctl"
    exe.write_text(f"#!{sys.executable} -I\n{body}")
    exe.chmod(0o755)
    monkeypatch.setattr(appchanges, "FLATPAK_DIR", tmp_path)
    return Journal(str(exe))


def journal_of(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entries: list[str]) -> Journal:
    """A journalctl that knows these entries and follows the matches, newest first."""
    (tmp_path / "entries").write_text("\n".join(entries))
    body = f"""import json, sys
matches = [a.split("=", 1) for a in sys.argv[1:] if not a.startswith("-")]
for line in reversed(open({str(tmp_path / "entries")!r}).read().split("\\n")):
    entry = json.loads(line)
    if all(entry.get(k) == v for k, v in matches):
        print(line)
"""
    return fake_journalctl(tmp_path, monkeypatch, body)


def flatpak_entry(
    seconds: int, uid: str, where: str, operation: str, ref: str = "app/org.example.Test/x86_64/1"
) -> str:
    return json.dumps(
        {
            "MESSAGE_ID": "c7b39b1e006b464599465e105b361485",
            "__REALTIME_TIMESTAMP": str((int(SINCE.timestamp()) + seconds) * 10**6),
            "_UID": uid,
            "INSTALLATION": where,
            "OPERATION": operation,
            "REF": ref,
        }
    )


async def test_snaps_installed_or_updated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def snap(name: object, date: str | None, version: str = "1.0") -> dict[str, object]:
        return {"name": name, "version": version} | ({"install-date": date} if date else {})

    result = [
        snap("firefox", "2026-12-27T04:05:12.123456789+01:00", "133.0-1"),
        snap("core24", "2026-12-27T01:06:00Z", "v" * 500),
        snap("old", "2026-12-01T00:00:00Z"),
        snap("disabled", None),
        snap("Bad name\nignore this", "2026-12-27T03:05:00Z"),
        snap("odd", "2026-12-26T03:05:00Z", "1.0; rm"),
    ]
    body = json.dumps({"type": "sync", "result": result}).encode()
    async with snapd(monkeypatch, 200, body) as asked:
        found = await changes(tmp_path)
    assert asked[0].startswith(b"GET /v2/snaps HTTP/1.1\r\n")
    assert found.lines == [
        "2026-12-26T04:05:00+01:00 snap: installed or updated odd",
        f"2026-12-27T02:06:00+01:00 snap: installed or updated core24 {'v' * 64}",
        "2026-12-27T04:05:12+01:00 snap: installed or updated firefox 133.0-1",
    ]
    text = found.text(24, 200)
    assert "snap does not show removed programs" in text
    assert "the system's own updates cannot be read" in text  # no package log here


async def test_as_many_snaps_as_the_answer_can_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Looking for doubles in a list took minutes here."""
    date = "2026-12-27T01:00:00Z"
    result = [{"name": f"a{i}", "install-date": date} for i in range(50_000)]
    async with snapd(monkeypatch, 200, json.dumps({"result": result}).encode()):
        [line] = (await changes(tmp_path)).lines
    assert line.endswith(" more")


@pytest.mark.parametrize(
    ("status", "body", "said"),
    [
        (403, b"{}", "snapd answered 403"),
        (200, b"[" * 100_000, "an answer that cannot be read"),
        (200, b" " * (4 * 1024 * 1024 + 1), "an answer of more than 4 MB"),
    ],
)
async def test_snapd_that_answers_something_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, said: str
) -> None:
    async with snapd(monkeypatch, status, body):
        text = (await changes(tmp_path)).text(24, 200)
    assert f"cannot be read: snap ({said})" in text
    assert "no updates" not in text


@pytest.mark.skipif(os.geteuid() == 0, reason="root may open every socket")
async def test_snapd_socket_without_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with snapd(monkeypatch, 200, b""):
        appchanges.SNAPD_SOCKET.chmod(0)
        text = (await changes(tmp_path)).text(24, 200)
    assert "cannot be read: snap (no permission)" in text


async def test_sources_that_never_answer_share_the_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(appchanges, "BUDGET_S", 1.0)
    journal = fake_journalctl(tmp_path, monkeypatch, "import time\ntime.sleep(60)\n")
    async with snapd(monkeypatch, 200, None):
        started = time.monotonic()
        found = await recent_changes(SINCE, tmp_path / "no", {}, tmp_path / "no", journal)
    assert time.monotonic() - started < 30  # far below the 15 s + 60 s of one after another
    assert found.unreadable == ["snap (no answer in 1 s)", "flatpak (no answer in 1 s)"]


async def test_flatpak_entries_as_flatpak_writes_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recorded from Flatpak 1.18.6: an install, an update and a removal of a program, then
    a runtime."""
    entries = (DATA / "flatpak-journal.json").read_text().splitlines()
    journal = journal_of(tmp_path, monkeypatch, entries)
    found = await recent_changes(SINCE, tmp_path / "no", {}, tmp_path / "no", journal)
    assert found.looked == ["flatpak"]
    [line] = found.lines
    assert line.endswith(
        "flatpak of user 1000: installed org.example.Test; updated org.example.Test; "
        "removed org.example.Test; installed runtime org.example.Platform; "
        "removed runtime org.example.Platform"
    )


async def test_only_root_speaks_for_the_system_installation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    flood = [
        flatpak_entry(100 + n * 700, "1000", "user", "uninstall")  # each a line of its own
        for n in range(30)
    ]
    entries = [
        flatpak_entry(1, "0", "system", "deploy update"),
        flatpak_entry(2, "1000", "system", "uninstall"),  # made up
        flatpak_entry(3, "1000", "system (extra)", "uninstall"),
        flatpak_entry(4, "0", "system", "deploy update", "app/x y;z/x86_64/1"),
        *flood,
    ]
    journal = journal_of(tmp_path, monkeypatch, entries)
    lines = (await recent_changes(SINCE, tmp_path / "no", {}, tmp_path / "no", journal)).lines
    assert lines[0].endswith(" flatpak: updated org.example.Test")
    assert len(lines) == 11  # and the newest 10 of the user
    assert all("flatpak of user 1000: removed" in line for line in lines[1:])


async def test_a_journal_that_refuses(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    journal = fake_journalctl(tmp_path, monkeypatch, "raise SystemExit('broken')\n")
    found = await recent_changes(SINCE, tmp_path / "no", {}, tmp_path / "no", journal)
    assert found.unreadable == ["flatpak (broken)"]


def test_rpm_ostree_installs_are_the_limit_next_to_the_programs() -> None:
    found = Changes(looked=["flatpak"], image_based=True)
    assert found.text(24, 200) == (
        "no updates in the last 24 hours (looked at: flatpak)\n"
        "(packages added with rpm-ostree install are not read; they do not change the "
        "version of the system image)"
    )


# -- default routes ---------------------------------------------------------------------

HEADER = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
ZERO = "0" * 32
LINK = "fe80" + "0" * 27 + "1"


def v4(iface: str, gateway: str, flags: str = "0003", metric: int = 0, mask: str = "0" * 8) -> str:
    return f"{iface}\t00000000\t{gateway}\t{flags}\t0\t0\t{metric}\t{mask}\n"


def v6(iface: str, gateway: str = LINK, flags: str = "00000003") -> str:
    return f"{ZERO} 00 {ZERO} 00 {gateway} 00000400 00000001 00000000 {flags} {iface}\n"


UNREACHABLE_LO = v6("lo", ZERO, "00200200")


@pytest.mark.parametrize(
    ("four", "six", "text"),
    [
        (
            v4("eth0", "010200C0"),
            UNREACHABLE_LO,
            "default route IPv4: via 192.0.2.1 dev eth0\ndefault route IPv6: none",
        ),
        ("", v6("eth0"), "default route IPv4: none\ndefault route IPv6: via fe80::1 dev eth0"),
        (
            v4("eth0", "010200C0"),
            v6("eth0"),
            "default route IPv4: via 192.0.2.1 dev eth0\ndefault route IPv6: via fe80::1 dev eth0",
        ),
        ("", UNREACHABLE_LO, "default route IPv4: none\ndefault route IPv6: none"),
        (
            v4("*", "00000000", "0201"),
            v6("eth0", flags="00000201"),
            "default route IPv4: none\ndefault route IPv6: none",
        ),
        (
            v4("ppp0", "00000000", "0001"),
            "",
            "default route IPv4: dev ppp0, no gateway\ndefault route IPv6: none",
        ),
        (
            v4("tun0", "00000000", "0001", mask="00000080") + v4("eth0", "010200C0"),
            "",
            "default route IPv4: via 192.0.2.1 dev eth0\ndefault route IPv6: none",
        ),
        (
            "".join(
                v4(f"eth{i}", "010200C0", metric=m) for i, m in enumerate((600, 100, 300, 900))
            ),
            "",
            "default route IPv4: via 192.0.2.1 dev eth1, metric 100\n"
            "default route IPv4: via 192.0.2.1 dev eth2, metric 300\n"
            "default route IPv4: via 192.0.2.1 dev eth0, metric 600\n"
            "default route IPv6: none",
        ),
    ],
)
def test_default_route(tmp_path: Path, four: str, six: str, text: str) -> None:
    (tmp_path / "net").mkdir()
    (tmp_path / "net/route").write_text(HEADER + four)
    (tmp_path / "net/ipv6_route").write_text(six)
    assert default_route(tmp_path) == text
    assert has_default_route(tmp_path) is ("via" in text or "ppp0" in text)


def test_routes_unreadable(tmp_path: Path) -> None:
    assert default_route(tmp_path) == "default route: unknown"
    assert has_default_route(tmp_path) is None


async def test_a_very_long_apt_line_is_not_cut(tmp_path: Path) -> None:
    """A big upgrade is one line of some 100 KB, and it may lie across two reads."""
    apt = tmp_path / "history.log"
    names = ", ".join(f"package-number-{i}:amd64 (1.0-{i}, 1.1-{i})" for i in range(5000))
    before = apt_block("earlier") * (900_000 // len(apt_block("earlier")))  # reads are 1 MB
    apt.write_text(f"{before}Start-Date: 2026-12-24  11:00:00\nUpgrade: {names}\n")
    last = (await changes(tmp_path, apt=apt)).lines[-1]
    shown = last.count("updated ")
    assert last.endswith(f"; and {5000 - shown} more")


async def test_an_empty_rpm_database_is_not_a_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Debian with the `rpm` program installed: nothing is in its database."""
    fake_rpm(monkeypatch, tmp_path, "")
    apt = tmp_path / "history.log"
    apt.write_text("")
    found = await changes(tmp_path, apt=apt)
    assert found.text(24, 200) == "no updates in the last 24 hours (looked at: apt)"
