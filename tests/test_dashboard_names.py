"""Names come from outside: every one must work in the address of its page and in the API.

The dashboard's side of this is tested in frontend/tests/service.test.tsx. These go through a
real uvicorn server, which decodes the path the way it does in production.
"""

from pathlib import Path
from urllib.parse import quote

import pytest

from monaitoring import app as app_module
from monaitoring.config import AppConfig, Config, ServerConfig

from .conftest import live_server, raw_client

APP_TOKEN = "t" * 20

NAMES = [
    "disk 90% full",
    "a%2Fb",
    "100%",
    "/var/lib",
    "//",
    "a/b",
    "what?",
    "#1 queue",
    "a+b",
    "two  spaces",
    "Zürich Übersicht",
    "rocket \U0001f680",
    "a/../b",
    ".",
    "..",
    "\U0001f680" * 200,  # the longest subject allowed
]


def encode(name: str) -> str:
    return quote(name, safe="!'()*")  # what encodeURIComponent does


def built_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    web = tmp_path / "web"
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("<html>ui</html>")
    (web / "assets" / "app.js").write_text("js")
    monkeypatch.setattr(app_module, "UI_DIR", web)


def config(tmp_path: Path) -> Config:
    return Config(
        server=ServerConfig(state_dir=tmp_path),
        apps=[AppConfig(name="finance", token=APP_TOKEN, rate_limit_per_min=100)],  # type: ignore[arg-type]
    )


async def test_every_name_has_a_service_page(tmp_path: Path) -> None:
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        for name in NAMES:
            r = await c.post(
                f"{live.url}/api/events",
                json={"subject": name, "message": "test"},
                headers={"Authorization": f"Bearer {APP_TOKEN}"},
            )
            assert r.status_code == 202, name
        for name in NAMES:
            key = f"app:finance:{name}"
            r = await c.get(f"{live.url}/api/services/{encode(key)}")
            assert r.status_code == 200, name
            assert r.json()["service"]["key"] == key
            if name not in (".", ".."):  # no client can put these in a path on their own
                r = await c.get(f"{live.url}/api/services/{encode(name)}")
                assert r.status_code == 200, name
                assert r.json()["service"]["name"] == name


async def test_reload_of_a_service_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    built_ui(tmp_path, monkeypatch)
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        for name in NAMES:
            if name in (".", ".."):
                continue
            r = await c.get(f"{live.url}/services/{encode(name)}")
            assert r.status_code == 200 and r.text == "<html>ui</html>", name


async def test_a_script_file_of_an_older_version_is_not_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built_ui(tmp_path, monkeypatch)
    async with live_server(config(tmp_path)) as live, raw_client() as c:
        assert (await c.get(f"{live.url}/assets/app.js")).text == "js"
        r = await c.get(f"{live.url}/assets/index-old.js")
        assert r.status_code == 404
        assert "immutable" not in r.headers.get("cache-control", "")
