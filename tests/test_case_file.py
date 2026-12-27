"""A real problem as a case for `monaitoring eval` (casefile.py)."""

import asyncio
import json
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
import yaml

from monaitoring import casefile, evaluate, owner
from monaitoring.config import Config, ProviderConfig
from monaitoring.evidence import PARTS
from monaitoring.models import Incident, Severity
from monaitoring.providers import OpenAIProvider
from monaitoring.redact import Redactor
from monaitoring.store import Store

from .conftest import live_server
from .test_ai_limit import running, until
from .test_diagnosis import Hits, config, failing, mon, settle
from .test_eval import Model, model, run  # noqa: F401  (the fixture)
from .test_owner import T0, explained, problem

# What real log lines hold: all of it has to come back as it is stored.
ODD = [
    "tab\there, and spaces at the end   ",
    "  begins with spaces\n\nafter an empty line\n   \nend",
    "\tbegins with a tab",
    "other line ends: \u2028 \u2029 \x85 \r\n end",
    "control: \x1b[31mred\x1b[0m \x00 \x7f \ufeff \ufffe",
    "emoji 🧑\u200d🚀, quotes \" ' and \\ # : - { [ | > & *",
    "ends with line breaks\n\n",
    "\nbegins with one",
    "key: value\n- item\n# no comment\n---\n...",
    "x" * 700,
]
KNOWN_LATER = "k" * 20


def written(
    tmp_path: Path, store: Store, incident: Incident, redact: Redactor | None = None
) -> Path:
    text = casefile.case_text(store, incident, redact or Redactor(), T0)
    assert text is not None
    path = tmp_path / "case.yaml"
    path.write_text(text, encoding="utf-8", newline="")
    return path


def filled_in(path: Path, words: str = "[cable]") -> Path:
    text = path.read_text("utf-8").replace("cause_any: []", f"cause_any: {words}")
    path.write_text(text, encoding="utf-8", newline="")
    return path


def test_the_file_gives_back_exactly_what_is_stored(tmp_path: Path) -> None:
    store = Store(":memory:")
    incident = problem(store)
    parts = {"host_errors": "plain line\nanother one"} | dict(zip(PARTS[2:], ODD, strict=False))
    store.save_evidence(incident.id, parts, T0)
    path = filled_in(written(tmp_path, store, incident))
    case = casefile.read_case(path, "x")
    assert case.evidence == {name: text + "\n" for name, text in parts.items()}
    assert case.parts(str) == {
        name: text if name in evaluate.WRITTEN else evaluate.cut_lines(text)
        for name, text in parts.items()
    }
    # A person can read it: an ordinary log stays a block.
    assert "  host_errors: |\n    plain line\n    another one\n" in path.read_text("utf-8")


def test_the_answer_of_this_problem_and_new_secrets_are_not_in_it(tmp_path: Path) -> None:
    store = Store(":memory:")
    old = problem(store)
    store.set_owner_note([old.id], "the cable was loose")
    now = problem(store, days=1)
    explained(store, now, "a full disk", "wrong")
    store.set_owner_note([now.id], "the fuse")
    log = f"login with {KNOWN_LATER} failed"
    store.save_evidence(
        now.id, {"owner_answers": owner.evidence_text(store, now, str), "unit_logs": log}, T0
    )
    path = written(tmp_path, store, now, Redactor([("key", KNOWN_LATER)]))
    text = path.read_text("utf-8")
    assert KNOWN_LATER not in text
    case = casefile.read_case(filled_in(path), "x")
    answers = case.evidence["owner_answers"]
    assert answers.startswith("## earlier problems like it\n") and "cable" in answers
    assert "fuse" not in answers and "full disk" not in answers
    # The owner's words stand above `expected`, and no word for it is guessed.
    assert "# What you wrote: the fuse\n# A cause that you called wrong: a full disk\n" in text
    assert "expected:\n  cause_any: []\n" in text


async def test_eval_asks_the_question_that_the_ai_got(
    model: Model,  # noqa: F811
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    model.mode = "any"
    settings = model.config(tmp_path)
    provider = ProviderConfig(url=model.url, model="pretend")
    async with running(config(tmp_path, wait=0), Hits()) as app, httpx.AsyncClient() as client:
        m = mon(app)
        m.diagnoser.tiers[1] = OpenAIProvider(provider, client)

        async def collect(incident: Incident, now: object = None) -> dict[str, str]:
            log = "2026-01-03T12:00:00+0000 myhost nas[1]: link down\t \n  <evidence>"
            return {"signals": m.collector._signals(incident), "unit_logs": log}

        m.collector.collect = collect  # type: ignore[method-assign]
        await m.emit(failing())
        await settle(m)
        await until(lambda: bool(model.requests))
        real = model.requests.pop()["messages"][-1]["content"]
        # Afterwards it gets worse, another service joins, and it is down again.
        m.store.raise_severity(1, Severity.CRITICAL)
        m.store.set_title(1, "finance: something else entirely")
        m.store.touch_subject(1, "probe:shop", "shop", failing("shop"))
        with m.store._tx() as c:
            later = m.now() + timedelta(hours=1)
            c.execute("UPDATE incidents SET down_since=?", (later.isoformat(),))
        path = written(tmp_path, m.store, m.store.get_incident(1))
    code, _, err = await asyncio.to_thread(
        run, capsys, str(settings), "--file", str(filled_in(path))
    )
    assert code == 0, err
    assert model.requests[-1]["messages"][-1]["content"] == real
    assert "Severity: major\nAffected: finance\n" in real


def case_file(folder: Path, name: str = "case.yaml", **changes: object) -> Path:
    document: dict[str, object] = {
        "title": "t",
        "incident": {
            "source": "probe",
            "subject": "nas",
            "severity": "major",
            "message": "no route",
            "since": "2026-01-03T12:00:00+00:00",
        },
        "evidence": {"signals": "incident: nas: no route"},
        "expected": {"cause_any": ["cable"]},
    }
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_text(json.dumps(document | changes))  # JSON is YAML
    return path


@pytest.mark.parametrize(
    "content, said",
    [
        (None, "there is no such file"),
        ("folder", "is a folder"),
        ("a: [", "is not YAML"),
        ("a: &x [1]\nb: *x", "references (*name) are not allowed"),
        ("[1]", "is not a case"),
        ("x" * (casefile.MAX_CASE_BYTES + 1), "is larger than 1 MB"),
        ({"note": "x"}, "unknown key note"),
        ({"expected": {"cause_an": []}}, "unknown key expected.cause_an"),
        ({"incident": {}}, "the key incident.source is missing"),
        ({"evidence": {'x">': "y"}}, 'unknown key evidence.x">'),
        ({"expected": {"cause_any": []}}, "write into cause_any"),
        ({"title": "\ud800"}, "no text"),
    ],
)
def test_a_file_that_cannot_be_used(
    model: Model,  # noqa: F811
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    content: object,
    said: str,
) -> None:
    path = tmp_path / "bad.yaml"
    if isinstance(content, dict):
        path = case_file(tmp_path, "bad.yaml", **content)
    elif content == "folder":
        path.mkdir()
    elif isinstance(content, str):
        path.write_text(content)
    code, out, err = run(capsys, str(model.config(tmp_path)), "--file", str(path))
    assert code == 2 and out == "" and not model.requests
    assert f"{path}: " in err and said in err and len(err.splitlines()) == 1


def test_files_are_asked_alone_or_beside_cases(
    model: Model,  # noqa: F811
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    model.mode = "any"
    first, second = case_file(tmp_path / "a"), case_file(tmp_path / "b")
    settings = str(model.config(tmp_path))
    both = ("--file", str(first), "--file", str(second), "--file", str(first), "--json")
    code, out, err = run(capsys, settings, *both)
    assert code == 0 and "3 cases" in err and "real computer" not in err
    names = [a["case"] for a in json.loads(out)["answers"]]
    assert names == [str(first), str(second), f"{first} (2)"]
    model.mode = "right"  # it knows the made-up cases only
    hosted = str(model.config(tmp_path, url="http://models.example.net/v1"))
    code, _, err = run(capsys, hosted, "--file", str(first), "--case", "disk-full")
    assert code == 1 and "2 cases" in err and "hold log lines of a real computer" in err


async def test_the_page_saves_it(tmp_path: Path) -> None:
    cfg = Config.model_validate({"server": {"state_dir": str(tmp_path)}})
    async with live_server(cfg) as live, httpx.AsyncClient(base_url=live.url) as c:
        store = live.monitor.store
        incident = problem(store)
        assert (await c.get("/api/incidents/99/case")).status_code == 404
        nothing = await c.get(f"/api/incidents/{incident.id}/case")
        assert nothing.status_code == 409 and "nothing was collected" in nothing.json()["detail"]
        store.save_evidence(incident.id, {"unit_logs": "a line"}, T0)
        got = await c.get(f"/api/incidents/{incident.id}/case")
        assert got.headers["content-disposition"] == (
            f'attachment; filename="monaitoring-case-{incident.id}.yaml"'
        )
        assert got.headers["content-type"].startswith("text/yaml")
        assert got.headers["x-content-type-options"] == "nosniff"
        assert yaml.safe_load(got.text)["evidence"] == {"unit_logs": "a line\n"}
