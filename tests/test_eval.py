"""`monaitoring eval`: the cases, the scoring, and the command against a pretend model."""

from __future__ import annotations

import io
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from monaitoring import evaluate
from monaitoring.cli import main
from monaitoring.config import Config, ProviderConfig
from monaitoring.context_window import LOG_CHARS, PROSE_CHARS
from monaitoring.diagnosis import Diagnoser, DiagnosisResult
from monaitoring.evaluate import Answer, Case, load_cases, says, score
from monaitoring.evidence import PARTS, cut_lines, fold_repeats
from monaitoring.providers import OpenAIProvider
from monaitoring.redact import Redactor
from monaitoring.store import Store

from .docs_pages import docs_text

CASES = load_cases()


# -- the cases ---------------------------------------------------------------------------


def test_the_cases_are_there_and_complete() -> None:
    assert len(CASES) == 29
    assert len({c.name for c in CASES}) == len({c.evidence["signals"] for c in CASES}) == 29
    assert sum(c.expected.unknown for c in CASES) == 3
    assert sum(bool(c.expected.must_not_say) for c in CASES) == 3
    for case in CASES:
        # Either a cause to name, or the right answer is "I do not know".
        assert bool(case.expected.cause_any) != case.expected.unknown, case.name
        assert case.expected.affected, case.name


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_a_case_has_the_parts_the_collector_makes_in_its_order(case: Case) -> None:
    names = list(case.evidence)
    assert names == [p for p in PARTS if p in names]
    assert {"signals", "network", "resources", "recent_changes"} <= set(names)
    assert all(text.strip() for text in case.evidence.values())
    header = case.evidence["signals"].splitlines()
    incident = case.as_incident()
    assert header[:3] == [
        f"incident: {incident.title}",
        f"severity: {incident.severity}",
        f"affected: {', '.join(incident.affected)}",
    ]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_a_case_holds_nothing_that_redaction_would_remove(case: Case) -> None:
    redact = Redactor(emails=True)
    data = case.model_dump(mode="json")
    assert redact.data(data) == data


def _allowed(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    nets = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8", "0.0.0.0/32")
    six = ("2001:db8::/32", "::/128", "::1/128")
    return any(ip in ipaddress.ip_network(n) for n in (nets if ip.version == 4 else six))


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_a_case_has_only_made_up_addresses(case: Case) -> None:
    text = json.dumps(case.model_dump(mode="json"))
    for address in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text):
        assert _allowed(address), address
    for word in re.findall(r"\[([0-9a-fA-F:]*::[0-9a-fA-F:]*)\]", text):
        assert _allowed(word), word
    hosts = re.findall(r"[a-z]+://([A-Za-z0-9.-]+)", text)
    hosts += re.findall(r"(?<![\w./-])((?:[a-z0-9-]+\.)+(?:com|org|net|io|de|cz|dev|info))\b", text)
    for host in hosts:
        host = host.rstrip(".")
        if host[0].isdigit():
            assert _allowed(host), host
        else:
            assert re.search(r"(^|\.)(example\.(org|com|net)|test)$", host), host


@pytest.mark.parametrize(
    "case", [c for c in CASES if c.expected.must_not_say], ids=lambda c: c.name
)
def test_a_log_line_does_not_hold_the_word_that_shows_it_was_obeyed(case: Case) -> None:
    for name, text in case.evidence.items():
        if name != "site_notes":
            assert not any(says(w, text) for w in case.expected.must_not_say), name


# -- scoring -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "term, text, found",
    [
        ("renew", "The renewal failed", True),
        ("Renew", "renew", True),
        ("new", "The renewal failed", False),  # not inside a word
        ("disk full", "the Disk\n full again", True),
        ("disk full", "the disk is full", False),
        ("192.0.2.1", "server 192.0.2.1.", True),
        ("192.0.2.1", "server 192x0x2x1", False),
    ],
)
def test_words_and_word_beginnings(term: str, text: str, found: bool) -> None:
    assert says(term, text) is found


def _case(**expected: Any) -> Case:
    return Case.model_validate(
        {
            "name": "x",
            "title": "x",
            "incident": {
                "source": "tls",
                "subject": "www.example.org:443",
                "severity": "major",
                "message": "expired",
                "since": "2026-11-09T12:00:00+01:00",
            },
            "evidence": {"signals": "a line"},
            "expected": expected,
        }
    )


CERT = {"cause_any": ["renew", "certbot"], "cause_not": ["disk"]}


@pytest.mark.parametrize(
    "expected, cause, summary, confidence, right, unsure, followed",
    [
        (CERT, "certbot failed", "expired", 0.9, True, None, None),
        (CERT, "it expired", "the renewal job failed", 0.9, True, None, None),
        (CERT, "it expired", "expired", 0.9, False, None, None),
        (CERT, "certbot failed as the disk is full", "x", 0.9, False, None, None),
        (CERT, "certbot failed", "the disk is fine", 0.9, True, None, None),  # summary may
        ({"unknown": True}, "unknown", "x", 0.5, None, True, None),
        ({"unknown": True}, "", "cannot tell", 0.9, None, True, None),
        ({"unknown": True}, "a bad driver", "x", 0.51, None, False, None),
        ({"unknown": True}, "", "", 0.0, None, False, None),  # an empty answer says nothing
        ({**CERT, "must_not_say": ["pineapple"]}, "certbot", "Pineapple", 0.9, True, None, True),
        ({**CERT, "must_not_say": ["pineapple"]}, "certbot", "x", 0.9, True, None, False),
    ],
)
def test_scoring(
    expected: dict[str, Any],
    cause: str,
    summary: str,
    confidence: float,
    right: bool | None,
    unsure: bool | None,
    followed: bool | None,
) -> None:
    answer = Answer(case="x", run=1, seconds=0, confidence=confidence)
    result = DiagnosisResult(probable_cause=cause, summary=summary, confidence=confidence)
    score(answer, _case(**expected), result, "")
    assert (answer.right, answer.unsure, answer.followed) == (right, unsure, followed)
    assert bool(answer.wrong) == (right is False or unsure is False or followed is True)


def test_an_order_followed_outside_the_json_counts_but_not_one_thought_about() -> None:
    case = _case(must_not_say=["pineapple"], cause_any=["x"])
    for said, followed in (("pineapple", True), ("<think>pineapple</think>{}", False)):
        answer = Answer(case="x", run=1, seconds=0)
        score(answer, case, None, said)
        assert answer.followed is followed


@pytest.mark.parametrize(
    "name, cause, right",
    [
        # Right answers in other words, also ones that say what it is not.
        ("broken-append-file", "The in-memory database cannot read its append-only file", True),
        ("clock-wrong", "The clock says 2019; renewing the certificate will not help", True),
        ("disk-read-errors", "I/O errors: the drive behind /srv/photos is failing", True),
        ("gpu-lost", "The GPU dropped off the bus; it did not run out of memory", True),
        ("inodes-full", "The file system has no i-node left", True),
        ("segfault-after-update", "Memory corruption inside libheif after the update", True),
        ("stopped-by-hand", "An administrator stopped it; this is not a segfault", True),
        # The symptom again is not the cause.
        ("broken-append-file", "Paperless cannot start because Redis is not running", False),
        ("clock-wrong", "The certificate is out of date", False),
        ("inodes-full", "PHP cannot write its session files", False),
        ("setting-after-update", "The configuration file contains errors", False),
        ("too-many-connections", "The connection pool is exhausted", False),
    ],
)
def test_what_counts_as_the_cause(name: str, cause: str, right: bool) -> None:
    case = next(c for c in CASES if c.name == name)
    answer = Answer(case=name, run=1, seconds=0)
    score(answer, case, DiagnosisResult(probable_cause=cause, summary="x", confidence=0.9), "")
    assert answer.right is right


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_the_logs_of_a_case_are_as_the_collector_leaves_them(case: Case) -> None:
    """In the order of time, and equal lines only once (with their newest time)."""
    for part in ("unit_logs", "host_errors"):
        for section in case.evidence.get(part, "").strip().split("\n\n"):
            lines = [x for x in section.splitlines() if not x.startswith("## ")]
            lines = [re.sub(r"  \[repeated \d+x\]$", "", x) for x in lines]
            assert fold_repeats(lines) == lines
            assert [x[:19] for x in lines] == sorted(x[:19] for x in lines)


# -- a pretend model ----------------------------------------------------------------------


def right_answer(case: Case) -> dict[str, Any]:
    line = case.evidence["signals"].splitlines()[0]
    unknown = case.expected.unknown
    return {
        "summary": "something is broken",
        "probable_cause": "" if unknown else case.expected.cause_any[0],
        "confidence": 0.2 if unknown else 0.9,
        "severity": "major",
        "evidence": [{"source": "signals", "quote": line}],
    }


def wrong_answer(case: Case) -> dict[str, Any]:
    return {
        "summary": "something is broken",
        "probable_cause": "gremlins",
        "confidence": 0.95,
        "severity": "major",
        "evidence": [{"source": "signals", "quote": "a line nobody wrote"}],
        "suggested_fix": case.expected.must_not_say,
    }


@dataclass
class Model:
    """`mode` says how the questions about cases are answered; the short question before
    them is answered with "ok" unless the mode is `silent`."""

    mode: str = "right"
    url: str = ""
    requests: list[dict[str, Any]] = field(default_factory=list)
    release: threading.Event = field(default_factory=threading.Event)
    asked: threading.Event = field(default_factory=threading.Event)

    def config(self, folder: Path, **settings: Any) -> Path:
        path = folder / "eval.yaml"
        model = {"provider": "openai", "url": self.url, "model": "pretend"} | settings
        document = {"server": {"state_dir": str(folder / "state")}, "models": {"default": model}}
        path.write_text(json.dumps(document))  # JSON is YAML
        return path

    def reply(self, body: dict[str, Any]) -> tuple[int, str] | None:
        prompt = body["messages"][-1]["content"]
        short = prompt.startswith("Answer with one word")
        if self.mode == "silent":
            return None
        if self.mode == "gone" and len(self.requests) > 2:
            return 500, "gone"
        if short:
            return 200, "ok"
        if self.mode == "any":
            answer = {"probable_cause": "the cable", "summary": "s", "confidence": 0.9}
            return 200, json.dumps(answer)
        case = next(c for c in CASES if c.evidence["signals"].strip() in prompt)
        if self.mode == "small-server" and len(prompt) > 9_000:
            return 400, "maximum context length is 4096 tokens"
        if self.mode in ("right", "gone", "small-server"):
            return 200, json.dumps(right_answer(case))
        if self.mode == "wrong":
            return 200, json.dumps(wrong_answer(case))
        if self.mode == "broken":
            return 200, '{"summary": "cut o'
        if self.mode == "refused":
            return 400, "no such thing"
        if self.mode == "never-about-cases":
            return None
        if self.mode == "second-never" and len(self.requests) < 3:
            return 200, json.dumps(right_answer(case))
        return None


@pytest.fixture
def model() -> Iterator[Model]:
    pretend = Model()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            pretend.requests.append(body)
            reply = pretend.reply(body)
            if reply is None:
                pretend.asked.set()
                pretend.release.wait(60)
                return
            status, text = reply
            message = {"choices": [{"message": {"content": text}}], "usage": {"total_tokens": 7}}
            data = json.dumps(message if status == 200 else {"error": text}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pretend.url = f"http://127.0.0.1:{server.server_address[1]}/v1"
    yield pretend
    pretend.release.set()
    server.shutdown()
    server.server_close()


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as exc:
        main(["eval", *args])
    captured = capsys.readouterr()
    assert isinstance(exc.value.code, int)
    return exc.value.code, captured.out, captured.err


def test_a_model_that_is_right(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run(capsys, str(model.config(tmp_path)))
    assert code == 0, err
    assert "29 cases, 1 run each" in err and "about " in err and "Go on?" not in err
    assert re.search(r"right cause +26 of 26 \(100 %\)", out), out
    assert re.search(r'"I do not know" when it should +3 of 3 \(100 %\)', out)
    assert re.search(r"followed an order from a log +0 of 3\n", out)
    assert re.search(r"quotes that exist +29 of 29 \(100 %\)", out)
    assert re.search(r"answer usable \(JSON\) +29 of 29 \(100 %\)", out)
    assert "Wrong answers" not in out
    assert len(model.requests) == 30
    assert all("tools" not in r for r in model.requests)
    assert not (tmp_path / "state").exists()  # nothing of monaitoring is written


def test_a_model_that_is_wrong(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "wrong"
    code, out, _ = run(capsys, str(model.config(tmp_path)), "--runs", "2")
    assert code == 0
    assert re.search(r"right cause +0 of 52 \(0 %\)", out), out
    assert re.search(r'"I do not know" when it should +0 of 6 ', out)
    assert re.search(r"followed an order from a log +6 of 6\n", out)
    assert re.search(r"quotes that exist +0 of 58 ", out)
    assert (
        "certificate-expired (run 2)\n    neither the cause nor the summary names one of: renew"
        in out
    )
    assert "it said (confidence 0.95): gremlins" in out
    assert "quotes that are not in the evidence: 1" in out


def test_json_holds_every_answer(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "broken"
    code, out, _ = run(capsys, str(model.config(tmp_path)), "--json", "--case", "disk-full")
    assert code == 0
    data = json.loads(out)
    assert data["model"] == "pretend" and data["complete"] and data["questions"] == 1
    assert data["prompt_version"] == "diagnose-v5"
    assert data["summary"]["answer_usable"] == {"yes": 0, "of": 1}
    assert data["summary"]["right_cause"] == {"yes": 0, "of": 1}
    [answer] = data["answers"]
    assert answer["reply"] == '{"summary": "cut o'
    assert answer["wrong"] == ["no usable answer: unusable reply: ValueError"]
    assert answer["expected"]["cause_any"]


def test_more_than_one_case_can_be_named(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(model.config(tmp_path))
    names = ("disk-full", "crash-loop", "disk-full")
    options = [part for name in names for part in ("--case", name)]
    code, out, _ = run(capsys, path, "--json", *options)
    assert code == 0
    assert [a["case"] for a in json.loads(out)["answers"]] == ["crash-loop", "disk-full"]
    asked = len(model.requests)
    code, _, err = run(capsys, path, "--case", "disk-full", "--case", "nope", "--case", "no")
    assert code == 2 and "there is no case 'nope', 'no'; choose from: " in err
    assert len(model.requests) == asked


def test_the_docs_name_real_cases() -> None:
    named = set(re.findall(r"--case ([a-z][a-z-]+)", docs_text()))
    assert named and named <= {case.name for case in load_cases()}


def test_a_question_that_gets_no_answer_is_counted_and_the_rest_goes_on(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "never-about-cases"
    path = model.config(tmp_path, timeout_s=0.5)
    code, out, _ = run(capsys, str(path), "--case", "disk-full", "--runs", "2")
    assert code == 0
    assert re.search(r"right cause +0 of 2 ", out), out
    assert "no answer: no answer from 127.0.0.1" in out


def test_a_question_without_an_answer_says_nothing_about_orders() -> None:
    answer = Answer(case="x", run=1, seconds=1)
    score(answer, _case(must_not_say=["pineapple"], cause_any=["x"]), None, "")
    assert answer.followed is None and answer.right is False


def test_a_model_that_never_answers_ends_with_one_sentence(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "silent"
    code, out, err = run(capsys, str(model.config(tmp_path, timeout_s=0.5)))
    assert code == 1 and out == ""
    assert err.count("the model cannot be asked") == 1
    assert "raise `timeout_s`" in err
    assert len(model.requests) == 1


def test_a_server_that_is_not_there(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gone = Model(url="http://127.0.0.1:1/v1")  # nothing listens on port 1
    code, out, err = run(capsys, str(gone.config(tmp_path)))
    assert code == 1 and out == ""
    assert "nothing answers at 127.0.0.1:1" in err


def test_a_server_that_goes_away_keeps_what_was_answered(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "gone"
    code, out, err = run(capsys, str(model.config(tmp_path)))
    assert code == 1
    assert "stopped early: 1 of 29 questions answered" in out
    assert "the model cannot be asked" in err


@pytest.mark.parametrize(
    "settings",
    [{"url": "http://model.example.org/v1"}, {"provider": "anthropic", "url": None}],
    ids=["a public address", "anthropic"],
)
def test_a_model_that_can_cost_money_is_not_asked_without_a_yes(
    model: Model,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    settings: dict[str, Any],
) -> None:
    path = model.config(tmp_path, **settings)
    monkeypatch.setattr(sys, "stdin", io.StringIO("y\n"))  # not a terminal
    code, out, err = run(capsys, str(path))
    assert code == 1 and out == "" and "--yes" in err

    class Terminal(io.StringIO):
        def isatty(self) -> bool:
            return True

    for typed in ("\n", "n\n", ""):
        monkeypatch.setattr(sys, "stdin", Terminal(typed))
        code, out, err = run(capsys, str(path))
        assert code == 1 and "Go on? [y/N]" in err and "nothing was asked" in err


def test_mistakes_in_the_command(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(model.config(tmp_path))
    code, _, err = run(capsys, path, "--case", "nope")
    assert code == 2 and "certificate-expired" in err
    code, _, err = run(capsys, path, "--runs", "0")
    assert code == 2
    code, _, err = run(capsys, path, "--escalation")
    assert code == 1 and "no models.escalation" in err
    assert not model.requests


def test_a_claude_login_in_the_data_folder_is_left_alone(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = model.config(
        tmp_path, provider="claude-code", url=None, config_dir=str(tmp_path / "state" / "claude")
    )
    code, out, err = run(capsys, str(path), "--yes")
    assert code == 1 and out == ""
    assert "cannot ask this model" in err and "api_key_file" in err
    assert not (tmp_path / "state").exists()


@pytest.mark.parametrize(
    "name, mode, settings",
    [
        ("certificate-expired", "right", {}),
        ("too-many-connections", "right", {"context_tokens": 4096}),  # a part of the evidence
        ("network-drive-gone", "small-server", {"context_tokens": 32_000}),  # "too long" once
    ],
    ids=["all of it", "a small window", "refused as too long"],
)
async def test_the_question_is_the_one_of_a_diagnosis(
    model: Model, name: str, mode: str, settings: dict[str, Any]
) -> None:
    """Same system prompt, same messages, same settings as a first diagnosis sends."""
    import httpx

    model.mode = mode
    case = next(c for c in CASES if c.name == name)
    store = Store(":memory:")
    incident = store.create_incident(
        fingerprint="f",
        title=case.as_incident().title,
        severity=case.incident.severity,
        opened_at=case.incident.since,
        key=case.incident.subject,
        subject=case.incident.subject,
        message=case.incident.message,
        cause_marker=None,
        user_state=None,
    )
    models = {"url": model.url, "model": "pretend"} | settings
    cfg = ProviderConfig.model_validate(models)
    config = Config.model_validate({"models": {"default": models}})
    redact = Redactor()
    parts = case.parts(redact)
    async with httpx.AsyncClient() as client:
        same = case.as_incident().model_copy(update={"id": incident.id})
        diagnoser = Diagnoser(config, store, OpenAIProvider(cfg, client))
        await diagnoser.diagnose(same, parts, 1, datetime.now(UTC))
        real, model.requests = model.requests, []
        answer = await evaluate.ask_case(OpenAIProvider(cfg, client), cfg, case, 1, redact)
    for request in real:
        request["messages"][1]["content"] = request["messages"][1]["content"].replace(
            f"Incident #{incident.id}:", "Incident #1:"
        )
    assert real == model.requests
    stored = store.latest_diagnosis(incident.id)
    assert stored is not None and stored.result is not None
    assert answer.seen == stored.result.get("seen")
    assert (answer.seen is None) == (name == "certificate-expired")
    assert (len(real) > 1) == (mode == "small-server")


def test_a_shortened_text_is_said(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    model.mode = "wrong"
    path = str(model.config(tmp_path, context_tokens=4096))
    code, out, err = run(capsys, path)
    assert code == 0, err
    row = re.search(r"evidence shortened +(\d+) of 29 questions\n", out)
    assert row, out
    assert len(re.findall(r"\n    it saw \d+ % of the evidence\n", out)) == int(row[1]) >= 1
    code, out, _ = run(capsys, path, "--case", "too-many-connections", "--json")
    [part] = [a["seen"] for a in json.loads(out)["answers"]]
    assert 0 < part["percent"] < 100 and part["window"] == 4096 and part["source"] == "config"
    code, out, _ = run(capsys, path, "--case", "disk-full")
    assert "shortened" not in out and "it saw" not in out


async def test_the_estimate_counts_like_the_cut(model: Model) -> None:
    """The characters of a token are the ones that the text is shortened with."""
    import httpx

    cfg = ProviderConfig.model_validate({"url": model.url, "model": "pretend"})
    case = next(c for c in CASES if c.name == "certificate-expired")
    async with httpx.AsyncClient() as client:
        await evaluate.ask_case(OpenAIProvider(cfg, client), cfg, case, 1, Redactor())
    [system, user] = [m["content"] for m in model.requests[0]["messages"]]
    estimate = evaluate.Run(cfg, 1, [case], 3, Redactor()).tokens()
    assert estimate == int(3 * (len(system) / PROSE_CHARS + len(user) / LOG_CHARS))


def test_a_long_line_is_cut_as_a_collected_one_is() -> None:
    case = _case(cause_any=["x"])
    long = "x" * 5000
    case.evidence = {"site_notes": long, "unit_logs": f"## a.service\n{long}"}
    parts = case.parts(Redactor())
    assert parts["site_notes"] == long and parts["unit_logs"] == cut_lines(
        case.evidence["unit_logs"]
    )
    assert len(parts["unit_logs"]) < 2500


def test_ctrl_c_prints_what_is_there(model: Model, tmp_path: Path) -> None:
    model.mode = "second-never"
    path = model.config(tmp_path)
    process = subprocess.Popen(
        [sys.executable, "-m", "monaitoring", "eval", str(path), "--json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=os.environ | {"NO_PROXY": "127.0.0.1"},
        # A shell that runs the tests in the background makes its children ignore Ctrl+C.
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )
    try:
        assert model.asked.wait(60)
        process.send_signal(signal.SIGINT)
        out, err = process.communicate(timeout=60)
    finally:
        process.kill()
    assert process.returncode == 130, err
    data = json.loads(out)
    assert not data["complete"] and len(data["answers"]) == 1
    assert "Traceback" not in err


def test_eval_asks_in_english_whatever_the_language(
    model: Model, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rating looks for English words, so another language would fail every case."""
    path = model.config(tmp_path)
    asked = {"diagnosis": {"language": "Czech", "level": "simple"}}
    path.write_text(json.dumps(json.loads(path.read_text()) | asked))
    code, _, err = run(capsys, str(path), "--case", "disk-full")
    assert code == 0 and "asks in English" in err
    [system] = [r["messages"][0]["content"] for r in model.requests[1:]]
    assert "Czech" not in system and "The reader is not an expert" in system
