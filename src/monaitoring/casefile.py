"""A real problem as a case for `monaitoring eval`: the file that the page of a problem
saves, and how `eval --file` reads it.

The file has the form of the made-up cases in `evals/`. The question that `eval` makes of
it is the one the AI got about this problem, apart from the number: the header is taken
from when the evidence was collected, and the evidence is what is stored.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import yaml
from pydantic import ValidationError

from . import __version__
from .detectors.logins import without_addresses
from .detectors.publicname import without_addresses as without_public_addresses
from .evaluate import Case
from .evidence import PARTS, cut_line
from .models import Incident, Severity, one_line
from .store import Store

# Above what the page can save: all logs at their longest, also in other alphabets.
MAX_CASE_BYTES = 4 * 1024 * 1024
# What a literal block of YAML cannot hold as it is: control characters, other line ends,
# halves of a character, the byte order mark and what is no character.
_NOT_IN_A_BLOCK = dict.fromkeys(
    (
        *range(0x09),
        *range(0x0B, 0x20),
        *range(0x7F, 0xA0),
        *(0x2028, 0x2029, 0xFEFF, 0xFFFE, 0xFFFF),
        *range(0xD800, 0xE000),
    ),
    " ",
)
_OWN = "## this problem\n"
_EARLIER = "## earlier problems like it\n"


class CaseError(Exception):
    """Why a file cannot be used as a case, for a person."""


# -- writing ------------------------------------------------------------------------------


def _quoted(value: str, width: int = 2**30) -> str:
    return yaml.safe_dump(value, default_style='"', allow_unicode=True, width=width).removesuffix(
        "\n"
    )


def _part(name: str, text: str) -> str:
    """One part of the evidence: a block that a person can read, else a quoted string. The
    block ends with one line break, which `Case.parts` takes off again."""
    if text.endswith("\n") or text.translate(_NOT_IN_A_BLOCK) != text:
        return f"  {name}: {_quoted(text + chr(10), 100)}".replace("\n", "\n    ")
    lines = text.split("\n")
    # YAML takes the indentation from the first line: say it when that line has its own.
    indent = "2" if not lines[0] or lines[0][0] in " \t" else ""
    return "\n".join([f"  {name}: |{indent}", *(f"    {x}" if x else "" for x in lines)])


def _comment(label: str, text: str) -> str:
    return f"# {label}: {one_line(text, 500).translate(_NOT_IN_A_BLOCK)}"


def _header(
    store: Store, incident: Incident, parts: dict[str, str], redact: Callable[[str], str]
) -> tuple[str, str, list[str]]:
    """Title, severity and affected things as the AI got them. A problem can change after
    its evidence was collected; the first lines of `signals` keep what it was then."""
    signals = store.signals_for(incident.id)
    scrubs = [f for f in (without_addresses(signals), without_public_addresses(signals)) if f]

    def as_collected(line: str) -> str:
        line = redact(line)
        for scrub in scrubs:
            line = scrub(line)
        return cut_line(line)

    title, severity = redact(incident.title), str(incident.severity)
    affected = redact(", ".join(incident.affected))
    first = parts.get("signals", "").split("\n")[:3]
    labels = ("incident: ", "severity: ", "affected: ")
    if len(first) == 3 and all(x.startswith(label) for x, label in zip(first, labels, strict=True)):
        then = [x.removeprefix(label) for x, label in zip(first, labels, strict=True)]
        if as_collected(f"incident: {incident.title}") != first[0]:
            title = then[0]
        if then[1] in [s.value for s in Severity]:
            severity = then[1]
        if as_collected(f"affected: {', '.join(incident.affected)}") != first[2]:
            affected = then[2]
    return title, severity, affected.split(", ")


def case_text(
    store: Store, incident: Incident, redact: Callable[[str], str], now: datetime
) -> str | None:
    """The file for one problem. None when no evidence was collected."""
    # Redacted once more: a secret can have become known since it was stored.
    parts = {name: redact(text) for name, text in store.evidence_for(incident.id).items()}
    if not parts:
        return None
    # What the owner said about this very problem holds the answer.
    if (answers := parts.get("owner_answers", "")).startswith(_OWN):
        _, found, rest = answers.partition(f"\n\n{_EARLIER}")
        if found:
            parts["owner_answers"] = _EARLIER + rest
        else:
            del parts["owner_answers"]
    title, severity, affected = _header(store, incident, parts, redact)
    collected = store.evidence_at(incident.id)
    # Down again since then: the outage the AI was asked about began earlier.
    since = incident.down_since
    if collected is not None and since > collected:
        since = incident.opened_at
    # What it is called and how it failed first; `eval` shows neither to the model.
    signals = store.signals_for(incident.id)
    first = next((x for x in signals if x.subject == affected[0]), signals[0] if signals else None)
    source, subject, message = (
        (first.source, first.subject, first.message) if first else ("", affected[0], "")
    )

    out = [
        f"# A case for `monaitoring eval --file`, from monaitoring {__version__} on "
        f"{now.astimezone():%Y-%m-%d}.",
        "# Secrets that monaitoring knows are taken out. Read it before you give it to anybody:",
        "# names of this computer, its services and people, addresses of the home network",
        "# and your site notes are still in it.",
    ]
    diagnoses = [d for d in store.diagnoses_for(incident.id) if d.status == "done" and d.result]
    if diagnoses and (diagnoses[-1].result or {}).get("group"):
        out.append(
            "# The AI was asked about several problems at once; this file asks about one of them."
        )
    out += [
        f"title: {_quoted(title)}",
        "incident:",
        f"  source: {_quoted(redact(source))}",
        f"  subject: {_quoted(redact(subject))}",
        f"  severity: {severity}",
        f"  message: {_quoted(redact(message))}",
        f"  title: {_quoted(title)}",
        f"  since: {_quoted(since.isoformat())}",
        "  affected:",
        *(f"    - {_quoted(name)}" for name in affected),
        "evidence:",
        *(_part(name, text) for name, text in parts.items()),
        "",
    ]
    if note := store.owner_note(incident.id):
        out.append(_comment("What you wrote", redact(note)))
    for record in store.answered_diagnoses(incident.id):
        if cause := str((record.result or {}).get("probable_cause") or ""):
            out.append(_comment(f"A cause that you called {record.verdict}", redact(cause)))
    out += [
        "# Write into cause_any a few words of which one must be in a right answer, for",
        "# example [power supply, loose cable]. When the evidence does not show the cause,",
        "# write `unknown: true` in its place.",
        "expected:",
        "  cause_any: []",
    ]
    return "\n".join(out) + "\n"


# -- reading ------------------------------------------------------------------------------


class _NoReferences(yaml.SafeLoader):
    """A file from a stranger: a few references can stand for gigabytes."""

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("references (*name) are not allowed")
        return super().compose_node(parent, index)


def _wrong(exc: ValidationError) -> str:
    error = exc.errors()[0]
    key = one_line(".".join(str(x) for x in error["loc"]), 100)
    if error["type"] == "missing":
        return f"the key {key} is missing"
    if error["type"] == "extra_forbidden":
        return f"unknown key {key}"
    return f"{key}: {error['msg']}"


def read_case(path: Path, name: str) -> Case:
    """A case from a file of the user; `CaseError` says why it is none."""
    try:
        if path.is_dir():
            raise CaseError("is a folder, not a file")
        if not path.exists():
            raise CaseError("there is no such file")
        if not path.is_file():  # a pipe or a device: reading it might never end
            raise CaseError("is not a file")
        with path.open("rb") as file:
            data = file.read(MAX_CASE_BYTES + 1)
    except OSError as exc:
        raise CaseError(f"cannot be read ({type(exc).__name__})") from None
    if len(data) > MAX_CASE_BYTES:
        raise CaseError("is larger than 4 MB")
    try:
        document = yaml.load(data.decode("utf-8"), _NoReferences)
    except yaml.MarkedYAMLError as exc:
        line = f" in line {exc.problem_mark.line + 1}" if exc.problem_mark else ""
        raise CaseError(f"is not YAML: {one_line(str(exc.problem), 100)}{line}") from None
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise CaseError(f"is not YAML: {one_line(str(exc), 100)}") from None
    if not isinstance(document, dict):
        raise CaseError("is not a case: it has no keys such as `incident` and `evidence`")
    if "name" in document:
        raise CaseError("unknown key name")
    try:
        case = Case.model_validate(document | {"name": name})
        case.model_dump_json().encode()  # half of a character pair cannot be sent
    except ValidationError as exc:
        raise CaseError(_wrong(exc)) from None
    except ValueError:
        raise CaseError("holds a character that is no text") from None
    if unknown := [part for part in case.evidence if part not in PARTS]:
        raise CaseError(f"unknown key evidence.{one_line(unknown[0], 100)}")
    words = case.expected.cause_any
    if not all(w.strip() for w in words) or not (words or case.expected.unknown):
        raise CaseError(
            "write into cause_any a few words of which one must be in a right answer, "
            "or set `unknown: true`"
        )
    return case
