"""Reading the config file, and saying in plain words what is wrong with it and where.

Nothing here ever quotes the file: it can hold tokens and passwords. That is why the texts of
PyYAML are not printed (they quote it), a shown line keeps only its key, and a key that looks
like it could be a secret is not named.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import pwd
import re
import types
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Annotated, Any, Union, get_args, get_origin

import yaml
from pydantic import AliasChoices, BaseModel, ValidationError

MAX_SHOWN = 50  # messages of one kind; a broken generated file must not print thousands
MAX_HINTED_KEY = 60  # longer keys get no "did you mean": nobody mistypes that much
HIDDEN = "(not shown)"  # instead of a key that may be a secret

Loc = tuple[Any, ...]

_DOCS = 'the docs, section "Configuration file"'
# The line breaks YAML counts, so that our line numbers are the ones of its marks.
_BREAKS = re.compile("\r\n|\r|\n|\x85|\u2028|\u2029")
# A space that YAML does not count as one, where it needs one: at the start, behind a "-" or a
# colon. Text copied from a web page or a chat has them, and no editor shows the difference.
_ODD_SPACE = re.compile("(^|[-:])[ \t]*([^\\S \t\r\n]|[\u200b-\u200f\u2060\ufeff])")
_ODD_SPACE_TEXT = (
    " has a special space that YAML does not know, as copied from a web page. Delete the "
    "spaces at the start and behind the colon, and type them again."
)


class ConfigError(Exception):
    """Invalid configuration, with a message that is safe to print (no input values).

    `short` is the same in one line, for the failure hook and `health`. `public` has no path,
    no user and no word of the file, one line for each mistake: what `doctor` may print."""

    def __init__(self, message: str, short: str | None = None, public: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.short = short or message
        self.public = list(public) or ["the config cannot be used."]


# -- the types of the config classes --------------------------------------------------------


def plain_types(annotation: Any) -> list[Any]:
    """The types a value may have: `Annotated` and unions (also `X | None`) taken apart."""
    origin = get_origin(annotation)
    if origin is Annotated:
        return plain_types(get_args(annotation)[0])
    if origin is Union or origin is types.UnionType:
        return [t for arg in get_args(annotation) for t in plain_types(arg)]
    return [annotation]


def is_model(kind: Any) -> bool:
    return isinstance(kind, type) and issubclass(kind, BaseModel)


def known_keys(model: type[BaseModel]) -> dict[str, Any]:
    """Every name a key of this section may have, with its type."""
    names: dict[str, Any] = {}
    for name, field in model.model_fields.items():
        names[name] = field.annotation
        aliases: list[Any] = [field.alias, field.validation_alias]
        if isinstance(field.validation_alias, AliasChoices):
            aliases += field.validation_alias.choices
        names.update({a: field.annotation for a in aliases if isinstance(a, str)})
    return names


def is_one_entry(annotation: Any, value: Any) -> bool:
    """A section written where a list of sections is expected: the one entry of that list.

    Not a table with a name per entry (`nextcloud: {url: ...}`): there no key of an entry
    stands directly in it."""
    kind = plain_types(annotation)[0]
    if not is_model(kind) or not isinstance(value, dict):
        return False
    known = known_keys(kind)
    return any(key in known and not isinstance(item, dict) for key, item in value.items())


def _models_in(annotation: Any) -> Iterator[type[BaseModel]]:
    for kind in plain_types(annotation):
        if is_model(kind):
            yield kind
        else:
            for arg in get_args(kind):
                yield from _models_in(arg)


def _sections(model: type[BaseModel], path: str = "") -> Iterator[tuple[str, type[BaseModel]]]:
    yield path, model
    for name, annotation in known_keys(model).items():
        for child in _models_in(annotation):
            yield from _sections(child, f"{path}.{name}" if path else name)


def _walk(
    annotation: Any, value: Any, loc: Loc, reserved: set[str]
) -> list[tuple[Loc, type[BaseModel]]]:
    """Keys in `value` that the type does not know, each with the class of its section."""
    best: list[tuple[Loc, type[BaseModel]]] | None = None
    for kind in plain_types(annotation):
        found: list[tuple[Loc, type[BaseModel]]] = []
        if is_model(kind) and isinstance(value, dict):
            known = known_keys(kind)
            for key, item in value.items():
                if key in known:
                    found += _walk(known[key], item, (*loc, key), reserved)
                elif loc or key not in reserved:
                    found.append(((*loc, key), kind))
        elif get_origin(kind) is list and isinstance(value, list):
            for i, item in enumerate(value):
                found += _walk(get_args(kind)[0], item, (*loc, i), reserved)
        elif get_origin(kind) is list and is_one_entry(get_args(kind)[0], value):
            # No `[0]` in the path: the file has none, and the line is looked up along it.
            found = _walk(get_args(kind)[0], value, loc, reserved)
        elif get_origin(kind) is dict and isinstance(value, dict):
            for key, item in value.items():
                found += _walk(get_args(kind)[1], item, (*loc, key), reserved)
        else:
            continue
        # Of several classes in a union, the one that fits the value.
        if best is None or len(found) < len(best):
            best = found
    return best or []


# -- names that are safe to print -----------------------------------------------------------


def _all_keys(root: type[BaseModel]) -> set[str]:
    return {name for _, model in _sections(root) for name in known_keys(model)}


def _shown(name: Any, keys: set[str]) -> str:
    """A key as it may be printed. In a broken file a "key" can be a token or a password
    (`{token:abc}` is one key), so only what looks like a setting's name is printed."""
    text = str(name)
    if text in keys:
        return text
    looks_like_a_name = re.fullmatch(r"[a-z_.-]{1,30}|[A-Za-z0-9_.@-]{1,12}", text) or (
        len(text) <= 30
        and re.fullmatch(r"[A-Za-z0-9_-]+", text)
        and difflib.get_close_matches(text, keys, n=1, cutoff=0.8)
    )
    if not looks_like_a_name:
        return HIDDEN
    from .redact import Redactor  # lazy: the failure hook reads the config and must be quick

    return text if Redactor()(text) == text else HIDDEN


def _dotted(loc: Loc, keys: set[str]) -> str:
    out = ""
    for part in loc:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{_shown(part, keys)}" if out else _shown(part, keys)
    return out


def _section_lists(root: type[BaseModel]) -> set[str]:
    """The keys that hold a list of sections (`probes`, `notify`, ...)."""
    return {
        name
        for _, model in _sections(root)
        for name, annotation in known_keys(model).items()
        for kind in plain_types(annotation)
        if get_origin(kind) is list and is_model(plain_types(get_args(kind)[0])[0])
    }


def public_path(root: type[BaseModel], loc: Loc) -> str:
    """`loc` with only the names of our own keys: what the owner chose (a name in a map, a
    mistyped key) becomes `...`."""
    kind: Any = root
    out = ""
    for part in loc:
        kinds = plain_types(kind)
        if isinstance(part, int):
            out += f"[{part}]"
            kind = next((get_args(k)[0] for k in kinds if get_origin(k) is list), None)
            continue
        model = next((k for k in kinds if is_model(k)), None)
        known = known_keys(model) if model else {}
        if part in known:
            name, kind = str(part), known[part]
        else:
            name = "..."
            kind = next((get_args(k)[1] for k in kinds if get_origin(k) is dict), None)
        out += f".{name}" if out else name
    return out


def public_place(line: int | None, path: str, text: str) -> str:
    """One line of `ConfigError.public`."""
    where = [f"line {line}"] if line is not None else []
    if path:
        where.append(path)
    return f"{', '.join(where)}: {text}" if where else text


def unknown_keys(model: type[BaseModel], data: Any) -> list[str]:
    """Dotted paths in `data` that `model` does not know."""
    keys = _all_keys(model)
    return [_dotted(loc, keys) for loc, _ in _walk(model, data, (), set())]


# -- the file -------------------------------------------------------------------------------


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        why = "there is no such file. Check the path, or create the file."
        said = why
    except IsADirectoryError:
        why = "this is a folder, not a file. Give the path of the file inside it."
        said = why
    except PermissionError:
        said = "the user of monaitoring is not allowed to read it. Change its owner or rights."
        why = (
            f"the user {_user()} is not allowed to read it (PermissionError). Change the owner "
            "or the permissions of the file, or of its folder, so that this user can read it."
        )
    except UnicodeError:
        why = "this is not a text file in UTF-8. Check the path, or save the file as UTF-8."
        said = why
    except OSError as exc:
        why = f"{exc.strerror or type(exc).__name__}. Check the path and the disk."
        said = why
    raise ConfigError(f"{path}: cannot read this file: {why}", public=[f"cannot read it: {said}"])


def _user() -> str:
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return f"number {os.geteuid()}"


class SeveralLines(str):
    """A text without quotes that goes on in the next line. YAML joins the lines with spaces;
    where a list is expected, they are entries without their dashes."""


class _Loader(yaml.SafeLoader):
    def construct_object(self, node: yaml.Node, deep: bool = False) -> Any:
        try:
            value = super().construct_object(node, deep=deep)
        except (ValueError, KeyError, AttributeError, OverflowError):
            # What PyYAML lets through for `2026-02-30` or `!!int abc`, without a line.
            raise yaml.constructor.ConstructorError(
                None, None, "bad value", node.start_mark
            ) from None
        if isinstance(value, str) and isinstance(node, yaml.ScalarNode) and node.style is None:
            return SeveralLines(value) if node.end_mark.line > node.start_mark.line else value
        return value


def checksum(text: str) -> str:
    """Of the text that `read_text` gave, to see later whether the file changed."""
    return hashlib.sha256(text.encode()).hexdigest()


class Document:
    """A parsed file: its data, and the line of every key and list entry."""

    digest: str | None = None  # of the text, for a regular file

    def __init__(self, path: Path, data: Any, node: yaml.Node | None) -> None:
        self.path = path
        self.data = data
        self.node = node
        self._tables: dict[int, dict[str, tuple[yaml.Node, yaml.Node]]] = {}
        # Before the data is built: building it mixes the `<<` keys into their mappings.
        self.twice = list(_written_twice(node))

    def build(self, loader: _Loader) -> None:
        if self.node is not None:
            self.data = loader.construct_document(self.node)

    def _follow(self, loc: Loc) -> Iterator[tuple[yaml.Node, yaml.Node, yaml.Node]]:
        """For each part of `loc` that the file has: the section or list around it, its key
        (or list entry), and its value.

        Looked up along the path only: listing every path would grow without limit for a
        file whose anchors repeat each other."""
        node = self.node
        for part in loc:
            if isinstance(node, yaml.MappingNode):
                table = self._tables.get(id(node))
                if table is None:  # merged (`<<`) keys come first, so own keys win
                    table = {
                        k.value: (k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode)
                    }
                    self._tables[id(node)] = table
                entry = table.get(str(part))
                if entry is None:
                    return
                yield node, *entry
                node = entry[1]
            elif (
                isinstance(node, yaml.SequenceNode)
                and isinstance(part, int)
                and part < len(node.value)
            ):
                yield node, node.value[part], node.value[part]
                node = node.value[part]
            else:
                return

    def line(self, loc: Loc) -> int | None:
        """The line of the key or list entry at `loc`, else of the closest one above it."""
        line = None
        for _, key, _ in self._follow(loc):
            line = key.start_mark.line + 1
        return line

    def only_a_word(self, loc: Loc) -> bool:
        """Is the key at `loc` a word without a value between { and }? The second half of a
        password with a comma looks like that."""
        found = list(self._follow(loc))
        if not loc or len(found) < len(loc):
            return False
        around, _, value = found[-1]
        empty = value.start_mark.index == value.end_mark.index
        return bool(getattr(around, "flow_style", False)) and empty


def _written_twice(root: yaml.Node | None) -> Iterator[tuple[Loc, int, int]]:
    """(path, first line, this line) of each key that its mapping already has."""
    seen: set[int] = set()  # every node once: anchors can repeat, also inside themselves
    todo: list[tuple[yaml.Node, Loc]] = [] if root is None else [(root, ())]
    while todo:
        node, loc = todo.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            todo += [(item, (*loc, i)) for i, item in enumerate(node.value)]
        elif isinstance(node, yaml.MappingNode):
            lines: dict[tuple[str, str], int] = {}
            for key, value in node.value:
                if not isinstance(key, yaml.ScalarNode):
                    continue
                todo.append((value, (*loc, key.value)))
                if key.tag == "tag:yaml.org,2002:merge":
                    continue
                line = key.start_mark.line + 1
                before = lines.get((key.tag, key.value))
                if before is not None:
                    yield (*loc, key.value), before, line
                lines[key.tag, key.value] = line


def load_document(path: Path, root: type[BaseModel], text: str) -> Document:
    try:
        loader = _Loader(text)  # raises for control characters already
        document = Document(path, None, loader.get_single_node())
        document.build(loader)
        return document
    except yaml.YAMLError as exc:
        raise _yaml_error(path, text, exc, _all_keys(root)) from None
    except RecursionError:
        raise _too_deep(path) from None


def load_data(path: Path, text: str) -> Any:
    """Only the data, with a one-line error: for the failure hook, which must be quick."""
    try:
        return _Loader(text).get_single_data()
    except yaml.YAMLError as exc:
        raise ConfigError(_yaml_error(path, text, exc, set()).short) from None
    except RecursionError:
        raise _too_deep(path) from None


def _too_deep(path: Path) -> ConfigError:
    text = "too many levels inside each other. Check that this is the file."
    return ConfigError(f"{path}: {text}", public=[text])


# -- YAML mistakes --------------------------------------------------------------------------


def _yaml_error(path: Path, text: str, exc: yaml.YAMLError, keys: set[str]) -> ConfigError:
    lines = _BREAKS.split(text)
    index, column = 0, 0
    what = (
        "YAML cannot read this line. Check the indent, the colons and the quotes here and on "
        "the line above."
    )
    if isinstance(exc, yaml.reader.ReaderError):
        index = len(_BREAKS.findall(text[: exc.position]))
        what = "this line has a hidden control character. Delete the line and type it again."
    elif isinstance(exc, yaml.MarkedYAMLError):
        mark, what = _explain(exc, lines, what)
        if mark is not None:
            index, column = mark
    index = min(index, len(lines) - 1)
    for n in (index, index - 1):  # YAML often notices it one line later
        if n >= 0 and (odd := _ODD_SPACE.search(lines[n])):
            index, column, what = n, odd.start(2), f"this line{_ODD_SPACE_TEXT}"
            break
    short = f"{path}, line {index + 1}: {what}"
    # An error at the very end of the file is on an empty line: show what is above it too.
    first = max(index - 1, 0)
    width = len(str(index + 1))
    shown = [f"  {i + 1:>{width}} | {_mask(lines[i], keys)}" for i in range(first, index + 1)]
    shown.append(f"  {'':>{width}} | {' ' * min(column, len(_mask(lines[index], keys)))}^")
    public = [public_place(index + 1, "", what)]
    return ConfigError("\n".join([short, "", *shown]), short, public)


def _mask(line: str, keys: set[str]) -> str:
    """The indent, the `- ` and the key of a line; `...` for everything behind it."""
    match = re.match(r"([ \t]*(?:-(?:[ \t]+|$))*)(.*)", line)
    assert match is not None  # every part may be empty
    start, rest = match[1].replace("\t", " "), match[2]
    key = re.match(r"([A-Za-z0-9_-]+):(\s|$)?", rest)
    # Without a space behind the colon only a known key: `name:password` is not a key.
    if key and (key[1] in keys or (key[2] is not None and _shown(key[1], keys) != HIDDEN)):
        return f"{start}{key[1]}:" + (" ..." if rest[len(key[1]) + 1 :].strip() else "")
    return start + ("..." if rest else "")


def _explain(
    exc: yaml.MarkedYAMLError, lines: Sequence[str], general: str
) -> tuple[tuple[int, int] | None, str]:
    """Where (line index, column) and what, from the words PyYAML uses. They are only
    looked at, never printed: they quote the file."""
    context, problem = exc.context or "", exc.problem or ""
    at = exc.problem_mark or exc.context_mark
    where = None if at is None else (at.line, at.column)
    start = where
    if exc.context_mark is not None:
        start = (exc.context_mark.line, exc.context_mark.column)
    index = min(where[0], len(lines) - 1) if where else 0
    line = lines[index]
    quotes = "Put the whole value in quotes."
    no_space = 'a space is missing behind the "-" on this line. Write it as "- name: ...".'

    if "quoted scalar" in context:
        if "escape" in problem:
            return where, (
                "a \\ inside double quotes starts a special code. Put the value in single "
                "quotes instead."
            )
        return start, (
            "the quote opened on this line is never closed. Add the same quote at the end of "
            "the value."
        )
    if "cannot start any token" in problem:
        if "'\\t'" in problem:
            if "\t" in line[: len(line) - len(line.lstrip())]:
                return where, (
                    "this line starts with a tab. YAML only allows spaces. Put spaces there."
                )
            return where, "this line has a tab. YAML only allows spaces. Put spaces there."
        return where, f"a value cannot start with @, % or a backtick. {quotes}"
    if "duplicate anchor" in context:
        return where, "two places use one &name. Give each its own, or put the value in quotes."
    if "alias" in context or "anchor" in context or "undefined alias" in problem:
        return where, f"* and & at the start of a value have a special meaning in YAML. {quotes}"
    if "tag" in context or "constructor for the tag" in problem:
        return where, f"! at the start of a value has a special meaning in YAML. {quotes}"
    if "block scalar" in context:
        return where, f"| and > at the start of a value have a special meaning in YAML. {quotes}"
    if "single document" in context:
        return where, 'a line with "---" starts a second document. Remove that line.'
    if "flow sequence" in context or "flow mapping" in context:
        return start, (
            "the [ or { opened on this line is not closed properly. Add the missing ], } or "
            "comma, or put the value in quotes."
        )
    if "unhashable key" in problem:
        return where, f"a value that starts with {{ or [ is read as a list or section. {quotes}"
    if "for merging" in problem:
        return where, '"<<:" needs the *name of a section. Write one, or remove the line.'
    if problem == "bad value":
        return where, f"YAML cannot read this value (a date that does not exist?). {quotes}"
    if "could not find expected ':'" in problem:
        if start and _glued_dash(lines, start[0]):
            return start, no_space
        return start, (
            'a colon is missing on this line. Write it as "key: value", with a space after '
            "the colon."
        )
    if "mapping values are not allowed" in problem and where:
        if re.search(r":[ \t]", line[: where[1]]):
            return where, f'the value holds ": ", which YAML reads as a new key. {quotes}'
        above = next(
            (
                i
                for i in range(index - 1, -1, -1)
                if lines[i].strip() and not lines[i].lstrip().startswith("#")
            ),
            None,
        )
        indent = 0 if above is None else len(lines[above]) - len(lines[above].lstrip())
        if above is not None and _glued_dash(lines, above):
            return (above, indent), no_space
        if above is not None and not re.search(r":(\s|$)", lines[above].split(" #")[0]):
            return (above, indent), (
                'a colon, or the space after it, is missing on this line. Write "key: value".'
            )
        return where, (
            "the indent of this line is wrong: it is further in than the line above, which "
            "already has a value. Start it in the same column as the keys it belongs to."
        )
    if "expected <block end>" in problem:
        if "'<scalar>'" in problem:
            return where, (
                "there is text where the line should end. Put the whole value in quotes, or "
                "look for a quote that is missing above."
            )
        if "']'" in problem or "'}'" in problem:
            return where, "this closing bracket was never opened. Remove it."
        if _glued_dash(lines, index):
            return where, no_space
        return where, (
            "the indent of this line is wrong. Move it: keys of one section start in the same "
            'column, and so do the "- " of one list.'
        )
    if "expected '<document start>'" in problem and where:
        first = next(
            (n for n, t in enumerate(lines) if t.strip() and not t.lstrip().startswith("#")), index
        )
        if len(lines[first]) - len(lines[first].lstrip()) > where[1]:
            return where, (
                f"this line starts further left than line {first + 1}. Start all main sections "
                "in the same column, at the very left."
            )
    return where, general


def _glued_dash(lines: Sequence[str], index: int) -> bool:
    """`-name: a`: YAML reads it as a key that is called `-name`."""
    return index < len(lines) and re.match(r" *-[A-Za-z\"'{\[]", lines[index]) is not None


# -- the values -----------------------------------------------------------------------------


def _prefix(document: Document | None, line: int | None, path: str) -> str:
    where = []
    if document is not None:
        where.append(str(document.path))
        if line is not None:
            where.append(f"line {line}")
    if path:
        where.append(path)
    return f"{', '.join(where)}: " if where else ""


def _limited(found: list[tuple[int, str]]) -> list[str]:
    texts = [text for _, text in sorted(found, key=lambda item: item[0])]
    if len(texts) > MAX_SHOWN:
        texts[MAX_SHOWN:] = [f"and {len(texts) - MAX_SHOWN} more: correct these first."]
    return texts


def warnings(
    root: type[BaseModel], data: Any, document: Document | None, reserved: set[str]
) -> list[str]:
    """Unknown keys and keys that are written twice, sorted by line."""
    unknown = _walk(root, data, (), reserved)
    twice = document.twice if document else []
    if not unknown and not twice:
        return []
    keys = _all_keys(root)
    found: list[tuple[int, str]] = []
    for n, (loc, model) in enumerate(unknown):
        line = document.line(loc) if document else None
        text = ""
        if n >= MAX_SHOWN:
            pass  # only counted
        elif document and document.only_a_word(loc):
            text = (
                f"{_prefix(document, line, _dotted(loc[:-1], keys))}there is a word without a "
                "value, ignored. A comma between { and } ends a value: put a value that holds "
                "a comma in quotes."
            )
        else:
            text = (
                f"{_prefix(document, line, _dotted(loc, keys))}unknown key, ignored. "
                f"{_hint(root, model, loc)}"
            )
        found.append((line or 0, text))
    for loc, first, line in twice:
        found.append(
            (
                line,
                f"{_prefix(document, line, _dotted(loc, keys))}written twice (first on line "
                f"{first}). Only the one on line {line} counts. Put both into one.",
            )
        )
    return _limited(found)


def _hint(root: type[BaseModel], model: type[BaseModel], loc: Loc) -> str:
    key = str(loc[-1])
    if _ODD_SPACE.search(key):
        return f"This line{_ODD_SPACE_TEXT}"
    if len(key) <= MAX_HINTED_KEY:
        close = difflib.get_close_matches(key, known_keys(model), n=1)
        if close:
            return f'Did you mean "{close[0]}"?'
        places = [path for path, section in _sections(root) if key in known_keys(section)]
        if 0 < len(places) <= 3:
            names = [f'"{path}.{key}"' if path else f'"{key}" at the top level' for path in places]
            return f"Did you mean {' or '.join(names)}?"
    return f"Remove it, or compare it with {_DOCS}."


def public_warnings(root: type[BaseModel], document: Document, reserved: set[str]) -> list[str]:
    """What `warnings` says, without a word of the file."""
    found: list[tuple[int, str]] = []
    for loc, _ in _walk(root, document.data, (), reserved):
        line = document.line(loc)
        text = public_place(line, public_path(root, loc), "unknown key, ignored.")
        found.append((line or 0, text))
    for loc, first, line in document.twice:
        text = f"written twice (first on line {first}). Only the one on this line counts."
        found.append((line, public_place(line, public_path(root, loc), text)))
    return _limited(found)


def validation_error(
    root: type[BaseModel], data: Any, exc: ValidationError, document: Document | None
) -> ConfigError:
    keys = _all_keys(root)
    sections = _section_lists(root)
    grouped: dict[Loc, list[tuple[str, Any, Any]]] = {}
    for error in exc.errors(include_input=False, include_url=False):
        loc, value, entry = _in_file(data, error["loc"], error["type"])
        grouped.setdefault(loc, []).append(
            (_reason(error, loc, value, entry, sections, _field_limits(root, loc)), error, value)
        )
    found: list[tuple[int, str]] = []
    public: list[tuple[int, str]] = []
    for loc, errors in grouped.items():
        texts = list(dict.fromkeys(text for text, _, _ in errors))
        kinds = {error["type"] for _, error, _ in errors}
        if len(texts) > 1 and kinds & {"bool_type", "bool_parsing"}:
            texts = ["write true, false or auto."]
        line = document.line(loc) if document else None
        found.append((line or 0, _prefix(document, line, _dotted(loc, keys)) + " Or: ".join(texts)))
        # Our own checks and pydantic's general texts can quote what the file says.
        safe = [
            "this value is not allowed."
            if error["type"] == "value_error" or text.startswith(str(error["msg"]))
            else text
            for text, error, _ in errors
        ]
        said = " Or: ".join(dict.fromkeys(safe))
        public.append((line or 0, public_place(line, public_path(root, loc), said)))
    listed = _limited(found)
    shown = _limited(public)
    if document is None:
        return ConfigError("invalid config:\n  " + "\n  ".join(listed), public=shown)
    return ConfigError("\n".join(listed), public=shown)


def _in_file(data: Any, loc: Loc, kind: str) -> tuple[Loc, Any, Any]:
    """`loc` without the parts pydantic adds for unions and dict keys, the value there, and
    the mapping around it."""
    found: list[Any] = []
    value, entry = data, data
    for i, part in enumerate(loc):
        if isinstance(value, dict) and part in value:
            found.append(part)
            entry, value = value, value[part]
        elif isinstance(value, list) and isinstance(part, int) and 0 <= part < len(value):
            found.append(part)
            value = value[part]
        elif kind == "missing" and i == len(loc) - 1:
            found.append(part)
            entry, value = value, None
    return tuple(found), value, entry


_NOT_A_NUMBER = ("int_type", "int_parsing", "float_type", "float_parsing", "finite_number")


def _span(seconds: float) -> str:
    """A limit in the largest unit that holds it exactly: "1 minute", not "60"."""
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and not seconds % size:
            count = int(seconds // size)
            return f"{count} {unit}{'s' if count > 1 else ''}"
    return f"{seconds:g} second{'' if seconds == 1 else 's'}"


def _field_limits(root: type[BaseModel], loc: Loc) -> tuple[float | None, float | None]:
    """The lowest and highest number the field at `loc` allows, as far as it has such limits."""
    kind: Any = root
    metadata: list[Any] = []
    for part in loc:
        kinds = plain_types(kind)
        if isinstance(part, int):
            kind = next((get_args(k)[0] for k in kinds if get_origin(k) is list), None)
            continue
        model = next((k for k in kinds if is_model(k)), None)
        if model is None or part not in model.model_fields:
            return None, None
        kind, metadata = model.model_fields[part].annotation, model.model_fields[part].metadata
    low = next((m.ge for m in metadata if hasattr(m, "ge")), None)
    high = next((m.le for m in metadata if hasattr(m, "le")), None)
    return low, high


def _plain(number: float) -> str:
    """A limit as people write it: 200, not 200.0."""
    return str(int(number) if number == int(number) else number)


def _allowed(key: str, low: float | None, high: float | None, above_zero: bool) -> str:
    """The whole range, behind the sentence about the one limit that was passed."""
    if high is None:
        return ""
    if key.endswith("_s"):
        if above_zero:
            return f" Allowed: more than 0, at most {_span(high)}."
        if low is None:
            return ""
        return f" Allowed: {_span(low) if low else '0'} to {_span(high)}."
    if above_zero:
        return f" Allowed: more than 0, at most {_plain(high)}."
    if low is None:
        return ""
    unit = " days" if key.endswith("_days") else ""
    return f" Allowed: {_plain(low)} to {_plain(high)}{unit}."


def _out_of_range(
    kind: str, key: str, limits: Any, bounds: tuple[float | None, float | None]
) -> str:
    low, high = bounds
    allowed = _allowed(key, low, high, above_zero=low is None)
    if key.endswith("_s"):
        if kind == "less_than_equal":
            text = f"write at most {_span(limits['le'])}."
        elif kind == "greater_than":
            text = "write a time longer than 0, for example 10s."
        else:
            text = f"write at least {_span(limits['ge'])}." if limits["ge"] else "write 0 or more."
    elif kind == "less_than_equal":
        text = f"the largest number allowed is {_plain(limits['le'])}. Write a smaller one."
    elif kind == "greater_than":
        text = f"the number must be larger than {_plain(limits['gt'])}. Write a larger one."
    else:
        text = f"the smallest number allowed is {_plain(limits['ge'])}. Write a larger one."
    if key == "expire_after_s":
        allowed += " Or write null: then the report never closes on its own."
    return text + allowed


def _reason(
    error: Any,
    loc: Loc,
    value: Any,
    entry: Any,
    sections: set[str],
    bounds: tuple[float | None, float | None],
) -> str:
    """What is wrong and what to do, never with the value itself."""
    kind, message, limits = error["type"], error["msg"], error.get("ctx") or {}
    key = loc[-1] if loc and isinstance(loc[-1], str) else ""
    if kind == "value_error":  # our own checks in config.py
        return str(message).removeprefix("Value error, ")
    if kind == "missing":
        return f'this is missing. Add a line "{key}: ..." to this entry.'
    if value is None:
        return "nothing is written here. Add the value, or remove the line."
    if kind in ("url_parsing", "url_scheme") and isinstance(value, str) and "://" in value:
        if kind == "url_scheme":
            if isinstance(entry, dict) and entry.get("type") == "apprise":
                return "Apprise takes a list of addresses. Write `urls: [ ... ]`, not `url`."
            these = "https:// or http://"
            if "ping" in limits.get("expected_schemes", ""):
                these = "https://, http://, tcp:// or ping://"
            return f"an address here starts with {these}. Change its beginning."
        return "this address cannot be read. Check the host name and the port in it."
    if kind in ("url_parsing", "url_scheme", "url_type"):
        example = "https://nas.lan"
        if isinstance(entry, dict) and entry.get("type") == "ntfy":
            example = "https://ntfy.sh/your-topic"
        return (
            "this is not a full address. Write it with https:// (or http://) in front, for "
            f"example {example}"
        )
    if kind == "list_type":
        # One value or one section is already read as a list (short_forms.py).
        if key in sections and isinstance(value, dict):
            return (
                'this must be a list. Start each entry with "- ". A name goes inside the '
                'entry, as "name: ...".'
            )
        text = "" if key in sections or not isinstance(value, str) else value.strip()
        if text and text[0] != "-" and not isinstance(value, SeveralLines) and "\n" not in value:
            return (
                "this looks like several values. Write them as a list, in [ ] with a comma "
                "between: [one, two]."
            )
        return (
            'this must be a list. Put each entry on its own line, starting with "- " (a dash '
            "and a space)."
        )
    if kind in ("model_type", "model_attributes_type", "dict_type"):
        if isinstance(value, str) and _ODD_SPACE.search(value):
            return f"this section{_ODD_SPACE_TEXT}"
        return (
            'this must hold "key: value" lines. Write them below it, further in, with a space '
            "after each colon."
        )
    if kind in _NOT_A_NUMBER:
        if key.endswith("_percent"):
            return "write a number above 0 and at most 100, for example 90"
        if key.endswith("_s"):
            return "write seconds, or for example 5m, 2h or 1d."
        if key.endswith("_days"):
            forever = ", or forever" if loc[0] == "retention" else ""
            return f"write a number of days, for example 14 or 14d{forever}."
        return "this must be a number. Write only the number, without %, units or letters."
    if kind == "int_from_float":
        if key.endswith("_s"):
            return (
                "write whole seconds, or for example 5m or 2h. Parts of a second do not work here."
            )
        return "this must be a whole number. Remove the part after the point."
    if kind in ("literal_error", "enum"):
        return _choices(key, str(limits.get("expected", "")), value)
    if kind in ("bool_type", "bool_parsing"):
        return "write true or false."
    if key == "chat_id" and kind in ("string_type", "string_pattern_mismatch"):
        return "write the number of the chat, such as -1001234567890, or @channelname."
    if kind == "string_type" and isinstance(value, list | dict):
        return "this must be one value, not a list or a section. Write it behind the colon."
    if kind == "string_type":
        if key == "at":  # YAML reads 8:00 as the number 480
            return 'write the time in quotes, for example "08:00".'
        return "this must be text. Put the value in quotes."
    if kind == "path_type":
        return "this must be the path of a file or folder. Write it in quotes."
    if kind in ("greater_than_equal", "greater_than", "less_than_equal"):
        if loc[0] == "retention":
            return (
                f"write a number of days from {bounds[0]} to {bounds[1]}, or use `forever` to "
                "keep everything."
            )
        return _out_of_range(kind, key, limits, bounds)
    if kind == "string_too_short":
        more = " `monaitoring gen-token` makes a token." if key == "token" else ""
        return f"write at least {limits['min_length']} characters.{more}"
    if kind == "string_too_long":
        return f"write at most {limits['max_length']} characters."
    if kind == "too_long":
        return f"at most {limits['max_length']} entries are allowed. Remove some."
    if kind == "too_short":
        return f"at least {limits['min_length']} entry is needed. Add one, or remove the line."
    if kind == "string_pattern_mismatch":
        forms = {
            "at": 'write a time as "08:00", in quotes.',
            "room_id": 'write the room id, in quotes: it begins with "!", not with "#".',
            "path": "write a path that starts with /.",
            "from_address": "write one e-mail address, such as monaitoring@myhost.lan",
            "api_key_env": "write the name of an environment variable, not the key itself.",
            "name": "use only letters, digits, '.', '_' and '-' (no spaces).",
        }
        if key in forms:
            return forms[key]
        if "to" in loc[-2:]:  # one address may be written without a list
            return "write one e-mail address per entry, such as you@myhost.lan"
    return f"{message}. See {_DOCS} for what belongs here."


def _choices(key: str, expected: str, value: Any) -> str:
    choices = re.findall(r"'([^']*)'", expected)
    if key == "type" and len(choices) > 5:  # a notifier: do not list all of them
        close = (
            difflib.get_close_matches(value.lower(), choices, n=1)
            if isinstance(value, str) and len(value) <= MAX_HINTED_KEY
            else []
        )
        hint = f'Did you mean "{close[0]}"? ' if close else "Check the spelling. "
        return (
            f"this kind of notifier does not exist. {hint}The list is in the docs, section "
            '"Notifiers".'
        )
    listed = ", ".join(choices) if choices else expected
    text = f"write one of: {listed}."
    if isinstance(value, bool) and choices:
        text += " Without quotes, YAML reads yes, no, on and off as true or false."
    return text
