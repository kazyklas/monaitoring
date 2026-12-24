"""Who a `notify` entry is: its name, and how to recognise it after the config changed.

Waiting and old messages are stored under the name of their notifier. Names can move (an
unnamed `ntfy-2` becomes `ntfy` when the first entry goes away), so each start compares the
entries of the last run with those of the config and renames the stored rows to match.
`Store.sync_notifiers` writes the result; nothing here touches the database.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import get_args

from .config import NotifierConfig, NotifierType

log = logging.getLogger(__name__)

KEY_FILE = "notifier-key"
# Entries that differ only in these are still the same place to send to.
_NOT_THE_TARGET = {"name", "min_severity", "timeout_s", "base_url"}
# How older versions named a notifier: its type and position, `ntfy:0`.
_OLD_NAME = re.compile(rf"^({'|'.join(get_args(NotifierType))}):(\d+)$")

REMOVED = "this notifier was removed from the config"
UNCLEAR = (
    "it is not clear which entry of the changed config took over; "
    "give each entry a name to avoid this"
)


@dataclass(frozen=True)
class Known:
    """One entry, as it is remembered for the next start."""

    name: str
    chosen: bool  # the user wrote the name, it was not made up
    type: str
    fingerprint: str  # "" when there was no key: it then matches nothing
    position: int


@dataclass(frozen=True)
class Changes:
    """What to do with the rows stored under the names of the last run."""

    renamed: dict[str, str]  # old name -> new name, only those that differ
    gone: dict[str, str]  # old name -> why its waiting messages are cancelled
    # Names of the config that send to a place the last run did not send to: added,
    # replaced, or with a changed address or key.
    new: tuple[str, ...] = ()

    def new_name(self, old: str) -> str:
        return removed_name(old) if old in self.gone else self.renamed.get(old, old)


def removed_name(name: str) -> str:
    """A name no entry can get (names have no space), for the history of a removed one."""
    return f"{name} (removed)"


def notifier_names(configs: Sequence[NotifierConfig]) -> list[str]:
    """The name of each entry: the chosen one, else `ntfy`, `ntfy-2`, ... never a name that
    the user chose for another entry."""
    taken = {c.name for c in configs if c.name is not None}
    names = []
    for c in configs:
        name = c.name
        if name is None:
            name, n = c.type, 1
            while name in taken:
                n += 1
                name = f"{c.type}-{n}"
            taken.add(name)
        names.append(name)
    return names


def fingerprint(config: NotifierConfig, hash_key: str) -> str:
    """An HMAC over the entry as written in the config. Files count by their path, so nothing
    is read. Keyed, because a topic or webhook URL must not be guessable from the database.
    Defaults are left out, so that a new option in a later version changes nothing."""
    entry = config.model_dump(mode="json", exclude_defaults=True, exclude=_NOT_THE_TARGET)
    text = json.dumps(entry, sort_keys=True)
    return hmac.new(hash_key.encode(), text.encode(), hashlib.sha256).hexdigest()


def known_notifiers(configs: Sequence[NotifierConfig], state_dir: Path) -> list[Known]:
    """The entries of this config. Never fails: without the key file, matching has to go by
    name, type and order."""
    from .auth import load_or_create_token, why_not  # lazy: the store imports this module

    hash_key = ""
    if configs:
        try:
            hash_key = load_or_create_token(state_dir / KEY_FILE)
        except (OSError, UnicodeError) as exc:
            log.warning(
                "cannot use %s: %s. Changed notifiers are matched by name and order only, until "
                "monaitoring may read and write this file, or you move it away, and restart it.",
                state_dir / KEY_FILE,
                why_not(exc),
            )
    return [
        Known(name, c.name is not None, c.type, fingerprint(c, hash_key) if hash_key else "", i)
        for i, (c, name) in enumerate(zip(configs, notifier_names(configs), strict=True))
    ]


def match(old: Sequence[Known], new: Sequence[Known]) -> Changes:
    """Pair the entries of the last run with those of the config, one to one. When in doubt an
    old entry counts as gone: a message to the wrong place is worse than a cancelled one."""
    old = sorted(old, key=lambda k: k.position)
    pairs: dict[str, str] = {}
    free = list(new)

    def pair(same: Callable[[Known, Known], bool]) -> None:
        for before in old:
            if before.name in pairs:
                continue
            for after in free:
                if same(before, after):
                    pairs[before.name] = after.name
                    free.remove(after)
                    break

    # The same target, also at another place or under another name. Twice the same target:
    # the same name first, then in order.
    pair(lambda a, b: bool(a.fingerprint) and a.fingerprint == b.fingerprint and a.name == b.name)
    pair(lambda a, b: bool(a.fingerprint) and a.fingerprint == b.fingerprint)
    # The same name from the user: the address was corrected.
    pair(lambda a, b: a.chosen and b.chosen and a.name == b.name and a.type == b.type)

    # A name from the user says which channel it is: not found by target or name, it is gone.
    gone = {k.name: REMOVED for k in old if k.chosen and k.name not in pairs}

    # The rest without a name of their own, of one type, when as many are left on both sides:
    # in their order. The new entry may have got a name with its new address.
    for kind in dict.fromkeys(k.type for k in old):
        left = [k for k in old if k.type == kind and not k.chosen and k.name not in pairs]
        right = [k for k in free if k.type == kind]
        if len(left) == len(right):
            pairs.update({a.name: b.name for a, b in zip(left, right, strict=True)})
        else:
            gone.update({k.name: UNCLEAR if right else REMOVED for k in left})
    # A pair is the same place unless both fingerprints are known and differ: without the
    # key file nobody can say that an address changed.
    before = {k.name: k.fingerprint for k in old}
    partner = {after: before[was] for was, after in pairs.items()}
    places = tuple(
        k.name
        for k in new
        if k.name not in partner
        or (partner[k.name] and k.fingerprint and partner[k.name] != k.fingerprint)
    )
    return Changes({a: b for a, b in pairs.items() if a != b}, gone, places)


def match_old_names(names: Sequence[str], new: Sequence[Known]) -> Changes:
    """The rows of older versions are called `type:position`: the entry now at that position
    takes them over if it has the same type, else that notifier is gone."""
    renamed: dict[str, str] = {}
    gone: dict[str, str] = {}
    for name in names:
        found = _OLD_NAME.match(name)
        if found is None:
            continue
        kind, position = found[1], int(found[2])
        if position < len(new) and new[position].type == kind:
            renamed[name] = new[position].name
        else:
            gone[name] = UNCLEAR if any(k.type == kind for k in new) else REMOVED
    return Changes(renamed, gone)
