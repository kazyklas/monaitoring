"""The NixOS configuration repository this host is built from (`nixos:` in the config).

monaitoring keeps a shallow checkout in <state_dir>/nixos-repo, refreshed every
`refresh_s`. The model reads it through fixed tools (list, read, search) whose paths are
checked here, in code, to stay inside the checkout; every result is redacted like any
other tool result.

With `pr_enabled`, the models of the tiers in `pr_tiers` (both by default, fallbacks
included) may propose a fix, one per incident across all tiers: exact-text edits, applied in
a separate worktree, committed, and pushed to a new branch `monaitoring/<host>/incident-<id>`
(never with force, never to the default branch), then opened as a pull request (GitHub,
Gitea/Forgejo) or merge request (GitLab, see forges.py) for a person to review. Nothing is
ever applied to the host. The database remembers each push (table `pull_requests`), so that
`max_prs_per_day` and "one per incident" hold over a restart.

The token is read from `token_file` at use time and given to git through the environment
(an HTTP header scoped to the repository's host), never through the URL, the command line
or a config file, so it cannot end up in a log, `ps` output or an error message.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import re
import shutil
import socket
import sqlite3
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

import httpx

from .config import NixosConfig
from .files import read_secret_file
from .forges import ForgeApi, ForgeError, PullRequest, forge_for
from .models import utcnow
from .store import Store, is_storage_error
from .tools import ToolError

log = logging.getLogger(__name__)

GIT_TIMEOUT_S = 120
MAX_FILE_BYTES = 1024 * 1024
MAX_LIST = 400
MAX_READ_LINES = 400
MAX_MATCHES = 100
CONTEXT_MATCHES = 40
CLOCK_AHEAD = timedelta(hours=1)
MAX_EDITS = 20
MAX_EDIT_BYTES = 200 * 1024
REDACTED_MARK = "«redacted:"
# Shown in the evidence, on Settings and by check-config when git cannot be found. Without
# it the only trace was a FileNotFoundError per refresh, seen first inside an incident.
NO_GIT = (
    "git is not on the service's PATH, so the repository cannot be checked out "
    "(install git; NixOS module: services.monaitoring.path = [ pkgs.git ])"
)
# Variables git may need from the service environment (CA bundle, proxy).
_PASS_ENV = (
    "PATH",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NIX_SSL_CERT_FILE",
    "GIT_SSL_CAINFO",
    "https_proxy",
    "HTTPS_PROXY",
    "no_proxy",
    "NO_PROXY",
)


class RepoError(ToolError):
    """A git or forge operation failed. The message never holds the token."""


def _host_label() -> str:
    name = re.sub(r"[^a-z0-9-]+", "-", socket.gethostname().split(".")[0].lower()).strip("-")
    return name[:40] or "host"


def git_available() -> bool:
    """Whether `git` can be found on PATH, which is where `_git` looks for it."""
    return shutil.which("git") is not None


class NixosRepo:
    def __init__(
        self,
        cfg: NixosConfig,
        state_dir: Path,
        http: httpx.AsyncClient,
        redact: Callable[[], Callable[[str], str]] | None = None,
        *,
        store: Store,
        host: str | None = None,
    ) -> None:
        assert cfg.repo is not None
        self.cfg = cfg
        self.repo: str = cfg.repo
        self.state_dir = state_dir
        self.dir = state_dir / "nixos-repo"
        self.http = http
        self.redact = redact
        self.store = store
        self.host = host or _host_label()
        self._lock = asyncio.Lock()
        self._fetched_mono: float | None = None
        self.commit: str | None = None
        self.base_branch: str | None = cfg.branch
        self.fetched_at: Any = None
        self.error: str | None = None
        self.forge: ForgeApi | None = forge_for(cfg) if cfg.effective_forge() else None
        # The user name sent with the token over HTTPS; any works on GitHub for a read-only
        # checkout of an unknown host.
        self.git_username = self.forge.git_username if self.forge else "x-access-token"
        if not git_available():
            # Said once at startup, loudly; every refresh then repeats it as a warning.
            self.error = NO_GIT
            log.error("nixos repository: %s", NO_GIT)

    # -- git ----------------------------------------------------------------------------

    def _token(self) -> str | None:
        if self.cfg.token_file is None:
            return None
        try:
            return read_secret_file(self.cfg.token_file) or None
        except (OSError, UnicodeError) as exc:
            raise RepoError(f"cannot read token_file ({type(exc).__name__})") from None

    def _scrub(self, text: str, token: str | None) -> str:
        if token:
            text = text.replace(token, "«token»")
            text = text.replace(self._basic(token), "«token»")
        return text

    def _basic(self, token: str) -> str:
        return base64.b64encode(f"{self.git_username}:{token}".encode()).decode()

    def _env(self, token: str | None, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = {k: os.environ[k] for k in _PASS_ENV if k in os.environ}
        env |= {
            "HOME": str(self.state_dir),
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        config = [
            ("safe.directory", "*"),  # a file:// remote may belong to another user
            ("credential.helper", ""),
            ("core.hooksPath", os.devnull),
        ]
        parts = urlsplit(self.repo)
        if token and parts.scheme == "https":
            # Scoped to the repository's host; the header value is never logged by git.
            origin = f"https://{parts.netloc}/"
            config.append(
                (f"http.{origin}.extraHeader", f"Authorization: Basic {self._basic(token)}")
            )
        env["GIT_CONFIG_COUNT"] = str(len(config))
        for i, (key, value) in enumerate(config):
            env[f"GIT_CONFIG_KEY_{i}"] = key
            env[f"GIT_CONFIG_VALUE_{i}"] = value
        return env | (extra or {})

    async def _git(
        self, *args: str, cwd: Path | None = None, extra_env: dict[str, str] | None = None
    ) -> str:
        token = self._token()
        try:
            proc = await asyncio.create_subprocess_exec(
                "git",
                *args,
                cwd=cwd or self.dir,
                env=self._env(token, extra_env),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            raise RepoError(NO_GIT) from None
        except OSError as exc:
            raise RepoError(f"cannot run git ({type(exc).__name__}); is git installed?") from None
        try:
            out, err = await asyncio.wait_for(proc.communicate(), GIT_TIMEOUT_S)
        except TimeoutError:
            proc.kill()
            await proc.wait()
            raise RepoError(f"git {args[0]} timed out") from None
        if proc.returncode != 0:
            lines = [ln for ln in err.decode(errors="replace").splitlines() if ln.strip()]
            detail = self._scrub(" / ".join(lines[-2:]), token)[:240]
            raise RepoError(f"git {args[0]} failed: {detail or f'exit {proc.returncode}'}")
        return out.decode(errors="replace")

    async def _default_branch(self) -> str:
        out = await self._git("ls-remote", "--symref", "origin", "HEAD")
        match = re.search(r"^ref: refs/heads/(\S+)\s+HEAD", out, re.M)
        if not match:
            raise RepoError("cannot tell the remote's default branch; set nixos.branch")
        return match.group(1)

    async def _fetch(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (self.dir / ".git").is_dir():
            await self._git("init", "--quiet")
        await self._git("config", "remote.origin.url", self.repo)
        branch = self.cfg.branch or await self._default_branch()
        await self._git(
            "fetch", "--quiet", "--depth=1", "--no-tags", "origin", f"refs/heads/{branch}"
        )
        await self._git("checkout", "--quiet", "--force", "--detach", "FETCH_HEAD")
        await self._git("clean", "-ffdxq")
        self.commit = (await self._git("rev-parse", "HEAD")).strip()
        self.base_branch = branch
        self.fetched_at = utcnow()
        self._fetched_mono = time.monotonic()
        self.error = None

    async def refresh(self, *, force: bool = False) -> bool:
        """Fetch the checkout unless it is fresh. Errors are kept in `error`, never raised."""
        async with self._lock:
            fresh = self._fetched_mono is not None and (
                time.monotonic() - self._fetched_mono < self.cfg.refresh_s
            )
            if fresh and not force:
                return True
            try:
                await self._fetch()
            except RepoError as exc:
                self.error = str(exc)
                log.warning("nixos repository: %s", exc)
                return False
            return True

    async def refresh_forever(self) -> None:
        while True:
            await self.refresh(force=True)
            await asyncio.sleep(self.cfg.refresh_s)

    # -- reading ------------------------------------------------------------------------

    def _ready(self) -> None:
        if self.commit is None:
            raise RepoError(
                f"the repository is not checked out yet ({self.error or 'first fetch pending'})"
            )

    @staticmethod
    def _resolve(root: Path, rel: str) -> Path:
        rel = str(rel).strip().strip("/")
        if "\x00" in rel or "\\" in rel:
            raise ToolError("not a valid path")
        parts = [p for p in PurePosixPath(rel).parts if p != "."]
        if any(p in ("..", ".git") for p in parts):
            raise ToolError("paths must stay inside the repository (and outside .git)")
        base = root.resolve()
        path = (base / Path(*parts)).resolve() if parts else base
        if not path.is_relative_to(base) or ".git" in path.relative_to(base).parts:
            raise ToolError("paths must stay inside the repository (and outside .git)")
        return path

    def _rel(self, path: Path) -> str:
        return path.relative_to(self.dir.resolve()).as_posix()

    def _files(self, start: Path) -> list[Path]:
        if start.is_file():
            return [start]
        out: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(start):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            out += [Path(dirpath) / f for f in sorted(filenames)]
        return out

    @staticmethod
    def _text(path: Path) -> str | None:
        """File content, or None for a big, binary or unreadable file (or a symlink out)."""
        try:
            if path.is_symlink() or path.stat().st_size > MAX_FILE_BYTES:
                return None
            data = path.read_bytes()
        except OSError:
            return None
        if b"\x00" in data[:8192]:
            return None
        return data.decode(errors="replace")

    def list_files(self, rel: str = "") -> str:
        self._ready()
        start = self._resolve(self.dir, rel)
        if not start.exists():
            raise ToolError(f"{rel or '/'} does not exist in the repository")
        files = self._files(start)
        lines = [self._rel(f) for f in files[:MAX_LIST]]
        if len(files) > MAX_LIST:
            lines.append(f"[{len(files) - MAX_LIST} more; list a subdirectory]")
        return "\n".join(lines) or "(no files)"

    def read_file(self, rel: str, start: int = 1, lines: int = 200) -> str:
        self._ready()
        path = self._resolve(self.dir, rel)
        if not path.is_file():
            raise ToolError(f"{rel} is not a file in the repository")
        text = self._text(path)
        if text is None:
            raise ToolError(f"{rel} is binary, a symlink, or larger than {MAX_FILE_BYTES} bytes")
        all_lines = text.splitlines()
        start = max(1, start)
        chunk = all_lines[start - 1 : start - 1 + min(lines, MAX_READ_LINES)]
        out = [f"{self._rel(path)} (lines {start}-{start + len(chunk) - 1} of {len(all_lines)})"]
        out += [f"{n:>5}  {line}" for n, line in enumerate(chunk, start)]
        return "\n".join(out)

    def search(self, needle: str, rel: str = "", limit: int = MAX_MATCHES) -> str:
        """Case-insensitive plain-text search (no regular expressions: no ReDoS)."""
        self._ready()
        lowered = needle.lower()
        matches: list[str] = []
        for path in self._files(self._resolve(self.dir, rel)):
            text = self._text(path)
            if text is None or lowered not in text.lower():
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if lowered in line.lower():
                    matches.append(f"{self._rel(path)}:{n}: {line.strip()[:200]}")
                    if len(matches) >= limit:
                        return "\n".join(matches) + f"\n[stopped at {limit} matches]"
        return "\n".join(matches)

    def summary(self) -> str:
        when = self.fetched_at.isoformat(timespec="seconds") if self.fetched_at else "never"
        commit = (self.commit or "none")[:12]
        lines = [
            f"repository: {self.repo} (branch {self.base_branch or '?'}, commit {commit}, "
            f"fetched {when})"
        ]
        if self.cfg.path:
            lines.append(f"this host's configuration: {self.cfg.path}")
        if self.error:
            lines.append(f"last refresh failed: {self.error}")
        return "\n".join(lines)

    def context(self, subjects: list[str]) -> str:
        """Evidence part: where the repository stands and the .nix lines that mention the
        affected services (so a model without tools still sees how they are configured)."""
        lines = [self.summary()]
        if self.commit is None:
            return lines[0]
        terms = sorted({t for s in subjects if len(t := _term(s)) >= 3})
        found: list[str] = []
        for term in terms:
            hits = self.search(term, limit=CONTEXT_MATCHES)
            found += [h for h in hits.splitlines() if h.split(":", 1)[0].endswith(".nix")]
        if found:
            unique = list(dict.fromkeys(found))[:CONTEXT_MATCHES]
            lines += [f".nix lines mentioning {', '.join(terms)}:", *unique]
        elif terms:
            lines.append(f"no .nix file mentions {', '.join(terms)}")
        return "\n".join(lines)

    # -- pull requests ------------------------------------------------------------------

    def prs_today(self) -> int:
        now = utcnow()
        # A row far in the future is of a clock that was wrong: it must not count for years.
        return self.store.pull_requests_between(now - timedelta(days=1), now + CLOCK_AHEAD)

    async def _too_many_open(self) -> None:
        """Ask the forge once; a question that fails leaves only the daily limit."""
        if self.forge is None:
            return
        token = ""
        try:
            token = self._token() or ""
            if not token:
                return  # said after the push, which fails for the same reason
            branches = await self.forge.open_branches(self.http, token)
        except (ForgeError, RepoError) as exc:
            log.warning(
                "nixos repository: cannot ask which requests are open (%s); only the daily "
                "limit counts",
                self._scrub(str(exc), token),
            )
            return
        waiting = sum(1 for b in branches if b.startswith(f"monaitoring/{self.host}/"))
        if waiting >= self.cfg.max_open_prs:
            raise ToolError(
                f"{waiting} requests of monaitoring are open and wait for a review; no new one"
            )

    def _check_edits(self, edits: Any) -> list[tuple[str, str, str]]:
        if not isinstance(edits, list) or not 0 < len(edits) <= MAX_EDITS:
            raise ToolError(f"edits must be a list of 1-{MAX_EDITS} objects")
        redact = self.redact() if self.redact else None
        out: list[tuple[str, str, str]] = []
        size = 0
        for edit in edits:
            if not isinstance(edit, dict):
                raise ToolError("each edit is an object with path, old and new")
            path, old, new = edit.get("path"), edit.get("old", ""), edit.get("new")
            if not isinstance(path, str) or not isinstance(old, str) or not isinstance(new, str):
                raise ToolError("each edit needs path and new (strings), and old (a string)")
            if REDACTED_MARK in old or REDACTED_MARK in new:
                raise ToolError("an edit contains «redacted:...» text; never write it back")
            if redact is not None and _has_known_secret(redact, new):
                raise ToolError("an edit contains a secret value; refused")
            size += len(old) + len(new)
            out.append((path, old, new))
        if size > MAX_EDIT_BYTES:
            raise ToolError(f"edits are larger than {MAX_EDIT_BYTES} bytes")
        return out

    @classmethod
    def _apply(cls, root: Path, edits: list[tuple[str, str, str]]) -> list[str]:
        changed: list[str] = []
        for rel, old, new in edits:
            path = cls._resolve(root, rel)
            if path == root.resolve():
                raise ToolError("an edit needs a file path")
            if path.is_symlink():
                raise ToolError(f"{rel} is a symlink; edit its target")
            if old == "":
                if path.exists():
                    raise ToolError(f"{rel} exists; give `old` (the exact text to replace)")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(new)
            else:
                text = cls._text(path) if path.is_file() else None
                if text is None:
                    raise ToolError(f"{rel} is not a text file in the repository")
                count = text.count(old)
                if count != 1:
                    where = "not found" if count == 0 else f"found {count} times"
                    raise ToolError(f"`old` text in {rel} {where}; it must match exactly once")
                path.write_text(text.replace(old, new, 1))
            changed.append(path.relative_to(root.resolve()).as_posix())
        return changed

    async def propose_fix(
        self,
        incident_id: int | None,
        title: Any,
        body: Any,
        edits: Any,
        *,
        tier: int | None = None,
    ) -> str:
        """Push the edits to a new branch and open a pull request; returns its URL."""
        if not self.cfg.pr_enabled:
            raise ToolError("pull requests are not enabled (nixos.pr_enabled)")
        if incident_id is None:
            raise ToolError("a fix can only be proposed for an incident")
        if not isinstance(title, str) or not 0 < len(title.strip()) <= 120 or "\n" in title:
            raise ToolError("title must be one line of 1-120 characters")
        if not isinstance(body, str) or len(body) > 20_000:
            raise ToolError("body must be text of at most 20000 characters")
        checked = self._check_edits(edits)
        redact = self.redact() if self.redact else (lambda s: s)
        title, body = redact(title.strip()), redact(body.strip())
        body += (
            f"\n\n---\nProposed by monaitoring on `{self.host}` for incident #{incident_id}. "
            "Nothing was applied to the host; review before merging."
        )
        branch = f"monaitoring/{self.host}/incident-{incident_id}"
        # One at a time up to the request itself: the next one then sees its row, and the
        # forge lists what this one opened.
        async with self._lock:
            if known := self.store.pull_request_of(incident_id):
                state, url, pushed = known
                if url:
                    return url
                if state == "failed":
                    raise ToolError(
                        f"a fix was already pushed for this incident (branch {pushed}), but "
                        "opening its request failed; not retrying"
                    )
            if self.prs_today() >= self.cfg.max_prs_per_day:
                raise ToolError(f"daily limit of {self.cfg.max_prs_per_day} pull requests reached")
            await self._too_many_open()
            try:
                await self._fetch()  # propose against the newest commit
            except RepoError as exc:
                self.error = str(exc)
                raise
            if branch == self.base_branch:  # cannot happen with the prefix; never risk it
                raise ToolError("refusing to push to the base branch")
            assert self.commit is not None
            if (await self._git("ls-remote", "--heads", "origin", f"refs/heads/{branch}")).strip():
                raise RepoError(f"branch {branch} already exists on the remote")
            work = self.state_dir / "nixos-pr"
            await self._remove_worktree(work)
            await self._git("worktree", "add", "--quiet", "--detach", str(work), self.commit)
            try:
                changed = await asyncio.to_thread(self._apply, work, checked)
                await self._git("add", "--", *changed, cwd=work)
                if not (await self._git("diff", "--cached", "--name-only", cwd=work)).strip():
                    raise ToolError("the edits change nothing")
                who = {
                    "GIT_AUTHOR_NAME": "monaitoring",
                    "GIT_AUTHOR_EMAIL": f"monaitoring@{self.host}",
                    "GIT_COMMITTER_NAME": "monaitoring",
                    "GIT_COMMITTER_EMAIL": f"monaitoring@{self.host}",
                }
                await self._git(
                    "commit", "--quiet", "--no-verify", "-m", title, "-m", body,
                    cwd=work, extra_env=who,
                )  # fmt: skip
                # Before the push: a stop between it and the request must count.
                row = self._remember(incident_id, branch, tier)
                try:
                    # No "+": never a force push. A branch that exists is left alone.
                    await self._git(
                        "push", "--quiet", "--no-verify", "origin", f"HEAD:refs/heads/{branch}",
                        cwd=work,
                    )  # fmt: skip
                except RepoError as exc:
                    self._finish(row, "not pushed")
                    # Not "[remote rejected]": then a rule of the repository refused it.
                    if "[rejected]" in str(exc) or "already exists" in str(exc):
                        raise RepoError(f"branch {branch} already exists on the remote") from None
                    raise
            finally:
                await self._remove_worktree(work)
            try:
                url = await self._open_pull_request(branch, title, body)
            except RepoError:
                self._finish(row, "failed")
                raise
            self._finish(row, "open", url)
        log.info("nixos repository: opened %s for incident #%d", url, incident_id)
        return url

    def _remember(self, incident_id: int, branch: str, tier: int | None) -> int:
        try:
            return self.store.add_pull_request(incident_id, branch, tier, utcnow())
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            raise RepoError("the database cannot be written, so nothing was pushed") from None

    def _finish(self, row: int, state: str, url: str = "") -> None:
        try:
            self.store.finish_pull_request(row, state, url)
        except sqlite3.DatabaseError as exc:
            if not is_storage_error(exc):
                raise
            log.warning("nixos repository: cannot save what became of a request (%s)", exc)

    async def _remove_worktree(self, work: Path) -> None:
        if work.exists():  # noqa: ASYNC240
            try:
                await self._git("worktree", "remove", "--force", str(work))
            except RepoError:
                await asyncio.to_thread(shutil.rmtree, work, True)
        try:
            await self._git("worktree", "prune")
        except RepoError:
            pass

    async def _open_pull_request(self, branch: str, title: str, body: str) -> str:
        if self.forge is None:
            raise RepoError(f"branch {branch} pushed, but the forge is unknown; set nixos.forge")
        token = self._token()
        if not token:
            raise RepoError(f"branch {branch} pushed, but there is no token to open a request")
        assert self.base_branch is not None
        try:
            return await self.forge.open(
                self.http, PullRequest(branch, self.base_branch, title, body), token
            )
        except ForgeError as exc:
            raise RepoError(f"branch {branch} pushed, but {self._scrub(str(exc), token)}") from None

    def pull_request_for(self, incident_id: int) -> str | None:
        """The pull request already opened for an incident."""
        known = self.store.pull_request_of(incident_id)
        return known[1] if known and known[1].startswith("https://") else None

    def status(self) -> dict[str, Any]:
        """For the Settings page: never the token or its path."""
        return {
            "repo": self.repo,
            "branch": self.base_branch,
            "path": self.cfg.path,
            "commit": self.commit,
            "fetched_at": self.fetched_at.isoformat() if self.fetched_at else None,
            "error": self.error,
            "pr_enabled": self.cfg.pr_enabled,
            "pr_tiers": self.cfg.pr_tiers,
            "forge": self.forge.kind if self.forge else None,
            "prs_today": self.prs_today(),
            "max_prs_per_day": self.cfg.max_prs_per_day,
            "requests": [
                {
                    "incident": r["incident_id"],
                    "branch": r["branch"],
                    "url": r["url"],
                    # What monaitoring did; whether it was merged is not known.
                    "state": "opened" if r["state"] == "open" else r["state"],
                    "at": r["ts"],
                }
                for r in self.store.recent_pull_requests()
            ],
        }


def _term(subject: str) -> str:
    """nginx.service -> nginx; getty@tty1.service -> getty; app:finance: -> finance."""
    s = subject.removeprefix("app:").strip(":")
    s = re.sub(r" \(user \d+\)$", "", s)  # a unit of a user
    s = re.sub(r"\.(service|socket|timer|mount|target|path)$", "", s)
    return s.split("@", 1)[0].strip()


def _has_known_secret(redact: Callable[[str], str], text: str) -> bool:
    """A value from a secret file (or a token-shaped string) in proposed content. Generic
    patterns (`passwordFile = ...`, an e-mail address) are fine in a NixOS config; actual values
    are not."""
    marks = re.findall(r"«redacted:([^»]+)»", redact(text))
    return any(m not in {"secret", "authorization", "email", "cookie"} for m in marks)
