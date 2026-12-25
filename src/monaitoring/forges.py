"""Where a proposed NixOS fix becomes a pull request: GitHub, GitLab, Gitea/Forgejo.

Each forge is a small strategy: the git username that goes with the token for an HTTPS push,
and how to open a pull (merge) request through its API. The token never goes into a URL or
an error message; callers scrub it from anything they show.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .config import Forge, NixosConfig
from .fetch import fetch

OPEN_LIMIT_S = 30.0  # for the whole API call
LIST_LIMIT_S = 15.0
LIST_BYTES = 10 * 1024 * 1024  # 100 pull requests of GitHub are a few MiB


class ForgeError(Exception):
    """Opening the pull request failed. The message holds no token."""


@dataclass(frozen=True)
class PullRequest:
    branch: str  # the new branch with the fix
    base: str  # the branch it should be merged into
    title: str
    body: str


@dataclass(frozen=True)
class ForgeApi:
    kind: Forge
    api: str  # API root, no trailing slash
    segments: tuple[str, ...]  # owner/repo, or GitLab group/.../project

    # The username sent with the token for git over HTTPS. GitHub takes any user with a
    # token ("x-access-token" is its convention), GitLab wants "oauth2" for OAuth tokens and
    # accepts it for personal/project access tokens too, and Gitea/Forgejo ignore the user
    # name when the password is an access token.
    @property
    def git_username(self) -> str:
        return {"github": "x-access-token", "gitlab": "oauth2", "gitea": "monaitoring"}[self.kind]

    @property
    def noun(self) -> str:
        return "merge request" if self.kind == "gitlab" else "pull request"

    def request(self, pr: PullRequest, token: str) -> tuple[str, dict[str, str], dict[str, Any]]:
        """(URL, headers, JSON body) of the API call that opens the request."""
        if self.kind == "gitlab":
            project = quote("/".join(self.segments), safe="")
            return (
                f"{self.api}/projects/{project}/merge_requests",
                {"PRIVATE-TOKEN": token},
                {
                    "source_branch": pr.branch,
                    "target_branch": pr.base,
                    "title": pr.title,
                    "description": pr.body,
                    "remove_source_branch": True,
                },
            )
        owner, repo = (quote(s, safe="") for s in self.segments)
        body = {"head": pr.branch, "base": pr.base, "title": pr.title, "body": pr.body}
        if self.kind == "gitea":
            return (
                f"{self.api}/repos/{owner}/{repo}/pulls",
                {"Authorization": f"token {token}", "Accept": "application/json"},
                body,
            )
        return (
            f"{self.api}/repos/{owner}/{repo}/pulls",
            {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            body,
        )

    def link(self, data: Any) -> str | None:
        if not isinstance(data, dict):
            return None
        url = data.get("web_url" if self.kind == "gitlab" else "html_url")
        return url if isinstance(url, str) and url.startswith("https://") else None

    async def open_branches(self, http: httpx.AsyncClient, token: str) -> list[str]:
        """The branches of the requests that are open: the first page of the list. Only of
        this repository: anybody can open a request from a fork of a public one, with any name
        for the branch."""
        url, headers, _ = self.request(PullRequest("", "", "", ""), token)  # the same address
        if self.kind == "gitlab":
            params = {"state": "opened", "per_page": "100"}
        else:  # Gitea gives 50 at most
            params = {"state": "open", "per_page": "100", "limit": "50"}
        try:
            resp = await fetch(
                http,
                "GET",
                url,
                params=params,
                headers=headers,
                deadline_s=LIST_LIMIT_S,
                max_bytes=LIST_BYTES,
            )
            if resp.status_code != 200:
                raise ForgeError(f"HTTP {resp.status_code}")
            data = await asyncio.to_thread(resp.json)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, RecursionError) as exc:
            raise ForgeError(type(exc).__name__) from None
        try:
            if self.kind == "gitlab":
                branches = [
                    item["source_branch"]
                    for item in data
                    if item["source_project_id"] == item["target_project_id"]
                ]
            else:  # `repo` is null when the fork was deleted
                branches = [
                    item["head"]["ref"]
                    for item in data
                    if (item["head"]["repo"] or {}).get("id") == item["base"]["repo"]["id"]
                ]
        except (TypeError, KeyError, AttributeError):
            raise ForgeError("an answer that is not a list of requests") from None
        return [b for b in branches if isinstance(b, str)]

    async def open(self, http: httpx.AsyncClient, pr: PullRequest, token: str) -> str:
        """Open the request; returns its web URL."""
        url, headers, body = self.request(pr, token)
        try:
            # httpx's own timeout restarts with every byte of the reply.
            async with asyncio.timeout(OPEN_LIMIT_S):
                resp = await http.post(
                    url,
                    json=body,
                    headers=headers,
                    timeout=OPEN_LIMIT_S,
                    follow_redirects=False,
                )
        except (httpx.HTTPError, TimeoutError) as exc:
            raise ForgeError(f"opening the {self.noun} failed ({type(exc).__name__})") from None
        try:
            data = resp.json()
        except ValueError:
            data = None
        if resp.status_code not in (200, 201):
            raise ForgeError(
                f"opening the {self.noun} failed: HTTP {resp.status_code} {_message(data)}".rstrip()
            )
        link = self.link(data)
        if link is None:
            raise ForgeError(f"the {self.noun} was opened, but the reply has no link")
        return link


def _message(data: Any) -> str:
    """The forge's own error text: GitHub/Gitea `message`, GitLab `message` or `error`
    (a string, a list, or a dict of field errors)."""
    if not isinstance(data, dict):
        return ""
    msg = data.get("message") or data.get("error") or ""
    if isinstance(msg, dict):
        msg = "; ".join(f"{k}: {v}" for k, v in msg.items())
    elif isinstance(msg, list):
        msg = "; ".join(str(m) for m in msg)
    return str(msg)[:160]


def forge_for(cfg: NixosConfig) -> ForgeApi:
    """The strategy for the configured repository (config validation guarantees a forge)."""
    kind = cfg.effective_forge()
    if kind is None:
        raise ForgeError("cannot tell the forge from the repo host; set nixos.forge")
    parts = urlsplit(cfg.repo or "")
    host = parts.netloc
    if cfg.api_url is not None:
        api = str(cfg.api_url).rstrip("/")
    elif kind == "github":
        api = "https://api.github.com" if host.lower() == "github.com" else f"https://{host}/api/v3"
    elif kind == "gitlab":
        api = f"https://{host}/api/v4"
    else:
        api = f"https://{host}/api/v1"
    return ForgeApi(kind, api, tuple(cfg.repo_segments()))
