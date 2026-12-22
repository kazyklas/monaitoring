# monaitoring

AI monitoring for Linux hosts: detects failures, explains them, and notifies once per
problem. Website and docs: <https://gray-glacier-0e522ec03.6.azurestaticapps.net>. See also the
[design doc](<monaitoring AI monitoring for Linux hosts — design doc.md>).

**Status:** all milestones of the design are implemented: alerts (M0), AI diagnosis (M1),
the dashboard (M2), tier 2 with read-only tools, the `claude-code` provider and follow-up
chat with tools (M3), and the release pieces (M4): journal, container, disk/memory/GPU/OOM,
TLS and network detectors, Caddy/Traefik route discovery, Gotify and Apprise, the daily
digest, the outside heartbeat, the container image, the PyPI release workflow and the Nix
flake with a NixOS module. Since then: Prometheus/OpenTelemetry metrics on `/metrics`, and
native PagerDuty, incident.io, Jira Service Management, Splunk On-Call, Slack, Discord,
Teams, Telegram, Pushover, Matrix and email notifiers. No release is tagged yet.

## Install

| How | Command |
| --- | --- |
| Container | `podman compose -f packaging/container/compose.yaml up -d` (image `ghcr.io/kazyklas/monaitoring`, from the first tagged release) |
| Python package | `uv tool install monaitoring` (from the first tagged release), then see "Install as a systemd service" |
| NixOS | the flake's `nixosModules.default`, see below |

### NixOS

```nix
# flake.nix
inputs.monaitoring.url = "github:kazyklas/monaitoring";

# configuration.nix
imports = [ inputs.monaitoring.nixosModules.default ];
services.monaitoring = {
  enable = true;
  settings = {
    models.default = { provider = "openai"; url = "http://127.0.0.1:8081/v1"; model = "qwen4"; };
    discovery.caddy = { enabled = true; paths.llama = "/health"; };
    detectors.network.vpn_interfaces = [ "tailscale0" ];
    notify = [ { type = "ntfy"; url = "https://ntfy.sh/topic"; token_file = "/run/agenix/ntfy"; } ];
  };
  extraGroups = [ "podman" ];        # to read the container API socket
  path = [ pkgs.claude-code ];       # for the claude-code provider
  # The repository this host is built from, as context for the model (see below).
  nixosRepo = { enable = true; url = "https://github.com/me/nixos-config"; path = "hosts/beast"; };
  environmentFile = "/run/agenix/monaitoring-env";  # OPENAI_API_KEY=... for api_key_env
};
```

The module creates the `monaitoring` user (in `systemd-journal`), the hardened service, the
`monaitoring-report@` unit and the `OnFailure=` drop-in for every service (with the masks
for monaitoring's own units). `settings` lands in the world-readable Nix store, and a ntfy
topic URL is a secret: either accept that on a single-user host, or write the whole config
with agenix/sops-nix and set `services.monaitoring.configFile` instead. Model API keys
go in a key file (`api_key_file`) or in `services.monaitoring.environmentFile`, read by
`api_key_env`. `services.monaitoring.claudeCredentialsFile` (your own Claude login, copied
in), `claudeConfigDir` and `claudePackage` set up the `claude-code` provider (see
[Your own subscription on NixOS](#your-own-subscription-on-nixos)).
`services.monaitoring.nixosRepo` (`enable`, `url`, `branch`, `path`,
`tokenFile`, `pullRequests`, `pullRequestTiers`, `forge`, `apiUrl`) links the configuration
repository this host is built from, see
[NixOS configuration repository](#nixos-configuration-repository). With `configFile`, write
the `nixos:` section into that file yourself (the module cannot read the file, so it warns
when `nixosRepo` is set too); git comes with the package, so the checkout works either way.
On a flake revision from before git was part of the package (up to `86e53a3`), add
`services.monaitoring.path = [ pkgs.git ];` for a `nixos:` section in `configFile`. `nix flake check` runs a
VM test that fails a unit and expects the incident.

### Container

`packaging/container/compose.yaml` runs the image with host networking (required: DNS
checks must use the host's resolver, and probes must reach loopback services), the journal,
`/etc/machine-id` and the D-Bus socket mounted read-only, and a `/data` volume for state.
Set `JOURNAL_GID` to the host's `systemd-journal` group id. The Podman/Docker socket is
never mounted into monaitoring: the compose file runs a read-only socket proxy instead
(`detectors.containers.sockets: ["http://127.0.0.1:2375"]`). The `OnFailure=` hook stays
on the host (install `monaitoring` there too, or use the units in `packaging/systemd`). For the
`claude-code` provider on a Claude subscription, see
[Using a Claude subscription](#using-a-claude-subscription-no-api-access-needed) (the
image has no `claude` CLI; you mount one).

## Develop

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run monaitoring run --config examples/monaitoring.yaml
```

The dashboard is a React app in `frontend/`, built into `src/monaitoring/web/` (not in git)
and served by monaitoring itself on the API port:

```sh
cd frontend && npm ci && npm run build      # then open http://127.0.0.1:9130
npm run dev                                 # hot reload; proxies /api to :9130
```

Without a build, `/` answers 503 with that hint; the API works either way.

The state directory is a development artifact until the first release: if a build fails
with "pre-release version", delete the state directory (`./state` in the example config).

### Website

The product website and docs are plain HTML/CSS/JS in `website/` (no build step; same
design tokens as the dashboard). Preview with `python3 -m http.server -d website`. The
`website` workflow deploys it to Azure Static Web Apps on every push to `main` that touches
`website/`, and gives pull requests a preview URL. It needs the repository secret
`AZURE_STATIC_WEB_APPS_API_TOKEN`. When you change a feature or a config key, update
`website/docs/index.html` too.

## How alerts behave

- One incident per watched thing (`source:subject`), however the error text changes.
- Symptoms that share a cause (for example DNS) fold into one incident.
- A failure right after recovery reopens the same incident. The second reopen within an
  hour is *flapping*: one notice, then silence until it has been stable for 30 minutes.
- A "Recovered" push waits 2 minutes, and doubles after each bounce, so your last push
  never says "recovered" while the thing is down.
- Pushes go through a database outbox and are retried with backoff for up to 24 hours, so a
  down ntfy delays an alert instead of losing it. ntfy (and every chat, push and on-call
  integration) only gets the *latest* state of an incident; webhooks get every event, in order. `GET /api/health` reports `degraded`, with
  HTTP 503, when notifications had to be dropped (200 and `ok` otherwise), so an outside
  dead-man check can watch the status code alone.
- **Resolve** means "this one is dealt with". If the thing is still failing, the next
  check opens a new incident. For a systemd unit that is still `failed` or crash-looping
  that would happen within 30 seconds, so resolve is refused with HTTP 409 until the unit
  has been fixed and left `failed` (`systemctl reset-failed <unit>`). **Mute** stays quiet
  instead: muting an incident lasts as long as that incident, and `POST /api/mutes` mutes a
  watched thing (`source:subject`) for a while. `GET /api/mutes` lists them and
  `DELETE /api/mutes/{key}` clears one.
- Push-style sources (apps, and units when D-Bus is unavailable) that go silent are closed
  quietly after `expire_after_s`. That is not a recovery, so nobody is told it recovered;
  only an open page in an on-call tool is resolved.

## AI diagnosis

With `models.default` set (see `examples/monaitoring.yaml`), every new incident gets a
diagnosis: what broke, the probable cause, a confidence, the log lines that support it, a
suggested fix and commands to verify it.

- **Evidence first.** Before any model runs, monaitoring collects a fixed bundle: your site
  notes, the signals, unit state and dependencies (D-Bus), the unit's journal from 30 min
  before the failure and host-wide errors around it (repeated lines folded), probe history,
  network, resources, NixOS switches in the last 24 h, past incidents of the same kind, and
  (with a linked NixOS repository) how the affected services are configured.
  The dashboard shows the bundle exactly as the model saw it.
- **Redacted.** Values from `redact.files` and anything shaped like a token, password,
  password-in-URL or private key are replaced before the bundle is stored or sent.
- **Checked.** Every evidence quote must appear in the bundle; each one that does not
  lowers the confidence by 0.15, and the dashboard marks it. No quotes at all caps it at 0.3.
- **One push.** The "opened" push waits up to `diagnosis.notify_wait_s` (90 s) for the
  diagnosis and carries it; if the model is slow or fails, the plain alert goes out. Anything
  else about that incident (a recovery, say) releases the held push first, so order is kept.
- **Tier 2** (`models.escalation`, off by default) runs when tier 1 is unsure
  (`min_confidence`), the incident is critical, the same problem came back within 24 h, or
  someone presses *Investigate deeper*. It has a daily budget. If it finds a different cause
  while you are still being told the thing is down, you get one "New diagnosis" push.
- **Never acts.** The model only reads; suggested fixes are text for a person. Logs are
  fenced as data in the prompt, and a log line cannot close that fence. The one opt-in
  exception never touches the host either: with a linked NixOS repository and
  `nixos.pr_enabled`, either tier may open a pull request for you to review (see below).

### Providers and fallbacks

Any provider can serve either tier:

| `provider` | What it talks to | Key |
| --- | --- | --- |
| `openai` | Any OpenAI-compatible chat API, local or hosted: Ollama, llama.cpp, vLLM, LM Studio, OpenAI, OpenRouter, Groq, Mistral, Gemini's OpenAI endpoint... Set `url` to its `/v1` base (default: Ollama on loopback). | optional |
| `anthropic` | The Anthropic API through the official SDK (`pip install monaitoring[anthropic]`); defaults to `claude-opus-5-5`. | `ANTHROPIC_API_KEY` or an `ant auth login` profile if none is configured |
| `claude-code` | The Claude Code CLI headless, on a Claude subscription (see below). | a `claude setup-token` token, a login folder (`config_dir`) or the CLI's login |

Keys never sit in the config: `api_key_file` is read at call time (a rotated key needs no
restart), or `api_key_env` names an environment variable that holds the key (on NixOS, set
it through `services.monaitoring.environmentFile`). `api_key_file` wins if both are set.

A tier can list **`fallbacks`**, tried in order when the provider before them fails: an
error, a timeout, no login, a used-up subscription limit, or a reply that is not a usable
diagnosis. Without a Claude subscription, put OpenAI (or anything else) first; with one,
keep `claude-code` first and an API behind it:

```yaml
models:
  default:
    provider: openai
    url: http://127.0.0.1:11434/v1        # local Ollama
  escalation:
    provider: claude-code                 # the Claude subscription
    fallbacks:
      - provider: openai                  # OpenAI
        url: https://api.openai.com/v1
        model: gpt-5
        api_key_env: OPENAI_API_KEY
      - provider: openai                  # OpenRouter: any model it hosts
        url: https://openrouter.ai/api/v1
        model: google/gemini-2.5-pro
        api_key_file: /etc/monaitoring/openrouter-key
      - provider: anthropic               # the Anthropic API
        api_key_file: /etc/monaitoring/anthropic-key
```

A fallback takes `timeout_s`, `max_tokens`, `tools` and `max_tool_calls` from its tier
unless it sets them. Every attempt is stored and listed under the incident's *All runs*
(marked `fallback`); a tier-2 run counts once against `daily_budget`, however many
providers it took. Follow-up questions use the same chain. Settings shows each chain.

### Read-only tools (tier 2, follow-ups)

Tier 2 can look further than the bundle with eight tools: `unit_status`, `unit_logs`,
`search_logs`, `http_check`, `dns_check`, `container_info`, `recent_changes` and
`resource_snapshot`. The model never gets a shell. Each tool is one fixed operation and
monaitoring checks every argument in code: units must exist on this host, `http_check` only
reaches hosts monaitoring already probes (or loopback) and never follows a redirect,
containers must be ones the container API lists. Results are redacted and size-limited, and
quotes from them pass the quote check like evidence does. A run is limited to
`max_tool_calls` (15) and `timeout_s` (300 s for tier 2). Every call, with its arguments and
result, is stored with the diagnosis and shown in the incident's **Tool calls** tab. With a
linked NixOS repository, three more tools read it, and a fourth proposes a fix when pull
requests are on (see below).

`tools: auto` (the default) turns tools on for tier 2 and off for tier 1, where small local
models do better with one pass; set `tools: true` on `models.default` to give tier 1 the
tools too. One exception: when tier 1 may open pull requests (`nixos.pr_enabled`, tier 1 in
`nixos.pr_tiers`), `auto` gives it the four `nixos_*` tools, and only those. `tools: false`
always means no tools; config validation warns if that leaves a tier in `pr_tiers` unable to
propose. An OpenAI-compatible server that rejects function calling gets one pass instead,
automatically (no pull request then). Follow-up questions use the tools of the tier that
diagnosed.

### The `claude-code` provider

```yaml
models:
  escalation:
    provider: claude-code
    # model: claude-opus-5-5        # default: the CLI's own default
    # api_key_file: /etc/monaitoring/claude-token   # a setup-token token (see below)
    # credentials_seed_file: /run/secrets/claude-credentials   # your login, copied in
    # config_dir: /var/lib/monaitoring/claude       # or a login folder (see below)
    # fallbacks: [{provider: openai, url: https://api.openai.com/v1, model: gpt-5,
    #              api_key_env: OPENAI_API_KEY}]  # when the CLI fails or the limit is hit
```

monaitoring runs `claude -p` with **no built-in tools** (`--tools ""`: no shell, no file
access, no web), only monaitoring's read-only tools, served over MCP by monaitoring itself
at `/internal/mcp`. That endpoint answers only to a random token that exists for the length
of one run. The evidence goes in on stdin.

#### Using a Claude subscription (no API access needed)

The CLI needs a login. There are four ways, checked in this order:

1. **`credentials_seed_file`: your own login, copied in.** monaitoring copies that
   `.credentials.json` into a folder of its own (`config_dir`, default
   `<state_dir>/claude`, created 0700) and uses the copy. Details below.
2. **`config_dir`: a Claude Code config folder** with a subscription login in it (the
   `.credentials.json` that `claude auth login` writes).
3. **`api_key_file` or `api_key_env`** holding a long-lived token from `claude setup-token`
   (`sk-ant-oat...`, passed as `CLAUDE_CODE_OAUTH_TOKEN`) or an API key (`sk-ant-api...`,
   passed as `ANTHROPIC_API_KEY`).
4. None of these: the CLI's own login for the user monaitoring runs as (its `~/.claude`).

With a folder (1 or 2), monaitoring runs the CLI with `CLAUDE_CONFIG_DIR` set to it, and
drops `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN` and
`CLAUDE_CONFIG_DIR` from the CLI's environment, so the folder's login is what gets used
(the CLI would otherwise prefer an API key). A folder cannot be combined with
`api_key_file` or `api_key_env`, and both keys only apply to `claude-code`. An explicit
`config_dir` wins over the `<state_dir>/claude` default.

**The robust choice is `claude setup-token`.** Run it on any machine with a browser; it
prints a token valid for one year that is never refreshed, so nothing is written back and
nothing can clash with your own sessions. Put it in a file only monaitoring can read and
point `api_key_file` at it. Renew it once a year.

**How the CLI keeps a subscription login**, which explains the rules below: the access
token expires within hours, and the CLI refreshes it by writing a new
`.credentials.json` (a new file, mode 0600, owned by whoever wrote it); the refresh token
is single-use and replaced on every refresh. So a login folder must be **writable** (on a
read-only mount the first refresh uses up the refresh token without saving the new one,
which logs out everyone using it), and must **belong to the user monaitoring runs as** (a
refresh by another user would lock the owner out of their own login). monaitoring refuses
a folder it cannot write, a `.credentials.json` owned by another user or symlinked, or a
folder with no login.

**Copying your own login in** (`credentials_seed_file`) is what the NixOS module and the
container set up for you. Before every run monaitoring compares the seed with the one it
copied last (it keeps only a SHA-256 of it, in `config_dir/.monaitoring-seed.sha256`), and
copies it (atomically, 0600) when its folder has no login yet or the seed holds a
different one. While the seed is unchanged, the copy the CLI refreshed itself is kept. A
seed whose login the CLI has blanked (found dead) never replaces a working copy. The seed
must be a regular file (a symlink is refused, so it cannot point the copy at another
file) of at most 64 KiB, and it is never written to. Checking on every run costs one small file read, and it means a new
login on your side reaches the service at its next run, without a restart.

The trade-off: **the copy and your own login share one refresh token.** When one side
refreshes, the other side's refresh token is spent, and that side is logged out at its
next refresh. If the service is logged out, log in again on your machine (`claude auth
login`); the service copies the new login at its next run. If your own CLI is logged out,
log in again; the service picks that login up too. If this happens too often, use a
`claude setup-token` token instead.

Other setups: **a login of its own** (log in once into a folder only monaitoring uses;
same account, separate login, so refreshes never clash), or **your own `~/.claude`,
shared** when monaitoring runs as your user (pip/uv, or rootless Podman with `keep-id`);
it then behaves like one more Claude Code session. Usage always counts against your
subscription's limits.

monaitoring ignores the CLI's settings, hooks, plugins, skills, slash commands and
CLAUDE.md / auto-memory, whatever config folder it uses: only the login is used. The CLI
runs with `--restricted --setting-sources "" --settings '{"disableAllHooks": true}'
--disable-slash-commands`, in an empty working directory of its own
(`<state_dir>/claude-cwd`), so no hook from a shared `~/.claude` runs on the host and no
personal notes reach the prompt. (`--bare` is not used: it never reads a subscription
login.)

**Diagnostics.** At startup monaitoring logs one warning per claude-code provider that is
missing something (the CLI, a readable seed, a login), with what to do. Settings shows, per
claude-code provider, the CLI's path and version, whether the seed is readable, whether
the login copy exists, the last error (for example "Not logged in" or "OAuth session
expired") and a hint. Never a secret.

##### Your own subscription on NixOS

1. Allow the unfree CLI and point the module at your login:

   ```nix
   nixpkgs.config.allowUnfreePredicate = pkg: builtins.elem (lib.getName pkg) [ "claude-code" ];
   services.monaitoring = {
     claudeCredentialsFile = "/home/me/.claude/.credentials.json";
     settings.models.escalation.provider = "claude-code";   # or models.default
   };
   ```

2. `nixos-rebuild switch`. That is all. The module puts `pkgs.claude-code` on the service's
   PATH (unless `path` already has one or a provider sets `command`; `claudePackage =
   null` turns this off), creates `/var/lib/monaitoring/claude` (0700, `monaitoring`),
   sets `config_dir` and `credentials_seed_file` on every claude-code provider in
   `settings` that does not set its own (fallbacks included; not on one with an API key),
   and adds a root-run `monaitoring-claude-seed` service with a path unit: it copies your
   file to `/var/lib/monaitoring/claude-seed.json` (0600, `monaitoring`) at boot and
   whenever it changes, so your file can stay 0600 in your home. The service keeps running
   as `monaitoring`. Because the path unit fires on every change, the service also follows
   your own CLI's refreshes, so it is only logged out when it refreshes first; then
   Settings shows the error ("OAuth session expired") with the hint to log in again on
   your machine, and the next run after that picks the new login up.
3. Check: `journalctl -u monaitoring | grep claude-code`, or the Settings page.

The copy runs as root but **reads your file as you**: it refuses a symlink, a file not
owned by `claudeCredentialsOwner` (derived from `/home/<user>/...` or `/root/...`; set it
for any other path), a non-regular file and anything over 64 KiB, and then reads it with
`setpriv` under your uid and gid. So whoever can write in that folder can only ever hand
over what you can read yourself, never `/etc/shadow` or monaitoring's own secrets.

Without allowing the unfree package, evaluation stops with an assertion that says how to
allow it. With `configFile`, settings are not generated: the module warns and lists the
two keys to add yourself. If no provider in `settings.models` is `claude-code`, it warns
too.

For a login of its own instead, set only `claudeConfigDir = "/var/lib/monaitoring/claude"`
and log in once as the service user (the CLI prints a URL and asks for the code):

```sh
sudo -u monaitoring env CLAUDE_CONFIG_DIR=/var/lib/monaitoring/claude \
  "$(command -v claude)" auth login
```

`claudeConfigDir` and `claudeCredentialsFile` are strings, so nothing lands in the Nix
store. The module refuses a `claudeConfigDir` under `/home`, `/root` or `/run/user`:
`ProtectHome` keeps those read-only for the service.

##### Your own subscription with Podman

The image does not bundle the proprietary `claude` CLI; you mount it. `compose.yaml` has
the block, ready to uncomment:

1. Mount the native installer's binary read-only:
   `/home/me/.local/bin/claude:/usr/local/bin/claude:ro`. (On a NixOS host the binary
   needs the Nix store: mount `/nix/store` read-only too and use its store path.)
2. Hand your login to the container as a Podman secret, readable by the image's user
   (uid 9130), so no uid mapping is needed:

   ```sh
   podman secret create --replace claude-credentials ~/.claude/.credentials.json
   ```

   and in `compose.yaml`: `secrets: [{source: claude-credentials, uid: "9130", mode:
   0400}]` on the service, `secrets: {claude-credentials: {external: true}}` at the top.
3. In `config.yaml`, on the claude-code provider:

   ```yaml
   command: /usr/local/bin/claude
   credentials_seed_file: /run/secrets/claude-credentials   # the copy goes to /data/claude
   ```

A Podman secret is a snapshot: after you log in again, re-run the `podman secret create`
line and restart the container. For live updates, run rootless with
`userns_mode: "keep-id:uid=9130,gid=9130"` (your files then belong to the image's user)
and bind-mount `~/.claude/.credentials.json` read-only as the seed instead. With
`keep-id` you can also share your whole `~/.claude` read-write as `config_dir` (on SELinux
hosts add `,z` to the mounts). Rootless Podman does not get the host's `systemd-journal`
group from `group_add` with a number; if your user is in that group, use
`group_add: [keep-groups]` instead.

### NixOS configuration repository

If the host is built from a NixOS configuration repository, link it so the model sees how
the failing service is actually configured, and (optionally) let the models propose a fix
as a pull request on GitHub or Gitea/Forgejo, or a merge request on GitLab. Everything is off
by default.

```yaml
nixos:
  enabled: true
  repo: https://github.com/me/nixos-config   # https:// (GitHub, GitLab, Gitea/Forgejo) or file://
  # branch: main                              # default: the remote's default branch
  path: hosts/beast                           # where this host's configuration lives (a hint)
  token_file: /etc/monaitoring/github-token   # private repository and pull requests
  pr_enabled: true                            # let the models open pull requests
  # pr_tiers: [1, 2]                          # which tiers may (default both; [2]: tier 2 only)
  # forge: gitlab                             # github | gitlab | gitea; detected from the host
  # api_url: https://git.example.org/api/v4   # self-hosted API root, if not the usual one
  # max_prs_per_day: 3
  # refresh_s: 900
```

| Forge | Detected from | Request | Default API root | Token |
| --- | --- | --- | --- | --- |
| `github` | `github.com` | pull request | `https://api.github.com` (`https://HOST/api/v3` for Enterprise, with `forge: github`) | fine-grained token for this repository: **Contents** and **Pull requests** read/write |
| `gitlab` | `gitlab.com`, or a host with `gitlab` in its name | merge request (nested groups work: `https://gitlab.com/group/sub/project`) | `https://HOST/api/v4` | project (or personal) access token with the **`api`** scope, Developer role |
| `gitea` (Forgejo too) | `codeberg.org`, or a host with `gitea` or `forgejo` in its name | pull request | `https://HOST/api/v1` | access token with **repository** read/write |

Any other host needs `forge:` set when `pr_enabled` is on (config validation says so), and
`api_url` when the API is not at the default root, for example GitLab behind a path prefix.
A read-only checkout works with any https or `file://` remote, whatever the forge.

**git** does the checkout and the pushes, so it must be on the service's PATH. The Nix
package (which the NixOS module runs) carries its own git, and the container image includes
it; with `uv tool install` or `pip`, install it from your distribution (`apt install git`,
`dnf install git`). A `git` you put on the PATH yourself (`services.monaitoring.path` on
NixOS) comes first. Without git the repository is never fetched: monaitoring logs an error
at startup, `monaitoring check-config` prints a warning (it still exits 0, because it may run
where the service does not), and Settings and every incident's evidence say
"git is not on the service's PATH".

On NixOS use the module instead (the token is passed with `LoadCredential`, so the file may
stay root-only, as agenix writes it):

```nix
services.monaitoring.nixosRepo = {
  enable = true;
  url = "https://github.com/me/nixos-config";
  path = "hosts/beast";
  tokenFile = config.age.secrets.monaitoring-github.path;   # only for private repos / PRs
  pullRequests = true;
  # pullRequestTiers = [ 2 ];   # default [ 1 2 ]: every tier may open one
};
```

- **Read access.** monaitoring keeps a shallow checkout in `<state_dir>/nixos-repo`,
  fetched at start and every `refresh_s`. Every incident's evidence gets a **NixOS config**
  part: the repository, branch and commit, and the `.nix` lines that mention the affected
  services. Models with tools also get `nixos_list_files`, `nixos_read_file` and
  `nixos_search` (plain text, no regular expressions). Paths are checked in code: nothing
  outside the checkout, nothing under `.git`, no symlinks out. Results are redacted like any
  other tool result.
- **Pull requests** (`pr_enabled`, the tiers in `pr_tiers`: both by default). The model
  may call `nixos_propose_fix` once per incident with exact-text edits (each `old` must
  occur exactly once in its file). It is told to do so only when the evidence shows the
  cause is in the configuration and it is sure of the change. monaitoring applies the edits
  in a separate worktree on top of the newest commit, commits as `monaitoring`, pushes to a
  new branch `monaitoring/<host>/incident-<id>` and opens a pull (merge) request against
  the base branch. It never pushes to the base branch, never force-pushes and never touches
  an existing branch; edits that contain redacted text or a known secret value are refused,
  and at most `max_prs_per_day` (3) are opened, all tiers together. Every provider of an
  allowed tier gets the tool, fallbacks included, but an incident gets one request at most,
  whichever tier opens it: once it exists, no tier gets the tool again for that incident,
  and later runs (a fallback, tier 2 escalating after tier 1 opened it, a follow-up
  question) are told the link instead. The link is remembered across restarts through the
  stored diagnosis. If the push worked but opening the request failed, it is not retried.
  Set `pr_tiers: [2]` to keep pull requests to tier 2 (the behaviour before `pr_tiers`
  existed). Nothing is applied to the host: you review, merge and deploy. The link is shown
  on the diagnosis in the dashboard.
- **The token** is read from `token_file` when it is needed, never stored in the config, and
  given to git as an HTTP Basic header (scoped to the repository's host) through the
  environment: never in the URL, on the command line, in a git config file or in a log. The
  user name sent with it is `x-access-token` (GitHub), `oauth2` (GitLab) or `monaitoring`
  (Gitea/Forgejo, which ignore it). Forge API calls send it in the forge's own header. Its
  value is scrubbed from error messages and redacted from everything monaitoring stores or
  sends. Without pull requests, a read-only token is enough for a private repository.
  Credentials in `repo` are rejected.

## Dashboard

`http://127.0.0.1:9130/` (same port as the API): the overview banner says whether anything
is wrong and why; below it are every watched service with its 24 h uptime, the open incidents
and the host's vitals. The Images page lists the container images (see
[Container images](#container-images)). A service with a link (see [Service links](#service-links)) has an
open button that opens it in a new tab; the tile itself opens the service's page, which lists
its links under **Open**. The incident page puts the diagnosis first, with copyable fix and
verify commands, then the evidence tabs, a timeline and a follow-up chat that sees the same
evidence. Everything updates live over Server-Sent Events (`GET /api/stream`).

Reading is open on the listen address. Actions (acknowledge, resolve, mute, investigate,
ask, test notification) need the admin token: paste it once under Settings (it stays in that
browser), or put monaitoring behind a trusted proxy (see below). Themes: set
`server.themes_dir` and drop a `theme.css` there that overrides the CSS variables in
`frontend/src/index.css`.

## Install as a systemd service

Install `monaitoring` where the service can run it. `uv tool install` puts it in
`~/.local/bin`, which the hardened units cannot use, so install it system-wide:

```sh
sudo UV_TOOL_DIR=/opt/monaitoring UV_TOOL_BIN_DIR=/usr/local/bin uv tool install monaitoring
```

(or adjust `ExecStart=` in the unit files to wherever it lives). Install `git` from your
distribution too if you link a [NixOS configuration repository](#nixos-configuration-repository)
(`nixos:`); nothing else needs it.

```sh
cd packaging/systemd
sudo install -D -m 0644 monaitoring.sysusers.conf /etc/sysusers.d/monaitoring.conf
sudo systemd-sysusers                     # creates the monaitoring user and group

# The config holds app tokens and the secret ntfy topic: readable by the service only.
sudo install -D -m 0640 -g monaitoring ../../examples/monaitoring.yaml /etc/monaitoring/config.yaml

sudo install -D -m 0644 monaitoring.service /etc/systemd/system/monaitoring.service
sudo mkdir -p /etc/systemd/system/monaitoring.service.d
sudo ln -s /dev/null /etc/systemd/system/monaitoring.service.d/10-monaitoring.conf
sudo systemctl daemon-reload
sudo systemctl enable --now monaitoring
```

Edit `/etc/monaitoring/config.yaml` first. monaitoring warns at startup if the config
holds secrets but is readable by other users.

### Report failed units (`OnFailure=`)

```sh
cd packaging/systemd
sudo install -D -m 0644 monaitoring-report@.service /etc/systemd/system/monaitoring-report@.service
sudo mkdir -p /etc/systemd/system/monaitoring-report@.service.d
sudo ln -s /dev/null /etc/systemd/system/monaitoring-report@.service.d/10-monaitoring.conf
sudo install -D -m 0644 service.d/10-monaitoring.conf /etc/systemd/system/service.d/10-monaitoring.conf
sudo systemctl daemon-reload
```

The `ln -s /dev/null` lines matter. The top-level `service.d/10-monaitoring.conf` applies
to every service, including the report unit and monaitoring itself, where it would
recurse (a failed report triggering a report about the report, forever). A drop-in with the
**same name** symlinked to `/dev/null` masks it for that unit, as `systemd.unit(5)`
describes. The names must match: if you install the top-level file under another name,
create the masks under that name. A differently named "reset" file only works by accident
of sort order, because drop-ins are applied by file name across all directories.

The hook runs `monaitoring report <unit>` (no curl needed) as the `monaitoring` user, so it
can read the `root:monaitoring 0640` config (install the sysusers file first, see above). It
reads only `server.listen` and `server.port` from it, so a mistake elsewhere in the config
does not break the hook; if the file cannot be read at all, it warns and tries the default
`http://127.0.0.1:9130`. It authenticates with a token that monaitoring creates at
`/var/lib/monaitoring/hook-token`; systemd hands it over with `LoadCredential=`. Reaching
the port is never enough to inject a failure. A report that fails (monaitoring down or
restarting) is not reported in turn, and `CollectMode=inactive-or-failed` keeps it out of
`systemctl --failed`.

The hook is the fast path. monaitoring also scans systemd over D-Bus every 30 seconds, so
units that failed while monaitoring was down (or early in boot, before the token existed)
are still reported, a failed unit that is healthy again is cleared, and units with
`Restart=always`, which never reach `failed`, are found by their restart count (3 restarts
in 10 minutes). Known-broken units can be silenced with `detectors.systemd.ignore_units`,
which applies to the hook and the scan alike (the hook still answers 202, but nothing is
opened).

Units that are already `failed` when monaitoring starts (first install, or after it was
down) are not pushed one by one: each gets its own incident, and you get **one** summary
push, "3 units were already failed when monaitoring started", naming them. From then on
they behave like any other incident: a recovery is pushed, and so is failing again. A unit
that fails after that first scan gets its own push, as always.

## API access

Reading (`GET /api/...`) is open on the listen address, which defaults to loopback.
Changing anything needs credentials:

```sh
sudo cat /var/lib/monaitoring/admin-token
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9130/api/incidents/1/ack
```

Request bodies over 64 KB are refused before authentication.

### Behind a reverse proxy

`server.allowed_hosts` adds the proxy's public name; the loopback names always stay allowed
so the hook keeps working. To let the proxy authenticate users (Tailscale, Authelia):

```yaml
auth:
  trusted_proxies: [127.0.0.1]
  identity_header: Remote-User
```

Identity is trusted only when **all three** hold: the TCP peer is in `trusted_proxies`, the
request carries `X-Monaitoring-Proxy-Secret` with the secret from
`<state_dir>/proxy-secret` (created on first start), and the identity header is set. The
secret stops other local processes from claiming an identity. `X-Forwarded-For` is
deliberately ignored; the peer address is always the real TCP peer. Your proxy must also
**strip any identity header the client sends itself**. With Caddy:

```
monaitoring.example.org {
    reverse_proxy 127.0.0.1:9130 {
        header_up -Remote-User
        header_up Remote-User {http.auth.user.id}
        header_up X-Monaitoring-Proxy-Secret {env.MONAITORING_PROXY_SECRET}
    }
}
```

Apps report events with their own token (`apps:` in the config; `monaitoring gen-token`).

## Detectors

Everything below is on by default and switches itself off when its source is missing.

| Detector | Opens an incident when | Clears when |
| --- | --- | --- |
| `probes` | 2 failed GETs in a row (configured and discovered URLs) | the next success |
| `dns` | a name fails through the system resolver (malformed replies are named) | it resolves |
| `systemd` | a unit fails (hook or scan), or restarts 3 times in 10 min | the unit is healthy |
| `journal` | a unit logs 10 errors (priority <= err; container lines by their own level, see below) in 5 min, or a pattern from `patterns` (`Name or service not known`, `Out of memory`, `I/O error`) | 15 min without errors |
| `containers` | a container seen running exits with an error or is OOM-killed, is unhealthy, or restarts 3 times in 10 min | it runs again, or is removed |
| `resources` | a disk is over 90 %, memory over 95 %, a GPU over 85 °C, or the kernel OOM-kills a process | back under the threshold (OOM: after 30 min) |
| `tls` | a probed certificate has under 14 days left, or is rejected | renewed |
| `network` | there is no default route, or a `vpn_interfaces` entry is down | back |

Journal patterns about DNS and memory carry the same cause marker as the DNS detector and
OOM kills, so "finance can't resolve its bank" and "DNS is broken" become one incident.
Podman's and Docker's journald log drivers write every line a container prints on stderr at
priority err, and many programs log INFO lines and access logs there (every health check
becomes an "error"). So for journal lines from a container (they carry `CONTAINER_NAME`) the
level in the text decides: `ERROR`, `[error]`, `FATAL:`, `level=error`, `"level":"error"` and
worse count, as does a line that starts a Python traceback or a Go panic; `INFO`, `WARN`,
`DEBUG` and lines without a level do not. On a host with 18 containers this took 7 days of
container "errors" from 32,726 lines to 224. `detectors.journal.container_stderr` sets it:
`level` (the default), `count` (every line, as for other units) or `ignore` (none). `patterns`
match container lines in every mode.

A container that was already stopped when monaitoring started is not reported: only one it
saw running. Containers come from the Docker-compatible API of Podman or Docker
(`detectors.containers.sockets`); monaitoring only sends GET requests, and a read-only
socket proxy is the safe way to give it access.

## Container images

```yaml
images:
  enabled: true          # off by default
  registry_check: true   # opt-in: ask the registries whether a tag has a newer image
  majors: true           # with registry_check: also show newer major versions
  ignore: ["localhost/*"]
```

The **Images** page lists every Podman or Docker image on the host with its tag, image ID,
age, size and the containers that use it. It reads the same sockets as the containers
detector (`detectors.containers.sockets`), with GET requests only, every 5 min
(`interval_s: 300`). Two things are flagged:

- **Recreate needed**: a container still runs an older image than its tag now points to
  (the image was pulled again, the container never recreated). This needs no network.
- **Update available** (with `registry_check`): the registry has a different image for the
  tag. monaitoring sends one HEAD request for the tag's manifest (Docker Hub, GHCR, Quay,
  MCR and other registries that hand out anonymous pull tokens) and compares the digest
  with the image's local repo digests. Nothing is pulled. Each tag is checked at most every
  12 h (`check_interval_s: 43200`), a failed check is retried after 1 h, at most 20 checks
  run per pass, 1 s apart, and the results are kept in the database, so a restart does not
  ask every registry again. Docker Hub does not count HEAD requests against its pull limit.
- **Newer version** (with `registry_check`): a version tag never moves, so `postgres:16.4`
  is "up to date" by digest forever. For a version tag, monaitoring also reads the
  repository's tag list (one listing per repository per pass, pages followed on the same
  host only) and shows the newest version in the same major (`16.6`) and, separately, the
  newest in a higher major (`17.2`), which usually needs a migration (`majors: false`
  hides those). Only tags of the same kind are compared: the same prefix (`v`), the same
  number of parts and the same variant, so `16-alpine` goes to `18-alpine` and never to
  `16.6-bookworm`, and `3.12-slim` to `3.14-slim`, not `3.13.1-slim`. Pre-releases (`rc`,
  `beta`, `alpha`, `dev`, ...) and tags that are no version (`latest`, `stable`, a commit
  hash) are skipped. A major-only tag such as `16-alpine` only gets new majors: it already
  follows 16.x through the digest check.

Every image gets one status: `up_to_date`, `update_available` ("Newer image": the tag
now points to another image), `pinned` (referenced by digest; with a tag as well,
`nginx:1.27@sha256:...`, the tag is checked and the status turns `update_available` when
the tag moves off the pinned digest), `local` (built or loaded here, Podman's `localhost/...`, or a registry on this
host: nothing to compare with), `unchecked` (the registry check is off, or has not run
yet) or `unknown` (the check failed: a private image, a rate limit or an unreachable
registry; the reason is shown). A multi-arch image counts as up to date when the
registry's digest matches *any* of the image's local digests for that repository: Docker
keeps the index digest, Podman the index and the platform one.

Neither status opens an incident: an outdated image is not an outage. They show on the
Images page (filters for newer images, newer versions, recreate needed and in use), in a
card on the overview, through `GET /api/images` (`newer`, `newer_major` per image) and as
metrics (`monaitoring_images`, `monaitoring_images_newer_version`,
`monaitoring_containers_recreate_needed`). The registry check is
the only part of monaitoring that contacts registries, so it stays a separate opt-in. With
a socket proxy, give it `IMAGES=1` next to `CONTAINERS=1`, or the page shows "refused
the image list (HTTP 403)". Private registries show as `unknown` for now; `ignore`
(fnmatch on the reference, e.g. `docker.io/library/*`) hides images.

## Route discovery

```yaml
discovery:
  caddy: { enabled: true, paths: { llama: /health } }     # admin API on 127.0.0.1:2019
  # traefik: { enabled: true, api_url: http://127.0.0.1:8080 }
```

Every route with a host name and an upstream becomes a probe of the upstream itself
(`http://127.0.0.1:8096/`), named after the host's first label. Any answer below 500 counts
as up, since many apps answer `/` with 401 or 404; use `paths` for apps whose `/` errors.
A configured probe of the same upstream wins. The public host names are checked by the TLS
detector. Discovery runs at start and every 5 minutes; when the proxy is unreachable, the
last result is kept.

### Service links

The dashboard links each service to the page where you open it, for example
`https://jellyfin.example.com/`. Discovery keeps every route's public URL (it is shown,
never probed):

- **Caddy**: `https`, unless the server has no TLS policy of its own and listens only on
  the HTTP port (`:80`, a `http://` site), has `automatic_https.disable`, or lists the
  host in `automatic_https.skip`. A non-standard listen port (`:8443`) is kept, and so is
  a path matcher's prefix (`/grafana/*` gives `/grafana/`).
- **Traefik**: `https` when the router has `tls` or one of its entry points serves TLS
  (read from `/api/entrypoints`; without it, an entry point named `websecure` or
  `https` counts), else `http`. A `PathPrefix` is kept. When a redirect router serves
  the same host on http, only the https URL is shown.

A route's links go to every probe of the same upstream (so a configured probe of
`127.0.0.1:8096` gets Jellyfin's URLs too), and from a probe to the systemd unit and the
container with the same name. Names match exactly and case-insensitively, with `.service`
left off a unit's name: the probe `jellyfin`, the unit `jellyfin.service` and the
container `Jellyfin` share links; `jellyfin-db` does not. There is no fuzzy matching.

Set or add links in the config. They replace the discovered links for that name, and work
for any service, discovered or not:

```yaml
probes:
  - name: router
    url: http://192.168.1.1/
    link: https://router.lan/          # shown, not probed
links:
  jellyfin: https://tv.example.com/    # one URL or a list; [] hides the discovered ones
  nas.service: [https://nas.lan:5001/]
```

Only `http` and `https` URLs are accepted (anything else is a config error), at most 10
per name. User names and passwords in a URL are removed before it reaches the API. Links are
in `links` (`[{url, source}]`, source `caddy`, `traefik` or `config`) on
`GET /api/services`, `GET /api/services/{name}` and `GET /api/overview`.

## Notifiers

Several notifiers at once, each with its own `min_severity`: `minor` by default, `major`
for the on-call tools (PagerDuty, incident.io, JSM, Splunk On-Call), so a burst of journal
errors does not page anyone at night. An explicit `min_severity` always wins. All of them
are built in (no extra package) except Apprise.

| Integration | `type` | What it gets |
| --- | --- | --- |
| PagerDuty | `pagerduty` | Events API v2: one alert per incident, triggered and resolved |
| incident.io | `incidentio` | HTTP alert source: firing and resolved, one alert per incident |
| Jira Service Management (Opsgenie's successor) | `jsm` | Ops alert API: created and closed by alias |
| Splunk On-Call (VictorOps) | `splunk_oncall` | REST endpoint: CRITICAL / WARNING, then RECOVERY |
| Slack | `slack` | Incoming webhook, Block Kit message with a button to the incident |
| Discord | `discord` | Webhook, one coloured embed, mentions switched off |
| Microsoft Teams | `teams` | Workflows webhook, Adaptive Card |
| Telegram | `telegram` | Bot API `sendMessage`, HTML, optional forum topic |
| Pushover | `pushover` | Messages API, priority from the incident |
| Matrix | `matrix` | Client-server API, `m.notice` in one room |
| Email | `email` | SMTP with STARTTLS or TLS, one thread per incident |
| ntfy | `ntfy` | JSON publish, priority and click link |
| Gotify | `gotify` | `POST /message`, priority and click link |
| Apprise | `apprise` | 100+ other services by URL (`pip install monaitoring[apprise]`) |
| Webhook | `webhook` | Every event as JSON, in order, with the full incident |

```yaml
notify:
  # On-call tools
  - type: pagerduty
    token_file: /etc/monaitoring/pagerduty-key  # the Events API v2 integration (routing) key
    # min_severity: major                       # the default for on-call tools; minor pages all
    # url: https://events.eu.pagerduty.com/v2/enqueue    # EU service region
  - type: incidentio
    url: https://api.incident.io/v2/alert_events/http/01H...   # the HTTP alert source URL
    token_file: /etc/monaitoring/incidentio-token
  - type: jsm
    token_file: /etc/monaitoring/jsm-key        # API key of a JSM "API" integration
    # url: https://api.opsgenie.com             # Opsgenie, until its end of support
  - type: splunk_oncall
    url_file: /etc/monaitoring/victorops-url    # .../alert/<api key>/<routing key>
  # Chat, push and email
  - type: slack
    url_file: /etc/monaitoring/slack-webhook    # https://hooks.slack.com/services/...
  - type: discord
    url_file: /etc/monaitoring/discord-webhook  # https://discord.com/api/webhooks/...
  - type: teams
    url_file: /etc/monaitoring/teams-workflow   # "Send webhook alerts to a channel" workflow
  - type: telegram
    token_file: /etc/monaitoring/telegram-bot   # from @BotFather
    chat_id: "-1001234567890"                   # or "@channelname"
    # thread_id: 42                             # a forum topic
  - type: pushover
    token_file: /etc/monaitoring/pushover-app
    user_key_file: /etc/monaitoring/pushover-user
  - type: matrix
    url: https://matrix.example.org             # the homeserver
    token_file: /etc/monaitoring/matrix-token   # access token of a bot account in the room
    room_id: "!AbCdEf:example.org"
  - type: email
    smtp_host: smtp.example.org
    smtp_security: starttls                     # starttls (port 587), tls (465), none (25)
    username: monaitoring@example.org
    password_file: /etc/monaitoring/smtp-password
    from_address: monaitoring@example.org
    to: [ops@example.org]
  # Self-hosted push and the rest
  - type: ntfy
    url: https://ntfy.example.org/my-topic
    token_file: /etc/monaitoring/ntfy-token     # or token: tk_..., for deny-all servers
  - type: gotify
    url: https://gotify.example.org
    token_file: /etc/monaitoring/gotify-token   # an application token (sent as a header)
  - type: apprise                               # pip install monaitoring[apprise]
    urls: ["rocket://user:pass@chat.example.org/room", "mailto://user:pass@example.org"]
  - type: webhook
    url: https://n8n.example.org/webhook/abc
```

**On-call tools page, chat channels inform.** PagerDuty, incident.io, JSM and Splunk On-Call
get one alert per incident, keyed by `monaitoring:<host>:<incident id>:<opened at>`. The
alert is triggered when the incident opens, comes back, gets worse, starts flapping or gets a
new diagnosis (the same key, so the tool updates the alert instead of paging again), and it
is resolved when the incident recovers, when someone resolves it by hand in the dashboard,
when it recovers while muted, and when a push-style source (an app, units without D-Bus)
goes silent past `expire_after_s` and the incident is closed without a recovery (chat
channels hear nothing about that). They never get the daily digest or the start-up summary of
units that were already failed (each of those still pages if it fails again). Severity
maps to PagerDuty `critical` / `error` / `warning`, JSM `P1` / `P2` / `P3`, and Splunk
On-Call `CRITICAL` (critical, major) / `WARNING` (minor). `source` sets the host name in
the key and the alert (default: the machine's host name), so two monitors can share one
service. Chat, push and email channels get the same messages as ntfy, digest included;
email follows up on an incident in the thread of its first message.

**Test.** `POST /api/notify/test` (Settings, "Send test") sends to every notifier at once.
On-call tools get a low-priority alert (PagerDuty `info`, JSM `P5`, a Splunk On-Call `INFO`
timeline entry, which pages no one) that is resolved again straight away.

**Retries.** Delivery goes through the outbox: a 5xx, a timeout or a rate limit is retried
with backoff (10 s doubling, up to 15 min; a longer `Retry-After` or Telegram's / Discord's
`retry_after` is honoured) for `notify_rules.delivery_ttl_s` (24 h). A 4xx (a wrong key, a
deleted webhook, an unknown chat) fails at once and shows in `/api/health`. Retrying is safe:
on-call tools de-duplicate by key, and Matrix messages reuse their transaction id.

**Secrets.** Every credential can come from a file read at send time (`token_file`,
`url_file`, `user_key_file`, `password_file`), so rotation needs no restart. Webhook URLs
(Slack, Discord, Teams, Splunk On-Call, ntfy topics) are credentials too: use `url_file`.
Secrets are never stored in error text, logs or the public API; an error shows the status
and the service's own reason (for example `HTTP 400: Bad Request: chat not found`) with
URLs and anything token-like removed. Email refuses a password with `smtp_security: none`.

Native integrations cover the channels most people use and know about incidents (resolve,
de-duplication, colours, buttons). Apprise stays for everything else (Rocket.Chat, Zulip,
Mattermost, Signal, SMS gateways, ...). Grafana OnCall OSS is not supported (archived in
March 2026); Opsgenie customers can point `jsm` at `api.opsgenie.com` until Atlassian ends
Opsgenie on 5 April 2027.

## Daily digest and heartbeat

```yaml
digest:
  enabled: true
  at: "08:00"          # host local time
heartbeat:
  url_file: /etc/monaitoring/heartbeat-url    # e.g. https://hc-ping.com/<uuid>
```

The digest lists the last 24 h of incidents, what is still open, disk use, the next
certificate expiry and warnings (a nearly full disk, a certificate under 28 days, dropped
notifications). It goes to every notifier except the on-call tools (PagerDuty, incident.io,
JSM, Splunk On-Call), whatever its `min_severity`, is kept on the
Digest page, and a digest missed while monaitoring was down is sent at the next start.
`POST /api/digest/send` sends one now. On a quiet day it says "all good"
(`when_quiet: false` skips it).

The heartbeat pings an outside dead-man's switch (healthchecks.io, Uptime Kuma push) every
minute while monaitoring is healthy, and stops while notifications are being dropped, so
the outside service raises the alarm when monaitoring cannot.

## Prometheus and OpenTelemetry metrics

monaitoring can expose metrics about itself, so a Prometheus, VictoriaMetrics, Grafana
Alloy or OpenTelemetry stack sees what it sees: which probes are down, how many incidents
are open, whether notifications get through, how long and how well the AI diagnoses run.
Off by default:

```yaml
metrics:
  enabled: true
  token_file: /etc/monaitoring/metrics-token   # optional
```

`GET /metrics` then serves the Prometheus text format (0.0.4), or OpenMetrics 1.0 when the
scraper asks for it in `Accept` (Prometheus does). It lives on the API's listen address and
port, and is as open as the rest of the read-only API (loopback by default). When
monaitoring listens beyond loopback, set `token_file`: every scrape must then send
`Authorization: Bearer <token>`, and an empty or unreadable file locks the endpoint rather
than opening it. The file is read on every scrape, so rotation needs no restart. If you set
`server.allowed_hosts`, include the name or address Prometheus scrapes (loopback is always
allowed).

```yaml
# prometheus.yml
scrape_configs:
  - job_name: monaitoring
    authorization:
      credentials_file: /etc/prometheus/monaitoring-token   # only with token_file
    static_configs:
      - targets: ["127.0.0.1:9130"]
```

For OpenTelemetry, scrape the same endpoint with the Collector's `prometheus` receiver and
export it anywhere with OTLP; the names follow the
[Prometheus naming practices](https://prometheus.io/docs/practices/naming/) and the
[OpenTelemetry Prometheus compatibility spec](https://opentelemetry.io/docs/specs/otel/compatibility/prometheus_and_openmetrics/)
(base units in the name, `_total` on counters), so they map 1:1 in both directions.
`job`/`instance` come from your scrape config, as usual.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `monaitoring_build_info` | gauge | `version` | Always 1. |
| `monaitoring_incidents` | gauge | `state` (open, diagnosed, recovered), `severity` | Incidents not resolved yet. All 9 combinations are always present. |
| `monaitoring_incident_events_total` | counter | `kind` (opened, reopened, flapping, escalated, updated, recovered, baseline, improved, expired), `severity` | Incident lifecycle events from the engine. |
| `monaitoring_signals_total` | counter | `source` (probe, systemd, dns, tls, disk, journal, container, `app:<name>`, ...), `status` (ok, failing) | Signals from detectors, the hook and apps. |
| `monaitoring_probe_success` | gauge | `probe` | 1 if the probe's last check succeeded, else 0 (like blackbox exporter's `probe_success`). |
| `monaitoring_probe_checks_total` | counter | `probe`, `result` (success, failure) | HTTP probe requests. |
| `monaitoring_probe_duration_seconds` | histogram | `probe` | Probe request duration. |
| `monaitoring_tls_certificate_expiry_timestamp_seconds` | gauge | `target` (host:port) | When the certificate expires. |
| `monaitoring_detector_runs_total` | counter | `detector`, `outcome` (ok, error) | Detector checks; `error` means the check itself crashed. |
| `monaitoring_detector_run_duration_seconds` | histogram | `detector` | How long one check took. |
| `monaitoring_detector_last_success_timestamp_seconds` | gauge | `detector` | Freshness: the last check that did not crash. |
| `monaitoring_loop_last_success_timestamp_seconds` | gauge | `loop` (sweep, outbox, discovery) | Freshness of the internal loops. |
| `monaitoring_diagnosis_runs_total` | counter | `tier`, `provider`, `model`, `outcome` (success, failure) | AI diagnosis attempts; each provider tried in a fallback chain counts once. |
| `monaitoring_diagnosis_duration_seconds` | histogram | `tier` | Wall time of a run, tool calls included. |
| `monaitoring_diagnosis_tokens_total` | counter | `tier`, `provider`, `model` | Tokens used (input plus output, as the provider reports them). |
| `monaitoring_diagnosis_tool_calls_total` | counter | `tier` | Read-only tool calls made by the model. |
| `monaitoring_diagnosis_confidence_ratio` | histogram | `tier` | Confidence of successful diagnoses after the quote check, 0 to 1. |
| `monaitoring_diagnoses_in_progress` | gauge | | Investigations running now. |
| `monaitoring_escalation_daily_budget`, `monaitoring_escalation_budget_remaining` | gauge | | Tier 2 runs per UTC day, and left today (only with `models.escalation`). |
| `monaitoring_notification_deliveries_total` | counter | `notifier` (`ntfy:0`, ...), `outcome` (sent, retry, dropped) | Delivery attempts. |
| `monaitoring_notifications_pending` | gauge | | Queued, not delivered yet. |
| `monaitoring_notifications_failed` | gauge | | Given up on since that notifier's last success; > 0 means `/api/health` is degraded. |
| `monaitoring_app_events_total` | counter | `app`, `outcome` (accepted, rate_limited) | Events posted to `/api/events`. |
| `monaitoring_discovery_up` | gauge | `proxy` (caddy, traefik) | 1 if the last route discovery worked (only with discovery on). |
| `monaitoring_discovered_probes` | gauge | | Probe targets found in the proxies' routes. |
| `monaitoring_heartbeat_last_success_timestamp_seconds` | gauge | | Last successful dead-man's-switch ping (after the first one). |
| `monaitoring_digest_last_sent_timestamp_seconds` | gauge | | Last daily digest (only with `digest.enabled`). |
| `monaitoring_images` | gauge | `status` (up_to_date, update_available, pinned, local, unchecked, unknown) | Container images by status (only with `images.enabled`). |
| `monaitoring_images_newer_version` | gauge | `scope` (same_major, new_major) | Images whose version tag has a newer version (only with `images.registry_check`). |
| `monaitoring_containers_recreate_needed` | gauge | | Containers running an older image than their tag points to (only with `images.enabled`). |

Plus the standard `process_*` and `python_*` metrics. Labels only ever hold values that come
from your config or from the code (probe, notifier, app and detector names, tiers, models,
severities); never an incident ID, a host's unit name, a message or a timestamp, so the
number of series stays flat however many incidents you have. With 20 probes and two
notifiers a scrape is about 600 series, most of them histogram buckets. Event counters
reset when monaitoring restarts, which `rate()` and `increase()` handle; incident and
outbox gauges are read from the database at scrape time. Host metrics (CPU, disk, memory)
are deliberately not duplicated: run node_exporter for those.

Example alerts:

```yaml
- alert: MonaitoringNotificationsFailing
  expr: monaitoring_notifications_failed > 0
- alert: MonaitoringDetectorStale       # a detector stopped completing checks
  expr: time() - monaitoring_detector_last_success_timestamp_seconds > 600
- alert: MonaitoringCriticalIncident
  expr: sum(monaitoring_incidents{severity="critical",state!="recovered"}) > 0
- alert: MonaitoringProbeDown
  expr: monaitoring_probe_success == 0
```

## Contributing

Issues and pull requests are welcome. Read [AGENTS.md](AGENTS.md) first: it maps the
repository, lists the build and test commands, and has the checklist every change must
pass. A new feature or config key is only done when the code, tests, example config,
README, website docs, landing page and packaging that describe it are updated in the same
pull request. AI coding agents read the same file (`CLAUDE.md` points to it).

## License

Apache-2.0, see [LICENSE](LICENSE).
