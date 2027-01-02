# AGENTS.md

How to work on monaitoring: what lives where, how to build and test it, the conventions the
code follows, and the checklist every change must pass. It is written for AI coding agents
and for people alike. `CLAUDE.md` only points here, so keep everything in this one file.

**The rule that matters most:** a change is not done until every place that describes it
is updated in the same pull request: code, tests, the example config, the website docs,
the website landing page, packaging (Nix, container, systemd), the design doc and, when its
short summary changes, the README. See [Definition of done](#definition-of-done-change-checklist).

**Where user documentation goes:** details (every key, default, behaviour, install step,
table) go in the website docs: the page of the topic in `website/docs/`. `README.md` is a short landing
page for the repository and PyPI: the pitch, the feature bullets, the quick start per
install method, a minimal config, the list of links to the docs, the status and the
license. It changes only when one of those changes. Links in it are absolute (`https://`),
so they work on GitHub and PyPI.

## Project overview

monaitoring is an open-source (Apache-2.0) monitor for a single Linux host. Detectors
(plain code, no AI) turn sources such as systemd, the journal, HTTP probes, DNS, containers,
resources, TLS and the network into *signals*; the incident engine folds signals into one
incident per watched thing and notifies once per problem, with a few reminders (Slack, Teams,
Telegram, email, ntfy and more; on-call tools such as PagerDuty and incident.io; Apprise; webhook).
Optionally a model diagnoses every incident from a redacted evidence bundle (tier 1), and a
stronger model with read-only tools can escalate (tier 2). A React dashboard is built into
the Python package and served on the API port (9130).

- Backend: Python 3.12+, FastAPI + uvicorn, pydantic v2, SQLite (WAL), httpx, dbus-fast.
- Frontend: React 19, TypeScript, Vite, Tailwind CSS v4, react-router.
- Packaging: wheel (PyPI), container image (GHCR), Nix flake with a NixOS module.
- Website: plain HTML/CSS/JS on Azure Static Web Apps.

The design and its reasoning are in
[`docs/design.md`](docs/design.md).
Read the relevant section before changing behaviour.

## Repository map

| Path | What it is |
| --- | --- |
| `src/monaitoring/` | The Python package (layout: `uv_build`, `src/`). |
| `src/monaitoring/config.py` | The whole YAML config schema (pydantic). Every key has a default. |
| `src/monaitoring/files.py` | Bounded reading of files the config names (a regular file only, no waiting). Every file that holds a secret is read through it. |
| `src/monaitoring/short_forms.py` | Turns short ways of writing a value into the long way before pydantic checks it: empty sections, one value for a list, `90%`, `5m`, `14d`. |
| `src/monaitoring/config_errors.py` | Reads the config file and words its mistakes: line numbers, unknown and doubled keys, YAML and value errors. No message may show a value from the file. |
| `src/monaitoring/app.py` | `Monitor` (wires detectors, engine, notifiers, diagnosis) and the FastAPI app with every `/api/...` route. |
| `src/monaitoring/cli.py` | `monaitoring run`, `demo`, `check-config`, `eval`, `health`, `report`, `pause`, `resume`, `backup`, `restore`, `gen-token`, `install-service`, `doctor`. |
| `src/monaitoring/demo.py` | `monaitoring demo`: the API and dashboard on made-up data, without detectors, clients, notifiers or models. **A new field or route that a page shows also gets a value here** (`tests/test_demo.py` opens every route). |
| `src/monaitoring/connection.py` | Is the internet there, and the first broken step (link, route, router, provider): one look shared by the network detector and the website and DNS checks. No database, no signals. `cables.py` watches the wired card of the default route. Tests in `tests/test_connection.py`, one of them in network namespaces (`tests/data/closed_network.py`). |
| `src/monaitoring/detectors/publicname.py` | Whether the names in `detectors.network.public_names` still point to this home (source `address`). The addresses of the owner go into the message only: no log line, nothing for a model. Tests in `tests/test_publicname.py`. |
| `src/monaitoring/detectors/domains.py` | Expiry of the names in `detectors.domains.names`: the answers of the public registries over RDAP (https only, the server of each ending from IANA's list, read weekly), the severity steps and the state in `meta`. Tests in `tests/test_domains.py`. |
| `src/monaitoring/tailscale.py` | The one read of the status of `tailscaled` over its socket, for `detectors/vpn.py`. Nothing else of the answer than state, online and key expiry may leave it. No test may reach the real one (`conftest.py`; a test that starts the program as its own process switches it off). Tests in `tests/test_vpn.py`. |
| `src/monaitoring/references.py` | What the config names outside itself (files, folders, programs, extras): `check_references()` for `check-config`, `run` and Settings, and giving up root for `check-config`. A problem's `text` never holds a config value. |
| `src/monaitoring/fetch.py` | `fetch()`: one HTTP request with a hard limit on total time and body size. Use it to read from any address the user configured; httpx's own timeout is per read, so it never ends an endless reply. It keeps cookies only for the redirects of one call. |
| `src/monaitoring/clients.py` | The only place that makes HTTP clients (`new_client()`, no stored cookies; a test enforces it). The app has three: `checks` (probes, `http_check`, discovery, registry check; no keep-alive, sends the monaitoring user agent), `send` (notifiers, heartbeat, pull requests) and `ai` (model provider). |
| `src/monaitoring/trust.py` | Which certificate authorities are trusted: those of this computer plus `certifi`, the same for every connection. `trust_context()` for a new TLS context, `refusal()` for the words when a certificate is refused, `lax_context()` for the websites with `tls: ignore`. Never call `ssl.create_default_context()` for a client elsewhere (a test enforces it). |
| `src/monaitoring/redact.py`, `scrub.py` | Secrets are removed at the entrance (`Monitor.emit()`; text that does not pass it is redacted where it is made). `scrub.py` cleans rows of older versions, once per migration that sets its mark (add one when the rules find more). |
| `src/monaitoring/listener.py`, `hosts.py` | The sockets monaitoring listens on (`server.listen`, the extra `127.0.0.1`), and which `Host` names are answered. |
| `src/monaitoring/crashrules.py` | What the log says about crashes of the computer, programs, kernel and hardware: rules and reading of lines, no I/O. Used by `detectors/crashes.py` and the journal detector. |
| `src/monaitoring/engine.py` | Incident engine: signals to incidents, reopen, flapping, cause folding, one incident per service. |
| `src/monaitoring/topology.py` | Which service a container, unit, log or probe belongs to (pure, no I/O; fed by the detectors and by `listeners.py`). Tests in `tests/test_topology.py` and `tests/test_engine_services.py`. |
| `src/monaitoring/listeners.py`, `websites.py` | Which unit listens on which port (netlink, remembered in `meta`), and the pieces of evidence about a broken website (page text, proxy lines, renewal unit). Tests in `tests/test_listeners.py`, `tests/test_evidence_websites.py`, `tests/test_tls.py`. |
| `src/monaitoring/settle.py` | Settle periods: boot and NixOS rebuild watchers (pluggable `HostWatcher`), the quiet window the engine asks about, incident attribution, the pause a person starts, and the quiet hours (`notify_rules.quiet_hours`, read from the clock, never stored). Tests in `tests/test_settle.py` and `tests/test_pause.py`; they point the watchers at temp dirs (the `conftest.py` autouse fixture keeps the real `/proc` and `/run/current-system` out of every other test). |
| `src/monaitoring/jobs.py`, `jobwrap.py`, `joboutput.py` | Jobs that are expected to report (backups): judging them, the `monaitoring job` wrapper (standard library only, the command comes first) and cleaning its output. Tests in `tests/test_jobs.py`, `tests/test_jobwrap.py`. |
| `src/monaitoring/detectors/checks.py`, `detectors/checkfiles.py`, `src/monaitoring/promtext.py` | Your own checks (`checks:`): the result files in `checks.dir` (`checkfiles.py`: folder rights, names, sizes, the reason a look failed), the Prometheus text read from exporters (`promtext.py`, no third-party parser), and the detector that turns both into signals. `examples/checks/` holds three scripts that write result files. Tests in `tests/test_checks.py`. |
| `src/monaitoring/detectors/` | One module per detector; `__init__.py` defines the `Detector` protocol and its contract. |
| `src/monaitoring/logsources.py`, `logpatterns.py` | For the journal detector: the name of what wrote a log line, and which lines count as the same kind of line. |
| `src/monaitoring/memstat.py`, `memusers.py`, `oomkills.py` | Memory facts without root: swap and pressure (PSI) from `/proc`, the biggest users as words for a message, and the lines about kills in the journal (with the kernel's `oom-kill:` line and table of processes). Every reader takes the folder as an argument, so tests use a fake `/proc`. |
| `src/monaitoring/mounts.py`, `disks.py` | Which disks are watched and under which names (from the mount tables, without asking a disk), their free space in threads that may hang, and the one function that says when a disk is a problem. Tests in `tests/test_disks.py` with made-up mount tables. |
| `src/monaitoring/usage.py`, `diskusage.py` | Who uses memory, processor and disk (one walk of `/sys/fs/cgroup`, read only on demand, never a process's command line), and what takes the space on a watched disk. Tests in `tests/test_usage*.py` and `tests/test_diskusage.py`. |
| `src/monaitoring/volumes.py` | RAID, ZFS, Btrfs and ext4 counters from `/sys` and `/proc/spl`, read in one thread that may hang, and the patterns of the kernel's and `zed`'s lines. `detectors/storage.py` alerts; the journal detector leaves the same lines out. Tests in `tests/test_storage.py` with made-up folders. |
| `src/monaitoring/gpu.py`, `gpu_sysfs.py`, `onethread.py` | Graphics cards: NVIDIA by `nvidia-smi` (PATH, then NixOS's profile) with its states, the words for each failure and the Xid line; AMD and Intel from `/sys`; the one shared `GpuReader`. `onethread.py`: a read that may block for ever, in a thread of its own. `detectors/gpu.py` alerts. Tests in `tests/test_gpu.py`. |
| `src/monaitoring/notifiers/` | `__init__.py`: message rendering, ntfy/Gotify/Apprise/webhook, `build_notifiers`, the delivery outbox. `base.py`: `Message`, the `Notifier` protocol, `NotifierError`, error scrubbing, per-incident keys. `oncall.py`: PagerDuty, incident.io, JSM, Splunk On-Call (`pages = True`). `chat.py`: Slack, Discord, Teams, Telegram, Pushover, Matrix. `smtp.py`: email. `channel.py`: the rest of a failing channel and the limit around a send. `thread.py`: the one thread of a blocking sender. |
| `src/monaitoring/notifier_ids.py` | Notifier names, the keyed fingerprint of an entry, and matching the entries of the last run to the config, so that stored messages follow their notifier (`Store.sync_notifiers`). |
| `src/monaitoring/evidence.py`, `diagnosis.py`, `together.py`, `providers.py`, `openai_shapes.py`, `context_window.py`, `model_errors.py`, `tools.py`, `reach.py` | AI diagnosis: evidence bundle and what of it fits a model, quote check, one question about many problems, model providers and their context window, read-only tools and what `http_check` and `dns_check` may reach. |
| `src/monaitoring/aiuse.py` | The daily limit of the first AI, what the AI used (table `ai_use`), the estimate of the money and the digest line. Tests in `tests/test_ai_limit.py`. |
| `src/monaitoring/evaluate.py`, `evals/` | `monaitoring eval`: one YAML file per made-up incident with its evidence and the known answer, and the plain-code scoring. It asks through `diagnosis.ask_fitted()`, like a real first diagnosis. Cases hold only made-up names and documentation addresses. Tests in `tests/test_eval.py`. |
| `src/monaitoring/owner.py` | What the owner says about a problem ("Was this right?", "What was it?"): the "Last time" line of page and message, and the `owner_answers` part of the evidence. Tests in `tests/test_owner.py`. |
| `src/monaitoring/metrics.py` | Prometheus / OpenMetrics metrics on `GET /metrics` (`metrics.enabled`). A new metric goes here and into the docs catalogue (`#metrics`); labels only take config- or code-bounded values. |
| `src/monaitoring/nixos_repo.py`, `forges.py` | The linked NixOS configuration repository (`nixos:`): checkout, the `nixos_*` tools, and the opt-in pull requests (any tier in `nixos.pr_tiers`) through the GitHub, GitLab and Gitea/Forgejo APIs. Tests in `tests/test_nixos_repo.py`. |
| `src/monaitoring/jobfiles.py`, `joblooks.py` | The newest file of a job with `files:` (`jobs:`): the walk of the pattern (no thread, no clock), and the looks in one thread per job, started by the detector `jobs`. |
| `src/monaitoring/images.py` | The Images page (`images:`): image list and recreate-needed from the container API, the opt-in registry check (manifest digest by HEAD, tag lists for newer versions; anonymous tokens; build dates of newer majors), cached in the `image_checks` and `image_dates` tables. Tests in `tests/test_images.py`. |
| `src/monaitoring/newversion.py` | The notice of a newer release (`detectors.upkeep.new_version`, off by default): one question a day to the GitHub API, shown on Settings, in the daily summary and in What is watched. Tests in `tests/test_newversion.py`. |
| `src/monaitoring/selfwatch.py` | monaitoring watches its own checks and loops: time limits, when one counts as broken, restarting a loop. A new detector or loop needs a name in `CANNOT`. Tests in `tests/test_selfwatch.py`. |
| `src/monaitoring/coverage.py` | What is watched and what is not (`GET /api/coverage`, the card in Settings and the line on the overview). Only reads what the checks know: no request, process or file. Tests in `tests/test_coverage.py`. |
| `src/monaitoring/watchdog.py` | The systemd watchdog thread (`WatchdogSec=` in the unit and the Nix module). Tests in `tests/test_watchdog.py`. |
| `src/monaitoring/storage_alarm.py` | The alert sent without the database when it cannot be written (full disk, read-only, moved, damaged). Tests in `tests/test_store_unwritable.py`. |
| `src/monaitoring/backup.py` | `monaitoring backup` and `restore`: the database and key files in one `.tar.gz`, the lock on the state folder, and finishing an interrupted restore. Tests in `tests/test_cli.py`. |
| `src/monaitoring/sensors.py` | Temperatures and fans from `/sys/class/hwmon`, each chip read in a thread of its own; keys that stay the same after a reboot. `detectors/sensors.py` holds the rules (source `heat`). Tests in `tests/test_sensors.py` with made-up folders. |
| `src/monaitoring/powerhold.py` | One message for a power failure: what outside the computer fails while on battery waits. Tests in `tests/test_power.py`. |
| `src/monaitoring/ups.py` | The two read-only clients for a UPS: NUT and apcupsd (`detectors/power.py`, which also watches a laptop battery through `detectors/battery.py`). Tests in `tests/test_power.py`. |
| `src/monaitoring/detectors/user_units.py` | Services of normal users (`systemctl --user`), read from what each user's systemd writes into the log; logind says who lingers. Source `systemd-user`, so that the system's systemd is never asked about them. Tests in `tests/test_user_units.py`. |
| `src/monaitoring/detectors/accounts.py` | New users and administrator rights from `/etc/passwd` and `/etc/group`; an event like a login (`HAPPENINGS` in `models.py`). Tests in `tests/test_accounts.py` with made-up files. |
| `src/monaitoring/clock.py`, `restart.py` | What is known about the clock (systemd-timedated and the `Date` header of every answer, fed by the hook in `clients.py`) and whether a restart is needed (files and package logs). `updates.py` asks `apt-get -s` or `dnf -C` which updates wait. `detectors/upkeep.py` holds the rules and the end of support. Tests in `tests/test_upkeep.py` and `tests/test_updates.py`. |
| `src/monaitoring/drives.py` | What drives say about their health (UDisks2 on the system bus, read only) and their names and folders; `detectors/drives.py` holds the rules. Tests in `tests/test_drives.py`. |
| `src/monaitoring/history.py` | The short history of the values of the host (`history:`): minute rows from `vitals_forever`, summed up to 10 minutes and hours, `GET /api/host/history`, and the evidence part `trend`. Tests in `tests/test_history.py`. |
| `src/monaitoring/message_links.py` | The signed "Seen" and "Mute 8 h" links in messages, their rules and their small page (route `/a/...`). The only way to change something without a login: keep what one link can do that small. |
| `src/monaitoring/dashboard_checks.py` | Checks added in the dashboard (websites, ports, pings, DNS names; table `dashboard_checks`): the merge into the config (the file wins), the fields the dashboard may write, the operations of `/api/checks`, and the one-check test. Tests in `tests/test_dashboard_checks.py`. Page: `frontend/src/pages/checks.tsx`. |
| `src/monaitoring/store.py` | SQLite store; schema versioned with `PRAGMA user_version` and the `MIGRATIONS` list. |
| `src/monaitoring/models.py` | Shared pydantic data shapes (`Signal`, `Incident`, ...). |
| `src/monaitoring/web/` | Dashboard build output. Generated by `npm run build`, **not in git**. |
| `frontend/` | Dashboard source. `src/lib/types.ts` mirrors the public API; `src/index.css` holds the theme variables. Routes are in `src/routes.tsx`. |
| `frontend/tests/` | Dashboard tests (Vitest, Testing Library, jsdom). `support.tsx` runs the real routes against a fake API. |
| `tests/` | pytest suite. `conftest.py` runs the app under a real uvicorn server. |
| `examples/monaitoring.yaml` | The annotated example config. Doubles as the dev config. Safe unchanged: nothing that sends or probes is active (`##` explains, `#` is a setting; removing that `#` keeps the YAML valid, which `tests/test_config.py` checks). |
| `src/monaitoring/data/` | Files that the program installs: `systemd/` (hardened units, the `OnFailure=` drop-in, sysusers file; the masks are made by the code) and `monaitoring.yaml`, a link to `examples/monaitoring.yaml`, so that there is one copy. |
| `src/monaitoring/service_install.py` | `monaitoring install-service`, the only code that writes outside of the data folder; run by a person as root, never by the service. Tests in `tests/test_service_install.py`. |
| `src/monaitoring/setup_guide.py` | `monaitoring init`: the four questions, then the steps of `install-service` (or only files with `--config`; NixOS and the image only get text to copy). Every question's text is in class `T`; never imported by the service. Tests in `tests/test_setup_guide.py` run whole sessions in a pseudo terminal (`tests/init_session.py`). |
| `src/monaitoring/doctor.py` | `monaitoring doctor`: looks at an installation and prints what is wrong. Only reads; never imported by the service. Without `--details` the output is pasted into public bug reports, so it may hold no name, path, address or config value: build texts from our own words, and add a word-marker test in `tests/test_doctor.py` for anything new. Coverage areas are read from `/api/coverage?names=0`, so a new detector needs nothing extra here (a name put into an area's text goes through `_names()`). |
| `packaging/linux/` | The `.deb` and `.rpm`: `build.sh WHEEL FOLDER` (own Python, the versions of `uv.lock`, a pinned nfpm), `nfpm.yaml` and the scripts of the package. They hold only the program; user, config and units come from `install-service`. Tried by `.github/scripts/systemd-install.sh IMAGE FOLDER`; script rules in `tests/test_packages.py`. `install.sh` is the one command of the docs (a file of each release, not part of the packages); tests in `tests/test_install_script.py`. |
| `packaging/container/` | `compose.yaml` (host networking, read-only mounts, socket proxy), the image's default `config.yaml`, `start-test.sh` and `config/` (empty in git: where a user's `config.yaml` goes). Its steps are in the docs (`#install-container`). |
| `Containerfile` | Multi-stage image: dashboard, then Python venv, then a slim runtime. |
| `flake.nix`, `nix/package.nix`, `nix/module.nix`, `nix/test.nix`, `nix/eval-test.nix` | Nix package, NixOS module (`services.monaitoring`), its VM test, and a module evaluation test (no VM: generated YAML, PATH, units). |
| `scripts/screenshots.mjs` | Makes the pictures in `website/assets/` from the demo (see [Pictures](#pictures)). |
| `website/` | Product website (`index.html`), the docs (`docs/<page>/index.html`, one page for each topic; `docs/index.html` is the start) and the guides (`docs/guides/index.html`). Header and footer are written out in every page; keep them in step. `assets/docs-nav.js` is the list on the left, `assets/docs-ids.js` the map of old `/docs/#...` addresses (written by the check). No build step. CI runs the `<pre id="install-...">` blocks of `docs/systemd/`, the `id="container-...">` blocks of `docs/container/`, and the `id="systemd-backup"`, `systemd-restore` and `container-<engine>-backup/restore/update/remove/remove-data` blocks of `docs/upkeep/` (`.github/scripts/`). |
| `scripts/check_docs.py` | Checks the docs: links, ids, the list on the left, the map of old addresses, settings and defaults, YAML examples, API routes, commands, length. Runs in CI; tests in `tests/test_check_docs.py`. `tests/docs_pages.py` gives tests all pages as one text. |
| `.github/workflows/` | `ci.yml` (tests, dashboard, Nix checks and build, proxy examples, compose and image start tests, `all-green`), `nixos.yml` (the NixOS VM test), `newest.yml` (tests with the newest packages), `install.yml` (the systemd install of the docs, see [Systemd install](#systemd-install)), `release.yml` (publishes on `v*` tags, see [Release](#release)), `website.yml` (Azure deploy). See [Workflows](#workflows). |
| `README.md` | Short landing page (pitch, features, quick start, links to the docs). Also the PyPI description, so links are absolute. |
| `docs/design.md` | Design doc: goals, architecture, decisions, milestones. |
| `CONTRIBUTING.md` | One page for people: report a problem, ask a question, run from source, send a change. Details stay here. |
| `.github/ISSUE_TEMPLATE/`, `.github/DISCUSSION_TEMPLATE/` | Issue forms and the links beside them; the form for a question in Discussions (its file is named after the category, `q-a`). GitHub shows an invalid form as nothing, so `tests/test_github_files.py` checks them. |
| `.github/pull_request_template.md`, `.github/release.yml` | What a pull request is asked, and how the release page sorts pull requests by label. |
| `SECURITY.md` | How to report a security problem and what counts as one. At most 25 lines. |
| `.github/dependabot.yml` | Monthly updates of dependencies, see [Dependabot](#dependabot). |
| `.gitleaksignore` | Made-up values in old commits that the search for secrets may pass, see [Secrets](#secrets). |

## Development setup

The tools are `uv` (Python), Node 22 (dashboard) and Nix (package, module, VM test). The
flake has a dev shell with all three:

```sh
nix develop          # uv, nodejs_22, python312
```

Without the dev shell, Node is often not on `PATH`; run npm through Nix instead:

```sh
nix shell nixpkgs#nodejs_22 -c npm run build
```

Install the Python environment (creates `.venv/`, includes the `dev` group):

```sh
uv sync
```

## Build, run and test

Run all of these before you push. CI (`.github/workflows/ci.yml`) runs them too, on
Python 3.12 to 3.15. It also builds the dashboard, checks the NixOS module and builds the
Nix package (not the VM test, see [Workflows](#workflows)), starts the compose file's socket
proxy to check it opens no port (`.github/scripts/compose-ports.sh`), and runs the container
steps of the docs with Docker and with Podman (`.github/scripts/compose-install.sh`; the
`<pre id="container-...">` blocks are run as they are).

### Workflows

- `ci.yml` runs on every pull request and every push to `main`. Its last job, `all-green`,
  fails when any other job did not succeed. **A new job in `ci.yml` goes into the `needs` of
  `all-green`.**
- The test job sets `UV_PYTHON`. Without it `uv run` takes the Python of `.python-version`,
  whatever `uv sync --python` was told. To try another version here:
  `UV_PYTHON=3.15 uv run pytest`.
- `nixos.yml` runs the VM test on pull requests that touch the module or the program, on
  every push to `main`, once a week and by hand. It is **not a required check**: look at it
  when it runs.
- `newest.yml` runs once a week and by hand: `ruff`, `mypy`, `pytest` and the dashboard with
  the newest versions that `pyproject.toml` and `package.json` allow. Nothing is saved. The
  page of a run lists the versions that differ from the lock files.
- Every job has `timeout-minutes` (`tests/test_packaging.py` checks it), and every workflow
  has `permissions: contents: read`.
- A new push to a pull request ends the run of the push before. A run on `main` or for a tag
  is never ended.

### Backend

```sh
uv run ruff check .                 # lint (E, F, I, UP, B, ASYNC; line length 100)
uv run ruff format --check .        # formatting; fix with: uv run ruff format .
uv run mypy                         # strict, over src/
.github/scripts/tests.sh            # whole suite, a part per processor at the same time: 1 to 3 minutes
uv run pytest                       # the same, one test after the other: about 7 minutes
uv run pytest tests/test_detectors.py -k dns    # a subset
# The reverse proxy examples of the docs with the real programs (skipped without them):
nix shell --inputs-from . nixpkgs#caddy nixpkgs#nginx nixpkgs#traefik nixpkgs#openssl -c uv run pytest tests/test_proxy_examples.py
uv run monaitoring check-config examples/monaitoring.yaml
uv run monaitoring run --config examples/monaitoring.yaml --state-dir ./state
```

If the start waits and says "pre-release version", delete `./state` (until the first release the
schema may change without a migration).

### Dashboard

```sh
cd frontend
npm ci
npm run build        # tsc -b, then vite build into ../src/monaitoring/web
npm run typecheck    # types only
npm test             # types of the tests, then Vitest (tests/); CI runs it
npm run dev          # hot reload; proxies /api to MONAITORING_URL (default :9130)
```

Without a build, `/` answers 503 with a hint; the API works either way. There is no ESLint
or Prettier config: **do not run Prettier** (or any formatter) over `frontend/` or
`website/`, it would rewrite every file. Match the surrounding style by hand.

### Nix

```sh
nix build .#monaitoring -L                       # the package, dashboard included (CI runs this)
nix build .#checks.x86_64-linux.module -L        # NixOS VM test: fails a unit, expects the incident (nixos.yml)
nix build .#checks.x86_64-linux.module-eval -L   # no VM: claude-code wiring, config check; builds the package once (CI)
nix flake check                                  # all checks
```

- Nix only sees files that git knows about. After creating a file, run `git add -N <file>`
  (or `git add`) before any `nix build`, or the build will not find it.
- After touching `nix/module.nix` or `nix/test.nix`, run the VM test and `module-eval`.
  Anything the module derives from options (injected settings keys, PATH, units) gets an
  assertion in `nix/eval-test.nix`.
- After changing `frontend/package-lock.json`, update `npmDepsHash` in `nix/package.nix`:
  `nix run nixpkgs#prefetch-npm-deps -- frontend/package-lock.json`. CI's `nix` job fails
  otherwise.
- Programs monaitoring itself runs (git, for `nixos:`) go into `makeWrapperArgs` in
  `nix/package.nix` (and the `Containerfile`), not onto the unit's PATH by module option:
  the module cannot see what a `configFile` holds. Optional host tools the user brings
  (claude-code) stay on `services.monaitoring.path`. `nvidia-smi` needs no entry: it is
  found in `/run/current-system/sw/bin`, which always fits the running driver.
- `nix/package.nix` lists the Python dependencies by hand. A new dependency in
  `pyproject.toml` must be added there too (`dependencies` or `optional-dependencies`).
- The package's source is a fileset of `pyproject.toml`, `README.md`, `LICENSE` and `src/`.
  A new file the build needs outside those must be added to the fileset.
- `flake.nix`, `nix/module.nix` and `nix/package.nix` are formatted with `nixfmt`
  (`nix run nixpkgs#nixfmt -- --check flake.nix nix/module.nix nix/package.nix`). Keep
  them that way (CI checks it); do not reformat `nix/test.nix` wholesale.
- CI also evaluates the VM test without running it. The test configures no Claude Code CLI
  (`claudePackage = null`): `pkgs.claude-code` is unfree.

### Container

```sh
podman build -t monaitoring -f Containerfile .
DOCKER=podman packaging/container/start-test.sh monaitoring   # starts it and checks it
# compose asks for the group of the log, once, in packaging/container/.env (docs):
sudo podman compose -f packaging/container/compose.yaml up -d
```

The start test runs the image read-only, without capabilities or network, and calls
`monaitoring health`, `--help`, git and journalctl in it. CI runs it on every pull request,
and `release.yml` runs it on both platforms before anything is published. A program the image
needs gets a line in the script.

The image installs the `anthropic` and `apprise` extras. A new optional extra that should
ship in the image must be added to both `uv sync` lines in the `Containerfile`.

### Systemd install

`.github/scripts/systemd-install.sh IMAGE WHEEL` runs the commands of the docs (the
`<pre id="install-...">` blocks of `#install-systemd` and `#onfailure`) as a normal user
with sudo, in a container where systemd is PID 1. Only the package name is replaced by the
wheel, and `install-service` gets `--yes` (there is no terminal). The block whose last
line is `install-service` must end with it: the question would read the lines after it. It needs rootful podman, so it usually only runs in `install.yml`: on changes to the
files it tests, once a week and by hand. It depends on servers of others (images,
distribution packages, `uv`), so it is **not a required check**. Keep the block ids.
`tests/test_install_docs.py` checks the commands without a container: among others, that the
docs, the README and the landing page name one Python for the service, one that `ci.yml` tests.

### Pictures

The pictures on the website and in the README are made from `monaitoring demo`. Make them
again when a change of the dashboard shows in them, look at each one, and commit them:

```sh
cd frontend && npm ci && npm run build && cd ..
nix shell nixpkgs#nodejs_22 nixpkgs#chromium nixpkgs#libwebp -c node scripts/screenshots.mjs
```

The script uses no npm package. It gives the demo and the browser the same fixed time, so
two runs on one machine give the same files. It fails when a picture is over 200 KB or all
are over 1 MB.

### Website

```sh
uv run python -m http.server -d website     # preview at http://127.0.0.1:8000
uv run python scripts/check_docs.py          # the docs check (CI runs it); --write renews the map
```

Plain HTML/CSS/JS, no build step, same design tokens as the dashboard.
`website/staticwebapp.config.json` sets a strict CSP (`default-src 'self'`): no CDNs,
external fonts or third-party scripts. The address is `https://monaitoring.tkops.cloud`; never
link to the one that the hosting made up (`check_docs.py` refuses it), because it can change. The `website` workflow deploys to Azure Static Web
Apps on every push to `main` that touches `website/`, and gives pull requests from this
repository a preview URL (3 at a time on the free plan; others stay green without one).
It needs the secret `AZURE_STATIC_WEB_APPS_API_TOKEN`.

**The docs.** "A new feature gets as few sentences as possible in the docs:
what it does, how to turn it on, what you will see. Why it was built that way belongs in the design doc or the commit."

- **An id is the permanent address of a topic** (`/docs/#notifiers`): the program, the
  README on PyPI and bookmarks use it. Do not rename or remove one. A topic may move to
  another page; then run the check with `--write`.
- Links inside the docs name the page (`/docs/notifiers/#webhook`), or only `#webhook` on the
  same page.
- **A new page:** `website/docs/<name>/index.html` (copy the frame of another page: title,
  description, "Edit this page"), one line in `website/assets/docs-nav.js`, one line in the
  list on `docs/index.html`, then `check_docs.py --write`.
- **Length:** a page has at most 2,000 words without tables and code, no sentence over 40
  words and no paragraph or list item over 60. The README has at most 850 words. When a page
  gets too long, take something out or give a topic a page of its own.
- A YAML example must load without a warning. One that is only a part of a file, or belongs
  to another program, gets `data-check="part"` on its `<pre>`.
- **A table** needs a `<thead>` with short headings. On a phone, `site.js` shows a table that is
  too wide as a list: a block for each row, with the heading in front of each cell but the first.

## Release

The version is written in one place: `project.version` in `pyproject.toml`. The program reads
it from the installed package (a source folder that is not installed says `0+unknown`), the
Nix package reads the file, and the dashboard has no number of its own.

To release:

1. In a pull request, run `uv version 0.2.0` (it changes `pyproject.toml` and `uv.lock`). A
   test version is `0.2.0rc1`, not `0.2.0-rc1`: PyPI knows only the first form. For the first
   release, also change "from the first tagged release" and similar in the README, the docs
   and the landing page, and make the package the first install tab there.
2. Merge it. Then tag that commit of `main`: `git tag v0.2.0 && git push origin v0.2.0`.
3. Approve the `pypi` job when GitHub asks.

`release.yml` then does this, and stops at the first failure:

1. `check`: the tag is `v` plus the version, `uv.lock` agrees, the commit is on `main`.
2. `tests`: all of `ci.yml`.
3. Build, and try what was built: `wheel` and sdist, installed with `pip` in clean Python
   containers (`try`); the `.deb` and `.rpm` (`packages`, amd64 and arm64), installed, updated
   and removed on systems with systemd (`try-packages`); the `image` for amd64 and arm64, each built and started on its own
   kind of machine; both put together in a throwaway registry (`manifest`).
4. Publish: `pypi`, then `ghcr` (push, sign, then the other tags), then `github-release` (wheel,
   sdist, `.deb`, `.rpm`, `install.sh` and `SHA256SUMS`).

The image gets the tag of its version. `0.2` and `latest` are added only when no higher
normal version has a git tag, and never for a test version (`.github/scripts/release.py`).

A dry run does steps 1 to 3 and publishes nothing: start the workflow by hand
(*Actions*, *release*, *Run workflow*). A pull request that touches the release gets one too,
without `tests`, because `ci.yml` runs there anyway.

When a job fails:

- **Before `pypi` published:** nothing is public. Fix it on `main`, delete the tag
  (`git push origin :v0.2.0; git tag -d v0.2.0`) and tag again. Delete the tag even if you
  give the version up: a tag that stays keeps lower versions from becoming `latest`.
- **`pypi`, `ghcr` or `github-release`, for a passing reason:** press *Re-run failed jobs*
  (GitHub allows it for 30 days). The files of the run are still there and nothing is built
  again. PyPI accepts a file it already has when it is exactly the same. If a half-made
  release page is left over, delete the page (not the tag) first.
- **After `pypi` published, and the fix needs a change in the repository:** a re-run uses the
  old workflow. A version on PyPI cannot be replaced, so release the next one.

Once, by the owner, **before the first tag**:

- On pypi.org, add a *pending trusted publisher*: project `monaitoring`, this repository,
  workflow `release.yml`, environment `pypi`. It does not reserve the name until the first
  upload.
- In the repository settings, create the environment `pypi` with yourself as required
  reviewer. Without this, GitHub creates it by itself on the first run, with no approval.
- After the first push, set the container package `monaitoring` to *public* (it starts
  private, and `podman pull` answers "denied").

There is no CHANGELOG file. The release page lists the merged pull requests, sorted by label
(`.github/release.yml`). Describe user-visible changes in the pull request; do not create a
changelog unless asked.

The `v*` tag also makes a GitHub release (the `github-release` job of `release.yml`). The
notice of `detectors.upkeep.new_version` reads the latest GitHub release, so it shows a newer
version only once the tag and that release both exist.

## Secrets

CI (job `nix`) searches every commit for passwords, keys and tokens with `gitleaks`. Do the
same before you push. It reads commits only, so commit first:

```sh
nix run --inputs-from . nixpkgs#gitleaks -- git --redact --verbose --log-opts="--full-history HEAD"
```

- A made-up value in a test starts with `made-up-`, so nobody can take it for real.
- Where a test needs a value that looks real (also `curl -u name:made-up-...`), put
  `# gitleaks:allow` at the end of its line. GitHub's push protection does not read that
  comment: a value shaped like a token of a known service is built from pieces.
- The comment must be in the commit that adds the value. A later commit does not help,
  neither does removing the value: change the commit itself (amend or rebase).
- Do not add your commit to `.gitleaksignore`: its hash changes with every rebase.
- A real secret: change it at its service first. Then take it out of the commits.

## Dependabot

Once a month it opens at most one pull request for each kind of dependency
(`.github/dependabot.yml`). It leaves out new major versions, except for the actions: look
for them by hand before a release (`uv tree --outdated --depth 1`, and `npm outdated` in
`frontend/`). A package with a known security problem does not wait for that: GitHub shows an
alert at once under *Security*, *Dependabot*, and a button there opens the pull request.

CI must be green. Then, by kind:

- **Python** (`uv`): `nix/package.nix` changes only when the list of dependencies changes.
  The `nix` job can still fail: nixpkgs may be older than a new lowest version in
  `pyproject.toml`. A new range of `uv_build` needs nothing: `nix/package.nix` leaves it out.
- **npm**: put the new `npmDepsHash` into `nix/package.nix`
  (`nix run nixpkgs#prefetch-npm-deps -- frontend/package-lock.json`) and push it to
  Dependabot's branch.
- **GitHub Actions**: every action is pinned to a full commit with the version behind it
  (`tests/test_release.py` checks it); Dependabot changes both. A dry run of `release.yml`
  does not try the actions of the publishing jobs, and CI does not try the deploy of
  `website.yml` (no secret for Dependabot). Read the release notes.
- **Images**: the `image` job builds and starts the `Containerfile` and installs it with the
  steps of the docs, the `compose` job tries the socket proxy. Python and Node are changed by
  hand, together in `Containerfile`,
  `ci.yml` and `flake.nix`, and so is the minor version of HAProxy (3.4 and 3.6 get fixes
  for years, 3.5 does not). Dependabot does not see the `curl` image in
  `.github/scripts/compose-ports.sh`, nor `podman-compose` in `ci.yml`.

## Coding conventions

Observed in the code; follow them.

### Python

- `from __future__ import annotations` at the top of every module; full type hints; mypy
  strict must pass. Ruff formats and sorts imports.
- Every module starts with a docstring saying what it is for. Comments explain *why*
  (the failure mode a line prevents), not what the code does.
- Config: one pydantic class per section in `config.py`, subclassing `_Section`
  (`extra="ignore"`, `hide_input_in_errors=True`). **Every key has a safe default** and
  bounds (`Field(ge=..., le=...)`). Unknown keys warn instead of failing, so a rollback
  with a newer config still starts.
- The name of a config key says how it may be written (`short_forms.py`): `_s` takes `5m`,
  `_days` takes `14d`, `_percent` takes `90%`; end a key so only if that is what it holds. A
  list of single words (host names, units, addresses) is marked `Words`: a text with a space
  or a comma in it is then refused as several values.
- Secrets never live in the config if avoidable: use a `*_file` key (`token_file`,
  `api_key_file`, `url_file`) read at use time. Secrets never appear in logs, error text,
  the database or the public API (`/api/settings` strips them). Notifier and webhook URLs
  count as secrets. A credential folder (claude-code's `config_dir`) is only checked by
  metadata, never read by monaitoring; Settings may say *where* credentials come from
  (`credential_source` in `providers.py`), never what they are. NixOS module options that
  point at secrets are `types.str`, never `types.path`, so nothing is copied to the store.
  A seed (`credentials_seed_file`) is read, hashed and copied, never logged or written to;
  only its SHA-256 is kept. Anything that runs as root and reads a user's file (the
  `monaitoring-claude-seed` unit) refuses symlinks and other owners and reads it as that
  user (`setpriv`), so it can never be turned into a way to read other files.
- Text from outside (logs, apps, errors) is redacted before it is stored or sent. Signals
  are cleaned in `Monitor.emit()`. Anything stored another way, or cut to a length before
  `emit()`, is redacted first (`Monitor.redact`). `source` and `subject` stay as they are.
- Patterns in `redact.py` must have bounded repeats, or scan each character once: redaction
  runs on the event loop, so twice the text may only take twice the time
  (`tests/test_redact.py`).
- Detectors implement the `Detector` protocol (`name`, `interval_s`, `async check()`), and
  report `ok` for healthy subjects, not only `failing` ones (see
  `detectors/__init__.py`). A detector switches itself off when its source is missing; it
  must never crash the monitor.
- A new route is closed to people who are not logged in (`auth.read: login`) unless its path
  is in `OPEN` in `security.py`, with the reason. Put it there only when it shows no data or
  has a token of its own. A route that changes something takes `ActorDep`: the session cookie
  must never be enough for a change.
- The dashboard runs under a strict Content-Security-Policy: no scripts inside the page, no
  resources from other servers.
- Everything is read-only towards the host. The model never gets a shell; tools are fixed
  operations with every argument checked in code. Never add anything that acts on the host.
  The one exception is the program checks (`checks.commands`, `detectors/programs.py`): they
  run only with `checks.allow_commands: true`, only the programs that the config file lists,
  never from the API, the dashboard or the AI. Keep them that way.
  Two commands write to the system: `monaitoring install-service` (`service_install.py`) and
  `monaitoring init` (`setup_guide.py`, which uses its steps). A person runs them by hand, as
  root (the scripts in `packaging/linux/` run `install-service` at an update and a removal). The service never imports or calls them (a test
  checks this); keep it so.
  The `claude` CLI runs with `ISOLATION_FLAGS` (`providers.py`: no settings files, hooks,
  plugins, slash commands, CLAUDE.md or memory) in an empty working directory; keep them,
  and re-check them with a hostile config folder when the CLI changes. No secret is ever a
  program argument (every user of the machine can read those): a file or the environment.
  The one write, `nixos_propose_fix`, is opt-in (`nixos.pr_enabled`, for the tiers in
  `nixos.pr_tiers`), and only pushes a new branch and opens a pull/merge request for
  review; keep it that way (never the base branch, never a force push, one per incident
  across all tiers, the token never in a URL or log).
- Database changes: append a new step to `MIGRATIONS` in `store.py`. Do not edit a step
  that has been released.
- Optional heavy dependencies (`anthropic`, `apprise`) are extras, imported lazily.
- A new container API call (`containers.py`) also goes into
  `packaging/container/socket-proxy.cfg`, or the compose file's proxy refuses it.

### Tests

- pytest with `asyncio_mode = "auto"`: write `async def test_...` directly.
- Prefer real components over mocks: `tests/conftest.py`'s `live_server` runs the app
  under a real uvicorn server with an in-memory store, and the tests talk HTTP to it.
- The `<pre id="proxy-...">` blocks of the docs are run by `tests/test_proxy_examples.py`
  against real proxies. Change the block, not a copy in the test; CI's `nix` job runs it.
- **One test for each rule and one for each bug. No combinations of cases that take the same
  way through the code.** A bug fix comes with a test that fails without it.
- A test goes into the file of its topic, never into a file named after a review or a
  milestone. Helpers that several files use are in `tests/helpers.py`, fixtures in
  `tests/conftest.py`. Where the table does not say, it is `tests/test_<module>.py`.

| Topic | File in `tests/` |
| --- | --- |
| Incidents, one service's symptoms | `test_engine.py`, `test_engine_services.py` |
| Detectors (HTTP, DNS, pressure, ...) | `test_detectors.py` |
| systemd units, crash loops, the `OnFailure=` hook | `test_units.py`; mounts and sockets `test_unit_kinds.py`, `test_timers.py` |
| Website, TCP port and ping checks | `test_probes.py` |
| Certificates | `test_tls.py`; trusted authorities `test_trust.py` |
| Containers | `test_containers.py`; several engines `test_container_engines.py`; `test_container_*.py` |
| Caddy and Traefik routes, service links | `test_discovery.py` |
| System log | `test_journal.py` (reading), `test_log_noise.py` (what alerts) |
| Delivery, retries, message texts | `test_notifiers.py` |
| One notifier type, the webhook | `test_notifier_integrations.py`, `test_webhook.py` |
| Diagnosis, what the AI is sent | `test_diagnosis.py`, `test_evidence*.py`, `test_redact.py` |
| Model providers | `test_openai_*.py`, `test_anthropic_provider.py`, `test_claude_code.py` |
| The AI's read-only tools | `test_tools.py` |
| API, dashboard data | `test_api.py`, `test_dashboard.py` |
| CLI, config, database | `test_cli.py`, `test_config*.py`, `test_store.py` |
| Daily digest; heartbeat and self-watching | `test_digest.py`; `test_selfwatch.py` |
- A test that runs for more than 3 minutes ends the run and shows where every thread stands
  (`faulthandler_timeout` in `pyproject.toml`), so that a hang in CI has a name.

### Frontend

- TypeScript, function components, hooks. Imports use the `@/` alias for `src/`.
- 2-space indent, double quotes, semicolons (match the existing files; no formatter).
- A crash must never empty the page. Wrap each card in `Part` (`src/components/errors.tsx`),
  and give the card its own component: `Part` does not catch what the parent computes in its
  own render.
- A name from outside goes into a link with `encodeURIComponent` and is read back with
  `serviceName` (`src/lib/service-path.ts`), never from React Router's `*` parameter.
- UI primitives live in `src/components/ui/` (small shadcn-style components); combine
  classes with `cn()` from `src/lib/utils.ts`. Colours come from the CSS variables in
  `src/index.css`, so themes keep working; do not hard-code colours.
- Data comes from `src/lib/api.ts` and `useLiveQuery` (`src/lib/live.ts`), which refetches
  on Server-Sent Events.
- Every page works on a phone 320 px wide, in light and dark: nothing is cut off, overlaps or
  makes the page wider. Give each grid its columns (`grid-cols-1`), put tables in `Table`
  (`components/ui/table.tsx`), and wrap long text instead of cutting it (there is no hover).
  The tests have no layout, so look in a real browser at 320, 360 and 390 px with long names,
  long errors and data of the day before (times then show their date):
  `document.documentElement.scrollWidth` must equal the screen width, and
  short words must not break letter by letter.

### Docs and prose

- Plain, short sentences; say what happens and why. No marketing words in the README or
  the docs. Defaults and limits are stated with their numbers (for example "2 failed GETs
  in a row", "90 s").
- The website docs are the reference. They, the README summary and the design doc must
  agree with each other and with the code. When a number or a name changes, search for it
  everywhere (for the tool count: `grep -rn "ten tools" README.md website/ docs/`; the
  `nixos_*` tools are counted separately, as "three more" plus `nixos_propose_fix`).

### Git

- Branch from `main`; open a pull request; CI must be green.
- Give the pull request one of the labels `enhancement` (New), `bug` (Fixed) or
  `documentation`, so the release page sorts it. Without one it is under "Other changes".
- Commit subjects are short, imperative and say what changed
  ("Don't crash startup on unreachable container sockets or CA bundles").
- Never commit `src/monaitoring/web/`, `state/`, `*.db`, `.venv/`, `node_modules/` or
  `result` (all git-ignored), or any secret.

## Definition of done (change checklist)

Go through this list for **every** change. Tick what applies, and say in the pull request
why anything that looks relevant was skipped. The PR template
(`.github/pull_request_template.md`) carries the same list.

### Always

- [ ] Code, with type hints; `ruff check`, `ruff format --check`, `mypy` pass.
- [ ] Tests added or updated; the whole suite passes (`.github/scripts/tests.sh`).
- [ ] Dashboard builds (`npm run build`) and `npm test` passes if anything in `frontend/` or
      the API changed.
- [ ] A new field, page or route that the dashboard shows also has a value in the demo
      (`src/monaitoring/demo.py`); new pictures if it shows in them.
- [ ] The page of the topic in `website/docs/` describes the change: the feature section, the
      configuration reference, the API or CLI table, the troubleshooting list. This is where
      details go. `uv run python scripts/check_docs.py` passes.
- [ ] `README.md` only if its summary changed: the feature bullets (a new user-visible
      feature), the quick start, the minimal config, the docs link table (a new docs
      section worth linking), or **Status** (the release state). It says what somebody
      needs to decide whether to try it. One more detector or option is one more word in a
      bullet, or nothing. `check_docs.py` limits its length.
- [ ] `website/index.html` (landing page) still tells the truth: the feature cards, the
      "how it works" steps, the install tabs and the example config. A card has at most
      four short sentences: a new feature takes the place of a less important one.
- [ ] The design doc, if the change alters a decision, the architecture, a requirement or
      a milestone, or departs from what the design says.
- [ ] This file (`AGENTS.md`), if the change alters the layout, the commands, a convention
      or this checklist.

### A new or changed config key

- [ ] `src/monaitoring/config.py`: field with a safe default and bounds (every number has a
      lower and an upper one, `tests/test_config_limits.py` checks it); secrets as a
      `*_file` key; kept out of `/api/settings` if secret. A key that can make another one
      useless gets a warning in `references.py` (`windows`).
- [ ] `tests/test_config.py`: default, validation, and the unknown-key warning still right.
- [ ] A key that names a file, folder or program: its check in `references.py`, and its line
      in `tests/test_references.py` (a test fails for a `Path` key without one).
- [ ] `examples/monaitoring.yaml`: a commented example with a one-line explanation.
- [ ] `packaging/container/config.yaml` if the container needs a different default.
- [ ] The docs feature section and the configuration reference (`#cfg-server`, `#cfg-probes`, `#cfg-detectors`, `#cfg-discovery`, `#cfg-notify`,
      `#cfg-settle`, `#cfg-models`, `#cfg-apps`, `#cfg-nixos`, `#cfg-other`).
- [ ] NixOS: `services.monaitoring.settings` is free-form YAML, so plain config keys need no
      module change. Add a module option only for service-level needs (below).

### A new detector

- [ ] `src/monaitoring/detectors/<name>.py` implementing `Detector`, reporting `ok` too.
- [ ] A `sources` class attribute (the beginnings of its keys) and the class in
      `DETECTOR_CLASSES` in `app.py`; `not_watched()` when it reads things from the config, so
      that problems of removed things close (`detectors/__init__.py`;
      `tests/test_unwatched.py` checks the first two).
- [ ] A config class in `config.py`, added to `DetectorsConfig`.
- [ ] Wired into `Monitor` in `app.py`; switches itself off when its source is missing.
- [ ] A name people understand in `CANNOT` in `selfwatch.py` (a test checks this).
- [ ] An area in `coverage.py` (`AREAS`, `DETECTOR_AREAS`; a test checks this) that says when
      it is watched and why not, and a value for it in `demo.py`.
- [ ] Tests in `tests/test_detectors.py` (opens, clears, source missing).
- [ ] Docs `#detectors` table and `#cfg-detectors`; landing page "Finds problems by
      itself" card; example config line; the README **What it does** bullet if the list
      of sources there changes.
- [ ] Host access it needs, in every install method: `src/monaitoring/data/systemd/*.service`
      (hardening, `SupplementaryGroups`), `nix/module.nix` (the shared `hardening` set,
      `extraGroups`, `path`), `packaging/container/compose.yaml` (read-only mounts) and
      the `Containerfile` (runtime packages). Keep the systemd unit and the Nix module in
      step with each other.

### A new notifier

- [ ] Does `monaitoring init` (`setup_guide.py`) offer it? Only if a beginner can set it up
      with one or two values; else the docs link under "something else" is enough.
- [ ] `NotifierConfig.type` literal in `config.py` (and the type's required fields in its
      validator; secrets as `*_file` keys); the class in `notifiers/oncall.py` (an on-call
      tool: `pages = True`, trigger/resolve by `incident_key()`), `notifiers/chat.py` or its
      own module, and its `build_notifiers` entry in `notifiers/__init__.py`. Failures raise
      `NotifierError` through `check_response()` / `safe_detail()`, so a 4xx is a refusal
      (`refused=True`: the message is kept and the channel rests in a slower rhythm; never
      drop a message for one answer), 5xx and 429 are retried with `Retry-After`, and the
      URL/token never appears in logs, errors or the API.
      The link to the dashboard comes from `click_url(self.cfg.base_url, message)`; add the
      type to `CHANNELS` in `tests/test_public_url.py`.
- [ ] The keys the type uses, and each new key, in `NOTIFIER_KEYS` (`references.py`).
- [ ] Tests in `tests/test_notifier_integrations.py` (or `tests/test_notifiers.py` for the
      outbox): payload shape, trigger/resolve keys, error classification, no secret in errors.
- [ ] Docs `#notifiers` (table and example), `#cfg-notify` and troubleshooting; the
      notifier list in the README **What it does** bullets; landing page "Reaches you
      where you are" card and the `#integrations` list; the design doc **Notifications** table;
      example config.
- [ ] A new Python dependency as an extra: `pyproject.toml` (then `uv lock`),
      `nix/package.nix` `optional-dependencies`, and the `Containerfile` `--extra` flags.

### A change to the prompt or the evidence

- [ ] Whoever changes the prompt (`diagnosis.py`) or what the evidence holds or looks like
      (`evidence.py` and what it calls) runs `monaitoring eval` with at least one model before
      and after, and puts both results into the pull request.
- [ ] The cases in `evals/` still have the form of the real evidence (a new or renamed part,
      a new line format); a change of the prompt raises `PROMPT_VERSION`.

### A new model provider or read-only tool

- [ ] Provider: `providers.py`, the `ModelConfig.provider` literal, tests in
      the file of the provider (see [Tests](#tests)); docs `#providers` and `#cfg-models`,
      design doc **Providers**; the README **What it does** bullet that names the providers.
- [ ] Tool: `tools.py` (`ToolBox`, argument checks in code, redacted and size-limited
      result), tests in `tests/test_tools.py`. The tool count and list appear in the
      docs (`#tools`, `#security`), the landing page and the design doc **Read-only
      tools**: update all of them (and the README if it ever names them).

### A new or changed API endpoint

- [ ] Route in `app.py`, with the right auth (read, admin action, or app token; `OPEN` in `security.py` only with a reason).
- [ ] Tests in `tests/test_api.py`.
- [ ] `frontend/src/lib/types.ts` if a response shape changed, and the dashboard pages that
      use it.
- [ ] The docs `#api` table (and the feature's docs section).

### A new CLI subcommand or flag

- [ ] `cli.py`, tests in `tests/test_cli.py`, the docs `#cli` table, and the README quick
      start if the command appears there.

### A database change

- [ ] A new step appended to `MIGRATIONS` in `store.py`; a test in `tests/test_store.py`
      that migrates an older schema.

### A dependency change

- [ ] Python: `pyproject.toml` and `uv.lock` (`uv lock`), `nix/package.nix`, and the
      `Containerfile` extras if optional.
- [ ] npm: `frontend/package.json` and `package-lock.json`, then `npmDepsHash` in
      `nix/package.nix`; `nix build .#monaitoring` passes.

### Packaging, Nix or CI changes

- [ ] `nix build .#checks.x86_64-linux.module` passes after touching `nix/module.nix` or
      `nix/test.nix`; new files are `git add -N`'d first.
- [ ] A new module option has a type, default, example and description, and is shown in
      the docs `#install-nixos` options table (the README quick start only if the minimal
      setup changes).
- [ ] Workflow changes keep `ci.yml`, `release.yml` and the docs release notes (and the
      README **Status** / quick start) in agreement. Every action is pinned to a full commit.
      `actionlint` and `zizmor .github/workflows` (both in nixpkgs) show nothing new.

- [ ] A change of `packaging/linux/`, of `service_install.py` or of the dependencies: the
      `install` and `release` workflows try the packages; look at them.

### Website-only changes

- [ ] Preview locally; check the pages that you changed, the guides and the 404 page; no
      external resources (CSP).
- [ ] Every docs link from the README (`https://.../docs/#anchor`) still resolves: an
      anchor that is renamed or removed breaks it.
- [ ] Check the preview URL the `website` workflow posts on the pull request.
