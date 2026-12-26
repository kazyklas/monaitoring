# monaitoring

AI monitoring for a single Linux host: it detects failures, explains them, and notifies you
once per problem, with a few reminders for a serious one that nobody acknowledged.

![The monaitoring dashboard with made-up data: three open incidents with their cause, and every service with its uptime](https://gray-glacier-0e522ec03.6.azurestaticapps.net/assets/overview-light.webp)

**Documentation:** <https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/>

## What it does

- **Detects** failed and crash-looping systemd services, failed mounts, sockets and timers,
  timers that no longer start their job, journal errors (only new ones send a
  message), failing websites, ports and pings,
  DNS, containers, every disk (full, read-only, hanging or missing), broken RAID and file system errors, drives about to die, a computer whose cooling fails, a power failure seen by the UPS (NUT or apcupsd), memory, swap and system pressure, graphics card heat and slowdowns, OOM kills, crashes of the computer and of programs, hardware errors, logins over SSH from a new network (if you switch it on),
  expiring TLS certificates and network loss (when the internet is gone, one message says whether it
  is the cable, the router or the provider), a wrong clock, a restart that is needed and the end
  of security updates. It watches Docker and Podman side by side and tells
  you when a container does not come back after a reboot. Plain code, no AI. Caddy and Traefik routes
  become probes on their own.
- **Watches jobs** such as backups: it tells you when one fails, hangs or does not run.
- **Folds** signals into one incident per problem (a broken service's container, unit, log
  and website check are one, and so is all that a dying drive does), with reopen, flapping
  and shared-cause handling, so you get one push per problem (and a few reminders while a
  serious one is not acknowledged). After a boot or a NixOS rebuild it stays quiet while the
  host settles, then sends one summary of what is still broken. While you work on the machine,
  one button or `monaitoring pause` does the same.
- **Diagnoses** every incident with a model you choose (local OpenAI-compatible server,
  Anthropic API, or a Claude subscription through Claude Code), from a redacted evidence
  bundle. Every quoted log line is checked against the evidence. It can explain in your
  language, and in simple words. `monaitoring eval` shows how often a model is right on 26
  made-up problems. A paid model is asked at most 50 times a day unless you say otherwise, and
  Settings shows what was used.
- **Escalates** to a stronger model with read-only tools when the first answer is unsure.
  The model never gets a shell and never acts on the host.
- **Notifies** PagerDuty, incident.io, Jira Service Management, Splunk On-Call, Slack,
  Discord, Teams, Telegram, Pushover, Matrix, email, ntfy, Gotify, Apprise or a webhook,
  through an outbox that retries for 24 h. With ntfy, Telegram, Slack, Discord and email you
  can say "seen" or "mute 8 h" from the message, without a login.
- **Shows** a live dashboard on port 9130: services, what uses the memory and the processor, how
  memory, disks and temperatures went over the last days,
  incidents with their diagnosis and evidence, container images, a follow-up chat, and a list
  of what is watched and what is not. Without an AI the page of a problem still shows the end
  of its log. A login for reading is optional (`auth.read: login`).
- **Links** your NixOS configuration repository as context, and can open a pull request
  with a proposed fix for you to review (opt-in).
- **Exports** Prometheus / OpenTelemetry metrics on `/metrics` (opt-in).
- **Backs up** its history and keys into one file with `monaitoring backup`, also while it
  runs.

## Quick start

Packages and the container image are published from the first tagged release; until then,
use NixOS or [run from source](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-source).

**Look first**, with made-up data and no setup: `uv run monaitoring demo` in a checkout with a
built dashboard ([how](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#quickstart)), or `uvx monaitoring demo` from the first tagged release.

**NixOS** ([docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-nixos))

```nix
inputs.monaitoring.url = "github:kazyklas/monaitoring";            # flake.nix
imports = [ inputs.monaitoring.nixosModules.default ];               # configuration.nix
services.monaitoring.enable = true;                                 # sends nothing yet
# services.monaitoring.settings.notify = [ { type = "ntfy"; url_file = "/run/agenix/ntfy-url"; } ];
```

After the switch, send a real test message under **Settings** in the dashboard, or with
[`check-config --send-test`](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#check).

**Container** ([docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-container))

```sh
git clone https://github.com/kazyklas/monaitoring.git && cd monaitoring/packaging/container
mkdir -p config && cp ../../examples/monaitoring.yaml config/config.yaml
echo "JOURNAL_GID=$(getent group systemd-journal | cut -d: -f3)" > .env
sudo systemd-sysusers --inline 'u monaitoring-container 9130'
sudo docker compose up -d    # Podman needs two more settings: see the docs
# send a real test message; it also finds missing files
sudo docker exec monaitoring monaitoring check-config --send-test /config/config.yaml
```

**Python package and systemd** ([docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-systemd))

```sh
curl -LsSf https://astral.sh/uv/install.sh |
  sudo env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh
# A Python of its own, and everything where the service can read it.
sudo env UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python /usr/local/bin/uv python install --no-bin 3.14
sudo env UV_PYTHON_INSTALL_DIR=/opt/monaitoring/python UV_TOOL_DIR=/opt/monaitoring/tool \
  UV_TOOL_BIN_DIR=/usr/local/bin \
  /usr/local/bin/uv tool install --managed-python --python 3.14 monaitoring
# Four questions, a test message, then the user, settings and service. It asks before it writes.
sudo /usr/local/bin/monaitoring init
```

Then open <http://127.0.0.1:9130>. In a checkout, before the first release:
`uv run monaitoring init --config config.yaml`
([get started](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#get-started)).
To write the config yourself, use `monaitoring install-service` instead of `init`.

Something not working? `monaitoring doctor` says what is wrong and what to do
([docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#doctor)).

## Minimal config

```yaml
probes:
  - name: jellyfin
    url: http://127.0.0.1:8096/health
notify:
  - type: ntfy
    url_file: /etc/monaitoring/ntfy-url     # a topic URL is a secret
models:
  default:
    provider: openai                        # any OpenAI-compatible server
    url: http://127.0.0.1:11434/v1          # local Ollama
```

Every key has a default. The annotated example is
[`examples/monaitoring.yaml`](https://github.com/kazyklas/monaitoring/blob/main/examples/monaitoring.yaml).

## Documentation

| Topic | Where |
| --- | --- |
| Get started in 5 minutes with `monaitoring init` | [#get-started](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#get-started) |
| Guides: first alert, update, back up, move, remove | [guides](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/guides/) |
| Install (NixOS, container, systemd, source) | [#install](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install) |
| Configuration reference | [#configuration](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#configuration) |
| Detectors | [#detectors](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#detectors) |
| How alerts behave | [#alerts](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#alerts) |
| AI diagnosis, tools and providers | [#ai](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#ai), [#providers](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#providers), [#eval](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#eval) |
| Claude subscription (`claude-code`) | [#claude-subscription](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#claude-subscription) |
| Notifiers | [#notifiers](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#notifiers) |
| NixOS repository and pull requests | [#nixos-repo](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#nixos-repo) |
| Container images | [#images](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#images) |
| Route discovery and service links | [#discovery](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#discovery) |
| Digest and heartbeat | [#digest](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#digest) |
| Prometheus / OpenTelemetry metrics | [#metrics](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#metrics) |
| Dashboard, HTTP API, CLI | [#dashboard](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#dashboard), [#api](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#api), [#cli](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#cli) |
| Reverse proxy | [#proxy](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#proxy) |
| Security model | [#security](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#security) |
| Troubleshooting | [#troubleshooting](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#troubleshooting) |

The design and its reasoning are in the
[design doc](https://github.com/kazyklas/monaitoring/blob/main/docs/design.md).

## Status

All milestones of the design are implemented (alerts, AI diagnosis, dashboard, tier 2 with
tools, release packaging), plus metrics, the Images page and native on-call and chat
notifiers. No release is tagged yet.

## Security

Report a security problem privately, as
[SECURITY.md](https://github.com/kazyklas/monaitoring/blob/main/SECURITY.md) says.

## Contributing

Reports and pull requests are welcome, most of all a problem that monaitoring did not
notice. [CONTRIBUTING.md](https://github.com/kazyklas/monaitoring/blob/main/CONTRIBUTING.md)
says how to report one, how to run it from source and how to send a change. Questions go to
[Discussions](https://github.com/kazyklas/monaitoring/discussions).

## License

Apache-2.0, see [LICENSE](https://github.com/kazyklas/monaitoring/blob/main/LICENSE).
