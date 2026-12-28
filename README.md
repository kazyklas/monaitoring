# monaitoring

monaitoring watches one Linux computer. When something breaks, it tells you once, says why,
and shows the log lines that prove it.

![The monaitoring dashboard with made-up data: three open incidents with their cause, and every service with its uptime](https://gray-glacier-0e522ec03.6.azurestaticapps.net/assets/overview-light.webp)

**Documentation:** <https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/>

## What it does

- **Finds problems by itself**, with plain code and no AI: services and containers that fail,
  also those of normal users, full or dying disks, memory, heat, the internet and VPN
  connection, waiting security updates, new users and administrators, crashes, power failures and
  [more](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/checks/). You only add the
  websites and other devices that you want to watch.
- **Watches backups and other jobs.** It tells you when one fails, hangs or does not run.
- **Sends one message per problem.** A broken service, its container and its website are one
  problem, not three. After a boot it waits until the computer has settled. In quiet hours
  that you choose, only critical problems reach you.
- **Explains the problem** with an AI that you choose: a local model, the API of Anthropic,
  OpenAI and others, or your Claude subscription. It says what broke, why, and which commands
  fix it. Every log line that it quotes is checked. Without an AI you still see the log and
  the state of the computer.
- **Never changes the computer.** The AI gets no shell. Passwords and keys that monaitoring
  recognises are removed before the AI reads anything.
- **Reaches you** through ntfy, Telegram, Slack, Discord, Teams, Matrix, Pushover, Gotify,
  email, a webhook, Apprise, or an on-call tool: PagerDuty, incident.io, Jira Service
  Management, Splunk On-Call.
- **Shows everything on one page**: what runs, what is broken, what uses the memory, which
  service needs more of it than yesterday, and what is not watched.
- **Does more when you switch it on**: newer versions of your container images, logins over
  SSH from a new network, a pull request with a fix for your NixOS configuration, Prometheus
  metrics.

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

**Debian, Ubuntu, Fedora, RHEL** ([docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-package), also for the `.rpm`)

```sh
cd /tmp
wget -O monaitoring.deb https://github.com/kazyklas/monaitoring/releases/latest/download/monaitoring_$(dpkg --print-architecture).deb
sudo apt install ./monaitoring.deb
# Four questions, a test message, then the user, settings and service. It asks before it writes.
sudo monaitoring init
```

**Other systems with systemd**: [install it with `uv`](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/#install-with-uv).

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

| Topic | Page |
| --- | --- |
| Get started with `monaitoring init` | [docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/) |
| First alert, fewer messages, which AI | [guides](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/guides/) |
| Update, back up, move, remove | [upkeep](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/upkeep/) |
| Install (package, container, NixOS, source) | [install](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/install/) |
| What is watched | [websites](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/websites/), [checks](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/checks/), [disks](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/disks/), [containers](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/containers/), [jobs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/jobs/) |
| Messages: when, where, how often | [alerts](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/alerts/), [quiet hours](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/quiet/), [notifiers](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/notifiers/) |
| AI: how it works, which model, what it costs | [ai](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/ai/), [models](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/ai-models/) |
| Every setting | [config](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/config/) |
| Security, reverse proxy, login | [access](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/access/), [security](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/security/), [proxy](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/proxy/) |
| Something does not work | [troubleshooting](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/troubleshooting/) |

The design and its reasoning are in the
[design doc](https://github.com/kazyklas/monaitoring/blob/main/docs/design.md).

## Status

No release is tagged yet. Everything above works today from source and with the NixOS module.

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
