# monaitoring

AI monitoring for Linux hosts: detects failures, explains them, and notifies once per
problem. See the [design doc](<monaitoring AI monitoring for Linux hosts — design doc.md>).

**Status:** M0 (alerts first). Detection, the incident engine, ntfy and webhook
notifiers, and the systemd hook are in. AI diagnosis and the dashboard come in M1 and M2.

## Develop

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run monaitoring run --config examples/monaitoring.yaml
```

The state directory is a development artifact until the first release: if a build fails
with "pre-release version", delete the state directory (`./state` in the example config).

## How alerts behave

- One incident per watched thing (`source:subject`), however the error text changes.
- Symptoms that share a cause (for example DNS) fold into one incident.
- A failure right after recovery reopens the same incident. The second reopen within an
  hour is *flapping*: one notice, then silence until it has been stable for 30 minutes.
- A "Recovered" push waits 2 minutes, and doubles after each bounce, so your last push
  never says "recovered" while the thing is down.
- Pushes go through a database outbox and are retried with backoff for up to 24 hours, so a
  down ntfy delays an alert instead of losing it. ntfy only gets the *latest* state of an
  incident; webhooks get every event, in order. `GET /api/health` reports `degraded`, with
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
  quietly after `expire_after_s`. That is not a recovery, so nobody is told it recovered.

## Install as a systemd service

Install `monaitoring` where the service can run it. `uv tool install` puts it in
`~/.local/bin`, which the hardened units cannot use, so install it system-wide:

```sh
sudo UV_TOOL_DIR=/opt/monaitoring UV_TOOL_BIN_DIR=/usr/local/bin uv tool install monaitoring
```

(or adjust `ExecStart=` in the unit files to wherever it lives).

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

## Notifiers

`ntfy` and `webhook`. For a self-hosted ntfy with locked-down access, set `token:` to an
access token (sent as a Bearer header). Webhook and ntfy URLs are secrets: they are never
stored in error text, logs or the public API.

## License

Apache-2.0, see [LICENSE](LICENSE).
