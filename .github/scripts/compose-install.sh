#!/usr/bin/env bash
# Runs the documented container install (website/docs/container/index.html, the <pre id="container-...">
# blocks) as they are, then checks what a user expects from it: a failed unit, a crashed
# container and a line in the log each open an incident, a container stopped by hand does not. After that the mistakes that used to
# end without a word: no config, a log kept only in memory, a wrong JOURNAL_GID, a user that
# the host does not know. Then backup, restore, update and remove of the upkeep page (#114). Only
# the address of the repository is replaced by this checkout, and `compose pull` in the update
# is left out: the image is only here, not in a registry.
#
# Usage: compose-install.sh docker|podman, from anywhere. Needs passwordless sudo, python3,
# curl, and the image already in root's storage under the name in compose.yaml. It changes
# how journald keeps the log and the time zone for a while: run it only on a throwaway
# machine, as CI does.
set -Eeuo pipefail

engine=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
dir=$work/monaitoring/packaging/container
image=$(grep -o 'ghcr.io/[^ ]*monaitoring:[^ ]*' "$root/packaging/container/compose.yaml")
url=http://127.0.0.1:9130
victim=monaitoring-ci-victim
unit=monaitoring-ci-fails.service
journal_moved=
zone_before=
step="reading the docs"

python3 -I - "$root/website/docs/container/index.html" "$work" "$root" "$engine" <<'PY'
import html, pathlib, re, sys

docs, work, root = pathlib.Path(sys.argv[1]).read_text(), pathlib.Path(sys.argv[2]), sys.argv[3]
engine = sys.argv[4]
names = ["get", f"{engine}-setup", f"{engine}-start", "health", f"{engine}-test"]
if engine == "docker":
    names.append("docker-configure")
upkeep = pathlib.Path(sys.argv[1]).parent.parent.joinpath("upkeep/index.html").read_text()
names += [f"{engine}-{n}" for n in ("backup", "restore", "update", "remove", "remove-data")]
for name in names:
    found = re.search(rf'<pre id="container-{name}"[^>]*>(.*?)</pre>', docs + upkeep, re.DOTALL)
    if not found:
        sys.exit(f'the docs have no <pre id="container-{name}"> block')
    text = html.unescape(found[1])
    if name == f"{engine}-update":
        pull = f"sudo {engine} compose pull\n"
        if pull not in text:
            sys.exit("the update block no longer pulls the image")
        text = text.replace(pull, "")
    if name == "get":
        address = "https://github.com/kazyklas/monaitoring.git"
        if address not in text:
            sys.exit("the first block no longer clones the repository")
        text = text.replace(address, f"{root} monaitoring")
    (work / f"{name}.sh").write_text(text + "\n")
PY

compose() { (cd "$dir" && sudo "$engine" compose "$@"); }

failed() {
  trap - ERR
  echo "::error::$engine: failed at: $step" >&2
  if [ -d "$dir" ]; then
    echo "--- .env" >&2
    cat "$dir/.env" >&2 || true
    echo "--- containers" >&2
    compose ps -a >&2 || true
    echo "--- log of monaitoring, without the requests of this script" >&2
    sudo "$engine" logs monaitoring 2>&1 | grep -v '"GET /' | tail -n 60 >&2 || true
    echo "--- log of the socket proxy" >&2
    compose logs socket-proxy >&2 || true
    echo "--- overview" >&2
    curl -sS --max-time 5 "$url/api/overview" >&2 || true
    echo >&2
  fi
  echo "--- D-Bus and AppArmor on this machine" >&2
  sudo journalctl -b --no-pager -n 15 -u dbus -u dbus-broker >&2 || true
  sudo journalctl -b --no-pager -k -g 'apparmor="DENIED"' -n 10 >&2 || true
}
cleanup() {
  [ -d "$dir" ] && compose down -v >/dev/null 2>&1
  sudo "$engine" rm -f "$victim" "$victim-stop" "$victim-port" >/dev/null 2>&1
  sudo rm -f "/etc/systemd/system/$unit"
  sudo systemctl daemon-reload
  sudo systemctl reset-failed "$unit" 2>/dev/null
  sudo userdel monaitoring-container 2>/dev/null
  [ -z "$zone_before" ] || sudo timedatectl set-timezone "$zone_before"
  restore_journal
  sudo rm -rf "$work"
}
restore_journal() {
  [ -n "$journal_moved" ] || return 0
  journal_moved=
  sudo rm -f /etc/systemd/journald.conf.d/zz-monaitoring-ci.conf
  sudo rm -rf /var/log/journal
  sudo mv "$work/journal.aside" /var/log/journal
  sudo systemctl restart systemd-journald
}
trap failed ERR
trap 'cleanup || true' EXIT

die() {
  echo "$*" >&2
  return 1
}

# run BLOCK [FOLDER]: the block of the docs, typed by the user. Its output stays in $output.
run() {
  step="the block container-$1"
  echo "=== $engine: container-$1"
  (cd "${2:-$dir}" && timeout 600 bash -euo pipefail -v "$work/$1.sh") | tee "$work/out"
  output=$(<"$work/out")
}

get() { curl -fsS --max-time 10 "$url$1"; }

# wait_for "what" COMMAND...: until the command succeeds, at most 3 minutes.
wait_for() {
  step=$1
  shift
  echo "waiting for: $step"
  local end=$((SECONDS + 180))
  until "$@" >/dev/null 2>&1; do
    [ $SECONDS -lt $end ] || die "gave up: $step"
    sleep 2
  done
}

# Captured first: `curl | grep -q` fails under pipefail when grep stops reading early.
says() {
  local answer
  answer=$(get "$1") && grep -qF -- "$2" <<<"$answer"
}
logged() {
  local log
  log=$(sudo "$engine" logs monaitoring 2>&1) && grep -qF -- "$1" <<<"$log"
}
# checks_done N: the containers detector has finished more than N checks.
checks() {
  get /metrics | awk '/^monaitoring_detector_runs_total\{detector="containers",outcome="ok"\}/ {print int($2); found=1}
    END {if (!found) print 0}'
}
checks_done() { [ "$(checks)" -gt "$1" ]; }

start() {
  compose up -d --force-recreate
  wait_for "monaitoring answers" get /api/health
}

# log_line NAME: a unit writes a line that is a known kind of trouble (`I/O error`).
log_line() {
  sudo systemd-run --wait --quiet --collect --unit="$1" /bin/sh -c "echo 'I/O error, $1'"
  wait_for "an incident for the log line of $1" says /api/incidents "$1"
}

run get "$work"
[ -f "$dir/compose.yaml" ] || die "the first block did not get the files"

step="compose without .env"
if refusal=$(compose config 2>&1); then die "compose did not ask for JOURNAL_GID"; fi
grep -q JOURNAL_GID <<<"$refusal" || die "the refusal does not name JOURNAL_GID: $refusal"

# The image is in UTC: its times and `digest.at` have to follow this computer.
zone_before=$(timedatectl show -p Timezone --value)
sudo timedatectl set-timezone Asia/Kathmandu
run "$engine-setup"
run "$engine-start"
wait_for "the time zone of the computer" logged "times are in Asia/Kathmandu, as on the computer"
run health
grep -q '"status":"ok"' <<<"$output" || die "the health answer is not ok"
run "$engine-test"
grep -qx 'no channel to test: notify is empty' <<<"$output" || die "no line about the test message"
grep -qx 'config ok' <<<"$output" || die "check-config --send-test did not say 'config ok'"
if [ "$engine" = docker ]; then
  run docker-configure
  grep -q 'config ok' <<<"$output" || die "check-config did not say 'config ok'"
fi

step="the health check of the image"
wait_for "monaitoring answers" get /api/health
sudo "$engine" exec monaitoring monaitoring health --config /config/config.yaml

# Shorter intervals and the counter of checks, so that the rest does not take for ever.
step="a config for the checks"
sudo tee "$dir/config/config.yaml" >/dev/null <<'EOF_CONFIG'
detectors:
  containers: {interval_s: 5}
  systemd: {interval_s: 5}
  journal: {interval_s: 5}
metrics: {enabled: true}
EOF_CONFIG
start

# A container that ends is reported only when monaitoring has seen it running.
step="a container that runs"
sudo "$engine" run -d --name "$victim" --entrypoint sh "$image" \
  -c 'until [ -e /tmp/fail ]; do sleep 1; done; exit 3' >/dev/null
# As PID 1 it ignores TERM, so `stop` ends it with 137.
sudo "$engine" run -d --name "$victim-stop" --entrypoint sleep "$image" 3600 >/dev/null
token=$(sudo "$engine" exec monaitoring cat /data/admin-token)
owner_says() {
  local answer
  answer=$(curl -fsS --max-time 10 -H "Authorization: Bearer $token" "$url$1") &&
    grep -qF -- "$2" <<<"$answer"
}
wait_for "the engine is used" owner_says /api/settings 'at /run/proxy/api.sock"'
if says /api/settings /run/proxy; then die "the settings name a path without a login"; fi
seen=$(checks)
wait_for "two more checks of the containers" checks_done $((seen + 1))
sudo "$engine" stop -t 1 "$victim-stop" >/dev/null
sudo "$engine" exec "$victim" touch /tmp/fail
wait_for "an incident for the crashed container" says /api/incidents "$victim: container exited"
seen=$(checks)
wait_for "two more checks of the containers" checks_done $((seen + 1))
step="no incident for the stopped container"
if says /api/incidents "$victim-stop"; then die "a container stopped by hand is reported"; fi

step="doctor in the container"
output=$(sudo "$engine" exec monaitoring monaitoring doctor) || die "doctor failed: $output"
echo "$output"
grep -qF 'ok    dashboard: answers' <<<"$output" || die "doctor does not see the dashboard"

# Docker lists no ports for a stopped container, so monaitoring reads them from the details
# (containers.py). If the list ever has them, that code is not needed: fail and tell us.
if [ "$engine" = docker ]; then
  step="the ports of a stopped container"
  sudo docker run -d --name "$victim-port" -p 127.0.0.1:18089:80 --entrypoint sleep "$image" 3600 >/dev/null
  sudo docker stop -t 1 "$victim-port" >/dev/null
  api() { sudo curl -fsS --max-time 10 --unix-socket /var/run/docker.sock "http://docker$1"; }
  api '/containers/json?all=true' >"$work/list.json"
  api "/containers/$victim-port/json" >"$work/details.json"
  python3 -I - "$work" "$victim-port" <<'PY'
import json, pathlib, sys

work, name = pathlib.Path(sys.argv[1]), "/" + sys.argv[2]
listed = json.loads((work / "list.json").read_text())
ports = next(c.get("Ports") for c in listed if name in c["Names"])
bound = json.loads((work / "details.json").read_text())["HostConfig"]["PortBindings"]
print(f"stopped container, Ports in the list: {ports}; PortBindings in the details: {bound}")
if ports:
    sys.exit("Docker lists the ports of a stopped container: reading the details is not needed")
if bound != {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18089"}]}:
    sys.exit("the details do not have the published port as monaitoring reads it")
PY
  sudo docker rm "$victim-port" >/dev/null
fi

step="a failed unit"
sudo tee "/etc/systemd/system/$unit" >/dev/null <<'EOF_UNIT'
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo monaitoring-ci-unit-marker; exit 1'
EOF_UNIT
sudo systemctl daemon-reload
sudo systemctl start --no-block "$unit"
wait_for "an incident for the failed unit" says /api/incidents "$unit"
wait_for "the log of the unit on its page" says "/api/services/$unit" monaitoring-ci-unit-marker

# The control groups of the computer are mounted into the container (compose.yaml), so it can
# tell what each service and container uses, not only itself.
wait_for "what the containers use" says /api/usage '"name":"container monaitoring"'
wait_for "what the services use" says /api/usage '.service","kind":"service"'

step="what takes the space, seen from inside the container"
sudo "$engine" exec -i monaitoring python3 - <<'PY' | tee "$work/space"
import asyncio

from monaitoring.config import parse_config
from monaitoring.containers import Engines
from monaitoring.diskusage import DiskWalker


async def main() -> None:
    engines = Engines(parse_config({}).detectors.containers.sockets)
    for path in ("/", "/data"):
        walker = DiskWalker([path], engines)
        print("\n".join(await walker.describe(path) + await walker.engine_lines(path)))


asyncio.run(main())
PY
[ "$(grep -ciE "^$engine: images ([1-9][0-9.]*|0\.[1-9]) [MG]iB" "$work/space")" = 2 ] ||
  die "no line about the images of $engine for both paths"

log_line monaitoring-ci-log-kept

# The backup while it runs, then a restore into a new, empty volume, as after a move (#114):
# the open incident is back and the old admin token works again.
incident() {
  get /api/incidents | python3 -I -c '
import json, sys
print(*(f"{i['"'"'id'"'"']} {i['"'"'opened_at'"'"']}" for i in json.load(sys.stdin) if sys.argv[1] in i["title"]))
' "$unit"
}
echo "=== $engine: backup and restore"
step="the incident before the backup"
before_incident=$(incident)
[ -n "$before_incident" ] || die "no incident to back up"
old_token=$(sudo "$engine" exec monaitoring cat /data/admin-token)
run "$engine-backup"
step="removing the data"
compose down -v
run "$engine-restore"
wait_for "monaitoring answers after the restore" get /api/health
[ "$(incident)" = "$before_incident" ] || die "the incident is not back: $(incident)"
curl -fsS --max-time 10 -X POST -H "Authorization: Bearer $old_token" "$url/api/notify/test" >/dev/null ||
  die "the old admin token does not work"

echo "=== $engine: update"
# The clone of a pull request's checkout has no branch to pull; give it one.
git -C "$work/monaitoring" switch -q -C ci-update
git -C "$work/monaitoring" config branch.ci-update.remote origin
git -C "$work/monaitoring" config branch.ci-update.merge HEAD
run "$engine-update"
wait_for "monaitoring answers after the update" get /api/health
[ "$(incident)" = "$before_incident" ] || die "the incident did not survive the update"

echo "=== $engine: no config"
step="no config"
sudo rm -f "$dir/config/config.yaml" "$dir/config/.gitignore"
# Docker also makes a missing folder, as root.
[ "$engine" = docker ] && sudo rm -rf "$dir/config"
start
wait_for "the overview says there is no config" says /api/overview 'There is no config file'
logged 'there is no config file' || die "the log does not say that there is no config"
sudo "$engine" exec monaitoring monaitoring health --config /config/config.yaml
sudo mkdir -p "$dir/config"
sudo tee "$dir/config/config.yaml" >/dev/null <<'EOF_CONFIG'
detectors:
  journal: {interval_s: 5}
EOF_CONFIG

echo "=== $engine: the log only in memory"
step="switching journald to memory"
compose down -v
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/zz-monaitoring-ci.conf >/dev/null
sudo mv /var/log/journal "$work/journal.aside"
journal_moved=1
sudo systemctl restart systemd-journald
start
log_line monaitoring-ci-log-memory
[ ! -e /var/log/journal ] || die "/var/log/journal was made on the host"
compose down -v
restore_journal

echo "=== $engine: a wrong JOURNAL_GID"
step="a wrong JOURNAL_GID"
group=$(getent group systemd-journal | cut -d: -f3)
sed -i 's/^JOURNAL_GID=.*/JOURNAL_GID=65000/' "$dir/.env"
start
wait_for "the log of monaitoring names the right group" logged "JOURNAL_GID=$group"
wait_for "the overview names the right group" says /api/overview "JOURNAL_GID=$group"
wait_for "an incident that the log cannot be read" says /api/incidents 'cannot read the system log'

echo "=== $engine: a user that the host does not know"
step="removing the user"
make_user=$(grep 'systemd-sysusers' "$work/$engine-setup.sh")
sudo userdel monaitoring-container
sudo systemctl reload dbus # it remembers the users it has seen
start
# The dbus-daemon of Ubuntu closes the connection of a number that is not in /etc/passwd.
wait_for "the overview says how to create the user" says /api/overview "$make_user"
step="creating the user"
eval "$make_user"
wait_for "D-Bus answers without a restart" logged 'systemd D-Bus is back'
if says /api/overview "$make_user"; then die "the overview still asks for the user"; fi

echo "=== $engine: remove"
run "$engine-remove"
step="nothing answers any more"
if get /api/health >/dev/null 2>&1; then die "something still answers on port 9130"; fi
run "$engine-remove-data"
step="nothing is left"
if id monaitoring-container >/dev/null 2>&1; then die "the user is still there"; fi
volumes=$(sudo "$engine" volume ls -q)
if grep -q monaitoring-data <<<"$volumes"; then die "the data volume is still there"; fi

echo "$engine: ok"
