#!/usr/bin/env bash
# Runs the documented systemd install (website/docs/systemd/index.html, the <pre id="install-...">
# blocks) in a container where systemd is PID 1, as a normal user with sudo: as root, two of
# the mistakes of #111 would stay hidden. Only the package name is replaced by the wheel.
# Usage: systemd-install.sh IMAGE WHEEL, or systemd-install.sh IMAGE FOLDER for the .deb and
# .rpm: FOLDER holds both for this machine's architecture, FOLDER/older both of a lower version.
# There only the download is replaced; packaging/linux/install.sh takes its files from the
# folder. Needs rootful podman and python3.
set -Eeuo pipefail

image=$1
wheel=$(realpath "$2")
mode=uv
[ -d "$wheel" ] && mode=package
root=$(cd "$(dirname "$0")/../.." && pwd)
read -ra podman <<<"${PODMAN:-sudo podman}"
name=monaitoring-install-$$
work=$(mktemp -d)
step="preparing the container"

# The blocks of the docs, each as a script of its own.
python3 -I - "$root/website/docs/systemd/index.html" "$work" "/tmp/$(basename "$wheel")" <<'PY'
import html, pathlib, re, sys

docs, work, wheel = pathlib.Path(sys.argv[1]).read_text(), pathlib.Path(sys.argv[2]), sys.argv[3]
upkeep = pathlib.Path(sys.argv[1]).parent.parent.joinpath("upkeep/index.html").read_text()
for block in ("uv", "monaitoring", "service", "test", "hook", "update", "remove",
              "remove-program", "remove-data", "backup", "restore", "deb", "rpm",
              "remove-deb", "purge-deb", "remove-rpm", "package-init"):
    page, name = (upkeep, f"systemd-{block}") if block in ("backup", "restore") else (docs, f"install-{block}")
    found = re.search(rf'<pre id="{name}"[^>]*>(.*?)</pre>', page, re.DOTALL)
    if not found:
        sys.exit(f'the docs have no <pre id="{name}"> block')
    text = html.unescape(found[1])
    if block == "monaitoring":
        said = re.search(r"(uv tool install --managed-python --python (\S+)) monaitoring\b", text)
        if not said:
            sys.exit("the install block no longer says 'uv tool install ... monaitoring'")
        text = text.replace(said[0], f"{said[1]} {wheel}")
        (work / "python-version").write_text(said[2])
    if block == "package-init":
        # It asks questions, so it needs a terminal: guided_setup() below types it.
        if text != "sudo monaitoring init":
            sys.exit(f"the block install-package-init says {text!r}, guided_setup types another command")
        continue
    if block in ("deb", "rpm"):
        # The download becomes a copy of the file that was built, under the name of the docs.
        text, said = re.subn(
            r"(?m)^(?:wget -O|curl -fLo) (\S+) \S+/releases/latest/download/(.+)$",
            r"cp /tmp/packages/$from/\2 \1",
            text,
        )
        if said != 1:
            sys.exit(f"the block install-{block} no longer downloads one file")
    # There is no terminal here, and apt and dnf would ask.
    text = re.sub(r"\bsudo (apt|dnf) (\w+) ", r"sudo \1 \2 -y ", text)
    # There is no terminal here to answer the question of install-service.
    text = text.replace("monaitoring install-service", "monaitoring install-service --yes")
    # set -v: the log shows the line that failed, as written (no token in it).
    header = "set -euo pipefail\ncd /home/tester\nfrom=${1:-.}\nset -v\n"
    (work / f"{block}.sh").write_text(header + text + "\n")
PY
cp "$root/packaging/linux/install.sh" "$work/"
chmod -R a+rX "$work"

inside() { timeout 60 "${podman[@]}" exec "$name" "$@"; }

failed() {
  trap - ERR
  echo "::error::$image: failed at: $step" >&2
  if [ -f "$work/$step.sh" ]; then
    echo "--- the commands" >&2
    cat "$work/$step.sh" >&2
  fi
  echo "--- systemctl status" >&2
  inside systemctl status monaitoring --no-pager >&2 || true
  echo "--- journal" >&2
  inside journalctl -u 'monaitoring*' -n 50 --no-pager >&2 || true
}
cleanup() {
  "${podman[@]}" rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap failed ERR
trap cleanup EXIT

die() {
  echo "$*" >&2
  return 1
}

# Each system has its own Python, as a real server would: the service must not use it.
# A real Ubuntu 26.04 has sudo-rs as its sudo, while its image would get the classic one.
case $image in
  *ubuntu:26.04) sudo="sudo-rs" ;;
  *) sudo=sudo ;;
esac
cat >"$work/Containerfile" <<EOF_IMAGE
FROM $image
RUN if command -v apt-get >/dev/null; then \\
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
        systemd systemd-sysv dbus $sudo curl ca-certificates python3; \\
    else \\
      dnf install -y systemd dbus sudo util-linux shadow-utils python3 && \\
      { command -v curl >/dev/null || dnf install -y curl; }; \\
    fi
# An update of its own, which monaitoring has to find further down.
RUN if command -v apt-get >/dev/null; then apt-get install -y tree; else dnf install -y tree; fi
RUN useradd --create-home --shell /bin/bash tester && \\
    echo 'tester ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/tester && chmod 0440 /etc/sudoers.d/tester
CMD ["/sbin/init"]
EOF_IMAGE
build() { timeout 900 "${podman[@]}" build -q -t "$name" -f "$work/Containerfile" "$work"; }
# A mirror of the distribution can be away for a moment: one more try.
build || { sleep 30 && build; }
"${podman[@]}" run -d --name "$name" --privileged --systemd=always "$name" >/dev/null

step="booting systemd"
for _ in $(seq 60); do
  state=$(inside systemctl is-system-running 2>/dev/null || true)
  case $state in running | degraded) break ;; esac
  sleep 2
done
case $state in running | degraded) ;; *) die "systemd is not up: $state" ;; esac
# shellcheck disable=SC2016
echo "$image: sudo is $(inside sh -c 'readlink -f "$(command -v sudo)"')"

inside mkdir -p /tmp/steps /tmp/packages
if [ $mode = uv ]; then
  "${podman[@]}" cp "$wheel" "$name:/tmp/"
  inside chmod a+r "/tmp/$(basename "$wheel")"
else
  "${podman[@]}" cp "$wheel/." "$name:/tmp/packages"
  # What a release has: the list install.sh compares the package with.
  # shellcheck disable=SC2016
  inside sh -c 'for f in /tmp/packages /tmp/packages/older; do
    (cd $f && sha256sum monaitoring[._]* >SHA256SUMS) || exit; done'
  inside chmod -R a+rX /tmp/packages
fi
"${podman[@]}" cp "$work/." "$name:/tmp/steps"
inside chmod -R a+rX /tmp/steps

# run BLOCK: the block of the docs, typed by the user. Its output stays in $output.
run() {
  step=$1
  echo "=== $image: install-$1"
  timeout 600 "${podman[@]}" exec "$name" su - tester -c "bash /tmp/steps/$1.sh ${2:-.}" 2>&1 |
    tee "$work/out"
  output=$(<"$work/out")
}

healthy() {
  for _ in $(seq 60); do
    if inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health; then
      echo
      return
    fi
    sleep 1
  done
  die "/api/health did not answer within 60 attempts"
}

main_pid() { inside systemctl show -p MainPID --value monaitoring; }

# The service's process: whose it is, and which program and Python it runs.
home=/opt/monaitoring
[ $mode = uv ] || home=/usr/lib/monaitoring
check_process() {
  local pid uid exe argv0 version link
  pid=$(main_pid)
  [ "$pid" != 0 ] || die "the service has no process"
  # shellcheck disable=SC2016
  uid=$(inside awk '/^Uid:/ {print $2}' "/proc/$pid/status")
  [ "$uid" = "$(inside id -u monaitoring)" ] || die "the service runs as uid $uid"
  argv0=$(inside sh -c "tr '\\0' '\\n' </proc/$pid/cmdline | head -n 1")
  case $argv0 in
    /opt/monaitoring/tool/* | /usr/lib/monaitoring/python/bin/*) ;;
    *) die "the service runs $argv0" ;;
  esac
  exe=$(inside readlink -f "/proc/$pid/exe")
  echo "python of the service: $exe"
  case $exe in
    "$home"/python/*) ;;
    *) die "the service uses a Python that it should not: $exe" ;;
  esac
  [ $mode = uv ] || return 0
  # The folder of the minor version, not of one patch version: only then do updates arrive.
  version=$(<"$work/python-version")
  link=$(inside readlink /opt/monaitoring/tool/monaitoring/bin/python)
  case $link in
    "/opt/monaitoring/python/cpython-$version-"*) ;;
    *) die "updates of Python would not reach the service: it points to $link" ;;
  esac
}

# rights FILE "MODE OWNER:GROUP"
rights() {
  local got
  got=$(inside stat -c '%a %U:%G' "$1")
  [ "$got" = "$2" ] || die "$1 has $got, not $2"
}
# masked FILE: a link to /dev/null
masked() {
  [ "$(inside readlink "$1")" = /dev/null ] || die "$1 is not a link to /dev/null"
}
units=/etc/systemd/system
check_files() {
  rights /etc/sysusers.d/monaitoring.conf "644 root:root"
  rights /etc/monaitoring "755 root:root"
  rights /etc/monaitoring/config.yaml "640 root:monaitoring"
  rights $units/monaitoring.service "644 root:root"
  masked $units/monaitoring.service.d/10-monaitoring.conf
}

# The guided setup (#64), as the user types it: a terminal, sudo, an answer to every question.
# The message channel is a small server in here. Afterwards all of it is removed again.
cat >"$work/init.py" <<'PY'
import http.server, json, os, pty, re, subprocess, sys, threading, urllib.request

got = []


class Server(http.server.BaseHTTPRequestHandler):
    def answer(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = answer

    def do_POST(self):
        got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.answer()

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Server)
threading.Thread(target=server.serve_forever, daemon=True).start()
answers = [  # what the question says, and the answers one after the other
    ["Question 1 of 4", ""],
    ["your own ntfy server", "http://127.0.0.1:8099"],
    ["Press Enter when", ""],
    ["Did it arrive", ""],
    ["address to check", "127.0.0.1:8099", ""],
    ["Question 3 of 4", None],  # the last number: no AI
    ["Question 4 of 4", "n"],
    ["what you want to change", ""],
    ["Do this", "y"],
]


def session(command):
    child, terminal = pty.fork()
    if child == 0:
        os.execvp(command[0], command)
    text, mark = "", 0
    while True:
        try:
            chunk = os.read(terminal, 65536).decode("utf-8", "replace").replace("\r\n", "\n")
        except OSError:  # the other side is closed
            break
        if not chunk:
            break
        sys.stdout.write(chunk)
        sys.stdout.flush()
        text += chunk
        question = text[mark:]
        if not question.endswith("\n> "):
            continue
        for said, *typed in answers:
            if said in question:
                line = typed[0]
                if len(typed) > 1:
                    answers[[a[0] for a in answers].index(said)].pop(1)
                break
        else:
            sys.exit(f"no answer for: {question}")
        if line is None:
            line = re.findall(r"^ +(\d+)  ", question, re.M)[-1]
        mark = len(text)
        os.write(terminal, line.encode() + b"\n")
    return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), text


command = ["sudo", sys.argv[1], "init"]
code, text = session(command)
if code != 0 or "monaitoring runs." not in text or len(got) != 1:
    sys.exit(f"init ended with {code}, messages: {len(got)}")
# The service itself can read the secret file and send with it.
key = subprocess.run(
    ["sudo", "cat", "/var/lib/monaitoring/admin-token"], stdout=subprocess.PIPE, check=True
).stdout.decode()
urllib.request.urlopen(
    urllib.request.Request(
        "http://127.0.0.1:9130/api/notify/test",
        b"",
        {"Authorization": f"Bearer {key.strip()}"},
        method="POST",
    ),
    timeout=30,
).read()
if len(got) != 2 or got[0]["topic"] != got[1]["topic"]:
    sys.exit(f"the test message of the service did not arrive: {len(got)}")
if got[0]["topic"] in subprocess.run(
    ["sudo", "cat", "/etc/monaitoring/config.yaml"], stdout=subprocess.PIPE, check=True
).stdout.decode():
    sys.exit("the secret name is in the config")
code, text = session(command)
if code != 1 or "There is a config already" not in text:
    sys.exit(f"a second init ended with {code}")
PY
chmod a+r "$work/init.py"
"${podman[@]}" cp "$work/init.py" "$name:/tmp/steps/init.py"
# guided_setup PROGRAM: `init` as the user types it.
guided_setup() {
  step="init, the guided setup"
  echo "=== $image: init"
  timeout 300 "${podman[@]}" exec "$name" su - tester -c "python3 -I /tmp/steps/init.py $1"
}

# What a user expects from the hook: a unit fails, monaitoring is told and opens an incident.
failing=monaitoring-ci-fails.service
report_of_a_failed_unit() {
  local reported="" log incidents
  step="the report of a failed unit"
  inside sh -c "printf '[Service]\nType=oneshot\nExecStart=/bin/false\n' >/etc/systemd/system/$failing"
  inside systemctl daemon-reload
  inside systemctl start --no-block "$failing"
  # The scan would find the unit by itself after a while: the request shows that the hook did.
  for _ in $(seq 60); do
    log=$(inside journalctl -u monaitoring --no-pager || true)
    incidents=$(inside curl -fs --max-time 5 http://127.0.0.1:9130/api/incidents || true)
    if grep -q "POST /internal/unit-failed/${failing}[? ].*\" 202" <<<"$log" &&
      grep -q "$failing" <<<"$incidents"; then
      reported=yes
      break
    fi
    sleep 1
  done
  [ "${reported:-}" = yes ] || die "the failed unit was not reported: no request or no incident"
  echo "the hook reported $failing"
}

# The .deb or .rpm, as the docs say it: install, init, update from a lower version, removal.
package_test() {
  local program=/usr/bin/monaitoring family=rpm files before older found left
  if inside sh -c 'command -v apt-get' >/dev/null; then family=deb; fi
  # Everything of the package is of root, and nobody else can write it.
  safe_files() {
    found=$(inside find /usr/lib/monaitoring /usr/bin/monaitoring \
      '(' ! -user root -o ! -group root -o '(' ! -type l -perm /022 ')' ')')
    [ -z "$found" ] || die "not of root alone: $(head -n 5 <<<"$found")"
  }
  files_of_the_program() { inside find /usr/lib/monaitoring | LC_ALL=C sort; }
  program_is_gone() {
    inside test ! -e /usr/lib/monaitoring -a ! -e /usr/bin/monaitoring ||
      die "left behind: $(inside find /usr/lib/monaitoring /usr/bin/monaitoring | head -n 5)"
  }
  service_is_gone() {
    left=$(inside find /etc/systemd/system -name '*monaitoring*' ! -name '*.old*')
    [ -z "$left" ] || die "left behind: $left"
    if inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health; then
      die "something still answers on port 9130"
    fi
  }

  run $family older
  step="after the install"
  grep -q 'Next step: sudo monaitoring init' <<<"$output" || die "no line about the next step"
  if grep -q unsandboxed <<<"$output"; then die "apt warns about the folder of the file"; fi
  inside test ! -e $units/monaitoring.service -a ! -e /etc/monaitoring ||
    die "the package did more than install the program"
  older=$(inside $program --version)
  safe_files
  guided_setup monaitoring # as the block install-package-init says it
  step="the service after init"
  healthy
  check_files
  rights /etc/monaitoring/ntfy-url "640 root:monaitoring"
  check_process
  inside grep -q "^ExecStart=$program " $units/monaitoring.service || die "the unit names another program"
  step="a second run"
  grep -qx 'nothing to do' <<<"$(inside $program install-service --yes)" ||
    die "a second run did not say 'nothing to do'"
  step="the hook"
  inside $program install-service --with-hook --yes
  report_of_a_failed_unit
  inside rm "/etc/systemd/system/$failing"
  inside systemctl daemon-reload

  step="the update"
  before=$(main_pid)
  run $family
  healthy
  [ "$(inside $program --version)" != "$older" ] || die "the version is the old one"
  [ "$(main_pid)" != "$before" ] || die "the service was not restarted"
  inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health |
    grep -qF "\"$(inside $program --version | cut -d' ' -f2)\"" || die "the service is the old one"
  check_files
  check_process
  safe_files
  inside test -f $units/service.d/10-monaitoring.conf || die "the hook is gone"
  inside $program doctor
  files=$(files_of_the_program)

  step="an update with a config that is refused"
  inside cp -p /etc/monaitoring/config.yaml /tmp/config.before
  inside sh -c "echo 'server: 5' >>/etc/monaitoring/config.yaml"
  if [ $family = deb ]; then
    output=$(timeout 600 "${podman[@]}" exec "$name" sh -c 'apt-get reinstall -y /tmp/packages/monaitoring_*.deb 2>&1')
  else
    output=$(timeout 600 "${podman[@]}" exec "$name" sh -c 'dnf reinstall -y /tmp/packages/monaitoring.*.rpm 2>&1')
  fi
  echo "$output"
  grep -q 'the service was not updated' <<<"$output" || die "no word about the refused config"
  inside cp -p /tmp/config.before /etc/monaitoring/config.yaml
  inside $program install-service --yes
  healthy
  [ "$(files_of_the_program)" = "$files" ] || die "something was written below /usr/lib/monaitoring"

  run remove-$family
  step="after the removal"
  program_is_gone
  service_is_gone
  inside test -f /etc/monaitoring/config.yaml -a -f /var/lib/monaitoring/monaitoring.db
  inside id monaitoring >/dev/null

  run $family
  step="installed again"
  grep -q 'Next step: sudo monaitoring install-service' <<<"$output" || die "no line about the next step"
  inside $program install-service --yes
  healthy
  if [ $family = deb ]; then
    run purge-deb
  else
    run remove-rpm
    run remove-data
  fi
  step="nothing is left"
  program_is_gone
  service_is_gone
  inside sh -c '! id monaitoring >/dev/null 2>&1' || die "the user is still there"
  inside test ! -e /etc/monaitoring -a ! -e /var/lib/monaitoring || die "data is left"

  # The one command of the docs, with a folder in place of GitHub: install, update, again.
  installer() {
    step="install.sh --from $1"
    echo "=== $image: $step"
    local code=0
    output=$(timeout 600 "${podman[@]}" exec "$name" su - tester -c \
      "cat /tmp/steps/install.sh | sudo sh -s -- --from $1" 2>&1) || code=$?
    echo "$output"
    [ "$code" = "$2" ] || die "install.sh ended with $code, not $2"
    if grep -q unsandboxed <<<"$output"; then die "apt warns about the folder of the file"; fi
    inside sh -c '! ls -d /tmp/monaitoring-install.* 2>/dev/null' || die "its folder was left"
  }
  installer /tmp/packages/older 0
  grep -qx 'To set it up, run: sudo monaitoring init' <<<"$output" || die "no next step"
  inside $program install-service --yes
  healthy
  older=$(inside $program --version)
  before=$(main_pid)
  installer /tmp/packages 0
  grep -qx 'monaitoring is updated.' <<<"$output" || die "it did not say that it updated"
  healthy
  [ "$(inside $program --version)" != "$older" ] || die "the version is the old one"
  [ "$(main_pid)" != "$before" ] || die "the service was not restarted"
  inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health |
    grep -qF "\"$(inside $program --version | cut -d' ' -f2)\"" || die "the service is the old one"
  before=$(main_pid)
  installer /tmp/packages 0
  grep -q 'is installed already. Nothing was changed.' <<<"$output" || die "it was not left alone"
  [ "$(main_pid)" = "$before" ] || die "the service was restarted"
  inside sh -c 'cp -r /tmp/packages /tmp/wrong && sed -i "s/^......../00000000/" /tmp/wrong/SHA256SUMS'
  installer /tmp/wrong 1
  grep -q 'does not match the list' <<<"$output" || die "a wrong checksum was not refused"
  [ "$(main_pid)" = "$before" ] || die "the service was restarted"
}
if [ $mode = package ]; then
  package_test
  echo "$image: ok"
  exit 0
fi

run uv
run monaitoring
guided_setup /usr/local/bin/monaitoring
step="the service after init"
healthy
check_files
rights /etc/monaitoring/ntfy-url "640 root:monaitoring"
check_process
run remove
run remove-data
inside test -x /usr/local/bin/monaitoring

run service
step="the service after install-service"
healthy
check_files
step="a second run"
run service
grep -qx 'nothing to do' <<<"$output" || die "a second run did not say 'nothing to do'"
step="a unit that the user changed"
inside sh -c "echo '# mine' >>$units/monaitoring.service"
run service
inside grep -qx '# mine' $units/monaitoring.service || die "the changed unit was replaced"
inside test -f $units/monaitoring.service.new || die "no monaitoring.service.new"
grep -q 'monaitoring.service is not what monaitoring writes' <<<"$output" || die "no note about the change"
# "Delete it and run this command again."
inside rm $units/monaitoring.service
run service
check_files
inside test ! -e $units/monaitoring.service.new || die "monaitoring.service.new was left"
step="waiting for the service"
healthy
run test
# Run as root, so this also shows that check-config can give up root on a real system.
grep -qx 'checking the files with the rights of the user monaitoring' <<<"$output" ||
  die "check-config did not check as the service's user"
grep -qx 'no channel to test: notify is empty' <<<"$output" || die "no line about the test message"
grep -qx 'config ok' <<<"$output" || die "check-config --send-test did not say 'config ok'"
step="checking the process"
check_process

# doctor on a real system, as root: it gives up root, asks systemd and the service.
# doctor CODE: run it, expect this exit code; the output stays in $output.
doctor() {
  local code=0
  output=$(inside /usr/local/bin/monaitoring doctor) || code=$?
  echo "$output"
  [ "$code" = "$1" ] || die "doctor ended with $code, not $1"
  if grep -qF -- "$(inside uname -n)" <<<"$output"; then die "doctor names the host"; fi
}
step="doctor after the install"
doctor 0
grep -qF 'ok    service: runs, and starts with the computer' <<<"$output" || die "no line about the service"
step="doctor with a stopped service"
inside systemctl stop monaitoring
doctor 1
grep -qF 'FAIL  service: is installed, but stopped' <<<"$output" || die "doctor did not see the stop"
inside systemctl start monaitoring
healthy
step="doctor after a change of the config"
inside cp -p /etc/monaitoring/config.yaml /tmp/config.before
inside sh -c "echo '# changed' >>/etc/monaitoring/config.yaml"
doctor 0
grep -qF 'warn  config: changed after the start' <<<"$output" || die "doctor did not see the change"
inside cp -p /tmp/config.before /etc/monaitoring/config.yaml

# The updates of this system as the AI gets them: from the real log, and as if that could
# not be read (then from the RPM database), by the service's user, inside the unit's limits.
# The same way: what apt or dnf say about the updates that wait.
step="the updates of the system"
cat >"$work/updates.py" <<'PY'
import asyncio, os, pathlib
from datetime import UTC, datetime, timedelta

from monaitoring import host
from monaitoring.updates import UpdatesReader

text = ""
for title, logs in (("logs", None), ("without logs", {})):
    found = asyncio.run(host.recent_changes(datetime.now(UTC) - timedelta(hours=24), logs=logs))
    text += f"--- {title}, uid {os.getuid()}: looked at {found.looked}\n{found.text(24, 50)}\n"
# The waiting updates (#96): apt or dnf answers inside the unit's limits. It only looks.
reader = UpdatesReader(pathlib.Path(os.environ["STATE_DIRECTORY"], "updates"))
seen = reader.look()
assert seen.system in ("apt", "dnf") and not seen.why, seen
waiting = asyncio.run(reader.ask(seen))
security = "not said" if waiting.security is None else len(waiting.security)
text += f"waiting updates: {seen.system} answered: {len(waiting.names)}, security: {security}\n"
pathlib.Path(os.environ["STATE_DIRECTORY"], "updates.txt").write_text(text)
PY
chmod a+r "$work/updates.py"
"${podman[@]}" cp "$work/updates.py" "$name:/opt/monaitoring/updates.py"
extra=/etc/systemd/system/monaitoring.service.d
inside mkdir -p "$extra" # the guide above has a file of its own in there
inside sh -c "printf '[Service]\nExecStartPost=%s -I /opt/monaitoring/updates.py\n' \
  /opt/monaitoring/tool/monaitoring/bin/python >$extra/ci.conf"
inside systemctl daemon-reload
inside systemctl restart monaitoring
updates=$(inside cat /var/lib/monaitoring/updates.txt)
echo "$updates"
inside rm "$extra/ci.conf" /opt/monaitoring/updates.py /var/lib/monaitoring/updates.txt
inside systemctl daemon-reload
expected=1
if inside sh -c 'command -v rpm' >/dev/null; then expected=2; fi
[ "$(grep -cE 'installed (or updated )?tree ' <<<"$updates")" -ge "$expected" ] ||
  die "the installed package is not in the list of updates"
grep -q ", uid $(inside id -u monaitoring):" <<<"$updates" || die "not read as the service's user"
grep -qE '^waiting updates: (apt|dnf) answered: ' <<<"$updates" || die "no answer about waiting updates"

run hook
step="the files of the hook"
rights $units/monaitoring-report@.service "644 root:root"
rights $units/service.d/10-monaitoring.conf "644 root:root"
masked $units/monaitoring-report@.service.d/10-monaitoring.conf
check_files
report_of_a_failed_unit

# A backup that is a systemd service, as in the docs (#90). The job fails and so does its
# service: one incident with both names. Only a real systemd starts the wrapper as its child.
step="a job that is a systemd service"
cat >"$work/ci-job.service" <<'UNIT'
[Service]
Type=oneshot
ExecStart=/usr/local/bin/monaitoring job "ci backup" --every 1d -- /bin/sh -c "echo the disk is full; exit 3"
UNIT
"${podman[@]}" cp "$work/ci-job.service" "$name:$units/ci-job.service"
inside systemctl daemon-reload
if inside systemctl start ci-job.service; then die "the exit code of the job got lost"; fi
inside journalctl -u ci-job --no-pager | grep -q 'the disk is full' || die "the output of the job got lost"
job_incidents() {
  inside curl -fs --max-time 5 http://127.0.0.1:9130/api/incidents | python3 -I -c '
import json, sys
names = {"ci backup", "ci-job.service"}
found = [names & set(i["affected"]) for i in json.load(sys.stdin)]
print("; ".join(" and ".join(sorted(f)) for f in found if f))
'
}
seen=
for _ in $(seq 60); do
  seen=$(job_incidents || true)
  if grep -q 'ci backup' <<<"$seen" && grep -q 'ci-job' <<<"$seen"; then break; fi
  sleep 1
done
[ "$seen" = "ci backup and ci-job.service" ] || die "not one incident for the job and its service: $seen"
inside rm $units/ci-job.service
inside systemctl daemon-reload
echo "the job and its service are one incident"

# The backup while the service runs, then a restore over an emptied data folder (#114): the
# open incident is back and the old admin token works again. As the user would, with sudo.
# Nothing in the data folder may belong to root afterwards, or the service is locked out.
incident() {
  inside curl -fs --max-time 5 http://127.0.0.1:9130/api/incidents | python3 -I -c '
import json, sys
print(*(f"{i['"'"'id'"'"']} {i['"'"'opened_at'"'"']}" for i in json.load(sys.stdin) if sys.argv[1] in i["title"]))
' "$failing"
}
not_of_root() {
  local found
  found=$(inside find /var/lib/monaitoring ! -user monaitoring)
  [ -z "$found" ] || die "not owned by monaitoring: $found"
}
step="the incident before the backup"
before_incident=$(incident)
[ -n "$before_incident" ] || die "no incident to back up"
old_token=$(inside cat /var/lib/monaitoring/admin-token)
run backup
step="after the backup"
not_of_root
healthy
inside systemctl stop monaitoring
inside sh -c 'rm -f /var/lib/monaitoring/monaitoring.db* /var/lib/monaitoring/admin-token'
run restore
step="after the restore"
healthy
not_of_root
[ "$(incident)" = "$before_incident" ] || die "the incident is not back: $(incident)"
inside curl -fs --max-time 10 -X POST -H "Authorization: Bearer $old_token" \
  http://127.0.0.1:9130/api/notify/test >/dev/null || die "the old admin token does not work"

inside rm "/etc/systemd/system/$failing"
inside systemctl daemon-reload

step="before the update"
# The unit as an older version would have written it: unchanged by the user, but not ours of
# today. The update has to replace it and restart the service.
inside python3 -I -c '
import hashlib, pathlib
unit = pathlib.Path("/etc/systemd/system/monaitoring.service")
rest = unit.read_text().split("\n", 1)[1] + "# of an older version\n"
digest = hashlib.sha256(rest.encode()).hexdigest()
unit.write_text(f"# monaitoring-checksum: {digest}\n{rest}")
'
before=$(main_pid)
run update
grep -q '^monaitoring [0-9]' <<<"$output" || die "no version after the update"
step="the service after the update"
healthy
[ "$(main_pid)" != "$before" ] || die "the service was not restarted"
if inside grep -q 'of an older version' $units/monaitoring.service; then
  die "the unit was not replaced"
fi
check_files
check_process

run remove
run remove-program
step="nothing is left of the service"
for unit in monaitoring.service monaitoring-report@x.service; do
  state=$(inside systemctl show -p LoadState --value "$unit")
  [ "$state" = not-found ] || die "$unit is still $state"
done
hook=$(inside systemctl show -p OnFailure --value systemd-journald.service)
[ -z "$hook" ] || die "services still report to $hook"
left=$(inside find /etc/systemd/system /etc/sysusers.d -name '*monaitoring*')
[ -z "$left" ] || die "left behind: $left"
inside test ! -e /usr/local/bin/monaitoring
inside test ! -e /opt/monaitoring
step="config, data and user are still there"
inside test -f /etc/monaitoring/config.yaml
inside test -f /var/lib/monaitoring/monaitoring.db
inside id monaitoring >/dev/null
step="nothing is left of the service"
if inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health; then
  die "something still answers on port 9130"
fi
run remove-data
step="nothing is left of the data"
inside sh -c '! id monaitoring >/dev/null 2>&1'
inside test ! -e /etc/monaitoring -a ! -e /var/lib/monaitoring
echo "$image: ok"
