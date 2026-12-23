#!/usr/bin/env bash
# Runs the documented systemd install (website/docs/index.html, the <pre id="install-...">
# blocks) in a container where systemd is PID 1, as a normal user with sudo: as root, two of
# the mistakes of #111 would stay hidden. Only the package name is replaced by the wheel.
# Usage: systemd-install.sh IMAGE WHEEL, from anywhere. Needs rootful podman and python3.
set -Eeuo pipefail

image=$1
wheel=$(realpath "$2")
root=$(cd "$(dirname "$0")/../.." && pwd)
read -ra podman <<<"${PODMAN:-sudo podman}"
name=monaitoring-install-$$
work=$(mktemp -d)
step="preparing the container"

# The blocks of the docs, each as a script of its own.
python3 -I - "$root/website/docs/index.html" "$work" "/tmp/$(basename "$wheel")" <<'PY'
import html, pathlib, re, sys

docs, work, wheel = pathlib.Path(sys.argv[1]).read_text(), pathlib.Path(sys.argv[2]), sys.argv[3]
checkout = "/home/tester/monaitoring"
for block in ("uv", "monaitoring", "setup", "service", "test", "hook", "update", "remove",
              "remove-data"):
    found = re.search(rf'<pre id="install-{block}"[^>]*>(.*?)</pre>', docs, re.DOTALL)
    if not found:
        sys.exit(f'the docs have no <pre id="install-{block}"> block')
    text = html.unescape(found[1])
    if block == "monaitoring":
        old = "uv tool install monaitoring"
        if old not in text:
            sys.exit(f"the install block no longer says {old!r}")
        text = text.replace(old, f"uv tool install {wheel}")
    # The hook block starts in the checkout and changes the folder itself.
    folder = checkout if block == "hook" else f"{checkout}/packaging/systemd"
    # set -v: the log shows the line that failed, as written (no token in it).
    header = f"set -euo pipefail\nexport SUDO_EDITOR=true\ncd {folder}\nset -v\n"
    (work / f"{block}.sh").write_text(header + text + "\n")
PY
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

# Each system brings its own Python, as a real server would. On Ubuntu only the minimal one,
# which uv does not take.
case $image in
  *ubuntu*) python=python3-minimal ;;
  *) python=python3 ;;
esac
cat >"$work/Containerfile" <<EOF_IMAGE
FROM $image
RUN if command -v apt-get >/dev/null; then \\
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
        systemd systemd-sysv dbus sudo curl ca-certificates $python; \\
    else \\
      dnf install -y systemd dbus sudo util-linux shadow-utils $python && \\
      { command -v curl >/dev/null || dnf install -y curl; }; \\
    fi
RUN useradd --create-home --shell /bin/bash tester && \\
    echo 'tester ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/tester && chmod 0440 /etc/sudoers.d/tester
CMD ["/sbin/init"]
EOF_IMAGE
timeout 900 "${podman[@]}" build -q -t "$name" -f "$work/Containerfile" "$work"
"${podman[@]}" run -d --name "$name" --privileged --systemd=always "$name" >/dev/null

step="booting systemd"
for _ in $(seq 60); do
  state=$(inside systemctl is-system-running 2>/dev/null || true)
  case $state in running | degraded) break ;; esac
  sleep 2
done
case $state in running | degraded) ;; *) die "systemd is not up: $state" ;; esac

inside mkdir -p /home/tester/monaitoring /tmp/steps
"${podman[@]}" cp "$root/packaging" "$name:/home/tester/monaitoring/packaging"
"${podman[@]}" cp "$root/examples" "$name:/home/tester/monaitoring/examples"
"${podman[@]}" cp "$wheel" "$name:/tmp/"
"${podman[@]}" cp "$work/." "$name:/tmp/steps"
inside chown -R tester: /home/tester/monaitoring
inside chmod -R a+rX /tmp/steps "/tmp/$(basename "$wheel")"

# run BLOCK: the block of the docs, typed by the user. Its output stays in $output.
run() {
  step=$1
  echo "=== $image: install-$1"
  timeout 600 "${podman[@]}" exec "$name" su - tester -c "bash /tmp/steps/$1.sh" | tee "$work/out"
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
check_process() {
  local pid uid exe argv0
  pid=$(main_pid)
  [ "$pid" != 0 ] || die "the service has no process"
  # shellcheck disable=SC2016
  uid=$(inside awk '/^Uid:/ {print $2}' "/proc/$pid/status")
  [ "$uid" = "$(inside id -u monaitoring)" ] || die "the service runs as uid $uid"
  argv0=$(inside sh -c "tr '\\0' '\\n' </proc/$pid/cmdline | head -n 1")
  case $argv0 in
    /opt/monaitoring/tool/*) ;;
    *) die "the service runs $argv0" ;;
  esac
  exe=$(inside readlink -f "/proc/$pid/exe")
  echo "python of the service: $exe"
  case $exe in
    /opt/monaitoring/python/*) ;;
    # The system's Python is fine where it is new enough.
    /usr/*) inside "$exe" -c 'import sys; sys.exit(sys.version_info < (3, 12))' ||
      die "the system's Python is too old" ;;
    *) die "the service uses a Python that it should not: $exe" ;;
  esac
}

run uv
run monaitoring
run setup
grep -qx 'config ok' <<<"$output" || die "check-config did not say 'config ok'"
run service
step="waiting for the service"
healthy
run test
[ "$output" = "[]" ] || die "the test message did not answer []"
step="checking the process"
check_process

run hook
step="the report unit"
inside systemctl start monaitoring-report@install-test.service.service

step="before the update"
before=$(main_pid)
run update
grep -q '^monaitoring [0-9]' <<<"$output" || die "no version after the update"
step="the service after the update"
healthy
[ "$(main_pid)" != "$before" ] || die "the service was not restarted"
check_process

run remove
step="nothing is left of the service"
for unit in monaitoring.service monaitoring-report@x.service; do
  state=$(inside systemctl show -p LoadState --value "$unit")
  [ "$state" = not-found ] || die "$unit is still $state"
done
hook=$(inside systemctl show -p OnFailure --value systemd-journald.service)
[ -z "$hook" ] || die "services still report to $hook"
inside test ! -e /usr/local/bin/monaitoring
inside test ! -e /opt/monaitoring
if inside curl -fs --max-time 5 http://127.0.0.1:9130/api/health; then
  die "something still answers on port 9130"
fi
run remove-data
step="nothing is left of the data"
inside sh -c '! id monaitoring >/dev/null 2>&1'
inside test ! -e /etc/monaitoring -a ! -e /var/lib/monaitoring
echo "$image: ok"
