#!/bin/sh
# Installs or updates monaitoring from the package of a release: Debian, Ubuntu, Raspberry Pi OS
# (64 bit), Fedora, RHEL and clones. It does what the docs show by hand: download the package and
# the list of checksums, compare, install with apt-get or dnf, start `monaitoring init`.
# Everything is in functions, called by the last line: half a download does nothing.
set -eu

RELEASE=https://github.com/kazyklas/monaitoring/releases/latest/download
DOCS=https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/
ROOT=${MONAITORING_TEST_ROOT:-} # only for the tests: the files of this computer are below it

say() { printf '%s\n' "$*"; }
step() { say "==> $*"; }
# fail REASON [PAGE OF THE DOCS]
fail() {
  say "install.sh: $1" >&2
  [ $# -lt 2 ] || say "See $DOCS$2" >&2
  exit 1
}
usage() {
  say "Installs or updates monaitoring from the package of a release. Run it as root."
  say "  sh install.sh [--no-questions] [--from PLACE]"
  say "  --no-questions  only install, do not start 'monaitoring init'"
  say "  --from PLACE    take the files from a folder or an https:// address, not from GitHub"
}

# Sets family, installer and name, or says why there is no package.
find_system() {
  ids=
  # shellcheck disable=SC1091
  [ ! -r "$ROOT/etc/os-release" ] || ids=$(. "$ROOT/etc/os-release" && say "${ID:-} ${ID_LIKE:-}")
  case " $ids " in *" nixos "*) fail "on NixOS monaitoring is a module." nixos/#install-nixos ;; esac
  [ -d "$ROOT/run/systemd/system" ] ||
    fail "systemd does not run here, so there can be no service; use the container." \
      container/#install-container
  [ ! -e "$ROOT/run/ostree-booted" ] ||
    fail "this system is updated as a whole image (rpm-ostree) and takes no package; use the container." \
      container/#install-container
  case " $ids " in
    *" debian "* | *" ubuntu "*) family=deb installer=apt-get manager=dpkg ;;
    *" fedora "* | *" rhel "*) family=rpm installer=dnf manager=rpm ;;
    *) fail "there is no package for this system." systemd/#install-with-uv ;;
  esac
  { command -v $installer && command -v $manager; } >/dev/null ||
    fail "$installer is missing here." systemd/#install-with-uv
  # Ask the package manager: a 64-bit kernel can run a 32-bit system.
  if [ $family = deb ]; then
    arch=$(dpkg --print-architecture </dev/null)
    name=monaitoring_$arch.deb
  else
    arch=$(rpm --eval '%{_arch}' </dev/null)
    name=monaitoring.$arch.rpm
  fi
  case $arch in
    amd64 | arm64 | x86_64 | aarch64) ;;
    *) fail "there is no package for $arch, only for 64-bit computers." "#get-started" ;;
  esac
}

# try URL FILE: one download. 0 done, 44 not there, 1 try again, 2 give up; sets why.
try() {
  status=0 code=
  bad_redirect="it leads to an address that is not https"
  insecure="the secure connection failed (is the clock of this computer right?)"
  unreached="the server was not reached (is this computer online?)"
  if command -v curl >/dev/null; then
    code=$(curl -sSL --proto '=https' --proto-redir '=https' --connect-timeout 20 --speed-limit 1000 \
      --speed-time 60 -o "$2" -w '%{http_code}' "$1" 2>/dev/null </dev/null) || status=$?
    [ "$status $code" != "0 200" ] || return 0
    [ "$code" != 404 ] || return 44
    case $status in
      0) why="the server answered with error $code" ;;
      1) why=$bad_redirect && return 2 ;;
      6 | 7) why=$unreached ;;
      23) why="the file could not be written (is /tmp full?)" && return 2 ;;
      28) why="the server did not answer in time" ;;
      35 | 51 | 60) why=$insecure ;;
      *) why="curl ended with error $status" ;;
    esac
  else
    LC_ALL=C wget -S --tries=1 --timeout=60 -O "$2" "$1" >"$tmp/log" 2>&1 </dev/null || status=$?
    # wget cannot forbid a redirect to http. The second and third words are those of wget2.
    ! grep -Eqi "(location:|enqueuing|downloading) .?http:" "$tmp/log" ||
      { why=$bad_redirect && return 2; }
    [ $status != 0 ] || return 0
    ! grep -q 'HTTP.* 404 ' "$tmp/log" || return 44
    case $status in
      4) why=$unreached ;;
      5) why=$insecure ;;
      *) why="wget ended with error $status" ;;
    esac
  fi
  return 1
}

# fetch NAME: puts that file of the release into $tmp; returns 44 when there is none.
fetch() {
  case $from in
    https://*) ;;
    *)
      [ -f "$from/$1" ] || return 44
      cp "$from/$1" "$tmp/$1" || fail "$from/$1 could not be copied."
      return 0
      ;;
  esac
  for attempt in 1 2 3; do
    result=0
    try "${from%/}/$1" "$tmp/$1" || result=$?
    case $result in 0 | 44) return $result ;; 2) break ;; esac
    [ "$attempt" = 3 ] || sleep 2
  done
  fail "could not download $1: $why." systemd/#install-package
}

# The command that runs this script again, as root.
again() {
  case $0 in
    *install.sh) say "sudo sh $0${args:+ $args}" ;;
    *)
      get="curl -fsSL"
      command -v curl >/dev/null || get="wget -qO-"
      say "$get $RELEASE/install.sh | sudo sh${args:+ -s -- $args}"
      ;;
  esac
}

# Downloads, compares and installs; sets old to the version that was installed before.
install_it() {
  step "Downloading the list of the release"
  fetch SHA256SUMS ||
    fail "there is no SHA256SUMS in $from (no release yet?)." systemd/#install-package
  grep -x "[0-9a-f]\{64\}  $name" "$tmp/SHA256SUMS" >"$tmp/sum" ||
    fail "this release has no package for $arch." systemd/#install-package
  step "Downloading $name"
  fetch "$name" || fail "this release has no package for $arch." systemd/#install-package
  step "Comparing the file with the list"
  (cd "$tmp" && sha256sum -c sum >/dev/null 2>&1) ||
    fail "$name does not match the list of the release, so it was not installed." \
      systemd/#install-package
  chmod 644 "$tmp/$name" # apt reads it as its own user

  old=
  if [ $family = deb ]; then
    # A package that was removed but not purged is not installed.
    found=$(dpkg-query -W -f='${db:Status-Status} ${Version}' monaitoring 2>/dev/null </dev/null) ||
      found=
    case $found in "installed "*) old=${found#installed } ;; esac
    new=$(dpkg-deb -f "$tmp/$name" Version </dev/null) || fail "$name is not a package."
  else
    format='%{VERSION}-%{RELEASE}'
    ! rpm -q monaitoring >/dev/null 2>&1 </dev/null ||
      old=$(rpm -q --qf "$format" monaitoring </dev/null)
    new=$(rpm -qp --qf "$format" "$tmp/$name" 2>/dev/null </dev/null) ||
      fail "$name is not a package."
  fi
  if [ -n "$old" ]; then
    # order: 1 when the file is newer, 0 when it is the same, -1 when it is older.
    if [ $family = rpm ]; then
      order=$(rpm --eval "%{lua:print(rpm.vercmp('$new', '$old'))}" </dev/null)
    elif dpkg --compare-versions "$new" eq "$old" </dev/null; then
      order=0
    elif dpkg --compare-versions "$new" gt "$old" </dev/null; then
      order=1
    else
      order=-1
    fi
    case $order in
      0)
        say "monaitoring ${old%-*} is installed already. Nothing was changed."
        [ -e "$ROOT/etc/monaitoring/config.yaml" ] || say "To set it up: sudo monaitoring init"
        exit 0
        ;;
      -1) fail "version ${old%-*} is installed, newer than ${new%-*}. Nothing was changed." ;;
    esac
    say "Installed: ${old%-*}. New: ${new%-*}."
  fi

  step "Installing with $installer"
  set --
  if [ $family = deb ]; then
    # A new computer often updates itself right now: apt waits until that is done.
    set -- --no-remove -o DPkg::Lock::Timeout=120
    export DEBIAN_FRONTEND=noninteractive
  fi
  $installer install -y "$@" "$tmp/$name" </dev/null ||
    fail "$installer could not install the package; its reason is above."
}

main() {
  from=$RELEASE ask=yes args=$*
  while [ $# -gt 0 ]; do
    case $1 in
      --no-questions) ask=no ;;
      --from) [ $# -gt 1 ] || fail "--from needs a folder or an address." && from=$2 && shift ;;
      -h | --help) usage && return 0 ;;
      *) fail "unknown option $1 (see --help)." ;;
    esac
    shift
  done
  case $from in http://*) fail "only https:// addresses are used." ;; esac

  find_system
  [ ! -e "$ROOT/usr/local/bin/monaitoring" ] ||
    fail "/usr/local/bin/monaitoring was installed in another way, and would hide the package." \
      systemd/#install-change
  case $from in
    https://*)
      command -v curl >/dev/null || command -v wget >/dev/null ||
        fail "neither curl nor wget is here: install one of them." systemd/#install-package
      ;;
  esac
  [ "$(id -u </dev/null)" = 0 ] || fail "this needs root. Run: $(again)"

  # Not $TMPDIR: apt's user must be able to read the file.
  tmp=$(mktemp -d /tmp/monaitoring-install.XXXXXX) || fail "no folder could be made in /tmp."
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' HUP TERM
  chmod 755 "$tmp"
  install_it
  rm -rf "$tmp"

  [ -z "$old" ] || { say "monaitoring is updated." && return 0; }
  # Settings of an earlier install: init would refuse, and the package has said what to do.
  [ ! -e "$ROOT/etc/monaitoring/config.yaml" ] || return 0
  # In `curl | sudo sh` the input is this script, so the questions read from the terminal.
  if [ $ask = yes ] && [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
    step "Starting monaitoring init: four questions"
    trap : INT # Ctrl+C ends init, and this script still says how to go on
    "$ROOT/usr/bin/monaitoring" init </dev/tty ||
      say "monaitoring is installed, but not set up. To go on: sudo monaitoring init"
  else
    say "To set it up, run: sudo monaitoring init"
  fi
}

# In braces: a line that was cut off is an error, not a run without the options.
{ main "$@"; }
