#!/usr/bin/env bash
# Builds monaitoring_ARCH.deb and monaitoring.ARCH.rpm from a wheel: the program, a Python of its
# own and the versions of uv.lock, all below /usr/lib/monaitoring, and /usr/bin/monaitoring. No
# unit, user or config: `monaitoring init` and `install-service` do that, for every way to install.
#
# Usage: build.sh WHEEL OUTFOLDER, on a computer of the architecture that the packages are for.
# Needs uv and curl. NFPM=/path/to/nfpm uses that one instead of the pinned download.
set -Eeuo pipefail

PYTHON=3.14 # the docs name the same one (tests/test_packages.py)
NFPM_VERSION=2.49.2

wheel=$(realpath "$1")
out=$(mkdir -p "$2" && realpath "$2")
root=$(cd "$(dirname "$0")/../.." && pwd)
case $(uname -m) in
  x86_64)
    arch=amd64 rpm_arch=x86_64 download=x86_64
    sha256=494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15
    ;;
  aarch64)
    arch=arm64 rpm_arch=aarch64 download=arm64
    sha256=c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde
    ;;
  *)
    echo "no package is built for $(uname -m): only x86_64 and aarch64" >&2
    exit 1
    ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage=$work/root
mkdir -p "$stage"

nfpm=${NFPM:-}
if [ -z "$nfpm" ]; then
  curl -fsSL --retry 3 -o "$work/nfpm.tar.gz" \
    "https://github.com/goreleaser/nfpm/releases/download/v$NFPM_VERSION/nfpm_${NFPM_VERSION}_Linux_$download.tar.gz"
  echo "$sha256  $work/nfpm.tar.gz" | sha256sum --check --quiet
  tar -C "$work" -xzf "$work/nfpm.tar.gz" nfpm
  nfpm=$work/nfpm
fi

# A copy of its own: the files are changed below, and must not be links into uv's cache.
export UV_LINK_MODE=copy
UV_PYTHON_INSTALL_DIR=$work/python uv python install --no-bin "$PYTHON"
installed=$(find "$work/python" -mindepth 1 -maxdepth 1 -type d -name 'cpython-*')
mv "$installed" "$stage/python"
python=$stage/python/bin/python$PYTHON
name=${wheel##*/}
version=${name#monaitoring-}
version=$("$python" -I -B "$root/.github/scripts/release.py" package "${version%%-*}")

uv export --project "$root" --frozen --no-dev --no-emit-project \
  --extra anthropic --extra apprise -o "$work/requirements.txt" >/dev/null
# manylinux_2_28: the wheels must run on the oldest system (glibc 2.34), whatever builds here.
pip_install() {
  uv pip install --python "$python" --break-system-packages --only-binary :all: \
    --python-platform "$rpm_arch-manylinux_2_28" "$@"
}
pip_install --require-hashes -r "$work/requirements.txt"
pip_install --no-deps "$wheel"

# What the program never uses: tests, tkinter and its Tcl, idle, pip, headers, static libraries.
# The interpreter has its own code, so libpython is only for programs that embed Python.
lib=$stage/python/lib/python$PYTHON
rm -rf "$stage"/python/{BUILD,include,share} \
  "$stage"/python/lib/{libpython*,libtcl*,tcl*,tk*,itcl*,thread*,pkgconfig} \
  "$lib"/{test,tkinter,idlelib,turtledemo,turtle.py,ensurepip,config-*} \
  "$lib"/site-packages/{pip,pip-*.dist-info,bin} \
  "$lib"/lib-dynload/_tkinter.*
find "$stage/python/bin" -mindepth 1 ! -name "python$PYTHON" ! -name python3 ! -name python -delete
# These name the folders of this computer.
find "$lib/site-packages" -name direct_url.json -delete
find "$lib" -name '_sysconfig*' -type f -exec sed -i "s|$work/python/${installed##*/}|/usr/lib/monaitoring/python|g" {} +
find "$stage" -type l -lname "/*" -print -exec false {} + ||
  { echo "a link with an absolute path would point into this computer" >&2; exit 1; }

# Compiled now, and never checked against the source again: nothing is written below
# /usr/lib/monaitoring later, so a removal leaves no folder.
find "$stage" -name __pycache__ -prune -exec rm -rf {} +
"$python" -I -B -m compileall -q -f -j 4 --invalidation-mode unchecked-hash \
  -s "$stage" -p /usr/lib/monaitoring "$stage/python/lib" >/dev/null
if grep -rl -- "$work" "$stage"; then
  echo "these files name a folder of this computer" >&2
  exit 1
fi

printf '#!/usr/lib/monaitoring/python/bin/python%s -IB\nfrom monaitoring.cli import main\n\nmain()\n' \
  "$PYTHON" >"$work/monaitoring"
echo deb >"$work/installed-by-deb"
echo rpm >"$work/installed-by-rpm"
cp "$root"/packaging/linux/{nfpm.yaml,postinstall.sh,preremove.sh,postremove-deb.sh} "$work/"
cp "$root/LICENSE" "$work/"
chmod 0755 "$work/monaitoring"
chmod -R u=rwX,go=rX "$stage" "$work"/{installed-by-*,LICENSE}

export VERSION=$version ARCH=$arch SITE=/usr/lib/monaitoring/python/lib/python$PYTHON/site-packages
(
  cd "$work"
  "$nfpm" package --config nfpm.yaml --packager deb --target "$out/monaitoring_$arch.deb"
  "$nfpm" package --config nfpm.yaml --packager rpm --target "$out/monaitoring.$rpm_arch.rpm"
)
du -sh "$stage"
ls -l "$out"
