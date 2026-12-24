#!/bin/sh
# Install the built wheel, and then the sdist, with pip in a clean Python container, start
# monaitoring and ask /api/health. The files that are tried are the ones that are published.
#
# Usage: release-wheel-test.sh IMAGE FOLDER VERSION     (DOCKER=podman to use Podman)
set -eu

image=$1
folder=$(cd "$2" && pwd)
version=$3
docker=${DOCKER:-docker}

# -i and a here-document: the folder of this script is not needed inside the container.
"$docker" run --rm -i -v "$folder":/dist:ro -e VERSION="$version" "$image" sh -eu <<'INSIDE'
printf 'server:\n  listen: 127.0.0.1\n  port: 9130\n' > /tmp/config.yaml
for file in /dist/*.whl /dist/*.tar.gz; do
    echo "== $file"
    rm -rf /tmp/venv /tmp/state
    python -m venv /tmp/venv
    /tmp/venv/bin/pip install --quiet --disable-pip-version-check "$file"
    said=$(/tmp/venv/bin/monaitoring --version)
    if [ "$said" != "monaitoring $VERSION" ]; then
        echo "the program says '$said', expected version $VERSION" >&2
        exit 1
    fi
    MONAITORING_STATE_DIR=/tmp/state /tmp/venv/bin/monaitoring run \
        --config /tmp/config.yaml > /tmp/log 2>&1 &
    pid=$!
    tries=0
    until /tmp/venv/bin/monaitoring health --config /tmp/config.yaml >/dev/null 2>&1; do
        tries=$((tries + 1))
        if ! kill -0 "$pid" 2>/dev/null || [ "$tries" -ge 60 ]; then
            echo "monaitoring is not healthy after $tries tries; its log:" >&2
            cat /tmp/log >&2
            exit 1
        fi
        sleep 1
    done
    # The dashboard is built into the package.
    python -c 'import urllib.request as u; u.urlopen("http://127.0.0.1:9130/", timeout=10)'
    kill "$pid"
    wait "$pid" 2>/dev/null || true
done
echo "wheel test passed"
INSIDE
