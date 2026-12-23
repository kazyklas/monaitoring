#!/bin/sh
# Start the built image the way it is meant to run (read-only, no capabilities) and check
# that it works. CI runs this on every pull request and before a release is pushed:
# an image can build fine and still not start (#108).
#
# Usage: packaging/container/start-test.sh [image]     (DOCKER=podman to use Podman)
set -eu

image=${1:-monaitoring}
docker=${DOCKER:-docker}
name=monaitoring-start-test-$$

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "start test failed; container log:" >&2
        "$docker" logs "$name" >&2 || true
    fi
    "$docker" rm -f -v "$name" >/dev/null 2>&1 || true   # -v: its throwaway /data volume
}
trap cleanup EXIT

# --network none: nothing from outside is needed, and the port cannot clash with anything.
"$docker" run -d --name "$name" --read-only --cap-drop ALL --network none "$image" >/dev/null

# The same command the image's HEALTHCHECK runs.
tries=0
until "$docker" exec "$name" monaitoring health --config /config/config.yaml >/dev/null 2>&1; do
    tries=$((tries + 1))
    running=$("$docker" inspect --format '{{.State.Running}}' "$name")
    if [ "$running" != true ] || [ "$tries" -ge 60 ]; then
        echo "monaitoring is not healthy (container running: $running, tries: $tries)" >&2
        "$docker" exec "$name" monaitoring health --config /config/config.yaml >&2 || true
        exit 1
    fi
    sleep 1
done
"$docker" exec "$name" monaitoring --help >/dev/null
"$docker" exec "$name" git --version
"$docker" exec "$name" journalctl --version
echo "start test passed"
