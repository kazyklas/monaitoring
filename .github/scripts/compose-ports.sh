#!/usr/bin/env bash
# Starts the compose file's socket proxy and checks three things: it opens no port (only
# monaitoring's 127.0.0.1:9130 may ever be new), monaitoring's user reads the container API
# through the shared socket, and nothing but those reads gets through.
# Needs Docker with the compose plugin, and ss. Run from the repository root.
set -euo pipefail

export JOURNAL_GID=0 # the compose file asks for it; monaitoring itself is not started
compose=(docker compose -p monaitoring-ports -f packaging/container/compose.yaml)
curl_image=docker.io/curlimages/curl:8.11.1

listening() { ss -ltnH | awk '{print $4}' | sort -u; }

cleanup() { "${compose[@]}" down -v >/dev/null 2>&1 || true; }
trap cleanup EXIT

before=$(listening)
# The monaitoring service is left out: the check must not need its image.
"${compose[@]}" up -d --wait socket-proxy
new=$(comm -13 <(echo "$before") <(listening) | grep -vx '127.0.0.1:9130' || true)
if [ -n "$new" ]; then
  echo "compose up opened new ports: $new" >&2
  exit 1
fi

# status USER GROUP METHOD PATH: the HTTP status, or 000 when the socket refuses the user.
status() {
  docker run --rm --network none --user "$1:$1" --group-add "$2" \
    -v monaitoring-ports_proxy:/run/proxy:ro "$curl_image" \
    -s -o /dev/null -w '%{http_code}' -X "$3" \
    --unix-socket /run/proxy/api.sock "http://proxy$4" || true
}
expect() {
  local want=$1 got
  shift
  got=$(status "$@")
  echo "uid $1 group $2: $3 $4 -> $got"
  [ "$got" = "$want" ] || { echo "expected $want" >&2; exit 1; }
}

docker pull -q "$curl_image"
expect 200 9130 9130 GET '/containers/json?all=true'
expect 200 9130 9130 GET /images/json
expect 200 9130 9130 GET /system/df
expect 403 9130 9130 GET /containers/x/export
expect 403 9130 9130 GET '/containers/x/archive?path=/etc'
expect 403 9130 9130 POST /containers/x/stop
expect 000 9999 9999 GET /containers/json
