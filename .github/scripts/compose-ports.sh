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

# Docker Hub answers "502 Bad Gateway" now and then, which says nothing about this file.
three_times() {
  local n
  for n in 1 2 3; do
    "$@" && return
    sleep $((n * 10))
  done
  return 1
}

three_times "${compose[@]}" pull -q socket-proxy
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

three_times docker pull -q "$curl_image"
expect 200 9130 9130 GET '/containers/json?all=true'
expect 200 9130 9130 GET /images/json
expect 200 9130 9130 GET /system/df
# The one question about events that passes: the starts, signals and ends of one container.
filters="%7B%22container%22%3A%5B%22$(printf 'a%.0s' {1..64})%22%5D%2C%22event%22%3A%5B%22start%22%2C%22kill%22%2C%22die%22%2C%22stop%22%5D%7D"
expect 200 9130 9130 GET "/events?since=1&until=2&filters=$filters"
expect 403 9130 9130 GET '/events?since=1&until=2'
expect 403 9130 9130 GET "/events?since=1&until=9999999999&filters=$filters"
# Docker does not have Podman's API: the proxy lets it through, the engine answers 404.
expect 404 9130 9130 GET /v4.0.0/libpod/containers/x/json
expect 403 9130 9130 GET /v4.0.0/libpod/containers/x/export
expect 403 9130 9130 GET /containers/x/export
expect 403 9130 9130 GET '/containers/x/archive?path=/etc'
expect 403 9130 9130 POST /containers/x/stop
expect 000 9999 9999 GET /containers/json
