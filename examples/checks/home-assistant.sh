#!/bin/sh
# Your own check: one value of Home Assistant, here a humidity sensor in a cellar.
# Usage: home-assistant.sh CHECKS_FOLDER
# The address of Home Assistant and the file with its access token are read from the
# environment, so that this script holds no secret. Create the token in your Home Assistant
# profile and keep the file readable by the user that runs this script only.
# Set HA_URL (for example http://192.0.2.1:8123), HA_TOKEN_FILE and HA_ENTITY, for example
# sensor.cellar_humidity. Run it from cron or a timer, for example every 10 minutes.
set -eu
checks=${1:?usage: home-assistant.sh CHECKS_FOLDER}
: "${HA_URL:?set HA_URL}" "${HA_TOKEN_FILE:?set HA_TOKEN_FILE}" "${HA_ENTITY:?set HA_ENTITY}"
limit=${HA_LIMIT:-75}

# The answer holds the state of the entity as JSON: "state": "81.2".
state=$(curl -fsS -m 10 -H "Authorization: Bearer $(cat "$HA_TOKEN_FILE")" \
    "$HA_URL/api/states/$HA_ENTITY" | sed -n 's/.*"state": *"\([^"]*\)".*/\1/p')
if [ -z "$state" ]; then
    status=failing
    message="Home Assistant gives no state for $HA_ENTITY; check HA_URL and the entity name"
elif ! printf '%s\n' "$state" | grep -Eq '^-?[0-9]+(\.[0-9]+)?$'; then
    # "unavailable" and "unknown" count as 0 in a comparison, which would look fine.
    status=failing
    message="Home Assistant has no number for $HA_ENTITY; check the sensor and its battery"
elif awk -v s="$state" -v l="$limit" 'BEGIN { exit !(s + 0 > l + 0) }'; then
    status=failing
    message="cellar humidity is $state %, above $limit %"
else
    status=ok
    message=""
fi

tmp="$checks/.cellar-humidity.tmp"
printf '{"name": "cellar humidity", "status": "%s", "message": "%s", "valid_for": "1h"}\n' \
    "$status" "$message" > "$tmp"
mv "$tmp" "$checks/cellar-humidity.json"
