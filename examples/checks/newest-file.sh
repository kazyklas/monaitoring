#!/bin/sh
# Your own check: the age of the newest file in a folder, for a backup that writes often.
# Usage: newest-file.sh FOLDER CHECKS_FOLDER [MAX_MINUTES]
# Run it from cron or a timer, for example every 10 minutes. It writes one result file and
# never changes the folder it looks at.
set -eu
folder=${1:?usage: newest-file.sh FOLDER CHECKS_FOLDER [MAX_MINUTES]}
checks=${2:?usage: newest-file.sh FOLDER CHECKS_FOLDER [MAX_MINUTES]}
max=${3:-1440}
# A quote or a backslash in the name of the folder would break the JSON.
place=$(basename "$folder" | tr '"\\' '__')
name="newest file in $place"

newest=$(find "$folder" -maxdepth 1 -type f -printf '%T@\n' | sort -n | tail -n 1 | cut -d. -f1)
if [ -z "$newest" ]; then
    status=failing
    message="no file in the folder"
else
    minutes=$(( ($(date +%s) - newest) / 60 ))
    if [ "$minutes" -gt "$max" ]; then
        status=failing
        message="the newest file is $minutes min old, at most $max min is allowed"
    else
        status=ok
        message=""
    fi
fi

# Two steps: a reader never sees half a file. The name does not end in .json until it is whole.
# One result for each folder, so that several folders can be watched.
tmp="$checks/.newest-file-$place.tmp"
printf '{"name": "%s", "status": "%s", "message": "%s", "valid_for": "2h"}\n' \
    "$name" "$status" "$message" > "$tmp"
mv "$tmp" "$checks/newest-file-$place.json"
