#!/bin/sh
# Your own check: how many mails wait in the Postfix queue.
# Usage: mail-queue.sh CHECKS_FOLDER [LIMIT]
# Run it from cron or a timer, for example every 15 minutes.
set -eu
checks=${1:?usage: mail-queue.sh CHECKS_FOLDER [LIMIT]}
limit=${2:-50}

# A queue that cannot be read is a failure, not an empty queue: say so, do not write "ok".
if ! queue=$(postqueue -p 2>/dev/null); then
    status=failing
    message="postqueue cannot read the queue; run it by hand as the user of this check"
else
    # One line of `postqueue -p` starts with the queue id of a mail.
    waiting=$(printf '%s\n' "$queue" | grep -c '^[0-9A-F]' || true)
    if [ "$waiting" -gt "$limit" ]; then
        status=failing
        message="$waiting mails wait in the queue, more than $limit; look with postqueue -p"
    else
        status=ok
        message=""
    fi
fi

tmp="$checks/.mail-queue.tmp"
printf '{"name": "mail queue", "status": "%s", "message": "%s", "severity": "minor", "valid_for": "1h"}\n' \
    "$status" "$message" > "$tmp"
mv "$tmp" "$checks/mail-queue.json"
