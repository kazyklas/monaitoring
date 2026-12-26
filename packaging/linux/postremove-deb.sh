#!/bin/sh
# apt purge: also what the block "install-remove-data" of the docs removes (tests compare them).
[ "$1" = purge ] || exit 0
if [ -e /usr/local/bin/monaitoring ]; then
  echo "Settings and data are kept: /usr/local/bin/monaitoring still uses them."
  exit 0
fi
rm -rf /etc/monaitoring /var/lib/monaitoring
if getent passwd monaitoring >/dev/null; then
  userdel monaitoring || echo "The user monaitoring is still there: sudo userdel monaitoring"
fi
exit 0
