#!/bin/sh
# deb: "remove" or "upgrade"; rpm: 0 for a removal, 1 for an update. Only a removal does anything.
program=/usr/bin/monaitoring
case "$1" in
  remove | 0) ;;
  *) exit 0 ;;
esac
# Only a service that runs this package: one of another copy is left alone.
grep -qs "^ExecStart=$program " /etc/systemd/system/monaitoring.service \
  /etc/systemd/system/monaitoring-report@.service || exit 0
if [ ! -d /run/systemd/system ]; then
  echo "systemd does not run here, so the unit files of monaitoring stay in /etc/systemd/system."
  exit 0
fi
if ! MONAITORING_PACKAGE_SCRIPT=1 "$program" install-service --uninstall --yes </dev/null; then
  echo "The service was not removed. Stop it by hand: sudo systemctl disable --now monaitoring"
fi
exit 0
