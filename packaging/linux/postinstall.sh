#!/bin/sh
# deb: postinst ("configure [version before]"). rpm: %posttrans, when the old files are gone.
# Both after an install and after an update. Always ends with 0: a problem of the service must
# not leave apt or dnf in a broken state.
program=/usr/bin/monaitoring
case "$1" in
  abort-*) exit 0 ;; # deb: something else failed
esac

# A service that is set up for this package, not for a copy that was installed in another way.
if grep -qs "^ExecStart=$program " /etc/systemd/system/monaitoring.service; then
  # A container or an image build: nothing runs that could be restarted.
  [ -d /run/systemd/system ] || exit 0
  if ! systemctl is-enabled --quiet monaitoring.service; then
    # Somebody switched it off. An update does not switch it on again.
    systemctl try-restart monaitoring.service
    echo "monaitoring is not enabled, so its unit files were not renewed."
    echo "To renew them and start it: sudo monaitoring install-service"
  elif ! "$program" install-service --yes </dev/null; then
    echo "The new version is installed, but the service was not updated, and it may not start again."
    echo "Correct what is written above, then run: sudo monaitoring install-service"
  fi
  exit 0
fi

next=init
[ -e /etc/monaitoring/config.yaml ] && next=install-service
if [ -e /usr/local/bin/monaitoring ]; then
  echo "/usr/local/bin/monaitoring is there too, and 'monaitoring' means that one."
  echo "Run sudo $program $next, then remove the old one:"
  echo "https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/systemd/#install-change"
else
  echo "monaitoring is installed. Next step: sudo monaitoring $next"
fi
exit 0
