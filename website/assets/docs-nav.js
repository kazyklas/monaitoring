// The list on the left of every docs page, and the order of "before" and "after".
// A new page is one line here (and one on /docs/). scripts/check_docs.py reads this as JSON.
window.DOCS_NAV = [
  ["Start", [
    ["/docs/", "Get started"],
    ["/docs/guides/", "Guides"]
  ]],
  ["Install", [
    ["/docs/install/", "Install methods"],
    ["/docs/nixos/", "NixOS"],
    ["/docs/container/", "Container"],
    ["/docs/systemd/", "systemd service"],
    ["/docs/config/", "Configuration file"],
    ["/docs/upkeep/", "Update, back up, remove"]
  ]],
  ["What is watched", [
    ["/docs/websites/", "Websites, ports and pings"],
    ["/docs/checks/", "Detectors and checks"],
    ["/docs/disks/", "Disks and drives"],
    ["/docs/hardware/", "Hardware"],
    ["/docs/containers/", "Containers and images"],
    ["/docs/jobs/", "Jobs and backups"],
    ["/docs/own-checks/", "Your own checks"]
  ]],
  ["Alerts", [
    ["/docs/alerts/", "How alerts behave"],
    ["/docs/quiet/", "Mute, pause, quiet hours"],
    ["/docs/notifiers/", "Notifiers"],
    ["/docs/names/", "Names of notifiers"]
  ]],
  ["AI", [
    ["/docs/ai/", "AI diagnosis"],
    ["/docs/ai-models/", "Models and providers"],
    ["/docs/claude/", "Claude subscription"],
    ["/docs/nixos-repo/", "NixOS repository"]
  ]],
  ["Dashboard and API", [
    ["/docs/dashboard/", "Dashboard"],
    ["/docs/access/", "Who can open it"],
    ["/docs/proxy/", "Behind a reverse proxy"],
    ["/docs/metrics/", "Metrics"],
    ["/docs/api/", "HTTP API"],
    ["/docs/cli/", "Command line"]
  ]],
  ["Help", [
    ["/docs/troubleshooting/", "Troubleshooting"],
    ["/docs/trouble-start/", "Start and dashboard problems"],
    ["/docs/trouble-messages/", "Message problems"],
    ["/docs/trouble-checks/", "Check problems"],
    ["/docs/trouble-disks/", "Disk and hardware problems"],
    ["/docs/trouble-ai/", "AI problems"],
    ["/docs/security/", "Security model"],
    ["/docs/words/", "Words in these docs"],
    ["/docs/contributing/", "Contributing"]
  ]]
];
