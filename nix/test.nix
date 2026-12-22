# NixOS VM test: the module starts monaitoring, the OnFailure hook reports a failed unit,
# and monaitoring's own units do not report themselves.
self: {
  name = "monaitoring";
  nodes.machine =
    { pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      services.monaitoring = {
        enable = true;
        settings.detectors.dns.names = [ ];
      };
      environment.systemPackages = [ pkgs.curl pkgs.jq ];
      systemd.services.broken = {
        serviceConfig = {
          Type = "oneshot";
          ExecStart = "${pkgs.coreutils}/bin/false";
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("monaitoring.service")
    machine.wait_for_open_port(9130)
    machine.wait_for_file("/var/lib/monaitoring/hook-token")

    # The drop-in applies to ordinary services, and is masked for monaitoring's own.
    assert "monaitoring-report@broken.service.service" in machine.succeed(
        "systemctl show -p OnFailure broken.service"
    )
    assert machine.succeed("systemctl show -p OnFailure monaitoring.service").strip() == "OnFailure="

    machine.fail("systemctl start broken.service")
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:9130/api/incidents | jq -e '.[] | select(.title | test(\"broken.service\"))'",
        timeout=60,
    )
    # The report unit succeeded (it is collected, so look at the journal).
    machine.succeed("journalctl -u 'monaitoring-report@broken.service.service' | grep -q 'Finished\\|Deactivated'")
    machine.succeed("curl -sf http://127.0.0.1:9130/api/health | jq -e '.status == \"ok\"'")
    machine.succeed("curl -sf http://127.0.0.1:9130/ | grep -q '<div id=\"root\">'")
  '';
}
