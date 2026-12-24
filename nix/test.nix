# NixOS VM test: the module starts monaitoring, the OnFailure hook reports a failed unit,
# monaitoring's own units do not report themselves, /metrics serves Prometheus text, and a
# linked NixOS configuration repository (nixosRepo) is checked out.
self: {
  name = "monaitoring";
  nodes.machine =
    { pkgs, ... }:
    let
      # A tiny configuration repository in the store, fetched over file:// (no network).
      configRepo =
        pkgs.runCommand "nixos-config-repo"
          {
            nativeBuildInputs = [ pkgs.git ];
            GIT_AUTHOR_NAME = "t";
            GIT_AUTHOR_EMAIL = "t@t";
            GIT_COMMITTER_NAME = "t";
            GIT_COMMITTER_EMAIL = "t@t";
          }
          ''
            mkdir -p $out/hosts/machine
            cd $out
            echo '{ ... }: { services.nginx.enable = true; }' > hosts/machine/default.nix
            git init --quiet --initial-branch=main
            git add .
            git commit --quiet -m init
          '';
    in
    {
      imports = [ self.nixosModules.default ];
      services.monaitoring = {
        enable = true;
        settings.detectors.dns.names = [ ];
        # A tier-2 chain whose fallback reads its key from the environment file; the
        # service must accept the config and start with the file loaded.
        settings.models.escalation = {
          provider = "claude-code";
          fallbacks = [
            {
              provider = "openai";
              url = "https://api.openai.com/v1";
              model = "gpt-5";
              api_key_env = "OPENAI_API_KEY";
            }
          ];
        };
        environmentFile = "/etc/monaitoring-env";
        # No Claude Code CLI: pkgs.claude-code is unfree, and the module refuses a claude-code
        # provider without it. The test calls no model.
        claudePackage = null;
        nixosRepo = {
          enable = true;
          url = "file://${configRepo}";
          path = "hosts/machine";
          forge = "gitea"; # read-only here; checks that the option reaches the config
        };
        settings.metrics.enabled = true;
      };
      environment.etc."monaitoring-env".text = "OPENAI_API_KEY=sk-test";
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
    assert "/etc/monaitoring-env" in machine.succeed(
        "systemctl show -p EnvironmentFiles monaitoring.service"
    )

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
    # The report unit succeeded (it is collected, so look at the journal). It can still be
    # running here: the scan of the units may have opened the incident first.
    machine.wait_until_succeeds(
        "journalctl -u 'monaitoring-report@broken.service.service' | grep -c 'Finished\\|Deactivated'",
        timeout=60,
    )
    machine.succeed("curl -sf http://127.0.0.1:9130/api/health | jq -e '.status == \"ok\"'")
    machine.succeed("(monaitoring doctor || true) | grep -c '^ok    service: runs, and starts'")
    # `grep -c` and not `-q`, which stops reading at the first match: curl then fails.
    machine.succeed("curl -sf http://127.0.0.1:9130/ | grep -c '<div id=\"root\">'")

    # The configuration repository is checked out and its tools are offered.
    machine.wait_until_succeeds(
        "curl -sf http://127.0.0.1:9130/api/settings | jq -e '.nixos.commit != null and .nixos.branch == \"main\" and .nixos.forge == \"gitea\"'",
        timeout=60,
    )
    machine.succeed("curl -sf http://127.0.0.1:9130/api/settings | jq -e '.tools | index(\"nixos_read_file\")'")
    machine.succeed("test -f /var/lib/monaitoring/nixos-repo/hosts/machine/default.nix")
    # Prometheus exposition (metrics.enabled), with the failed unit counted.
    machine.succeed("curl -sf http://127.0.0.1:9130/metrics | grep -c '^monaitoring_build_info{'")
    machine.succeed(
        "curl -sf http://127.0.0.1:9130/metrics"
        " | grep -E '^monaitoring_signals_total\\{source=\"systemd\",status=\"failing\"\\} [1-9]'"
    )
  '';
}
