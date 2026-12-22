# NixOS module: services.monaitoring.
#
#   imports = [ monaitoring.nixosModules.default ];
#   services.monaitoring = {
#     enable = true;
#     settings = {
#       models.default = { provider = "openai"; url = "http://127.0.0.1:8081/v1"; model = "qwen4"; };
#       # Tier 2: the Claude subscription, then OpenAI if it fails (no login, limit hit).
#       models.escalation = {
#         provider = "claude-code";
#         fallbacks = [ { provider = "openai"; url = "https://api.openai.com/v1";
#                         model = "gpt-5"; api_key_env = "OPENAI_API_KEY"; } ];
#       };
#       discovery.caddy.enabled = true;
#       metrics.enabled = true;  # Prometheus / OpenTelemetry scrape on :9130/metrics
#     };
#     # Secrets (the ntfy topic URL, app tokens) do not belong in the Nix store: put the
#     # whole config in a file that agenix/sops-nix writes, and point configFile at it.
#     configFile = config.age.secrets.monaitoring.path;
#     environmentFile = config.age.secrets.monaitoring-env.path;   # OPENAI_API_KEY=...
#   };
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.monaitoring;
  yaml = pkgs.formats.yaml { };
  stateDir = "/var/lib/monaitoring";
  generated = yaml.generate "monaitoring.yaml" (
    lib.recursiveUpdate { server.state_dir = stateDir; } cfg.settings
  );
  configPath = if cfg.configFile != null then cfg.configFile else generated;
  exe = lib.getExe cfg.package;

  # The OnFailure= drop-in for every service, with same-name masks (symlinks to /dev/null)
  # for monaitoring itself and its report units, so a failed report never reports itself.
  hooks = pkgs.runCommand "monaitoring-onfailure" { } ''
    d=$out/lib/systemd/system
    mkdir -p $d/service.d $d/monaitoring.service.d $d/monaitoring-report@.service.d
    cat > $d/service.d/10-monaitoring.conf <<'CONF'
    [Unit]
    OnFailure=monaitoring-report@%n.service
    CONF
    ln -s /dev/null $d/monaitoring.service.d/10-monaitoring.conf
    ln -s /dev/null $d/monaitoring-report@.service.d/10-monaitoring.conf
  '';

  hardening = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectControlGroups = true;
    ProtectClock = true;
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    CapabilityBoundingSet = "";
    SystemCallFilter = "@system-service";
    SystemCallArchitectures = "native";
  };
in
{
  options.services.monaitoring = {
    enable = lib.mkEnableOption "monaitoring, AI monitoring for this host";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.monaitoring;
      defaultText = lib.literalExpression "monaitoring.packages.\${system}.monaitoring";
      description = "The monaitoring package.";
    };

    settings = lib.mkOption {
      type = yaml.type;
      default = { };
      example = lib.literalExpression ''
        {
          models.default = { provider = "openai"; url = "http://127.0.0.1:11434/v1"; };
          detectors.dns.names = [ "example.com" ];
          discovery.caddy.enabled = true;
          metrics.enabled = true; # GET /metrics for Prometheus or an OTel Collector
        }
      '';
      description = ''
        monaitoring configuration (see examples/monaitoring.yaml). Written to the Nix store,
        which is world-readable: keep secrets out (use `token_file`, `url_file`,
        `api_key_file`, `api_key_env` with `environmentFile`, or `configFile`).
        `server.state_dir` is fixed to ${stateDir}.
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/agenix/monaitoring.yaml";
      description = ''
        A config file outside the Nix store (e.g. written by agenix or sops-nix), used instead
        of `settings`. It must be readable by the `monaitoring` group.
      '';
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/agenix/monaitoring-env";
      description = ''
        An environment file (`KEY=value` lines, e.g. written by agenix or sops-nix) for the
        service, kept out of the Nix store. Use it for model API keys that a provider reads
        through `api_key_env` (e.g. `OPENAI_API_KEY`), or `ANTHROPIC_API_KEY` for the
        `anthropic` and `claude-code` providers.
      '';
    };

    reportFailures = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Add `OnFailure=monaitoring-report@%n.service` to every service, so a failure is
        reported the moment it happens (the D-Bus scan still catches it within 30 s without).
      '';
    };

    extraGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "podman" ];
      description = "Extra groups for the service, e.g. to read a container API socket.";
    };

    path = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      example = lib.literalExpression "[ pkgs.claude-code config.hardware.nvidia.package.bin ]";
      description = "Extra programs on the service's PATH (claude-code, nvidia-smi).";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.monaitoring = { };
    users.users.monaitoring = {
      isSystemUser = true;
      group = "monaitoring";
      extraGroups = [ "systemd-journal" ] ++ cfg.extraGroups;
      home = stateDir;
    };

    environment.systemPackages = [ cfg.package ];
    systemd.packages = lib.mkIf cfg.reportFailures [ hooks ];

    systemd.services.monaitoring = {
      description = "monaitoring: AI monitoring for Linux hosts";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      restartTriggers = [ configPath ];
      path = [ config.systemd.package ] ++ cfg.path; # journalctl
      environment.HOME = stateDir; # claude-code keeps its login here
      serviceConfig = hardening // {
        ExecStart = "${exe} run --config ${configPath}";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        Restart = "on-failure";
        RestartSec = 5;
        User = "monaitoring";
        Group = "monaitoring";
        StateDirectory = "monaitoring";
        StateDirectoryMode = "0700";
        ProtectHome = "read-only";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
      };
    };

    systemd.services."monaitoring-report@" = lib.mkIf cfg.reportFailures {
      description = "Report failure of %i to monaitoring";
      # No default dependencies: with them, queueing a report during early boot pulls
      # sysinit.target back in, which restarts the unit that just failed, which queues
      # another report, and boot never finishes.
      unitConfig = {
        DefaultDependencies = false;
        CollectMode = "inactive-or-failed";
      };
      serviceConfig = hardening // {
        Type = "oneshot";
        ExecStart = "${exe} report %i --config ${configPath}";
        LoadCredential = "monaitoring-hook:${stateDir}/hook-token";
        User = "monaitoring";
        Group = "monaitoring";
        RemoveIPC = true;
        ProtectHome = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
        ];
        TimeoutStartSec = 30;
      };
    };
  };
}
