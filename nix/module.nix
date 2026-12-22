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
#         config_dir = "/var/lib/monaitoring/claude";  # its own login, see claudeConfigDir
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
#     path = [ pkgs.claude-code ];
#     # A Claude subscription login for the service (not your own ~/.claude). Once:
#     #   sudo -u monaitoring env CLAUDE_CONFIG_DIR=/var/lib/monaitoring/claude claude auth login
#     claudeConfigDir = "/var/lib/monaitoring/claude";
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
  repo = cfg.nixosRepo;
  yaml = pkgs.formats.yaml { };
  stateDir = "/var/lib/monaitoring";
  # The repository token is handed over by systemd (LoadCredential), so its file may stay
  # readable by root only (agenix, sops-nix).
  repoTokenPath = "/run/credentials/monaitoring.service/nixos-token";
  repoSettings = lib.optionalAttrs repo.enable {
    nixos = lib.filterAttrs (_: v: v != null) {
      enabled = true;
      repo = repo.url;
      inherit (repo) branch path;
      token_file = if repo.tokenFile != null then repoTokenPath else null;
      pr_enabled = repo.pullRequests;
      pr_tiers = repo.pullRequestTiers;
      inherit (repo) forge;
      api_url = repo.apiUrl;
    };
  };
  generated = yaml.generate "monaitoring.yaml" (
    lib.recursiveUpdate (lib.recursiveUpdate { server.state_dir = stateDir; } repoSettings) cfg.settings
  );
  needsGit = repo.enable || (cfg.settings.nixos.enabled or false);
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

    claudeConfigDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/monaitoring/claude";
      description = ''
        A Claude Code config folder with a subscription login for the `claude-code` provider
        (set `config_dir` to the same path in its settings). The service may write it
        (ReadWritePaths), because the CLI saves refreshed logins there. A string, not a Nix
        path, so the login never lands in the Nix store. The folder and its
        `.credentials.json` must belong to the `monaitoring` user: give the service a login
        of its own, e.g. `sudo -u monaitoring env CLAUDE_CONFIG_DIR=/var/lib/monaitoring/claude
        claude auth login`. Not under `/home`, `/root` or `/run/user` (asserted): the
        service runs as another user, ProtectHome keeps those read-only, and monaitoring
        refuses a login it does not own. Only the login is used from the folder; its
        settings, hooks, plugins and CLAUDE.md are ignored. A long-lived token
        from `claude setup-token` in `api_key_file` is the alternative that never needs
        refreshing.
      '';
    };

    nixosRepo = {
      enable = lib.mkEnableOption ''
        linking the NixOS configuration repository this host is built from: the model reads
        it (evidence and read-only tools) to see how the failing service is configured
      '';

      url = lib.mkOption {
        type = lib.types.str;
        example = "https://github.com/me/nixos-config";
        description = ''
          The repository: an https:// URL (GitHub, GitLab or Gitea/Forgejo for pull
          requests), or file:// for a
          repository on this host. No credentials in the URL: use `tokenFile`.
        '';
      };

      branch = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "main";
        description = "The branch this host is built from (default: the remote's default branch).";
      };

      path = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "hosts/beast";
        description = "Where this host's configuration lives in the repository (a hint for the model).";
      };

      tokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "/run/agenix/monaitoring-github-token";
        description = ''
          A file holding a token, for a private repository and for pull requests. GitHub: a
          fine-grained token with Contents and Pull requests read/write on this repository.
          GitLab: a project access token (Developer role) with the `api` scope. Gitea/Forgejo:
          an access token with repository read/write. Passed to the service with
          LoadCredential, so it may be readable by root only.
          Never put the token in the URL or in `settings`.
        '';
      };

      pullRequests = lib.mkEnableOption ''
        pull requests: the models of the tiers in `pullRequestTiers` may push a proposed fix
        to a new branch (monaitoring/<host>/incident-<id>, never the default branch, never
        forced) and open a pull request (GitHub, Gitea/Forgejo) or merge request (GitLab) for
        you to review, one per incident across tiers. Needs `tokenFile` and an https:// URL
      '';

      pullRequestTiers = lib.mkOption {
        type = lib.types.nonEmptyListOf (
          lib.types.enum [
            1
            2
          ]
        );
        default = [
          1
          2
        ];
        example = [ 2 ];
        description = ''
          Which tiers may open pull requests (with `pullRequests`): 1 (the default model) and
          2 (the escalation model), each with its fallbacks. Tier 1 on `tools: auto` then gets
          the repository tools (and only those).
        '';
      };

      forge = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "github"
            "gitlab"
            "gitea"
          ]
        );
        default = null;
        example = "gitea";
        description = ''
          Where pull requests are opened (`gitea` covers Forgejo). Default: detected from the
          URL's host (github.com; gitlab.com or a host with "gitlab" in it; codeberg.org or a
          host with "gitea"/"forgejo" in it). Set it for any other self-hosted instance.
        '';
      };

      apiUrl = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "https://git.example.org/api/v4";
        description = ''
          The forge's API root, for a self-hosted instance where it is not the usual one
          (https://HOST/api/v3 for GitHub Enterprise, /api/v4 for GitLab, /api/v1 for
          Gitea/Forgejo).
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !repo.pullRequests || (repo.enable && repo.tokenFile != null);
        message = "services.monaitoring.nixosRepo.pullRequests needs nixosRepo.enable and nixosRepo.tokenFile";
      }
      {
        assertion =
          cfg.claudeConfigDir == null
          || (lib.hasPrefix "/" cfg.claudeConfigDir && !lib.hasPrefix "/nix/store" cfg.claudeConfigDir);
        message = "services.monaitoring.claudeConfigDir must be an absolute path outside the Nix store";
      }
      {
        # ProtectHome=read-only keeps these read-only for the service whatever
        # ReadWritePaths says, and a folder there belongs to a person, not to the service.
        assertion =
          cfg.claudeConfigDir == null
          || !lib.any (p: cfg.claudeConfigDir == p || lib.hasPrefix "${p}/" cfg.claudeConfigDir) [
            "/home"
            "/root"
            "/run/user"
          ];
        message = "services.monaitoring.claudeConfigDir must not be under /home, /root or /run/user (the service cannot write there, and it needs a login of its own): use e.g. /var/lib/monaitoring/claude";
      }
    ];
    warnings = lib.optional (repo.enable && cfg.configFile != null) ''
      services.monaitoring.nixosRepo is set together with configFile: settings are not generated,
      so add the `nixos:` section to your config file yourself${
        lib.optionalString (repo.tokenFile != null) " (token_file: ${repoTokenPath})"
      }.
    '';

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
      path = [ config.systemd.package ] ++ lib.optional needsGit pkgs.git ++ cfg.path; # journalctl, git
      environment.HOME = stateDir; # claude-code keeps its login here
      serviceConfig =
        hardening
        // {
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
        }
        // lib.optionalAttrs (repo.enable && repo.tokenFile != null) {
          LoadCredential = "nixos-token:${repo.tokenFile}";
        }
        // lib.optionalAttrs (cfg.claudeConfigDir != null) {
          # Writable through ProtectSystem/ProtectHome: the CLI saves refreshed logins here.
          # "-": a missing folder does not stop the service; the provider reports it and
          # the next fallback runs.
          ReadWritePaths = [ "-${cfg.claudeConfigDir}" ];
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
