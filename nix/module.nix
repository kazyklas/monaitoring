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
#                         model = "gpt-6.2-sol"; api_key_env = "OPENAI_API_KEY"; } ];
#       };
#       discovery.caddy.enabled = true;
#       metrics.enabled = true;  # Prometheus / OpenTelemetry scrape on :9130/metrics
#     };
#     # Secrets (the ntfy topic URL, app tokens) do not belong in the Nix store: put the
#     # whole config in a file that agenix/sops-nix writes, and point configFile at it.
#     configFile = config.age.secrets.monaitoring.path;
#     environmentFile = config.age.secrets.monaitoring-env.path;   # OPENAI_API_KEY=...
#     # Your Claude subscription for the claude-code provider: copied into the service's own
#     # folder (config_dir and pkgs.claude-code are wired automatically). Needs
#     #   nixpkgs.config.allowUnfreePredicate = pkg: builtins.elem (lib.getName pkg) [ "claude-code" ];
#     # (With configFile, settings are not generated: the module warns with the keys to add.)
#     claudeCredentialsFile = "/home/me/.claude/.credentials.json";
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
  # A Claude subscription for the claude-code provider. With claudeCredentialsFile (your own
  # login), root copies that file to claudeSeedPath whenever it changes (a path unit), and
  # the service copies it into its own folder on its next run when it holds a new login.
  claudeSeedPath = "${stateDir}/claude-seed.json";
  claudeDir =
    if cfg.claudeConfigDir != null then
      cfg.claudeConfigDir
    else if cfg.claudeCredentialsFile != null then
      "${stateDir}/claude"
    else
      null;
  claudeKeys = lib.filterAttrs (_: v: v != null) {
    config_dir = claudeDir;
    credentials_seed_file = if cfg.claudeCredentialsFile != null then claudeSeedPath else null;
  };
  isClaude = p: (p.provider or "openai") == "claude-code";
  # Keys a provider sets itself win; a provider with an API key or token is left alone.
  injectOne =
    p: if isClaude p && !(p ? api_key_file) && !(p ? api_key_env) then claudeKeys // p else p;
  # monaitoring takes one fallback without a list, and a section or list that is null, so the
  # module has to as well.
  fallbacksOf = t: if (t.fallbacks or null) == null then [ ] else lib.toList t.fallbacks;
  injectTier =
    t:
    injectOne t
    // lib.optionalAttrs (fallbacksOf t != [ ]) { fallbacks = map injectOne (fallbacksOf t); };
  userModels = if (cfg.settings.models or null) == null then { } else cfg.settings.models;
  userTiers = lib.filter (t: t != null) [
    (userModels.default or null)
    (userModels.escalation or null)
  ];
  claudeProviders = lib.concatMap (t: lib.filter isClaude ([ t ] ++ fallbacksOf t)) userTiers;
  settings =
    if claudeKeys == { } || userModels == { } then
      cfg.settings
    else
      cfg.settings
      // {
        models = lib.mapAttrs (
          n: t:
          if
            lib.elem n [
              "default"
              "escalation"
            ]
            && t != null
          then
            injectTier t
          else
            t
        ) userModels;
      };
  # The CLI: pkgs.claude-code unless the user brings one (in `path`, or a provider `command`).
  wantClaude = claudeProviders != [ ] || claudeDir != null;
  userHasClaude =
    lib.any (p: lib.getName p == "claude-code") cfg.path || lib.any (p: p ? command) claudeProviders;
  addClaude = wantClaude && !userHasClaude && cfg.claudePackage != null;
  # pkgs.claude-code is unfree: without allowUnfree it throws on evaluation. tryEval turns
  # that into the assertion below, with a message that says what to do.
  claudeEvaluates = cfg.claudePackage != null && (builtins.tryEval cfg.claudePackage.outPath).success;

  unchecked = yaml.generate "monaitoring.yaml" (
    lib.recursiveUpdate (lib.recursiveUpdate { server.state_dir = stateDir; } repoSettings) settings
  );
  # A config that cannot be loaded never reaches the computer: exit code 2. With 1 it loads,
  # so monaitoring starts and the build goes on; the lines say what cannot work. --no-files:
  # the secrets are not there while the system is built. Left out when the computer that
  # builds cannot run programs of the one the system is for.
  generated =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "monaitoring.yaml" { } ''
        rc=0
        ${exe} check-config --no-files ${unchecked} || rc=$?
        if [ "$rc" -gt 1 ]; then exit "$rc"; fi
        cp ${unchecked} $out
      ''
    else
      unchecked;
  # Whose login claudeCredentialsFile is: set, or derived from /home/<user>/... or /root/...
  claudeOwner =
    let
      file = toString cfg.claudeCredentialsFile;
      home = lib.match "/home/([^/]+)/.+" file;
    in
    if cfg.claudeCredentialsOwner != null then
      cfg.claudeCredentialsOwner
    else if home != null then
      lib.head home
    else if lib.hasPrefix "/root/" file then
      "root"
    else
      null;
  # Root starts it (to reach a 0600 file in a home and write into the state directory), but
  # the file is read AS ITS OWNER (setpriv), after refusing symlinks, other owners and big
  # files. So whoever controls the home can only ever hand over what they can read
  # themselves, never /etc/shadow or monaitoring's own secrets through a planted link.
  # Writes an atomic 0600 copy owned by monaitoring; never writes to the source. A missing
  # or refused source keeps the current copy.
  claudeSeedScript = pkgs.writeShellScript "monaitoring-claude-seed" ''
    set -eu
    umask 077
    PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.util-linux
        pkgs.getent
      ]
    }
    src=${lib.escapeShellArg (toString cfg.claudeCredentialsFile)}
    owner=${lib.escapeShellArg (toString claudeOwner)}
    max=${toString (64 * 1024)}
    keep() { echo "$src: $1; keeping the current copy" >&2; exit 0; }
    [ -L "$src" ] && keep "is a symlink, refused"
    [ -e "$src" ] || keep "does not exist"
    [ -f "$src" ] || keep "is not a regular file, refused"
    want=$(getent passwd "$owner" | cut -d: -f3)
    [ -n "$want" ] || keep "user $owner does not exist"
    uid=$(stat -c %u -- "$src")
    gid=$(stat -c %g -- "$src")
    [ "$uid" = "$want" ] || keep "is owned by uid $uid, not by $owner, refused"
    tmp=$(mktemp ${stateDir}/.claude-seed.XXXXXX)
    trap 'rm -f "$tmp"' EXIT
    # Opened by the owner, not by root: a link swapped in after the checks above still only
    # reaches what the owner may read. head caps the size during the read.
    setpriv --reuid="$uid" --regid="$gid" --clear-groups -- head -c $((max + 1)) -- "$src" > "$tmp" \
      || keep "cannot be read by $owner"
    [ "$(stat -c %s -- "$tmp")" -le "$max" ] || keep "is larger than 64 KiB, refused"
    chown monaitoring:monaitoring "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" ${claudeSeedPath}
    trap - EXIT
  '';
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
        monaitoring configuration (see examples/monaitoring.yaml). It is checked while the
        system is built (`check-config --no-files`): a mistake that would keep monaitoring
        from loading it fails the build, anything else is only printed. Written to the Nix store,
        which is world-readable: keep secrets out (use `token_file`, `url_file`,
        `api_key_file`, `api_key_env` with `environmentFile`, or `configFile`).
        The module sets `server.state_dir` to ${stateDir}. Do not change it: the service may
        write nowhere else.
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
        A service that systemd restarts by itself is only counted.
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
      example = lib.literalExpression "[ pkgs.claude-code ]";
      description = "Extra programs on the service's PATH, e.g. claude-code. nvidia-smi is found without this.";
    };

    claudeConfigDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/monaitoring/claude";
      defaultText = lib.literalExpression ''"/var/lib/monaitoring/claude" when claudeCredentialsFile is set, else null'';
      description = ''
        The service's own Claude Code config folder for the `claude-code` provider. It is
        created (0700, owned by `monaitoring`), made writable for the service (the CLI saves
        refreshed logins there), and set as `config_dir` on every claude-code provider in
        `settings` that does not set its own. A string, not a Nix path, so the login never
        lands in the Nix store. Not under `/home`, `/root` or `/run/user` (asserted):
        ProtectHome keeps those read-only for the service. Fill it with
        `claudeCredentialsFile` (your own login), or log in once as the service user:
        `sudo -u monaitoring env CLAUDE_CONFIG_DIR=/var/lib/monaitoring/claude claude auth login`.
        Only the login is used from the folder; its settings, hooks, plugins and CLAUDE.md
        are ignored.
      '';
    };

    claudeCredentialsFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/home/alice/.claude/.credentials.json";
      description = ''
        Your own Claude subscription login (`~/.claude/.credentials.json`) for the
        `claude-code` provider, with nothing else to wire: the service keeps running as
        `monaitoring` and gets its own copy in `claudeConfigDir`. A root-started unit copies
        this file to ${claudeSeedPath} at boot and whenever it changes (a path unit),
        reading it as `claudeCredentialsOwner` (never as root) after refusing symlinks, other
        owners and files over 64 KiB, so it may stay 0600 in your home; the service copies that into its folder when it holds a new login,
        and never writes back. `config_dir` and `credentials_seed_file` are set on every
        claude-code provider in `settings`, and `pkgs.claude-code` is put on the service's
        PATH. A string, never copied to the Nix store.

        Trade-off: the copy and your own login share one refresh token, so a refresh on one
        side can log the other out. Logging in again on your side heals the service at its
        next run. A `claude setup-token` token in `api_key_file` never has this problem.
      '';
    };

    claudeCredentialsOwner = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "alice";
      defaultText = lib.literalMD "`<user>` for `/home/<user>/...`, `root` for `/root/...`";
      description = ''
        The user whose login `claudeCredentialsFile` is. The copy is refused unless the file
        belongs to this user, and the file is read as this user (never as root), so a symlink
        or a swapped file can only hand over what this user can read anyway. Required when
        the path is not under `/home/<user>/` or `/root/`.
      '';
    };

    claudePackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = pkgs.claude-code;
      defaultText = lib.literalExpression "pkgs.claude-code";
      description = ''
        The Claude Code CLI put on the service's PATH when a claude-code provider,
        `claudeConfigDir` or `claudeCredentialsFile` is configured, unless `path` already has
        a `claude-code` package or a provider sets `command`. It is unfree: allow it with
        `nixpkgs.config.allowUnfreePredicate = pkg: builtins.elem (lib.getName pkg) [ "claude-code" ];`
        (or `allowUnfree = true`). `null` adds nothing.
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
        example = "hosts/myhost";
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
    # The checks of the dashboard are off on NixOS: the Nix settings are the source. A user
    # who wants the page to edit them sets `settings.server.edit_in_dashboard = true`.
    services.monaitoring.settings.server.edit_in_dashboard = lib.mkDefault false;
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
      {
        assertion =
          cfg.claudeCredentialsFile == null
          || (
            lib.hasPrefix "/" cfg.claudeCredentialsFile && !lib.hasPrefix "/nix/store" cfg.claudeCredentialsFile
          );
        message = "services.monaitoring.claudeCredentialsFile must be an absolute path outside the Nix store, e.g. /home/alice/.claude/.credentials.json";
      }
      {
        assertion = cfg.claudeCredentialsFile == null || claudeOwner != null;
        message = "services.monaitoring.claudeCredentialsOwner must be set (the user whose login claudeCredentialsFile is): it cannot be derived from a path outside /home/<user>/ and /root/";
      }
      {
        assertion = !addClaude || claudeEvaluates;
        message = ''
          services.monaitoring: the claude-code provider needs the Claude Code CLI, and
          pkgs.claude-code is unfree. Allow it:
            nixpkgs.config.allowUnfreePredicate = pkg: builtins.elem (lib.getName pkg) [ "claude-code" ];
          (or nixpkgs.config.allowUnfree = true), or set services.monaitoring.claudePackage = null
          and put your own `claude` in services.monaitoring.path.
        '';
      }
    ];
    warnings =
      lib.optional (repo.enable && cfg.configFile != null) ''
        services.monaitoring.nixosRepo is set together with configFile: settings are not generated,
        so add the `nixos:` section to your config file yourself${
          lib.optionalString (repo.tokenFile != null) " (token_file: ${repoTokenPath})"
        }.
      ''
      ++ lib.optional (claudeKeys != { } && cfg.configFile != null) ''
        services.monaitoring: claudeConfigDir/claudeCredentialsFile is set together with configFile:
        settings are not generated, so add these keys to every claude-code provider in your
        config file yourself (fallbacks included):
        ${lib.concatStringsSep "\n" (lib.mapAttrsToList (k: v: "  ${k}: ${v}") claudeKeys)}
      ''
      ++ lib.optional (claudeKeys != { } && cfg.configFile == null && claudeProviders == [ ]) ''
        services.monaitoring: claudeConfigDir/claudeCredentialsFile is set, but no provider in
        settings.models uses it. Add one, e.g. settings.models.escalation.provider = "claude-code";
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
      after = [
        "network-online.target"
        "nvidia-persistenced.service"
      ]
      ++ lib.optional (cfg.claudeCredentialsFile != null) "monaitoring-claude-seed.service";
      wants = [
        "network-online.target"
      ]
      ++ lib.optional (cfg.claudeCredentialsFile != null) "monaitoring-claude-seed.service";
      restartTriggers = [ configPath ];
      path = [
        config.systemd.package
      ] # journalctl
      ++ lib.optional (addClaude && claudeEvaluates) cfg.claudePackage
      ++ cfg.path;
      environment.HOME = stateDir; # claude-code keeps its login here
      serviceConfig =
        hardening
        // {
          ExecStart = "${exe} run --config ${configPath}";
          EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
          Restart = "on-failure";
          RestartSec = 5;
          # A monaitoring that hangs is restarted. 300 s and not less: a computer that is
          # out of memory is slow, and that is when monaitoring is needed.
          WatchdogSec = 300;
          NotifyAccess = "main";
          # No core file when the watchdog ends it: it would hold keys and tokens.
          LimitCORE = 0;
          # The files of an NVIDIA card, and nothing else of /dev (PrivateDevices stays).
          # "-": there may be none.
          BindPaths = map (name: "-/dev/${name}") (
            [
              "nvidiactl"
              "nvidia-caps"
            ]
            ++ map (i: "nvidia${toString i}") (lib.range 0 7)
          );
          DeviceAllow = [ "char-nvidia* rw" ];
          User = "monaitoring";
          Group = "monaitoring";
          StateDirectory = "monaitoring";
          StateDirectoryMode = "0700";
          ProtectHome = "read-only";
          # AF_NETLINK: read-only questions about which service listens on which port;
          # changing anything through netlink needs a capability the service does not have.
          RestrictAddressFamilies = [
            "AF_INET"
            "AF_INET6"
            "AF_UNIX"
            "AF_NETLINK"
          ];
        }
        // lib.optionalAttrs (repo.enable && repo.tokenFile != null) {
          LoadCredential = "nixos-token:${repo.tokenFile}";
        }
        // lib.optionalAttrs (claudeDir != null) {
          # Writable through ProtectSystem/ProtectHome: the CLI saves refreshed logins here.
          # "-": a missing folder does not stop the service; the provider reports it and
          # the next fallback runs.
          ReadWritePaths = [ "-${claudeDir}" ];
        };
    };

    # The service's own login folder, 0700 and owned by monaitoring.
    systemd.tmpfiles.rules = lib.optionals (claudeDir != null) [
      "d ${stateDir} 0700 monaitoring monaitoring -"
      "d ${claudeDir} 0700 monaitoring monaitoring -"
    ];

    # Copy-in of your own login: at boot, before monaitoring starts, and whenever the file
    # changes (your CLI refreshed it, or you logged in again).
    systemd.services.monaitoring-claude-seed = lib.mkIf (cfg.claudeCredentialsFile != null) {
      description = "Copy the Claude login for monaitoring";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = claudeSeedScript;
        # Root, to read a 0600 file in a home; it only writes into the state directory.
        ProtectSystem = "strict";
        ReadWritePaths = [ stateDir ];
        PrivateTmp = true;
        PrivateNetwork = true;
        NoNewPrivileges = true;
        CapabilityBoundingSet = [
          "CAP_CHOWN"
          "CAP_DAC_READ_SEARCH"
          "CAP_DAC_OVERRIDE"
          "CAP_FOWNER"
          "CAP_SETUID" # setpriv: read the file as its owner
          "CAP_SETGID"
        ];
      };
    };
    systemd.paths.monaitoring-claude-seed = lib.mkIf (cfg.claudeCredentialsFile != null) {
      wantedBy = [ "multi-user.target" ];
      pathConfig.PathChanged = cfg.claudeCredentialsFile;
    };

    systemd.services."monaitoring-report@" = lib.mkIf cfg.reportFailures {
      description = "Report failure of %i to monaitoring";
      # No default dependencies: with them, queueing a report during early boot pulls
      # sysinit.target back in, which restarts the unit that just failed, which queues
      # another report, and boot never finishes.
      unitConfig = {
        DefaultDependencies = false;
        CollectMode = "inactive-or-failed";
        # A crash loop starts this 6 times in seconds; the default limit is 5 in 10 s.
        StartLimitBurst = 10;
      };
      serviceConfig = hardening // {
        Type = "oneshot";
        # The unit runs as the file's owner. Not LoadCredential=: a NixOS container with an
        # older systemd would get an empty folder.
        ExecStart = "${exe} report %i --config ${configPath} --token-file ${stateDir}/hook-token";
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
