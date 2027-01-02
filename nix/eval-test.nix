# Module evaluation test (no VM): `nix build .#checks.x86_64-linux.module-eval`. It builds the
# package, which checks the generated config.
# Evaluates a system with services.monaitoring.claudeCredentialsFile and checks what the
# module derives from it: the claude-code keys injected into settings (tiers and fallbacks),
# pkgs.claude-code on the service's PATH, the seed copy units, the folder and its access;
# and that the package finds git on its own (the linked NixOS repository).
{
  self,
  nixpkgs,
  pkgs,
}:
let
  inherit (nixpkgs) lib;
  eval =
    extra:
    nixpkgs.lib.nixosSystem {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        self.nixosModules.default
        {
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "nodev";
            fsType = "ext4";
          };
          system.stateVersion = "25.05";
          services.monaitoring = {
            enable = true;
            claudeCredentialsFile = "/home/alice/.claude/.credentials.json";
            settings.models = {
              default = {
                provider = "claude-code";
                fallbacks = [
                  { provider = "claude-code"; }
                  {
                    provider = "claude-code";
                    api_key_file = "/run/token"; # left alone
                  }
                  { provider = "openai"; }
                ];
              };
              escalation.provider = "claude-code";
            };
          };
        }
        extra
      ];
    };
  allowed = eval {
    nixpkgs.config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" ];
  };
  refused = eval { };
  # Issue #58: a config that cannot be loaded must fail the build. One that loads but holds
  # something that cannot work must not: monaitoring starts with it.
  notifying =
    entry:
    eval {
      nixpkgs.config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" ];
      services.monaitoring.settings.notify = [ entry ];
    };
  broken = notifying { type = "webhook"; }; # neither `url` nor `url_file`
  unsendable = notifying {
    type = "ntfy";
    url = "https://ntfy.sh/";
  };
  brokenBuild = pkgs.testers.testBuildFailure (
    builtins.head broken.config.systemd.services.monaitoring.restartTriggers
  );
  noOwner = eval {
    nixpkgs.config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" ];
    services.monaitoring.claudeCredentialsFile = lib.mkForce "/srv/claude/.credentials.json";
  };
  # One fallback without a list and an empty section, as monaitoring accepts them.
  short = eval {
    nixpkgs.config.allowUnfreePredicate = p: builtins.elem (lib.getName p) [ "claude-code" ];
    services.monaitoring.settings.models = lib.mkForce {
      default = {
        provider = "openai";
        fallbacks.provider = "claude-code";
      };
      escalation = null;
    };
  };
  c = allowed.config;
  svc = c.systemd.services.monaitoring;
  failed = cfg: map (a: a.message) (builtins.filter (a: !a.assertion) cfg.assertions);
  check = msg: cond: lib.assertMsg cond "module-eval: ${msg}";
in
assert check "no assertion fails" (failed c == [ ]);
assert check "no warning" (c.warnings == [ ]);
assert check "a hanging monaitoring is restarted, without a core file" (
  svc.serviceConfig.WatchdogSec == 300
  && svc.serviceConfig.NotifyAccess == "main"
  && svc.serviceConfig.LimitCORE == 0
  # Type=notify would make a boot and a switch wait for READY=1.
  && (svc.serviceConfig.Type or "simple") == "simple"
);
assert check "dashboard checks are off unless the user turns them on" (
  c.services.monaitoring.settings.server.edit_in_dashboard == false
);
assert check "may ask the kernel which service listens where" (
  svc.serviceConfig.RestrictAddressFamilies == [
    "AF_INET"
    "AF_INET6"
    "AF_UNIX"
    "AF_NETLINK"
  ]
);
assert check "the card's device files, and no others" (
  svc.serviceConfig.PrivateDevices
  && svc.serviceConfig.DeviceAllow == [ "char-nvidia* rw" ]
  && builtins.elem "-/dev/nvidiactl" svc.serviceConfig.BindPaths
  && builtins.elem "-/dev/nvidia7" svc.serviceConfig.BindPaths
  && lib.all (lib.hasPrefix "-/dev/nvidia") svc.serviceConfig.BindPaths
  && builtins.elem "nvidia-persistenced.service" svc.after
  && !(c.systemd.services."monaitoring-report@".serviceConfig ? DeviceAllow)
);
assert check "claude-code on PATH" (builtins.elem "claude-code" (map lib.getName svc.path));
assert check "a crash loop's last report is not dropped" (
  c.systemd.services."monaitoring-report@".unitConfig.StartLimitBurst == 10
);
assert check "the report unit reads the hook token itself" (
  let
    report = c.systemd.services."monaitoring-report@".serviceConfig;
  in
  !(report ? LoadCredential)
  && lib.hasSuffix " --token-file /var/lib/monaitoring/hook-token" report.ExecStart
);
assert check "folder writable" (
  svc.serviceConfig.ReadWritePaths == [ "-/var/lib/monaitoring/claude" ]
);
assert check "folder created 0700" (
  builtins.elem "d /var/lib/monaitoring/claude 0700 monaitoring monaitoring -" c.systemd.tmpfiles.rules
);
assert check "seed copied before start" (builtins.elem "monaitoring-claude-seed.service" svc.after);
assert check "seed watched" (
  c.systemd.paths.monaitoring-claude-seed.pathConfig.PathChanged
  == "/home/alice/.claude/.credentials.json"
);
# Issue #23: git used to be added to the unit's PATH only when the module saw `nixos:` in
# settings or nixosRepo, so a `nixos:` section in configFile ran without git. The package
# now carries git in its wrapper, whatever the configuration.
assert check "git in the package's wrapper" (
  builtins.elem (lib.makeBinPath [ pkgs.git ]) c.services.monaitoring.package.makeWrapperArgs
);
assert check "unfree refused with a clear message" (
  lib.any (lib.hasInfix "allowUnfreePredicate") (failed refused.config)
);
assert check "an owner is required outside /home and /root" (
  lib.any (lib.hasInfix "claudeCredentialsOwner must be set") (failed noOwner.config)
);
pkgs.runCommand "monaitoring-module-eval"
  {
    shortYaml = builtins.head short.config.systemd.services.monaitoring.restartTriggers;
    yaml = builtins.head svc.restartTriggers;
    seed = c.systemd.services.monaitoring-claude-seed.serviceConfig.ExecStart;
    unsendableYaml = builtins.head unsendable.config.systemd.services.monaitoring.restartTriggers;
    inherit brokenBuild;
  }
  ''
    # The seed copy runs as root: it must refuse links and other owners, and read as the owner.
    bash -n "$seed"
    grep -qF '[ -L "$src" ] && keep' "$seed"
    grep -qF "owner=alice" "$seed"
    # Run its refusals for real (they stop before anything is read or written).
    t=$(mktemp -d)
    echo '{}' > "$t/real"
    ln -s "$t/real" "$t/link"
    run() { sed -e "s|^src=.*|src=$1|" -e "s|^owner=.*|owner=$2|" "$seed" > "$t/s.sh"; bash "$t/s.sh" 2>&1; }
    run "$t/link" root | grep -q "is a symlink, refused"
    run "$t/real" root | grep -q "not by root, refused"
    run "$t/missing" root | grep -q "does not exist"
    run "$t" root | grep -q "is not a regular file, refused"
    grep -qF '[ "$uid" = "$want" ] || keep' "$seed"
    grep -qF 'setpriv --reuid="$uid" --regid="$gid" --clear-groups -- head -c' "$seed"
    if grep -q "install .*\$src\|cp .*\$src\|cat .*\$src" "$seed"; then echo "root reads the source"; exit 1; fi
    cat "$yaml"
    test "$(grep -c 'credentials_seed_file: /var/lib/monaitoring/claude-seed.json' "$yaml")" = 3
    test "$(grep -c 'config_dir: /var/lib/monaitoring/claude$' "$yaml")" = 3
    grep -q 'api_key_file: /run/token' "$yaml"
    test "$(grep -c 'config_dir: /var/lib/monaitoring/claude$' "$shortYaml")" = 1
    # The checks of the dashboard are off on NixOS, unless the user turns them on.
    grep -q 'edit_in_dashboard: false' "$yaml"
    # Issue #58: `yaml` above was built through check-config, so a good config passes. A
    # broken one fails there, with the reason; one with an error in it is built.
    grep -q 'webhook needs `url` or `url_file`' "$brokenBuild/testBuildFailure.log"
    grep -q 'type: ntfy' "$unsendableYaml"
    touch $out
  ''
