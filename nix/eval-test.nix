# Module evaluation test (no VM): `nix build .#checks.x86_64-linux.module-eval`.
# Evaluates a system with services.monaitoring.claudeCredentialsFile and checks what the
# module derives from it: the claude-code keys injected into settings (tiers and fallbacks),
# pkgs.claude-code on the service's PATH, the seed copy units, the folder and its access.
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
  c = allowed.config;
  svc = c.systemd.services.monaitoring;
  failed = cfg: map (a: a.message) (builtins.filter (a: !a.assertion) cfg.assertions);
  check = msg: cond: lib.assertMsg cond "module-eval: ${msg}";
in
assert check "no assertion fails" (failed c == [ ]);
assert check "no warning" (c.warnings == [ ]);
assert check "claude-code on PATH" (builtins.elem "claude-code" (map lib.getName svc.path));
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
assert check "unfree refused with a clear message" (
  lib.any (lib.hasInfix "allowUnfreePredicate") (failed refused.config)
);
pkgs.runCommand "monaitoring-module-eval" { yaml = builtins.head svc.restartTriggers; } ''
  cat "$yaml"
  test "$(grep -c 'credentials_seed_file: /var/lib/monaitoring/claude-seed.json' "$yaml")" = 3
  test "$(grep -c 'config_dir: /var/lib/monaitoring/claude$' "$yaml")" = 3
  grep -q 'api_key_file: /run/token' "$yaml"
  touch $out
''
