{
  description = "monaitoring: AI monitoring for Linux hosts";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        monaitoring = pkgs.callPackage ./nix/package.nix { };
        default = monaitoring;
      });

      nixosModules = rec {
        monaitoring = import ./nix/module.nix self;
        default = monaitoring;
      };

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.uv
            pkgs.nodejs_22
            pkgs.python312
          ];
        };
      });

      checks = forAll (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.monaitoring;
        module = pkgs.testers.runNixOSTest (import ./nix/test.nix self);
        module-eval = import ./nix/eval-test.nix { inherit self nixpkgs pkgs; };
      });
    };
}
