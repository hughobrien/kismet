{
  description = "Kismet wireless network and device detector, sniffer, wardriving tool, and WIDS framework";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      linuxSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      allSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = systems: f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forSystems linuxSystems (
        pkgs:
        let
          kismet = pkgs.callPackage ./nix/package.nix { };
        in
        {
          inherit kismet;
          default = kismet;
        }
      );

      overlays.default = final: _prev: {
        kismet = final.callPackage ./nix/package.nix { };
      };

      nixosModules = {
        kismet = import ./nix/module.nix;
        default = self.nixosModules.kismet;
      };

      devShells = forSystems linuxSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.kismet ];
        };
      });

      checks = forSystems allSystems (
        pkgs:
        import ./nix/checks.nix {
          inherit lib pkgs;
          module = self.nixosModules.kismet;
          kismetPackage = self.packages.${pkgs.stdenv.hostPlatform.system}.kismet or null;
        }
      );
    };
}
