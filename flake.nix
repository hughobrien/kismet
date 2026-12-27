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
      allSystems = linuxSystems ++ [ "aarch64-darwin" ];
      forSystems = systems: f: lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});

      lastModifiedDate = self.lastModifiedDate or "19700101000000";
      y = builtins.substring 0 4 lastModifiedDate;
      m = builtins.substring 4 2 lastModifiedDate;
      d = builtins.substring 6 2 lastModifiedDate;
      H = builtins.substring 8 2 lastModifiedDate;
      M = builtins.substring 10 2 lastModifiedDate;
      S = builtins.substring 12 2 lastModifiedDate;

      packageArgs = {
        rev = self.shortRev or self.dirtyShortRev or "dirty";
        versionDate = "${y}-${m}-${d}";
        buildDate = "${y}-${m}-${d}T${H}:${M}:${S}Z";
      };

      mkKismet = pkgs: extraArgs: pkgs.callPackage ./nix/package.nix (packageArgs // extraArgs);
    in
    {
      packages = forSystems linuxSystems (
        _system: pkgs:
        let
          kismet = mkKismet pkgs { };
        in
        {
          inherit kismet;
          kismet-capture = mkKismet pkgs { captureToolsOnly = true; };
          default = kismet;
        }
      );

      overlays.default = final: _prev: {
        kismet = mkKismet final { };
        kismet-capture = mkKismet final { captureToolsOnly = true; };
      };

      nixosModules = {
        kismet = import ./nix/module.nix { inherit packageArgs; };
        default = self.nixosModules.kismet;
      };

      devShells = forSystems linuxSystems (
        system: pkgs: {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${system}.kismet ];
          };
        }
      );

      checks = forSystems allSystems (
        system: pkgs:
        import ./nix/checks.nix {
          inherit lib pkgs;
          module = self.nixosModules.kismet;
          kismetPackage = self.packages.${system}.kismet or null;
          kismetCapturePackage = self.packages.${system}.kismet-capture or null;
        }
      );
    };
}
