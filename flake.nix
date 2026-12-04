{
  description = "SSH agent for post-quantum keys protected by FIDO2 security keys";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      ...
    }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      optionalDirectories = map lib.fileset.maybeMissing [
        ./tests
        ./benches
      ];

      cargoSource = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions (
          [
            ./Cargo.toml
            ./Cargo.lock
            ./.cargo/config.toml
            ./src
          ]
          ++ optionalDirectories
        );
      };

      duplicateExceptions = { };

      rustVersion = "1.100";

      projectFor =
        pkgs:
        import ./nix/package.nix {
          inherit pkgs crane;
          rustPackages = pkgs."rustPackages_${lib.replaceStrings [ "." ] [ "_" ] rustVersion}";
          src = cargoSource;
        };

      toolsFor =
        pkgs:
        import ./nix/tools.nix {
          inherit pkgs;
          project = projectFor pkgs;
        };
    in
    {
      formatter = forAllSystems (pkgs: (toolsFor pkgs).formatter);

      packages = forAllSystems (
        pkgs:
        let
          project = projectFor pkgs;
        in
        {
          default = project.package;
          agent-crabs = project.package;
          inherit (project) benches;
        }
      );

      checks = forAllSystems (
        pkgs:
        import ./nix/checks.nix {
          inherit pkgs duplicateExceptions rustVersion;
          project = projectFor pkgs;
          tools = toolsFor pkgs;
          repository = self;
        }
      );

      apps = forAllSystems (pkgs: (toolsFor pkgs).apps);

      devShells = forAllSystems (pkgs: {
        default = (projectFor pkgs).devShell;
      });
    };
}
