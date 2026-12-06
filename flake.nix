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

      duplicateExceptions = {
        syn = {
          versions = [
            "2"
            "3"
          ];
          chain = "syn 3: criterion (dev) -> serde -> serde_derive; syn 2: ed25519-dalek -> curve25519-dalek -> curve25519-dalek-derive and criterion (dev) -> ciborium -> half -> zerocopy -> zerocopy-derive";
        };
        codespan-reporting = {
          versions = [
            "0.11"
            "0.13"
          ];
          chain = "build time only: codespan-reporting 0.11: qtbridge -> cxx-qt-lib -> cxx-qt -> cxx-qt-build; codespan-reporting 0.13: qtbridge -> cxx-qt-lib -> cxx-qt -> cxx -> cxx-build and cxx-qt-build -> cxx-gen";
        };
        unicode-width = {
          versions = [
            "0.1"
            "0.2"
          ];
          chain = "build time only: unicode-width 0.1: codespan-reporting 0.11; unicode-width 0.2: codespan-reporting 0.13";
        };
      };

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

      nixosModules.default = import ./nix/module.nix self;

      devShells = forAllSystems (pkgs: {
        default = (projectFor pkgs).devShell;
      });
    };
}
