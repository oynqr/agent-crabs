{
  pkgs,
  crane,
  rustPackages,
  src,
}:
let
  jobserver = pkgs.callPackage ./jobserver { };

  craneLib = (crane.mkLib pkgs).overrideScope (
    _: _: {
      inherit (rustPackages)
        cargo
        clippy
        rustc
        rustfmt
        ;
    }
  );

  commonArgs = {
    inherit src;
    strictDeps = true;
    nativeBuildInputs = [ jobserver ];
  };

  cargoArtifacts = craneLib.buildDepsOnly commonArgs;

  package = craneLib.buildPackage (
    commonArgs
    // {
      inherit cargoArtifacts;
      doCheck = false;
      meta.mainProgram = "agent-crabs";
    }
  );

  testArgs = commonArgs // {
    CARGO_PROFILE = "test";
  };

  testArtifacts = craneLib.buildDepsOnly testArgs;

  benchArgs = commonArgs // {
    CARGO_PROFILE = "bench";
  };

  benchArtifacts = craneLib.buildDepsOnly benchArgs;

  benches = craneLib.mkCargoDerivation (
    benchArgs
    // {
      pnameSuffix = "-benches";
      cargoArtifacts = benchArtifacts;
      dontStrip = true;
      doInstallCargoArtifacts = false;
      nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.jq ];
      buildPhaseCargoCommand = ''
        cargoBuildLog=$(mktemp cargoBuildLogXXXXXX)
        cargoWithProfile bench --locked --all-features --no-run --message-format json-render-diagnostics >"$cargoBuildLog"
      '';
      installPhaseCommand = ''
        mkdir -p "$out/bin"
        jq -r 'select(.reason == "compiler-artifact" and .target.kind == ["bench"] and .executable != null) | "\(.target.name)\t\(.executable)"' "$cargoBuildLog" |
          while IFS=$'\t' read -r name executable; do
            install -m 755 "$executable" "$out/bin/$name"
          done
      '';
    }
  );

  hardwareTests = craneLib.mkCargoDerivation (
    testArgs
    // {
      pnameSuffix = "-hardware-tests";
      cargoArtifacts = testArtifacts;
      doInstallCargoArtifacts = false;
      nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.jq ];
      buildPhaseCargoCommand = ''
        cargoBuildLog=$(mktemp cargoBuildLogXXXXXX)
        cargoWithProfile test --locked --test hardware --no-run --message-format json-render-diagnostics >"$cargoBuildLog"
      '';
      installPhaseCommand = ''
        mkdir -p "$out/bin"
        executable=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "hardware" and .executable != null) | .executable' "$cargoBuildLog")
        install -m 755 "$executable" "$out/bin/agent-crabs-hardware-tests"
      '';
      meta.mainProgram = "agent-crabs-hardware-tests";
    }
  );

  devShell = craneLib.devShell {
    packages = [
      pkgs.hyperfine
      pkgs.rust-analyzer
      pkgs.samply
    ];
    RUST_SRC_PATH = "${rustPackages.rustPlatform.rustLibSrc}";
    shellHook = ''
      export CARGO_TARGET_DIR="''${XDG_RUNTIME_DIR:-/tmp}/agent-crabs/target"
    '';
  };
in
{
  inherit
    benchArtifacts
    benches
    cargoArtifacts
    commonArgs
    craneLib
    devShell
    hardwareTests
    jobserver
    package
    testArgs
    testArtifacts
    ;
}
