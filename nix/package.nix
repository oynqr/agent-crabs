{
  pkgs,
  crane,
  rustPackages,
  src,
}:
let
  inherit (pkgs) lib;

  jobserver = pkgs.callPackage ./jobserver { };

  qtbase = pkgs.kdePackages.qtbase;

  qtPluginPath = lib.concatMapStringsSep ":" (package: "${package}/${qtbase.qtPluginPrefix}") [
    qtbase
    pkgs.kdePackages.qtwayland
    pkgs.kdePackages.breeze
    pkgs.kdePackages.plasma-integration
  ];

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

  dependencyArgs = {
    inherit src;
    strictDeps = true;
    nativeBuildInputs = [
      jobserver
      pkgs.pkg-config
      qtbase
    ];
    buildInputs = [
      pkgs.fontconfig
      qtbase
    ];
    QMAKE = lib.getExe' qtbase "qmake";
    dontWrapQtApps = true;
  };

  commonArgs = dependencyArgs // {
    AGENT_CRABS_QT_PLUGIN_PATH = qtPluginPath;
  };

  cargoArtifacts = craneLib.buildDepsOnly dependencyArgs;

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

  testArtifacts = craneLib.buildDepsOnly (
    dependencyArgs
    // {
      CARGO_PROFILE = "test";
    }
  );

  benchArgs = commonArgs // {
    CARGO_PROFILE = "bench";
  };

  benchArtifacts = craneLib.buildDepsOnly (
    dependencyArgs
    // {
      CARGO_PROFILE = "bench";
    }
  );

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

  testExecutable =
    target:
    craneLib.mkCargoDerivation (
      testArgs
      // {
        pnameSuffix = "-${target}-tests";
        cargoArtifacts = testArtifacts;
        doInstallCargoArtifacts = false;
        nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.jq ];
        buildPhaseCargoCommand = ''
          cargoBuildLog=$(mktemp cargoBuildLogXXXXXX)
          cargoWithProfile test --locked --test ${target} --no-run --message-format json-render-diagnostics >"$cargoBuildLog"
        '';
        installPhaseCommand = ''
          mkdir -p "$out/bin"
          executable=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "${target}" and .executable != null) | .executable' "$cargoBuildLog")
          install -m 755 "$executable" "$out/bin/agent-crabs-${target}-tests"
        '';
        meta.mainProgram = "agent-crabs-${target}-tests";
      }
    );

  hardwareTests = testExecutable "hardware";

  desktopTests = testExecutable "desktop";

  devShell = craneLib.devShell {
    packages = [
      pkgs.hyperfine
      pkgs.rust-analyzer
      pkgs.samply
    ];
    RUST_SRC_PATH = "${rustPackages.rustPlatform.rustLibSrc}";
    AGENT_CRABS_QT_PLUGIN_PATH = qtPluginPath;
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
    desktopTests
    devShell
    hardwareTests
    jobserver
    package
    qtPluginPath
    testArgs
    testArtifacts
    ;
}
