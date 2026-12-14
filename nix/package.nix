{
  pkgs,
  crane,
  rustPackages,
  src,
}:
let
  inherit (pkgs) lib;

  jobserver = pkgs.callPackage ./jobserver { };

  inherit (pkgs.kdePackages)
    qtbase
    qtdeclarative
    qqc2-desktop-style
    sonnet
    ;

  kirigami = pkgs.kdePackages.kirigami.unwrapped;

  qtBuild = (pkgs.qt6.env "agent-crabs-qt-${qtbase.version}" [ qtdeclarative ]).overrideAttrs (old: {
    postBuild = old.postBuild + ''
      for tool in qtpaths qtpaths6; do
        rm "$out/bin/$tool"
        cp "${qtbase}/bin/$tool" "$out/bin"
      done
    '';
  });

  qtPluginPath = lib.concatMapStringsSep ":" (package: "${package}/${qtbase.qtPluginPrefix}") [
    qtbase
    qtdeclarative
    pkgs.kdePackages.qtwayland
    pkgs.kdePackages.qtsvg
    pkgs.kdePackages.breeze
    pkgs.kdePackages.plasma-integration
    kirigami
    qqc2-desktop-style
  ];

  qmlImportPath = lib.concatMapStringsSep ":" (package: "${package}/${qtbase.qtQmlPrefix}") [
    qtdeclarative
    kirigami
    qqc2-desktop-style
    sonnet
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
      qtBuild
    ];
    buildInputs = [
      qtbase
      qtdeclarative
    ];
    preBuild = ''
      export QMAKE=${lib.getExe' qtBuild "qmake"}
    '';
    dontWrapQtApps = true;
  };

  commonArgs = dependencyArgs // {
    AGENT_CRABS_QT_PLUGIN_PATH = qtPluginPath;
    AGENT_CRABS_QML_IMPORT_PATH = qmlImportPath;
  };

  cargoArtifacts = craneLib.buildDepsOnly (
    dependencyArgs
    // {
      doCheck = false;
      cargoCheckExtraArgs = "--all-targets";
    }
  );

  desktopItem = pkgs.makeDesktopItem {
    name = "agent-crabs";
    desktopName = "agent-crabs";
    comment = "Requests of the agent-crabs SSH agent";
    exec = "agent-crabs prompt";
    icon = "dialog-password";
    noDisplay = true;
    terminal = false;
  };

  package = craneLib.buildPackage (
    commonArgs
    // {
      inherit cargoArtifacts;
      doCheck = false;
      nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.installShellFiles ];
      postInstall = ''
        install -D -m 644 ${desktopItem}/share/applications/agent-crabs.desktop \
          "$out/share/applications/agent-crabs.desktop"
        installShellCompletion --cmd agent-crabs \
          --bash <("$out/bin/agent-crabs" completions bash) \
          --zsh <("$out/bin/agent-crabs" completions zsh) \
          --fish <("$out/bin/agent-crabs" completions fish)
        mkdir -p "$out/share/elvish/lib" "$out/share/nushell/vendor/autoload" "$out/share/powershell"
        "$out/bin/agent-crabs" completions elvish > "$out/share/elvish/lib/agent-crabs.elv"
        "$out/bin/agent-crabs" completions nushell > "$out/share/nushell/vendor/autoload/agent-crabs.nu"
        "$out/bin/agent-crabs" completions powershell > "$out/share/powershell/agent-crabs.ps1"
      '';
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
      doCheck = false;
      buildPhaseCargoCommand = "cargoWithProfile test --locked --no-run";
    }
  );

  benchArgs = commonArgs // {
    CARGO_PROFILE = "bench";
  };

  benchArtifacts = craneLib.buildDepsOnly (
    dependencyArgs
    // {
      CARGO_PROFILE = "bench";
      doCheck = false;
      buildPhaseCargoCommand = "cargoWithProfile bench --locked --all-features --no-run";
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

  testPrograms = craneLib.mkCargoDerivation (
    testArgs
    // {
      pnameSuffix = "-test-programs";
      cargoArtifacts = testArtifacts;
      doInstallCargoArtifacts = false;
      nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.jq ];
      buildPhaseCargoCommand = ''
        cargoBuildLog=$(mktemp cargoBuildLogXXXXXX)
        cargoWithProfile test --locked --test hardware --test desktop --no-run --message-format json-render-diagnostics >"$cargoBuildLog"
      '';
      installPhaseCommand = ''
        mkdir -p "$out/bin"
        for target in hardware desktop; do
          executable=$(jq -r --arg target "$target" 'select(.reason == "compiler-artifact" and .target.name == $target and .executable != null) | .executable' "$cargoBuildLog")
          install -m 755 "$executable" "$out/bin/agent-crabs-$target-tests"
        done
      '';
    }
  );

  devShell = craneLib.devShell {
    packages = [
      pkgs.hyperfine
      pkgs.rust-analyzer
      pkgs.samply
    ];
    RUST_SRC_PATH = "${rustPackages.rustPlatform.rustLibSrc}";
    AGENT_CRABS_QT_PLUGIN_PATH = qtPluginPath;
    AGENT_CRABS_QML_IMPORT_PATH = qmlImportPath;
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
    jobserver
    package
    qtPluginPath
    testArgs
    testArtifacts
    testPrograms
    ;
}
