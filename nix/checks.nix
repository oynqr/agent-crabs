{
  pkgs,
  project,
  tools,
  repository,
  duplicateExceptions,
  rustVersion,
}:
let
  inherit (pkgs) lib;
  inherit (project)
    cargoArtifacts
    commonArgs
    craneLib
    jobserver
    testArgs
    testArtifacts
    ;

  openssh = import ./openssh.nix { inherit pkgs; };

  runCheck =
    name: inputs: script:
    pkgs.runCommand "agent-crabs-${name}" {
      nativeBuildInputs = [ jobserver ] ++ inputs;
    } "jobserverAcquirePhase\n${script}";

  ownChecks = {
    inherit (project) package;

    clippy = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        cargoClippyExtraArgs = "--all-targets --all-features -- -D warnings";
      }
    );

    clippy-default = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        pname = "agent-crabs-default-features";
        cargoClippyExtraArgs = "--all-targets -- -D warnings";
      }
    );

    format = craneLib.cargoFmt commonArgs;

    vm-ctap = import ./vm-ctap.nix {
      inherit pkgs jobserver;
      inherit (project) testPrograms;
    };

    module-evaluation = import ./module-evaluation.nix {
      inherit pkgs jobserver;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-basic = import ./vm-basic.nix {
      inherit pkgs jobserver openssh;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-tickets = import ./vm-tickets.nix {
      inherit pkgs jobserver;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-plasma = import ./vm-plasma.nix {
      inherit pkgs jobserver;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-sandbox = import ./vm-sandbox.nix {
      inherit pkgs jobserver;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-hid = import ./vm-hid.nix {
      inherit pkgs jobserver;
      inherit (project) package;
      module = repository.nixosModules.default;
    };

    vm-window = import ./vm-window.nix {
      inherit pkgs jobserver;
      inherit (project) testPrograms package;
    };

    tests = craneLib.cargoTest (
      testArgs
      // {
        cargoArtifacts = testArtifacts;
        UPSTREAM_SSH_KEYGEN = "${openssh}/bin/ssh-keygen";
        COMPLETION_BASH = "${pkgs.bashInteractive}/bin/bash";
        nativeBuildInputs = testArgs.nativeBuildInputs ++ [
          pkgs.openssh
          pkgs.systemd
          pkgs.util-linux
        ];
      }
    );

    duplicates = craneLib.mkCargoDerivation (
      commonArgs
      // {
        pnameSuffix = "-duplicates";
        cargoArtifacts = null;
        doInstallCargoArtifacts = false;
        nativeBuildInputs = commonArgs.nativeBuildInputs ++ [ pkgs.python3 ];
        buildPhaseCargoCommand = ''
          cargo tree --locked --offline --duplicates --all-features \
            --edges normal,build,dev --target all \
            --depth 0 --prefix none --format '{p}' >cargo-tree-duplicates
          python3 ${./duplicates.py} cargo-tree-duplicates ${lib.escapeShellArg (builtins.toJSON duplicateExceptions)}
        '';
        installPhaseCommand = ''
          touch "$out"
        '';
      }
    );

    repository-rules =
      runCheck "repository-rules"
        [
          (pkgs.python3.withPackages (python: [
            python.docutils
            python.pyyaml
          ]))
        ]
        ''
          python3 ${./rules_tests.py} ${./rules.py}
          python3 ${./rules.py} ${repository}
          touch "$out"
        '';

    toolchain =
      let
        components = {
          inherit (craneLib)
            cargo
            clippy
            rustc
            rustfmt
            ;
        };
        wrongVersions = lib.filterAttrs (
          _: component: lib.versions.majorMinor component.version != rustVersion
        ) components;
      in
      runCheck "toolchain"
        [
          craneLib.cargo
          craneLib.clippy
          craneLib.rustc
        ]
        (
          if wrongVersions != { } then
            ''
              echo "These toolchain parts are not version ${rustVersion}: ${lib.concatStringsSep ", " (lib.attrNames wrongVersions)}"
              exit 1
            ''
          else
            ''
              cargo --version | grep -F " ${rustVersion}."
              rustc --version | grep -F " ${rustVersion}."
              clippy-driver --version | grep -F " 0.1.${lib.versions.minor rustVersion}"
              touch "$out"
            ''
        );

    qt-linked = runCheck "qt-linked" [ pkgs.binutils ] ''
      readelf --dynamic ${project.package}/bin/agent-crabs >dynamic
      for library in libQt6Core.so.6 libQt6Gui.so.6 libQt6Qml.so.6; do
        if ! grep -q -F "Shared library: [$library]" dynamic; then
          echo "The binary does not link $library."
          exit 1
        fi
      done
      touch "$out"
    '';

    soft-authenticator-absent = runCheck "soft-authenticator-absent" [ pkgs.gnugrep ] ''
      marker=agent-crabs-soft
      grep -q --binary-files=text -F "$marker" ${project.benches}/bin/ctap
      if grep -q --binary-files=text -F "$marker" ${project.package}/bin/agent-crabs; then
        echo "The release binary contains the soft authenticator."
        exit 1
      fi
      touch "$out"
    '';

    single-binary =
      runCheck "single-binary"
        [
          project.craneLib.cargo
          pkgs.jq
        ]
        ''
          export CARGO_HOME="$TMPDIR/cargo-home"
          cp -r ${commonArgs.src} source
          chmod -R u+w source
          cargo metadata --no-deps --offline --format-version 1 --manifest-path source/Cargo.toml >metadata.json
          jq -e '[.packages[].targets[] | select(.kind == ["bin"])] | length == 1' metadata.json
          touch "$out"
        '';

    lint =
      runCheck "lint"
        [
          pkgs.actionlint
          pkgs.deadnix
          pkgs.nixfmt
          pkgs.prettier
          pkgs.ruff
          pkgs.shellcheck
          pkgs.shfmt
          pkgs.statix
          pkgs.taplo
        ]
        ''
          export HOME="$TMPDIR"
          cd ${repository}
          find . -name '*.nix' -exec nixfmt --check {} +
          statix check .
          find . -name '*.nix' -exec deadnix --fail {} +
          find . -name '*.toml' -exec taplo fmt --check {} +
          find . -name '*.yml' -exec prettier --check {} +
          actionlint .github/workflows/*.yml
          find . -name '*.py' -exec ruff format --check --no-cache {} +
          find . -name '*.py' -exec ruff check --no-cache {} +
          find . -name '*.sh' -exec shfmt --diff --indent 4 --case-indent {} +
          find . -name '*.sh' -exec shellcheck --shell bash {} +
          touch "$out"
        '';

    documentation =
      runCheck "documentation"
        [
          (pkgs.python3.withPackages (python: [ python.docutils ]))
          pkgs.nixfmt
          pkgs.prettier
          pkgs.statix
        ]
        ''
          export HOME="$TMPDIR"
          if awk 'length > 79 && !/^ *[|+]/ { print FILENAME ":" FNR ": " $0; found = 1 } END { exit !found }' \
            ${repository}/README.rst ${repository}/DEVELOPING.rst; then
            echo "These lines are longer than 79 characters."
            exit 1
          fi
          mkdir examples
          python - ${repository} <<'PY'
          import pathlib
          import sys

          from docutils import nodes
          from docutils.core import publish_doctree

          source = pathlib.Path(sys.argv[1])
          counts = {"nix": 0, "json": 0}
          for name in ("README.rst", "DEVELOPING.rst"):
              document = source / name
              tree = publish_doctree(
                  document.read_text(),
                  source_path=str(document),
                  settings_overrides={"halt_level": 2, "syntax_highlight": "none"},
              )
              for block in tree.findall(nodes.literal_block):
                  language = next((name for name in counts if name in block["classes"]), None)
                  if language is not None:
                      counts[language] += 1
                      example = pathlib.Path("examples") / f"{counts[language]}-{document.stem}.{language}"
                      example.write_text(block.astext() + "\n")
                      print(f"{name}:{block.line}: {example}", flush=True)
          for language, count in counts.items():
              print(f"Found {count} {language} examples", flush=True)
          PY
          shopt -s nullglob
          for example in examples/*.nix; do
            nixfmt --check "$example"
          done
          statix check examples
          for example in examples/*.json; do
            prettier --check "$example"
          done
          touch "$out"
        '';
  };

  toolChecks = lib.mapAttrs' (name: lib.nameValuePair "script-${name}") (
    tools.scripts
    // {
      inherit (tools) formatter;
    }
  );

  ownDerivations =
    ownChecks
    // toolChecks
    // {
      inherit cargoArtifacts testArtifacts;
      inherit (project) benchArtifacts benches testPrograms;
    };

  jobserverSettings = [
    "dontUseJobserver"
    "jobserverPath"
    "jobserverHoldToken"
  ];

  withoutJobserver = lib.attrNames (
    lib.filterAttrs (
      _: candidate:
      let
        derivation = candidate.config.rawTestDerivation or candidate;
      in
      !(lib.elem jobserver (derivation.nativeBuildInputs or [ ]))
      || lib.any (
        value: builtins.isString value && lib.any (name: lib.hasInfix name value) jobserverSettings
      ) (lib.attrValues derivation.drvAttrs)
      || lib.any (name: derivation.drvAttrs ? ${name}) jobserverSettings
    ) ownDerivations
  );
in
ownChecks
// toolChecks
// {
  jobserver = runCheck "jobserver" [ ] (
    if withoutJobserver == [ ] then
      ''
        touch "$out"
      ''
    else
      ''
        echo "These derivations do not use the jobserver hook: ${lib.concatStringsSep ", " withoutJobserver}"
        exit 1
      ''
  );
}
