{
  pkgs,
  project,
  tools,
  repository,
  duplicateExceptions,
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

  hostTarget = pkgs.stdenv.hostPlatform.rust.rustcTarget;

  runCheck =
    name: inputs: script:
    pkgs.runCommand "agent-crabs-${name}" {
      nativeBuildInputs = [ jobserver ] ++ inputs;
    } script;

  ownChecks = {
    inherit (project) package;

    clippy = craneLib.cargoClippy (
      commonArgs
      // {
        inherit cargoArtifacts;
        cargoClippyExtraArgs = "--all-targets -- -D warnings";
      }
    );

    format = craneLib.cargoFmt commonArgs;

    tests = craneLib.cargoTest (
      testArgs
      // {
        cargoArtifacts = testArtifacts;
      }
    );

    duplicates = craneLib.mkCargoDerivation (
      commonArgs
      // {
        pnameSuffix = "-duplicates";
        cargoArtifacts = null;
        doInstallCargoArtifacts = false;
        expectedDuplicates = lib.concatStringsSep "\n" (lib.attrNames duplicateExceptions);
        buildPhaseCargoCommand = ''
          cargo tree --locked --offline --duplicates \
            --edges normal,build,dev --target ${hostTarget} \
            --depth 0 --prefix none --format '{p}' >cargo-tree-duplicates
          awk 'NF { print $1 }' cargo-tree-duplicates | sort -u >found-duplicates
          printf '%s\n' "$expectedDuplicates" | awk 'NF' | sort -u >expected-duplicates
          if ! diff -u expected-duplicates found-duplicates; then
            echo "The duplicate dependencies are not the same as the exceptions in flake.nix:"
            cat cargo-tree-duplicates
            exit 1
          fi
        '';
        installPhaseCommand = ''
          touch "$out"
        '';
      }
    );

    repository-rules = runCheck "repository-rules" [ ] ''
      cd ${repository}
      status=0
      fail() {
        echo "$1"
        status=1
      }
      if LC_ALL=C grep -rlP '[^\x00-\x7F]' .; then
        fail "These files have characters that are not ASCII."
      fi
      if find . -name '*[^ -~]*' | grep .; then
        fail "These file names have characters that are not ASCII."
      fi
      if find . -name '*.rs' -exec grep -nHE '^\s*(//|/\*)' {} +; then
        fail "These Rust lines are comments."
      fi
      if find . \( -name '*.nix' -o -name '*.toml' -o -name '*.yml' -o -name '*.sh' -o -name .gitignore \) -exec grep -nHE '^\s*#' {} +; then
        fail "These lines are comments."
      fi
      if find . -name build.rs | grep .; then
        fail "A build.rs file is not permitted."
      fi
      if ! grep -qx 'build = false' Cargo.toml; then
        fail "Cargo.toml must have build = false."
      fi
      if ! grep -qx 'unsafe_code = "forbid"' Cargo.toml; then
        fail "Cargo.toml must forbid unsafe code."
      fi
      if find . -name '*.rs' -exec grep -nHw unsafe {} +; then
        fail "Unsafe code is not permitted."
      fi
      if [ "$(cat .gitignore)" != "$(printf '/result\n/target')" ]; then
        fail ".gitignore must have only /result and /target."
      fi
      [ "$status" = 0 ]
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
          pkgs.statix
          pkgs.taplo
        ]
        ''
          export HOME="$TMPDIR"
          cd ${repository}
          find . -name '*.nix' -exec nixfmt --check {} +
          statix check .
          find . -name '*.nix' -exec deadnix --fail {} +
          taplo fmt --check Cargo.toml .cargo/config.toml
          prettier --check .github/dependabot.yml .github/workflows/*.yml
          actionlint .github/workflows/*.yml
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
      inherit (project) benchArtifacts benches;
    };

  withoutJobserver = lib.attrNames (
    lib.filterAttrs (
      _: derivation: !(lib.elem jobserver (derivation.nativeBuildInputs or [ ]))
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
