{
  pkgs,
  project,
}:
let
  script =
    name: runtimeInputs: text:
    pkgs.writeShellApplication {
      name = "agent-crabs-${name}";
      inherit runtimeInputs text;
      derivationArgs.nativeBuildInputs = [ project.jobserver ];
    };

  app = program: {
    type = "app";
    program = pkgs.lib.getExe program;
    meta.description = program.name;
  };

  temporaryRoot = ''
    runtime="''${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must point to a tmpfs directory}"
    if [ "$(stat -f -c %T "$runtime")" != tmpfs ]; then
      echo "$runtime is not a tmpfs directory." >&2
      exit 1
    fi
  '';

  selectBenchmark = ''
    ${temporaryRoot}
    benchmark="''${1:?Give the name of a benchmark.}"
    shift
    executable="${project.benches}/bin/$benchmark"
    if [ ! -x "$executable" ]; then
      echo "Unknown benchmark: $benchmark" >&2
      echo "Benchmarks: $(find ${project.benches}/bin -mindepth 1 -printf '%f ')" >&2
      exit 1
    fi
    CRITERION_HOME="$runtime/agent-crabs/criterion"
    export CRITERION_HOME
    AGENT_CRABS_EXECUTABLE=${pkgs.lib.getExe project.package}
    export AGENT_CRABS_EXECUTABLE
    mkdir -p "$CRITERION_HOME"
    cd "$CRITERION_HOME"
  '';

  scripts = {
    update-lock = script "update-lock" [ project.craneLib.cargo pkgs.coreutils ] ''
      ${temporaryRoot}
      if [ ! -f Cargo.toml ] || [ ! -f .cargo/config.toml ]; then
        echo "Run this command in the root directory of the repository." >&2
        exit 1
      fi
      work=$(mktemp -d "$runtime/agent-crabs-lock.XXXXXX")
      trap 'rm -rf "$work"' EXIT
      trap 'exit 130' INT TERM HUP
      mkdir "$work/.cargo"
      cp Cargo.toml "$work/"
      cp .cargo/config.toml "$work/.cargo/"
      if [ -f Cargo.lock ]; then
        cp Cargo.lock "$work/"
      fi
      for directory in src tests benches; do
        if [ -d "$directory" ]; then
          cp -r "$directory" "$work/"
        fi
      done
      repository=$(pwd)
      (
        cd "$work"
        CARGO_HOME="$work/cargo-home" CARGO_TARGET_DIR="$work/target" cargo update "$@"
      )
      cp "$work/Cargo.lock" "$repository/Cargo.lock"
    '';

    bench =
      script "bench"
        [
          pkgs.coreutils
          pkgs.findutils
        ]
        ''
          ${selectBenchmark}
          exec "$executable" --bench "$@"
        '';

    profile =
      script "profile"
        [
          pkgs.coreutils
          pkgs.findutils
          pkgs.samply
        ]
        ''
          ${selectBenchmark}
          seconds="''${AGENT_CRABS_PROFILE_SECONDS:-10}"
          profile="$CRITERION_HOME/$benchmark.profile.json.gz"
          samply record --save-only --output "$profile" -- \
            "$executable" --bench --profile-time "$seconds" "$@"
          echo "Profile: $profile"
          echo "Show it with: nix shell nixpkgs#samply -c samply load $profile"
        '';
  };

  formatter =
    script "format"
      [
        pkgs.findutils
        pkgs.git
        pkgs.nixfmt
        pkgs.prettier
        pkgs.ruff
        pkgs.shfmt
        pkgs.taplo
        project.craneLib.rustfmt
      ]
      ''
        files() {
          git ls-files -z --cached --others --exclude-standard -- "$@" |
            while IFS= read -r -d "" file; do
              if [ -f "$file" ]; then
                printf '%s\0' "$file"
              fi
            done
        }
        files '*.nix' | xargs -0 -r nixfmt
        files '*.rs' | xargs -0 -r rustfmt --edition 2024
        files '*.py' | xargs -0 -r ruff format --no-cache
        files '*.toml' | xargs -0 -r taplo fmt
        files '*.yml' | xargs -0 -r prettier --write --log-level warn
        files '*.sh' | xargs -0 -r shfmt --write --indent 4 --case-indent
      '';
in
{
  inherit formatter scripts;
  apps = builtins.mapAttrs (_: app) scripts;
}
