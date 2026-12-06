{ pkgs }:
let
  inherit (pkgs) lib;
  release = "10.6p2";
  failingPatch = "openssh-auth-passwd-include-stdlib.patch";
in
pkgs.openssh.overrideAttrs (
  old:
  let
    patches = builtins.filter (patch: !(lib.hasSuffix failingPatch (toString patch))) old.patches;
  in
  {
    version = "${release}-unstable-2026-12-06";
    src = pkgs.fetchFromGitHub {
      owner = "openssh";
      repo = "openssh-portable";
      rev = "0b7ebf7749a68badb2ef4f85ee7d645780d9ef2d";
      hash = "sha256-MjNKISWBNtK32RvRz8M3FFmAZjBdPd1jxyOo9iFPk3Q=";
    };
    patches =
      assert lib.assertMsg (
        builtins.length patches + 1 == builtins.length old.patches
      ) "nixpkgs must have exactly one ${failingPatch}";
      patches;
    installCheckPhase = ''
      for binary in ssh sshd; do
        $out/bin/$binary -V 2>&1 | grep -F "OpenSSH_${release},"
      done
    '';
  }
)
