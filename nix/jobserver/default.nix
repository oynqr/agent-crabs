{
  lib,
  makeSetupHook,
  fetchpatch,
  ninja,
}:
let
  ninja' =
    if lib.versionAtLeast ninja.version "1.14" then
      ninja
    else
      (ninja.override { buildDocs = false; }).overrideAttrs (old: {
        pname = "ninja-jobserver";
        patches = (old.patches or [ ]) ++ [
          (fetchpatch {
            name = "ninja-jobserver-chardev.patch";
            url = "https://github.com/ninja-build/ninja/commit/ae3884d5cc3a2f085c536d0d24d91941f95ae24c.patch";
            hash = "sha256-iwEiaKG/ncqeaGCKrTi7v52XLacs6QmNCKRvO4QyUTk=";
          })
        ];
      });
in
makeSetupHook {
  name = "jobserver-hook";
  substitutions.jobserverNinja = ninja';
  passthru.ninja = ninja';
} ./hook.sh
