# The launcher as a package. `launcher` runs triton_kbs_launch.py with the pinned Python.
# `testLauncher` adds the TCG test mode for the VM image boot smoke; the release VM image never holds it.
{ pkgs }:
let
  python = pkgs.python3;
  shebang = "#!${python}/bin/python3 -I";

  launcher = pkgs.runCommand "triton-kbs-launch" { } ''
    mkdir -p $out/bin
    substitute ${./triton_kbs_launch.py} $out/bin/triton-kbs-launch --replace-fail '#!/usr/bin/env python3' '${shebang}'
    chmod 555 $out/bin/triton-kbs-launch
  '';

  testLauncher = pkgs.runCommand "triton-kbs-launch-test" { } ''
    mkdir -p $out/bin
    install -m444 ${./triton_kbs_launch.py} $out/bin/triton_kbs_launch.py
    substitute ${./triton_kbs_launch_tcg.py} $out/bin/triton-kbs-launch-test --replace-fail '#!/usr/bin/env python3' '${shebang}'
    chmod 555 $out/bin/triton-kbs-launch-test
  '';
in
{
  inherit launcher testLauncher python;
}
