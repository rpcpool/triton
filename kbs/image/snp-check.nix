# The SNP hardware check: an OCI image that boots the diagnostic and release images under SEV-SNP
# with a pinned QEMU, runs the diagnostic matrix and prints a PASS or FAIL verdict. The KBS release never
# includes it. `kata` holds the Kata 4.2.0 reference firmware, kernel and QEMU (kata.nix).
{
  pkgs,
  image,
  diagImage,
  diagMatrix,
  kata,
}:
let
  qemu = pkgs.qemu_test;

  runner = pkgs.writeShellApplication {
    name = "kbs-snp-check";
    runtimeInputs = [
      qemu
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.gnused
      pkgs.gawk
      pkgs.jq
    ];
    text = ''
      release=${image}
      diag=${diagImage}
      matrix=${diagMatrix}
      kata=${kata}
      ${builtins.readFile ./snp-check.sh}
    '';
  };

  oci = pkgs.dockerTools.buildLayeredImage {
    name = "triton-kbs-diag";
    tag = "snp-check";
    config = {
      Entrypoint = [ "${runner}/bin/kbs-snp-check" ];
      Env = [
        "KBS_CHECK_WORK=/work"
        "TMPDIR=/work"
      ];
      Labels = {
        "org.opencontainers.image.source" = "https://github.com/rpcpool/triton";
        "org.opencontainers.image.description" = "KBS SNP hardware check: diagnostic image, not a KBS release";
      };
    };
  };
in
{
  inherit runner oci qemu;
}
