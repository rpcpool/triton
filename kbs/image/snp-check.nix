# The SNP hardware check: an OCI image that boots the diagnostic and release images under SEV-SNP
# through the launcher, runs the diagnostic matrix and prints a PASS or FAIL verdict. The KBS release
# never includes it. `kata` holds the Kata 4.2.0 reference parts (kata.nix); `qemu` is the VM image's QEMU.
# `launcher` is the release launcher; `check` holds triton-kbs-check; `kbsHost` is the leaf's DNS name
# for the series `kbsSeries` of the scratch genesis.
{
  pkgs,
  qemu,
  launcher,
  check,
  kbsHost,
  kbsSeries,
  image,
  diagImage,
  diagMatrix,
  kata,
}:
let
  # Kata's QEMU needs its own data folder, which the launcher cannot pass.
  kataQemu = pkgs.writeShellScript "kata-qemu" ''
    exec ${kata}/bin/qemu-system-x86_64 -L ${kata}/share/kata-qemu/qemu "$@"
  '';

  runner = pkgs.writeShellApplication {
    name = "kbs-snp-check";
    runtimeInputs = [
      qemu
      pkgs.coreutils
      pkgs.curl
      pkgs.gnugrep
      pkgs.gnused
      pkgs.gawk
      pkgs.jq
      pkgs.openssl
    ];
    text = ''
      release=${image}
      diag=${diagImage}
      matrix=${diagMatrix}
      kata=${kata}
      launcher=${launcher}/bin/triton-kbs-launch
      verifier=${check}/bin/triton-kbs-check
      kata_qemu_wrapper=${kataQemu}
      kbs_host=${kbsHost}
      kbs_series=${kbsSeries}
      export SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt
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
