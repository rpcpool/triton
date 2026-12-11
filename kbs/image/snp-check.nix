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
  kataQemu = pkgs.runCommand "kata-qemu" { nativeBuildInputs = [ pkgs.makeBinaryWrapper ]; } ''
    makeBinaryWrapper ${kata}/bin/qemu-system-x86_64 $out --add-flags "-L ${kata}/share/kata-qemu/qemu"
  '';

  # `triton-kbs-check snp-check` with the images and tools of this build, as a compiled wrapper.
  runner =
    pkgs.runCommand "kbs-snp-check"
      { nativeBuildInputs = [ pkgs.makeBinaryWrapper ]; }
      ''
        makeBinaryWrapper ${check}/bin/triton-kbs-check $out/bin/kbs-snp-check \
          --set SSL_CERT_FILE ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt \
          --add-flags "snp-check --release ${image} --diag ${diagImage} --matrix ${diagMatrix} --kata ${kata}" \
          --add-flags "--launcher ${launcher}/bin/triton-kbs-launch --qemu ${qemu}/bin/qemu-system-x86_64" \
          --add-flags "--kata-qemu ${kataQemu} --host ${kbsHost} --series ${kbsSeries}"
      '';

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
