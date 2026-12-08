# The KBS VM image: an OCI image whose entrypoint is the static launcher. It holds the launcher,
# QEMU, the CA bundle for AMD KDS and the kbs-image files of the same build, and no shell or Python.
# `test` is the same image with the TCG test launcher as entrypoint, for the boot smoke only; it is never pushed.
{
  pkgs,
  qemu,
  launcher,
  testLauncher,
  image,
}:
let
  mk =
    {
      name,
      tag,
      entrypoint,
      description,
    }:
    pkgs.dockerTools.buildLayeredImage {
      inherit name tag;
      # The launcher writes the certificate cache here unless TRITON_KBS_CACHE names a volume.
      extraCommands = ''
        mkdir -p var/cache/triton-kbs-launch tmp
        chmod 1777 tmp
      '';
      config = {
        Entrypoint = [
          entrypoint
          "run"
          "--image"
          "${image}"
          "--qemu"
          "${qemu}/bin/qemu-system-x86_64"
        ];
        Env = [
          "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          "TRITON_KBS_CACHE=/var/cache/triton-kbs-launch"
          "TMPDIR=/tmp"
        ];
        Labels = {
          "org.opencontainers.image.source" = "https://github.com/rpcpool/triton";
          "org.opencontainers.image.description" = description;
        };
      };
    };
in
{
  release = mk {
    name = "triton-kbs-vm";
    tag = "release";
    entrypoint = "${launcher}/bin/triton-kbs-launch";
    description = "Triton confidential KBS VM: launcher, QEMU and the measured image files";
  };
  test = mk {
    name = "triton-kbs-vm-test";
    tag = "test";
    entrypoint = "${testLauncher}/bin/triton-kbs-launch-test";
    description = "INSECURE TEST image of the KBS VM: TCG boot smoke only, not a release";
  };
}
