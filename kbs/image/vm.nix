# The KBS VM image: an OCI image whose entrypoint is the static launcher. It holds the launcher,
# QEMU, the CA bundle for AMD KDS and the kbs-image files of the same build, and no shell or Python.
{
  pkgs,
  qemu,
  launcher,
  image,
}:
pkgs.dockerTools.buildLayeredImage {
  name = "triton-kbs-vm";
  tag = "release";
  # The launcher writes the certificate cache here unless TRITON_KBS_CACHE names a volume.
  extraCommands = ''
    mkdir -p var/cache/triton-kbs-launch tmp
    chmod 1777 tmp
  '';
  config = {
    Entrypoint = [
      "${launcher}/bin/triton-kbs-launch"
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
      "org.opencontainers.image.description" =
        "Triton confidential KBS VM: launcher, QEMU and the measured image files";
    };
  };
}
