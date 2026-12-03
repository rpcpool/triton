# Kata Containers 4.2.0 reference parts for the SNP hardware check: the SNP firmware, guest kernel and QEMU
# that `kata-qemu-snp` uses (configuration-qemu-snp-runtime-rs.toml). Diagnostic only, never released.
{ pkgs }:
let
  version = "4.2.0";
  kernelVersion = "6.18.35-202";
  # kernel-kata-4.2.0.config is this file from the tarball. The KBS kernel config starts from it.
  kernelConfigSha256 = "e5a9755c13042a369c1f3598944f31a2023fdb10f7b09587f39afdb0381d9b41";
  src = pkgs.fetchurl {
    url = "https://github.com/kata-containers/kata-containers/releases/download/${version}/kata-static-${version}-amd64.tar.zst";
    # sha256 b828904fa3f1e49ddd7dc799c72cb1503cd1e772d354c3987c8d4189b2a623a8, the release asset digest.
    hash = "sha256-uCiQT6Px5J3dfceZxyyxUDzR53LTVMOYfI1BibKmI6g=";
  };
in
pkgs.runCommand "kata-static-${version}-snp-ref"
  {
    nativeBuildInputs = [
      pkgs.zstd
      pkgs.binutils
    ];
    passthru = { inherit version kernelVersion kernelConfigSha256; };
  }
  ''
    mkdir $out
    tar --zstd -xf ${src} -C $out --strip-components=3 \
      ./opt/kata/bin/qemu-system-x86_64 \
      ./opt/kata/share/ovmf/AMDSEV.fd \
      ./opt/kata/share/kata-containers/vmlinuz-${kernelVersion} \
      ./opt/kata/share/kata-containers/config-${kernelVersion} \
      ./opt/kata/share/kata-qemu/qemu \
      ./opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-snp-runtime-rs.toml
    cd $out
    sha256sum -c - <<EOF
    3b5fb0f810302ebcc397e25015b5d323c8f7bf474fbfd05604a0af9296a97cd0  bin/qemu-system-x86_64
    d9bbf4c9279c89e4dfc7b90d8a1d42440bc9b8022a9cdb86ab4d5449b51892a7  share/ovmf/AMDSEV.fd
    4eb34edf11505884e81e38938f32ba6de20aa69b8c77dc93a19d6b4be658f2dd  share/kata-containers/vmlinuz-${kernelVersion}
    ${kernelConfigSha256}  share/kata-containers/config-${kernelVersion}
    EOF
    # The pod has no dynamic loader for it, so Kata's QEMU must be static.
    if readelf -lW bin/qemu-system-x86_64 | grep -q 'Requesting program interpreter'; then echo "kata qemu is dynamic"; exit 1; fi
  ''
