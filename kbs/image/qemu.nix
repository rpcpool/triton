# QEMU 10.2.4 (`qemu_test`) without a shell in its closure: only qemu-system-x86_64, its data and
# modules, and libfdt. The dtc package that QEMU links holds a bash script, so libfdt is copied here.
{ pkgs }:
let
  qemu = pkgs.qemu_test;
in
pkgs.runCommand "triton-kbs-qemu-${qemu.version}"
  {
    nativeBuildInputs = [
      pkgs.patchelf
      pkgs.removeReferencesTo
    ];
    disallowedRequisites = [
      pkgs.bash
      pkgs.bashInteractive
      qemu
    ];
    passthru.version = qemu.version;
  }
  ''
    mkdir -p $out/bin $out/lib $out/share
    install -m755 ${qemu}/bin/qemu-system-x86_64 $out/bin/
    cp -r ${qemu}/share/qemu $out/share/
    if [ -d ${qemu}/lib/qemu ]; then cp -r ${qemu}/lib/qemu $out/lib/; fi
    chmod -R u+w $out
    bin=$out/bin/qemu-system-x86_64
    rpath=$(patchelf --print-rpath $bin)
    fdt=$(tr : '\n' <<< "$rpath" | grep -- '-dtc-')
    test -n "$fdt"
    cp -P "$fdt"/libfdt*.so* $out/lib/
    chmod -R u+w $out/lib
    patchelf --set-rpath "$(tr : '\n' <<< "$rpath" | grep -v -- '-dtc-' | paste -sd:):$out/lib" $bin
    # QEMU finds its data and modules relative to the binary, so the build paths can go.
    find $out -type f -exec remove-references-to -t ${qemu} -t "''${fdt%/lib}" {} +
    $bin --version | grep -F 'QEMU emulator version ${qemu.version}'
  ''
