# The KBS VM image: OVMF (AmdSev), kernel, initrd, command line and the expected SNP measurement.
# `init` is the static triton-kbs-keyd from the flake's `kbs` output and becomes /sbin/triton-kbs-keyd.
# `tini` is the static tini package (PID 1). `dmsetup` and `mke2fs` are static binaries for the data disk.
# `trustee` holds Trustee's static `kbs` and `grpc-as`; the init runs them with `trusteeConfig`
# and `trusteeAsConfig`. The init writes the token signer key and certificate to tmpfs.
# `testInit` is the INSECURE test init; only `testInitrd` uses it, never the measured image.
# `writer` is the static triton-kbs-writer; `testWriter` also trusts the test ticket key and
# only `testInitrd` holds it.
# `front` is the static triton-kbs-front, the public TLS server. Every initrd holds the same bytes.
# `check` is triton-kbs-check, which computes every MEASUREMENT at build time. No initrd holds it.
{
  pkgs,
  check,
  init,
  testInit,
  writer,
  testWriter,
  front,
  tini,
  dmsetup,
  mke2fs,
  trustee,
  trusteeConfig,
  trusteeAsConfig,
}:
assert tini.version == "0.19.0";
assert builtins.hashFile "sha256" ./kernel-kata-4.2.0.config == "e5a9755c13042a369c1f3598944f31a2023fdb10f7b09587f39afdb0381d9b41";
let
  inherit (pkgs) lib;

  launch = lib.importJSON ./launch.json;
  linux = pkgs.linux_6_18;

  # measurements.json records this label for the init.
  initLabel = "triton-kbs-keyd";

  kbs = "${trustee.kbs}/bin/kbs";
  grpcAs = "${trustee.as}/bin/grpc-as";

  # The measured initrd files other than the init, as /path=file pairs for `triton-kbs-check measure`.
  sharedFiles = lib.concatStringsSep " " [
    "/sbin/tini=${tini}/bin/tini"
    "/sbin/dmsetup=${dmsetup}"
    "/sbin/mke2fs=${mke2fs}"
    "/sbin/kbs=${kbs}"
    "/sbin/grpc-as=${grpcAs}"
    "/sbin/triton-kbs-writer=${writer}"
    "/sbin/triton-kbs-front=${front}"
    "/etc/trustee/kbs.toml=${trusteeConfig}"
    "/etc/trustee/as.json=${trusteeAsConfig}"
  ];

  # The Python reference tool. Only `measurementsCheck` runs it, to cross-check triton-kbs-check.
  sev-snp-measure = pkgs.python3Packages.buildPythonApplication rec {
    pname = "sev-snp-measure";
    version = "0.0.13";
    format = "wheel";
    src = pkgs.fetchurl {
      url = "https://files.pythonhosted.org/packages/12/96/5b673738d1f973700369d9e80c1c32937d230acef721141e532891441213/sev_snp_measure-${version}-py3-none-any.whl";
      hash = "sha256-/toa6+ady/OOnGNu0dCCu33HQfxpafGX05+t23Kydi0=";
    };
    dependencies = [ pkgs.python3Packages.cryptography ];
    meta.mainProgram = "sev-snp-measure";
  };
  # measurements.json names the reference tool, so that a reader can compute the values again with it.
  referenceTool = "sev-snp-measure ${sev-snp-measure.version}";

  # mkMeasurements NAME LAUNCH INITRD LABEL INIT: measurements.json for one launch.json and initrd.
  mkMeasurements =
    name: launchJson: initrd: label: init:
    pkgs.runCommand name { } ''
      mkdir $out
      ${check} measure --launch ${launchJson} --ovmf ${ovmf}/OVMF.fd --kernel ${kernel}/bzImage \
        --initrd ${initrd}/initrd.cpio --init ${label} --trustee-tag v${trustee.version} \
        --trustee-commit ${trustee.rev} --reference-tool ${lib.escapeShellArg referenceTool} \
        /sbin/triton-kbs-keyd=${init} ${sharedFiles} > $out/measurements.json
    '';

  # OVMF for SEV-SNP direct boot. The empty grub.efi leaves out the encrypted-disk boot path.
  # The fixed random seed makes the LTO output the same on every build.
  ovmf = pkgs.edk2.mkDerivation "OvmfPkg/AmdSev/AmdSevX64.dsc" {
    pname = "triton-kbs-ovmf";
    version = pkgs.edk2.version;
    nativeBuildInputs = [
      pkgs.util-linux
      pkgs.nasm
      pkgs.acpica-tools
    ];
    hardeningDisable = [
      "format"
      "stackprotector"
      "pic"
      "fortify"
    ];
    env.PYTHON_COMMAND = "python3";
    postPatch = ''
      touch OvmfPkg/AmdSev/Grub/grub.efi
      export NIX_CFLAGS_COMPILE="$NIX_CFLAGS_COMPILE -frandom-seed=triton-kbs-ovmf"
    '';
    installPhase = ''
      runHook preInstall
      install -Dm444 Build/AmdSev/RELEASE_GCC5/FV/OVMF.fd $out/OVMF.fd
      runHook postInstall
    '';
  };

  # Kata 4.2.0's confidential guest config, the base that every KBS kernel starts from.
  kernelBase = ./kernel-kata-4.2.0.config;
  # `config` is the fragment on top of kernelBase. The release uses kernel.config alone.
  mkKernel =
    { pname, config }:
    pkgs.stdenv.mkDerivation {
      inherit pname;
      inherit (linux) version src;
      nativeBuildInputs = with pkgs; [
        bc
        bison
        flex
        perl
        python3
        elfutils
        openssl
      ];
      buildInputs = with pkgs; [
        elfutils
        openssl
      ];
      hardeningDisable = [ "all" ];
      enableParallelBuilding = true;
      env = {
        KBUILD_BUILD_TIMESTAMP = "1970-01-01";
        KBUILD_BUILD_USER = "triton";
        KBUILD_BUILD_HOST = "kbs";
        KBUILD_BUILD_VERSION = "1";
      };
      postPatch = "patchShebangs scripts";
      # Kconfig keeps the last line for a symbol, so the fragment overrides the base.
      configurePhase = ''
        runHook preConfigure
        cat ${kernelBase} ${config} > .config
        make ARCH=x86_64 olddefconfig
        python3 scripts/diffconfig ${kernelBase} .config || true
        # The last fragment line for each symbol must hold in the final .config.
        grep -E '^(CONFIG_[A-Za-z0-9_]+=|# CONFIG_[A-Za-z0-9_]+ is not set$)' ${config} | tac |
          awk '{ s = ($1 == "#") ? $2 : $1; sub(/=.*/, "", s); if (!seen[s]++) print }' > wanted
        bad=0
        while IFS= read -r line; do
          case "$line" in
            CONFIG_*)
              grep -qxF "$line" .config || { echo "kernel config: missing $line"; bad=1; } ;;
            "# CONFIG_"*" is not set")
              sym=''${line#\# }; sym=''${sym%% *}
              if grep -q "^$sym=" .config; then echo "kernel config: $sym is set"; bad=1; fi ;;
          esac
        done < wanted
        [ "$bad" = 0 ]
        runHook postConfigure
      '';
      buildPhase = ''
        runHook preBuild
        make ARCH=x86_64 -j$NIX_BUILD_CORES bzImage
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        install -Dm444 arch/x86/boot/bzImage $out/bzImage
        install -Dm444 .config $out/config
        runHook postInstall
      '';
      dontFixup = true;
    };

  kernel = mkKernel {
    pname = "triton-kbs-kernel";
    config = ./kernel.config;
  };
  gen-init-cpio = pkgs.stdenv.mkDerivation {
    pname = "gen-init-cpio";
    inherit (linux) version src;
    dontConfigure = true;
    buildPhase = "$CC -O2 -o gen_init_cpio usr/gen_init_cpio.c";
    installPhase = "install -Dm755 gen_init_cpio $out/bin/gen_init_cpio";
  };

  # gen_init_cpio writes fixed owners, inode numbers and mtimes, so the archive is deterministic.
  mkInitrd =
    name: init: writer:
    pkgs.runCommand name
      {
        nativeBuildInputs = [
          gen-init-cpio
          pkgs.binutils
        ];
      }
      ''
        # The initrd has no dynamic loader, so every binary must be static.
        for f in ${tini}/bin/tini ${init} ${writer} ${front} ${dmsetup} ${mke2fs} ${kbs} ${grpcAs}; do
          readelf -h "$f" > /dev/null
          if readelf -lW "$f" | grep -q 'Requesting program interpreter'; then echo "$f is dynamic"; exit 1; fi
        done
        substitute ${./initramfs.list} list --replace-fail @init@ ${init} --replace-fail @tini@ ${tini}/bin/tini \
          --replace-fail @dmsetup@ ${dmsetup} --replace-fail @mke2fs@ ${mke2fs} \
          --replace-fail @kbs@ ${kbs} --replace-fail @kbsconfig@ ${trusteeConfig} \
          --replace-fail @grpcas@ ${grpcAs} \
          --replace-fail @asconfig@ ${trusteeAsConfig} --replace-fail @writer@ ${writer} \
          --replace-fail @front@ ${front}
        mkdir $out
        gen_init_cpio -t 1 list > $out/initrd.cpio
      '';

  initrd = mkInitrd "triton-kbs-initrd" init writer;
  testInitrd = mkInitrd "triton-kbs-test-initrd" testInit testWriter;

  measurements = mkMeasurements "triton-kbs-measurements" ./launch.json initrd initLabel init;

  image = pkgs.runCommand "triton-kbs-image" { } ''
    mkdir $out
    cp ${ovmf}/OVMF.fd ${kernel}/bzImage ${initrd}/initrd.cpio ${measurements}/measurements.json $out/
    cp ${kernel}/config $out/kernel.config
    cp ${./launch.json} $out/launch.json
    printf '%s' ${lib.escapeShellArg launch.cmdline} > $out/cmdline
    cd $out
    sha256sum OVMF.fd bzImage cmdline initrd.cpio kernel.config launch.json measurements.json > SHA256SUMS
  '';

  # The cross-check of triton-kbs-check against the Python reference tool, sev-snp-measure. It fails
  # when the MEASUREMENT of the release image differs.
  measurementsCheck =
    pkgs.runCommand "triton-kbs-measurements-check"
      {
        nativeBuildInputs = [
          sev-snp-measure
          pkgs.jq
        ];
      }
      ''
        document=${image}/measurements.json
        test "$(jq -r .tool $document)" = "$(sev-snp-measure --version 2>&1)"
        test "$(jq -r '.measurements | keys[]' $document)" = ${launch.vcpu_type}
        want=$(sev-snp-measure --mode ${launch.mode} --vcpus ${toString launch.vcpus} --vcpu-type ${launch.vcpu_type} \
          --vmm-type ${launch.vmm_type} --guest-features ${launch.guest_features} --ovmf ${image}/OVMF.fd \
          --kernel ${image}/bzImage --initrd ${image}/initrd.cpio --append "$(cat ${image}/cmdline)" \
          --output-format hex | tail -n 1)
        [ "''${#want}" = 96 ]
        test "$(jq -r '.measurements[]' $document)" = "$want"
        echo "$want" | tee $out
      '';
in
{
  inherit
    measurementsCheck
    ovmf
    kernel
    initrd
    testInitrd
    measurements
    image
    sev-snp-measure
    ;
}
