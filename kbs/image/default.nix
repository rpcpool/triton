# The KBS VM image: OVMF (AmdSev), kernel, initrd, command line and the expected SNP measurement.
# `init` is the static triton-kbs-keyd from the flake's `kbs` output and becomes /sbin/triton-kbs-keyd.
# `tini` is the static tini package (PID 1). `dmsetup` and `mke2fs` are static binaries for the data disk.
# `trustee` holds Trustee's static `kbs` and `grpc-as`; the init runs them with `trusteeConfig`
# and `trusteeAsConfig`. The init writes the token signer key and certificate to tmpfs.
# `testInit` is the INSECURE test init; only `testInitrd` uses it, never the measured image.
# `writer` is the static triton-kbs-writer; `testWriter` also trusts the test ticket key and
# only `testInitrd` holds it.
# `front` is the static triton-kbs-front, the public TLS server. Every initrd holds the same bytes.
# `relverify` is the static triton-kbs-relverify, the one-run release verifier, in every initrd.
# `diagInit` is the SNP diagnostic init; only `diagImage` and `diagMatrix` use it, never the release image.
# `kata` holds the Kata reference parts (kata.nix); only `diagMatrix` uses them.
# `check` is triton-kbs-check, which computes every MEASUREMENT at build time. No initrd holds it.
{
  pkgs,
  check,
  init,
  testInit,
  diagInit,
  writer,
  testWriter,
  front,
  relverify,
  kata,
  tini,
  dmsetup,
  mke2fs,
  trustee,
  trusteeConfig,
  trusteeAsConfig,
}:
assert tini.version == "0.19.0";
assert builtins.hashFile "sha256" ./kernel-kata-4.2.0.config == kata.kernelConfigSha256;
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
    "/sbin/triton-kbs-relverify=${relverify}"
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
        --predecessors ${../handoff/predecessors.json} \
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
  # Diagnostic only: adds EARLY_PRINTK for decompressor and early kernel output on the serial port.
  kernelEarlycon = mkKernel {
    pname = "triton-kbs-kernel-earlycon";
    config = pkgs.writeText "kernel-earlycon.config" (
      builtins.readFile ./kernel.config + builtins.readFile ./kernel-earlycon.config
    );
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
        for f in ${tini}/bin/tini ${init} ${writer} ${front} ${relverify} ${dmsetup} ${mke2fs} ${kbs} ${grpcAs}; do
          readelf -h "$f" > /dev/null
          if readelf -lW "$f" | grep -q 'Requesting program interpreter'; then echo "$f is dynamic"; exit 1; fi
        done
        substitute ${./initramfs.list} list --replace-fail @init@ ${init} --replace-fail @tini@ ${tini}/bin/tini \
          --replace-fail @dmsetup@ ${dmsetup} --replace-fail @mke2fs@ ${mke2fs} \
          --replace-fail @kbs@ ${kbs} --replace-fail @kbsconfig@ ${trusteeConfig} \
          --replace-fail @grpcas@ ${grpcAs} \
          --replace-fail @asconfig@ ${trusteeAsConfig} --replace-fail @writer@ ${writer} \
          --replace-fail @front@ ${front} --replace-fail @relverify@ ${relverify}
        mkdir $out
        gen_init_cpio -t 1 list > $out/initrd.cpio
      '';

  initrd = mkInitrd "triton-kbs-initrd" init writer;
  testInitrd = mkInitrd "triton-kbs-test-initrd" testInit testWriter;
  diagInitrd = mkInitrd "triton-kbs-diag-initrd" diagInit writer;

  measurements = mkMeasurements "triton-kbs-measurements" ./launch.json initrd initLabel init;

  # The diagnostic image: the release OVMF and kernel with the diagnostic initrd. Variant `a` uses
  # the release command line; `b` adds one ignored parameter, so only its MEASUREMENT differs.
  diagLaunch = {
    a = launch // {
      vcpu_types = [
        "EPYC-Turin"
        "EPYC-v4"
      ];
    };
    b = diagLaunch.a // {
      cmdline = builtins.replaceStrings [ " rdinit=" ] [ " triton.diag=b rdinit=" ] launch.cmdline;
    };
  };
  diagMeasurements = lib.mapAttrs (
    v: l:
    mkMeasurements "triton-kbs-diag-measurements-${v}" (pkgs.writeText "launch-${v}.json" (
      builtins.toJSON l
    )) diagInitrd "triton-kbs-diag" diagInit
  ) diagLaunch;

  diagImage = pkgs.runCommand "triton-kbs-diag-image" { } ''
    mkdir $out
    cp ${ovmf}/OVMF.fd ${kernel}/bzImage ${diagInitrd}/initrd.cpio $out/
    ${lib.concatMapStrings (v: ''
      printf '%s' ${lib.escapeShellArg diagLaunch.${v}.cmdline} > $out/cmdline-${v}
      cp ${diagMeasurements.${v}}/measurements.json $out/measurements-${v}.json
    '') (lib.attrNames diagLaunch)}
    cd $out
    sha256sum OVMF.fd bzImage initrd.cpio cmdline-* measurements-*.json > SHA256SUMS
  '';

  # The SNP hardware check matrix: firmware, kernels and command lines to find the layer where a boot stops.
  # `e` adds early serial output to the release command line; `b` and `f` add `triton.diag=b`.
  # measurements.json predicts EPYC-Turin for every firmware/kernel/cmdline with the diagnostic initrd.
  matrixCmdlines =
    let
      early = builtins.replaceStrings [ " rdinit=" ] [
        " earlycon=uart8250,io,0x3f8 earlyprintk=serial,ttyS0,115200 ignore_loglevel rdinit="
      ] launch.cmdline;
      withB = builtins.replaceStrings [ " rdinit=" ] [ " triton.diag=b rdinit=" ];
    in
    {
      a = launch.cmdline;
      b = withB launch.cmdline;
      e = early;
      f = withB early;
    };
  diagMatrix =
    pkgs.runCommand "triton-kbs-diag-matrix"
      {
        nativeBuildInputs = [ pkgs.jq ];
      }
      ''
        mkdir $out
        cd $out
        cp ${ovmf}/OVMF.fd OVMF-ours.fd
        cp ${kata}/share/ovmf/AMDSEV.fd OVMF-kata.fd
        cp ${kernel}/bzImage bzImage-ours
        cp ${kernelEarlycon}/bzImage bzImage-earlycon
        cp ${kernelEarlycon}/config kernel-earlycon.config
        cp ${kata}/share/kata-containers/vmlinuz-${kata.kernelVersion} bzImage-kata
        cp ${diagInitrd}/initrd.cpio initrd.cpio
        ${lib.concatStrings (
          lib.mapAttrsToList (c: v: "printf '%s' ${lib.escapeShellArg v} > cmdline-${c}\n") matrixCmdlines
        )}
        for o in ours kata; do
          for k in ours earlycon kata; do
            for c in ${lib.concatStringsSep " " (lib.attrNames matrixCmdlines)}; do
              m=$(${check} launch-digest --launch ${./launch.json} --vcpu-type EPYC-Turin --ovmf OVMF-$o.fd \
                --kernel bzImage-$k --initrd initrd.cpio --cmdline cmdline-$c)
              [ "''${#m}" = 96 ]
              printf '%s %s\n' "$o/$k/$c" "$m"
            done
          done
        done | jq -Rn '[inputs | split(" ") | {(.[0]): .[1]}] | add' > measurements.json
        sha256sum OVMF-*.fd bzImage-* kernel-earlycon.config initrd.cpio cmdline-* measurements.json > SHA256SUMS
      '';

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
  # when one MEASUREMENT of the release image, the diagnostic image or the matrix differs.
  measurementsCheck =
    pkgs.runCommand "triton-kbs-measurements-check"
      {
        nativeBuildInputs = [
          sev-snp-measure
          pkgs.jq
        ];
      }
      ''
        # reference VCPU_TYPE OVMF KERNEL INITRD CMDLINE_FILE: the MEASUREMENT from the Python tool.
        reference() {
          sev-snp-measure --mode ${launch.mode} --vcpus ${toString launch.vcpus} --vcpu-type "$1" \
            --vmm-type ${launch.vmm_type} --guest-features ${launch.guest_features} --ovmf "$2" \
            --kernel "$3" --initrd "$4" --append "$(cat "$5")" --output-format hex | tail -n 1
        }
        # same LABEL GOT WANT: both are one 96-digit MEASUREMENT.
        same() {
          echo "$1 $2" | tee -a $out
          if [ "''${#3}" != 96 ] || [ "$2" != "$3" ]; then echo "$1: sev-snp-measure gives $3"; exit 1; fi
        }
        # document FILE OVMF KERNEL INITRD CMDLINE_FILE: every vCPU type of a measurements.json.
        document() {
          test "$(jq -r .tool "$1")" = "$(sev-snp-measure --version 2>&1)"
          for t in $(jq -r '.measurements | keys[]' "$1"); do
            same "$1 $t" "$(jq -r --arg t "$t" '.measurements[$t]' "$1")" "$(reference "$t" "$2" "$3" "$4" "$5")"
          done
        }
        document ${image}/measurements.json ${image}/OVMF.fd ${image}/bzImage ${image}/initrd.cpio ${image}/cmdline
        for v in ${lib.concatStringsSep " " (lib.attrNames diagLaunch)}; do
          document ${diagImage}/measurements-$v.json ${diagImage}/OVMF.fd ${diagImage}/bzImage \
            ${diagImage}/initrd.cpio ${diagImage}/cmdline-$v
        done
        cd ${diagMatrix}
        for key in $(jq -r 'keys[]' measurements.json); do
          IFS=/ read -r o k c <<< "$key"
          same "matrix $key" "$(jq -r --arg k "$key" '.[$k]' measurements.json)" \
            "$(reference EPYC-Turin OVMF-$o.fd bzImage-$k initrd.cpio cmdline-$c)"
        done
        test "$(wc -l < $out)" = ${
          toString (
            lib.length launch.vcpu_types
            + lib.length (lib.attrNames diagLaunch) * lib.length diagLaunch.a.vcpu_types
            + 2 * 3 * lib.length (lib.attrNames matrixCmdlines)
          )
        }
      '';
in
{
  inherit
    measurementsCheck
    ovmf
    kernel
    initrd
    testInitrd
    diagInitrd
    diagImage
    diagMatrix
    kernelEarlycon
    measurements
    image
    sev-snp-measure
    ;
}
