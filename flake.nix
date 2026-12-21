{
  # The confidential KBS build. Its source holds kbs/ and the shared crates only, so a
  # CLI-only commit leaves every KBS store path unchanged.
  description = "Triton confidential KBS";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/0dc498bfe49baeb18b0f9891e800b53bb2603193"; # nixos-26.05

  outputs =
    { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      inherit (pkgs) lib;

      # The members of the KBS workspace: the shared crates and every crate folder under kbs/.
      members = [
        "crates/triton-attest"
        "crates/triton-release"
      ]
      ++ map (n: "kbs/${n}") (
        lib.attrNames (lib.filterAttrs (n: t: t == "directory" && lib.hasPrefix "triton-kbs-" n) (builtins.readDir ./kbs))
      );

      filtered = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./kbs
          ./crates/triton-attest
          ./crates/triton-release
          ./Cargo.lock
          (lib.fileset.maybeMissing ./flake.lock)
        ];
      };

      # The KBS workspace root: a manifest with the KBS members, and the lock file of the repository.
      src = pkgs.runCommand "triton-kbs-src" { } ''
        cp -r ${filtered} $out
        chmod -R u+w $out
        cp ${pkgs.writeText "Cargo.toml" ''
          [workspace]
          resolver = "3"
          members = ${builtins.toJSON members}
        ''} $out/Cargo.toml
      '';

      # PID 1. The initrd holds these exact bytes as /sbin/tini.
      tini = pkgs.pkgsStatic.tini;

      # The data disk tools. Static builds from the pinned nixpkgs; the initrd holds these bytes.
      dmsetup = pkgs.pkgsStatic.lvm2.overrideAttrs {
        pname = "triton-kbs-dmsetup";
        makeFlags = [ "device-mapper" ];
        installPhase = ''
          runHook preInstall
          make install_device-mapper
          runHook postInstall
        '';
        postInstall = ''
          for f in $out/sbin/dmsetup.static $out/sbin/dmsetup $out/bin/dmsetup.static $out/bin/dmsetup; do
            if [ -f "$f" ]; then install -Dm555 "$f" $out/libexec/dmsetup; break; fi
          done
          test -f $out/libexec/dmsetup
        '';
      };
      mke2fs = (pkgs.pkgsStatic.e2fsprogs.override { withFuse = false; }).overrideAttrs (old: {
        pname = "triton-kbs-e2fsprogs";
        configureFlags = map (
          f: if f == "--with-libarchive=direct" then "--without-libarchive" else f
        ) old.configureFlags;
        buildInputs = lib.filter (p: (p.pname or "") != "libarchive") old.buildInputs;
      });

      # Trustee v0.23.0 with one source patch. The initrd holds its `kbs` and `grpc-as` binaries.
      trustee = import ./kbs/trustee { inherit pkgs; };

      # Kata Containers reference parts for the SNP hardware check. The release never uses them.
      # The kernel build checks its pinned copy of Kata's kernel config against kernelConfigSha256.
      kata = import ./kbs/image/kata.nix { inherit pkgs; };

      image = import ./kbs/image {
        inherit pkgs tini trustee kata;
        trusteeConfig = ./kbs/trustee/kbs.toml;
        trusteeAsConfig = ./kbs/trustee/as.json;
        init = "${kbs}/bin/triton-kbs-keyd";
        testInit = "${kbs-test}/bin/triton-kbs-keyd";
        diagInit = "${kbs-diag}/bin/triton-kbs-keyd";
        writer = "${kbs}/bin/triton-kbs-writer";
        # kbs-test builds the writer with the test ticket key; only the test initrd holds it.
        testWriter = "${kbs-test}/bin/triton-kbs-writer";
        # The front has no test build: the test initrd boots the released bytes.
        front = "${kbs}/bin/triton-kbs-front";
        # The release verifier is one binary for every initrd too.
        relverify = "${kbs-relverify}/bin/triton-kbs-relverify";
        # The build tool that writes measurements.json. No initrd holds it.
        check = "${kbs-check}/bin/triton-kbs-check";
        dmsetup = "${dmsetup}/libexec/dmsetup";
        mke2fs = "${mke2fs.bin}/bin/mke2fs";
      };

      # QEMU 10.2.4 for the VM image and the SNP hardware check. See kbs/image/qemu.nix.
      qemu = import ./kbs/image/qemu.nix { inherit pkgs; };

      # The SNP hardware check image. It boots the diagnostic and release images; it is never released.
      snpCheck = import ./kbs/image/snp-check.nix {
        inherit pkgs kata qemu;
        launcher = kbs-launcher;
        check = kbs-check;
        kbsSeries = snpCheckSeries;
        kbsHost = builtins.replaceStrings [ "{series}" ] [ snpCheckSeries ] (
          builtins.head (lib.splitString " " serverNameTemplates)
        );
        inherit (image) image diagImage diagMatrix;
      };

      # The KBS VM image: the launcher, QEMU and the kbs-image files. `test` is the TCG smoke variant.
      vm = import ./kbs/image/vm.nix {
        inherit pkgs qemu;
        launcher = kbs-launcher;
        testLauncher = kbs-launcher-test;
        inherit (image) image;
      };

      # The DNS name templates of the RA-TLS leaf. They are measured; a change gives a new MEASUREMENT.
      # The series label of the genesis record replaces {series}, so one build serves every series.
      serverNameTemplates = "kbs-{series}.ontriton.io";
      # The series label of the scratch genesis in the SNP hardware check.
      snpCheckSeries = "a";
      # The release tag of this tree. Each build without a test feature compiles it in, so the MEASUREMENT binds it.
      releaseTag = lib.fileContents ./kbs/RELEASE;

      toolchain = import ./kbs/toolchain.nix { inherit pkgs; };

      # The static bpf-linker release that aya-build needs for the optional `shreds` feature.
      # Keep the version and the sha256 in sync with .github/workflows/test.yml.
      bpfLinker =
        pkgs.runCommand "bpf-linker-0.11.1"
          {
            src = pkgs.fetchurl {
              url = "https://github.com/aya-rs/bpf-linker/releases/download/v0.11.1/bpf-linker-x86_64-unknown-linux-musl.tar.zst";
              sha256 = "e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8";
            };
            nativeBuildInputs = [ pkgs.zstd ];
          }
          ''
            tar --zstd -xf $src
            install -Dm555 "$(find . -name bpf-linker -type f | head -1)" $out/bin/bpf-linker
          '';
      musl = "x86_64-unknown-linux-musl";
      # The Sigstore crates compile hosted C code, which the freestanding musl build cannot link.
      noSigstore = "--exclude triton-kbs-relverify --exclude triton-release";

      # Every crate of the lock file. Cargo builds only the ones that the KBS members need.
      vendor = pkgs.rustPlatform.importCargoLock {
        lockFile = ./Cargo.lock;
        # nixpkgs keys git hashes by commit, so one entry covers every crate of each git source.
        outputHashes."genpolicy-0.1.0" = "sha256-afEm5lcXD4qC2Ezhx7wyZXD5pj4uLPoSnJrvFJL+7qU=";
        outputHashes."ocicrypt-rs-0.1.0" = "sha256-SHp3Tu9Kh3OD5aPRuRBX5aGstOJZOVW1Uv302eo5b/8=";
        outputHashes."sigstore-verify-0.18.0" = "sha256-ZjjwH1220onrvah9+Dp0tVvkPW+0U46h7lts9t6eaxg=";
      };

      # Static musl binaries of the KBS workspace. GoReleaser releases these bytes as built here.
      # `features` is only for test and diagnostic builds. `test` runs cargo test in place of the build.
      # `packages` selects the crates; `only` installs one binary; `noRefs` forbids store references.
      # `release = false` leaves the release tag out; only the INSECURE and diagnostic builds set it.
      mkKbs =
        {
          pname,
          features ? [ ],
          release ? true,
          test ? false,
          packages ? "--workspace --exclude triton-kbs-launch --exclude triton-kbs-check ${noSigstore}",
          only ? null,
          noRefs ? false,
          # The Rust target. The gnu target links glibc statically, for a crate with hosted C code.
          target ? musl,
        }:
        pkgs.stdenv.mkDerivation (
        lib.optionalAttrs noRefs { allowedReferences = [ ]; }
        // {
        inherit pname;
        version = "0.0.0";
        inherit src;
        nativeBuildInputs = [ toolchain ];
        hardeningDisable = [ "all" ];
        dontFixup = true;
        env = {
          CARGO_BUILD_TARGET = target;
          # ring's build script compiles C; the default cc builds freestanding code for musl.
          CC_x86_64_unknown_linux_musl = "cc";
          CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";
          CARGO_PROFILE_RELEASE_STRIP = "symbols";
          SOURCE_DATE_EPOCH = "1";
          # Compiled into the measured init. The host attaches the data disk as the only virtio-blk device.
          TRITON_KBS_DATA_DEVICE = "/dev/vda";
          TRITON_KBS_DATA_FSTYPE = "ext4";
          # Started after the disk opens, separated by `;`. The initrd holds these binaries and configs.
          TRITON_KBS_CHILD = "/sbin/grpc-as --socket 127.0.0.1:50004 --config-file /etc/trustee/as.json; /sbin/kbs --config-file /etc/trustee/kbs.toml; /sbin/triton-kbs-writer; /sbin/triton-kbs-front";
          TRITON_KBS_SERVER_NAME_TEMPLATES = serverNameTemplates;
        }
        // lib.optionalAttrs release { TRITON_KBS_RELEASE = releaseTag; };
        configurePhase = ''
          runHook preConfigure
          export CARGO_HOME=$NIX_BUILD_TOP/cargo-home
          mkdir -p $CARGO_HOME
          cat > $CARGO_HOME/config.toml <<EOF
          [source.crates-io]
          replace-with = "vendored-sources"
          [source.vendored-sources]
          directory = "${vendor}"
          [source."git+https://github.com/kata-containers/kata-containers?rev=c7351e797efff8bfc6bd73da0eb1909be12e2cfe"]
          git = "https://github.com/kata-containers/kata-containers"
          rev = "c7351e797efff8bfc6bd73da0eb1909be12e2cfe"
          replace-with = "vendored-sources"
          [source."git+https://github.com/confidential-containers/guest-components?rev=eae0bf63a3a9db7721f86e0a2b0b9941a7fcba3a"]
          git = "https://github.com/confidential-containers/guest-components"
          rev = "eae0bf63a3a9db7721f86e0a2b0b9941a7fcba3a"
          replace-with = "vendored-sources"
          [source."git+https://github.com/sigstore/sigstore-rust?rev=9da064050c32318d6b2303d42d481e41f6a664ef"]
          git = "https://github.com/sigstore/sigstore-rust"
          rev = "9da064050c32318d6b2303d42d481e41f6a664ef"
          replace-with = "vendored-sources"
          EOF
          # No binary names the vendor folder, so its store path, which follows the lock file, enters no output.
          export RUSTFLAGS="--remap-path-prefix=$NIX_BUILD_TOP=/build --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=${vendor}=/cargo/vendor${
            # Only the target link sees the static libc. Build scripts link the shared one.
            lib.optionalString (target != musl) " -C target-feature=+crt-static -L native=${pkgs.glibc.static}/lib"
          }"
          runHook postConfigure
        '';
        buildPhase = ''
          runHook preBuild
          # --locked refuses a lock file with crates that no member needs. The vendor folder holds only locked crates.
          cargo ${if test then "test" else "build"} --release --offline ${packages} ${
            lib.optionalString (features != [ ]) "--features ${lib.concatStringsSep "," features}"
          }
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          mkdir -p $out/bin
          ${
            if test then
              "touch $out/tests-passed"
            else if only == null then
              "find target/${target}/release -maxdepth 1 -type f -perm -u+x -exec install -m555 -t $out/bin {} +"
            else
              "install -m555 -t $out/bin target/${target}/release/${only}"
          }
          ${lib.optionalString (release && !test) ''
            # A release binary names the tag of kbs/RELEASE, never the tag of a build without one.
            if grep -alF kbs-v0.0.0-dev $out/bin/*; then echo "a release binary holds the development tag"; exit 1; fi
          ''}
          runHook postInstall
        '';
      }
      );

      kbs = mkKbs { pname = "triton-kbs"; };
      # The KBS workspace tests. Dev-dependency features such as triton-attest/testing build only here.
      kbs-tests = mkKbs {
        pname = "triton-kbs-tests";
        test = true;
        packages = "--workspace ${noSigstore}";
      };
      # The release verifier: a static glibc binary, the one crate of the image with Sigstore.
      kbs-relverify = mkKbs {
        pname = "triton-kbs-relverify";
        packages = "-p triton-kbs-relverify";
        only = "triton-kbs-relverify";
        target = "x86_64-unknown-linux-gnu";
      };
      # Its tests and those of the Sigstore check, with the same static link.
      kbs-relverify-tests = mkKbs {
        pname = "triton-kbs-relverify-tests";
        test = true;
        packages = "-p triton-kbs-relverify -p triton-release";
        target = "x86_64-unknown-linux-gnu";
      };
      # The INSECURE test init for the boot smoke only. It is never released or measured.
      kbs-test = mkKbs {
        pname = "triton-kbs-test";
        features = [ "triton-kbs-keyd/insecure-test-boot" ];
        release = false;
      };
      # The SNP diagnostic init for the SNP hardware check only. It is never released or part of kbs-image.
      kbs-diag = mkKbs {
        pname = "triton-kbs-diag";
        features = [ "triton-kbs-keyd/snp-diag" ];
        release = false;
      };
      # triton-kbs-check: the launch measurements, the VM image check and the SNP hardware check. It is never measured.
      kbs-check = mkKbs {
        pname = "triton-kbs-check";
        packages = "-p triton-kbs-check";
        only = "triton-kbs-check";
      };
      # The host-side launcher of the VM image: one static binary with no store references.
      kbs-launcher = mkKbs {
        pname = "triton-kbs-launch";
        packages = "-p triton-kbs-launch";
        only = "triton-kbs-launch";
        noRefs = true;
      };
      # The INSECURE TCG test launcher for the VM image smoke. Only kbs-vm-test holds it.
      kbs-launcher-test = mkKbs {
        pname = "triton-kbs-launch-test";
        packages = "-p triton-kbs-launch";
        features = [ "triton-kbs-launch/insecure-tcg" ];
        release = false;
        only = "triton-kbs-launch-test";
        noRefs = true;
      };
    in
    {
      packages.${system} = {
        inherit kbs kbs-tests kbs-relverify kbs-relverify-tests;
        kbs-src = src;
        kbs-tini = tini;
        kbs-image = image.image;
        kbs-ovmf = image.ovmf;
        kbs-kernel = image.kernel;
        kbs-initrd = image.initrd;
        kbs-measurements = image.measurements;
        kbs-dmsetup = dmsetup;
        kbs-mke2fs = mke2fs.bin;
        kbs-trustee = trustee;
        inherit kbs-test;
        kbs-test-initrd = image.testInitrd;
        inherit kbs-diag;
        kbs-diag-initrd = image.diagInitrd;
        kbs-diag-image = image.diagImage;
        kbs-diag-matrix = image.diagMatrix;
        kbs-kernel-earlycon = image.kernelEarlycon;
        kbs-kata = kata;
        kbs-snp-check-runner = snpCheck.runner;
        kbs-snp-check-oci = snpCheck.oci;
        inherit kbs-check;
        inherit kbs-launcher kbs-launcher-test;
        kbs-vm = vm.release;
        kbs-vm-test = vm.test;
        kbs-measurements-check = image.measurementsCheck;
        inherit (image) sev-snp-measure;
        default = kbs;
      };
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          toolchain
          pkgs.goreleaser
          bpfLinker
          pkgs.protobuf
        ];
        hardeningDisable = [ "all" ];
        CARGO_BUILD_TARGET = musl;
        SOURCE_DATE_EPOCH = "1";
      };
      checks.${system} = {
        inherit kbs kbs-tests kbs-relverify kbs-relverify-tests;
        kbs-image = image.image;
        # The Python reference tool gives every MEASUREMENT that triton-kbs-check wrote.
        kbs-measurements-check = image.measurementsCheck;
      };
    };
}
