# Trustee v0.23.0 as static musl binaries: `kbs` without a built-in AS, and `grpc-as` with the
# SNP verifier only. Cargo features select both. The pinned source changes: ES384 token signing and
# verification, atomic value replacement, the launch TCB and the CPU in the SNP claims, a count of
# the stored keys and bytes, and 503 for a change that the store refused.
{ pkgs }:
let
  static = pkgs.pkgsStatic;
  version = "0.23.0";
  # Tag v0.23.0. The KBS workflow checks that the tag still names this commit.
  rev = "564a3ba51eaedd4734e88e1883a905dd780ee45b";
  src = pkgs.fetchFromGitHub {
    owner = "confidential-containers";
    repo = "trustee";
    inherit rev;
    hash = "sha256-MK2VEMSlJdKvGjrIWUsDf9cLXowbP7gZ22/aEFAi4sA=";
  };
  # The source patches with their SHA-256. The KBS workflow checks the hashes and applies them to `rev`.
  pinned = [
    { name = "es384-token-signer.patch"; sha256 = "df2c1a4d2e924aa085b749b7b0547d942ac9f2ba3672e9f16de58b8f57f290c3"; }
    { name = "local-fs-atomic-set.patch"; sha256 = "2adab17164cdb138c00625b4c3ef314f83fffed77814e58ea57e6d675488a344"; }
    { name = "launch-tcb-claims.patch"; sha256 = "6b7bbfa0826e534b763dd525a7e9513ac835971afbb94c193961b34190d3ea9d"; }
    { name = "guest-write.patch"; sha256 = "5e602acc1c26ebb05ecc47c01b24b035204eabc645642d6c16fa7b97efc806d0"; }
    { name = "unavailable-503.patch"; sha256 = "bcb1669ddd5fb19951736410a187540d30563529c53682b095430874f49a73a1"; }
    { name = "usage-totals.patch"; sha256 = "e8a97979568b9d8f340bb032d712992ae13dead289e189568e669a6df91e0e1e"; }
  ];
  file = patch: ./. + "/${patch.name}";

  build =
    {
      pname,
      package,
      bin,
      features,
    }:
    assert builtins.all (patch: builtins.hashFile "sha256" (file patch) == patch.sha256) pinned;
    static.rustPlatform.buildRustPackage {
      inherit pname version src;
      patches = map file pinned;
      # Trustee's own Cargo.lock, git dependencies included.
      cargoHash = "sha256-b74PbQnkWiCfpErSFpNruVN12dpbS5dNHWMrqgQ5hWA=";
      buildNoDefaultFeatures = true;
      buildFeatures = features;
      cargoBuildFlags = [
        "-p"
        package
        "--bin"
        bin
      ];
      doCheck = false;
      nativeBuildInputs = [
        static.buildPackages.pkg-config
        static.buildPackages.protobuf
      ];
      buildInputs = [ static.openssl ];
      env = {
        OPENSSL_STATIC = "1";
        OPENSSL_NO_VENDOR = "1";
        SOURCE_DATE_EPOCH = "1";
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";
      };
      # Panic locations embed the per-build directory. Cargo joins these rustflags with the
      # setup hook's config in $NIX_BUILD_TOP/.cargo; RUSTFLAGS would replace them.
      preBuild = ''
        mkdir -p .cargo
        cat >> .cargo/config.toml <<EOF
        [target.${static.stdenv.hostPlatform.rust.rustcTarget}]
        rustflags = ["--remap-path-prefix=$NIX_BUILD_TOP=/build"]
        EOF
      '';
    };

  kbs = build {
    pname = "triton-kbs-trustee-kbs";
    package = "kbs";
    bin = "kbs";
    features = [ "coco-as-grpc" ];
  };
  as = build {
    pname = "triton-kbs-trustee-as";
    package = "attestation-service";
    bin = "grpc-as";
    features = [
      "grpc-bin"
      "snp-verifier"
    ];
  };
in
pkgs.symlinkJoin {
  name = "triton-kbs-trustee-${version}";
  paths = [
    kbs
    as
  ];
  passthru = {
    inherit
      version
      rev
      pinned
      kbs
      as
      ;
  };
}
