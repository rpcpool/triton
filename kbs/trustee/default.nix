# Vanilla Trustee v0.23.0 as static musl binaries: `kbs` without a built-in AS, and `grpc-as`
# with the SNP verifier only. Cargo features select both; there are no source patches.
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

  build =
    {
      pname,
      package,
      bin,
      features,
    }:
    static.rustPlatform.buildRustPackage {
      inherit pname version src;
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
  passthru = { inherit version rev kbs as; };
}
