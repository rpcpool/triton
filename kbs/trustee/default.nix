# Trustee v0.23.0 as static musl binaries: `kbs` without a built-in AS, and `grpc-as` with the SNP
# verifier only. Cargo features select both, and the head of each pinned patch says what it changes.
{ pkgs }:
let
  static = pkgs.pkgsStatic;
  version = "0.23.0";
  # Tag v0.23.0.
  rev = "564a3ba51eaedd4734e88e1883a905dd780ee45b";
  src = pkgs.fetchFromGitHub {
    owner = "confidential-containers";
    repo = "trustee";
    inherit rev;
    hash = "sha256-MK2VEMSlJdKvGjrIWUsDf9cLXowbP7gZ22/aEFAi4sA=";
  };
  # The source patches with their SHA-256.
  pinned = [
    { name = "es384-token-signer.patch"; sha256 = "df2c1a4d2e924aa085b749b7b0547d942ac9f2ba3672e9f16de58b8f57f290c3"; }
    { name = "local-fs-atomic-set.patch"; sha256 = "2adab17164cdb138c00625b4c3ef314f83fffed77814e58ea57e6d675488a344"; }
    { name = "launch-tcb-claims.patch"; sha256 = "6b7bbfa0826e534b763dd525a7e9513ac835971afbb94c193961b34190d3ea9d"; }
    { name = "guest-write.patch"; sha256 = "b6b2f6258fa582e815a598d618ce6bd6b75c6eeae64462a7c381e3456bb807ce"; }
    { name = "unavailable-503.patch"; sha256 = "b1a2d5bef72245b2d9e49e62ab7eb5970488dbfc615b9f06f409ab4d4631001c"; }
    { name = "usage-totals.patch"; sha256 = "5b91ace9ab3b1ab7977e2d86f1ba94430c0686109600b054bfe3604b3dbc3ed2"; }
    { name = "token-size.patch"; sha256 = "f44f2109e97f5587de2e52e9ed74bd5fd2e6bc2b8e466cad232d32c7bb827681"; }
    { name = "store-condition.patch"; sha256 = "4dd5092f68a339e743485c39dabadb64b62bb6bf561c1c0fecdddaef478d1f31"; }
    { name = "machine-names.patch"; sha256 = "da282b4781c5f8bc0176f1dbe54ad6d64b87a7fbdd8c5a5d76ad0ec9587cade8"; }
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
    # The source that both binaries build, for its tests.
    patched = pkgs.applyPatches {
      name = "trustee-patched";
      inherit src;
      patches = map file pinned;
    };
    inherit
      version
      rev
      pinned
      kbs
      as
      ;
  };
}
