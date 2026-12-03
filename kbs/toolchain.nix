# The nightly from rust-toolchain.toml, from the official dist tarballs, plus the musl std.
# The sha256 values come from static.rust-lang.org/dist/<date>/channel-rust-nightly.toml.
{ pkgs }:
let
  date = "2026-09-30";
  component =
    name: target: sha256:
    pkgs.fetchurl {
      url = "https://static.rust-lang.org/dist/${date}/${name}-nightly-${target}.tar.xz";
      inherit sha256;
    };
  gnu = "x86_64-unknown-linux-gnu";
in
pkgs.stdenv.mkDerivation {
  pname = "rust-nightly";
  version = date;
  srcs = [
    (component "rustc" gnu "f3ee5eabec16de5558f8aece89e91a7fba4490fac9d50cbff51403617de1f714")
    (component "cargo" gnu "327ed84c6a2c6c0081c7027a3b788bb36ae6891ce00f80dd498f01a123ab6fce")
    (component "rust-std" gnu "762d616a3e88bd12f130d10199bc266b9a5ef1b2f91916493ede9de92b914796")
    (component "rust-std" "x86_64-unknown-linux-musl" "1ffe66c364c0c8b0b208ae76dbedb000d1476406ec270605b66f98063f4f4db1")
    (component "clippy" gnu "18fa4f4656e2586912cc816b29befe419e93027eb2ca9030a1fb2151abf0df30")
    (component "rustfmt" gnu "c0304cb0c8817e5ee62171d3b59117ef72eafe187bcd61e2d02ca59de7e07dc2")
  ];
  sourceRoot = ".";
  nativeBuildInputs = [ pkgs.autoPatchelfHook ];
  buildInputs = [
    pkgs.zlib
    pkgs.stdenv.cc.cc.lib
  ];
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    for d in */; do
      bash "$d/install.sh" --prefix="$out" --disable-ldconfig
    done
    rm -f "$out/lib/rustlib/install.log"
    runHook postInstall
  '';
}
