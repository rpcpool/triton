#!/usr/bin/env bash
# Installs the pinned bpf-linker that aya-build needs to link the XDP program.
# rust-toolchain.toml pins the nightly and rust-src.
set -euo pipefail

BPF_LINKER_VERSION=v0.11.1
BPF_LINKER_SHA256=e058a6aecc9e65fa4c977b298a8e4b738424d7629769fd352eed409fb57e16e8

bin_dir="${CARGO_HOME:-$HOME/.cargo}/bin"
if [ "$("$bin_dir/bpf-linker" --version 2>/dev/null)" = "bpf-linker ${BPF_LINKER_VERSION#v}" ]; then
  exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
asset="bpf-linker-x86_64-unknown-linux-musl.tar.zst"
curl -fsSL -o "$tmp/$asset" "https://github.com/aya-rs/bpf-linker/releases/download/$BPF_LINKER_VERSION/$asset"
echo "$BPF_LINKER_SHA256  $tmp/$asset" | sha256sum -c -
tar --zstd -xf "$tmp/$asset" -C "$tmp"
mkdir -p "$bin_dir"
install -m 0755 "$(find "$tmp" -name bpf-linker -type f | head -1)" "$bin_dir/bpf-linker"
