#!/usr/bin/env bash
# Checks that every workspace member declares the licence of its directory:
# MIT under crates/ and LicenseRef-Triton-KBS-Verify-1.0 under kbs/. Then runs the pinned
# cargo-deny licence check on the KBS workspace with kbs/deny.toml.
set -euo pipefail

CARGO_DENY_VERSION=0.22.3
CARGO_DENY_SHA256=f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

bad=$(cargo metadata --locked --no-deps --format-version 1 --manifest-path "$root/Cargo.toml" |
    jq -r --arg root "$root/" '.packages[]
        | (.manifest_path | ltrimstr($root) | split("/")[0]) as $dir
        | {crates: "MIT", kbs: "LicenseRef-Triton-KBS-Verify-1.0"}[$dir] as $want
        | select(.license != $want or $want == null)
        | "\(.name) (\(.manifest_path | ltrimstr($root))): license \(.license) wants \($want)"')
if [ -n "$bad" ]; then
    echo "$bad"
    exit 1
fi

bin_dir="${CARGO_HOME:-$HOME/.cargo}/bin"
if [ "$("$bin_dir/cargo-deny" --version 2>/dev/null)" != "cargo-deny $CARGO_DENY_VERSION" ]; then
    asset="cargo-deny-$CARGO_DENY_VERSION-x86_64-unknown-linux-musl.tar.gz"
    curl -fsSL -o "$tmp/$asset" "https://github.com/EmbarkStudios/cargo-deny/releases/download/$CARGO_DENY_VERSION/$asset"
    echo "$CARGO_DENY_SHA256  $tmp/$asset" | sha256sum -c -
    tar -xzf "$tmp/$asset" -C "$tmp"
    mkdir -p "$bin_dir"
    install -m 0755 "$tmp/${asset%.tar.gz}/cargo-deny" "$bin_dir/cargo-deny"
fi

# The KBS workspace as the flake builds it, like kbs/sync-lock.sh.
mkdir "$tmp/kbs-ws"
cp "$root/kbs/workspace.toml" "$tmp/kbs-ws/Cargo.toml"
cp "$root/kbs/Cargo.lock" "$tmp/kbs-ws/Cargo.lock"
for member in $(sed -n 's/^ *"\(\(crates\|kbs\)\/[^"]*\)".*/\1/p' "$root/kbs/workspace.toml"); do
    mkdir -p "$tmp/kbs-ws/$(dirname "$member")"
    cp -r "$root/$member" "$tmp/kbs-ws/$member"
done
"$bin_dir/cargo-deny" --manifest-path "$tmp/kbs-ws/Cargo.toml" --locked --config "$root/kbs/deny.toml" \
    check --hide-inclusion-graph licenses
