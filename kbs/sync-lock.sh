#!/usr/bin/env bash
# Writes kbs/Cargo.lock: the root Cargo.lock pruned to the members in kbs/workspace.toml.
# With --check it writes nothing and fails when kbs/Cargo.lock is stale.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cp "$root/kbs/workspace.toml" "$tmp/Cargo.toml"
cp "$root/Cargo.lock" "$tmp/Cargo.lock"
for member in $(sed -n 's/^ *"\(\(crates\|kbs\)\/[^"]*\)".*/\1/p' "$root/kbs/workspace.toml"); do
    mkdir -p "$tmp/$(dirname "$member")"
    cp -r "$root/$member" "$tmp/$member"
done
# Resolution keeps the locked versions and drops packages the KBS workspace does not use.
(cd "$tmp" && cargo metadata --offline --format-version 1 >/dev/null)

if [ "${1:-}" = "--check" ]; then
    diff -u "$root/kbs/Cargo.lock" "$tmp/Cargo.lock"
else
    cp "$tmp/Cargo.lock" "$root/kbs/Cargo.lock"
fi
