#!/usr/bin/env bash
# GoReleaser before hook for .goreleaser.kbs.yaml: copies the Nix-built KBS binaries and image to target/kbs.
# GoReleaser only packages and checksums these files, so the release holds the bytes the image measured.
set -euo pipefail

cd "$(dirname "$0")/.."
build() { nix build --no-update-lock-file --no-link --print-out-paths ".#$1"; }
kbs=$(build kbs)
relverify=$(build kbs-relverify)
image=$(build kbs-image)

chmod -R u+w target/kbs 2>/dev/null || true
rm -rf target/kbs
mkdir -p target/kbs/bin target/kbs/image
cp -r "$kbs/bin/." "$relverify/bin/." target/kbs/bin/
cp "$image"/* target/kbs/image/
chmod -R u+w target/kbs
(cd target/kbs/image && sha256sum -c --quiet SHA256SUMS)
