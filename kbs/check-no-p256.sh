#!/usr/bin/env bash
# Fails when P-256 or ES256 returns to the KBS or to the CLI's KBS code. The KBS signs and
# verifies with ECDSA P-384 and SHA-384 only. Tests may name P-256 to assert a refusal.
# A source line outside a test may name it only with a `p256-ok:` reason on it or above it.
# Sigstore's own algorithms are the exception: the release check and its one-run verifier.
set -euo pipefail

cd "$(dirname "$0")/.."
bad=0

# No build of these packages links the p256 crate. Dev-dependencies are outside the builds.
tree() {
    cargo tree --locked -e normal,build --target all --prefix none "$@" | sed 's/ .*//' | sort -u
}
builds=(
    "-p triton-attest"
    "-p triton-kbs-ipc"
    "-p triton-kbs-sandbox"
    "-p triton-kbs-front"
    "-p triton-kbs-writer"
    "-p triton-kbs-writer --features triton-kbs-writer/insecure-test-keys"
    "-p triton-kbs-keyd"
    "-p triton-kbs-keyd --features triton-kbs-keyd/insecure-test-boot"
    "-p triton-kbs-keyd --features triton-kbs-keyd/snp-diag"
    "-p triton-kbs-launch"
    "-p triton-kbs-launch --features triton-kbs-launch/insecure-tcg"
    "-p triton-kbs-check"
    "-p triton-release"
    "-p triton-kbs-relverify"
    "-p triton"
)
for build in "${builds[@]}"; do
    # shellcheck disable=SC2086
    crates=$(tree $build)
    if grep -qx p256 <<<"$crates"; then
        echo "cargo tree $build: links p256"
        bad=1
    fi
    if ! grep -qE '^(triton|triton-.*)$' <<<"$crates"; then
        echo "cargo tree $build: no crates listed"
        bad=1
    fi
done

# No source line names the curve or the algorithm. A test file and an inline test module are
# outside the check, and so are the Sigstore root, the Trustee patch and this script.
names='(^|[^A-Za-z0-9])(ES256|[Pp]-?256)|NISTP256|[Ss][Ee][Cc][Pp]256[Rr]1|[Pp][Rr][Ii][Mm][Ee]256'
while IFS= read -r -d '' file; do
    awk -v file="$file" -v names="$names" '
        /^#\[cfg\(test\)\]$/ { pending = 1; next }
        pending && /^(pub(\([a-z]+\))? )?mod [a-z_0-9]+ \{$/ { exit }
        { pending = 0 }
        /p256-ok: / { allowed = NR }
        $0 ~ names && allowed != NR && allowed != NR - 1 {
            print file ":" NR ": " $0
            found = 1
        }
        END { exit found }
    ' "$file" || bad=1
done < <(git ls-files -z -- \
    kbs crates/triton-attest crates/triton-release crates/triton/src/kbs \
    crates/triton/src/machine/attest.rs \
    ':!*.lock' ':!*tests.rs' ':!*/tests/*' ':!*/testdata/*' ':!*.jwt' \
    ':!crates/triton-release/src/sigstore/*' ':!kbs/trustee/*.patch' ':!kbs/check-no-p256.sh')

if [ "$bad" -ne 0 ]; then
    echo "P-256 or ES256 is back in the KBS"
    exit 1
fi
echo "no P-256 and no ES256 in the KBS"
