#!/bin/sh
# Exercise the installer with local stand-ins for network access and signature verification.
set -eu
cd "$(dirname "$0")/.."
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root/home with spaces"
mkdir -p "$root/bin" "$HOME/.local/bin"
export PATH="$root/bin:/usr/bin:/bin"
export LOG="$root/log"
target=$HOME/.local/bin/triton

cat > "$root/bin/uname" <<'SH'
#!/bin/sh
case "$1" in
    -s) echo "$OS" ;;
    -m) echo "$CPU" ;;
esac
SH

cat > "$root/bin/sysctl" <<'SH'
#!/bin/sh
[ "$*" = '-n hw.optional.arm64' ] && [ -n "${SILICON:-}" ] && echo "$SILICON"
SH

cat > "$root/bin/sw_vers" <<'SH'
#!/bin/sh
[ "$*" = -productVersion ] && echo "${MACOS:-15.0}"
SH

cat > "$root/bin/curl" <<'SH'
#!/bin/sh
set -eu
while [ "$#" -gt 1 ]; do
    if [ "$1" = -o ]; then shift; dest=$1; fi
    shift
done
echo "$1" >> "$LOG"
case "$1" in
    https://github.com/rpcpool/triton/releases/latest)
        echo "https://github.com/rpcpool/triton/releases/tag/${TAG:-v1.2.3}" ;;
    */v1.2.3/triton-"$PLATFORM".sigstore.json)
        [ "${FAULT:-}" != bundle ] || exit 22
        echo signature > "$dest" ;;
    */v1.2.3/triton-"$PLATFORM")
        cat > "$dest" <<'BIN'
#!/bin/sh
echo executed >> "$LOG"
[ "${FAULT:-}" != version ] || exit 1
echo 'triton 1.2.3'
BIN
        ;;
    https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-"$PLATFORM")
        cp "$FAKE" "$dest" ;;
    *) exit 2 ;;
esac
SH

export FAKE="$root/bin/cosign"
cat > "$FAKE" <<'SH'
#!/bin/sh
set -eu
if [ "$1" = version ]; then
    echo "GitVersion:    ${VERSION:-v3.1.7}"
    exit 0
fi
[ "$1" = verify-blob ] && [ -f "$2" ] && [ "$3" = --bundle ] && [ "$(cat "$4")" = signature ] || exit 1
[ "$5" = --certificate-identity ]
[ "$6" = https://github.com/rpcpool/triton/.github/workflows/release.yml@refs/tags/v1.2.3 ]
[ "$7" = --certificate-oidc-issuer ]
[ "$8" = https://token.actions.githubusercontent.com ]
echo verified >> "$LOG"
[ "${FAULT:-}" != signature ]
SH
chmod +x "$root/bin/"*

run_installer() {
    : > "$LOG"
    sh < install.sh > "$root/out" 2>&1
}

for spec in Linux:x86_64:linux-amd64 Linux:aarch64:linux-arm64 Darwin:arm64:darwin-arm64; do
    OS=${spec%%:*}
    rest=${spec#*:}
    CPU=${rest%%:*}
    PLATFORM=${rest#*:}
    export OS CPU PLATFORM
    run_installer
    [ -x "$target" ]
    [ "$(tail -2 "$LOG")" = "$(printf 'verified\nexecuted')" ]
    if grep -q 'sigstore/cosign/releases' "$LOG"; then exit 1; fi
done

# A shell under Rosetta on Apple silicon gets the ARM64 binary.
CPU=x86_64 SILICON=1 MACOS=26.1 run_installer
grep -q 'triton-darwin-arm64$' "$LOG"

must_fail() {
    echo previous > "$target"
    if run_installer; then echo 'Unexpected success' >&2; exit 1; fi
    [ "$(cat "$target")" = previous ]
    [ -z "$(find "$HOME/.local/bin" -name '.triton.*' -print)" ]
}

TAG=kbs-v1.2.3 must_fail
TAG=v1.2.3-rc.1 must_fail
OS=FreeBSD must_fail
OS=Linux CPU=i686 must_fail
CPU=x86_64 must_fail
grep -q 'Mac with Apple silicon' "$root/out"
MACOS=14.7.1 must_fail
grep -q 'macOS 15 or later' "$root/out"
[ ! -s "$LOG" ]
FAULT=bundle must_fail
FAULT=signature must_fail
if grep -q executed "$LOG"; then exit 1; fi
FAULT=version must_fail
VERSION=v2.4.0 must_fail
grep -q 'Cosign checksum mismatch' "$root/out"
grep -q 'cosign-darwin-arm64' "$LOG"
if grep -q verified "$LOG"; then exit 1; fi
echo 'Installer checks passed'
