#!/bin/sh
# Install the latest stable Triton CLI in the current user's home directory.
set -eu
export LC_ALL=C

fail() {
    printf 'triton: %s\n' "$*" >&2
    exit 1
}

download() {
    curl -q --tlsv1.2 --proto '=https' --proto-redir '=https' -fsSL --retry 2 -o "$2" "$1"
}

# Digests from https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign_checksums.txt
bootstrap_cosign() {
    case "$platform" in
        linux-amd64) expected=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe ;;
        linux-arm64) expected=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977 ;;
        darwin-arm64) expected=b631fe3891235e5359c0564b789b958862b36cb16ef476954caac7e57c150522 ;;
        *) fail "Unsupported Cosign platform" ;;
    esac
    verifier=$tmp/cosign
    download "https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-$platform" "$verifier"
    if command -v sha256sum >/dev/null 2>&1; then
        digest=$(sha256sum < "$verifier")
    else
        digest=$(shasum -a 256 < "$verifier")
    fi
    [ "${digest%% *}" = "$expected" ] || fail "Cosign checksum mismatch"
    chmod 700 "$verifier"
}

install_triton() {
    machine=$(uname -m)
    case $(uname -s) in
        Linux) os=linux ;;
        Darwin)
            os=darwin
            # A shell under Rosetta reports x86_64 on Apple silicon.
            if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then machine=arm64; fi
            [ "$machine" = arm64 ] || fail "Triton requires a Mac with Apple silicon"
            macos=$(sw_vers -productVersion)
            [ "${macos%%.*}" -ge 15 ] || fail "Triton requires macOS 15 or later"
            ;;
        *) fail "Triton requires Linux or macOS" ;;
    esac
    case $machine in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail "Triton requires x86-64 or ARM64" ;;
    esac
    platform=$os-$arch
    bin=${HOME:?Set HOME}/.local/bin
    target=$bin/triton
    [ ! -d "$target" ] || fail "$target is a directory"
    mkdir -p "$bin"
    tmp=$(mktemp -d "$bin/.triton.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM

    # The KBS and CLI prerelease workflows both set --latest=false.
    releases=https://github.com/rpcpool/triton/releases
    url=$(curl -q --tlsv1.2 --proto '=https' --proto-redir '=https' -fsSLI --retry 2 \
        -o /dev/null -w '%{url_effective}' "$releases/latest")
    tag=${url#"$releases/tag/"}
    case "$tag" in *[!v0-9.]*) fail "Expected a stable CLI release" ;; esac
    printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' || fail "Expected a stable CLI release"
    asset=triton-$platform
    base=$releases/download/$tag
    printf 'Downloading %s %s\n' "$asset" "$tag"
    download "$base/$asset" "$tmp/triton"
    download "$base/$asset.sigstore.json" "$tmp/bundle"

    if [ "${TRITON_USE_SYSTEM_COSIGN:-0}" = 1 ] && command -v cosign >/dev/null 2>&1 &&
        version=$(cosign version 2>/dev/null) &&
        printf '%s\n' "$version" | grep -Eq '^GitVersion:[[:space:]]+v?3\.[0-9]+\.[0-9]+'; then
        verifier=cosign
    else
        bootstrap_cosign
    fi
    "$verifier" verify-blob "$tmp/triton" --bundle "$tmp/bundle" \
        --certificate-identity "https://github.com/rpcpool/triton/.github/workflows/release.yml@refs/tags/$tag" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-github-workflow-trigger push \
        --certificate-github-workflow-repository rpcpool/triton

    chmod 755 "$tmp/triton"
    actual=$("$tmp/triton" --version)
    [ "$actual" = "triton ${tag#v}" ] || fail "Unexpected CLI version"
    mv -f "$tmp/triton" "$target"
    printf 'Installed %s at %s\n' "$actual" "$target"
    case :$PATH: in
        *:"$bin":*) ;;
        *) printf '%s\n' "Add Triton to your PATH with export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
    esac
}

install_triton </dev/null
