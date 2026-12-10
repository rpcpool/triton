#!/usr/bin/env bash
# Checks a KBS VM image: the entrypoint is the static release launcher with the pinned QEMU, the image files
# equal the kbs-image build, no file holds a test or diagnostic marker, and no shell or Python is present.
# Usage: kbs/image/check-vm-image.sh <kbs-vm tarball> <kbs-image folder> <kbs-launcher path> [<kbs-vm-test tarball>]
set -euo pipefail

vm=$1 image=$2 launcher=$3 test_vm=${4:-}
work=$(mktemp -d)
trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
markers='INSECURE TEST (LAUNCHER|BUILD)|SNP DIAGNOSTIC BUILD'

# unpack TARBALL DIR: the image config as DIR/config.json and every layer under DIR/root.
unpack() {
  mkdir -p "$2/root"
  tar -xzf "$1" -C "$2"
  jq -e 'length == 1' "$2/manifest.json" > /dev/null
  cp "$2/$(jq -r '.[0].Config' "$2/manifest.json")" "$2/config.json"
  jq -r '.[0].Layers[]' "$2/manifest.json" > "$2/layers"
  while read -r layer; do
    tar -xf "$2/$layer" -C "$2/root"
    find "$2/root" -type d ! -perm -u+w -exec chmod u+w {} +
  done < "$2/layers"
}

# common DIR ENTRYPOINT: the entrypoint argv, the QEMU version and the image files.
common() {
  local d=$1 qemu cacert version
  jq -c .config "$d/config.json"
  jq -e --arg e "$2" --arg i "$image" \
    '.config.Entrypoint | length == 6 and .[0] == $e and .[1:4] == ["run", "--image", $i] and .[4] == "--qemu"' \
    "$d/config.json" > /dev/null
  qemu=$(jq -r '.config.Entrypoint[5]' "$d/config.json")
  test -x "$d/root$qemu"
  version=$("$qemu" --version)
  echo "$version"
  grep -qF 'QEMU emulator version 10.2.4' <<< "$version"
  cacert=$(jq -r '.config.Env[] | select(startswith("SSL_CERT_FILE=")) | ltrimstr("SSL_CERT_FILE=")' "$d/config.json")
  test -s "$d/root$cacert"
  diff -u "$image/SHA256SUMS" "$d/root$image/SHA256SUMS"
  (cd "$d/root$image" && sha256sum --quiet -c SHA256SUMS)
  diff -r "$image" "$d/root$image"
  echo "image files: $image"
}

unpack "$vm" "$work/vm"
common "$work/vm" "$launcher/bin/triton-kbs-launch"
if grep -rlaE "$markers" "$work/vm/root"; then
  echo "the VM image holds a test or diagnostic marker"
  exit 1
fi
found=$(find "$work/vm/root" \( -name triton-kbs-launch-test -o -name triton-kbs-check \) -print)
if [ -n "$found" ]; then
  echo "the VM image holds a test or check tool: $found"
  exit 1
fi
# No interpreter: no shell, Python or Perl binary, and no store path of those packages.
found=$(find "$work/vm/root" \( -type f -o -type l \) \( -name sh -o -name bash -o -name dash -o -name ash -o -name zsh -o -name busybox \
  -o -name python -o -name 'python[0-9]*' -o -name perl -o -name 'perl[0-9]*' \) -print)
found+=$(find "$work/vm/root/nix/store" -mindepth 1 -maxdepth 1 \( -name '*-bash-[0-9]*' -o -name '*-bash-interactive-*' \
  -o -name '*-python3-[0-9]*' -o -name '*-perl-[0-9]*' -o -name '*-busybox-*' -o -name '*-dash-[0-9]*' \) -print)
if [ -n "$found" ]; then
  echo "the VM image holds a shell or an interpreter:"
  echo "$found"
  exit 1
fi
# The launcher is one static binary with no store references.
test "$(nix-store -qR "$launcher")" = "$launcher"
if grep -qa '/lib64/ld-linux' "$launcher/bin/triton-kbs-launch"; then
  echo "the launcher is not static"
  exit 1
fi
if "$launcher/bin/triton-kbs-launch" run --help | grep -E -- '--certs|tcg'; then
  echo "the release launcher has a test option"
  exit 1
fi
# The initrd holds the release writer, which trusts no test ticket key, and the front.
grep -qaF 'triton-kbs-writer: listening' "$work/vm/root$image/initrd.cpio"
grep -qaF 'triton-kbs-front: serving with a new leaf' "$work/vm/root$image/initrd.cpio"
echo "VM image: static release launcher, no test or diagnostic marker, no shell or interpreter"

if [ -n "$test_vm" ]; then
  unpack "$test_vm" "$work/test"
  entry=$(jq -r '.config.Entrypoint[0]' "$work/test/config.json")
  case $entry in /nix/store/*-triton-kbs-launch-test-*/bin/triton-kbs-launch-test) ;; *) exit 1 ;; esac
  common "$work/test" "$entry"
  grep -qaF 'INSECURE TEST LAUNCHER' "$work/test/root$entry"
  echo "VM test image: test launcher with its marker"
fi
