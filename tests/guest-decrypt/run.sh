#!/usr/bin/env bash
# Pulls images encrypted by the push engine through the Confidential Data Hub that Kata 4.2.0 ships.
# See README.md. Usage: run.sh [work-dir]. Set CDH_BIN and CDH_TOOL to skip the CDH build.
set -euo pipefail

GC_REPO=https://github.com/confidential-containers/guest-components
GC_REV=eae0bf63a3a9db7721f86e0a2b0b9941a7fcba3a
REGISTRY_VERSION=3.1.4
REGISTRY_SHA256=e8bca42afb26203cab3c82dff2fafdc043d8d7e58e01171fa1726162a4f7d24e
PORT=${PORT:-5000}
OWNER=6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10

HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${1:-$(mktemp -d)}
mkdir -p "$WORK" && WORK=$(cd "$WORK" && pwd)
LOG=$WORK/logs
mkdir -p "$LOG"
echo "work dir: $WORK"

# Root runs the full path, overlay mount included. Without root, the check stops at the unpacked layers.
if [ "$(id -u)" = 0 ]; then AS_ROOT=(); FULL=1
elif sudo -n true 2>/dev/null; then AS_ROOT=(sudo -n); FULL=1
else AS_ROOT=(); FULL=0; fi
if [ "$FULL" = 1 ]; then UID_IN_IMAGE=0; GID_IN_IMAGE=0; WH=()
else UID_IN_IMAGE=$(id -u); GID_IN_IMAGE=$(id -g); WH=(--no-whiteouts); fi

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do "${AS_ROOT[@]}" kill "$p" 2>/dev/null || true; done
  if [ "$FULL" = 1 ]; then
    grep -o "$WORK/[^ ]*/rootfs" /proc/mounts | xargs -r -n1 "${AS_ROOT[@]}" umount 2>/dev/null || true
  fi
}
trap cleanup EXIT

build_cdh() {
  if [ -n "${CDH_BIN:-}" ]; then return; fi
  local src=$WORK/guest-components
  if [ ! -d "$src/.git" ]; then
    git init -q "$src"
    git -C "$src" fetch -q --depth 1 "$GC_REPO" "$GC_REV"
    git -C "$src" checkout -q FETCH_HEAD
  fi
  local head
  head=$(git -C "$src" rev-parse HEAD)
  [ "$head" = "$GC_REV" ] || { echo "guest-components is at $head, want $GC_REV" >&2; exit 1; }
  # The features of the shipped binary: guest-components confidential-data-hub/Makefile with LIBC=gnu.
  (cd "$src/confidential-data-hub/hub" && CARGO_TARGET_DIR=$WORK/target-cdh cargo build --release --locked \
    --no-default-features --features bin,ttrpc,kbs,aliyun --bin ttrpc-cdh --bin ttrpc-cdh-tool) >"$LOG/build-cdh.log" 2>&1 \
    || { tail -50 "$LOG/build-cdh.log"; exit 1; }
  CDH_BIN=$WORK/target-cdh/release/ttrpc-cdh
  CDH_TOOL=$WORK/target-cdh/release/ttrpc-cdh-tool
}

build_seal() {
  (cd "$HERE/seal" && CARGO_TARGET_DIR=$WORK/target-seal cargo build --release --locked) >"$LOG/build-seal.log" 2>&1 \
    || { tail -50 "$LOG/build-seal.log"; exit 1; }
  SEAL=$WORK/target-seal/release/guest-decrypt-seal
}

start_registry() {
  local dir=$WORK/registry
  mkdir -p "$dir/bin" "$dir/data"
  if [ ! -x "$dir/bin/registry" ]; then
    local tgz=$dir/registry.tar.gz
    curl -fsSL -o "$tgz" "https://github.com/distribution/distribution/releases/download/v$REGISTRY_VERSION/registry_${REGISTRY_VERSION}_linux_amd64.tar.gz"
    echo "$REGISTRY_SHA256  $tgz" | sha256sum -c --quiet
    tar -xzf "$tgz" -C "$dir/bin" registry
  fi
  cat >"$dir/config.yml" <<EOF
version: 0.1
log: {level: info}
storage: {filesystem: {rootdirectory: $dir/data}}
http: {addr: 127.0.0.1:$PORT}
EOF
  "$dir/bin/registry" serve "$dir/config.yml" >"$LOG/registry.log" 2>&1 &
  PIDS+=("$!")
  for _ in $(seq 50); do curl -fs "http://127.0.0.1:$PORT/v2/" >/dev/null && return; sleep 0.2; done
  echo "the registry did not start" >&2; exit 1
}

# kek <file>: 32 random raw bytes, mode 0600, as `push --image-key-file` reads them.
kek() { (umask 077; head -c 32 /dev/urandom >"$1"); }

# keyname <name> <kek-file>: the KBS tag that `push` stores the key under, `<name>.<fingerprint>`.
keyname() {
  python3 -I - "$1" "$2" <<'EOF'
import hashlib, sys
key = open(sys.argv[2], "rb").read()
print(sys.argv[1] + "." + hashlib.sha384(b"triton image key fingerprint v1" + key).hexdigest()[:16])
EOF
}

# resources <out> [<tag> <kek-file>]...: the offline_fs_kbc resource file.
resources() {
  local out=$1; shift
  python3 -I - "$out" "$OWNER" "$@" <<'EOF'
import base64, json, sys
out, owner, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
m = {f"{owner}/image-key/{t}": base64.b64encode(open(k, "rb").read()).decode() for t, k in zip(rest[::2], rest[1::2])}
json.dump(m, open(out, "w"))
EOF
}

# pull <case> <resources-file> <image-ref>: one CDH process pulls one image into a fresh work dir.
pull() {
  local name=$1 res=$2 ref=$3 dir=$WORK/cases/$1
  mkdir -p "$dir"
  cat >"$dir/cdh.toml" <<EOF
socket = "unix://$dir/cdh.sock"

[kbc]
name = "offline_fs_kbc"
url = "http://127.0.0.1:1"

[image]
work_dir = "$dir/image"

[[image.registry_config.registry]]
prefix = "127.0.0.1:$PORT"
location = "127.0.0.1:$PORT"
insecure = true

[log]
level = "debug"
EOF
  local env=(OFFLINE_FS_KBC_EXTRA_FILE_PATH="$res")
  # As root CDH writes its own keyprovider config under /run, as in the guest. Without root it cannot.
  if [ "$FULL" = 0 ]; then
    echo "{\"key-providers\":{\"attestation-agent\":{\"ttrpc\":\"unix://$dir/cdh.sock\"}}}" >"$dir/ocicrypt.json"
    env+=(OCICRYPT_KEYPROVIDER_CONFIG="$dir/ocicrypt.json")
  fi
  "${AS_ROOT[@]}" env "${env[@]}" "$CDH_BIN" -c "$dir/cdh.toml" >"$LOG/$name.cdh.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  for _ in $(seq 100); do [ -S "$dir/cdh.sock" ] && break; sleep 0.1; done
  local rc=0
  "${AS_ROOT[@]}" "$CDH_TOOL" --socket "unix://$dir/cdh.sock" --timeout 120 pull-image \
    --image-url "$ref" --bundle-path "$dir/bundle" >"$LOG/$name.pull.log" 2>&1 || rc=$?
  "${AS_ROOT[@]}" kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  return $rc
}

FAILED=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAILED=1; }

# expect_ok <case> <res> <ref> <expect-file>
expect_ok() {
  local name=$1 cmp=$LOG/$1.compare.log
  if pull "$@"; then
    if "${AS_ROOT[@]}" python3 -I "$HERE/oci.py" compare "$4" --rootfs "$WORK/cases/$name/bundle/rootfs" >"$cmp" 2>&1; then
      pass "$name: $(tail -1 "$cmp")"
    else fail "$name"; cat "$cmp"; fi
  elif [ "$FULL" = 0 ] && grep -q "failed to mount" "$LOG/$name.cdh.log"; then
    # Without root the pull fails at the overlay mount, after every layer is decrypted, checked and unpacked.
    if python3 -I "$HERE/oci.py" compare "$4" --layers "$WORK/cases/$name/image/layers" >"$cmp" 2>&1; then
      pass "$name (layers only, no root for the overlay mount): $(tail -1 "$cmp")"
    else fail "$name"; cat "$cmp" "$LOG/$name.pull.log"; fi
  else
    fail "$name"; cat "$LOG/$name.pull.log"
  fi
}

# expect_fail <case> <res> <ref> <pattern>: the pull must fail, and the CDH or tool log must show the pattern.
expect_fail() {
  local name=$1 pattern=$4
  if pull "$1" "$2" "$3"; then fail "$name: the pull succeeded"; return; fi
  if grep -Eqi "$pattern" "$LOG/$name.pull.log" "$LOG/$name.cdh.log"; then
    pass "$name: $(grep -Ehoi ".{0,80}($pattern).{0,80}" "$LOG/$name.pull.log" "$LOG/$name.cdh.log" | head -1)"
  else
    fail "$name: no match for /$pattern/"; tail -5 "$LOG/$name.pull.log"
  fi
}

build_cdh
build_seal
start_registry
R=127.0.0.1:$PORT
echo "mode: $([ "$FULL" = 1 ] && echo "full (root)" || echo "layers only (no root)")"

kek "$WORK/kek"
kek "$WORK/other.kek"
TAG=$(keyname default "$WORK/kek")
for t in oci docker; do
  python3 -I "$HERE/oci.py" mkimage "$WORK/src-$t" "$WORK/expect-$t.json" --types "$t" --uid "$UID_IN_IMAGE" --gid "$GID_IN_IMAGE" "${WH[@]}" >"$WORK/src-$t.digest"
  "$SEAL" "$WORK/src-$t" "$(cat "$WORK/src-$t.digest")" "$WORK/enc-$t" "$WORK/kek" "$OWNER" "$TAG" >/dev/null
  python3 -I "$HERE/oci.py" push "$WORK/enc-$t" "$R" "$OWNER/app" "$t" >"$WORK/enc-$t.digest"
done
python3 -I "$HERE/oci.py" push "$WORK/enc-oci" "$R" "$OWNER/stored" oci >/dev/null
# Layer 0 is gzip and layer 1 is a plain tar, so a flipped byte in layer 1 reaches the HMAC check.
GZ_REF=$R/$OWNER/gz@$(python3 -I "$HERE/oci.py" tamper-hmac "$WORK/enc-oci" "$R" "$OWNER/gz" tampered --layer 0)
TAR_REF=$R/$OWNER/tar@$(python3 -I "$HERE/oci.py" tamper-hmac "$WORK/enc-oci" "$R" "$OWNER/tar" tampered --layer 1)
python3 -I - "$WORK/enc-oci" >"$WORK/layer1.digest" <<'EOF'
import json, sys
idx = json.load(open(sys.argv[1] + "/index.json"))["manifests"][0]["digest"]
print(json.load(open(sys.argv[1] + "/blobs/sha256/" + idx[7:]))["layers"][1]["digest"])
EOF

resources "$WORK/good.json" "$TAG" "$WORK/kek"
resources "$WORK/wrong.json" "$TAG" "$WORK/other.kek"
resources "$WORK/missing.json" other "$WORK/kek"

expect_ok oci-layers "$WORK/good.json" "$R/$OWNER/app@$(cat "$WORK/enc-oci.digest")" "$WORK/expect-oci.json"
expect_ok docker-source "$WORK/good.json" "$R/$OWNER/app@$(cat "$WORK/enc-docker.digest")" "$WORK/expect-docker.json"
expect_fail wrong-key "$WORK/wrong.json" "$R/$OWNER/app@$(cat "$WORK/enc-oci.digest")" "decrypt LEK using KEK failed"
expect_fail missing-key "$WORK/missing.json" "$R/$OWNER/app@$(cat "$WORK/enc-oci.digest")" "resource not found"
expect_fail tampered-gzip "$WORK/good.json" "$GZ_REF" "CRC computed does not match"
expect_fail tampered-tar "$WORK/good.json" "$TAR_REF" "failed decrypt byte stream, exp hmac"
python3 -I "$HERE/oci.py" tamper-storage "$WORK/registry/data" "$(cat "$WORK/layer1.digest")"
expect_fail tampered-blob "$WORK/good.json" "$R/$OWNER/stored@$(cat "$WORK/enc-oci.digest")" "VerificationError"

echo "logs: $LOG"
exit $FAILED
