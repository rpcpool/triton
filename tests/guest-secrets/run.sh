#!/usr/bin/env bash
# Run against a disposable account with a trusted guest command runner.
set +x
set -euo pipefail
umask 077
if [[ ${1:-} != --run || $# -ne 4 || ! $2 =~ ^[a-z0-9-]+$ || ! $3 =~ ^[a-f0-9-]{36}$ || ! $4 =~ ^(read|delegate)$ ]]; then
    echo 'Usage: run.sh --run SERIES ACCOUNT read|delegate' >&2
    exit 2
fi
series=$2
account=$3
runner=${GUEST_RUNNER:?Set GUEST_RUNNER to a trusted guest command runner}
name="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
work=$(mktemp -d)
cleanup() {
    rm -f "$work/expected" "$work/actual"
    rmdir "$work"
    triton secret rm "$name" --series "$series" >/dev/null 2>&1 || {
        echo "Check cleanup of $name in series $series" >&2
        exit 1
    }
}
trap cleanup EXIT
read_back() {
    "$runner" triton secret get "$name" --account "$account" >"$work/actual" 2>/dev/null
    cmp -s "$work/expected" "$work/actual"
}
head -c 64 /dev/urandom >"$work/expected"
printf '\000\377\n' >>"$work/expected"
triton secret put "$name" --series "$series" --account "$account" --from-file "$work/expected" >/dev/null 2>&1
read_back
if [[ $4 == delegate ]]; then
    # The guest shell expands the script variables.
    # shellcheck disable=SC2016
    triton secret ticket "$name" --series "$series" 2>/dev/null |
        "$runner" sh -c '
            set +x
            set -eu
            f=$(mktemp)
            trap '\''rm -f "$f"'\'' EXIT
            printf "%s\000\377\n" "$1" >"$f"
            triton secret put "$1" --series "$2" --account "$3" --ticket-stdin --from-file "$f"
        ' smoke "$name" "$series" "$account" >/dev/null 2>&1
    printf '%s\000\377\n' "$name" >"$work/expected"
    read_back
fi
echo 'Guest secret checks passed. Cleaning up.'
