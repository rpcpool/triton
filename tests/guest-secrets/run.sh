#!/usr/bin/env bash
# Run against a disposable account with a trusted guest command runner.
set +x
set -euo pipefail
umask 077
uuid='^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
if [[ ${1:-} != --run || $# -ne 3 || ! $2 =~ ^[a-z][a-z0-9]{0,7}$ || ! $3 =~ $uuid ]]; then
    echo 'Usage: run.sh --run SERIES ACCOUNT' >&2
    exit 2
fi
series=$2
account=$3
name="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
runner=${GUEST_RUNNER:?Set GUEST_RUNNER to a trusted guest command runner}
names=$(triton secret ls --series "$series")
if grep -Fxq "$name" <<<"$names"; then
    echo 'Choose an unused smoke name' >&2
    exit 1
fi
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
    "$runner" curl --fail --silent --noproxy '*' "http://127.0.0.1:8006/cdh/resource/$account/secret/$name" >"$work/actual" 2>/dev/null
    cmp -s "$work/expected" "$work/actual"
}
head -c 64 /dev/urandom >"$work/expected"
printf '\000\377\n' >>"$work/expected"
triton secret put "$name" --series "$series" --account "$account" --from-file "$work/expected" >/dev/null 2>&1
read_back
head -c 64 /dev/urandom >"$work/expected"
"$runner" triton secret put "$name" --attested --series "$series" --account "$account" <"$work/expected" >/dev/null 2>&1
read_back
echo 'Guest secret checks passed. Cleaning up.'
