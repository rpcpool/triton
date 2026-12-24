#!/bin/sh
# Exercise the image policy with a temporary local sshd and throwaway identities.
set -eu
umask 077
src=$(CDPATH='' cd "$(dirname "$0")" && pwd)
sshd=${SSHD:-/usr/sbin/sshd}
tmp=$(mktemp -d "$HOME/.ssh-test.XXXXXXXX")
pid=
relay=
connection=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    if [ -n "$connection" ]; then kill "$connection" 2>/dev/null || true; fi
    if [ -n "$relay" ]; then kill "$relay" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
cd "$tmp"
for key in host client other; do
    ssh-keygen -q -t mldsa44-ed25519 -N '' -C '' -f "$key"
done
ssh-keygen -q -t ed25519 -N '' -C '' -f classical
key=$(cut -d' ' -f1,2 client.pub)
seed() { TRITON_SSH_AUTHORIZED_KEYS="$1" "$src/seed-keys"; }
sixteen=$(yes "$key" | head -16)
for bad in '' "$(cut -d' ' -f1,2 classical.pub)"  "$key comment" "restrict $key" "$key
" "$sixteen
$key" "ssh-mldsa44-ed25519 $(printf '%01828d' 0)"; do
    if seed "$bad" 2>/dev/null; then exit 1; fi
done
test ! -e guest.keys
seed "$sixteen"
test "$(wc -l <guest.keys)" -eq 16
seed "$key"
test "$(cat guest.keys)" = "$key"
# Even a listed classical key must fail the daemon's authentication policy.
cat classical.pub >>guest.keys
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
user=$(id -un)
test "$user" != root
sed -e "s/^Port .*/Port $port/" -e "s/^AllowUsers .*/AllowUsers $user/" \
    -e "s|^PidFile .*|PidFile $tmp/pid|" -e "s|^HostKey .*|HostKey $tmp/host|" \
    -e "s|^AuthorizedKeysFile .*|AuthorizedKeysFile $tmp/guest.keys|" "$src/sshd_config" >config
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat host.pub)" >known_hosts
"$sshd" -D -e -f "$tmp/config" 2>server.log &
pid=$!
for _ in $(seq 1 50); do
    if [ -s ./pid ]; then break; fi
    sleep 0.1
done
login() {
    identity=$1
    shift
    ssh -F /dev/null "$@" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=3 -o BatchMode=yes -o IdentitiesOnly=yes \
        -o IdentityAgent=none -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$tmp/known_hosts" \
        -o PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519 -o HostKeyAlgorithms=ssh-mldsa44-ed25519 \
        -o KexAlgorithms=mlkem768x25519-sha256 -i "$tmp/$identity" -p "$port" "$user@127.0.0.1" 'id -un'
}
if login other 2>/dev/null; then exit 1; fi
if login classical -o PubkeyAcceptedAlgorithms=ssh-ed25519 2>denied; then exit 1; fi
grep -q 'Permission denied' denied
if login client -o HostKeyAlgorithms=ssh-ed25519 2>denied; then exit 1; fi
grep -q 'no matching host key type' denied
if login client -o KexAlgorithms=curve25519-sha256 2>denied; then exit 1; fi
grep -q 'no matching key exchange method' denied
actual=$(login client) || { cat server.log >&2; exit 1; }
test "$actual" = "$user"
echo 'SSH key validation, login, and unlisted key refusal passed.'

free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}
relay_port=$(free_port)
ssh-keygen -q -t mldsa44-ed25519 -N '' -C '' -f relay-host
ssh-keygen -q -t mldsa44-ed25519 -N '' -C '' -f tunnel-key
sed -e "s/^Port .*/Port $relay_port/" -e "s|^PidFile .*|PidFile $tmp/relay.pid|" \
    -e "s|^HostKey .*|HostKey $tmp/relay-host|" -e "s|^AuthorizedKeysFile .*|AuthorizedKeysFile $tmp/relay.keys|" \
    -e 's/DisableForwarding yes/AllowTcpForwarding remote/' config >relay.config
"$sshd" -D -e -f "$tmp/relay.config" 2>relay.log &
relay=$!
for _ in $(seq 1 50); do
    if [ -s ./relay.pid ]; then break; fi
    sleep 0.1
done
forward=$(free_port)
printf 'restrict,port-forwarding,permitlisten="127.0.0.1:%s",command="cat > %s/published; sleep 15" %s\n' \
    "$forward" "$tmp" "$(cat tunnel-key.pub)" >relay.keys
printf 'Host guest-relay\n  HostName 127.0.0.1\n  User %s\n  Port %s\n' "$user" "$relay_port" >tunnel.conf
printf 'guest-relay %s\n' "$(cat relay-host.pub)" >tunnel.known_hosts
"$src/tunnel" "$tmp/tunnel-key" "$tmp/host.pub" "$forward" "$port" &
connection=$!
for _ in $(seq 1 60); do
    if [ -s published ]; then break; fi
    sleep 0.1
done
cmp host.pub published || { cat relay.log >&2; exit 1; }
port=$forward
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat published)" >known_hosts
test "$(login client)" = "$user"
echo 'Pinned reverse SSH login passed.'
