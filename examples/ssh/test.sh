#!/bin/bash
# Run as an ordinary user with OpenSSH 10.6p2, socat and Python 3.
set -euo pipefail
umask 077
src=$(CDPATH='' cd "$(dirname "$0")" && pwd)
sshd=${SSHD:-/usr/sbin/sshd}
user=$(id -un)
test "$user" != root
tmp=$(mktemp -d "$HOME/.ssh-test.XXXXXXXX")
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
    if [ -s server.log ] && [ "$1" != 0 ]; then cat server.log >&2; fi
    rm -rf "$tmp"
}
trap 'cleanup $?' EXIT
cd "$tmp"
for type in mldsa44-ed25519 ed25519; do
    for key in host client other; do
        ssh-keygen -q -t "$type" -N '' -C '' -f "$key-$type"
    done
done
seed() { TRITON_SSH_AUTHORIZED_KEYS="$1" "$src/seed-keys"; }
hybrid=$(cut -d' ' -f1,2 client-mldsa44-ed25519.pub)
plain=$(cut -d' ' -f1,2 client-ed25519.pub)
keys="$hybrid
$plain"
for bad in '' "$hybrid comment" "restrict $plain" "$keys
" "$plain
$plain" "ssh-ed25519 $(printf '%068d' 0)" "ssh-mldsa44-ed25519 $(printf '%01828d' 0)"; do
    if seed "$bad" 2>/dev/null; then exit 1; fi
done
test ! -e guest.keys
sixteen=$keys
for n in {1..14}; do
    ssh-keygen -q -t ed25519 -N '' -C '' -f "key$n"
    sixteen+=$'\n'$(cut -d' ' -f1,2 "key$n.pub")
done
seed "$sixteen"
if seed "$sixteen
$(cut -d' ' -f1,2 other-ed25519.pub)" 2>/dev/null; then exit 1; fi
test "$(cat guest.keys)" = "$sixteen"
seed "$keys"
test "$(cat guest.keys)" = "$keys"

sed -e "s/^AllowUsers .*/AllowUsers $user/" -e "s|/run/ssh-host-|$tmp/host-|" \
    -e "s|/etc/ssh/guest.keys|$tmp/guest.keys|" "$src/sshd_config" >config
"$sshd" -t -f "$tmp/config"
sed "s|/usr/sbin/sshd |$sshd -f $tmp/config |" "$src/upgrade" >upgrade
chmod +x upgrade
for bad in 'GET / HTTP/1.1\r\n' 'POST / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: ssh\r\n' \
           'GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'; do
    if printf '%b\r\n' "$bad" | ./upgrade >answer; then exit 1; fi
    grep -q '^HTTP/1.1 400 ' answer
done
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
socat "TCP4-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork,max-children=8" "EXEC:$tmp/upgrade,nofork" 2>server.log &
pid=$!
cat >proxy <<'PROXY'
#!/bin/bash
set -eu
exec 3<>"/dev/tcp/127.0.0.1/$1"
printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: ssh\r\n\r\n' >&3
for line in 'HTTP/1.1 101 Switching Protocols' 'Connection: Upgrade' 'Upgrade: ssh' ''; do
    IFS= read -r -t 5 got <&3
    [[ $got == "$line"$'\r' ]]
done
exec socat STDIO FD:3
PROXY
chmod +x proxy
for type in mldsa44-ed25519 ed25519; do
    printf 'guest %s\n' "$(cat "host-$type.pub")" >>known_hosts
done
options=(-F /dev/null -o "ProxyCommand=$tmp/proxy $port" -o GlobalKnownHostsFile=/dev/null
    -o ConnectTimeout=5 -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none
    -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$tmp/known_hosts")
login() {
    local identity=$1
    shift
    ssh "${options[@]}" "$@" -i "$tmp/$identity" "$user@guest" 'id -un'
}
for type in mldsa44-ed25519 ed25519; do
    if login "other-$type" 2>denied; then exit 1; fi
    grep -q 'Permission denied' denied
    if [ "$type" = ed25519 ]; then kex=sntrup761x25519-sha512@openssh.com; else kex=mlkem768x25519-sha256; fi
    actual=$(login "client-$type" -o "HostKeyAlgorithms=ssh-$type" -o "KexAlgorithms=$kex")
    test "$actual" = "$user"
done
if login client-ed25519 -o KexAlgorithms=curve25519-sha256 2>denied; then exit 1; fi
grep -q 'no matching key exchange method' denied
printf 'get %s/guest.keys received\n' "$tmp" | sftp "${options[@]}" -i "$tmp/client-ed25519" -b - "$user@guest"
cmp guest.keys received
echo 'SSH upgrade, key validation, login, refusal and SFTP passed.'
