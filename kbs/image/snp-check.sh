# Body of kbs-snp-check (snp-check.nix sets $release, $diag, $matrix, $kata, $launcher, $verifier,
# $kata_qemu_wrapper, $kbs_host and $kbs_series). Boots SNP launches that each change one layer and prints every
# console log. $verifier (triton-kbs-check) makes every pass/fail decision.
work=${KBS_CHECK_WORK:-/work}
run_timeout=${KBS_CHECK_RUN_TIMEOUT:-120}
release_timeout=${KBS_CHECK_RELEASE_TIMEOUT:-300}
debug_lines=${KBS_CHECK_DEBUGCON_LINES:-200}
cert_cache=${KBS_CHECK_CERT_CACHE:-$work/kds-cache}
port=${KBS_CHECK_PORT:-18443}
mkdir -p "$work" "$cert_cache"
rm -f "$work/runs.jsonl"
touch "$work/runs.jsonl"

say() { printf 'kbs-snp-check: %s\n' "$*"; }
# prefix PREFIX [FILE]: print FILE or stdin with PREFIX on every line.
prefix() { awk -v p="$1" '{print p $0}' "${@:2}"; }
# bounded FILE HEAD TAIL PREFIX: print FILE, or its first HEAD and last TAIL lines when it is longer.
bounded() {
  local n
  n=$(wc -l < "$1")
  if [ "$n" -le $(($2 + $3)) ]; then
    prefix "$4" "$1"
  else
    head -n "$2" "$1" | prefix "$4"
    printf '%s... %d lines omitted ...\n' "$4" "$((n - $2 - $3))"
    tail -n "$3" "$1" | prefix "$4"
  fi
}

say "begin release=$(basename "$release") diag=$(basename "$diag") matrix=$(basename "$matrix") kata=$(basename "$kata")"
(cd "$release" && sha256sum --quiet -c SHA256SUMS)
(cd "$diag" && sha256sum --quiet -c SHA256SUMS)
(cd "$matrix" && sha256sum --quiet -c SHA256SUMS)
prefix 'kbs-snp-check: release sha256 ' "$release/SHA256SUMS"
prefix 'kbs-snp-check: diag sha256 ' "$diag/SHA256SUMS"
prefix 'kbs-snp-check: matrix sha256 ' "$matrix/SHA256SUMS"
(cd "$kata" && sha256sum bin/qemu-system-x86_64 share/ovmf/AMDSEV.fd share/kata-containers/vmlinuz-*) | prefix 'kbs-snp-check: kata sha256 '

# Read-only host facts. The container shares the host kernel.
say "host kernel $(uname -r)"
say "host cpu $(grep -m1 '^model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')"
say "host smt_active $(cat /sys/devices/system/cpu/smt/active 2>/dev/null || echo unknown)"
for p in sev sev_es sev_snp debug_swap ciphertext_hiding_asids; do
  say "host kvm_amd.$p $(cat "/sys/module/kvm_amd/parameters/$p" 2>/dev/null || echo absent)"
done
for d in /dev/kvm /dev/sev /dev/kmsg; do
  if [ -c "$d" ]; then say "host $d present"; else say "host $d missing"; fi
done

nix_qemu=$(command -v qemu-system-x86_64)
kata_qemu=$kata/bin/qemu-system-x86_64
kata_data=$kata/share/kata-qemu/qemu
declare -A qemu_ok debugcon_ok
for q in nix kata; do
  if [ "$q" = nix ]; then qargs=("$nix_qemu"); else qargs=("$kata_qemu" -L "$kata_data"); fi
  qemu_ok[$q]=0
  debugcon_ok[$q]=0
  if "${qargs[@]}" --version > "$work/qemu-$q.version" 2>&1; then
    qemu_ok[$q]=1
    say "qemu $q ${qargs[0]}: $(head -1 "$work/qemu-$q.version")"
    "${qargs[@]}" -cpu help > "$work/qemu-$q.cpus" 2>&1 || true
    say "qemu $q: cpu models $(grep -o 'EPYC[-A-Za-z0-9]*' "$work/qemu-$q.cpus" | sort -u | tr '\n' ' ')"
    "${qargs[@]}" -device help > "$work/qemu-$q.devices" 2>&1 || true
    if grep -qF '"isa-debugcon"' "$work/qemu-$q.devices"; then debugcon_ok[$q]=1; fi
    say "qemu $q: isa-debugcon ${debugcon_ok[$q]}"
  else
    say "qemu $q ${qargs[0]}: unusable: $(head -3 "$work/qemu-$q.version" | tr '\n' ' ')"
  fi
done

# Host kernel messages about KVM and SEV during each run, read-only from /dev/kmsg: the last 200 matches.
kmsg_seq=0
kmsg_read() { if [ -r /dev/kmsg ]; then timeout 2 cat /dev/kmsg 2>/dev/null || true; fi; }
kmsg_mark() { kmsg_seq=$(kmsg_read | awk -F'[,;]' '/^[0-9]+,[0-9]+,/ {s = $2} END {print s + 0}'); }
kmsg_show() {
  kmsg_read | awk -v s="$kmsg_seq" '/^[0-9]+,[0-9]+,/ {split($0, h, ","); if (h[2] + 0 > s) print substr($0, index($0, ";") + 1)}' |
    { grep -E 'kvm|kvm_amd|sev|snp|rmp|ccp|psp|SEV|SNP' || true; } | tail -n 200 | prefix "kbs-snp-check: run $1 host kmsg: "
}

# classify NAME: the last layer the run reached (none, ovmf, kernel, init, report), as triton-kbs-check reads it.
classify() {
  "$verifier" classify --log "$work/$1.log" --dbg "$work/$1.dbg" --serial "$work/$1.serial" | jq -r .reached || echo error
}

# release_client PID: while the launcher PID runs, fetches the genesis record, the live leaf and an
# evidence answer for a fresh nonce through the forwarded port.
release_client() {
  local url="https://$kbs_host:$port/.well-known/triton-kbs" resolve="$kbs_host:$port:127.0.0.1" nonce
  for _ in $(seq "$release_timeout"); do
    kill -0 "$1" 2> /dev/null || return 1
    if curl -sfk --max-time 5 --resolve "$resolve" -o "$work/genesis.json" "$url/genesis"; then
      openssl s_client -connect "127.0.0.1:$port" -servername "$kbs_host" < /dev/null 2> /dev/null |
        openssl x509 -outform DER -out "$work/leaf.der"
      nonce=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
      printf '%s' "$nonce" > "$work/nonce"
      curl -sfk --max-time 60 --resolve "$resolve" -o "$work/evidence.json" "$url/evidence?nonce=$nonce" || true
      return 0
    fi
    sleep 1
  done
  return 1
}

declare -A spec reached code mkey
runs=()
# boot NAME [key=value...]: one SNP launch of at most $run_timeout s. Keys and defaults:
# qemu=nix|kata, fw=ours|kata, kernel=ours|earlycon|kata, cmd=a|b|e|f (files in $matrix),
# cpu=EPYC-Turin, hashes=on|off, style=ours|kata (Kata-like vCPU, memory and RAM backend),
# image=matrix|release (release uses the release OVMF, kernel, initrd and command line), disk=FILE.
# Runs with our firmware, style=ours and hashes=on go through the launcher, which adds the fw_cfg
# certificate table from AMD KDS. The release run also fetches and keeps its genesis record.
boot() {
  local name=$1 qemu=nix fw=ours kernel=ours cmd=a cpu=EPYC-Turin hashes=on style=ours image=matrix disk='' kv status=0
  shift
  spec[$name]="$*"
  runs+=("$name")
  for kv in "$@"; do
    case ${kv%%=*} in
      qemu) qemu=${kv#*=} ;;
      fw) fw=${kv#*=} ;;
      kernel) kernel=${kv#*=} ;;
      cmd) cmd=${kv#*=} ;;
      cpu) cpu=${kv#*=} ;;
      hashes) hashes=${kv#*=} ;;
      style) style=${kv#*=} ;;
      image) image=${kv#*=} ;;
      disk) disk=${kv#*=} ;;
      *)
        say "run $name: unknown key $kv"
        exit 2
        ;;
    esac
  done
  mkey[$name]=''
  if [ "$image" = matrix ] && [ "$style" = ours ] && [ "$cpu" = EPYC-Turin ] && [ "$hashes" = on ]; then
    mkey[$name]="$fw/$kernel/$cmd"
  fi
  if [ "${qemu_ok[$qemu]}" != 1 ]; then
    say "run $name skipped: qemu $qemu unusable"
    reached[$name]=skipped
    code[$name]=-
    return
  fi

  local q=$nix_qemu fwf kf initrd cmdf
  if [ "$image" = release ]; then
    fwf=$release/OVMF.fd kf=$release/bzImage initrd=$release/initrd.cpio cmdf=$release/cmdline
  else
    fwf=$matrix/OVMF-$fw.fd kf=$matrix/bzImage-$kernel initrd=$matrix/initrd.cpio cmdf=$matrix/cmdline-$cmd
  fi
  if [ "$fw" = ours ] && [ "$style" = ours ] && [ "$hashes" = on ]; then
    launched "$name" "$image" "$qemu" "$cpu" "$fwf" "$kf" "$initrd" "$cmdf" "$disk"
    return
  fi
  local args=(-enable-kvm -nodefaults -display none -monitor none -no-reboot)
  if [ "$qemu" = kata ]; then
    q=$kata_qemu
    args+=(-L "$kata_data")
  fi
  if [ "$style" = kata ]; then
    # Kata's configuration-qemu-snp-runtime-rs.toml: CPU host with pmu=off, 1 vCPU, 2 GiB, default RAM backend.
    args+=(-machine "q35,confidential-guest-support=sev0" -cpu "host,pmu=off" -smp 1 -m 2048)
  else
    args+=(
      -machine "q35,confidential-guest-support=sev0,memory-backend=ram0"
      -cpu "$cpu" -smp "4,maxcpus=4" -m 1024
      -object "memory-backend-memfd,id=ram0,size=1024M,share=true,prealloc=false"
    )
  fi
  args+=(
    -object "sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,kernel-hashes=$hashes"
    -bios "$fwf" -kernel "$kf" -initrd "$initrd" -append "$(cat "$cmdf")"
    -serial "file:$work/$name.serial"
  )
  if [ "${debugcon_ok[$qemu]}" = 1 ]; then
    args+=(-debugcon "file:$work/$name.debugcon" -global isa-debugcon.iobase=0x402)
  fi
  if [ -n "$disk" ]; then
    args+=(-drive "file=$disk,if=none,format=raw,id=data0" -device "virtio-blk-pci,drive=data0,disable-legacy=on,iommu_platform=on")
  fi
  if [ "$image" = release ]; then
    # The release init needs its NIC. User-mode networking with outbound blocked, as the launcher runs it.
    args+=(-netdev "user,id=n0,restrict=on,net=10.0.2.0/24,host=10.0.2.2" -device "virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile=")
  fi
  say "run $name start qemu=$qemu fw=$fw kernel=$kernel cmdline=$cmd cpu=$cpu hashes=$hashes style=$style image=$image measurement-key=${mkey[$name]:-none}"
  say "run $name argv $(printf '%q ' "$q" "${args[@]}")"
  kmsg_mark
  timeout "$run_timeout" "$q" "${args[@]}" > "$work/$name.qemu" 2>&1 || status=$?
  finish "$name" "$status"
}

# launched NAME IMAGE QEMU CPU OVMF KERNEL INITRD CMDLINE DISK: one SNP launch through the launcher.
# A matrix run gets an image folder with its own launch.json and SHA256SUMS; the release run uses
# the release folder as built. The console goes to NAME.serial, the launcher and QEMU log to NAME.qemu.
launched() {
  local name=$1 image=$2 qemu=$3 cpu=$4 dir=$work/$1.image disk=$9 q=$nix_qemu t=$run_timeout status=0 lpid
  if [ "$image" = release ]; then
    dir=$release t=$release_timeout
  else
    mkdir -p "$dir"
    ln -sf "$5" "$dir/OVMF.fd"
    ln -sf "$6" "$dir/bzImage"
    ln -sf "$7" "$dir/initrd.cpio"
    cp "$8" "$dir/cmdline"
    jq --rawfile c "$8" --arg cpu "$cpu" '.cmdline = $c | .vcpu_types = [$cpu]' "$release/launch.json" > "$dir/launch.json"
    (cd "$dir" && sha256sum OVMF.fd bzImage initrd.cpio cmdline launch.json > SHA256SUMS)
  fi
  if [ -z "$disk" ]; then
    disk=$work/$name.disk
    truncate -s 1M "$disk"
  fi
  if [ "$qemu" = kata ]; then q=$kata_qemu_wrapper; fi
  local args=(run --image "$dir" --disk "$disk" --series "$kbs_series" --cache "$cert_cache" --memory 2048 --host-port "$port" --bind 127.0.0.1 --qemu "$q")
  say "run $name start launcher qemu=$qemu image=$image cpu=$cpu measurement-key=${mkey[$name]:-none}"
  say "run $name argv $(printf '%q ' "$launcher" "${args[@]}")"
  # Only the release run fetches these files; the verification after the later runs reads them.
  if [ "$image" = release ]; then rm -f "$work/genesis.json" "$work/leaf.der" "$work/evidence.json" "$work/nonce"; fi
  kmsg_mark
  timeout "$t" "$launcher" "${args[@]}" > "$work/$name.serial" 2> "$work/$name.qemu" &
  lpid=$!
  if [ "$image" = release ]; then
    if release_client "$lpid"; then
      say "run $name: fetched the genesis record through the forwarded port; stopping the VM"
    else
      say "run $name: no genesis record through the forwarded port"
    fi
    kill -TERM "$lpid" 2> /dev/null || true
  fi
  wait "$lpid" || status=$?
  finish "$name" "$status"
}

# finish NAME STATUS: prints the logs of a run, classifies it and records its files for the verdict.
finish() {
  local name=$1 status=$2
  prefix "kbs-snp-check: run $name qemu: " "$work/$name.qemu"
  kmsg_show "$name"
  touch "$work/$name.serial" "$work/$name.debugcon"
  tr -d '\r' < "$work/$name.serial" | sed -e 's/\x1b/^[/g' -e 's/^\[[^]]*\] //' > "$work/$name.log"
  tr -d '\r' < "$work/$name.debugcon" | sed -e 's/\x1b/^[/g' > "$work/$name.dbg"
  bounded "$work/$name.log" 150 450 "kbs-snp-check: run $name console: "
  say "run $name debugcon $(wc -l < "$work/$name.dbg") lines; key lines, then the last $debug_lines"
  { grep -E 'VerifyBlob|[Hh]ash|ASSERT|DeadLoop|Fetching blob|QemuKernel|[Kk]ernel|[Ii]nitrd|[Gg]rub|StartImage|Boot[0-9A-F]{4}|ExitBootServices|[Uu]naccepted|SevSnp|SNP' "$work/$name.dbg" || true; } |
    head -n 80 | prefix "kbs-snp-check: run $name debugcon key: "
  tail -n "$debug_lines" "$work/$name.dbg" | prefix "kbs-snp-check: run $name debugcon: "
  reached[$name]=$(classify "$name")
  code[$name]=$status
  say "run $name exit $status reached ${reached[$name]}"
  jq -cn --arg n "$name" --arg k "${mkey[$name]}" --arg w "$work" \
    '{name: $n, mkey: (if $k == "" then null else $k end), log: "\($w)/\($n).log", dbg: "\($w)/\($n).dbg", serial: "\($w)/\($n).serial", qemu: "\($w)/\($n).qemu"}' \
    >> "$work/runs.jsonl"
}

# base is the release OVMF and kernel with the diagnostic initrd. kata-kernel is Kata's kernel as a control.
boot base
boot kata-kernel kernel=kata cmd=e
# The release image on a scratch disk: genesis runs, and the runner fetches the record. The disk is deleted below.
truncate -s 128M "$work/scratch.img"
boot release-blank image=release disk="$work/scratch.img"
# Only when base stops before the report, one layer changes per run to find where it stops.
if [ "${reached[base]}" != report ]; then
  boot dbg-early kernel=earlycon cmd=e
  boot kata-fw fw=kata kernel=earlycon cmd=e
  boot kata-qemu qemu=kata kernel=earlycon cmd=e
fi

# The items use P, the first run with a predicted measurement that reached the report. P boots again
# as P-2, and as P-b with triton.diag=b added, which changes only the measurement.
p=''
for r in base dbg-early kata-fw kata-kernel kata-qemu; do
  if [ "${reached[$r]:-}" = report ] && [ -n "${mkey[$r]:-}" ]; then
    p=$r
    break
  fi
done
if [ -n "$p" ]; then
  say "items use run $p (${spec[$p]:-defaults})"
  read -ra pspec <<< "${spec[$p]}"
  boot "$p-2" "${pspec[@]}"
  pb=$(printf '%s' "${spec[$p]}" | sed -e 's/cmd=e/cmd=f/')
  case " $pb " in *" cmd=f "*) ;; *) pb="$pb cmd=b" ;; esac
  read -ra pspec <<< "$pb"
  boot "$p-b" "${pspec[@]}"
else
  say "items: no run with a predicted measurement reached the report"
fi

# triton-kbs-check decides every item from the run files: one JSON line per item, informational
# lines and a verdict. The verdict passes only when the tool exits 0 and every item passes.
jq -n --slurpfile runs "$work/runs.jsonl" --arg p "$p" --arg m "$matrix/measurements.json" --arg r "$release" \
  --arg w "$work" --arg h "$kbs_host" '{
    p: (if $p == "" then null else $p end), runs: $runs, matrix_measurements: $m, host: $h,
    release: {run: "release-blank", image: $r, genesis: "\($w)/genesis.json", leaf: "\($w)/leaf.der",
      evidence: "\($w)/evidence.json", nonce: "\($w)/nonce", scratch: "\($w)/scratch.img"}
  }' > "$work/verdict-input.json"
status=0
"$verifier" verdict --input "$work/verdict-input.json" > "$work/verdict.jsonl" || status=$?
rm -f "$work/scratch.img"
jq -r 'if .item then "RESULT \(.item) \(.result) \(.detail)" elif .info then .info else empty end' "$work/verdict.jsonl" | prefix 'kbs-snp-check: '

# One line per run: the last layer reached (none, ovmf, kernel, init, report) and the QEMU exit code.
for r in "${runs[@]}"; do
  say "MATRIX $r ${reached[$r]} ${code[$r]}"
done
if [ "$status" = 0 ] && jq -se '[.[] | select(has("verdict"))] == [{"verdict": "PASS"}]' "$work/verdict.jsonl" > /dev/null; then
  say "VERDICT PASS"
  exit 0
fi
say "VERDICT FAIL"
exit 1
