# Body of kbs-snp-check (snp-check.nix sets $release, $diag, $matrix and $kata). Boots SNP launches that
# each change one layer, prints every console and debug console log, one RESULT line per check item,
# a MATRIX summary and a VERDICT. Logs hold no key material. See kbs/image/README.md.
work=${KBS_CHECK_WORK:-/work}
run_timeout=${KBS_CHECK_RUN_TIMEOUT:-120}
debug_lines=${KBS_CHECK_DEBUGCON_LINES:-200}
mkdir -p "$work"

say() { printf 'kbs-snp-check: %s\n' "$*"; }
fail=0
result() {
  say "RESULT $1 $2 ${*:3}"
  if [ "$2" != PASS ]; then fail=1; fi
}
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

# classify NAME: the last layer the run reached, from its console and debug console log.
classify() {
  local log=$work/$1.log
  if grep -qF 'triton-kbs-diag: report parse ok' "$log"; then
    echo report
  elif grep -qE 'Run /sbin/tini as init process|^triton-kbs-(diag|init):' "$log"; then
    echo init
  elif grep -qE 'Linux version|Decompressing Linux|Booting the kernel|earlycon: |bootconsole \[' "$log"; then
    echo kernel
  elif [ -s "$work/$1.dbg" ] || [ -s "$work/$1.serial" ]; then
    echo ovmf
  else
    echo none
  fi
}

declare -A spec reached code mkey
runs=()
# boot NAME [key=value...]: one SNP launch of at most $run_timeout s. Keys and defaults:
# qemu=nix|kata, fw=ours|kata, kernel=ours|earlycon|kata, cmd=a|b|e|f (files in $matrix),
# cpu=EPYC-Turin, hashes=on|off, style=ours|kata (Kata-like vCPU, memory and RAM backend),
# image=matrix|release (release uses the release OVMF, kernel, initrd and command line), disk=FILE.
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
}

# field RUN PATTERN: the value after PATTERN on the first matching diagnostic line.
field() { grep -m1 -oE "$2[^ ]*" "$work/$1.log" | sed "s/^$2//" || true; }
fp() { grep -m1 -E "^triton-kbs-diag: key $2 " "$work/$1.log" | grep -oE 'fp=[0-9a-f]+|error .*' || true; }
expected() { if [ -n "$1" ]; then jq -r --arg k "$1" '.[$k] // empty' "$matrix/measurements.json"; fi; }

# base is the release OVMF and kernel with the diagnostic initrd. kata-kernel is Kata's kernel as a control.
boot base
boot kata-kernel kernel=kata cmd=e
truncate -s 64M "$work/blank.img"
boot release-blank image=release disk="$work/blank.img"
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

# Informational: every run that reached the report, against its prediction.
for r in "${runs[@]}"; do
  if [ "${reached[$r]}" = report ]; then
    say "measurement $r $(field "$r" 'report measurement=') expected $(expected "${mkey[$r]}")"
  fi
done

# Item 1: the launch MEASUREMENT equals the Nix prediction for the same parameters.
if [ -n "$p" ]; then
  m_1=$(field "$p" 'report measurement=')
  m_2=$(field "$p-2" 'report measurement=')
  m_b=$(field "$p-b" 'report measurement=')
  e_a=$(expected "${mkey[$p]}")
  e_b=$(expected "${mkey[$p-b]}")
  say "measurement item1 $p $m_1 $p-2 $m_2 expected $e_a; $p-b $m_b expected $e_b"
  if [ -n "$m_1" ] && [ "$m_1" = "$e_a" ] && [ "$m_2" = "$e_a" ] && [ -n "$e_b" ] && [ "$m_b" = "$e_b" ] && [ "$e_a" != "$e_b" ]; then
    result item1-measurement PASS "$p: two boots and $p-b match the prediction"
  else
    result item1-measurement FAIL "$p: see the measurement lines"
  fi
else
  result item1-measurement FAIL "no run reached the report"
fi
# The release image boots only if OVMF accepts its hashes. Without a fw_cfg certificate table the
# init powers off before genesis, unless the host's certificate table holds the VCEK.
rlog=$work/release-blank.log
if grep -qxF 'triton-kbs-init: network eth0 10.0.2.15/24 via 10.0.2.2' "$rlog" &&
  { grep -qxF 'triton-kbs-init: fatal: VCEK: the host certificate table is empty and fw_cfg opt/one.triton/snp-certs is missing; powering off' "$rlog" &&
    cmp -s "$work/blank.img" <(head -c 64M /dev/zero) ||
    grep -qE '^triton-kbs-init: VCEK from the host certificate table: ' "$rlog"; }; then
  result item1-release-boot PASS "the release image booted under SNP, configured its network and checked for a VCEK"
else
  result item1-release-boot FAIL "the release image did not reach the VCEK check"
fi

# Item 2: /dev/sev-guest returns a report with the launch policy and no host data.
if [ -n "$p" ]; then
  policy=$(field "$p" 'policy=')
  vmpl=$(field "$p" 'vmpl=')
  host_data=$(field "$p" 'report host_data=')
  if grep -qF 'triton-kbs-diag: report parse ok' "$work/$p.log" &&
    grep -qF 'report_data_matches=true' "$work/$p.log" &&
    [ "$policy" = 0x30000 ] && [ "$vmpl" = 0 ] && [ "$host_data" = "$(printf '0%.0s' {1..64})" ]; then
    result item2-report PASS "$p: policy $policy vmpl $vmpl host_data zero"
  else
    result item2-report FAIL "$p: policy '$policy' vmpl '$vmpl' host_data '$host_data'"
  fi
  say "vcek $(grep -m1 -oE '^triton-kbs-diag: vcek .*' "$work/$p.log" | sed 's/^triton-kbs-diag: vcek //') (informational)"
else
  result item2-report FAIL "no run reached the report"
fi

# Item 3: the sealing key is the same across boots of one image and differs for another image.
if [ -n "$p" ]; then
  s_1=$(fp "$p" seal)
  s_1b=$(fp "$p" seal-again)
  s_2=$(fp "$p-2" seal)
  s_b=$(fp "$p-b" seal)
  for id in seal seal-again default-root vlek vmrk chip-only policy-only measurement-only tcb-zero tcb-above mit-vector vmpl1; do
    say "key $id $p $(fp "$p" "$id") $p-2 $(fp "$p-2" "$id") $p-b $(fp "$p-b" "$id")"
  done
  if [[ $s_1 == fp=* ]] && [ "$s_1" = "$s_1b" ] && [ "$s_1" = "$s_2" ] && [[ $s_b == fp=* ]] && [ "$s_b" != "$s_1" ]; then
    result item3-derived-key PASS "$p: same across two boots, different for $p-b"
  else
    result item3-derived-key FAIL "$p '$s_1' again '$s_1b' $p-2 '$s_2' $p-b '$s_b'"
  fi
else
  result item3-derived-key FAIL "no run reached the report"
fi

# One line per run: the last layer reached (none, ovmf, kernel, init, report) and the QEMU exit code.
for r in "${runs[@]}"; do
  say "MATRIX $r ${reached[$r]} ${code[$r]}"
done
if [ "$fail" = 0 ]; then say "VERDICT PASS"; else say "VERDICT FAIL"; fi
exit "$fail"
