# KBS VM image

This directory builds the SEV-SNP guest that runs the confidential KBS. The guest uses measured direct boot. OVMF measures the hashes of the kernel, the initrd and the command line, so the launch `MEASUREMENT` covers all four parts.

PID 1 is a static tini 0.19.0 (`pkgsStatic.tini` from the pinned nixpkgs, flake output `kbs-tini`) at `/sbin/tini`. Its only child is `triton-kbs-init` from `kbs/triton-kbs-init` at `/sbin/triton-kbs-init`. The flake's `kbs` output builds the init as a static musl binary, and the initrd holds those exact bytes. The KBS release publishes the same file. CI checks that the released init and the `kbs-tini` store binary have the same sha256 as the files in the initrd. `measurements.json` records the init label in `init` and the sha256 of both files in `initrd_files`.

The initrd also holds static `dmsetup` (`kbs-dmsetup`) and `mke2fs` (`kbs-mke2fs`) from the pinned nixpkgs at `/sbin`. `initrd_files` records their sha256, and CI checks them against the store binaries.

The initrd holds vanilla Trustee v0.23.0 (`kbs-trustee`): `kbs` at `/sbin/kbs` and `grpc-as` at `/sbin/grpc-as`, with `kbs.toml`, `as.json` and the token signer placeholder `no-token-signer.pem` under `/etc/trustee`. `initrd_files` records the sha256 of each file, and `trustee` records the tag and commit. CI checks each file against the store path or the repository file. The init starts both after the data disk opens. `kbs/README.md` describes the config and the TLS proxy.

The `kbs` build sets `TRITON_KBS_DATA_DEVICE=/dev/vda` and `TRITON_KBS_DATA_FSTYPE=ext4`. Both are compile-time constants in the init, so the measurement covers them. The host attaches the data disk as the only virtio-blk device. `kbs/README.md` describes the disk layout and the encryption.

## Contents

| File | Content |
|---|---|
| `default.nix` | The Nix derivations. `flake.nix` imports them. |
| `launch.json` | The launch parameters: command line, vCPU count and types, guest features, policy, `HOST_DATA`, VMM type and the guest network (`net`). `triton-kbs-launch` builds the QEMU command from it. |
| `kernel-kata-4.2.0.config` | The kernel config base: Kata Containers 4.2.0's confidential guest config (`config-6.18.35-202` from the release tarball), byte for byte. |
| `kernel.config` | The kernel config fragment. The build applies it on top of the base, runs `olddefconfig` and fails if the last line for any symbol does not hold in the result. |
| `initramfs.list` | The initrd layout for `gen_init_cpio`. |
| `measure.py` | Runs `sev-snp-measure` for each vCPU type and writes `measurements.json`. |
| `snp-check.nix`, `snp-check.sh` | The SNP hardware check image. See [SNP hardware check](#snp-hardware-check). |
| `vm.nix`, `check-vm-image.sh` | The KBS VM image (`kbs-vm`) and its test variant, and the CI check of their contents. See "VM image" in `kbs/README.md`. |
| `../trustee/` | The Trustee derivation, `kbs.toml`, `as.json`, the token signer placeholder and the resource policy. |

## Pinned inputs

| Input | Source |
|---|---|
| nixpkgs | The rev in `flake.nix` and `flake.lock` (nixos-26.05). |
| OVMF | `OvmfPkg/AmdSev/AmdSevX64.dsc` from the nixpkgs edk2 (edk2-stable202602), RELEASE, GCC5. `grub.efi` is an empty file, so the firmware boots only the kernel that QEMU passes. |
| Kernel | `linux_6_18` from nixpkgs (6.18 LTS), `bzImage` with the EFI stub. The config starts from Kata 4.2.0's confidential guest config. `CONFIG_MODULES=n`, no debugfs, no input layer, no VT, lockdown forced to confidentiality. |
| Initrd | An uncompressed newc cpio from the kernel's `gen_init_cpio`, with mtime 1, uid and gid 0. |
| `sev-snp-measure` | 0.0.13, the PyPI wheel, pinned by sha256. |
| Trustee | Tag v0.23.0, commit `564a3ba51eaedd4734e88e1883a905dd780ee45b`, by sha256. Cargo dependencies from its `Cargo.lock` under one vendor hash. Built with `pkgsStatic` (musl) and static OpenSSL, no source patches. |

## Build

```bash
nix build .#kbs-image
ls result/
# OVMF.fd  SHA256SUMS  bzImage  cmdline  initrd.cpio  kernel.config  launch.json  measurements.json
```

Single parts: `.#kbs` (the init), `.#kbs-trustee`, `.#kbs-dmsetup`, `.#kbs-mke2fs`, `.#kbs-ovmf`, `.#kbs-kernel`, `.#kbs-initrd`, `.#kbs-measurements` and `.#sev-snp-measure`. `.#kbs-test-initrd` holds the INSECURE test init (`.#kbs-test`) for the boot smoke only. It is not released or measured. `.#kbs-diag`, `.#kbs-diag-initrd`, `.#kbs-diag-image`, `.#kbs-check`, `.#kbs-snp-check-runner` and `.#kbs-snp-check-oci` are the SNP hardware check. They are not released either. `.#kbs-vm` is the OCI image that runs the VM with the launcher, and `.#kbs-vm-test` is its TCG test variant.

The build is reproducible. The `KBS` workflow checks it in two stages:

1. The kernel and OVMF have their own jobs. The cache key is the derivation name, so it changes with any build input. On a cache miss, two clean runners build the part with no shared cache. The `verify` job compares the two binary-cache copies byte for byte and saves the part to the GitHub Actions cache only when they match.
2. Two image jobs import the verified kernel and OVMF and build the rest themselves: the KBS binaries with the init, the initrd, the measurement and the GoReleaser package. The `reproducible` job fails if any output NAR hash, any file, any release checksum or the measurement differs.

The cache holds only parts that two independent builds agreed on. A release build must not use it. It must build every part from scratch twice.

## measurements.json

`measurements.json` holds the sha256 of each artifact and initrd file, the launch parameters, the init label, the Trustee tag and commit, the `sev-snp-measure` version and one `MEASUREMENT` per vCPU type. `MEASUREMENT` depends on the vCPU count and on the family, model and stepping of the QEMU vCPU model. It does not depend on memory size, devices, `HOST_DATA`, the policy or the host firmware. The verifier checks the policy, `HOST_DATA` and the TCB separately.

## Recompute the measurement

Anyone can recompute the measurement without Nix from the published artifacts, with the same tool version. A `kbs-v*` release publishes the image files under the names in `SHA256SUMS`, so run these commands in the folder that holds the downloaded assets:

```bash
python3 -m pip install sev-snp-measure==0.0.13
sha256sum -c SHA256SUMS
for t in EPYC-Milan EPYC-Genoa EPYC-Turin; do
  sev-snp-measure --mode snp --vcpus 4 --vcpu-type "$t" --vmm-type QEMU --guest-features 0x1 \
    --ovmf OVMF.fd --kernel bzImage --initrd initrd.cpio --append "$(cat cmdline)" --output-format hex
done
```

Compare each value with `measurements.json` and with the `MEASUREMENT` field of a report from the running VM. To check the artifacts themselves, rebuild them from the same commit with `nix build .#kbs-image` and compare `SHA256SUMS`.

## Launch parameters

The measurement assumes exactly this QEMU launch. The host that launches the VM must use the same values. `triton-kbs-launch` (`kbs/triton-kbs-launch`) builds this command from `launch.json` and adds the VCEK chain; see `kbs/README.md`. QEMU must support SEV-SNP with `kernel-hashes` (upstream 9.1 or later). The CPU model must exist in that QEMU (`qemu-system-x86_64 -cpu help`).

```bash
qemu-system-x86_64 \
  -enable-kvm -nodefaults -nographic -no-reboot \
  -machine q35,confidential-guest-support=sev0,memory-backend=ram0 \
  -cpu EPYC-Turin \
  -smp 4,maxcpus=4 \
  -m 2048 \
  -object memory-backend-memfd,id=ram0,size=2048M,share=true,prealloc=false \
  -object sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,policy=0x30000,kernel-hashes=on \
  -bios OVMF.fd \
  -kernel bzImage \
  -initrd initrd.cpio \
  -append "$(cat cmdline)" \
  -drive file=data.img,if=none,format=raw,id=data0 \
  -device virtio-blk-pci,drive=data0,disable-legacy=on,iommu_platform=on \
  -netdev user,id=n0,restrict=on,net=10.0.2.0/24,host=10.0.2.2,hostfwd=tcp::443-10.0.2.15:443 \
  -device virtio-net-pci,netdev=n0,disable-legacy=on,iommu_platform=on,romfile= \
  -fw_cfg name=opt/one.triton/snp-certs,file=snp-certs.bin \
  -serial stdio
```

`data.img` is the data disk, a raw block device of at least 32 MiB. Do not format it. A blank disk runs genesis. `snp-certs.bin` is the GHCB certificate table with this chip's VCEK, ASK and ARK. The guest needs it when the host's SNP certificate table is empty. `restrict=on` blocks every guest connection to the host and the internet. The `hostfwd` rule still forwards the host's port 443 to the guest. `romfile=` keeps the NIC option ROM out of the guest firmware. `-no-reboot` turns the guest power-off and the `panic=-1` reboot into a QEMU exit.

| Parameter | Value | Part of `MEASUREMENT` |
|---|---|---|
| Firmware | `-bios OVMF.fd`, no pflash and no vars file | yes |
| Kernel, initrd, command line | `-kernel`, `-initrd`, `-append` with the exact files, `kernel-hashes=on` | yes |
| Command line | `console=ttyS0 panic=-1 lockdown=confidentiality rdinit=/sbin/tini -- -g /sbin/triton-kbs-init`, no trailing newline | yes |
| vCPUs | `-smp 4`; each vCPU adds one VMSA | yes |
| vCPU model | `-cpu EPYC-Milan`, `EPYC-Genoa` or `EPYC-Turin`, matching the key in `measurements.json`. A Turin host (EPYC 9375F) uses `EPYC-Turin`. `-cpu host` gives a different value. | yes |
| SEV features | `0x1` (SNPActive only). Do not enable `debug-swap`, `secure-tsc` or other VMSA features. | yes |
| VMM type | QEMU | yes |
| Guest policy | `0x30000`: SMT allowed, reserved bit 17 set, no debug, no migration agent | no, checked separately |
| `HOST_DATA` | not set (all zero) | no, checked separately |
| ID block, author key | none | no |
| Memory | 2048 MiB here; any size gives the same `MEASUREMENT`. The initrd and Trustee fit in the 512 MiB of the boot smoke, which logs the free memory after Trustee starts. | no |
| Devices | `virtio-net-pci` on user-mode networking and `virtio-blk-pci` for the data disk, both with `disable-legacy=on,iommu_platform=on` | no; the guest address 10.0.2.15/24 via 10.0.2.2 is in the measured init |
| fw_cfg | `opt/one.triton/snp-certs`, the VCEK chain | no; the guest verifies it against pinned AMD roots and its own report |
| Data disk | the only virtio-blk device, so the guest sees `/dev/vda`; raw, encrypted and authenticated by the guest | no; its device path, layout and dm parameters are in the measured init |

## Kernel config

The kernel config starts from Kata 4.2.0's confidential guest config, because that kernel boots under SEV-SNP on a Turin host with this image's OVMF, initrd and launch arguments. `kata.nix` checks that `kernel-kata-4.2.0.config` equals the file in the pinned Kata tarball, and `default.nix` checks its sha256. `kernel.config` adds the KBS options and turns off the parts that the guest does not use.

`CONFIG_X86_PAT` must stay on. An SEV guest decrypts its per-CPU KVM data in place through a write-protected PAT mapping (`early_memremap_encrypted_wp`). Without PAT that mapping fails and the kernel stops at a `BUG` right after `setup_per_cpu_areas`.

## SNP hardware check

The SNP hardware check tests the measurement and the sealing key on real SNP hardware. The release init prints no report fields and no key fingerprints. So the check uses a separate SNP DIAGNOSTIC build for those items, and boots the release image for genesis, the VCEK and the evidence endpoint:

- `.#kbs-diag` is `triton-kbs-init` with the `snp-diag` feature. It mounts `/proc`, `/sys` and `/dev`, reads an SNP report and twelve derived keys, and prints the public report fields and an HMAC-SHA256 fingerprint of each key over a fixed public label. It never prints a key, CHIP_ID or REPORT_ID. Then it powers off. It never opens the data disk.
- `.#kbs-diag-image` holds the release OVMF and kernel with the diagnostic initrd. Variant `a` uses the release command line. Variant `b` adds `triton.diag=b`, which the kernel ignores, so only its `MEASUREMENT` differs. `measurements-a.json` and `measurements-b.json` hold the predictions for `EPYC-Turin` and `EPYC-v4`.
- `.#kbs-diag-matrix` finds the layer where an SNP boot stops. It holds two firmwares: `ours` (release) and `kata`. It holds three kernels: `ours` (release), `earlycon` (`.#kbs-kernel-earlycon`, adds `kernel-earlycon.config`) and `kata`. It also holds the diagnostic initrd and the command lines `a`, `b`, `e` and `f`. `e` adds `earlycon=uart8250,io,0x3f8 earlyprintk=serial,ttyS0,115200 ignore_loglevel`, and `f` is `e` with `triton.diag=b`. `measurements.json` predicts EPYC-Turin for every `firmware/kernel/cmdline`.
- `.#kbs-kata` (`kata.nix`) extracts `AMDSEV.fd`, `vmlinuz-6.18.35-202` and the static `qemu-system-x86_64` from the Kata Containers 4.2.0 release tarball. Kata's `kata-qemu-snp` uses these parts.
- `.#kbs-check` builds `triton-kbs-check` (`kbs/triton-kbs-check`), which makes every pass/fail decision of the check. `classify` names the last layer a run reached. `verdict` reads a JSON list of the runs and their log files, and prints one JSON line per item, informational lines and a verdict. It reads every fact from the files itself. It verifies the genesis record, the live RA-TLS leaf and the evidence answer against the release `measurements.json`, with the pinned AMD roots, as `triton kbs verify` does. A missing run or file fails its items, and the verdict passes only when all seven items pass. The release `kbs` output never holds it.
- `.#kbs-snp-check-oci` is an OCI image with the VM image's QEMU (`qemu_test` 10.2.4 from the pinned nixpkgs), the release launcher, `triton-kbs-check`, the release image, the diagnostic image, the matrix and the Kata parts. Its entrypoint `snp-check.sh` boots each run under SEV-SNP for at most 120 s (`KBS_CHECK_RUN_TIMEOUT`), and the release run for at most 300 s (`KBS_CHECK_RELEASE_TIMEOUT`).

Every run with our firmware goes through the launcher, so it gets the fw_cfg certificate table for the real chip from AMD KDS. The table is cached in `KBS_CHECK_CERT_CACHE` (default `/work/kds-cache`). A diagnostic run gets an image folder with its own `launch.json` and `SHA256SUMS`, and a 1 MiB placeholder disk that the diagnostic init never opens. Runs with Kata's firmware boot QEMU directly with the debug console. Kata's QEMU runs through a wrapper that adds its data folder.

The check always runs `base` (release OVMF and kernel, diagnostic initrd), `kata-kernel` (Kata's kernel as a control) and `release-blank`. `release-blank` is the release image as built, on a 128 MiB scratch disk, through the launcher. While it runs, the check fetches the genesis record, the live leaf and an evidence answer for a fresh nonce through the forwarded port. Then it stops the VM. When `base` reaches the report, the check boots `base-2` and `base-b` and stops. Otherwise it first runs `dbg-early` (release OVMF, earlycon kernel), `kata-fw` and `kata-qemu` to find the layer where the boot stops. The worst case is eight runs. It prints the launcher or QEMU argv, the console, the debug console log and matching host `/dev/kmsg` lines for each run. Then `triton-kbs-check verdict` decides the items, and the check prints one `RESULT` line per item, one `MATRIX <run> <reached> <exit>` line per run and a `VERDICT`. The `VERDICT` is `PASS` only when `triton-kbs-check` exits 0 and prints a `PASS` verdict. The check then deletes the scratch disk. The operator runs it once on an SNP host.

| Item | Passes when |
|---|---|
| `item1-measurement` | Two boots of the first run that reached the report, and its `triton.diag=b` variant, give the predicted `MEASUREMENT`s. |
| `item1-release-boot` | The launcher logged that the release image folder matches its `SHA256SUMS`, and the release init booted under SNP and configured its network. |
| `item2-report` | The report has policy `0x30000`, VMPL 0 and zero `HOST_DATA`, and its `REPORT_DATA` matches. |
| `item3-derived-key` | The sealing key fingerprint is the same across two boots of one image and differs for the `b` image. |
| `item4-vcek-fw-cfg` | The launcher got a verified certificate table from AMD KDS or its cache, and the release init logged `VCEK from fw_cfg`. |
| `item5-genesis` | The blank scratch disk ran genesis, the disk has a header, and the served genesis record verifies against the image's `measurements.json` with the live leaf. Its hash equals the hash that the init logged. |
| `item6-evidence` | The evidence endpoint answered for the nonce, and the answer verifies for the same chip and `MEASUREMENT`. |

The pod needs `/dev/kvm`, `/dev/sev` (read-write for QEMU) and HTTPS egress to `kdsintf.amd.com` unless the cache volume already holds the table. The forwarded port (`KBS_CHECK_PORT`, default 18443) binds to 127.0.0.1 in the pod.

CI keeps the diagnostic out of the release. The release init must not contain the `SNP DIAGNOSTIC BUILD` marker, the diagnostic init must contain it, and no released file may hold it. No matrix firmware or kernel other than `ours` may equal a release file, and the release command line and kernel config hold no early-console option. The `SNP check matrix smoke` job boots each matrix kernel and firmware under TCG. The diagnostic image builds twice and must match byte for byte. On `main` only, the `SNP hardware check image` job pushes the image, tagged `snp-check-<commit>`, to the operator's registry after both legs agree. It authenticates through workload identity federation that accepts only this repository on `refs/heads/main`. The repository variables `KBS_DIAG_IMAGE`, `KBS_WIF_PROVIDER` and `KBS_WIF_SERVICE_ACCOUNT` hold the image path and the identity.

## Placeholders and gaps

- Trustee runs, but the triton plugin, the release signer keys and the on-chain delay do not exist yet. The resource policy releases nothing.
- A `Boot smoke (no SNP)` CI job boots the kernel in QEMU TCG without SEV. It is not a security check. With the release initrd it checks that the init configures the network, that a blank disk powers off at the missing `/dev/sev-guest` and stays unwritten, that a missing disk or NIC powers off, and that a disk with a header reaches the missing `/dev/sev-guest`. Trustee never starts in these cases. With the test initrd it runs genesis on a blank disk and reopens it with the same filesystem while the reseals alternate between slots. After each good boot it starts Trustee under the init and probes the TLS listener, as `kbs/README.md` describes. The runner also reads the genesis record and the leaf through the forwarded port, and one boot verifies the test VCEK chain from fw_cfg. It checks that a corrupted newest slot falls back to the older slot, and that two corrupted slots or flipped data bytes power off without reformatting.
- The Rust measurement tool for the cross-check does not exist yet. Only `sev-snp-measure` computes the value.
- The values are computed, not yet checked against a real launch on a Turin host. The SNP hardware check above does that check.
