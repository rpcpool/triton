# KBS VM image

This directory builds the SEV-SNP guest that runs the confidential KBS. The guest uses measured direct boot: OVMF measures the kernel, the initrd and the command line, so the launch `MEASUREMENT` covers all four.

## Contents

| File | Content |
|---|---|
| `default.nix` | The Nix derivations. `flake.nix` imports them. |
| `launch.json` | The launch parameters. The launcher builds the QEMU command from it. |
| `kernel-kata-4.2.0.config`, `kernel.config` | The kernel config: Kata 4.2.0's confidential guest config, plus the KBS fragment. |
| `initramfs.list` | The initrd layout. |
| `measure.py` | Runs `sev-snp-measure` and writes `measurements.json`. |
| `vm.nix`, `check-vm-image.sh` | The VM image and its CI content check. |
| `snp-check.nix`, `snp-check.sh` | The SNP hardware check image. |

## Pinned inputs

| Input | Source |
|---|---|
| nixpkgs | The rev in `flake.lock` (nixos-26.05). |
| OVMF | `OvmfPkg/AmdSev/AmdSevX64.dsc` from the nixpkgs edk2. It boots only the kernel that QEMU passes. |
| Kernel | `linux_6_18` (6.18 LTS) with no modules, no debugfs, no input layer and lockdown set to confidentiality. |
| Initrd | An uncompressed cpio with fixed timestamps and owners. It holds tini, `triton-kbs-init`, static `dmsetup` and `mke2fs`, and Trustee with its configs. |
| Trustee | v0.23.0, commit `564a3ba51eaedd4734e88e1883a905dd780ee45b`, static musl build, no patches. |
| `sev-snp-measure` | 0.0.13, the PyPI wheel, pinned by sha256. |

## Build

```bash
nix build .#kbs-image
ls result/
# OVMF.fd  SHA256SUMS  bzImage  cmdline  initrd.cpio  kernel.config  launch.json  measurements.json
```

`measurements.json` holds the expected `MEASUREMENT` for each vCPU type, the launch parameters and the sha256 of every file in the initrd.

The build is reproducible. CI builds every part on two clean runners and fails on any byte difference.

## Launch parameters

The host must launch the VM with these values. `triton-kbs-launch` sets them from `launch.json`.

| Parameter | Value | In `MEASUREMENT` |
|---|---|---|
| Firmware, kernel, initrd, command line | The release files, with `kernel-hashes=on` | yes |
| vCPUs | 4 | yes |
| vCPU model | `EPYC-Milan`, `EPYC-Genoa` or `EPYC-Turin`, matching the host | yes |
| SEV features | `0x1` (SNPActive only) | yes |
| Guest policy | `0x30000`: no debug, no migration agent | no, checked separately |
| `HOST_DATA` | all zero | no, checked separately |
| Memory | 2048 MiB; any size gives the same value | no |
| Devices | One user-mode `virtio-net-pci` with `restrict=on`, and one `virtio-blk-pci` data disk | no; the guest checks and encrypts what it uses |
| fw_cfg | `opt/one.triton/snp-certs`, the VCEK chain | no; the launcher and the guest verify it |

QEMU needs SEV-SNP support with `kernel-hashes` (9.1 or later). The VM image ships QEMU 10.2.4.

## Recompute the measurement

`VERIFY.md` in each release has the exact commands. In short, install the pinned `sev-snp-measure` wheel and run it on the release files for each vCPU type:

```bash
sev-snp-measure --mode snp --vcpus 4 --vcpu-type EPYC-Turin --vmm-type QEMU --guest-features 0x1 \
  --ovmf OVMF.fd --kernel bzImage --initrd initrd.cpio --append "$(cat cmdline)" --output-format hex
```

The value must equal `measurements.json` and the `MEASUREMENT` in a report from the running KBS.

## SNP hardware check

The SNP hardware check confirms the measurement, the sealing key, genesis and the evidence endpoint on a real SNP host. Each `kbs-v*` release publishes it as the `triton-kbs-snp-check` image. The release notes name the image, and `kbs-snp-check-image.txt` holds its digest.

Run it by digest with `/dev/kvm`, `/dev/sev` and HTTPS access to `kdsintf.amd.com`. It boots the release image on a scratch disk, and a diagnostic image that never opens a disk. `triton-kbs-check` decides every check from the run logs. The image prints one `RESULT` line per check and a final `VERDICT`.

| Check | Passes when |
|---|---|
| `item1-measurement` | Two boots give the predicted `MEASUREMENT`. |
| `item1-release-boot` | The release image boots under SNP and configures its network. |
| `item2-report` | The report has policy `0x30000`, VMPL 0 and zero `HOST_DATA`. |
| `item3-derived-key` | The sealing key is stable across boots of one image and differs for another image. |
| `item4-vcek-fw-cfg` | The launcher gets a verified VCEK chain, and the release init gets its VCEK through fw_cfg. |
| `item5-genesis` | A blank disk runs genesis, and the genesis record verifies against `measurements.json`. |
| `item6-evidence` | The evidence endpoint answers a fresh nonce for the same chip and `MEASUREMENT`. |

The diagnostic image carries an `SNP DIAGNOSTIC BUILD` marker. CI fails if any released file holds it.
