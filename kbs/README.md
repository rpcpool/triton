# Confidential KBS

The confidential KBS is the key broker for Triton Machines. It runs [Trustee](https://github.com/confidential-containers/trustee) inside its own AMD SEV-SNP VM at `kbs.ontriton.io`. It holds customer secrets and image keys, and releases them only to attested machines. Triton operators run the VM, but they cannot read what it holds.

The root `README.md` shows how to verify a release and a live KBS. This file is for contributors.

## Contents

- [Trust model](#trust-model)
- [Not built yet](#not-built-yet)
- [Known limitations](#known-limitations)
- [How it works](#how-it-works)
- [Layout](#layout)
- [Build and test](#build-and-test)
- [Releases](#releases)

## Trust model

- **Measured.** The launch `MEASUREMENT` covers the firmware, the kernel, the initrd and the command line. The VM has no shell, no SSH, no console input and no admin API.
- **Reproducible.** Every release builds twice from source on clean runners, and any difference stops it. Anyone can rebuild a release and get the same bytes.
- **Signed.** cosign signs every release and image, and GitHub attests their build provenance. Rekor logs each signature.
- **Attested TLS.** The TLS certificate carries an SNP report that binds its key to the measured image.
- **Pinned identity.** The KBS creates its identity once, at genesis, and publishes an attested genesis record. Clients pin its hash, so another KBS fails even when it runs an allowed build.
- **Sealed keys.** The VM seals its master key (TMK) to the chip, the exact build and the TCB.
- **Trusted parties.** AMD (the PSP, the certificate chain and KDS), Trustee, Kata and guest-components for customer VMs, and Sigstore.

## Not built yet

- **Handoff.** Moving TMK from a running instance to a new release, after a public delay.
- **Solana and on-chain state.** The on-chain release registry, delay clock and revocation list.
- **Replication.** More than one KBS instance.
- **The triton plugin.** The Trustee plugin that checks Triton machines. Without it, the KBS releases no secrets.
- **Customer-held share.** A key share that only the customer holds.

## Known limitations

- **Single instance.** One VM holds the keys. Losing its host or disk loses them.
- **New identity per release.** Without the handoff, each release runs its own genesis, and clients pin a new hash.
- **Rollback.** The host can restore an older copy of the data disk. Replication across instances closes this.
- **VCEK through fw_cfg.** The host supplies the VCEK chain. The guest verifies it, so a bad chain only stops the boot.
- **Trustee offline store covers one chip.** Trustee verifies guests on its own chip and TCB without extra evidence. Guests on other chips send their certificate chain.
- **One seal floor.** The KBS uses one TCB minimum for sealing on every CPU product. The CLI checks a minimum per product.

## How it works

- **Boot.** tini is PID 1, and `triton-kbs-init` is its only child. The init mounts the filesystems, configures the network, unseals TMK and starts Trustee. Any fatal error powers the VM off.
- **Network.** One user-mode NIC with `restrict=on`. The host forwards port 443 to the guest, and the guest opens no outbound connections.
- **VCEK.** The init takes the VCEK from the host's SNP certificate table or from fw_cfg. It checks it against the pinned AMD roots and its own report.
- **Data disk.** dm-integrity and authenticated dm-crypt, keyed from TMK. Two header slots hold the sealed TMK. A changed block reads as an I/O error.
- **Genesis.** A blank disk runs genesis. The init creates TMK, derives the CA, token and registry keys, and serves the genesis record at `/.well-known/triton-kbs/genesis`.
- **TLS.** The init terminates TLS on port 443 with the RA-TLS leaf. It serves `/.well-known/triton-kbs/evidence` and forwards only the KBS protocol paths to Trustee on loopback.
- **Trustee.** Vanilla Trustee v0.23.0 (`kbs` and `grpc-as`), configured from files in the initrd. The admin API is off.
- **Launcher.** `triton-kbs-launch` runs on the host in the VM image. It checks the image files, fetches the VCEK chain from AMD KDS and starts QEMU with the measured parameters.

## Layout

| Path | Content |
|---|---|
| `crates/triton-attest` | SNP report, certificate chain, policy, RA-TLS and genesis record checks. The CLI and the KBS share it. |
| `kbs/triton-kbs-init` | The in-VM init. |
| `kbs/triton-kbs-launch` | The host launcher in the VM image. |
| `kbs/triton-kbs-check` | The verifier of the SNP hardware check. |
| `kbs/trustee` | The Trustee pin, its configs and the resource policy. |
| `kbs/image` | The VM image: firmware, kernel, initrd and launch parameters. See `kbs/image/README.md`. |
| `kbs/workspace.toml`, `kbs/Cargo.lock` | The KBS-only Cargo workspace. `kbs/sync-lock.sh` keeps the lock in step with the root lock. |
| `flake.nix`, `kbs/toolchain.nix` | The Nix build and the pinned Rust toolchain. |
| `.goreleaser.kbs.yaml`, `kbs/release-*.sh` | Release packaging and the release notes. |

## Build and test

```bash
nix build .#kbs          # the KBS binaries (static musl)
nix build .#kbs-tests    # the KBS workspace tests, in their own derivation
nix build .#kbs-image    # the image files
nix build .#kbs-vm       # the VM image
nix flake check
```

The KBS build uses only `kbs/`, the shared crates and `flake.lock`. A CLI-only change leaves the measurement unchanged. Run `kbs/sync-lock.sh` after the root `Cargo.lock` changes. CI fails on a stale `kbs/Cargo.lock`.

The `KBS` workflow runs the tests, builds the image twice, compares the builds and boots the image under QEMU TCG. It pushes no image.

## Releases

- A maintainer pushes a signed annotated `kbs-vX.Y.Z` tag on the tip of `main`. A suffix such as `-rc1` gives a pre-release.
- The `KBS release` workflow builds everything twice from source with no cache and stops on any difference.
- It signs the checksum files, attests every asset, and pushes, signs and attests the VM image and the SNP check image by digest.
- Each release has a `VERIFY.md` with the exact verification commands.
