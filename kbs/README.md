# Confidential KBS

This directory holds the Triton Machines confidential key broker (KBS). The KBS runs Trustee (KBS, AS and RVPS) inside its own AMD SEV-SNP VM. Its public endpoint is `kbs.ontriton.io`. Triton operators run the VM, but they cannot read customer secrets, image keys or the plaintext of encrypted images.

Nothing here is deployed. This directory holds the build plumbing, the plan and `triton-kbs-init`, the in-VM core. The attestation checks live in the shared crate `crates/triton-attest`.

## Trust model

- **What the KBS protects.** Customer secrets, image KEKs and the Triton Master Key (TMK) stay inside attested KBS VMs. The VM has no shell, no sshd and no console input. Trustee's admin API listens on loopback only, and the proxy never forwards it.
- **How a client trusts it.** The KBS serves an RA-TLS certificate. The certificate carries an SNP report whose REPORT_DATA commits to a binding doc, and the binding doc names the TLS key. The triton CLI checks the report against pinned AMD roots, a TCB minimum, the release's guest policy and a signed allowlist of MEASUREMENTs before it sends anything.
- **How a client knows it is the same KBS.** A new VM on a blank data disk runs genesis by itself. Nothing stops the host from giving a KBS a blank disk, so genesis alone proves nothing about identity. The KBS publishes an attested genesis record instead, and clients pin its hash. A KBS with another genesis fails the pin, even when it runs an allowed build. See [Genesis record](#genesis-record).
- **How keys survive.** The VM seals TMK to the chip, the exact build and the TCB with `SNP_GET_DERIVED_KEY`. A new build gets TMK only through an attested handoff from a running instance. The handoff happens only after the release has been public for a fixed delay.
- **What Triton can still do.** Deny service, destroy data, roll back storage on a single instance, see metadata, and publish a malicious build. A malicious build is public and delayed before it can receive keys.
- **What remains trusted.** AMD (the PSP, the ARK/ASK/VCEK chain and KDS), Kata and guest-components for customer VMs, and Sigstore for logging and trusted time.

This README and the files below describe the design.

## Layout

| Path | Content |
|---|---|
| `crates/triton-attest` | SNP report parsing, the VCEK chain to pinned AMD ARK and ASK (Milan, Genoa, Turin), TCB minimums, guest policy, the MEASUREMENT allowlist and revocations, the RA-TLS binding doc and the genesis record. The CLI and the KBS both use it. |
| `kbs/triton-kbs-init` | The KBS VM core. tini runs it as the only child of PID 1. It mounts the VM filesystems, unseals TMK from a data disk header slot with `SNP_GET_DERIVED_KEY` (VCEK root, POLICY, MEASUREMENT and TCB_VERSION), opens the encrypted data area, derives the CA, token, registry and storage keys from TMK, serves the RA-TLS leaf, `/.well-known/triton-kbs/evidence` and `/.well-known/triton-kbs/genesis`, forwards the KBS protocol paths to Trustee, and supervises Trustee. On a blank data disk it runs genesis. Tests use deterministic doubles for the PSP, the report source and the disk. |
| `kbs/triton-kbs-writer` | `triton-kbs-writer`, the in-VM writer. It stores customer resources through Trustee's loopback admin API when a scheduler ticket allows it. See [Writer](#writer). |
| `kbs/triton-kbs-launch` | `triton-kbs-launch`, the static host-side launcher that the [VM image](#vm-image) runs. It fetches and verifies the VCEK chain and supervises QEMU. See [Launcher](#launcher). |
| `kbs/triton-kbs-check` | `triton-kbs-check`, the verdict of the SNP hardware check. It is never released. See `kbs/image/README.md`. |
| `kbs/trustee` | The Trustee pin, its configs, the token signer placeholder and the resource policy. `default.nix` builds the static `kbs` and `grpc-as` binaries. |
| `kbs/workspace.toml` | The KBS-only Cargo workspace. The flake installs it as the root `Cargo.toml`. |
| `kbs/Cargo.lock` | The root `Cargo.lock`, pruned to the KBS workspace. |
| `kbs/sync-lock.sh` | Writes `kbs/Cargo.lock`. CI runs it with `--check`. |
| `flake.nix` | The Nix build. The `kbs` output builds and tests the KBS workspace as static musl binaries. The default dev shell has the same toolchain and GoReleaser. |
| `kbs/toolchain.nix` | The nightly from `rust-toolchain.toml` with the musl std, from the official dist tarballs pinned by sha256. |
| `.goreleaser.kbs.yaml`, `kbs/release-artifacts.sh` | The KBS release config. GoReleaser packages and checksums the Nix-built binaries and image. It builds nothing itself. |

## Init

PID 1 is a static [tini](https://github.com/krallin/tini) (MIT). It reaps orphans and forwards SIGTERM and SIGINT to `triton-kbs-init`, its only child. The kernel starts it with `rdinit=/sbin/tini -- -g /sbin/triton-kbs-init`. The kernel passes the words after the first `--` to init as arguments and stops at a second `--`, so the command line has only one.

`triton-kbs-init` never exits. It mounts `/proc`, `/sys`, devtmpfs on `/dev` and a tmpfs on `/run`, waits for the data disk, configures the network and reads the data disk header slots before it opens `/dev/sev-guest`. It disables core dumps.

## Network

The VM has one `virtio-net-pci` NIC on QEMU user-mode networking. The launcher starts QEMU with `restrict=on`, so the guest cannot open connections to the host or the internet. Only the `hostfwd` rule reaches the guest: the host's port 443 forwards to the guest's port 443.

- **Address.** The init sets a static address with ioctls: `eth0` at 10.0.2.15/24 with a default route via 10.0.2.2. These are QEMU's user-mode defaults. They are constants in `config.rs`, so the measurement covers them. `launch.json` holds the same values under `net`, and a unit test keeps them equal. There is no DHCP client.
- **Fail closed.** The init waits up to 10 s for the interface. Without it the VM powers off with `network: interface eth0 is missing`.
- **Log.** A good configuration logs `network eth0 10.0.2.15/24 via 10.0.2.2`.

The guest needs no outbound traffic. The host fetches the VCEK chain and passes it in fw_cfg, as [VCEK](#vcek) describes.

## VCEK

The genesis record, the RA-TLS leaf and the evidence endpoint each carry the VCEK that signs the report. Before genesis or unsealing, the init finds that VCEK and checks it. Without a verified VCEK it powers off.

1. It takes a report with `SNP_GET_REPORT`. The init never asks the host for its SNP certificate table, so no host-supplied table reaches a parser outside `triton_attest::certtable`.
2. It reads `/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/snp-certs/raw` (`CONFIG_FW_CFG_SYSFS=y`). Without the file it powers off with `VCEK: fw_cfg opt/one.triton/snp-certs is missing`.
3. The fw_cfg file is a GHCB certificate table: 24-byte entries of GUID, little-endian u32 offset and u32 length, then a 24-byte zero entry, then the DER certificates. The GUIDs are the VCEK, ASK and ARK GUIDs from the GHCB specification. `triton_attest::certtable` parses it strictly: exactly one VCEK, ASK and ARK, each 1 to 4096 bytes, back to back after the terminator in entry order, with no trailing bytes.
4. The fw_cfg table is host input, so the init trusts none of it before these checks: the VCEK chains to the pinned ASK, the table's ASK and ARK equal the pinned ones, the VCEK's hwID and TCB equal the report's CHIP_ID and REPORTED_TCB, and the VCEK signs the report. Any failure powers the VM off.
5. Every later report must match the same VCEK and verify with it. A report after a host TCB change does not, so the evidence endpoint answers 503 until the VM restarts with a new VCEK.

The init logs `VCEK from <source>: <product> chip <hwID> tcb <TCB>`.

## Launcher

`triton-kbs-launch` (`kbs/triton-kbs-launch`) runs on the host side, in the [VM image](#vm-image) next to QEMU. It is one static musl binary with no runtime dependencies.

- **Image files.** `run` first checks every file in the image folder's `SHA256SUMS`. `SHA256SUMS` must list `OVMF.fd`, `bzImage`, `initrd.cpio`, `cmdline` and `launch.json`. A missing or changed file stops the launcher before it reads `/dev/sev`. It logs `image <folder> matches SHA256SUMS <sha256 of SHA256SUMS>`.
- **Chip and TCB.** `SEV_GET_ID2` and `SNP_PLATFORM_STATUS` on a read-only `/dev/sev` descriptor give the chip ID and REPORTED_TCB. Both need no guest. The product comes from the CPUID family and model, or from `--product`: family 19h models 00h-0Fh are Milan, 10h-1Fh and A0h-AFh are Genoa, and family 1Ah models 00h-1Fh are Turin. Any other model fails. A masked chip ID fails.
- **Certificates.** It fetches the VCEK from AMD KDS at `/vcek/v1/<product>/<hwid>?blSPL=..&teeSPL=..&snpSPL=..&ucodeSPL=..`, with `&fmcSPL=..` on Turin, where `hwid` is the first 8 bytes of the chip ID. It fetches the ASK and ARK from `/vcek/v1/<product>/cert_chain`. The HTTPS client uses the CA bundle in `SSL_CERT_FILE`, refuses every redirect and non-HTTPS URL, reads at most 64 KiB, and retries connection errors, 429 and 5xx answers with exponential backoff. It honours `Retry-After`.
- **Verification.** Before it writes the cache, it checks the table: the VCEK chains to the pinned ASK of the product (`triton_attest::Roots`), the ASK and ARK equal the pinned ones, and the VCEK names the chip ID and the reported TCB. It checks a cached table the same way on every read and fetches again when the check fails. Cache files are written to a temporary file, synced and renamed, and the folder is synced. The cache layout is `<cache>/<product>/<hwid>/<tcb>/`. `triton_attest::CertTable` writes the GHCB table.
- **QEMU.** It builds the QEMU command from `launch.json` and the image folder: the measured launch, the data disk, the user-mode NIC with `restrict=on` and `hostfwd`, and `-fw_cfg name=opt/one.triton/snp-certs,file=<table>`. A path with a comma or a control character fails, because QEMU splits option values on commas. `--dry-run` prints the command. `--host-port` and `--bind` set the forwarded host port.
- **Supervision.** The SIGTERM and SIGINT handlers exist before QEMU starts. The launcher forwards both signals to QEMU, gives it 30 seconds and then kills it. It always reaps QEMU. The guest console passes through to stdout, and the launcher reads it. QEMU exits 0 after a guest panic under `-no-reboot`, so an exit 0 counts only when the console shows `reboot: Power down` and no panic, reboot or `triton-kbs-init: fatal:` line.
- **TCB change.** It reads REPORTED_TCB every `--tcb-interval` seconds. When the TCB changes, it fetches and verifies the VCEK for the new TCB while QEMU still runs, then stops QEMU and exits 75. The next start finds the new table in the cache. A failed fetch leaves QEMU running until the next check. A TCB read is tried four times before the launcher stops QEMU and exits 1.
- **Exit codes.** 0 is a clean guest power-off. 1 is a launcher error. 2 is a usage error. 70 is a guest failure after QEMU exit 0. 75 is a TCB change. 128+N means signal N stopped QEMU. Other values are QEMU's own exit code.
- **Certificates only.** `certs` prints the path of the verified table for this chip and TCB.
- **Test helper.** `blob --vcek --ask --ark -o` writes a certificate table from DER or PEM files. Its unit test checks the bytes against `crates/triton-attest/tests/data/test-cert-table.bin`, which the boot smoke uses.
- **Environment.** `TRITON_KBS_DISK` sets the default `--disk`. `TRITON_KBS_CACHE` sets the default `--cache`.

The guest still does its own trust checks on the table.

```bash
triton-kbs-launch run --image /opt/kbs-image --disk /data/kbs.img --cache /var/cache/triton-kbs
cargo test -p triton-kbs-launch
```

A port below 1024 needs `CAP_NET_BIND_SERVICE` or a lower `net.ipv4.ip_unprivileged_port_start` in the pod. On a fatal error, a panic, SIGTERM or SIGINT it logs the reason, syncs and powers the VM off. If the power-off fails it aborts, tini exits and the kernel panics.

## VM image

The flake output `kbs-vm` is an OCI image (a `dockerTools.buildLayeredImage` tarball) that runs the KBS VM. It holds:

- the static launcher (`kbs-launcher`), a binary with no store references,
- QEMU 10.2.4 (`qemu_test` from the pinned nixpkgs), the same QEMU as the SNP hardware check. `kbs/image/qemu.nix` keeps only `qemu-system-x86_64`, its data and libfdt, so no shell enters the closure,
- the CA bundle for the HTTPS requests to AMD KDS,
- the `kbs-image` folder of the same build: `OVMF.fd`, `bzImage`, `initrd.cpio`, `cmdline`, `kernel.config`, `launch.json`, `measurements.json` and `SHA256SUMS`.

The entrypoint is `triton-kbs-launch run --image <kbs-image> --qemu <qemu>`. No shell runs. Arguments after the image name go to the launcher, for example `--disk`, `--host-port` and `--bind`. The pod must give the container:

- `/dev/kvm` and `/dev/sev`. The launcher opens `/dev/sev` read-only. QEMU opens it read-write for the SNP launch commands.
- the data disk, as a raw file or block device, named by `--disk` or `TRITON_KBS_DISK`,
- a writable certificate cache, named by `--cache` or `TRITON_KBS_CACHE` (default `/var/cache/triton-kbs-launch`). A volume keeps the cache across restarts.
- HTTPS egress to `kdsintf.amd.com` when the cache has no table for the chip and TCB.

The guest console goes to the container's stdout. The launcher logs go to stderr.

The image holds no shell, Python or Perl. `kbs/image/check-vm-image.sh` checks this, and checks that the launcher has no store references.

`kbs-vm-test` is the same image with an INSECURE test launcher as entrypoint. `triton-kbs-launch-test` exists only with the `insecure-tcg` feature of `triton-kbs-launch`, which does not compile when `TRITON_KBS_RELEASE` is set. It boots the image files under QEMU TCG without SEV-SNP and passes a given certificate table to fw_cfg. The `VM image smoke` CI job uses it. The release image never holds it: `kbs/image/check-vm-image.sh` fails if any file in `kbs-vm` holds the `INSECURE TEST LAUNCHER`, `INSECURE TEST BUILD` or `SNP DIAGNOSTIC BUILD` marker, or if the release launcher has a test option. Both build legs record the NAR hash of both images, and the `reproducible` job compares them.

On `main`, the `VM image` job pushes `kbs-vm` to the image path in the repository variable `KBS_VM_IMAGE` with the tag `vm-<commit>` and prints the digest. For a `kbs-v*` tag, the `KBS release` workflow pushes the image of that release with the tag name, adds its digest to the release notes and publishes the digest as `kbs-vm-image.txt`. Both use the same workload identity login as the SNP hardware check image. The release push needs a workload identity condition that accepts `refs/tags/kbs-v*`.

## Data disk

The host attaches one raw block device. The host is untrusted, so the guest treats every byte on it as hostile. All dm parameters are compiled into the measured init. The init reads no on-disk metadata except the two header slots below, and only its own strict parser reads them.

| Range | Content |
|---|---|
| Bytes 0 to 511 | Header slot A. |
| Bytes 4096 to 4607 | Header slot B, in a different 4 KiB block from slot A. |
| The rest of the first 1 MiB | Unused. |
| From 1 MiB | dm-integrity in journal mode with 4 KiB blocks and 48-byte tags supplied by dm-crypt. On top, dm-crypt `capi:authenc(hmac(sha256),xts(aes))-random` with `integrity:48:aead` and `sector_size:4096`. ext4 is mounted at `/var/lib/triton-kbs`. |

- **Key.** The 96-byte disk key is HKDF-SHA256 of TMK with the label `disk xts-aes-256+hmac-sha256 v1`: 64 bytes for XTS-AES-256 and 32 bytes for HMAC-SHA256. It does not depend on the CA epoch. The init hands it to dm-crypt as a `logon` key in the user keyring, so it never appears in a table, in argv or in another process. It invalidates the key after the table load and zeroizes its own copy.
- **Tamper detection.** dm-crypt authenticates each 4 KiB block with its sector number and a random IV. A block that the host changed, moved or wrote reads as an I/O error, never as plaintext.
- **Journal.** dm-integrity writes data and tag through its journal, so a crash or power loss leaves each block either old or new. Without it a torn write leaves a block whose tag does not match, which reads as an I/O error, and ext4 cannot recover from that. Bitmap mode cannot recompute AEAD tags. The journal doubles the write volume, which is small for the KBS.
- **Slot format.** Magic `TKBSDISK`, version 2, a zero reserved field, a nonzero u64 generation, the blob length, the sealed TMK blob from `seal.rs` and zero padding, in one 512-byte sector. The seal header, which is the AES-GCM AAD, holds the same generation, so the host cannot change a slot's generation without breaking the seal.
- **Boot.** The init parses both slots before it opens `/dev/sev-guest`. Two slots that read back as all zeros are a blank header, and boot runs genesis after it opens `/dev/sev-guest`. A slot that cannot be read counts as unusable, so the other slot is still tried, and it also blocks genesis. Otherwise boot unseals the slot with the highest generation that opens, matches its sealed generation and meets the [seal TCB floor](#seal-tcb-floor). A firmware error from `SNP_GET_DERIVED_KEY` powers off at once and never makes boot try the other slot. A seal under a TCB above COMMITTED_TCB is skipped before the firmware is asked. It logs every non-blank slot that it skips as `data disk slot X ignored: <reason>`. If no slot qualifies, it logs each one as `unusable` and powers off with `no data disk header slot holds a usable sealed TMK; a handoff or recovery is required`. Boot writes a slot only to reseal.
- **Reseal.** When the committed TCB moved, the init seals TMK at generation + 1 into the other slot, writes it with `pwrite` and waits for `fsync`. On a block device, `fsync` writes the page cache and flushes the device write cache. The active slot is never written in place, so a torn write leaves the old slot in use.
- **Rollback.** The host can serve an older copy of the disk or of single data blocks. Peer-checked state counters, planned with handoff, will detect this.
- **Genesis.** Boot runs genesis only on a blank header. An unreadable, malformed or unopenable slot powers off, even when the other slot is blank. Genesis reads a new 256-bit TMK from the kernel RNG with `getrandom(GRND_NONBLOCK)`, and fails closed if the RNG is not seeded. It seals TMK, wipes the data area through dm-crypt so every tag is valid, creates ext4, writes `genesis-pending`, zeroes slot B and writes slot A at generation 1 last. A failure before the slot A write leaves a blank header, so the next boot runs genesis again. The same boot then writes the genesis record and removes `genesis-pending`. A boot that finds `genesis-pending` on a sealed disk writes the record again.
- **Tools.** Static `dmsetup` (lvm2 2.03.39, `make device-mapper`) and `mke2fs` (e2fsprogs 1.47.4, no fuse and no libarchive) from the pinned nixpkgs. They are in the initrd and in `measurements.json`.

### Test boot

The `insecure-test-boot` feature replaces `/dev/sev-guest` with a fixed fake PSP. It uses the same header rules and genesis as the release boot, and writes the genesis record with reports signed by the test AMD chain from `triton-attest`. Every test boot also reseals into the other slot. It then serves the TLS listener with test-signed reports, starts Trustee and probes it. The probes check the RCAR `auth` and `attest` answers, a resource read without a token, the evidence endpoint, the genesis record and the live leaf as the CLI checks them, every admin path (404 at the proxy, 401 from Trustee on loopback without the admin token), the writer with test tickets (see [Writer](#writer)), and that the stored resource policy matches the image. Each good test boot then changes the stored policy, and the next boot checks that the init restored it. Only the `kbs-test` and `kbs-test-initrd` flake outputs enable it. The boot smoke job uses them to format, reopen and tamper with a disk. In the same job the release initrd boots a blank disk under TCG: it configures the network, powers off at the missing `/dev/sev-guest` before genesis starts, and the disk stays all zeros. Without a NIC it powers off at the network step. The test boots run on the launcher's user-mode network. The runner fetches the genesis record and the leaf through the forwarded port, checks the leaf names and the genesis hash, and the guest checks that `restrict=on` blocks its own outbound connection. One test boot gets the test chain as a fw_cfg certificate table and verifies it as the release boot does. A truncated table powers off before genesis. Every test boot prints `INSECURE TEST BUILD`. The image job fails if the measured init contains that string, and the feature does not compile when `TRITON_KBS_RELEASE` is set.

## Genesis record

Genesis creates the KBS identity. The genesis record publishes it with an SNP report, so anyone can check which build created it and pin it.

The genesis doc is canonical JSON (RFC 8785: sorted keys, no whitespace, no escapes):

| Field | Content |
|---|---|
| `v` | The format version, 1. |
| `genesis_id` | 16 bytes of HKDF-SHA256 over TMK with the label `genesis id v1`, as 32 hex characters. |
| `release` | The release tag that ran genesis. |
| `ca_epoch` | 0. |
| `ca_pub`, `token_pub`, `reg_pub` | The CA, attestation-token and registry keys derived from TMK for epoch 0, as unpadded base64url DER SubjectPublicKeyInfo. |

The doc holds no time, because the VM has no trusted clock. It holds no MEASUREMENT or TCB: the report carries both, signed by the chip. The doc is a function of TMK and the release, so a rewrite after an interrupted boot gives the same doc.

- **Report.** REPORT_DATA is SHA-512 of `triton-kbs/v1 genesis` followed by the canonical doc. This value is the genesis hash, and clients pin it. The init gets the report from `SNP_GET_REPORT`, takes the VCEK from [VCEK](#vcek), and checks the VCEK chain, the signature and REPORT_DATA before it stores anything.
- **Record.** `{"doc": "<canonical doc>", "report": "<base64url raw report>", "v": 1, "vcek": "<base64url DER VCEK>"}`, at most 16 KiB. `vcek` is optional in the format. The init always fills it with the verified VCEK from [VCEK](#vcek). A verifier fetches the VCEK from AMD KDS when a record has none. It is `genesis.json` on the encrypted data area. Every boot loads it and checks that it names the keys of the unsealed TMK, and powers off if it does not. The init then logs `genesis <hash>`.
- **Endpoint.** The init serves the stored bytes at `GET /.well-known/triton-kbs/genesis` on its own TLS listener. The proxy never forwards the path to Trustee.
- **Client.** `triton kbs verify` parses the record strictly, verifies the report against the pinned AMD roots, a MEASUREMENT allowlist, the guest policy and a TCB minimum, and requires the doc release to be the allowlisted release. It checks that the live TLS leaf names the host of `--url` in its subjectAltName. It then checks that the genesis CA key signs the live TLS leaf and that the leaf's binding doc names the genesis keys. Last it compares the genesis hash with the pin. Trust on first use needs `--tofu`. See the root `README.md`.

## Seal TCB floor

`MIN_SEAL_TCB` in `config.rs` holds one floor per product. The product is the one whose pinned ASK signs the chip's VCEK. Genesis refuses a COMMITTED_TCB below the floor, and boot refuses a seal below it.

| Product | FMC | Bootloader | TEE | SNP | Microcode |
|---|---|---|---|---|---|
| Milan | - | 4 | 0 | 31 (0x1F) | 222 (0xDE) |
| Genoa | - | 10 | 0 | 30 (0x1E) | 88 (0x58) |
| Turin | 1 | 2 | 2 | 6 | 98 (0x62) |

- **Milan.** SEV firmware 1.58.03 ([AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3059.html), [release notes](https://www.amd.com/en/developer/sev.html)), microcode from [AMD-SB-3027](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3027.html).
- **Genoa.** SEV firmware 1.58.04 ([AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3059.html), [release notes](https://www.amd.com/en/developer/sev.html)), microcode from [AMD-SB-3027](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3027.html).
- **Turin.** The TCB of the current Turin hosts.

## RA-TLS binding doc

Each boot makes a TLS key and an HPKE key and binds them to the KBS identity in a binding doc. The doc is canonical JSON like the genesis doc.

| Field | Content |
|---|---|
| `v` | The format version, 1. |
| `tls_spki_sha256` | SHA-256 of the leaf's DER SubjectPublicKeyInfo, as hex. |
| `hpke_pub` | The per-boot HPKE key. |
| `ca_pub`, `token_pub`, `reg_pub` | The keys derived from TMK for `ca_epoch`. |
| `release` | This build's release tag. |
| `host_data` | 0. |
| `state_version` | The sealed state version. |
| `ca_epoch` | The sealed CA epoch. |

- **Leaf.** REPORT_DATA is SHA-512 of `triton-kbs/v1` followed by the canonical doc. The leaf carries the report, the VCEK and the doc in its CMW extension.
- **Evidence.** `GET /.well-known/triton-kbs/evidence?nonce=<64 hex>` returns a fresh report whose REPORT_DATA is SHA-512 of `triton-kbs/v1 evidence`, the nonce and the leaf's REPORT_DATA.
- **Monotonic fields.** `state_version` and `ca_epoch` only rise, so a client can refuse values lower than ones it saw.

## Trustee

The image runs vanilla Trustee: `kbs` and the gRPC attestation service `grpc-as` with its built-in reference value provider (RVPS). There are no source patches. `kbs/trustee/default.nix` builds both.

- **Pin.** Tag v0.23.0, commit `564a3ba51eaedd4734e88e1883a905dd780ee45b`, fetched by commit and sha256. The KBS workflow checks that the tag still names the commit. Cargo dependencies come from Trustee's own `Cargo.lock`, vendored by `fetchCargoVendor` under one hash.
- **Build.** `pkgsStatic` (musl) with static OpenSSL. `kbs` uses `--no-default-features --features coco-as-grpc`, so it links no verifier. `grpc-as` uses `--no-default-features --features grpc-bin,snp-verifier`, so SNP is its only verifier. Trustee's built-in AS feature links every x86 verifier, and some of them need Intel DCAP and TPM libraries, so the image runs the AS as its own process.
- **Processes.** `TRITON_KBS_CHILD` starts `grpc-as` on `127.0.0.1:50004`, `kbs` on `127.0.0.1:8080` and `triton-kbs-writer` on `127.0.0.1:8081`. The supervisor restarts each one on its own, and a sixth failure in a row of any of them powers the VM off.
- **Config.** `kbs.toml`, `as.json` and `no-token-signer.pem` are in the initrd under `/etc/trustee`, so the measurement covers them. Nothing comes from the host. `kbs` serves plain HTTP on loopback. `[admin]` is `AuthenticatedAuthorization` with one `bearer_jwt` identity provider, the per-boot admin key, and one `regex_acl` rule. See [Writer](#writer). The proxy never forwards an admin path. Trustee trusts one attestation token signer, `no-token-signer.pem`, whose private key was destroyed when it was made. It is a temporary placeholder: no token verifies, so every resource request fails before the policy runs, until the triton plugin brings a token key derived from TMK.
- **Storage.** The KBS resource policy and resources are under `/var/lib/triton-kbs/trustee` on the encrypted data disk (LocalFs). RCAR sessions, the AS policies and reference values stay in memory, so each AS start loads Trustee's built-in policies.
- **Policy.** The resource policy denies every request until the triton plugin exists. Its `platform_ok` rule holds the platform rules for later allow rules: an affirming SNP EAR, no debug, no migration agent, and a reported TCB at or above `min_tcb`. Trustee's claims name no product and no policy may read `fmc`, so `min_tcb` is the lowest value of each component of the [seal TCB floor](#seal-tcb-floor). A unit test keeps them in sync. Trustee keeps a stored policy and never replaces it, so before each start the init writes the image's `resource-policy.rego` over the stored copy.
- **VCEKs.** The VM has no outbound network, so the AS cannot reach AMD KDS. `as.json` sets the SNP verifier's `vcek_sources` to one `OfflineStore` at `/run/triton-kbs/kds-store`. Before Trustee starts, the init writes its own verified VCEK there as `vcek/<hwid>/<tcb>_vcek.der` and `vcek/<hwid>/vcek.der`, the names Trustee v0.23.0 looks up. Trustee then verifies guests on the same chip and TCB. A guest on another chip must send its certificate chain in its evidence, which Trustee checks against its own AMD roots. A shared store for other chips is a follow-up.
- **Start.** The init starts Trustee only after it has unsealed TMK, opened the data disk, written the policy and the VCEK, and bound port 443. It configures the network at boot.

### One TLS listener

The init terminates TLS on port 443 and forwards the KBS protocol paths to Trustee on loopback. A client must send a full request head within 5 seconds, and an idle keep-alive connection closes after the same time. The proxy reads the whole request body, at most 256 KiB within 5 seconds, before the request takes one of the 64 Trustee slots. A slow client therefore holds only its own connection. Every client reaches the guest from the host's user-mode NAT address, so the listener has no per-address cap. Trustee never holds the RA-TLS key. A Trustee bug in actix, OpenSSL, regorus or a plugin therefore cannot leak the key that the binding doc names, and Trustee's own TLS stack stays off. The init alone serves the evidence path, and it keeps the connection limits and timeouts from `tls.rs`. The alternative was to give Trustee the leaf. That needs the key in a file, a second listener or SNI routing for the evidence path, and a second TLS configuration to audit.

The proxy forwards only `POST /kbs/v0/auth`, `POST /kbs/v0/attest` and `GET /kbs/v0/resource/<repo>/<type>/<tag>` to Trustee. It forwards `GET /triton/v1/resource/<owner>` and `PUT` or `DELETE /triton/v1/resource/<owner>/<type>/<tag>` to the writer, with a 64 KiB body cap. A query string, any other path and any other method get 404 from the init. Trustee's admin paths always get 404. The paths `/.well-known/triton-kbs/handoff/*` and `/.well-known/triton-kbs/chain` are reserved for the handoff routes and the release chain: the proxy answers 404 for them and forwards them to neither Trustee nor the writer. It forwards the `Accept`, `Authorization`, `Content-Type` and `Cookie` request headers and returns `Content-Type`, `Set-Cookie` and `WWW-Authenticate`. Bodies are capped at 256 KiB in and 1 MiB out, 64 requests may be in flight, and Trustee has 2 s to accept and 30 s to answer. Otherwise the client gets 413, 502, 503 or 504.

### Writer

`triton-kbs-writer` stores customer resources. It is a static musl binary in the initrd. It never sees TMK, and it has no call that reads a resource value.

- **Admin key.** At each boot the init makes a random ES256 key pair before it starts Trustee. It writes the public PEM to `/run/triton-kbs/admin/admin.pub` (0444) and the PKCS#8 private key to `/run/triton-kbs/admin/writer.key` (0600). Both are on tmpfs and never persist.
- **Trustee admin config.** `kbs.toml` trusts that public key for issuer `triton-kbs-writer`, audience `triton-kbs-admin`. Its `regex_acl` gives the role `resource-writer` only `^/kbs/v0/resource(/[^/]+/[^/]+/[^/]+)?$`: resource writes, deletes and the name list. It does not cover `resource-policy`, `attestation-policy` or `reference-value`. Trustee serves `GET` of a single resource only with an attestation token, so the admin token cannot read a value.
- **Admin tokens.** The writer signs a new admin JWT for each Trustee call. It has `role`, `iss`, `aud`, `iat` and an `exp` 60 seconds later.
- **API.** The proxy forwards these requests from the public listener:

  | Request | Answer |
  |---|---|
  | `PUT /triton/v1/resource/<owner>/<type>/<tag>` with the raw value | 204 |
  | `DELETE /triton/v1/resource/<owner>/<type>/<tag>` | 204, or 404 when it does not exist |
  | `GET /triton/v1/resource/<owner>` | 200 `{"resources":[{"type":"..","tag":".."}]}`, names only |

  Every request needs `Authorization: Bearer <ticket>`. `type` is `registry` or `secret`. `tag` matches `[a-z0-9][a-z0-9._-]{0,62}`. `owner` is a lowercase account UUID. A value is 1 byte to 64 KiB. A bad or expired ticket gets 401, a ticket for another owner gets 403, an unknown path gets 404, and a larger value gets 413.
- **Tickets.** A ticket is a compact ES256 JWS from the scheduler's `POST /v1/kbs/ticket`. The header is `{"alg":"ES256","kid":"<key>-v<N>","typ":"JWT"}` with no other field, and the signature is the raw 64-byte R and S. The `kid` must be in `kbs/trustee/ticket-keys.json`, which the writer compiles in. The claims must have `iss` `https://api.ontriton.io`, `aud` `kbs.ontriton.io`, a `sub` equal to `account_id` and to the path owner, `kbs:write` in `scope`, and `exp - iat` of at most 300 seconds. The writer checks `exp` and `iat` against the VM clock with 30 seconds of leeway. It logs `jti` and does not store it.
- **Ticket keys.** `kbs/trustee/ticket-keys.json` is `{"keys":[{"kid":"..","jwk":{"kty":"EC","crv":"P-256","x":"..","y":".."}}]}`. A JWK may also carry `alg` `ES256`, `use` `sig` and its own `kid`. A release adds the scheduler's ticket public keys here. An empty list makes every ticket fail with 401.
- **Audit.** Each request logs one line: `triton-kbs-writer: op=<put|delete|list> owner=.. type=.. tag=.. size=.. jti=.. status=<HTTP status>`. Refused requests log too, with `-` for names that the writer has not checked yet. The proxy logs the same line, with `-` names, for a writer request that it answers itself: 408, 413, 502, 503 or 504. No line holds a value or a ticket.
- **Tests.** The `insecure-test-keys` feature also trusts a fixed test key, and the writer then prints `INSECURE TEST BUILD`. The `insecure-test-boot` feature of the init turns it on, so only `kbs-test` and the test initrd hold it. The test boot writes, lists and deletes through the TLS proxy, checks 401, 403, 404 and 413, checks the admin ACL with the per-boot admin token, and checks on the next boot that the data survived the restart.

### SNP verifier

Trustee v0.23.0 checks the report signature over a re-encoding of the parsed struct, not over the raw report. Struct values that the encoder drops are unsigned: `fmc` before Turin, the mitigation vectors before report version 5, and the reserved TCB bytes. Trustee's SNP claims come from signed fields only. An upstream advisory is pending.

Rule: no shipped policy may read `fmc`, `launch_mit_vector`, `current_mit_vector` or reserved fields. A unit test checks `resource-policy.rego`, and the KBS workflow checks Trustee's default AS policies at the pinned commit. The triton CLI verifies the raw report itself.

## Build-time variables

These build-time variables go into the measured binary:

| Variable | Meaning |
|---|---|
| `TRITON_KBS_RELEASE` | The release tag in the binding doc. |
| `TRITON_KBS_DATA_DEVICE` | The data disk device. The image build sets `/dev/vda`. Unset makes every boot power off. |
| `TRITON_KBS_DATA_FSTYPE` | The filesystem on the encrypted data area. The default is `ext4`. |
| `TRITON_KBS_SERVER_NAMES` | The DNS names and IP addresses in the RA-TLS leaf's subjectAltName, separated by commas or whitespace. The flake sets `serverNames` to `kbs.ontriton.io`, the public host. The leaf names no IP address, so clients in the cluster also connect by name. A bad entry powers the VM off. |
| `TRITON_KBS_CHILD` | The supervised services, separated by `;`. Each is a whitespace-separated argv with an absolute path. Unset runs none. The flake sets `grpc-as` and `kbs`. Each service restarts with backoff from 1 s to 30 s; the sixth failure in a row powers the VM off. |

## Build inputs

The flake's `kbs` source holds `kbs/`, the shared crates in `kbs/workspace.toml` and `flake.lock`. It does not hold the root `Cargo.toml`, the root `Cargo.lock` or any CLI crate. A CLI-only commit therefore leaves every KBS store path, and later the launch measurement, unchanged.

The KBS lock is a pruned copy of the root lock, so the CLI and the KBS resolve shared crates to the same versions. When the root `Cargo.lock` changes, run:

```bash
kbs/sync-lock.sh
```

CI fails when `kbs/Cargo.lock` is stale. A root lock change that touches only CLI crates leaves `kbs/Cargo.lock` unchanged.

```bash
nix build .#kbs        # build and test the KBS workspace (static musl)
nix build .#kbs-src    # show the filtered source
nix flake check
```

## Releases

- KBS releases use signed `kbs-vX.Y.Z` tags. CLI releases use `vX.Y.Z` tags.
- `.goreleaser.kbs.yaml` packages a KBS release. Run it inside `nix develop`. Its before hook copies the `kbs` and `kbs-image` outputs to `target/kbs`, so the release holds the same bytes as the measured image. The release assets keep the image file names (`OVMF.fd`, `bzImage`, `initrd.cpio`, `cmdline`, `SHA256SUMS` and so on). `triton-kbs-checksums.txt` covers every asset. The KBS workflow packages each build as a `kbs-v0.0.0` tag release, without publishing, and checks that it holds the same bytes as the snapshot.
- The `KBS release` workflow publishes a release for each `kbs-v*` tag. It builds the image and the [VM image](#vm-image) twice on clean runners with no build cache and compares the NAR hash of every path in the closures. It signs `SHA256SUMS` and `triton-kbs-checksums.txt` with cosign keyless signing, attests the SLSA build provenance of every asset and adds `VERIFY.md`. The top-level README describes how to verify a release.
- `release.json`, `allowlist.json` and `revocations.json` do not exist yet. The release workflow will sign them with cosign keyless too. A release receives keys only after its Rekor entry is DELAY days old.

## Build plan

1. **Shared crate and plumbing.** `triton-attest`, this directory, the flake skeleton, path-filtered CI and the tag split.
2. **Image.** The flake builds OVMF (AmdSev, pinned edk2), a pinned LTS kernel and an initrd with a static `triton-kbs-init` and static Trustee `kbs` and `grpc-as`. CI computes the launch measurement with pinned `sev-snp-measure` and with Rust code, and the two must agree. A second runner rebuilds, and the artifacts must be byte-identical.
3. **RA-TLS.** The leaf certificate with the CMW extension, the KBS CA derived from TMK, and `/.well-known/triton-kbs/evidence`.
4. **Sealing and genesis.** `triton-kbs-init` derives the sealing key and unseals TMK from the data disk header slots. A blank disk runs genesis, and the attested genesis record lets clients pin the identity.
5. **Trustee.** Vanilla Trustee pinned in the flake, with loopback-only admin for the writer, the proxy allowlist and the config in the initrd.
6. **Handoff and revocations.** Attested peer handoff with DELAY enforced from a TSA token, and `min_release`.
7. **Release workflow.** `kbs-v*` tags, double build, cosign signing, and the OSS verification guide.
8. **CLI.** `triton kbs verify` checks the genesis record, the live endpoint and the pin. `triton kbs info` is still open.
