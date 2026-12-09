# triton

`triton` is the Triton customer CLI. It is one binary with no daemon. `triton machine` handles Triton machines. `triton secret` stores secrets for them in the confidential KBS.

`triton shreds` handles shred delivery. It is an optional feature, and the default build and the released binary leave it out. Build it with `cargo build --release -p triton --features shreds`, which also needs `bpf-linker` (see [Building](#building)).

`triton shreds receive` registers this host with Triton's shred delivery network (Aegis) and keeps the registration alive. It watches shreds arrive with an XDP health check, and proves the receive path with a verify round. It runs in the foreground until SIGINT or SIGTERM, so a shell, systemd, or Nomad supervises it.

## Shreds commands

```bash
sudo triton shreds receive --subscriber-id my-node --server https://aegis.example
triton shreds status
```

`receive` does this in order:

1. It resolves the IP to register (the default route's address, or `--ip`) and the interface that owns it (or `--iface`).
2. It attaches the XDP health check to that interface for the shreds UDP port (`--port`, default 8002).
3. It registers with Aegis, then heartbeats every `--interval` (default 15s). A failed heartbeat re-registers with backoff.
4. It serves `/metrics` and `/status` on `--metrics-addr` (default `:9101`).
5. It runs a verify round at start and every `--verify-interval` (default 5m).

On SIGINT or SIGTERM it deregisters from Aegis and exits 0. A failed first registration, XDP attach, or listener bind exits non-zero, so the supervisor restarts it.

`status` reads `/status` from a running `receive` (`--addr`, default `127.0.0.1:9101`) and prints a summary. It needs no privileges.

Every `receive` flag also reads an environment variable. `triton shreds receive --help` lists them: `SHREDS_SUBSCRIBER_ID`, `SHREDS_SERVER`, `SHREDS_IP`, `SHREDS_IFACE`, `SHREDS_PORT`, `SHREDS_INTERVAL`, `SHREDS_VERIFY_INTERVAL`, `METRICS_ADDR`, and `METRICS_ENABLED`.

## Machines

`triton machine` creates and manages Triton machines. A Triton machine runs an OCI image as an AMD SEV-SNP guest. The Triton Machines scheduler runs it.

```bash
triton machine create --image ghcr.io/acme/app:v1 --vcpus 2 --memory-mb 2048
triton machine list
triton machine get <id>
triton machine stop <id>
triton machine start <id>
triton machine delete <id>
```

Every command takes `--json`. `delete` asks for confirmation unless you pass `--yes`.

The API base URL comes from `--api`, `TRITON_API`, or `api` in the config file. The default is `https://api.ontriton.io`. The token comes from `TRITON_TOKEN` or `token` in `~/.config/triton/config.toml`. The CLI sends it in the `x-token` header and never prints it. The config file must have mode 0600.

```toml
api = "https://api.ontriton.io"
token = "..."
```

Pass the owner account ID with `--owner` or `TRITON_OWNER`. The CLI sends it in the `x-triton-machine-owner` header only when no token is set. With a token it sends `x-token` alone. The CLI also uses it for the init-data owner claim. The owner must be a label value: `[a-z0-9]([-a-z0-9]*[a-z0-9])?`, at most 63 characters. With a token, the API sets the owner from the token, so `--owner` does not change the owner at `https://api.ontriton.io`.

### Push

`triton machine image push` uploads a local image to your repository in the machine registry and prints it by digest. Pass that reference to `create --image`.

```bash
triton machine --owner <account> image push ghcr.io/acme/app:v1
triton machine --owner <account> image push oci:./app-layout --name app --tag v1
```

The source is a Docker image name or `docker:<ref>`, which `docker save` exports (Docker 25 or newer). `oci:<path>` reads an OCI image layout directory or tar. An existing path also counts as `oci:`. An image index resolves to its linux/amd64 manifest.

The target is `<registry>/<owner>/<name>:<tag>`. `--registry` (or `TRITON_REGISTRY`) sets the registry. The default is `registry.ontriton.io`, the scheduler's default `--owner-registry`. `--name` defaults to the last path part of the source name, and `--tag` to the source tag or `latest`. `--plain-http` uses HTTP. Use it only for a local development registry.

Push needs `--owner`, because the registry scopes each account to `<owner>/`. It uses the registry credentials in `~/.docker/config.json` first. Otherwise it sends the owner and the API token as Basic auth.

Push checks the image three times. It hashes every local blob and the manifest before upload, and stops at the first mismatch. It compares the manifest digest that the registry answers. It then reads the manifest back by digest and hashes it. Any mismatch exits non-zero.

`create` rejects an image in that registry outside your own `<owner>/` before it runs genpolicy.

### Create

`create` writes the machine's Kata agent policy on your own host. Triton never writes it. It does this in order:

1. It gets the Pod template from `GET /v1/pod-template`.
2. It resolves the image tag to a sha256 manifest digest with the registry v2 API. It uses anonymous access or the credentials in `~/.docker/config.json`, including credential helpers. A reference with `@sha256:` is used as it is.
3. It picks a random 16-hex machine ID from the OS secure random source.
4. It fills the template placeholders as the scheduler does. The owner label gets the stand-in `unknown`, because genpolicy 4.2.0 leaves labels out of the policy.
5. It writes the base init-data: the machine ID, the owner claim and the KBS settings. See [KBS](#kbs).
6. It runs genpolicy from Kata 4.2.0 with the k3s settings drop-in and the base init-data. genpolicy pulls the image and pins its layers in the policy, adds `policy.rego` to the init-data, and writes the init-data annotation.
7. It saves the local machine files, then sends `POST /v1/machines` with the ID, the spec and the init-data.
8. It checks that the scheduler answers the same ID and init-data sha256, and the owner that the init-data names.

The first `create` downloads `kata-tools-static-4.2.0-amd64.tar.zst` from the Kata Containers GitHub release. It checks a pinned sha256 and caches genpolicy, `rules.rego` and `genpolicy-settings.json` under `~/.cache/triton/kata/4.2.0`. `--kata-tools` (or `TRITON_KATA_TOOLS`) points at an extracted `opt/kata` instead. genpolicy runs on Linux amd64 only. On other platforms, run `triton` in a linux/amd64 Docker container.

`crates/triton/src/machine/k3s.json` is the genpolicy settings drop-in for the scheduler's k3s cluster. It sets OCI version 1.3.0 and the pause image `docker.io/rancher/mirrored-pause:3.10.2`.

### KBS

The guest attests to the confidential KBS at `https://kbs.ontriton.io` and fetches secrets from it. The scheduler accepts only that KBS URL in the init-data. `create` puts these keys in the init-data `[data]` table:

| Key | Content |
|---|---|
| `triton.machine` | the machine ID. It makes HOST_DATA unique to one machine, so an attestation token names one machine. |
| `triton.owner` | the `--owner` account ID. The KBS releases only `kbs:///<owner>/...` resources to the machine. |
| `aa.toml` | `[token_configs.kbs]` with `url` and `cert`, for the attestation agent |
| `cdh.toml` | `[kbc]` with `name = "cc_kbc"`, `url` and `kbs_cert`, for the Confidential Data Hub |

Before `create` writes these keys, it runs every `triton kbs verify` check against the KBS and takes the same flags: `--kbs-url`, `--release`, `--revocations` or `--no-revocations`, `--genesis` and `--min-tcb`. The default KBS is `https://kbs.ontriton.io`. The URL must be `https://`. The `cert` and `kbs_cert` values are the genesis CA certificate that the KBS sends with its leaf. Its key must equal the verified genesis `ca_pub`. `--no-kbs` leaves out both TOML files. With a KBS, `create` needs `--owner`.

By default `cdh.toml` also gets `[image] authenticated_registry_credentials_uri = "kbs:///<owner>/registry/auth"` and a `registry_config` entry for `registry.ontriton.io`, so the guest pulls your private images with credentials from the KBS. Before `create` calls the scheduler, it gets a 30-day pull-only token from `POST /v1/registry/token` and a KBS write ticket from `POST /v1/kbs/ticket`. It then stores `{"auths":{"registry.ontriton.io":{"auth":"<base64 owner:token>"}}}` at `<owner>/registry/auth` through the KBS writer API. Each `create` refreshes the token. `--no-registry-auth` leaves out the `[image]` table and writes nothing; the guest then pulls only public images.

The init-data is not secret. The host sees it in the Pod annotation, so it must hold no credentials.

### Local machine files

`create` keeps three files per machine in `~/.local/share/triton/machines/<id>/` (`$XDG_DATA_HOME/triton/machines/<id>/`):

| File | Content |
|---|---|
| `init-data.b64` | the init-data annotation exactly as sent: base64 of the gzipped TOML |
| `host-data.hex` | sha256 of the gunzipped TOML, in hex. Kata puts this digest in SNP HOST_DATA. |
| `pod.yaml` | genpolicy's output Pod, with the owner the scheduler answered |

The files have no trailing newline. `triton machine verify` and `triton machine policy` compare against them.

### Policy

```bash
triton machine policy <id> --release kbs-v0.1.0 --revocations revocations.json
```

`policy` shows the init-data that the scheduler runs the machine with, and the policy inside it. It then runs the same steps as `create` for the machine's spec and ID, and compares the two documents key by key. A changed key shows a line diff. Pass the same KBS flags and `--no-registry-auth` as at create. `policy` verifies the KBS again to get its genesis CA. The command exits non-zero when a key differs, when the two HOST_DATA values differ, or when the stored `host-data.hex` differs from the running init-data.

The scheduler can lie about what it runs. `policy` shows what the scheduler reports. `verify` proves what the guest runs.

### Verify

```bash
triton machine verify <id> --token https://<machine-ip>/aa/token --broker-key kbs-token.crt
```

The guest attests to the Trustee KBS when it fetches a secret. The KBS then signs an EAR attestation token (ES256, valid for 5 minutes) and gives it to the guest's attestation agent. `verify` checks that token. Only the guest holds the token, so your workload must pass it on. The agent serves it inside the guest at `http://127.0.0.1:8006/aa/token?token_type=kbs`. Relay only the `token` field. The same answer holds `tee_keypair`, the private key that decrypts the machine's KBS secrets. `verify` warns when the input contains it.

`--token` takes a file, `-` for stdin, or an http(s) URL. The signature protects the token, so the path it takes needs no trust. `--broker-key` is the trust root. It takes a PEM certificate or public key, or a JWKS, from a file or an `https://` URL. Point it at your own Trustee to trust only your broker. `verify` never uses a key from the token header.

| Check | Passes when |
|---|---|
| signature | `alg` is ES256 and a broker key verifies the signature. A JWKS key must match the token `kid`. |
| fresh | `exp` has not passed and `iat` is at most `--max-age` (default 10m) old, with 60 seconds of clock skew |
| broker verdict | `ear.status` of submodule `cpu0` is `affirming` |
| measurement | `snp.measurement` equals the Kata 4.2.0 value for the machine's vCPU count plus one |
| host data | `init_data`, the SNP HOST_DATA, equals the sha256 of the local init-data |
| machine | `init_data_claims["triton.machine"]` is the machine ID. The broker adds these claims only after it checks the init-data against HOST_DATA. |
| debug off, no migration agent | `snp.policy_debug_allowed` and `snp.policy_migrate_ma` are false |
| minimum tcb | `snp.reported_tcb_{bootloader,tee,snp,microcode}` meet `--min-tcb` (default `bl=3,tee=2,snp=6,ucode=98`) |
| chip id | `snp.chip_id` is one of `--chip-id`. Skipped without the flag. |

The broker verifies the AMD certificate chain from the ARK to the VCEK. `verify` trusts the broker for that step and checks the claims itself. A failed signature fails every check. The command prints the chip ID, TCB, measurement, init-data digest, owner and image, and exits non-zero on any failure.

`--init-data` names the init-data file when another computer created the machine. `--vcpus` skips the scheduler lookup. `crates/triton/src/machine/snp-measurements-kata-4.2.0.json` holds the launch measurements that the scheduler also uses.

## Secrets

```bash
triton secret put db-password --from-file ./db-password.txt --no-revocations
printf '%s' "$API_KEY" | triton secret put api-key --no-revocations
triton secret ls --no-revocations
triton secret rm api-key --no-revocations
```

`triton secret` stores values in the confidential KBS for your machines. A machine reads a secret at `kbs:///<owner>/secret/<name>`. Inside the guest, the Confidential Data Hub serves it at `http://127.0.0.1:8006/cdh/resource/<owner>/secret/<name>`. The KBS releases it only to an attested machine whose init-data names your account.

Each command runs every `triton kbs verify` check first and takes the same flags. It then gets a five-minute write ticket from `POST /v1/kbs/ticket` and calls the KBS writer API at `/triton/v1/resource/<owner>/...`. The TLS connection accepts only a leaf certificate that the same run verified against the release policy, so the value is decrypted only inside a KBS VM that passed every check. The writer API never returns a value: `ls` shows names only.

- Names match `[a-z0-9][a-z0-9._-]{0,62}`.
- A value is 1 byte to 64 KiB. `put` reads it from `--from-file` or stdin and replaces an existing value.
- Every command takes `--json`.

The CLI keeps the secret names, never the values, per KBS identity, account and KBS URL under `~/.local/share/triton/kbs/<genesis>/secrets/<account>/`. A new KBS release with a new genesis starts empty. `put` and `ls` then list the names that you stored under an earlier identity of the same KBS URL and account, so you know what to put again. `rm` removes the name from every identity, so a deleted secret is never listed. The registry credentials refresh at the next `machine create`.

## KBS verification

```bash
triton kbs fetch-release kbs-v0.1.0
triton kbs verify --release kbs-v0.1.0 --revocations revocations.json --genesis <hash>
```

The confidential KBS creates its identity once, at genesis. It publishes that identity as a genesis record at `/.well-known/triton-kbs/genesis`. `triton kbs verify` fetches the record over TLS and checks it. It then checks the live RA-TLS certificate of the same connection, and a fresh evidence report for a random nonce. All report checks come from `crates/triton-attest`.

### Release measurements

`--release` names the KBS release tags to accept. Repeat it or separate tags with commas. `triton kbs fetch-release <tag>` downloads the release's `measurements.json`, `SHA256SUMS` and `SHA256SUMS.sigstore.json` into `~/.cache/triton/kbs-releases/<tag>/` (`--measurements` changes the folder). `verify` fetches a missing release itself.

Every run checks the cosign bundle on `SHA256SUMS` offline, against the Sigstore trusted root in `crates/triton/src/kbs/sigstore/`. The signer must be `.github/workflows/kbs-release.yml` of this repository at `refs/tags/<tag>`, on a GitHub-hosted runner, for a tag push. The `measurements.json` hash must match its line in `SHA256SUMS`. Each MEASUREMENT keeps its CPU product: `EPYC-Milan`, `EPYC-Genoa` or `EPYC-Turin`.

Pass `--revocations revocations.json` to reject revoked releases. `--no-revocations` accepts every listed release. One of the two is required.

### Checks

| Check | Passes when |
|---|---|
| VCEK chain | The VCEK chains to the pinned AMD ARK and ASK. The record carries the VCEK from the host's SNP certificate table when the host has one. Otherwise the command fetches it from AMD KDS (`kdsintf.amd.com`) by the report's chip ID and TCB. |
| signature | The VCEK signs the raw report bytes, and every reserved report byte is zero. |
| report data | REPORT_DATA equals SHA-512 of `triton-kbs/v1 genesis` followed by the canonical genesis doc. |
| measurement | MEASUREMENT is in a verified `--release` and its release is not revoked. The doc names the same release. |
| product | The release publishes the MEASUREMENT for the VCEK's product. |
| policy | The guest policy forbids debug and migration agents and equals the release's policy. VMPL is 0 and HOST_DATA is zero. |
| minimum tcb | The reported TCB meets the product's floor in `triton_attest::tcb::FLOORS`, the KBS seal floor. `--min-tcb` raises components, such as `ucode=230` or `fmc=2`. It never lowers a floor. |
| live endpoint | The leaf names the URL host. The genesis CA key signs the leaf. The leaf passes the same report checks, and its binding doc names the genesis CA, token and registry keys. |
| evidence | A report from `/.well-known/triton-kbs/evidence` answers this run's random nonce, binds a leaf of this session and passes the same report checks. |
| pin | The genesis hash equals `--genesis`, `TRITON_KBS_GENESIS` or `kbs_genesis` in the config file. |

A genesis record whose hash equals the pin passes with the VCEK chain, signature and report data checks alone. The pin already names the identity, so the release that ran genesis can be revoked or left out of `--release` later. The measurement, product, policy and minimum tcb checks always apply to the live endpoint and to the evidence. With `--tofu` and no pin, the genesis record passes every check too.

The genesis hash is SHA-512 of `triton-kbs/v1 genesis` followed by the canonical genesis doc, as 128 hex characters. The command prints it. Check it once against a value that Triton publishes, then pin it. Every later run then rejects a KBS with another identity, even if that KBS runs an allowed build. With no pin the command fails and prints the hash. `--tofu` trusts the first hash it sees and appends `kbs_genesis = "<hash>"` to `~/.config/triton/config.toml` with mode 0600. It is dangerous: an attacker on the network can serve an honest public KBS image under a genesis that the attacker controls.

`--kbs-url` (or `--url`, or `TRITON_KBS_URL`) sets the KBS address. The default is `https://kbs.ontriton.io`, and the URL must be `https://`. `--json` prints the result as JSON.

## The XDP health check

The XDP program counts UDP packets to the shreds port. It passes every packet untouched, so the validator still receives all shreds. The only exception is the verify round:

1. `triton` arms the program with a random 16-byte nonce.
2. It asks Aegis to send that nonce to the registered IP and port.
3. The program drops that one packet, reports it to `triton`, and disarms itself.

The program attaches through a BPF link, so the kernel detaches it whenever `triton` exits, including on a crash. `triton` tries native (driver) XDP first and falls back to generic mode. `/status` reports the mode.

Requirements:

- Linux 5.9 or newer.
- Root, or `CAP_BPF` and `CAP_NET_ADMIN`.
- No other XDP program on the same interface.

## Metrics

| Metric | Type | Meaning |
|---|---|---|
| `triton_shreds_packets_received_total` | counter | UDP packets seen on the shreds port |
| `triton_shreds_last_packet_timestamp_seconds` | gauge | Unix time of the last packet, 0 before the first |
| `triton_shreds_healthy` | gauge | 1 if a packet arrived in the last 30s |
| `triton_shreds_verified` | gauge | 1 if the last verify round passed |
| `triton_shreds_verify_timestamp_seconds` | gauge | Unix time of the last passed verify round, 0 before the first |

A drop to unhealthy and every failed verify round also go to the systemd journal when it is available.

## systemd

```ini
[Unit]
Description=Triton shreds receive
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/triton shreds receive
Environment=SHREDS_SUBSCRIBER_ID=my-node
Environment=SHREDS_SERVER=https://aegis.example
Restart=always

[Install]
WantedBy=multi-user.target
```

## Crates

| Crate | Purpose |
|---|---|
| `crates/triton` | The binary, including the `triton machine` commands in `src/machine/` and `triton kbs` in `src/kbs/` |
| `crates/triton-attest` | SNP report, VCEK chain, allowlist, RA-TLS and genesis record checks, shared with the KBS |
| `crates/triton-shreds` | The receive loop, the Aegis client, the heartbeat, and the aya loader |
| `crates/triton-shreds-ebpf` | The XDP program, written with aya-ebpf |
| `crates/triton-shreds-common` | `no_std` map types and the packet classifier that the XDP program and the host tests share |
| `crates/triton-machine-image` | Machine image code shared with the Triton Machines scheduler |

## Building

`rust-toolchain.toml` pins one nightly with `rust-src` for the whole workspace, and rustup installs it on the first cargo run. The default build leaves out the shreds crates.

```bash
cargo build --release -p triton
cargo test
```

The `shreds` feature builds the XDP program. It needs `bpf-linker`, which `scripts/install-ebpf-toolchain.sh` installs.

```bash
scripts/install-ebpf-toolchain.sh
cargo build --release -p triton --features shreds
cargo test -p triton-shreds -p triton-shreds-common
```

Set `AYA_BUILD_SKIP=1` for checks that never load the program. The resulting binary refuses to run `receive`.

The kernel test loads the real program on a veth pair in a network namespace. It needs root with `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_SYS_ADMIN`:

```bash
sudo -E cargo test -p triton-shreds --features kernel-tests --test kernel
```

An ignored test runs the real genpolicy over the scheduler's Pod template. It needs the pinned Kata tools tarball and network access to Docker Hub:

```bash
TRITON_KATA_TARBALL=/path/to/kata-tools-static-4.2.0-amd64.tar.zst \
  cargo test -p triton real_genpolicy -- --ignored
```

`crates/triton/src/machine/testdata/pod-template.json` is a copy of the scheduler's pod template. Update both together.

## Releasing

`.goreleaser.yaml` describes the CLI release build. The `GoReleaser config check` workflow checks it on each pull request that changes it. Only maintainers can push `v*` tags.

The `CLI release` workflow (`.github/workflows/release.yml`) publishes the CLI. A maintainer pushes a signed annotated `vMAJOR.MINOR.PATCH` tag on a commit in `main`. A tag with a suffix, such as `v0.4.0-rc.1`, gives a pre-release. GoReleaser builds `triton` for Linux on amd64 and arm64 and writes `triton-checksums.txt`. The workflow signs the checksum file with cosign keyless signing, attests the build provenance of every binary, and creates the GitHub release. A manual run and a pull request that changes the workflow or `.goreleaser.yaml` run the same build as a dry run and publish nothing.

To verify a CLI release:

```bash
sha256sum -c --ignore-missing triton-checksums.txt
cosign verify-blob triton-checksums.txt --bundle triton-checksums.txt.sigstore.json \
  --certificate-identity https://github.com/rpcpool/triton/.github/workflows/release.yml@refs/tags/<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify triton-linux-amd64 --repo rpcpool/triton --signer-workflow rpcpool/triton/.github/workflows/release.yml
```

The `KBS release` workflow (`.github/workflows/kbs-release.yml`) publishes the KBS image. A maintainer pushes a signed annotated `kbs-vMAJOR.MINOR.PATCH` tag on a commit in `main`. A tag with a suffix, such as `kbs-v0.1.0-rc1`, gives a pre-release. The workflow builds the image twice on clean runners, with no build cache, and stops if the two builds differ. Then it signs the checksum files with cosign keyless signing, attests the build provenance of every asset, and creates the GitHub release. A manual run of the workflow and a pull request that changes it run the same builds as a dry run. A dry run uploads the assets as a workflow artifact and signs and publishes nothing.

## Verifying a KBS release

Each `kbs-v*` release holds the files that a client needs to check a running KBS:

| Asset | Content |
|---|---|
| `OVMF.fd`, `bzImage`, `initrd.cpio` | The firmware, the kernel and the initrd of the KBS VM. |
| `cmdline`, `launch.json` | The kernel command line and the launch parameters: vCPU count, vCPU models, guest features, guest policy and `HOST_DATA`. |
| `measurements.json` | The expected launch `MEASUREMENT` for EPYC-Milan, EPYC-Genoa and EPYC-Turin, and the sha256 of each file in the initrd. |
| `kernel.config` | The kernel configuration. |
| `triton-kbs-init` | The init binary in the initrd. |
| `SHA256SUMS`, `triton-kbs-checksums.txt` | The checksums of the image files and of every packaged asset. |
| `*.sigstore.json` | The cosign signature bundles of the checksum files and the provenance attestation bundle. |
| `VERIFY.md` | The verification commands for this release. |

To verify a release:

1. Check the files with `sha256sum -c SHA256SUMS`.
2. Check the signature with `cosign verify-blob`. The certificate identity is `https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/<tag>`, and the issuer is `https://token.actions.githubusercontent.com`. Rekor, the public Sigstore transparency log, holds each signature.
3. Check the provenance with `gh attestation verify <file> --repo rpcpool/triton --signer-workflow rpcpool/triton/.github/workflows/kbs-release.yml`.
4. Rebuild the image at the tag with `nix build .#kbs-image` and compare `result/SHA256SUMS` with the release. The build is reproducible, so the files are the same.
5. Recompute the measurement with `sev-snp-measure` and compare it with `measurements.json` and with the `MEASUREMENT` in an attestation report from the KBS.

`VERIFY.md` in each release has the exact commands. `kbs/image/README.md` describes the launch parameters and the measurement.

## Security

`SECURITY.md` describes how to report a vulnerability.

## License

Everything except `kbs/` is MIT; see `LICENSE`. The KBS under `kbs/` is source available for verification only; see `kbs/LICENSE`.
