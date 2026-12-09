# triton

`triton` is the Triton customer CLI. It is one binary with no daemon. `triton kbs` verifies the confidential KBS, and `triton machine` handles Triton machines.

`triton shreds` handles shred delivery. It is an optional feature, and the default build and the released binary leave it out. Build it with `cargo build --release -p triton --features shreds`, which also needs `bpf-linker` (see [Building](#building)).

`triton shreds receive` registers this host with Triton's shred delivery network (Aegis) and keeps the registration alive. It watches shreds arrive with an XDP health check, and proves the receive path with a verify round. It runs in the foreground until SIGINT or SIGTERM, so a shell, systemd, or Nomad supervises it.

## Confidential KBS

The confidential KBS is the key broker for Triton Machines at `https://kbs.ontriton.io`. It holds customer secrets and image keys inside an AMD SEV-SNP VM, and releases them only to attested machines. Triton operators run the VM, but they cannot read what it holds. You can check every claim below yourself:

- **Measured image.** The SNP launch measurement covers the firmware, kernel, initrd and command line. The VM has no shell, SSH or admin API.
- **Reproducible builds.** Each release builds twice from source on clean runners and must match byte for byte. Anyone can rebuild it.
- **Signed releases.** cosign signs every release and image, and GitHub attests their build provenance. Rekor logs each signature.
- **Attested TLS.** The KBS TLS certificate carries an SNP report that binds its key to the measured image.
- **Genesis pinning.** The KBS creates its identity once and publishes an attested genesis record. You pin its hash, so another KBS fails the check.

[Not built yet](kbs/README.md#not-built-yet) and [Known limitations](kbs/README.md#known-limitations) list what the KBS does not do yet. `kbs/README.md` describes the design.

### Verify a release

Each `kbs-v*` release has a `VERIFY.md` with the exact commands for that release. The main steps:

1. Download the release and check the files.
   ```bash
   gh release download kbs-v0.1.0 -R rpcpool/triton -D kbs-v0.1.0 && cd kbs-v0.1.0
   sha256sum -c SHA256SUMS
   ```
2. Check the signature and the provenance.
   ```bash
   cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
     --certificate-identity https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/kbs-v0.1.0 \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --certificate-github-workflow-trigger push
   gh attestation verify bzImage --repo rpcpool/triton \
     --signer-workflow rpcpool/triton/.github/workflows/kbs-release.yml --source-ref refs/tags/kbs-v0.1.0
   ```
3. Rebuild from source and compare. This needs Nix on x86_64 Linux.
   ```bash
   nix build github:rpcpool/triton/kbs-v0.1.0#kbs-image
   diff result/SHA256SUMS SHA256SUMS
   ```
4. Recompute the launch measurement with the pinned `sev-snp-measure`, as `VERIFY.md` shows, and compare it with `measurements.json`.

### Verify a live KBS

1. Fetch the release you trust. The CLI checks the cosign signature on its `SHA256SUMS` and saves `measurements.json`.
   ```bash
   triton kbs fetch-release kbs-v0.1.0
   ```
2. Verify the KBS against that release and the pinned genesis hash.
   ```bash
   triton kbs verify --release kbs-v0.1.0 --no-revocations --genesis <hash>
   ```

`verify` checks the genesis record, the live TLS certificate and a fresh attestation report for a random nonce. Each report must chain to the pinned AMD roots, carry an allowed `MEASUREMENT` and guest policy for its CPU product, and meet the TCB floor for that product. The TLS certificate must name the URL host and be signed by the genesis CA. It exits non-zero on any failure.

- **Releases.** `--release` takes one or more tags, repeated or comma-separated, or `TRITON_KBS_RELEASES`. Every run checks the release's signed `SHA256SUMS` offline. `--measurements DIR` (or `TRITON_KBS_MEASUREMENTS`) sets where releases are saved, by default `~/.cache/triton/kbs-releases`. A missing release is fetched.
- **Revocations.** Pass `--revocations <file>` (or `TRITON_KBS_REVOCATIONS`), or `--no-revocations` to accept every listed release. One of the two is required.
- **TCB floor.** `crates/triton-attest/src/tcb.rs` holds one floor per CPU product. The KBS seals its keys to the same floors. `--min-tcb` raises components, such as `ucode=230` or `fmc=2`, and never lowers a floor.
- **Pin.** `--genesis`, `TRITON_KBS_GENESIS` or `kbs_genesis` in `~/.config/triton/config.toml`. Compare the hash once with the value that Triton publishes, then pin it. With no pin, `verify` fails and prints the hash. `--tofu` trusts the first hash it sees and saves it to the config file.
- **Endpoint.** `--kbs-url` (or `--url`, or `TRITON_KBS_URL`). The default is `https://kbs.ontriton.io`, and the URL must be `https://`.
- **Output.** `--json` prints the result as JSON.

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

The target is `<registry>/<owner>/<name>:<tag>`. `--registry` (or `TRITON_REGISTRY`) sets the registry. The default is `registry.ontriton.io`, the scheduler's default `--owner-registry`. `--name` defaults to the last path part of the source name, and `--tag` to the source tag or `latest`. `--plain-http` uses HTTP, for a registry inside the Triton Machines cluster.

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

The guest attests to the KBS and fetches secrets from it. Before `create` trusts the KBS, it runs every `triton kbs verify` check. It takes the same flags: `--kbs-url`, `--release`, `--measurements`, `--revocations` or `--no-revocations`, `--min-tcb`, `--genesis` and `--tofu`. It then puts these keys in the init-data `[data]` table:

| Key | Content |
|---|---|
| `triton.machine` | The machine ID. It makes HOST_DATA unique to one machine. |
| `triton.owner` | The `--owner` account ID. The KBS releases only `kbs:///<owner>/...` resources to the machine. |
| `aa.toml` | The KBS URL and its verified genesis CA certificate, for the attestation agent. |
| `cdh.toml` | The same URL and certificate, for the Confidential Data Hub. |

With a KBS, `create` needs `--owner`. `--no-kbs` leaves the KBS settings out, and the machine then gets no secrets. `--kbs-registry-auth` makes the guest pull images with the credentials at `kbs:///<owner>/registry/auth`. Store them in the KBS first.

The init-data is not secret. The host sees it in the Pod annotation, so it holds no credentials.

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
triton machine policy <id> --release kbs-v0.1.0 --no-revocations
```

`policy` shows the init-data that the scheduler runs the machine with, and the policy inside it. It then runs the same steps as `create` for the machine's spec and ID, and compares the two documents key by key. A changed key shows a line diff. Pass the same KBS flags and `--kbs-registry-auth` as at create. `policy` verifies the KBS again to get its genesis CA. The command exits non-zero when a key differs, when the two HOST_DATA values differ, or when the stored `host-data.hex` differs from the running init-data.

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
| `crates/triton-attest` | SNP report, VCEK chain, TCB floors, allowlist, RA-TLS and genesis record checks, shared with the KBS |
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

No CLI release workflow exists. `.goreleaser.yaml` describes the CLI build, and CI checks it.

A maintainer releases the KBS with a signed annotated `kbs-vX.Y.Z` tag on the tip of `main`. The `KBS release` workflow rejects any other commit. A suffix such as `-rc.1` gives a pre-release. `kbs/README.md` describes the workflow.

## Security

`SECURITY.md` describes how to report a vulnerability, the supported versions and the response times.

## License

MIT. See `LICENSE`.
