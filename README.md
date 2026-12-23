# triton

The Triton Machines client and the confidential key broker (KBS). Triton Machines runs OCI images as AMD SEV-SNP guests, and the KBS holds their secrets and image keys.

- `crates/triton`: the `triton` CLI. `triton machine` creates and checks machines, `triton kbs` verifies the KBS, and `triton secret` stores your secrets in it. `triton shreds` is an optional build feature.
- `kbs/`: the KBS VM image, its in-VM key holder, its public TLS front, its resource writer and its Trustee configuration, built reproducibly with Nix.
- `kbs/triton-kbs-launch`: the static host launcher for the KBS VM.
- `crates/triton-attest`: the SNP report, certificate chain, TCB floor, RA-TLS and genesis record checks that the CLI and the KBS share.

## KBS series

- A series is one KBS master key and everything descended from it. It starts at a genesis record, and its genesis hash is the value that clients pin. A short label such as `a` names it.
- A generation is one VM that holds the key of a series. Each handoff raises it by one.
- Each series is served at `https://kbs-<series>.ontriton.io`. `triton kbs verify --series a` selects one.
- The trust document at `https://kbs.ontriton.io/.well-known/triton-kbs/v1.json` names the current series. Its signed part holds the genesis hash of each series and the minimums. The approval key signs it, and `triton kbs trust` builds it.
- Each signed part ends at `not_after`, at most 90 days after the tool builds it. A client refuses a document without `not_after`, after it, or with a `not_after` more than 91 days after its own clock. Sign a new document before the live one ends.
- The signed part of the trust document is the only source of a genesis pin. A `triton` build without an approval key cannot verify a KBS. `crates/triton-attest/src/authority/approval-key.json` holds the key of a build, and the build reads no other source. A config file that still holds `kbs_genesis` is refused.
- Each `triton` run reads and verifies the trust document again and uses only what it says. A build with an approval key stops when it cannot read the document. The client keeps no copy of it and no record of the generations it saw. Older builds wrote `trust/` and `<genesis>/generation.json` under `~/.local/share/triton/kbs/`. This build ignores them.

### Sign a trust document

Build the canonical policy and review its summary before signing. Use `--previous` with the live document when replacing it.

```bash
triton kbs trust build --input policy.toml --previous current.json
triton kbs trust sign --signed trust.json \
  --transit-key example-approval --key-version 1 --series a
triton kbs trust verify --document v1.json
```

Set `VAULT_ADDR` to the HTTPS origin of the Transit server that issued your session token. Triton uses `VAULT_TOKEN` or looks in `~/.vault-token`. Set `VAULT_NAMESPACE` for a namespaced mount and `VAULT_CACERT` for a PEM bundle of additional CA certificates. Pass the name and exact version of the P-384 approval key in the `transit` mount. Triton verifies the returned signature against its compiled approval public key before writing `v1.json`.

### KBS diagnostics

```bash
triton debug kbs inspect --series a --json
triton kbs verify --series a --verbose
```

`triton debug kbs inspect` shows the leaf certificate's identity, validity dates and fingerprints. It also decodes the embedded SNP report and KBS binding when present. If evidence is absent or malformed, inspection still reports the certificate and gives the reason. The command accepts an explicit `--series` or `--url`, makes one connection using the KBS P-384 TLS profile and sends only TLS handshake traffic. The handshake checks that the peer holds the certificate's private key. Inspection labels both text and JSON output unverified.

`triton kbs verify --verbose` reports each completed stage and where verification fails. Add `--json` for a machine-readable stage report. Verification checks the signed trust document, genesis identity, authorized handoffs, live leaf and a fresh nonce-bound report.

## Machines

`triton machine create` runs your image in the Pod that the machine API builds. The API serves the Pod template, and the CLI holds no copy of it.

`triton machine plan --image <ref> --vcpus 2 --memory-mb 2048` previews the Pod with the pinned image and prints the template SHA-384 for `create --accept-pod`. Add `--json` for structured output. The command uses your authenticated account and the current scheduler template. A tag requires a registry manifest read, and a digest reference goes directly into the template. The output uses a sample ID and the init-data placeholder. `create` generates its own ID. The preview stops before genpolicy, layer pulls, or machine creation.

- `create` fills the template for your image and sizes and shows you the Pod in `$PAGER`, or in `less`. It asks `Create the machine from this pod? [y/N]`, and only `y` goes on.
- Your review is the check on what the API puts in the Pod besides your image: users, groups, volumes, environment, host access. The CLI itself checks only that the Pod has one container, with your image and your sizes.
- The policy that `create` writes pins the Pod you accepted. The guest refuses any other Pod.
- `create` prints the SHA-384 digest of the unfilled template, before it substitutes your image, sizes and machine values. RFC 8785 JSON Canonicalization Scheme (JCS) makes the pin stable across whitespace, object key order and machine values. The CLI takes a subset of JCS input: it refuses a template with a duplicate object key, or with a number that canonical JSON writes back changed, such as `1.0` or `9007199254740993`. `--accept-pod <SHA384>` accepts a template with that digest without a prompt. Supply 96 lowercase hexadecimal characters. Without a terminal, `create` stops unless the flag is set. There is no flag that accepts any Pod, and the CLI stores no decision.
- The machine API stores the registry pull credential of a machine in the KBS when it starts the machine. The init-data names where the guest reads it, `kbs:///triton-op/<owner>/registry-auth`, and the CLI never handles it. `--no-registry-auth` leaves that name out.
- `triton machine policy <id>` fills the template that the API serves now, and prints its canonical SHA-384. `--accept-pod` makes another template an error.

## Machine secrets

Store 1 byte to 256 KiB of binary data per name. A second put replaces the value. The CLI reads the file or stdin exactly, including any trailing newline. Use names that match `[a-z0-9][a-z0-9._-]{0,62}`.

```bash
triton secret put db-password --series a --from-file ./db-password.bin
triton secret ls --series a
```

The put prints `kbs:///<account>/secret/db-password`. Use that account UUID inside the machine. Choose the same KBS series when you create the machine. Every eligible attested machine for the account on that series can request the secret by name. The guest fetches registry credentials automatically. Your application requests other secrets when it needs them. Triton leaves their values out of the Pod, environment and filesystem.

### Read inside the machine

Include the CLI in your image or use the local Confidential Data Hub (CDH) directly. Set `TRITON_ACCOUNT_ID` to your account UUID or pass `--account <uuid>` to the CLI. This ID selects a path. The KBS checks the owner in the attested guest's init-data. Reads need the guest's CDH resource service and KBS connectivity. They use guest attestation without an API token.

```bash
triton secret get db-password | my-app
curl --fail --silent --show-error --noproxy '*' \
  "http://127.0.0.1:8006/cdh/resource/$TRITON_ACCOUNT_ID/secret/db-password" | my-app
```

Both examples send raw bytes to an application that reads stdin. Check the command's exit status before using a value. The CLI refuses terminal output and JSON. Request the value again after rotation.

### Delegate a write

On your authenticated computer, pipe the output of `triton secret ticket db-password --series a` through a confidential, authenticated channel to the intended workload. The recipient runs this command with the ticket on stdin and its own value in a separate file.

```bash
triton secret put db-password --series a --account "$TRITON_ACCOUNT_ID" --ticket-stdin --from-file ./db-password.bin
```

Set `TRITON_ACCOUNT_ID` to the expected account UUID. Keep the ticket out of logs, arguments and images. Anyone who holds this bearer ticket can create or replace this one secret repeatedly for five minutes. The KBS allows 30 seconds of clock skew. The ticket grants no list, read, delete or image key access. It works from any client that can reach the KBS. Only delegate to a trusted recipient.

The guest verifies the KBS and writes directly to it. Set `HOME` or both `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`. A fresh guest needs access to the trust document, the selected KBS, any missing signed release assets and AMD KDS when the genesis record omits the chip certificate. Provide a writable cache under `$HOME/.cache` or `$XDG_CACHE_HOME`, or supply verified release files through `TRITON_KBS_MEASUREMENTS`. Run `triton kbs verify --series a` first to warm the cache. The machine API and KBS writer must both support scoped tickets. The CLI refuses a general account ticket for this operation. Run `triton secret ls --series a` on your authenticated computer to refresh the local list of names.

## Registry

`triton registry` gives Docker and other registry tools access to your repositories under `registry.ontriton.io/<account>/`. It uses the same API token as `triton machine`.

```bash
ln -s "$(command -v triton)" "$(dirname "$(command -v triton)")/docker-credential-triton"
triton registry login
docker manifest inspect registry.ontriton.io/<account>/app:v1
```

- `docker manifest inspect` reads an image's manifest with these credentials. Stock Docker cannot unpack the encrypted layers, so `docker pull` of an image here fails. Machines decrypt and unpack the image in the guest.
- Push images with `triton machine image push`, which encrypts them first. See [Image push](#image-push). The registry refuses a `docker push` of a plain image.
- `login` sets `credHelpers` for the registry in `~/.docker/config.json` (or `$DOCKER_CONFIG/config.json`). It keeps every other key. It replaces the registry's `credHelpers` and `auths` entries under every spelling the config already has, such as `registry.ontriton.io:443` or another letter case. A different port is another registry. Each edit holds a lock on `config.json.lock` next to the real config file.
- `docker-credential-triton` is the `triton` binary under another name. Docker runs it for each push and pull. It mints a short-lived push token and never writes it to disk.
- `login` first checks that the API issues a token and that `docker-credential-triton` is on `PATH`. If the helper is missing, it prints the `ln -s` command and leaves the Docker config as it is. It refuses a registry other than `registry.ontriton.io`.
- Docker starts `docker-credential-triton` without flags. Set a non-default API with `TRITON_API` or `api` in the config file. `login` refuses an `--api` flag that the helper cannot see.
- `login --static` stores a 12-hour push token in `auths` instead, and prints the expiry to stderr. It makes the Docker config readable by its owner only. It refuses a config that sets `credsStore`, because Docker then ignores `auths`.
- `logout` removes the registry's `credHelpers` and `auths` entries under every spelling, and every `credHelpers` entry for `triton`. `--registry` names another registry host that the API issued tokens for.
- `triton registry usage` prints the stored size, object count and month-to-date activity of your account: requests, storage operations (Class A for writes and lists, Class B for reads), and manifest pushes and pulls. `--json` prints the registry's answer.
- `triton registry token` prints one token on stdout, for CI. The user name is your account ID. `--scope pull` mints a pull token. `--ttl` sets the lifetime, such as `30m`, `12h` or `7d`: at most 12 hours for push and 30 days for pull. `--json` prints the whole answer, with `username`, `expires_at` and `repository_prefix`.

```bash
triton registry token | docker login registry.ontriton.io -u <account> --password-stdin
```

## Image inspection

```bash
triton image inspect alpine:3.22
triton image inspect registry.ontriton.io/<account>/app@sha256:<digest> --json
```

`inspect` reads OCI manifest metadata and reports the pinned digest, declared layer sizes and media types, and how many layers declare encryption. It shows recognized Triton KBS key resource names and fingerprints when the manifest includes them. On a multi-platform index it lists the declared platforms and inspects the Linux/amd64 manifest. A direct manifest leaves the platform unknown.

Registry reads start anonymously. If the registry asks for credentials, Triton uses a short-lived pull credential from a configured API token for its own registry, or uses the Docker credential configuration. Inspection downloads only indexes and manifests. Compatibility still depends on the actual layers, the guest's KBS access, genpolicy and the runtime.

## Image push

`triton machine image push` encrypts an image on your computer and pushes it to `registry.ontriton.io/<account>/`. A machine decrypts it inside the guest, after attestation.

```bash
docker pull nginx:1.27
triton machine image push nginx:1.27
triton machine image key list
```

- The source is a local Docker image or an OCI layout. Run `docker pull` first to push a public image.
- Push encrypts the layer contents. The manifest and the image config stay readable, including the entrypoint, the environment and the labels.
- On Windows, encrypted push stops before it creates or uploads an image key.
- Your image key is 32 random bytes. Your computer keeps it under a short name, `default` unless you pass `--image-key <name>`. A name has 1 to 46 characters of `a-z`, `0-9`, `.`, `_` and `-`, and starts with a letter or a digit.
- `--image-key-store`, then `TRITON_IMAGE_KEY_STORE`, then `image_key_store` in `~/.config/triton/config.toml` selects where your computer keeps image keys: `keyring` or `file`. `keyring` is the default.
- `keyring` keeps the key in the OS credential store: Keychain on macOS, Credential Manager on Windows, or the Secret Service on Linux. A credential store that is locked, missing or failing stops the command, and no file is written.
- `file` keeps the key in a file with mode 0600 at `~/.config/triton/image-keys/<account>/<name>.key`. The file holds the key unencrypted, so push prints a warning when it saves one.
- A headless computer has no credential store. Put `image_key_store = "file"` in its config file.
- Each command reads and writes the selected store only.
- The first push creates the key and saves it on your computer. Then it stores the key in the KBS under a name that ends in the key's fingerprint, such as `image-key/default.0123456789abcdef`.
- Each image records the name of its key, such as `kbs:///<account>/image-key/default.0123456789abcdef`. The KBS gives the key to your machines only and never returns it to you. Back up the saved key.
- Later pushes reuse the saved key. Push skips the upload when the KBS already lists the key's name.
- On a new computer, push stops when the KBS holds a key with the name and the computer has no copy. Pass the key in a file with `--image-key-file <path>` (or `TRITON_IMAGE_KEY_FILE`), and add `--image-key <name>` for a key other than `default`. The file holds the 32 raw bytes with mode 0600. Push saves the key in the selected store when that store has no key with the name. It never replaces another local key. CI uses this flag too.
- Or choose a new name with `--image-key <name>`. Push then creates a new key with that name. Images that you pushed with the old key keep using the old key.
- Two computers can each create a different key with the same name. The keys get different KBS names, because each name ends in its own fingerprint. Both keys work, and each image uses the key it was pushed with. Push prints a note when it finds the other key.
- `triton machine image key list` shows each key name and fingerprint, whether the selected store holds the key, and whether the KBS holds it. It never prints a key.
- The key goes to the KBS series that `--kbs-series` selects. Push again with another series to store the key there too.
- Layers must be gzip or uncompressed. Rebuild zstd images with gzip layers.
- A machine unpacks the image in guest memory, so guest memory bounds the image size.
- `--no-encrypt` pushes a plain image to a local development registry. The machine registry refuses it.

## Build

`rust-toolchain.toml` pins the toolchain, and rustup installs it on the first build. `nix develop` provides the pinned `bpf-linker` that the optional `shreds` feature needs. The build needs `protoc` on the `PATH`.

```bash
cargo install --locked --path crates/triton
cargo test
nix build .#kbs-image
```

## Documentation

The user guide is at [docs.triton.one/triton-machines](https://docs.triton.one/triton-machines). It covers the CLI, how to verify the KBS and its releases, and the current limitations.

## Security

[SECURITY.md](SECURITY.md) describes how to report a vulnerability.

## License

- The KBS under `kbs/` is source available for verification only; see [kbs/LICENSE](kbs/LICENSE). The Trustee patches in `kbs/trustee/` are Apache-2.0.
- Everything else, including the `triton` CLI and the crates it links: MIT, see [LICENSE-MIT](LICENSE-MIT).
- `crates/triton/src/machine/kata/` holds two files of Kata Containers under Apache-2.0; see its [README](crates/triton/src/machine/kata/README.md).
