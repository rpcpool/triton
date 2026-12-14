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
- The trust document at `https://kbs.ontriton.io/.well-known/triton-kbs/v1.json` names the current series. Its signed part holds the genesis hash of each series and the minimums. The offline approval key signs it, and `triton kbs trust` builds it.
- Each signed part ends at `not_after`, at most 90 days after the tool builds it. A client refuses a document without `not_after`, after it, or with a `not_after` more than 91 days after its own clock. Sign a new document before the live one ends.
- The signed part of the trust document is the only source of a genesis pin. A `triton` build without an approval key cannot verify a KBS. `crates/triton-attest/src/authority/approval-key.json` holds the key of a build, and the build reads no other source. A config file that still holds `kbs_genesis` is refused.
- Each `triton` run reads and verifies the trust document again and uses only what it says. A build with an approval key stops when it cannot read the document. The client keeps no copy of it and no record of the generations it saw. Older builds wrote `trust/` and `<genesis>/generation.json` under `~/.local/share/triton/kbs/`. This build ignores them.

## Machines

`triton machine create` runs your image in the Pod that the machine API builds. The API serves the Pod template, and the CLI holds no copy of it.

- `create` fills the template for your image and sizes and shows you the Pod in `$PAGER`, or in `less`. It asks `Create the machine from this pod? [y/N]`, and only `y` goes on.
- Your review is the check on what the API puts in the Pod besides your image: users, groups, volumes, environment, host access. The CLI itself checks only that the Pod has one container, with your image and your sizes.
- The policy that `create` writes pins the Pod you accepted. The guest refuses any other Pod.
- `create` prints the SHA-384 digest of the unfilled template, before it substitutes your image, sizes and machine values. RFC 8785 JSON Canonicalization Scheme (JCS) makes the pin stable across whitespace, object key order and machine values. The CLI takes a subset of JCS input: it refuses a template with a duplicate object key, or with a number that canonical JSON writes back changed, such as `1.0` or `9007199254740993`. `--accept-pod <SHA384>` accepts a template with that digest without a prompt. Supply 96 lowercase hexadecimal characters. Without a terminal, `create` stops unless the flag is set. There is no flag that accepts any Pod, and the CLI stores no decision.
- The machine API stores the registry pull credential of a machine in the KBS when it starts the machine. The init-data names where the guest reads it, `kbs:///triton-op/<owner>/registry-auth`, and the CLI never handles it. `--no-registry-auth` leaves that name out.
- `triton machine policy <id>` fills the template that the API serves now, and prints its canonical SHA-384. `--accept-pod` makes another template an error.

## Registry

`triton registry` gives Docker access to your repositories under `registry.ontriton.io/<account>/`. It uses the same API token as `triton machine`.

```bash
ln -s "$(command -v triton)" "$(dirname "$(command -v triton)")/docker-credential-triton"
triton registry login
docker push registry.ontriton.io/<account>/app:v1
```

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
