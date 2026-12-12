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
- The trust document at `https://kbs.ontriton.io/.well-known/triton-kbs/v1.json` names the current series. Its signed part holds the genesis hash of each series, the revoked releases and the minimums. The offline approval key signs it, and `triton kbs trust` builds it.

## Build

`rust-toolchain.toml` pins the toolchain, and rustup installs it on the first build. `nix develop` provides the pinned `bpf-linker` that the optional `shreds` feature needs.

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
