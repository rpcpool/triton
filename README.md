# triton

The Triton Machines client and the confidential key broker (KBS). Triton Machines runs OCI images as AMD SEV-SNP guests, and the KBS holds their secrets and image keys.

- `crates/triton`: the `triton` CLI. `triton machine` creates and checks machines, and `triton kbs` verifies the KBS. `triton shreds` is an optional build feature.
- `kbs/`: the KBS VM image, its in-VM init, its resource writer and its Trustee configuration, built reproducibly with Nix.
- `kbs/triton-kbs-launch`: the static host launcher for the KBS VM.
- `crates/triton-attest`: the SNP report, certificate chain, TCB floor, RA-TLS and genesis record checks that the CLI and the KBS share.

## Build

`rust-toolchain.toml` pins the toolchain, and rustup installs it on the first build.

```bash
cargo install --locked --path crates/triton
cargo test
nix build .#kbs-image
```

## Documentation

The user guide is at [docs.triton.one/triton-machines](https://docs.triton.one/triton-machines). It covers the CLI, how to verify the KBS and its releases, and the current limitations.

## Security and license

[SECURITY.md](SECURITY.md) describes how to report a vulnerability. The code outside `kbs/` is MIT licensed; see [LICENSE](LICENSE). The KBS under `kbs/` is source available for verification only; see [kbs/LICENSE](kbs/LICENSE).
