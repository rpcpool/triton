# triton

The Triton Machines client and the confidential key broker (KBS). Triton Machines runs OCI images as AMD SEV-SNP guests, and the KBS holds their secrets and image keys.

## Build

rustup installs the pinned toolchain. The build needs `protoc` on the `PATH`.

```bash
cargo install --locked --path crates/triton
cargo test
```

[kbs/README.md](kbs/README.md) covers the KBS image.

## Documentation

The user documentation is at [docs.triton.one](https://docs.triton.one).

## Security

[SECURITY.md](SECURITY.md) describes how to report a vulnerability.

## License

- `kbs/` is source available for verification only: [kbs/LICENSE](kbs/LICENSE). The Trustee patches in `kbs/trustee/` are Apache-2.0.
- Everything else is MIT: [LICENSE-MIT](LICENSE-MIT).
- `crates/triton/src/machine/kata/` and `crates/triton-attest/tests/data/` hold third-party files under Apache-2.0. Each folder has a README and the licence text.
