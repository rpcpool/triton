# triton

The Triton Machines client and the confidential key broker (KBS). Triton Machines runs OCI images as AMD SEV-SNP guests, and the KBS holds their secrets and image keys.

## Build

rustup installs the pinned toolchain. The build needs `protoc` on the `PATH`.

```bash
cargo install --locked --path crates/triton
cargo test
```

[kbs/README.md](kbs/README.md) covers the KBS image.

## Verify a release binary

Each binary has a Sigstore bundle, `<binary>.sigstore.json`, in the same release. Check it with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3:

```bash
tag=v0.3.0 binary=triton-linux-amd64
cosign verify-blob "$binary" --bundle "$binary.sigstore.json" \
  --certificate-identity "https://github.com/rpcpool/triton/.github/workflows/release.yml@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Documentation

The user documentation is at [docs.triton.one](https://docs.triton.one).

## Security

[SECURITY.md](SECURITY.md) describes how to report a vulnerability.

## License

- `kbs/` is source available for verification only: [kbs/LICENSE](kbs/LICENSE). The Trustee patches in `kbs/trustee/` are Apache-2.0.
- Everything else is MIT: [LICENSE-MIT](LICENSE-MIT).
- `crates/triton/src/machine/kata/` and `crates/triton-attest/tests/data/` hold third-party files under Apache-2.0. Each folder has a README and the licence text.
