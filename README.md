# triton

The Triton Machines client and the confidential key broker (KBS). Triton Machines runs OCI images as AMD SEV-SNP guests, and the KBS holds their secrets and image keys.

## Install the CLI

Run this command on Linux (x86-64 or ARM64, glibc 2.28 or later) or macOS 15 or later on Apple silicon.

```sh
curl -fsSL https://raw.githubusercontent.com/rpcpool/triton/main/install.sh | sh
```

The installer verifies the latest stable CLI release with Cosign 3 before replacing `~/.local/bin/triton`. If Cosign 3 is unavailable, the installer downloads a temporary copy of [Cosign v3.1.7](https://github.com/sigstore/cosign/releases/tag/v3.1.7) and checks its pinned SHA-256 digest. Add `~/.local/bin` to your `PATH` and run `triton --version`. Run the installer again to update.

## Regions

`triton machine --region <label>` selects the region of a machine. `TRITON_REGION` and `region` in `~/.config/triton/config.toml` set it for every command. Without a region, `create` uses the default region of the API and `list` shows all regions. Image cleanup always checks the machines of all regions.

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
