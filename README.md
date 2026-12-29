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

### SSH host keys

On the first connection, `triton machine ssh` trusts the host key the guest presents. The CLI saves it locally for the API endpoint and machine ID. A change to the owner field in the API response leaves that key in place. While the key is saved, the CLI requires that key and uses its algorithm even if an OpenSSH upgrade adds support for another one.

The [SSH example](examples/ssh) generates fresh host keys at each boot. When `triton machine start` observes a transition from `stopped` to `pending`, it clears the local pin. If the host key changes or the CLI asks for a reset, verify the new key through a trusted channel before running `triton machine ssh --reset-host-key NAME`. With `--stdio`, your own SSH client manages host keys.

## Security

[SECURITY.md](SECURITY.md) describes how to report a vulnerability.

## License

- `kbs/` is source available for verification only: [kbs/LICENSE](kbs/LICENSE). The Trustee patches in `kbs/trustee/` are Apache-2.0.
- Everything else is MIT: [LICENSE-MIT](LICENSE-MIT).
- `crates/triton/src/machine/kata/` and `crates/triton-attest/tests/data/` hold third-party files under Apache-2.0. Each folder has a README and the licence text.
