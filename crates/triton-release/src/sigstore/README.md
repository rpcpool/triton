# Sigstore trusted root

`trusted_root.json` is a copy of `targets/trusted_root.json` from [sigstore/root-signing](https://github.com/sigstore/root-signing). To update it:

```bash
gh api repos/sigstore/root-signing/contents/targets/trusted_root.json \
  -H 'Accept: application/vnd.github.raw' > crates/triton-release/src/sigstore/trusted_root.json
```

Review the diff: a new key widens what the CLI trusts. Then set `TRUSTED_ROOT_SHA256` in `crates/triton-attest/src/authority.rs` and run `cargo test -p triton-release -p triton`.
