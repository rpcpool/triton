# Sigstore trusted root

`trusted_root.json` is the Sigstore public-good trusted root. `triton` and `triton-kbs-relverify` check KBS release bundles against it offline, with no TUF client. It holds the Fulcio CAs, the Rekor and CT log keys and the timestamp authorities.

The file is a copy of `targets/trusted_root.json` from [sigstore/root-signing](https://github.com/sigstore/root-signing). It matches the root that `sigstore-trust-root` 0.18.0 embeds.

Update it when Sigstore adds or rotates a key, before a KBS release signs with the new key:

```bash
gh api repos/sigstore/root-signing/contents/targets/trusted_root.json \
  -H 'Accept: application/vnd.github.raw' > crates/triton-release/src/sigstore/trusted_root.json
cargo test -p triton-release
```

Review the diff before you commit it. A new key widens what the CLI and the KBS trust. The file's hash is part of the KBS handoff authority. Update `TRUSTED_ROOT_SHA256` in `crates/triton-attest/src/authority.rs` to the new hash; `cargo test -p triton-kbs-relverify` checks that the two match.
