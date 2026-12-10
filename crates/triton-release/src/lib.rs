//! The one Sigstore verifier of this repository. The `triton` CLI and the KBS release verifier
//! `triton-kbs-relverify` both call [`sigstore::verify_blob`], with the same pinned trusted root.

pub mod sigstore;
