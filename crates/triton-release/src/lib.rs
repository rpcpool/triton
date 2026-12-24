//! The one Sigstore verifier of this repository: [`sigstore::verify_blob`] with a pinned trusted
//! root. The `triton` CLI checks every KBS release with it.

pub mod sigstore;
