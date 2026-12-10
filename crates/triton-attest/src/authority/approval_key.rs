//! The approval key of this build's handoff authority. This file is the one place that sets it.
//! `None` makes a pipeline-only build: its sender refuses every upgrade handoff.

/// The key ID with its version, and the unpadded base64url DER SubjectPublicKeyInfo of the
/// ECDSA P-384 key. An offline approval key signs each successor entry with ES384.
pub const APPROVAL_KEY: Option<(&str, &str)> = None;
