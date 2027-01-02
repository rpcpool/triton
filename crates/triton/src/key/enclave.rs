//! Touch ID: a P-256 key in the Secure Enclave of this Mac. Each signature needs the finger or
//! the password of the user. The handle is a blob that only this enclave can open.

use triton_approval::{Key, Signed, Statement};

use super::ring::Entry;

pub const AVAILABLE: bool = cfg!(target_os = "macos");

#[cfg(target_os = "macos")]
pub fn create() -> anyhow::Result<(Key, Vec<u8>)> {
    use cryptokit::secure_enclave::{
        SecureEnclaveAccessControl, SecureEnclaveAccessControlFlags, SecureEnclaveAccessibility,
        SecureEnclaveSigningPrivateKey, is_available,
    };
    anyhow::ensure!(is_available()?, "this Mac has no Secure Enclave");
    let access = SecureEnclaveAccessControl::new(
        SecureEnclaveAccessibility::WhenUnlockedThisDeviceOnly,
        SecureEnclaveAccessControlFlags::PRIVATE_KEY_USAGE
            | SecureEnclaveAccessControlFlags::USER_PRESENCE,
    );
    let key = SecureEnclaveSigningPrivateKey::generate_with_options(false, Some(&access), None)?;
    let public = key.public_key()?;
    let point = super::compress(public.raw_representation())?;
    let text = format!("enclave-p256:{}", hex::encode(point));
    Ok((text.parse()?, key.data_representation()?))
}

#[cfg(target_os = "macos")]
pub fn sign(entry: &Entry, statement: &Statement) -> anyhow::Result<Signed> {
    use cryptokit::secure_enclave::SecureEnclaveSigningPrivateKey;
    let handle = entry.handle.as_deref().unwrap_or_default();
    let key = SecureEnclaveSigningPrivateKey::from_data_representation(handle)?;
    let signature = key
        .sign_signature(statement.as_bytes())
        .map_err(super::device::refused)?;
    Ok(Signed::from_der(
        &entry.key,
        &signature.der_representation()?,
        None,
    )?)
}

#[cfg(not(target_os = "macos"))]
pub fn create() -> anyhow::Result<(Key, Vec<u8>)> {
    super::device::unsupported("Touch ID: it needs a Mac")
}

#[cfg(not(target_os = "macos"))]
pub fn sign(_: &Entry, _: &Statement) -> anyhow::Result<Signed> {
    super::device::unsupported("Touch ID: it needs a Mac")
}
