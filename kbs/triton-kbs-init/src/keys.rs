//! TMK generation and the keys HKDF derives from it. Labels are domain-separated and carry the
//! epoch, so a TMK and epoch always give the same CA, token, registry and storage keys.

use hkdf::Hkdf;
use p256::SecretKey;
use rand_core::{OsRng, RngCore as _};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The HKDF salt for every key derived from TMK.
const SALT: &[u8] = b"triton-kbs/v1 tmk";

/// A fresh random 256-bit TMK.
pub fn generate_tmk() -> Zeroizing<[u8; 32]> {
    let mut tmk = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(tmk.as_mut());
    tmk
}

/// The data disk key length: 64 bytes for AES-256-XTS, then 32 bytes for HMAC-SHA256.
pub const DISK_KEY_LEN: usize = 96;

/// The data disk key. It does not depend on the CA epoch, so a CA rotation keeps the disk.
pub fn disk_key(tmk: &[u8; 32]) -> Zeroizing<[u8; DISK_KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; DISK_KEY_LEN]);
    Hkdf::<Sha256>::new(Some(SALT), tmk)
        .expand(b"disk xts-aes-256+hmac-sha256 v1", key.as_mut())
        .expect("96 bytes is a valid HKDF length");
    key
}

/// The long-lived keys derived from TMK.
pub struct DerivedKeys {
    /// The KBS CA key (P-256). Guests pin its certificate.
    pub ca: SecretKey,
    /// The attestation-token signing key (P-256).
    pub token: SecretKey,
    /// The registry pull-token key (ES256, `kid` `triton-kbs-e<epoch>`).
    pub registry: SecretKey,
    /// The storage MAC and index key.
    pub storage: Zeroizing<[u8; 32]>,
    pub epoch: u32,
}

impl DerivedKeys {
    /// Derives every key for `epoch`. The CA, token and registry keys share the epoch.
    pub fn derive(tmk: &[u8; 32], epoch: u32) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(SALT), tmk);
        let mut storage = Zeroizing::new([0u8; 32]);
        hk.expand(format!("store e{epoch}").as_bytes(), storage.as_mut())
            .expect("32 bytes is a valid HKDF length");
        Self {
            ca: p256_key(&hk, &format!("ca e{epoch}")),
            token: p256_key(&hk, &format!("token e{epoch}")),
            registry: p256_key(&hk, &format!("reg e{epoch}")),
            storage,
            epoch,
        }
    }

    /// The registry token `kid`.
    pub fn registry_kid(&self) -> String {
        format!("triton-kbs-e{}", self.epoch)
    }
}

/// A P-256 key from HKDF output, by rejection sampling: retry with a counter until the
/// 32 bytes are a valid nonzero scalar below the group order.
fn p256_key(hk: &Hkdf<Sha256>, label: &str) -> SecretKey {
    for counter in 0u32.. {
        let mut bytes = Zeroizing::new([0u8; 32]);
        let info = [label.as_bytes(), b"/", &counter.to_be_bytes()].concat();
        hk.expand(&info, bytes.as_mut())
            .expect("32 bytes is a valid HKDF length");
        if let Ok(key) = SecretKey::from_slice(bytes.as_ref()) {
            return key;
        }
    }
    unreachable!("a valid scalar appears with overwhelming probability")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let tmk = [7u8; 32];
        let a = DerivedKeys::derive(&tmk, 0);
        let b = DerivedKeys::derive(&tmk, 0);
        assert_eq!(a.ca.to_bytes(), b.ca.to_bytes());
        assert_eq!(*a.storage, *b.storage);
        let keys = [&a.ca, &a.token, &a.registry];
        for (i, x) in keys.iter().enumerate() {
            for y in &keys[i + 1..] {
                assert_ne!(x.to_bytes(), y.to_bytes());
            }
        }
        let next = DerivedKeys::derive(&tmk, 1);
        assert_ne!(a.ca.to_bytes(), next.ca.to_bytes());
        assert_ne!(a.token.to_bytes(), next.token.to_bytes());
        let other = DerivedKeys::derive(&[8u8; 32], 0);
        assert_ne!(a.ca.to_bytes(), other.ca.to_bytes());
        assert_eq!(a.registry_kid(), "triton-kbs-e0");
    }

    #[test]
    fn disk_key_is_deterministic_and_separated() {
        let tmk = [7u8; 32];
        let disk = disk_key(&tmk);
        assert_eq!(*disk, *disk_key(&tmk));
        assert_ne!(*disk, *disk_key(&[8u8; 32]));
        let keys = DerivedKeys::derive(&tmk, 0);
        assert!(!disk.windows(32).any(|w| w == keys.storage.as_ref()));
        assert!(!disk.windows(32).any(|w| w == keys.ca.to_bytes().as_slice()));
        // The XTS halves and the HMAC key differ from each other.
        assert_ne!(disk[..32], disk[32..64]);
        assert_ne!(disk[..32], disk[64..]);
        // A known answer, so a changed label cannot slip through.
        assert_eq!(hex::encode(&disk[..8]), "8d98483dd0f2a34d");
    }

    #[test]
    fn fresh_tmks_differ() {
        assert_ne!(*generate_tmk(), *generate_tmk());
    }
}
