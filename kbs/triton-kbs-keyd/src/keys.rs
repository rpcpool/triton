//! TMK generation, the genesis ID and the keys HKDF derives from TMK. Labels are domain-separated
//! and carry the epoch, so a TMK and epoch always give the same CA, token, registry and storage keys.

use hkdf::Hkdf;
use p384::SecretKey;
#[cfg(not(target_os = "linux"))]
use rand_core::{OsRng, RngCore as _};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// The HKDF salt for every key derived from TMK.
const SALT: &[u8] = b"triton-kbs/v1 tmk";

/// A fresh random 256-bit TMK from the kernel RNG. It fails, and never waits, if the RNG is
/// not seeded yet.
pub fn generate_tmk() -> Result<Zeroizing<[u8; 32]>> {
    let mut tmk = Zeroizing::new([0u8; 32]);
    fill_seeded(tmk.as_mut())?;
    Ok(tmk)
}

#[cfg(target_os = "linux")]
fn fill_seeded(buf: &mut [u8]) -> Result<()> {
    use rustix::rand::{GetRandomFlags, getrandom};
    let mut filled = 0;
    while filled < buf.len() {
        match getrandom(&mut buf[filled..], GetRandomFlags::NONBLOCK) {
            Ok(n) => filled += n,
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::AGAIN) => {
                return Err(Error::Genesis("the kernel RNG is not seeded".into()));
            }
            Err(e) => return Err(Error::Io("getrandom".into(), e.into())),
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn fill_seeded(buf: &mut [u8]) -> Result<()> {
    OsRng
        .try_fill_bytes(buf)
        .map_err(|e| Error::Genesis(format!("random TMK: {e}")))
}

/// The genesis ID: 16 bytes from HKDF over TMK, as lowercase hex. A TMK always gives the same ID.
pub fn genesis_id(tmk: &[u8; 32]) -> String {
    let mut id = [0u8; 16];
    Hkdf::<Sha256>::new(Some(SALT), tmk)
        .expand(b"genesis id v1", &mut id)
        .expect("16 bytes is a valid HKDF length");
    hex::encode(id)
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
    /// The KBS CA key (P-384). Guests pin its certificate.
    pub ca: SecretKey,
    /// The attestation-token signing key (ES384).
    pub token: SecretKey,
    /// The registry pull-token key (ES384, `kid` `triton-kbs-e<epoch>`).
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
            ca: p384_key(&hk, &label("ca", epoch)),
            token: p384_key(&hk, &label("token", epoch)),
            registry: p384_key(&hk, &label("reg", epoch)),
            storage,
            epoch,
        }
    }

    /// The registry token `kid`.
    pub fn registry_kid(&self) -> String {
        format!("triton-kbs-e{}", self.epoch)
    }
}

/// The HKDF label of the P-384 key `name` at `epoch`. It names the curve, so it shares no
/// HKDF output with a label for another curve.
fn label(name: &str, epoch: u32) -> String {
    format!("{name} p384 e{epoch}")
}

/// A P-384 key from HKDF output, by rejection sampling: retry with a counter until the
/// 48 bytes are a valid nonzero scalar below the group order.
fn p384_key(hk: &Hkdf<Sha256>, label: &str) -> SecretKey {
    for counter in 0u32.. {
        let mut bytes = Zeroizing::new([0u8; 48]);
        let info = [label.as_bytes(), b"/", &counter.to_be_bytes()].concat();
        hk.expand(&info, bytes.as_mut())
            .expect("48 bytes is a valid HKDF length");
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

    /// HKDF-Expand output for a shorter length is a prefix of the output for a longer one, so
    /// a P-384 key under a label without the curve would start with the 32 bytes that the
    /// same label gives a 256-bit curve.
    #[test]
    fn the_p384_labels_share_no_output_with_labels_without_the_curve() {
        let tmk = [7u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(SALT), &tmk);
        for epoch in [0, 1] {
            let keys = DerivedKeys::derive(&tmk, epoch);
            for (name, key) in [
                ("ca", &keys.ca),
                ("token", &keys.token),
                ("reg", &keys.registry),
            ] {
                let bare = format!("{name} e{epoch}");
                assert_eq!(label(name, epoch), format!("{name} p384 e{epoch}"));
                assert_ne!(label(name, epoch), bare);
                let mut short = [0u8; 32];
                hk.expand(&[bare.as_bytes(), b"/", &[0; 4]].concat(), &mut short)
                    .unwrap();
                let scalar = key.to_bytes();
                assert_ne!(scalar[..32], short, "{name}");
                assert_ne!(scalar, p384_key(&hk, &bare).to_bytes(), "{name}");
                // The bare label would give that prefix.
                assert_eq!(p384_key(&hk, &bare).to_bytes()[..32], short, "{name}");
            }
        }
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
        assert_ne!(*generate_tmk().unwrap(), *generate_tmk().unwrap());
    }

    #[test]
    fn genesis_id_is_deterministic_and_separated() {
        let id = genesis_id(&[7u8; 32]);
        assert_eq!(id.len(), 32);
        assert_eq!(id, genesis_id(&[7u8; 32]));
        assert_ne!(id, genesis_id(&[8u8; 32]));
        let keys = DerivedKeys::derive(&[7u8; 32], 0);
        assert!(!hex::encode(*keys.storage).contains(&id));
    }

    /// Known answers for the KBS identity of a fixed TMK. Clients pin the genesis doc values,
    /// and guests pin the CA certificate bytes, so none of these may change in a later release.
    #[test]
    fn the_identity_of_a_fixed_tmk_is_pinned() {
        use sha2::Digest as _;

        use crate::ratls::{ca_certificate, spki_b64};

        let tmk = [7u8; 32];
        let keys = DerivedKeys::derive(&tmk, 0);
        assert_eq!(genesis_id(&tmk), "b5cb669e45025362c3c5c5c65813e726");
        assert_eq!(
            spki_b64(&keys.ca).unwrap(),
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEO_CzupIEUlq7KYooSI4ZP0AyDwuMYNV4yZePRvt33dTm4VmAKQLCI3v6Ddlu3aeU8wYsCz-DKMjRJpgSLcZ8vGQNETyXPSdcBKi1WO0RIaL2sAnMg5p8Nui8lH49SZkO"
        );
        assert_eq!(
            spki_b64(&keys.token).unwrap(),
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE2MOKwa9d47yTjJYJhrZhUC-Ly504c1Os3GijNdvoNYxt7sfbiB3xZJI1_JhS-xBMGgmCwEEdhj3eqWj5FXEQDaDkijj1P1UVxRJtL2wVhsoU3LZH3Cnll9T2fS8G3kjU"
        );
        assert_eq!(
            spki_b64(&keys.registry).unwrap(),
            "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEsevmneyiOFWVFlsBryVVYeta3uP7pLly-hoOr2Wl5MVwz_mZSQLgF8o0a-4QQuaLxqfkgEzlkNbsV3vGW1dpkUUbi5zWAp_qMxZRCxvLxeHv0_ftlrFQtxu_ApbZUqQF"
        );
        let cert = ca_certificate(&keys).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&cert)),
            "80e081f0e8db51f3f696f0763c5b95760978d08a17180d4b4aa900cd7f9c0916"
        );
        // The genesis doc publishes the same three keys.
        let doc = crate::boot::genesis_doc(&tmk, "kbs-v0.0.0-test", "a").unwrap();
        assert_eq!(doc.genesis_id, genesis_id(&tmk));
        assert_eq!(doc.ca_pub, spki_b64(&keys.ca).unwrap());
        assert_eq!(doc.token_pub, spki_b64(&keys.token).unwrap());
        assert_eq!(doc.reg_pub, spki_b64(&keys.registry).unwrap());
    }
}
