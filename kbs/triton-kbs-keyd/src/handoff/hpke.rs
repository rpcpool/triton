//! HPKE base mode (RFC 9180) with one fixed suite: DHKEM(P-384, HKDF-SHA384), HKDF-SHA384 and
//! AES-256-GCM. One message per context, so the nonce is the base nonce.

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p384::elliptic_curve::Generate as _;
use p384::elliptic_curve::sec1::ToSec1Point as _;
use p384::{PublicKey, SecretKey};
use sha2::Sha384;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// The suite numbers of RFC 9180 section 7.
const KEM_ID: u16 = 0x0011;
const KDF_ID: u16 = 0x0002;
const AEAD_ID: u16 = 0x0002;

/// The encapsulated key: an uncompressed SEC1 P-384 point.
pub const ENC_LEN: usize = 97;
const SECRET_LEN: usize = 48;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

fn err(what: &str) -> Error {
    Error::Handoff(format!("HPKE: {what}"))
}

fn kem_suite() -> Vec<u8> {
    [b"KEM".as_slice(), &KEM_ID.to_be_bytes()].concat()
}

fn hpke_suite() -> Vec<u8> {
    [
        b"HPKE".as_slice(),
        &KEM_ID.to_be_bytes(),
        &KDF_ID.to_be_bytes(),
        &AEAD_ID.to_be_bytes(),
    ]
    .concat()
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let ikm = Zeroizing::new([b"HPKE-v1".as_slice(), suite, label, ikm].concat());
    let (mut prk, _) = Hkdf::<Sha384>::extract(Some(salt), &ikm);
    let out = Zeroizing::new(prk.to_vec());
    zeroize::Zeroize::zeroize(prk.as_mut_slice());
    out
}

fn labeled_expand(
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let len = u16::try_from(out.len()).map_err(|_| err("output length"))?;
    let info = [
        &len.to_be_bytes(),
        b"HPKE-v1".as_slice(),
        suite,
        label,
        info,
    ]
    .concat();
    let hk = Hkdf::<Sha384>::from_prk(prk).map_err(|_| err("key length"))?;
    hk.expand(&info, out).map_err(|_| err("expand"))
}

fn point(key: &PublicKey) -> [u8; ENC_LEN] {
    let mut out = [0u8; ENC_LEN];
    out.copy_from_slice(key.to_sec1_point(false).as_bytes());
    out
}

/// The KEM shared secret for the DH of `secret` and `public`, bound to `enc` and the receiver.
fn shared_secret(
    secret: &SecretKey,
    public: &PublicKey,
    enc: &[u8; ENC_LEN],
    receiver: &PublicKey,
) -> Result<Zeroizing<[u8; SECRET_LEN]>> {
    let dh = p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let suite = kem_suite();
    let prk = labeled_extract(&suite, b"", b"eae_prk", dh.raw_secret_bytes());
    let context = [enc.as_slice(), &point(receiver)].concat();
    let mut out = Zeroizing::new([0u8; SECRET_LEN]);
    labeled_expand(&suite, &prk, b"shared_secret", &context, out.as_mut())?;
    Ok(out)
}

type KeyNonce = (Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; NONCE_LEN]>);

/// The AEAD key and nonce of a base mode context for `info`.
fn schedule(shared: &[u8; SECRET_LEN], info: &[u8]) -> Result<KeyNonce> {
    let suite = hpke_suite();
    let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
    let context = [&[0u8][..], &psk_id_hash, &info_hash].concat();
    let secret = labeled_extract(&suite, shared, b"secret", b"");
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    labeled_expand(&suite, &secret, b"key", &context, key.as_mut())?;
    labeled_expand(&suite, &secret, b"base_nonce", &context, nonce.as_mut())?;
    Ok((key, nonce))
}

/// Seals `plaintext` to `receiver` with the ephemeral key `ephemeral`. Returns the encapsulated
/// key followed by the ciphertext.
pub(crate) fn seal_with(
    ephemeral: &SecretKey,
    receiver: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let enc = point(&ephemeral.public_key());
    let shared = shared_secret(ephemeral, receiver, &enc, receiver)?;
    let (key, nonce) = schedule(&shared, info)?;
    let ciphertext = Aes256Gcm::new(key.as_ref().into())
        .encrypt(
            Nonce::from_slice(nonce.as_ref()),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| err("seal"))?;
    Ok([enc.as_slice(), &ciphertext].concat())
}

/// Seals `plaintext` to `receiver` with a new random ephemeral key. Returns the encapsulated
/// key followed by the ciphertext.
pub fn seal(receiver: &PublicKey, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let ephemeral = SecretKey::try_generate().map_err(|_| err("no random key"))?;
    seal_with(&ephemeral, receiver, info, aad, plaintext)
}

/// Opens the output of [`seal`] with the receiver's key.
pub fn open(
    receiver: &SecretKey,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let Some((enc, ciphertext)) = sealed.split_first_chunk::<ENC_LEN>() else {
        return Err(err("truncated message"));
    };
    let ephemeral = PublicKey::from_sec1_bytes(enc).map_err(|_| err("bad encapsulated key"))?;
    let shared = shared_secret(receiver, &ephemeral, enc, &receiver.public_key())?;
    let (key, nonce) = schedule(&shared, info)?;
    Aes256Gcm::new(key.as_ref().into())
        .decrypt(
            Nonce::from_slice(nonce.as_ref()),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| err("open"))
}

#[cfg(test)]
mod tests {
    use hpke::aead::AesGcm256;
    use hpke::kdf::HkdfSha384;
    use hpke::kem::DhP384HkdfSha384;
    use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};

    use super::*;

    type OtherKem = DhP384HkdfSha384;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 48]).unwrap()
    }

    /// The AES round keys and the hash states of HKDF wipe themselves when they drop.
    #[test]
    fn the_cipher_and_the_hash_states_are_wiped_on_drop() {
        fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        wiped::<aes::Aes256>();
        wiped::<Sha384>();
        wiped::<sha2::Sha256>();
    }

    const INFO: &[u8] = b"triton-kbs/v1 handoff test info";
    const AAD: &[u8] = b"record hash";
    const PLAINTEXT: &[u8] = b"the state that moves";

    #[test]
    fn a_sealed_message_opens_only_with_its_key_info_and_aad() {
        let receiver = key(3);
        let sealed = seal(&receiver.public_key(), INFO, AAD, PLAINTEXT).unwrap();
        assert_eq!(sealed.len(), ENC_LEN + PLAINTEXT.len() + 16);
        let opened = open(&receiver, INFO, AAD, &sealed).unwrap();
        assert_eq!(opened.as_slice(), PLAINTEXT);
        assert!(open(&key(4), INFO, AAD, &sealed).is_err());
        assert!(open(&receiver, b"other info", AAD, &sealed).is_err());
        assert!(open(&receiver, INFO, b"other aad", &sealed).is_err());
        for at in [0, 1, ENC_LEN - 1, ENC_LEN, sealed.len() - 1] {
            let mut flipped = sealed.clone();
            flipped[at] ^= 1;
            assert!(open(&receiver, INFO, AAD, &flipped).is_err(), "byte {at}");
        }
        assert!(open(&receiver, INFO, AAD, &sealed[..ENC_LEN]).is_err());
        assert!(open(&receiver, INFO, AAD, &sealed[..ENC_LEN - 1]).is_err());
        assert!(open(&receiver, INFO, AAD, &[]).is_err());
        // Two seals of one message share no ephemeral key.
        let again = seal(&receiver.public_key(), INFO, AAD, PLAINTEXT).unwrap();
        assert_ne!(sealed[..ENC_LEN], again[..ENC_LEN]);
    }

    /// The `hpke` crate opens what this module seals, and this module opens what it seals.
    #[test]
    fn the_suite_matches_another_implementation() {
        let receiver = key(5);
        let other_secret =
            <OtherKem as hpke::Kem>::PrivateKey::from_bytes(&receiver.to_bytes()).unwrap();
        let other_public = OtherKem::sk_to_pk(&other_secret);
        assert_eq!(
            other_public.to_bytes().as_slice(),
            point(&receiver.public_key())
        );

        let sealed = seal(&receiver.public_key(), INFO, AAD, PLAINTEXT).unwrap();
        let (enc, ciphertext) = sealed.split_at(ENC_LEN);
        let enc = <OtherKem as hpke::Kem>::EncappedKey::from_bytes(enc).unwrap();
        let opened = hpke::single_shot_open::<AesGcm256, HkdfSha384, OtherKem>(
            &OpModeR::Base,
            &other_secret,
            &enc,
            INFO,
            ciphertext,
            AAD,
        )
        .unwrap();
        assert_eq!(opened, PLAINTEXT);

        let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha384, OtherKem>(
            &OpModeS::Base,
            &other_public,
            INFO,
            PLAINTEXT,
            AAD,
        )
        .unwrap();
        let sealed = [enc.to_bytes().as_slice(), &ciphertext].concat();
        let opened = open(&receiver, INFO, AAD, &sealed).unwrap();
        assert_eq!(opened.as_slice(), PLAINTEXT);
    }

    /// Known answer for fixed keys. A change to it is a change of the suite or the labels.
    #[test]
    fn known_answer() {
        let sealed = seal_with(&key(7), &key(9).public_key(), INFO, AAD, PLAINTEXT).unwrap();
        assert_eq!(hex::encode(&sealed[ENC_LEN..]), KNOWN_CIPHERTEXT);
        assert_eq!(
            open(&key(9), INFO, AAD, &sealed).unwrap().as_slice(),
            PLAINTEXT
        );
        assert_eq!(kem_suite(), b"KEM\x00\x11");
        assert_eq!(hpke_suite(), b"HPKE\x00\x11\x00\x02\x00\x02");
    }

    const KNOWN_CIPHERTEXT: &str =
        "740916cfc6a487116689efbd3ea6bb553c846aeac367e3a39ef991c0ed7c7530b430e35e";
}
