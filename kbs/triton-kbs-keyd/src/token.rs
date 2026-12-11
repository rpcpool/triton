//! The attestation-token signer. Trustee's AS signs EAR tokens with `token p384 e<epoch>` and the KBS
//! trusts only its self-signed certificate. Both files live on tmpfs and are rewritten each boot.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use p384::SecretKey;
use p384::ecdsa::{DerSignature, SigningKey};
use p384::pkcs8::{EncodePrivateKey as _, LineEnding};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder as _, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{GeneralizedTime, UtcTime};
use x509_cert::der::{DateTime, Encode as _, EncodePem as _};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

use crate::keys::DerivedKeys;
use crate::{Error, Result};

/// The signer key file that `as.json` names.
pub const KEY_FILE: &str = "token.key";
/// The signer certificate file that `as.json` and `kbs.toml` name.
pub const CERT_FILE: &str = "token.crt";

fn cert_err(e: impl std::fmt::Display) -> Error {
    Error::Certificate(e.to_string())
}

/// A self-signed certificate with no extensions, so it can sign nothing but itself.
pub(crate) struct SelfSigned(pub(crate) Name);

impl BuilderProfile for SelfSigned {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.0.clone()
    }

    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        _: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// The token certificate, DER. Fixed serial and validity: the VM has no trusted clock.
pub fn certificate(keys: &DerivedKeys) -> Result<Vec<u8>> {
    self_signed(&keys.token, keys.epoch)
}

pub(crate) fn subject(epoch: u32) -> Result<SelfSigned> {
    let name = Name::from_str(&format!("CN=triton-kbs token e{epoch}")).map_err(cert_err)?;
    Ok(SelfSigned(name))
}

pub(crate) fn validity() -> Result<Validity> {
    let start = DateTime::new(1970, 1, 1, 0, 0, 0).map_err(cert_err)?;
    let end = DateTime::new(9999, 12, 31, 23, 59, 59).map_err(cert_err)?;
    Ok(Validity::new(
        Time::UtcTime(UtcTime::from_date_time(start).map_err(cert_err)?),
        Time::GeneralTime(GeneralizedTime::from_date_time(end)),
    ))
}

/// A token certificate for any P-384 key and epoch, DER.
pub fn self_signed(key: &SecretKey, epoch: u32) -> Result<Vec<u8>> {
    let spki = SubjectPublicKeyInfoOwned::from_key(&key.public_key()).map_err(cert_err)?;
    CertificateBuilder::new(subject(epoch)?, SerialNumber::from(1u64), validity()?, spki)
        .map_err(cert_err)?
        .build::<_, DerSignature>(&SigningKey::from(key))
        .map_err(cert_err)?
        .to_der()
        .map_err(cert_err)
}

/// The token certificate as PEM.
pub fn certificate_pem(keys: &DerivedKeys) -> Result<String> {
    let der = certificate(keys)?;
    let cert =
        <x509_cert::Certificate as x509_cert::der::Decode>::from_der(&der).map_err(cert_err)?;
    cert.to_pem(x509_cert::der::pem::LineEnding::LF)
        .map_err(cert_err)
}

/// The token key as PKCS#8 PEM, the form Trustee's AS reads.
pub fn key_pem(keys: &DerivedKeys) -> Result<Zeroizing<String>> {
    keys.token.to_pkcs8_pem(LineEnding::LF).map_err(cert_err)
}

/// Writes the key for root and group `gid` (0440) and the public certificate (0444) into `dir`.
pub fn write(dir: &Path, keys: &DerivedKeys, gid: u32) -> Result<[PathBuf; 2]> {
    let io = |p: &Path| {
        let p = p.display().to_string();
        move |e| Error::Io(p, e)
    };
    fs::create_dir_all(dir).map_err(io(dir))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(io(dir))?;
    let key = dir.join(KEY_FILE);
    let cert = dir.join(CERT_FILE);
    let _ = fs::remove_file(&key);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key)
        .map_err(io(&key))?;
    file.write_all(key_pem(keys)?.as_bytes())
        .map_err(io(&key))?;
    crate::confine::share_with(&key, gid, 0o440)?;
    let _ = fs::remove_file(&cert);
    fs::write(&cert, certificate_pem(keys)?).map_err(io(&cert))?;
    fs::set_permissions(&cert, fs::Permissions::from_mode(0o444)).map_err(io(&cert))?;
    Ok([key, cert])
}

#[cfg(test)]
mod tests {
    use p384::pkcs8::DecodePrivateKey as _;
    use sha2::{Digest as _, Sha256};
    use x509_cert::Certificate;
    use x509_cert::der::{Decode as _, DecodePem as _};

    use super::*;
    use crate::ratls::spki_b64;

    #[test]
    fn the_certificate_is_deterministic_and_self_signed() {
        let keys = DerivedKeys::derive(&[7u8; 32], 0);
        let der = certificate(&keys).unwrap();
        assert_eq!(
            der,
            certificate(&DerivedKeys::derive(&[7u8; 32], 0)).unwrap()
        );
        assert_ne!(
            der,
            certificate(&DerivedKeys::derive(&[7u8; 32], 1)).unwrap()
        );
        // A known answer, so a changed name, serial or validity cannot slip through.
        assert_eq!(hex::encode(&Sha256::digest(&der)[..8]), "0f9a0e3a81ea825b");
        let cert = Certificate::from_der(&der).unwrap();
        let tbs = cert.tbs_certificate();
        assert_eq!(tbs.subject().to_string(), "CN=triton-kbs token e0");
        assert_eq!(tbs.issuer(), tbs.subject());
        assert_eq!(tbs.serial_number(), &SerialNumber::from(1u64));
        assert!(tbs.extensions().is_none_or(|e| e.is_empty()));
        let pem = certificate_pem(&keys).unwrap();
        assert_eq!(Certificate::from_pem(&pem).unwrap(), cert);
    }

    #[test]
    fn the_key_is_the_published_token_key() {
        let tmk = [7u8; 32];
        let keys = DerivedKeys::derive(&tmk, 0);
        let doc = crate::boot::genesis_doc(&tmk, "kbs-v0.0.0-test", "a").unwrap();
        let pem = key_pem(&keys).unwrap();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let key = p384::SecretKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(spki_b64(&key).unwrap(), doc.token_pub);
        let cert = Certificate::from_der(&certificate(&keys).unwrap()).unwrap();
        let spki = cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .unwrap();
        assert_eq!(
            base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, spki),
            doc.token_pub
        );
    }

    #[test]
    fn write_keeps_the_key_private() {
        let dir = std::env::temp_dir().join(format!("token-write-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let keys = DerivedKeys::derive(&[7u8; 32], 0);
        fs::create_dir_all(&dir).unwrap();
        let gid = std::os::unix::fs::MetadataExt::gid(&fs::metadata(&dir).unwrap());
        let [key, cert] = write(&dir, &keys, gid).unwrap();
        // A second boot's write replaces both files.
        write(&dir, &keys, gid).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o755);
        assert_eq!(mode(&key), 0o440);
        assert_eq!(mode(&cert), 0o444);
        assert_eq!(fs::read_to_string(&key).unwrap(), *key_pem(&keys).unwrap());
        assert_eq!(
            fs::read_to_string(&cert).unwrap(),
            certificate_pem(&keys).unwrap()
        );
        fs::remove_dir_all(&dir).unwrap();
    }
}
