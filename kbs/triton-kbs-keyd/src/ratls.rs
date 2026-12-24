//! The KBS CA certificate and the RA-TLS leaf. The CA certificate is deterministic for a TMK and
//! epoch, so every instance with the same TMK serves the same pinned CA. The leaf carries a CMW
//! with the report, the VCEK chain and the binding doc. The leaf key belongs to the front: the
//! key holder sees its public half only.

use std::net::IpAddr;
use std::str::FromStr as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::ecdsa::{DerSignature, SigningKey};
use p384::elliptic_curve::Generate as _;
use p384::pkcs8::EncodePublicKey as _;
use p384::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore as _};
use sha2::{Digest as _, Sha256};
use triton_attest::ratls::OID_CMW;
use triton_attest::{BindingDoc, RaTlsEvidence, Roots, Vcek};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder as _, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{GeneralizedTime, Ia5String, OctetString, UtcTime};
use x509_cert::der::oid::AssociatedOid;
use x509_cert::der::{self, DateTime, Encode as _, EncodeValue, FixedTag, Length, Tag, Writer};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::ext::{Criticality, Extension, ToExtension as _};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

use crate::keys::DerivedKeys;
use crate::snp::ReportSource;
use crate::{Error, Result};

fn cert_err(e: impl std::fmt::Display) -> Error {
    Error::Certificate(e.to_string())
}

/// Fixed validity: the VM never trusts the host clock, so certificates do not expire by date.
fn validity() -> Result<Validity> {
    let start = DateTime::new(2026, 1, 1, 0, 0, 0).map_err(cert_err)?;
    let end = DateTime::new(9999, 12, 31, 23, 59, 59).map_err(cert_err)?;
    Ok(Validity::new(
        Time::UtcTime(UtcTime::from_date_time(start).map_err(cert_err)?),
        Time::GeneralTime(GeneralizedTime::from_date_time(end)),
    ))
}

/// Unpadded base64url of a key's DER SubjectPublicKeyInfo, as the binding doc carries it.
pub fn spki_b64(key: &SecretKey) -> Result<String> {
    let der = key.public_key().to_public_key_der().map_err(cert_err)?;
    Ok(URL_SAFE_NO_PAD.encode(der.as_bytes()))
}

fn spki(key: &SecretKey) -> Result<SubjectPublicKeyInfoOwned> {
    SubjectPublicKeyInfoOwned::from_key(&key.public_key()).map_err(cert_err)
}

/// A fresh random P-384 key from the system RNG.
pub fn random_key() -> Result<SecretKey> {
    SecretKey::try_generate().map_err(|e| Error::Certificate(format!("random key: {e}")))
}

/// The two certificate shapes the KBS issues. Both carry SKI, BasicConstraints and KeyUsage;
/// the leaf also carries AKI.
enum Profile {
    Root { subject: Name },
    Leaf { issuer: Name, subject: Name },
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, subject: &Name) -> Name {
        match self {
            Profile::Root { .. } => subject.clone(),
            Profile::Leaf { issuer, .. } => issuer.clone(),
        }
    }

    fn get_subject(&self) -> Name {
        match self {
            Profile::Root { subject } | Profile::Leaf { subject, .. } => subject.clone(),
        }
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut exts = Vec::new();
        exts.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subject, &exts)?);
        let (ca, usage) = match self {
            Profile::Root { .. } => (true, KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            Profile::Leaf { .. } => {
                let aki = AuthorityKeyIdentifier::try_from(issuer_spk)?;
                exts.push(aki.to_extension(subject, &exts)?);
                (
                    false,
                    KeyUsages::DigitalSignature | KeyUsages::NonRepudiation,
                )
            }
        };
        let basic = BasicConstraints {
            ca,
            path_len_constraint: None,
        };
        exts.push(basic.to_extension(subject, &exts)?);
        exts.push(KeyUsage(usage).to_extension(subject, &exts)?);
        Ok(exts)
    }
}

fn ca_name(epoch: u32) -> Result<Name> {
    Name::from_str(&format!("CN=Triton KBS CA e{epoch},O=Triton")).map_err(cert_err)
}

/// The self-signed KBS CA certificate, DER. Deterministic for a CA key and epoch.
pub fn ca_certificate(keys: &DerivedKeys) -> Result<Vec<u8>> {
    root_certificate(&keys.ca, keys.epoch)
}

fn root_certificate(ca: &SecretKey, epoch: u32) -> Result<Vec<u8>> {
    let signer = SigningKey::from(ca);
    let builder = CertificateBuilder::new(
        Profile::Root {
            subject: ca_name(epoch)?,
        },
        SerialNumber::from(u64::from(epoch) + 1),
        validity()?,
        spki(ca)?,
    )
    .map_err(cert_err)?;
    builder
        .build::<_, DerSignature>(&signer)
        .map_err(cert_err)?
        .to_der()
        .map_err(cert_err)
}

/// The CMW extension: `CMW ::= CHOICE { json UTF8String, ... }`, non-critical.
struct CmwExtension(String);

impl AssociatedOid for CmwExtension {
    const OID: der::oid::ObjectIdentifier = OID_CMW;
}

impl FixedTag for CmwExtension {
    const TAG: Tag = Tag::Utf8String;
}

impl EncodeValue for CmwExtension {
    fn value_len(&self) -> der::Result<Length> {
        Length::try_from(self.0.len())
    }

    fn encode_value(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(self.0.as_bytes())
    }
}

impl Criticality for CmwExtension {
    fn criticality(&self, _: &Name, _: &[Extension]) -> bool {
        false
    }
}

/// The names in the leaf's subjectAltName.
#[derive(Debug, Clone)]
pub struct ServerNames {
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
}

impl ServerNames {
    /// Parses IP addresses and lowercase DNS names separated by commas or whitespace. It
    /// rejects an empty list, duplicates, wildcards and names that are not plain LDH labels.
    pub fn parse(spec: &str) -> Result<Self> {
        let bad = |item: &str, why: &str| Error::Config(format!("server name {item:?}: {why}"));
        let mut names = Self {
            dns: Vec::new(),
            ips: Vec::new(),
        };
        for item in spec.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            if item.is_empty() {
                continue;
            }
            if let Ok(ip) = item.parse::<IpAddr>() {
                if names.ips.contains(&ip) {
                    return Err(bad(item, "duplicate"));
                }
                names.ips.push(ip);
                continue;
            }
            if item.len() > 253 {
                return Err(bad(item, "longer than 253 bytes"));
            }
            let label_ok = |l: &str| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            };
            if !item.split('.').all(label_ok) {
                return Err(bad(item, "not a lowercase DNS name or an IP address"));
            }
            if item
                .split('.')
                .next_back()
                .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(bad(item, "a numeric top label"));
            }
            if names.dns.iter().any(|d| d == item) {
                return Err(bad(item, "duplicate"));
            }
            names.dns.push(item.to_owned());
        }
        if names.dns.is_empty() && names.ips.is_empty() {
            return Err(Error::Config("no server names".into()));
        }
        Ok(names)
    }

    /// The names of the series `label`: each template in `templates` with the label filled in.
    /// Every template holds the placeholder, so a leaf names its own series only.
    pub fn for_series(templates: &str, label: &str) -> Result<Self> {
        Self::filled(templates, |t| triton_attest::series::host_name(t, label))
    }

    /// The names of a VM in receive mode, which holds no series. No label gives these names.
    pub fn for_receive(templates: &str) -> Result<Self> {
        Self::filled(templates, triton_attest::series::receive_name)
    }

    fn filled(
        templates: &str,
        fill: impl Fn(&str) -> triton_attest::Result<String>,
    ) -> Result<Self> {
        let names: Vec<String> = templates
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|t| !t.is_empty())
            .map(|t| fill(t).map_err(|e| Error::Config(e.to_string())))
            .collect::<Result<_>>()?;
        Self::parse(&names.join(" "))
    }

    /// The first DNS name: the audience of a writer ticket for this series.
    pub fn audience(&self) -> Result<&str> {
        let first = self.dns.first();
        first
            .map(String::as_str)
            .ok_or_else(|| Error::Config("the server names hold no DNS name".into()))
    }
}

/// The key holder's leaf issuer for one boot: the CA key, the per-boot HPKE key and every
/// binding doc field except the leaf key. Its chain position is generation 0 with no grants
/// and the genesis hash as the chain head, unless [`Issuer::with_chain`] sets another.
pub struct Issuer {
    ca: SecretKey,
    epoch: u32,
    /// The HPKE key (DHKEM(P-384, HKDF-SHA384), RFC 9180) a handoff peer seals TMK to. It stays in the key holder.
    pub hpke_key: SecretKey,
    hpke_pub: String,
    token_pub: String,
    reg_pub: String,
    ca_pub: String,
    ca_der: Vec<u8>,
    release: String,
    chain: std::sync::Arc<crate::handoff::Chain>,
    names: ServerNames,
}

/// One issued leaf with the binding doc and the report that tie it to this VM.
pub struct Issued {
    pub binding: BindingDoc,
    pub binding_json: Vec<u8>,
    /// `REPORT_DATA` of the report in the leaf: the binding doc hash.
    pub binding_hash: [u8; 64],
    pub ca_der: Vec<u8>,
    pub leaf_der: Vec<u8>,
    /// The report and VCEK in the leaf, with REPORT_DATA = the binding doc hash.
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
}

impl Issuer {
    /// Takes the CA key of `keys` and makes the per-boot HPKE key.
    pub fn new(
        keys: &DerivedKeys,
        state_version: u64,
        genesis_hash: &[u8; 64],
        release: &str,
        names: &ServerNames,
    ) -> Result<Self> {
        let hpke_key = random_key()?;
        Ok(Self {
            ca: keys.ca.clone(),
            epoch: keys.epoch,
            hpke_pub: spki_b64(&hpke_key)?,
            hpke_key,
            token_pub: spki_b64(&keys.token)?,
            reg_pub: spki_b64(&keys.registry)?,
            ca_pub: spki_b64(&keys.ca)?,
            ca_der: ca_certificate(keys)?,
            release: release.to_owned(),
            chain: std::sync::Arc::new(crate::handoff::Chain {
                generation: 0,
                version: state_version.into(),
                grants: 0.into(),
                head: *genesis_hash,
            }),
            names: names.clone(),
        })
    }

    /// The same issuer at the chain position `chain`. The sender raises its counts, and each
    /// leaf carries the counts at its issue.
    pub fn with_chain(mut self, chain: std::sync::Arc<crate::handoff::Chain>) -> Self {
        self.chain = chain;
        self
    }

    /// The self-signed KBS CA certificate, DER.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// The state version that a leaf issued now names.
    pub fn state_version(&self) -> u64 {
        self.chain.version.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Builds the binding doc for `leaf`, gets a report that binds it, and signs the RA-TLS leaf.
    /// The caller supplies only the public key; every certificate and binding field comes from
    /// this issuer. `roots` must accept this chip's VCEK; production passes [`Roots::pinned`].
    pub fn issue(
        &self,
        leaf: &PublicKey,
        reports: &dyn ReportSource,
        roots: &Roots,
    ) -> Result<Issued> {
        let leaf_spki = SubjectPublicKeyInfoOwned::from_key(leaf).map_err(cert_err)?;
        self.issue_for(leaf_spki, reports, roots)
    }

    /// [`Issuer::issue`] for an encoded key. Only [`Issuer::issue`] and tests call it.
    pub(crate) fn issue_for(
        &self,
        leaf_spki: SubjectPublicKeyInfoOwned,
        reports: &dyn ReportSource,
        roots: &Roots,
    ) -> Result<Issued> {
        let spki_der = leaf_spki.to_der().map_err(cert_err)?;
        let binding = BindingDoc {
            v: 1,
            tls_spki_sha256: hex::encode(Sha256::digest(&spki_der)),
            hpke_pub: self.hpke_pub.clone(),
            token_pub: self.token_pub.clone(),
            reg_pub: self.reg_pub.clone(),
            ca_pub: self.ca_pub.clone(),
            release: self.release.clone(),
            host_data: 0,
            state_version: self.state_version(),
            ca_epoch: self.epoch,
            generation: self.chain.generation,
            chain_head: hex::encode(self.chain.head),
            grants: self.chain.grants.load(std::sync::atomic::Ordering::SeqCst),
            handoff_authority: hex::encode(triton_attest::authority::descriptor().hash()?),
        };
        let binding_json = binding.canonical_json()?;
        let binding_hash = binding.report_data()?;
        let evidence = reports.report(&binding_hash)?;

        // Check our own VCEK and fetch the matching ASK and ARK for the CMW.
        let product = Vcek::from_der(&evidence.vcek)?.chain_to(roots)?;
        let (ark, ask) = roots.chain_der(product)?;
        let cmw = RaTlsEvidence {
            report: evidence.report.clone(),
            vcek: evidence.vcek.clone(),
            ask: Some(ask),
            ark: Some(ark),
            binding: binding_json.clone(),
        }
        .to_cmw_json();

        let leaf_der = sign_leaf(&self.ca, self.epoch, &self.names, leaf_spki, Some(cmw))?;

        Ok(Issued {
            binding,
            binding_json,
            binding_hash,
            ca_der: self.ca_der.clone(),
            leaf_der,
            report: evidence.report,
            vcek: evidence.vcek,
        })
    }
}

/// Signs a leaf for `leaf_spki` and `names` with `ca`. `cmw` is the RA-TLS evidence, if any.
fn sign_leaf(
    ca: &SecretKey,
    epoch: u32,
    names: &ServerNames,
    leaf_spki: SubjectPublicKeyInfoOwned,
    cmw: Option<String>,
) -> Result<Vec<u8>> {
    let mut serial = [0u8; 16];
    OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let signer = SigningKey::from(ca);
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: ca_name(epoch)?,
            subject: Name::from_str("CN=Triton KBS,O=Triton").map_err(cert_err)?,
        },
        SerialNumber::new(&serial).map_err(cert_err)?,
        validity()?,
        leaf_spki,
    )
    .map_err(cert_err)?;
    let mut san = Vec::new();
    for dns in &names.dns {
        san.push(GeneralName::DnsName(
            Ia5String::new(dns.as_str()).map_err(cert_err)?,
        ));
    }
    for ip in &names.ips {
        let octets = match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        san.push(GeneralName::IpAddress(
            OctetString::new(octets).map_err(cert_err)?,
        ));
    }
    builder
        .add_extension(&SubjectAltName(san))
        .map_err(cert_err)?;
    if let Some(cmw) = cmw {
        builder
            .add_extension(&CmwExtension(cmw))
            .map_err(cert_err)?;
    }
    builder
        .build::<_, DerSignature>(&signer)
        .map_err(cert_err)?
        .to_der()
        .map_err(cert_err)
}

/// The leaf signer of a VM in receive mode. Its CA key is random and lives for one boot. The
/// leaf carries no evidence: every handoff message is attested or sealed on its own.
pub struct Unattested {
    ca: SecretKey,
    ca_der: Vec<u8>,
    names: ServerNames,
}

impl Unattested {
    pub fn new(names: &ServerNames) -> Result<Self> {
        let ca = random_key()?;
        Ok(Self {
            ca_der: root_certificate(&ca, 0)?,
            ca,
            names: names.clone(),
        })
    }

    /// The leaf and the CA certificate for `leaf`, DER.
    pub fn issue(&self, leaf: &PublicKey) -> Result<(Vec<u8>, Vec<u8>)> {
        let spki = SubjectPublicKeyInfoOwned::from_key(leaf).map_err(cert_err)?;
        let leaf_der = sign_leaf(&self.ca, 0, &self.names, spki, None)?;
        Ok((leaf_der, self.ca_der.clone()))
    }
}
