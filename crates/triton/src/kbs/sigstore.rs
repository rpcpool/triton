//! Offline check of a cosign keyless bundle (`*.sigstore.json`) over a blob, against the pinned
//! Sigstore public-good Fulcio intermediate and Rekor key. It accepts Rekor v1 `hashedrekord`
//! entries with a signed entry timestamp and an inclusion proof to a signed checkpoint.

use anyhow::{Context as _, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;
use x509_cert::der::asn1::{ObjectIdentifier, Utf8StringRef};
use x509_cert::der::{Decode as _, DecodePem as _, Encode as _};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

/// The Fulcio intermediate `O=sigstore.dev, CN=sigstore-intermediate`, from the Sigstore trusted root.
const FULCIO_INTERMEDIATE: &[u8] = include_bytes!("sigstore/fulcio-intermediate.der");
/// The Fulcio root that signed the intermediate. Only a test uses it.
#[cfg(test)]
const FULCIO_ROOT: &[u8] = include_bytes!("sigstore/fulcio-root.der");
/// The `rekor.sigstore.dev` log key, DER SubjectPublicKeyInfo.
const REKOR_KEY: &[u8] = include_bytes!("sigstore/rekor.der");

/// The OIDC issuer that GitHub Actions workflows sign with.
pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// Fulcio's OIDC issuer extension, a DER UTF8String, and its legacy raw-string form.
const OID_ISSUER_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
const OID_ISSUER_V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");
/// The largest bundle the parser reads.
pub const MAX_BUNDLE_LEN: usize = 64 * 1024;

/// The trust material a bundle must chain to.
pub struct Trust<'a> {
    pub intermediate_der: &'a [u8],
    pub rekor_spki_der: &'a [u8],
}

impl Trust<'static> {
    pub fn pinned() -> Self {
        Self {
            intermediate_der: FULCIO_INTERMEDIATE,
            rekor_spki_der: REKOR_KEY,
        }
    }
}

/// Who must have signed: a SAN URI or email in the Fulcio certificate, and its OIDC issuer.
pub struct Identity<'a> {
    pub san: &'a str,
    pub issuer: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    verification_material: Material,
    message_signature: MessageSignature,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Material {
    certificate: Option<RawBytes>,
    x509_certificate_chain: Option<Chain>,
    #[serde(default)]
    tlog_entries: Vec<TlogEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawBytes {
    raw_bytes: String,
}

#[derive(Deserialize)]
struct Chain {
    certificates: Vec<RawBytes>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlogEntry {
    log_index: String,
    log_id: LogId,
    kind_version: KindVersion,
    integrated_time: String,
    inclusion_promise: Option<Promise>,
    inclusion_proof: Option<Proof>,
    canonicalized_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogId {
    key_id: String,
}

#[derive(Deserialize)]
struct KindVersion {
    kind: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Promise {
    signed_entry_timestamp: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    log_index: String,
    root_hash: String,
    tree_size: String,
    hashes: Vec<String>,
    checkpoint: Checkpoint,
}

#[derive(Deserialize)]
struct Checkpoint {
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessageSignature {
    message_digest: MessageDigest,
    signature: String,
}

#[derive(Deserialize)]
struct MessageDigest {
    algorithm: String,
    digest: String,
}

/// The `hashedrekord` v0.0.1 body that Rekor logged.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HashedRekord {
    api_version: String,
    kind: String,
    spec: HashedRekordSpec,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HashedRekordSpec {
    data: HrData,
    signature: HrSignature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HrData {
    hash: HrHash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HrHash {
    algorithm: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HrSignature {
    content: String,
    public_key: HrKey,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HrKey {
    content: String,
}

fn b64(s: &str, what: &str) -> anyhow::Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .with_context(|| format!("{what} is not base64"))
}

fn int(s: &str, what: &str) -> anyhow::Result<u64> {
    s.parse()
        .with_context(|| format!("{what} is not an integer"))
}

/// Verifies that `bundle_json` is a valid signature over `blob` by `identity`, logged in Rekor.
pub fn verify_blob(
    blob: &[u8],
    bundle_json: &[u8],
    identity: &Identity<'_>,
    trust: &Trust<'_>,
) -> anyhow::Result<()> {
    ensure!(
        bundle_json.len() <= MAX_BUNDLE_LEN,
        "the bundle is larger than {MAX_BUNDLE_LEN} bytes"
    );
    let bundle: Bundle = serde_json::from_slice(bundle_json).context("parse the bundle")?;
    ensure!(
        matches!(
            bundle.media_type.as_str(),
            "application/vnd.dev.sigstore.bundle.v0.3+json"
                | "application/vnd.dev.sigstore.bundle+json;version=0.2"
                | "application/vnd.dev.sigstore.bundle+json;version=0.3"
        ),
        "unknown bundle media type {}",
        bundle.media_type
    );
    let material = &bundle.verification_material;
    let leaf_der = match (&material.certificate, &material.x509_certificate_chain) {
        (Some(c), _) => b64(&c.raw_bytes, "the certificate")?,
        (None, Some(chain)) => b64(
            &chain
                .certificates
                .first()
                .context("the bundle certificate chain is empty")?
                .raw_bytes,
            "the certificate",
        )?,
        (None, None) => bail!("the bundle holds no certificate"),
    };
    let leaf = Certificate::from_der(&leaf_der).context("parse the signing certificate")?;
    check_issued_by_intermediate(&leaf, trust.intermediate_der)?;
    check_identity(&leaf, identity)?;
    let leaf_key = p256_key(&leaf)?;

    // The signature over the blob.
    let digest: [u8; 32] = Sha256::digest(blob).into();
    let md = &bundle.message_signature.message_digest;
    ensure!(
        md.algorithm == "SHA2_256",
        "unknown digest algorithm {}",
        md.algorithm
    );
    ensure!(
        b64(&md.digest, "the message digest")? == digest,
        "the bundle signs another file"
    );
    let signature = b64(&bundle.message_signature.signature, "the signature")?;
    verify_p256(&leaf_key, blob, &signature).context("the signature over the file")?;

    // The Rekor entry.
    let [entry] = material.tlog_entries.as_slice() else {
        bail!("the bundle must hold exactly one Rekor entry");
    };
    let rekor_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&spki_point(trust.rekor_spki_der)?)
        .context("the Rekor key")?;
    verify_entry(
        entry, &leaf, &leaf_der, &digest, &signature, &rekor_key, trust,
    )
}

fn verify_entry(
    entry: &TlogEntry,
    leaf: &Certificate,
    leaf_der: &[u8],
    digest: &[u8; 32],
    signature: &[u8],
    rekor_key: &p256::ecdsa::VerifyingKey,
    trust: &Trust<'_>,
) -> anyhow::Result<()> {
    ensure!(
        entry.kind_version.kind == "hashedrekord" && entry.kind_version.version == "0.0.1",
        "unsupported Rekor entry {} {}",
        entry.kind_version.kind,
        entry.kind_version.version
    );
    let log_id: [u8; 32] = Sha256::digest(trust.rekor_spki_der).into();
    ensure!(
        b64(&entry.log_id.key_id, "the log ID")? == log_id,
        "the Rekor entry comes from another log"
    );
    let body = b64(&entry.canonicalized_body, "the Rekor body")?;
    let rekord: HashedRekord = serde_json::from_slice(&body).context("parse the Rekor body")?;
    ensure!(
        rekord.api_version == "0.0.1" && rekord.kind == "hashedrekord",
        "the Rekor body is not a hashedrekord 0.0.1"
    );
    ensure!(
        rekord.spec.data.hash.algorithm == "sha256"
            && rekord.spec.data.hash.value == hex::encode(digest),
        "the Rekor entry logs another file"
    );
    ensure!(
        b64(&rekord.spec.signature.content, "the logged signature")? == signature,
        "the Rekor entry logs another signature"
    );
    let pem = b64(&rekord.spec.signature.public_key.content, "the logged key")?;
    let logged = Certificate::from_pem(&pem).context("parse the logged certificate")?;
    ensure!(
        logged.to_der()? == leaf_der,
        "the Rekor entry logs another certificate"
    );

    // The signed entry timestamp puts the signature inside the certificate's 10-minute life.
    let log_index = int(&entry.log_index, "logIndex")?;
    let integrated = int(&entry.integrated_time, "integratedTime")?;
    let promise = entry
        .inclusion_promise
        .as_ref()
        .context("the Rekor entry has no signed entry timestamp")?;
    let set = format!(
        r#"{{"body":"{}","integratedTime":{integrated},"logID":"{}","logIndex":{log_index}}}"#,
        entry.canonicalized_body,
        hex::encode(Sha256::digest(trust.rekor_spki_der))
    );
    verify_p256(
        rekor_key,
        set.as_bytes(),
        &b64(
            &promise.signed_entry_timestamp,
            "the signed entry timestamp",
        )?,
    )
    .context("the Rekor signed entry timestamp")?;
    let validity = leaf.tbs_certificate().validity();
    let not_before = validity.not_before.to_unix_duration().as_secs();
    let not_after = validity.not_after.to_unix_duration().as_secs();
    ensure!(
        (not_before..=not_after).contains(&integrated),
        "Rekor logged the signature outside the certificate's validity"
    );

    // The inclusion proof to a checkpoint that the log signed.
    let proof = entry
        .inclusion_proof
        .as_ref()
        .context("the Rekor entry has no inclusion proof")?;
    let index = int(&proof.log_index, "the proof logIndex")?;
    let size = int(&proof.tree_size, "the proof treeSize")?;
    let root: [u8; 32] = b64(&proof.root_hash, "the root hash")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("the root hash is not 32 bytes"))?;
    let path = proof
        .hashes
        .iter()
        .map(|h| {
            b64(h, "a proof hash")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("a proof hash is not 32 bytes"))
        })
        .collect::<anyhow::Result<Vec<[u8; 32]>>>()?;
    let mut leaf_hash = Sha256::new_with_prefix([0u8]);
    leaf_hash.update(&body);
    check_inclusion(leaf_hash.finalize().into(), index, size, &path, &root)?;
    check_checkpoint(&proof.checkpoint.envelope, size, &root, rekor_key)
}

/// RFC 9162 section 2.1.3.2: the audit path from the leaf hash at `index` gives `root`.
pub fn check_inclusion(
    leaf: [u8; 32],
    index: u64,
    size: u64,
    path: &[[u8; 32]],
    root: &[u8; 32],
) -> anyhow::Result<()> {
    ensure!(index < size, "the proof index is outside the tree");
    let node = |l: &[u8; 32], r: &[u8; 32]| -> [u8; 32] {
        let mut h = Sha256::new_with_prefix([1u8]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    };
    let (mut f, mut s, mut r) = (index, size - 1, leaf);
    for p in path {
        ensure!(s != 0, "the inclusion proof is too long");
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    ensure!(
        s == 0 && r == *root,
        "the inclusion proof does not reach the root"
    );
    Ok(())
}

/// Checks a signed note checkpoint: its size and root, and one signature by the log key.
fn check_checkpoint(
    envelope: &str,
    size: u64,
    root: &[u8; 32],
    key: &p256::ecdsa::VerifyingKey,
) -> anyhow::Result<()> {
    let (text, signatures) = envelope
        .split_once("\n\n")
        .context("the checkpoint has no signature")?;
    let note = format!("{text}\n");
    let mut lines = text.lines();
    let _origin = lines.next().context("the checkpoint has no origin")?;
    ensure!(
        lines.next() == Some(size.to_string().as_str()),
        "the checkpoint names another tree size"
    );
    ensure!(
        lines
            .next()
            .map(|l| b64(l, "the checkpoint root"))
            .transpose()?
            == Some(root.to_vec()),
        "the checkpoint names another root"
    );
    let signed = signatures.lines().any(|line| {
        let Some(sig) = line
            .strip_prefix("\u{2014} ")
            .and_then(|l| l.rsplit_once(' '))
            .and_then(|(_, s)| STANDARD.decode(s).ok())
        else {
            return false;
        };
        sig.len() > 4 && verify_p256(key, note.as_bytes(), &sig[4..]).is_ok()
    });
    ensure!(signed, "the log key did not sign the checkpoint");
    Ok(())
}

fn verify_p256(key: &p256::ecdsa::VerifyingKey, msg: &[u8], der_sig: &[u8]) -> anyhow::Result<()> {
    use p256::ecdsa::signature::Verifier as _;
    let sig = p256::ecdsa::DerSignature::try_from(der_sig).context("not a DER ECDSA signature")?;
    key.verify(msg, &sig).context("bad signature")
}

/// The raw EC point of a DER SubjectPublicKeyInfo.
fn spki_point(der: &[u8]) -> anyhow::Result<Vec<u8>> {
    let spki =
        x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(der).context("parse the SPKI")?;
    Ok(spki
        .subject_public_key
        .as_bytes()
        .context("the key has unused bits")?
        .to_vec())
}

/// The certificate's P-256 key. Fulcio certificates for cosign hold one.
fn p256_key(cert: &Certificate) -> anyhow::Result<p256::ecdsa::VerifyingKey> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
    ensure!(
        spki.algorithm.oid == EC_PUBLIC_KEY && curve == Some(P256),
        "the signing key is not a P-256 key"
    );
    let point = spki
        .subject_public_key
        .as_bytes()
        .context("the key has unused bits")?;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(point).context("the signing key")
}

/// Checks that the pinned Fulcio intermediate, a P-384 key, signed `cert`.
fn check_issued_by_intermediate(cert: &Certificate, intermediate_der: &[u8]) -> anyhow::Result<()> {
    use p384::ecdsa::signature::Verifier as _;
    let ca = Certificate::from_der(intermediate_der).context("parse the Fulcio intermediate")?;
    ensure!(
        cert.tbs_certificate().issuer() == ca.tbs_certificate().subject(),
        "the signing certificate does not come from the Fulcio intermediate"
    );
    ensure!(
        cert.signature_algorithm().oid == ECDSA_SHA384,
        "the signing certificate is not signed with ECDSA SHA-384"
    );
    let point = ca
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .context("the Fulcio key has unused bits")?;
    let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(point).context("the Fulcio key")?;
    let sig = cert
        .signature()
        .as_bytes()
        .context("the certificate signature has unused bits")?;
    let sig = p384::ecdsa::DerSignature::try_from(sig).context("the certificate signature")?;
    key.verify(&cert.tbs_certificate().to_der()?, &sig)
        .context("the Fulcio intermediate did not sign the signing certificate")
}

/// Checks the SAN and the OIDC issuer of a Fulcio certificate.
fn check_identity(cert: &Certificate, identity: &Identity<'_>) -> anyhow::Result<()> {
    let tbs = cert.tbs_certificate();
    let (_, san) = tbs
        .get_extension::<SubjectAltName>()
        .context("parse the subjectAltName")?
        .context("the signing certificate has no subjectAltName")?;
    let names: Vec<String> = san
        .0
        .iter()
        .filter_map(|n| match n {
            GeneralName::UniformResourceIdentifier(u) => Some(u.as_str().to_owned()),
            GeneralName::Rfc822Name(e) => Some(e.as_str().to_owned()),
            _ => None,
        })
        .collect();
    ensure!(
        names.iter().any(|n| n == identity.san),
        "the file was signed by {names:?}, not {}",
        identity.san
    );
    let mut issuer = None;
    for ext in tbs.extensions().into_iter().flatten() {
        let value = ext.extn_value.as_bytes();
        if ext.extn_id == OID_ISSUER_V2 {
            issuer = Some(
                Utf8StringRef::from_der(value)
                    .context("the OIDC issuer extension")?
                    .as_str()
                    .to_owned(),
            );
            break;
        }
        if ext.extn_id == OID_ISSUER_V1 {
            issuer = Some(String::from_utf8(value.to_vec()).context("the OIDC issuer")?);
        }
    }
    ensure!(
        issuer.as_deref() == Some(identity.issuer),
        "the signing certificate names the OIDC issuer {issuer:?}, not {}",
        identity.issuer
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLOB: &[u8] = include_bytes!("testdata/sigstore/cosign_checksums.txt");
    const BUNDLE: &[u8] = include_bytes!("testdata/sigstore/cosign_checksums.txt.sigstore.json");
    const SIGNER: Identity<'static> = Identity {
        san: "keyless@projectsigstore.iam.gserviceaccount.com",
        issuer: "https://accounts.google.com",
    };

    fn edited(f: impl Fn(&mut serde_json::Value)) -> Vec<u8> {
        let mut v: serde_json::Value = serde_json::from_slice(BUNDLE).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    fn err(blob: &[u8], bundle: &[u8], id: &Identity<'_>) -> String {
        format!(
            "{:#}",
            verify_blob(blob, bundle, id, &Trust::pinned()).unwrap_err()
        )
    }

    #[test]
    fn a_real_cosign_bundle_verifies() {
        verify_blob(BLOB, BUNDLE, &SIGNER, &Trust::pinned()).unwrap();
    }

    #[test]
    fn the_pinned_root_signed_the_intermediate() {
        use p384::ecdsa::signature::Verifier as _;
        let root = Certificate::from_der(FULCIO_ROOT).unwrap();
        let ca = Certificate::from_der(FULCIO_INTERMEDIATE).unwrap();
        let point = root
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .as_bytes()
            .unwrap()
            .to_vec();
        let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        let sig = p384::ecdsa::DerSignature::try_from(ca.signature().as_bytes().unwrap()).unwrap();
        key.verify(&ca.tbs_certificate().to_der().unwrap(), &sig)
            .unwrap();
    }

    #[test]
    fn another_file_or_signer_fails() {
        let mut blob = BLOB.to_vec();
        blob[0] ^= 1;
        assert!(err(&blob, BUNDLE, &SIGNER).contains("another file"));
        let other = Identity {
            san: "https://github.com/rpcpool/triton/.github/workflows/kbs-release.yml@refs/tags/kbs-v0.1.0",
            issuer: GITHUB_ACTIONS_ISSUER,
        };
        assert!(err(BLOB, BUNDLE, &other).contains("signed by"));
        let issuer = Identity {
            issuer: GITHUB_ACTIONS_ISSUER,
            ..SIGNER
        };
        assert!(err(BLOB, BUNDLE, &issuer).contains("OIDC issuer"));
    }

    #[test]
    fn tampered_bundles_fail() {
        let entry = "/verificationMaterial/tlogEntries/0";
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                edited(|v| {
                    let s = v.pointer_mut(&format!("{entry}/integratedTime")).unwrap();
                    *s = "1795643514".into();
                }),
                "signed entry timestamp",
            ),
            (
                edited(|v| {
                    v.pointer_mut(&format!("{entry}/inclusionProof/hashes"))
                        .unwrap()
                        .as_array_mut()
                        .unwrap()
                        .pop();
                }),
                "inclusion proof",
            ),
            (
                edited(|v| {
                    let e = v.pointer_mut(entry).unwrap().as_object_mut().unwrap();
                    e.remove("inclusionProof");
                }),
                "inclusion proof",
            ),
            (
                edited(|v| {
                    let e = v.pointer_mut(entry).unwrap().as_object_mut().unwrap();
                    e.remove("inclusionPromise");
                }),
                "signed entry timestamp",
            ),
            (
                edited(|v| {
                    let c = v
                        .pointer_mut(&format!("{entry}/inclusionProof/checkpoint/envelope"))
                        .unwrap();
                    let s = c.as_str().unwrap().replacen('\u{2014}', "-", 1);
                    *c = s.into();
                }),
                "checkpoint",
            ),
            (
                edited(|v| {
                    let s = v.pointer_mut("/messageSignature/signature").unwrap();
                    *s = "MEUCIQCmvDUmdw+Lp74Sa1ieQc1y3HPWIf7BTTzNqA03NO7fOwIgKWQVKa0kuI+vtO9P6xVdTAcVidsIrwh7MF+DWjk9gKA=".into();
                }),
                "signature over the file",
            ),
            (
                edited(|v| {
                    v.pointer_mut("/verificationMaterial/tlogEntries")
                        .unwrap()
                        .as_array_mut()
                        .unwrap()
                        .clear();
                }),
                "exactly one Rekor entry",
            ),
        ];
        for (bundle, want) in cases {
            let e = err(BLOB, &bundle, &SIGNER);
            assert!(e.contains(want), "{want}: {e}");
        }
    }

    #[test]
    fn another_intermediate_or_log_fails() {
        let trust = Trust {
            intermediate_der: FULCIO_ROOT,
            rekor_spki_der: REKOR_KEY,
        };
        assert!(verify_blob(BLOB, BUNDLE, &SIGNER, &trust).is_err());
        let key = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let spki = {
            use p256::pkcs8::EncodePublicKey as _;
            key.verifying_key().to_public_key_der().unwrap()
        };
        let trust = Trust {
            intermediate_der: FULCIO_INTERMEDIATE,
            rekor_spki_der: spki.as_bytes(),
        };
        let e = format!(
            "{:#}",
            verify_blob(BLOB, BUNDLE, &SIGNER, &trust).unwrap_err()
        );
        assert!(e.contains("another log"), "{e}");
    }

    #[test]
    fn inclusion_proofs_follow_rfc_9162() {
        let h = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
        let leaf = |d: &[u8]| h(&[&[0u8][..], d].concat());
        let node = |l: [u8; 32], r: [u8; 32]| h(&[&[1u8][..], &l, &r].concat());
        let (a, b, c) = (leaf(b"a"), leaf(b"b"), leaf(b"c"));
        let root = node(node(a, b), c);
        check_inclusion(a, 0, 3, &[b, c], &root).unwrap();
        check_inclusion(b, 1, 3, &[a, c], &root).unwrap();
        check_inclusion(c, 2, 3, &[node(a, b)], &root).unwrap();
        assert!(check_inclusion(c, 2, 3, &[node(a, b), a], &root).is_err());
        assert!(check_inclusion(a, 3, 3, &[b, c], &root).is_err());
        assert!(check_inclusion(a, 1, 3, &[b, c], &root).is_err());
    }
}
