//! `triton kbs entry`: write a successor entry, wrap its approval signature and check both.
//! The approval key stays offline. This command reads and writes files and never signs.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey as _;
use triton_attest::handoff::{APPROVAL_LEN, ReleaseTag, SuccessorEntry};
use triton_attest::release::Measurements;

use super::release;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the canonical successor entry and the bytes to sign, or wrap a signature over them.
    Approve(ApproveArgs),
    /// Check an entry, its approval and the signed files of its release.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
pub struct ApproveArgs {
    /// The identity: the 32 hex characters of `genesis_id`.
    #[arg(long, required_unless_present = "signature")]
    genesis_id: Option<String>,
    /// The successor release tag, such as kbs-v0.2.0.
    #[arg(long, required_unless_present = "signature")]
    release: Option<String>,
    /// Folder of KBS release assets [default: ~/.cache/triton/kbs-releases].
    #[arg(long, env = "TRITON_KBS_MEASUREMENTS", value_name = "DIR")]
    measurements: Option<PathBuf>,
    /// With --signature: the entry to wrap the signature for.
    #[arg(long, requires = "signature")]
    entry: Option<PathBuf>,
    /// An ECDSA P-384 SHA-384 signature over the `.tbs` file, DER or raw 96 bytes.
    #[arg(long, requires = "entry")]
    signature: Option<PathBuf>,
    /// The approval public key, PEM. The default is the key of this triton build.
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Where to write `entry.json`, `entry.tbs` or `entry.approval`.
    #[arg(long, default_value = ".")]
    out: PathBuf,
}

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// The canonical entry.
    #[arg(long)]
    entry: PathBuf,
    /// The approval: 96 raw bytes, as `approve --signature` writes it.
    #[arg(long)]
    approval: PathBuf,
    /// The approval public key, PEM. The default is the key of this triton build.
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Folder of KBS release assets [default: ~/.cache/triton/kbs-releases].
    #[arg(long, env = "TRITON_KBS_MEASUREMENTS", value_name = "DIR")]
    measurements: Option<PathBuf>,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Approve(a) if a.signature.is_some() => wrap(&a),
        Command::Approve(a) => write_entry(&a).await,
        Command::Verify(a) => verify(&a).await,
    }
}

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn write(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, data).with_context(|| format!("write {}", path.display()))
}

/// The entry that names `tag` and what its signed files published.
fn build(genesis_id: &str, tag: &str, published: &Measurements) -> anyhow::Result<SuccessorEntry> {
    let entry = SuccessorEntry {
        genesis_id: genesis_id.to_owned(),
        release: ReleaseTag::parse(tag)?,
        measurement: published.one()?,
        policy: published.policy,
    };
    entry.validate()?;
    Ok(entry)
}

/// What the release `tag` published, once the signature of its release workflow verifies.
async fn signed_release(dir: &Option<PathBuf>, tag: &str) -> anyhow::Result<Measurements> {
    release::signed_or_fetch(&release::dir_or_default(dir.as_deref())?, tag).await
}

async fn write_entry(a: &ApproveArgs) -> anyhow::Result<()> {
    let (Some(genesis_id), Some(tag)) = (&a.genesis_id, &a.release) else {
        bail!("pass --genesis-id and --release");
    };
    let signed = signed_release(&a.measurements, tag).await?;
    let entry = build(genesis_id, tag, &signed)?;
    let json = entry.canonical_json()?;
    let entry_path = a.out.join("entry.json");
    let tbs_path = a.out.join("entry.tbs");
    write(&entry_path, &json)?;
    write(&tbs_path, &entry.approval_message()?)?;
    println!("entry    {}", entry_path.display());
    println!("hash     {}", hex::encode(entry.hash()?));
    println!("runs     MEASUREMENT {}", hex::encode(entry.measurement));
    println!("to sign  {}", tbs_path.display());
    println!(
        "Sign {} with the offline approval key: ECDSA P-384 with SHA-384.",
        tbs_path.display()
    );
    println!(
        "Then run: triton kbs entry approve --entry {} --signature <file>",
        entry_path.display()
    );
    Ok(())
}

/// The approval key: the PEM file, or the key of this build.
fn approval_key(path: &Option<PathBuf>) -> anyhow::Result<VerifyingKey> {
    if let Some(path) = path {
        let pem = String::from_utf8(read(path)?).context("the public key is not PEM text")?;
        return VerifyingKey::from_public_key_pem(&pem)
            .with_context(|| format!("{} is not a P-384 public key", path.display()));
    }
    key_of(&triton_attest::authority::descriptor())
}

/// The approval key of `descriptor`.
fn key_of(descriptor: &triton_attest::authority::Descriptor) -> anyhow::Result<VerifyingKey> {
    let Some(key) = descriptor.approval_key()? else {
        bail!("this triton build names no approval key; pass --public-key");
    };
    Ok(key.key()?)
}

/// A signature as DER or raw `R || S`, in the raw 96-byte form that the KBS reads.
pub fn raw_signature(bytes: &[u8]) -> anyhow::Result<[u8; APPROVAL_LEN]> {
    let signature = if bytes.len() == APPROVAL_LEN {
        Signature::from_slice(bytes)
    } else {
        Signature::from_der(bytes)
    }
    .context("the signature is not an ECDSA P-384 signature in DER or raw form")?;
    let mut raw = [0u8; APPROVAL_LEN];
    raw.copy_from_slice(&signature.normalize_s().to_bytes());
    Ok(raw)
}

fn wrap(a: &ApproveArgs) -> anyhow::Result<()> {
    let (Some(entry_path), Some(sig_path)) = (&a.entry, &a.signature) else {
        bail!("pass --entry and --signature");
    };
    let entry = SuccessorEntry::from_canonical_json(&read(entry_path)?)
        .context("the entry is not a canonical successor entry")?;
    let raw = raw_signature(&read(sig_path)?)?;
    entry
        .verify_approval(&approval_key(&a.public_key)?, &raw)
        .context("the signature is not an approval of this entry by the approval key")?;
    let out = a.out.join("entry.approval");
    write(&out, &raw)?;
    println!("approval {}", out.display());
    println!("hash     {}", hex::encode(entry.hash()?));
    Ok(())
}

async fn verify(a: &VerifyArgs) -> anyhow::Result<()> {
    let entry = SuccessorEntry::from_canonical_json(&read(&a.entry)?)
        .context("the entry is not a canonical successor entry")?;
    entry
        .verify_approval(&approval_key(&a.public_key)?, &read(&a.approval)?)
        .context("the approval")?;
    let signed = signed_release(&a.measurements, entry.release.as_str()).await?;
    entry.check_measurements(&signed)?;
    println!(
        "entry    {} for identity {}",
        entry.release, entry.genesis_id
    );
    println!("hash     {}", hex::encode(entry.hash()?));
    println!("runs     MEASUREMENT {}", hex::encode(entry.measurement));
    println!("approval verifies, and the release workflow signed the release files");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::Signer as _;
    use p384::pkcs8::{EncodePublicKey as _, LineEnding};
    use triton_attest::GuestPolicy;

    fn signed() -> Measurements {
        Measurements {
            measurements: vec![[1; 48]],
            policy: GuestPolicy(0x30000),
        }
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";

    /// With no key file named, the tool takes the key of the build's descriptor. A descriptor
    /// without a key has none to take.
    #[test]
    fn a_descriptor_without_a_key_needs_a_key_file() {
        use triton_attest::authority::{APPROVAL_KEY, descriptor, descriptor_with};
        let err = key_of(&descriptor_with(None)).unwrap_err();
        assert!(err.to_string().contains("pass --public-key"), "{err}");
        assert_eq!(key_of(&descriptor()).is_ok(), APPROVAL_KEY.is_some());
        assert_eq!(approval_key(&None).is_ok(), APPROVAL_KEY.is_some());
    }

    #[test]
    fn an_entry_names_what_the_release_published() {
        let entry = build(ID, "kbs-v0.2.0", &signed()).unwrap();
        assert_eq!(entry.measurement, [1; 48]);
        assert_eq!(entry.policy, GuestPolicy(0x30000));
        let json = entry.canonical_json().unwrap();
        assert_eq!(SuccessorEntry::from_canonical_json(&json).unwrap(), entry);
        entry.check_measurements(&signed()).unwrap();
        assert!(build("XYZ", "kbs-v0.2.0", &signed()).is_err());
        let mut two = signed();
        two.measurements.push([2; 48]);
        let err = build(ID, "kbs-v0.2.0", &two).unwrap_err().to_string();
        assert!(err.contains("2 MEASUREMENTs, not one"), "{err}");
    }

    const PUBLISHED: &str = "kbs-v0.2.2";

    /// A release folder with the published files of [`PUBLISHED`] under the tag `tag`, where
    /// `changed` replaces one file.
    fn folder(tag: &str, changed: Option<(&str, Vec<u8>)>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(tag)).unwrap();
        for name in release::ASSETS {
            let bytes = published(name);
            std::fs::write(dir.path().join(tag).join(name), bytes).unwrap();
        }
        if let Some((name, bytes)) = changed {
            std::fs::write(dir.path().join(tag).join(name), bytes).unwrap();
        }
        dir
    }

    fn published(name: &str) -> Vec<u8> {
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../triton-release/testdata");
        std::fs::read(from.join(PUBLISHED).join(name)).unwrap()
    }

    /// Release files that the release workflow did not sign for the tag, and the refusal.
    fn unsigned() -> Vec<(&'static str, tempfile::TempDir, &'static str)> {
        let [sums, bundle, json] = release::ASSETS;
        let mut longer = published(sums);
        longer.push(b'\n');
        let mut spaced = published(json);
        spaced.push(b' ');
        let other = published("triton-kbs-checksums.txt.sigstore.json");
        vec![
            (
                PUBLISHED,
                folder(PUBLISHED, Some((sums, longer))),
                "cosign bundle",
            ),
            (
                PUBLISHED,
                folder(PUBLISHED, Some((bundle, other))),
                "cosign bundle",
            ),
            (
                PUBLISHED,
                folder(PUBLISHED, Some((bundle, b"{}".to_vec()))),
                "cosign bundle",
            ),
            ("kbs-v0.2.9", folder("kbs-v0.2.9", None), "cosign bundle"),
            (
                PUBLISHED,
                folder(PUBLISHED, Some((json, spaced))),
                "its signed SHA256SUMS",
            ),
        ]
    }

    /// No file to sign exists for a release that its workflow did not sign.
    #[tokio::test]
    async fn approve_writes_nothing_for_a_release_without_its_workflow_signature() {
        let approve = |tag: &str, measurements: &Path, out: &Path| {
            Command::Approve(ApproveArgs {
                genesis_id: Some(ID.into()),
                release: Some(tag.into()),
                measurements: Some(measurements.into()),
                entry: None,
                signature: None,
                public_key: None,
                out: out.into(),
            })
        };
        let out = tempfile::tempdir().unwrap();
        for (tag, dir, why) in unsigned() {
            let err = run(approve(tag, dir.path(), out.path())).await.unwrap_err();
            assert!(format!("{err:#}").contains(why), "{why}: {err:#}");
            assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 0, "{why}");
        }
        // The signed files pass that check. This release has three MEASUREMENTs, so it gets no entry.
        let dir = folder(PUBLISHED, None);
        let err = run(approve(PUBLISHED, dir.path(), out.path()))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("3 MEASUREMENTs, not one"),
            "{err:#}"
        );
    }

    /// An approval alone is not enough: `verify` checks the workflow signature too.
    #[tokio::test]
    async fn verify_refuses_an_approved_entry_without_the_workflow_signature() {
        let key = SigningKey::from_slice(&[0x17; 48]).unwrap();
        let files = tempfile::tempdir().unwrap();
        let path = |name: &str| files.path().join(name);
        let pem = key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        std::fs::write(path("key.pem"), pem).unwrap();
        for (tag, dir, why) in unsigned() {
            let entry = build(ID, tag, &signed()).unwrap();
            let signature: Signature = key.sign(&entry.approval_message().unwrap());
            std::fs::write(path("entry.json"), entry.canonical_json().unwrap()).unwrap();
            std::fs::write(path("entry.approval"), signature.normalize_s().to_bytes()).unwrap();
            let args = VerifyArgs {
                entry: path("entry.json"),
                approval: path("entry.approval"),
                public_key: Some(path("key.pem")),
                measurements: Some(dir.path().into()),
            };
            let err = run(Command::Verify(args)).await.unwrap_err();
            assert!(format!("{err:#}").contains(why), "{why}: {err:#}");
        }
    }

    #[test]
    fn a_der_or_raw_signature_wraps_to_the_raw_approval() {
        let entry = build(ID, "kbs-v0.2.0", &signed()).unwrap();
        let key = SigningKey::from_slice(&[0x17; 48]).unwrap();
        let signature: Signature = key.sign(&entry.approval_message().unwrap());
        let der = signature.to_der();
        let raw = raw_signature(der.as_bytes()).unwrap();
        assert_eq!(raw_signature(&raw).unwrap(), raw);
        entry.verify_approval(key.verifying_key(), &raw).unwrap();
        let other = SigningKey::from_slice(&[0x29; 48]).unwrap();
        assert!(entry.verify_approval(other.verifying_key(), &raw).is_err());
        assert!(raw_signature(b"not a signature").is_err());
    }
}
