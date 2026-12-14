//! `triton kbs entry`: write a successor entry, wrap its approval signature and check both.
//! The approval key stays offline. This command reads and writes files and never signs.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail, ensure};
use p384::ecdsa::{Signature, VerifyingKey};
use p384::pkcs8::DecodePublicKey as _;
use triton_attest::handoff::{APPROVAL_LEN, ProductEntry, ReleaseTag, SuccessorEntry, product_key};
use triton_attest::{Product, Tcb};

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
    /// A chip that may hold the identity, as `<product>:<128 hex>`. Repeat it.
    #[arg(long = "chip", value_name = "PRODUCT:CHIP_ID")]
    chips: Vec<String>,
    /// The sender TCB floor of a product with chips, as `<product>:bl=..,tee=..,snp=..,ucode=..`
    /// with `fmc=..` on Turin. Repeat it.
    #[arg(long = "min-tcb", value_name = "PRODUCT:TCB")]
    min_tcb: Vec<String>,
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

fn product(name: &str) -> anyhow::Result<Product> {
    Product::ALL
        .into_iter()
        .find(|p| product_key(*p) == name)
        .with_context(|| format!("unknown product {name:?}: use milan, genoa or turin"))
}

/// Parses `bl=..,tee=..,snp=..,ucode=..[,fmc=..]`. Every component must be present.
pub fn parse_tcb(s: &str) -> anyhow::Result<Tcb> {
    let raise = super::verify::parse_tcb_raise(s).map_err(anyhow::Error::msg)?;
    let need =
        |v: Option<u8>, name: &str| v.with_context(|| format!("the TCB {s:?} has no {name}"));
    Ok(Tcb {
        bootloader: need(raise.bootloader, "bl")?,
        tee: need(raise.tee, "tee")?,
        snp: need(raise.snp, "snp")?,
        microcode: need(raise.microcode, "ucode")?,
        fmc: raise.fmc,
    })
}

/// The entry that the flags describe, with the MEASUREMENTs and policy of the signed release.
pub fn build(
    genesis_id: &str,
    tag: &str,
    chips: &[String],
    min_tcb: &[String],
    signed: &triton_attest::handoff::chain::SignedRelease,
) -> anyhow::Result<SuccessorEntry> {
    let release = ReleaseTag::parse(tag)?;
    let mut products: Vec<ProductEntry> = signed
        .measurements
        .products
        .iter()
        .map(|(product, measurement)| ProductEntry {
            product: *product,
            measurement: *measurement,
            chips: Vec::new(),
            min_tcb: None,
        })
        .collect();
    let find = |products: &mut Vec<ProductEntry>, name: &str| -> anyhow::Result<usize> {
        let p = product(name)?;
        products
            .iter()
            .position(|e| e.product == p)
            .with_context(|| format!("{tag} publishes no MEASUREMENT for {name}"))
    };
    for chip in chips {
        let (name, hex_id) = chip
            .split_once(':')
            .context("--chip wants <product>:<chip id>")?;
        let mut id = [0u8; 64];
        ensure!(
            hex_id.len() == 128
                && hex_id
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "the chip ID {hex_id:?} is not 128 lowercase hex characters"
        );
        hex::decode_to_slice(hex_id, &mut id)?;
        let i = find(&mut products, name)?;
        products[i].chips.push(id);
    }
    for tcb in min_tcb {
        let (name, value) = tcb
            .split_once(':')
            .context("--min-tcb wants <product>:<tcb>")?;
        let i = find(&mut products, name)?;
        ensure!(
            products[i].min_tcb.is_none(),
            "--min-tcb names {name} twice"
        );
        products[i].min_tcb = Some(parse_tcb(value)?);
    }
    for p in &mut products {
        p.chips.sort();
        p.chips.dedup();
    }
    products.sort_by_key(|p| product_key(p.product));
    let entry = SuccessorEntry {
        genesis_id: genesis_id.to_owned(),
        release,
        products,
        policy: signed.measurements.policy,
        sums_sha256: signed.sums_sha256,
    };
    entry.validate()?;
    Ok(entry)
}

async fn signed_release(
    dir: &Option<PathBuf>,
    tag: &str,
) -> anyhow::Result<triton_attest::handoff::chain::SignedRelease> {
    let dir = release::dir_or_default(dir.as_deref())?;
    if !release::complete(&dir.join(tag)) {
        eprintln!("triton: fetching KBS release {tag} into {}", dir.display());
        release::fetch(&dir, tag).await?;
    }
    release::signed(&dir, tag, &triton_release::sigstore::trusted_root()?)
}

async fn write_entry(a: &ApproveArgs) -> anyhow::Result<()> {
    let (Some(genesis_id), Some(tag)) = (&a.genesis_id, &a.release) else {
        bail!("pass --genesis-id and --release");
    };
    let signed = signed_release(&a.measurements, tag).await?;
    let entry = build(genesis_id, tag, &a.chips, &a.min_tcb, &signed)?;
    let json = entry.canonical_json()?;
    let entry_path = a.out.join("entry.json");
    let tbs_path = a.out.join("entry.tbs");
    write(&entry_path, &json)?;
    write(&tbs_path, &entry.approval_message()?)?;
    println!("entry    {}", entry_path.display());
    println!("hash     {}", hex::encode(entry.hash()?));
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
    ensure!(
        signed.sums_sha256 == entry.sums_sha256,
        "the entry names another SHA256SUMS than the signed {} release",
        entry.release
    );
    entry.check_measurements(&signed.measurements)?;
    println!(
        "entry    {} for identity {}",
        entry.release, entry.genesis_id
    );
    println!("hash     {}", hex::encode(entry.hash()?));
    for p in &entry.products {
        println!(
            "product  {} measurement {} chips {}",
            p.product,
            hex::encode(p.measurement),
            p.chips.len()
        );
    }
    println!("approval verifies, and the release workflow signed the release files");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::ecdsa::SigningKey;
    use p384::ecdsa::signature::Signer as _;
    use triton_attest::GuestPolicy;
    use triton_attest::release::Measurements;

    fn signed() -> triton_attest::handoff::chain::SignedRelease {
        triton_attest::handoff::chain::SignedRelease {
            sums_sha256: [7; 32],
            measurements: Measurements {
                products: vec![(Product::Milan, [1; 48]), (Product::Turin, [3; 48])],
                policy: GuestPolicy(0x30000),
            },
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
    fn approve_writes_an_entry_that_round_trips() {
        let chip = format!("milan:{}", "ab".repeat(64));
        let tcb = ["milan:bl=4,tee=0,snp=31,ucode=222".to_owned()];
        let entry = build(
            ID,
            "kbs-v0.2.0",
            &[chip.clone(), chip.clone()],
            &tcb,
            &signed(),
        )
        .unwrap();
        assert_eq!(entry.products.len(), 2);
        assert_eq!(
            entry.product(Product::Milan).unwrap().chips,
            vec![[0xab; 64]]
        );
        assert!(entry.product(Product::Turin).unwrap().chips.is_empty());
        let json = entry.canonical_json().unwrap();
        assert_eq!(SuccessorEntry::from_canonical_json(&json).unwrap(), entry);
        entry.check_measurements(&signed().measurements).unwrap();

        // Chips without a floor, a floor without chips, a product the release lacks.
        assert!(
            build(
                ID,
                "kbs-v0.2.0",
                std::slice::from_ref(&chip),
                &[],
                &signed()
            )
            .is_err()
        );
        assert!(build(ID, "kbs-v0.2.0", &[], &tcb, &signed()).is_err());
        let genoa = format!("genoa:{}", "ab".repeat(64));
        assert!(build(ID, "kbs-v0.2.0", &[genoa], &tcb, &signed()).is_err());
        // Turin needs fmc in its floor, and a short TCB fails.
        let turin = [format!("turin:{}", "cd".repeat(64))];
        let no_fmc = ["turin:bl=2,tee=2,snp=6,ucode=98".to_owned()];
        assert!(build(ID, "kbs-v0.2.0", &turin, &no_fmc, &signed()).is_err());
        assert!(parse_tcb("bl=2,tee=2").is_err());
        assert!(build("XYZ", "kbs-v0.2.0", &[chip], &tcb, &signed()).is_err());
    }

    #[test]
    fn a_der_or_raw_signature_wraps_to_the_raw_approval() {
        let chip = format!("milan:{}", "ab".repeat(64));
        let tcb = ["milan:bl=4,tee=0,snp=31,ucode=222".to_owned()];
        let entry = build(ID, "kbs-v0.2.0", &[chip], &tcb, &signed()).unwrap();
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
