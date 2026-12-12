//! `triton kbs trust`: build the signed part of the trust document, wrap a signature made
//! elsewhere, and check a document. The approval key stays offline. This command never signs.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha512};

use super::trust::{self, Document, Key, Signed};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the canonical signed part and the bytes to sign from an input file.
    Build(BuildArgs),
    /// Check a signature over the bytes to sign and write the trust document.
    Assemble(AssembleArgs),
    /// Check the signed part of a trust document.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
pub struct BuildArgs {
    /// The input, as TOML: `seq`, optional `not_after`, `revoked`, and the tables `genesis`,
    /// `genesis_release_sums`, `min_generation` and `min_tcb.<product>` with bl, tee, snp,
    /// ucode and fmc on Turin, and the list `pod_templates` of accepted template hashes.
    #[arg(long, verbatim_doc_comment)]
    input: PathBuf,
    /// The trust document that is live now. The new one must keep everything it holds.
    #[arg(long)]
    previous: Option<PathBuf>,
    /// The approval public key that signed `--previous`, PEM. The default is the key of this
    /// triton build.
    #[arg(long, requires = "previous")]
    public_key: Option<PathBuf>,
    /// A pod template file to accept. Its SHA-384 goes to the end of `pod_templates`, so the
    /// last file given is the current template. A copy goes to `pod-templates/` under `--out`.
    #[arg(long = "pod-template", value_name = "FILE", verbatim_doc_comment)]
    pod_templates: Vec<PathBuf>,
    /// Where to write `trust.json` and `trust.tbs`.
    #[arg(long, default_value = ".")]
    out: PathBuf,
}

#[derive(clap::Args)]
pub struct AssembleArgs {
    /// The canonical signed part, as `build` writes it.
    #[arg(long)]
    signed: PathBuf,
    /// An ECDSA P-384 SHA-384 signature over the `.tbs` file, DER or raw 96 bytes.
    #[arg(long)]
    signature: PathBuf,
    /// The series hint of the document: the current production series.
    #[arg(long)]
    series: Option<String>,
    /// The approval public key, PEM. The default is the key of this triton build.
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// The document to write.
    #[arg(long, default_value = "v1.json")]
    out: PathBuf,
}

#[derive(clap::Args)]
pub struct VerifyArgs {
    /// The trust document.
    #[arg(long)]
    document: PathBuf,
    /// The approval public key, PEM. The default is the key of this triton build.
    #[arg(long)]
    public_key: Option<PathBuf>,
}

pub fn run(command: Command) -> anyhow::Result<()> {
    let text = match command {
        Command::Build(a) => build(&a)?,
        Command::Assemble(a) => assemble(&a)?,
        Command::Verify(a) => verify(&a)?,
    };
    print!("{text}");
    Ok(())
}

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn write(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, data).with_context(|| format!("write {}", path.display()))
}

/// The approval key: the PEM file, or the key of this build.
fn key(path: &Option<PathBuf>) -> anyhow::Result<Key> {
    if let Some(path) = path {
        let pem = String::from_utf8(read(path)?).context("the public key is not PEM text")?;
        let key = p384::ecdsa::VerifyingKey::from_public_key_pem(&pem)
            .with_context(|| format!("{} is not a P-384 public key", path.display()))?;
        let id = path.display().to_string();
        return Ok(Key { id, key });
    }
    super::domain::OFFICIAL
        .key()?
        .context("this triton build names no approval key; pass --public-key")
}

/// The signed part of a document file, with its bytes and its raw signature.
fn signed_of(path: &Path) -> anyhow::Result<(Vec<u8>, Signed, Vec<u8>)> {
    let doc: Document = serde_json::from_slice(&read(path)?)
        .with_context(|| format!("parse {}", path.display()))?;
    let (Some(signed), Some(signature)) = (doc.signed, doc.signature) else {
        anyhow::bail!("{} carries no signed part", path.display());
    };
    let canonical = URL_SAFE_NO_PAD
        .decode(signed)
        .context("signed is not unpadded base64url")?;
    let raw = URL_SAFE_NO_PAD
        .decode(signature)
        .context("signature is not unpadded base64url")?;
    let parsed = Signed::from_canonical_json(&canonical)
        .with_context(|| format!("the signed part of {}", path.display()))?;
    Ok((canonical, parsed, raw))
}

fn date(unix: u64) -> String {
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(unix);
    humantime::format_rfc3339_seconds(at).to_string()
}

/// A summary of the signed part for the human who approves it.
fn summary(signed: &Signed, canonical: &[u8]) -> String {
    let mut text = format!("sequence        {}\n", signed.seq);
    text += &match signed.not_after {
        Some(end) => format!(
            "NOT AFTER       {} (unix {end}). Clients refuse the document after this time\n",
            date(end)
        ),
        None => "not after       none: the document never expires\n".to_owned(),
    };
    for (series, hash) in &signed.genesis {
        text += &format!("genesis         series {series} {hash}\n");
    }
    for (series, sums) in &signed.genesis_release_sums {
        text += &format!("genesis sums    series {series} {sums}\n");
    }
    for (series, min) in &signed.min_generation {
        text += &format!("min generation  series {series} {min}\n");
    }
    for (product, min) in &signed.min_tcb {
        text += &format!("min tcb         {product} {}\n", min.tcb());
    }
    for (i, hash) in signed.pod_templates.iter().enumerate() {
        let current = i + 1 == signed.pod_templates.len();
        let mark = if current { " (current)" } else { "" };
        text += &format!("pod template    {hash}{mark}\n");
    }
    for tag in &signed.revoked {
        text += &format!("revoked         {tag}\n");
    }
    text += &format!(
        "sha512          {}\n",
        hex::encode(Sha512::digest(canonical))
    );
    text += &format!("signed part     {}\n", String::from_utf8_lossy(canonical));
    text
}

/// A template file that this CLI can fill: text within the size limit with the known placeholders.
fn check_template(bytes: &[u8]) -> anyhow::Result<()> {
    use crate::machine::template::{self, Values};
    ensure!(
        bytes.len() <= template::MAX_LEN,
        "the file is {} bytes, more than {}",
        bytes.len(),
        template::MAX_LEN
    );
    let text = std::str::from_utf8(bytes).context("the file is not UTF-8 text")?;
    let values = Values {
        id: "0000000000000000",
        owner: template::OWNER_STAND_IN,
        image: "example.com/a@sha256:00",
        vcpus: 1,
        memory_mb: 1,
    };
    let filled = template::fill(text, &values)?;
    serde_json::from_str::<serde_json::Value>(&filled)
        .context("the filled template is not JSON")?;
    Ok(())
}

fn build(a: &BuildArgs) -> anyhow::Result<String> {
    let input = String::from_utf8(read(&a.input)?).context("the input is not text")?;
    let mut signed: Signed =
        toml::from_str(&input).with_context(|| format!("parse {}", a.input.display()))?;
    signed.revoked.sort();
    signed.revoked.dedup();
    // Each file is checked as a template, hashed, and named last on the list.
    let mut files = Vec::new();
    for path in &a.pod_templates {
        let bytes = read(path)?;
        check_template(&bytes).with_context(|| format!("{}", path.display()))?;
        let hash = crate::machine::template::hash_of(&bytes);
        signed.pod_templates.retain(|h| *h != hash);
        signed.pod_templates.push(hash.clone());
        files.push((hash, bytes));
    }
    let canonical = signed.canonical_json()?;
    let mut changes = String::new();
    if let Some(previous) = &a.previous {
        let key = key(&a.public_key)?;
        let (bytes, previous, raw) = signed_of(previous)?;
        key.verify(&bytes, &raw)
            .with_context(|| format!("--previous and the approval key {}", key.id))?;
        trust::check_successor(&previous, &signed).context("against --previous")?;
        let (old, new) = (&previous.pod_templates, &signed.pod_templates);
        for hash in new.iter().filter(|h| !old.contains(h)) {
            changes += &format!("ADDED           pod template {hash}\n");
        }
        for hash in old.iter().filter(|h| !new.contains(h)) {
            changes += &format!(
                "REMOVED         pod template {hash}: machines made from it no longer verify\n"
            );
        }
    }
    if !files.is_empty() {
        let dir = a.out.join("pod-templates");
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        for (hash, bytes) in &files {
            write(&dir.join(format!("{hash}.json")), bytes)?;
        }
    }
    let (json, tbs) = (a.out.join("trust.json"), a.out.join("trust.tbs"));
    write(&json, &canonical)?;
    write(&tbs, &trust::message(&canonical))?;
    let mut text = summary(&signed, &canonical);
    text += &changes;
    for (hash, _) in &files {
        let file = a.out.join("pod-templates").join(format!("{hash}.json"));
        text += &format!("to publish      {}\n", file.display());
    }
    text += &format!("to sign         {}\n", tbs.display());
    text += &format!(
        "Sign {} with the offline approval key: ECDSA P-384 with SHA-384.\n\
         Then run: triton kbs trust assemble --signed {} --signature <file>\n",
        tbs.display(),
        json.display()
    );
    Ok(text)
}

fn assemble(a: &AssembleArgs) -> anyhow::Result<String> {
    let canonical = read(&a.signed)?;
    let signed = Signed::from_canonical_json(&canonical)
        .with_context(|| format!("{} is not a canonical signed part", a.signed.display()))?;
    let raw = super::entry::raw_signature(&read(&a.signature)?)?;
    key(&a.public_key)?
        .verify(&canonical, &raw)
        .context("the signature is not a signature of this signed part by the approval key")?;
    if let Some(series) = &a.series {
        triton_attest::series::check_label(series).context("--series")?;
    }
    let document = Document {
        series: a.series.clone(),
        signed: Some(URL_SAFE_NO_PAD.encode(&canonical)),
        signature: Some(URL_SAFE_NO_PAD.encode(raw)),
    };
    let bytes = serde_json::to_vec(&document)?;
    ensure!(
        bytes.len() <= super::series::MAX_TRUST_LEN,
        "the document is {} bytes, more than the {} that a client reads",
        bytes.len(),
        super::series::MAX_TRUST_LEN
    );
    write(&a.out, &bytes)?;
    let mut text = summary(&signed, &canonical);
    text += &format!("document        {}\n", a.out.display());
    Ok(text)
}

fn verify(a: &VerifyArgs) -> anyhow::Result<String> {
    let (canonical, signed, raw) = signed_of(&a.document)?;
    let key = key(&a.public_key)?;
    key.verify(&canonical, &raw)
        .with_context(|| format!("the approval key {}", key.id))?;
    ensure!(
        raw == super::entry::raw_signature(&raw)?,
        "the signature is not in low-S form"
    );
    let mut text = summary(&signed, &canonical);
    text += "the approval key signed this document\n";
    Ok(text)
}

#[cfg(test)]
mod tests {
    use p384::ecdsa::signature::Signer as _;
    use p384::pkcs8::EncodePublicKey as _;

    use super::*;
    use crate::kbs::trust::tests::{NOW, URL, key, signer};

    const INPUT: &str = r#"
seq = 2
revoked = ["kbs-v0.2.0", "kbs-v0.1.0", "kbs-v0.1.0"]

[genesis]
a = "01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101"

[min_generation]
a = 1

[min_tcb.turin]
bl = 4
tee = 0
snp = 20
ucode = 70
fmc = 1
"#;

    struct Bench {
        dir: tempfile::TempDir,
        pem: PathBuf,
        /// The `--pod-template` files of the next builds.
        templates: std::cell::RefCell<Vec<PathBuf>>,
    }

    impl Bench {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pem = dir.path().join("key.pem");
            let text = key().key.to_public_key_pem(Default::default()).unwrap();
            std::fs::write(&pem, text).unwrap();
            let templates = Default::default();
            Self {
                dir,
                pem,
                templates,
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn build(&self, input: &str, previous: Option<&str>) -> anyhow::Result<String> {
            std::fs::write(self.path("in.toml"), input).unwrap();
            build(&BuildArgs {
                input: self.path("in.toml"),
                previous: previous.map(|p| self.path(p)),
                public_key: previous.map(|_| self.pem.clone()),
                pod_templates: self.templates.borrow().clone(),
                out: self.dir.path().to_owned(),
            })
        }

        /// Signs `trust.tbs` as the key holder does, in DER, and assembles `out`.
        fn assemble(&self, out: &str) -> anyhow::Result<String> {
            let tbs = std::fs::read(self.path("trust.tbs")).unwrap();
            let signature: p384::ecdsa::Signature = signer().sign(&tbs);
            std::fs::write(self.path("trust.sig"), signature.to_der().as_bytes()).unwrap();
            assemble(&AssembleArgs {
                signed: self.path("trust.json"),
                signature: self.path("trust.sig"),
                series: Some("a".into()),
                public_key: Some(self.pem.clone()),
                out: self.path(out),
            })
        }

        fn verify(&self, document: &str) -> anyhow::Result<String> {
            verify(&VerifyArgs {
                document: self.path(document),
                public_key: Some(self.pem.clone()),
            })
        }
    }

    #[test]
    fn the_tool_builds_the_bytes_and_wraps_a_signature_made_elsewhere() {
        let bench = Bench::new();
        let text = bench.build(INPUT, None).unwrap();
        let canonical = std::fs::read(bench.path("trust.json")).unwrap();
        let signed = Signed::from_canonical_json(&canonical).unwrap();
        assert_eq!(signed.revoked, ["kbs-v0.1.0", "kbs-v0.2.0"]);
        assert_eq!(
            std::fs::read(bench.path("trust.tbs")).unwrap(),
            [trust::DOMAIN, &canonical].concat()
        );
        for want in [
            "sequence        2\n",
            "not after       none: the document never expires\n",
            "revoked         kbs-v0.1.0\n",
            "min generation  series a 1\n",
            &format!(
                "sha512          {}\n",
                hex::encode(Sha512::digest(&canonical))
            ),
            &format!("signed part     {}\n", String::from_utf8_lossy(&canonical)),
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        bench.assemble("v1.json").unwrap();
        assert!(
            bench
                .verify("v1.json")
                .unwrap()
                .contains("the approval key signed")
        );
        // A client accepts the document that the tool wrote.
        let body = std::fs::read(bench.path("v1.json")).unwrap();
        assert_eq!(crate::kbs::series::hint_of(&body).unwrap(), "a");
        let held = trust::settle(Ok(body), &key(), URL, &bench.path("trust"), NOW)
            .unwrap()
            .0;
        assert_eq!(held.min_generation["a"], 1);
        // A signature over other bytes is not wrapped, and a changed document fails.
        std::fs::write(bench.path("trust.tbs"), b"other").unwrap();
        assert!(bench.assemble("bad.json").is_err());
        assert!(!bench.path("bad.json").exists());
        let text = std::fs::read_to_string(bench.path("v1.json")).unwrap();
        std::fs::write(
            bench.path("cut.json"),
            text.replace("\"signed\":\"e", "\"signed\":\"f"),
        )
        .unwrap();
        assert!(bench.verify("cut.json").is_err());
    }

    #[test]
    fn the_tool_hashes_template_files_and_shows_what_a_new_document_adds_and_removes() {
        use crate::machine::template::{TEMPLATE, hash_of};
        let bench = Bench::new();
        let file = |name: &str, text: &str| {
            std::fs::write(bench.path(name), text).unwrap();
            bench.path(name)
        };
        let (first, second) = (TEMPLATE.to_owned(), format!("{TEMPLATE}\n"));
        let (h1, h2) = (hash_of(first.as_bytes()), hash_of(second.as_bytes()));
        // A file is hashed, named last, and written under its hash for publication.
        *bench.templates.borrow_mut() = vec![file("one.json", &first)];
        let text = bench.build(INPUT, None).unwrap();
        assert!(
            text.contains(&format!("pod template    {h1} (current)\n")),
            "{text}"
        );
        let copy = bench.path("pod-templates").join(format!("{h1}.json"));
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), first);
        assert!(
            text.contains(&format!("to publish      {}\n", copy.display())),
            "{text}"
        );
        let signed = std::fs::read(bench.path("trust.json")).unwrap();
        let signed = Signed::from_canonical_json(&signed).unwrap();
        assert_eq!(signed.pod_templates, std::slice::from_ref(&h1));
        bench.assemble("live.json").unwrap();
        // A second file becomes the current one. The summary names what the document adds.
        let next = INPUT.replace("seq = 2", &format!("seq = 3\npod_templates = [\"{h1}\"]"));
        *bench.templates.borrow_mut() = vec![file("two.json", &second)];
        let text = bench.build(&next, Some("live.json")).unwrap();
        assert!(text.contains(&format!("pod template    {h1}\n")), "{text}");
        assert!(
            text.contains(&format!("pod template    {h2} (current)\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("ADDED           pod template {h2}\n")),
            "{text}"
        );
        assert!(!text.contains("REMOVED"), "{text}");
        bench.assemble("both.json").unwrap();
        // A file that the input names already moves to the end: it is the current one again.
        let both = next.replace(&format!("[\"{h1}\"]"), &format!("[\"{h1}\", \"{h2}\"]"));
        *bench.templates.borrow_mut() = vec![bench.path("two.json")];
        bench
            .build(&both.replace("seq = 3", "seq = 4"), Some("both.json"))
            .unwrap();
        // A removal is allowed and shown.
        bench.templates.borrow_mut().clear();
        let only = next.replace(&h1, &h2).replace("seq = 3", "seq = 4");
        let text = bench.build(&only, Some("both.json")).unwrap();
        assert!(
            text.contains(&format!("REMOVED         pod template {h1}: ")),
            "{text}"
        );
        // The order of the kept templates, a new one before them, and an empty list are refused.
        let h3 = "0c".repeat(48);
        for (want, list) in [
            ("changes the order", format!("[\"{h2}\", \"{h1}\"]")),
            (
                "changes the order",
                format!("[\"{h3}\", \"{h1}\", \"{h2}\"]"),
            ),
            (
                "changes the order",
                format!("[\"{h1}\", \"{h3}\", \"{h2}\"]"),
            ),
            ("pod_templates is empty", "[]".to_owned()),
        ] {
            let input = both
                .replace(&format!("[\"{h1}\", \"{h2}\"]"), &list)
                .replace("seq = 3", "seq = 4");
            let err = bench.build(&input, Some("both.json")).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{list}: {err:#}");
        }
        // A file that is no template of this CLI is refused, and nothing is written for it.
        for bad in [
            "{}",
            "${ID} ${IMAGE} ${VCPUS} ${MEMORY_MB} ${INIT_DATA} ${NEW}",
            "not json ${ID} ${IMAGE} ${VCPUS} ${MEMORY_MB} ${INIT_DATA}",
        ] {
            *bench.templates.borrow_mut() = vec![file("bad.json", bad)];
            assert!(bench.build(INPUT, None).is_err(), "{bad}");
            let name = format!("{}.json", hash_of(bad.as_bytes()));
            assert!(!bench.path("pod-templates").join(name).exists());
        }
    }

    #[test]
    fn the_tool_shows_an_expiry_and_checks_the_previous_document() {
        let bench = Bench::new();
        bench.build(INPUT, None).unwrap();
        bench.assemble("live.json").unwrap();
        // A higher sequence that keeps everything passes, with any expiry.
        let next = INPUT.replace("seq = 2", "seq = 3\nnot_after = 1800000000");
        let text = bench.build(&next, Some("live.json")).unwrap();
        assert!(
            text.contains("NOT AFTER       2027-01-15T08:00:00Z (unix 1800000000)"),
            "{text}"
        );
        for (want, input) in [
            ("seq 2 is not above", INPUT.to_owned()),
            (
                "revocation of kbs-v0.2.0",
                next.replace("\"kbs-v0.2.0\", ", ""),
            ),
            ("min_generation of series a", next.replace("a = 1", "a = 0")),
            ("min_tcb of turin", next.replace("ucode = 70", "ucode = 69")),
            ("genesis of series a", next.replace("a = \"01", "a = \"02")),
        ] {
            let err = bench.build(&input, Some("live.json")).unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
        }
        // A previous document that the approval key did not sign hides nothing.
        let live: Document =
            serde_json::from_slice(&std::fs::read(bench.path("live.json")).unwrap()).unwrap();
        let mut loose = Signed::from_canonical_json(
            &URL_SAFE_NO_PAD
                .decode(live.signed.as_ref().unwrap())
                .unwrap(),
        )
        .unwrap();
        loose.revoked.clear();
        let loose = loose.canonical_json().unwrap();
        let sign = |prefix: &[u8], key: &p384::ecdsa::SigningKey| {
            let signature: p384::ecdsa::Signature = key.sign(&[prefix, &loose[..]].concat());
            Some(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()))
        };
        let other = p384::ecdsa::SigningKey::from_slice(&[9; 48]).unwrap();
        let handoff = triton_attest::handoff::APPROVAL_DOMAIN;
        let dropped = next.replace("\"kbs-v0.2.0\", ", "");
        for (name, signature) in [
            ("tampered", live.signature.clone()),
            ("other key", sign(trust::DOMAIN, &other)),
            ("handoff prefix", sign(handoff, &signer())),
        ] {
            let document = Document {
                series: live.series.clone(),
                signed: Some(URL_SAFE_NO_PAD.encode(&loose)),
                signature,
            };
            std::fs::write(
                bench.path("bad.json"),
                serde_json::to_vec(&document).unwrap(),
            )
            .unwrap();
            let err = bench.build(&dropped, Some("bad.json")).unwrap_err();
            assert!(
                format!("{err:#}").contains("--previous and the approval key"),
                "{name}: {err:#}"
            );
        }
        // The same signed part under the approval key reaches the succession check.
        let document = Document {
            series: live.series.clone(),
            signed: Some(URL_SAFE_NO_PAD.encode(&loose)),
            signature: sign(trust::DOMAIN, &signer()),
        };
        std::fs::write(
            bench.path("ok.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        bench.build(&dropped, Some("ok.json")).unwrap();
        // A build without a key refuses `--previous` when no key is named.
        if crate::kbs::domain::OFFICIAL.approval_key.is_none() {
            std::fs::write(bench.path("in.toml"), &next).unwrap();
            let err = build(&BuildArgs {
                input: bench.path("in.toml"),
                previous: Some(bench.path("live.json")),
                public_key: None,
                pod_templates: Vec::new(),
                out: bench.dir.path().to_owned(),
            })
            .unwrap_err();
            assert!(format!("{err:#}").contains("pass --public-key"), "{err:#}");
        }
        // The hash of the genesis release files may be added, and then never changes.
        let sums = |hex: &str| {
            format!(
                "{next}\n[genesis_release_sums]\na = \"{}\"\n",
                hex.repeat(32)
            )
        };
        let text = bench.build(&sums("0a"), Some("live.json")).unwrap();
        let line = format!("genesis sums    series a {}\n", "0a".repeat(32));
        assert!(text.contains(&line), "{text}");
        bench.assemble("bound.json").unwrap();
        let later =
            |input: String| bench.build(&input.replace("seq = 3", "seq = 4"), Some("bound.json"));
        later(sums("0a")).unwrap();
        for input in [sums("0b"), next.clone()] {
            let err = later(input).unwrap_err();
            let want = "genesis_release_sums of series a is changed or missing";
            assert!(format!("{err:#}").contains(want), "{err:#}");
        }
        // The latest expiry prints, and a later one is refused before any summary.
        let last = INPUT.replace("seq = 2", "seq = 3\nnot_after = 253402300799");
        let text = bench.build(&last, None).unwrap();
        assert!(
            text.contains("NOT AFTER       9999-12-31T23:59:59Z"),
            "{text}"
        );
        let late = INPUT.replace("seq = 2", "seq = 3\nnot_after = 18446744073709551615");
        assert!(bench.build(&late, None).is_err());
        // An input with an unknown key or a bad value writes nothing new.
        assert!(bench.build(&format!("{INPUT}\n[extra]\n"), None).is_err());
        assert!(
            bench
                .build(&INPUT.replace("seq = 2", "seq = 0"), None)
                .is_err()
        );
    }
}
