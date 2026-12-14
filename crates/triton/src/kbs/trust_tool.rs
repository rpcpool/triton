//! `triton kbs trust`: prepare, sign, assemble, or check a trust document.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha512};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::trust::{self, Document, Key, Signed};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the canonical signed part and the bytes to sign from an input file.
    Build(BuildArgs),
    /// Sign a canonical trust policy through an authenticated Transit CLI.
    Sign(SignArgs),
    /// Check a signature over the bytes to sign and write the trust document.
    Assemble(AssembleArgs),
    /// Check the signed part of a trust document.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
pub struct BuildArgs {
    /// The input, as TOML: `seq`, `not_after` at most 90 days ahead, and the tables `genesis`,
    /// `genesis_release_sums`, `min_generation` and `min_tcb.<product>` with bl, tee, snp,
    /// ucode and fmc on Turin.
    #[arg(long, verbatim_doc_comment)]
    input: PathBuf,
    /// The trust document that is live now. The new one must keep everything it holds.
    #[arg(long)]
    previous: Option<PathBuf>,
    /// The approval public key that signed `--previous`, PEM. The default is the key of this
    /// triton build.
    #[arg(long, requires = "previous")]
    public_key: Option<PathBuf>,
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
pub struct SignArgs {
    /// The canonical signed part, as `build` writes it.
    #[arg(long)]
    signed: PathBuf,
    /// Executable for the authenticated Transit client.
    #[arg(long)]
    transit_cli: PathBuf,
    /// Approval key name in the client's transit mount.
    #[arg(long, value_parser = parse_transit_key)]
    transit_key: String,
    /// Exact version of the approval key.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    key_version: u32,
    /// The unsigned production series hint.
    #[arg(long)]
    series: Option<String>,
    /// The trust document to write after verifying the signature.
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

pub async fn run(command: Command) -> anyhow::Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let text = match command {
        Command::Build(a) => build(&a, now)?,
        Command::Sign(a) => sign(&a, &key(&None)?, now).await?,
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
    key_of(path, &super::domain::OFFICIAL)
}

/// The approval key: the PEM file, or the key of `domain`.
fn key_of(path: &Option<PathBuf>, domain: &super::domain::Domain) -> anyhow::Result<Key> {
    if let Some(path) = path {
        let pem = String::from_utf8(read(path)?).context("the public key is not PEM text")?;
        let key = p384::ecdsa::VerifyingKey::from_public_key_pem(&pem)
            .with_context(|| format!("{} is not a P-384 public key", path.display()))?;
        let id = path.display().to_string();
        return Ok(Key { id, key });
    }
    domain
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
    text += &format!(
        "NOT AFTER       {} (unix {}). Clients refuse the document after this time\n",
        date(signed.not_after),
        signed.not_after
    );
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
    text += &format!(
        "sha512          {}\n",
        hex::encode(Sha512::digest(canonical))
    );
    text += &format!("signed part     {}\n", String::from_utf8_lossy(canonical));
    text
}

fn build(a: &BuildArgs, now: u64) -> anyhow::Result<String> {
    let input = String::from_utf8(read(&a.input)?).context("the input is not text")?;
    let signed: Signed =
        toml::from_str(&input).with_context(|| format!("parse {}", a.input.display()))?;
    let canonical = signed.canonical_json()?;
    check_max_validity(&signed, now)?;
    if let Some(previous) = &a.previous {
        let key = key(&a.public_key)?;
        let (bytes, previous, raw) = signed_of(previous)?;
        key.verify(&bytes, &raw)
            .with_context(|| format!("--previous and the approval key {}", key.id))?;
        trust::check_successor(&previous, &signed).context("against --previous")?;
    }
    let (json, tbs) = (a.out.join("trust.json"), a.out.join("trust.tbs"));
    write(&json, &canonical)?;
    write(&tbs, &trust::message(&canonical))?;
    let mut text = summary(&signed, &canonical);
    text += &format!("to sign         {}\n", tbs.display());
    text += &format!(
        "Sign {} with the offline approval key: ECDSA P-384 with SHA-384.\n\
         Then run: triton kbs trust assemble --signed {} --signature <file>\n",
        tbs.display(),
        json.display()
    );
    Ok(text)
}

fn check_max_validity(signed: &Signed, now: u64) -> anyhow::Result<()> {
    ensure!(
        signed.not_after <= now.saturating_add(trust::MAX_VALIDITY),
        "not_after {} is more than {} days after now, {}, the longest validity that this tool writes",
        date(signed.not_after),
        trust::MAX_VALIDITY / 86_400,
        date(now)
    );
    Ok(())
}

fn read_signed(path: &Path) -> anyhow::Result<(Vec<u8>, Signed)> {
    let mut canonical = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| {
            f.take(trust::MAX_SIGNED_LEN as u64 + 1)
                .read_to_end(&mut canonical)
        })
        .with_context(|| format!("read {}", path.display()))?;
    let signed = Signed::from_canonical_json(&canonical)
        .with_context(|| format!("{} is not a canonical signed part", path.display()))?;
    Ok((canonical, signed))
}

fn check_series(series: Option<&str>) -> anyhow::Result<()> {
    if let Some(series) = series {
        triton_attest::series::check_label(series).context("--series")?;
    }
    Ok(())
}

fn parse_transit_key(name: &str) -> Result<String, String> {
    if name
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Ok(name.to_owned())
    } else {
        Err("the key name must start with a letter or digit and use letters, digits, dots, dashes or underscores".into())
    }
}

async fn sign(a: &SignArgs, key: &Key, now: u64) -> anyhow::Result<String> {
    let (canonical, signed) = read_signed(&a.signed)?;
    ensure!(signed.not_after > now, "the trust policy has expired");
    check_max_validity(&signed, now)?;
    check_series(a.series.as_deref())?;
    let signature = transit_signature(a, &trust::message(&canonical)).await?;
    let bytes = verified_document(&canonical, &signature, a.series.as_deref(), key)?;
    let dir = a
        .out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create a temporary file in {}", dir.display()))?;
    file.write_all(&bytes)
        .with_context(|| format!("prepare {}", a.out.display()))?;
    file.persist(&a.out)
        .with_context(|| format!("write {}", a.out.display()))?;
    Ok(document_summary(&signed, &canonical, &a.out))
}

async fn transit_signature(a: &SignArgs, message: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut child = tokio::process::Command::new(&a.transit_cli)
        .args([
            "write",
            "-field=signature",
            &format!("transit/sign/{}", a.transit_key),
            "input=-",
            "hash_algorithm=sha2-384",
            "marshaling_algorithm=jws",
            "prehashed=false",
            &format!("key_version={}", a.key_version),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start the Transit client")?;
    let mut stdin = child.stdin.take().context("open Transit client input")?;
    let stdout = child.stdout.take().context("open Transit client output")?;
    const MAX_ANSWER: u64 = 256;
    let response = tokio::time::timeout(Duration::from_secs(30), async {
        let write_input = async move {
            stdin
                .write_all(STANDARD.encode(message).as_bytes())
                .await
                .context("write to the Transit client")
        };
        let read_output = async move {
            let mut bytes = Vec::new();
            stdout
                .take(MAX_ANSWER + 1)
                .read_to_end(&mut bytes)
                .await
                .context("read from the Transit client")?;
            ensure!(
                bytes.len() as u64 <= MAX_ANSWER,
                "the Transit client returned too much output"
            );
            Ok(bytes)
        };
        let (_, bytes) = tokio::try_join!(write_input, read_output)?;
        let status = child.wait().await.context("wait for the Transit client")?;
        ensure!(status.success(), "the Transit client failed ({status})");
        String::from_utf8(bytes).context("the Transit response is not UTF-8")
    })
    .await
    .context("the Transit client timed out")??;
    decode_transit_signature(response.trim(), a.key_version)
}

fn decode_transit_signature(response: &str, version: u32) -> anyhow::Result<Vec<u8>> {
    let (provider, rest) = response
        .split_once(':')
        .context("the Transit response has no signature envelope")?;
    ensure!(
        !provider.is_empty()
            && provider
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "the Transit response has an invalid signature envelope"
    );
    let (received, encoded) = rest
        .split_once(':')
        .context("the Transit response has no signature version")?;
    ensure!(
        received == format!("v{version}"),
        "the Transit response does not match key version {version}"
    );
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("the Transit signature is not unpadded base64url")?;
    ensure!(
        raw.len() == triton_attest::handoff::APPROVAL_LEN,
        "the Transit response is not a 96-byte P-384 signature"
    );
    Ok(raw)
}

fn assemble(a: &AssembleArgs) -> anyhow::Result<String> {
    let (canonical, signed) = read_signed(&a.signed)?;
    check_series(a.series.as_deref())?;
    let bytes = verified_document(
        &canonical,
        &read(&a.signature)?,
        a.series.as_deref(),
        &key(&a.public_key)?,
    )?;
    write(&a.out, &bytes)?;
    Ok(document_summary(&signed, &canonical, &a.out))
}

fn verified_document(
    canonical: &[u8],
    signature: &[u8],
    series: Option<&str>,
    key: &Key,
) -> anyhow::Result<Vec<u8>> {
    let raw = super::entry::raw_signature(signature)?;
    key.verify(canonical, &raw)
        .context("the signature is not a signature of this signed part by the approval key")?;
    let document = Document {
        series: series.map(str::to_owned),
        signed: Some(URL_SAFE_NO_PAD.encode(canonical)),
        signature: Some(URL_SAFE_NO_PAD.encode(raw)),
    };
    let bytes = serde_json::to_vec(&document)?;
    ensure!(
        bytes.len() <= super::series::MAX_TRUST_LEN,
        "the document is {} bytes, more than the {} that a client reads",
        bytes.len(),
        super::series::MAX_TRUST_LEN
    );
    Ok(bytes)
}

fn document_summary(signed: &Signed, canonical: &[u8], out: &Path) -> String {
    let mut text = summary(signed, canonical);
    text += &format!("document        {}\n", out.display());
    text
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
not_after = 1800086400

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
    }

    impl Bench {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pem = dir.path().join("key.pem");
            let text = key().key.to_public_key_pem(Default::default()).unwrap();
            std::fs::write(&pem, text).unwrap();
            Self { dir, pem }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn build(&self, input: &str, previous: Option<&str>) -> anyhow::Result<String> {
            std::fs::write(self.path("in.toml"), input).unwrap();
            build(
                &BuildArgs {
                    input: self.path("in.toml"),
                    previous: previous.map(|p| self.path(p)),
                    public_key: previous.map(|_| self.pem.clone()),
                    out: self.dir.path().to_owned(),
                },
                NOW,
            )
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

        #[cfg(unix)]
        fn sign_args(&self) -> SignArgs {
            SignArgs {
                signed: self.path("trust.json"),
                transit_cli: self.path("transit-client"),
                transit_key: "example-approval".to_owned(),
                key_version: 7,
                series: Some("a".to_owned()),
                out: self.path("v1.json"),
            }
        }

        #[cfg(unix)]
        fn mock_client(&self, response: &str, status: u8) {
            use std::os::unix::fs::PermissionsExt as _;

            let input = STANDARD.encode(std::fs::read(self.path("trust.tbs")).unwrap());
            let script = format!(
                "#!/bin/sh\nset -eu\n\
                 test \"$#\" = 8\n\
                 test \"$*\" = 'write -field=signature transit/sign/example-approval input=- hash_algorithm=sha2-384 marshaling_algorithm=jws prehashed=false key_version=7'\n\
                 test \"$(cat)\" = '{input}'\n\
                 printf '%s\\n' 'private client detail' >&2\n\
                 printf '%s\\n' '{response}'\n\
                 exit {status}\n"
            );
            let path = self.path("transit-client");
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn transit_key_is_one_path_segment() {
        assert_eq!(
            parse_transit_key("example.key-v1").unwrap(),
            "example.key-v1"
        );
        for name in ["", "..", "/example", "a/b", "a%2fb", "a b", "-a"] {
            assert!(parse_transit_key(name).is_err(), "{name}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transit_signs_the_domain_message_and_writes_the_verified_document() {
        let bench = Bench::new();
        bench.build(INPUT, None).unwrap();
        let tbs = std::fs::read(bench.path("trust.tbs")).unwrap();
        let signature: p384::ecdsa::Signature = signer().sign(&tbs);
        bench.mock_client(
            &format!(
                "transit:v7:{}",
                URL_SAFE_NO_PAD.encode(signature.to_bytes())
            ),
            0,
        );
        sign(&bench.sign_args(), &key(), NOW).await.unwrap();
        assert!(
            bench
                .verify("v1.json")
                .unwrap()
                .contains("the approval key signed")
        );
        let body = std::fs::read(bench.path("v1.json")).unwrap();
        let (signed, series) = trust::read(Ok(body), &key(), URL, NOW).unwrap();
        assert_eq!(signed.seq, 2);
        assert_eq!(series.as_deref(), Some("a"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transit_sign_preserves_output_when_verification_fails() {
        let bench = Bench::new();
        bench.build(INPUT, None).unwrap();
        let args = bench.sign_args();
        std::fs::write(&args.out, b"existing document").unwrap();
        let tbs = std::fs::read(bench.path("trust.tbs")).unwrap();
        let signature: p384::ecdsa::Signature = signer().sign(&tbs);
        let other = p384::ecdsa::SigningKey::from_slice(&[3; 48]).unwrap();
        let wrong_key: p384::ecdsa::Signature = other.sign(&tbs);
        for (reply, status, message) in [
            (
                format!(
                    "transit:v8:{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                ),
                0,
                "does not match key version 7",
            ),
            (
                format!(
                    "transit:v7:{}",
                    URL_SAFE_NO_PAD.encode(wrong_key.to_bytes())
                ),
                0,
                "not a signature of this signed part by the approval key",
            ),
            ("transit:v7:YQ".into(), 0, "not a 96-byte P-384 signature"),
            ("x".repeat(257), 0, "too much output"),
            ("".into(), 9, "Transit client failed"),
        ] {
            bench.mock_client(&reply, status);
            let err = sign(&args, &key(), NOW).await.unwrap_err().to_string();
            assert!(err.contains(message), "{err}");
            assert!(!err.contains("private client detail"), "{err}");
            assert_eq!(std::fs::read(&args.out).unwrap(), b"existing document");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn invalid_trust_input_stops_before_the_client_runs() {
        let bench = Bench::new();
        bench.build(INPUT, None).unwrap();
        let mut args = bench.sign_args();
        let canonical = std::fs::read(&args.signed).unwrap();
        std::fs::write(&args.out, b"existing document").unwrap();

        args.series = Some("not/a/series".into());
        assert!(
            sign(&args, &key(), NOW)
                .await
                .unwrap_err()
                .to_string()
                .contains("--series")
        );
        args.series = Some("a".into());
        assert!(
            sign(&args, &key(), NOW + 86_401)
                .await
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        std::fs::write(&args.signed, [&canonical[..], b"\n"].concat()).unwrap();
        assert!(
            sign(&args, &key(), NOW)
                .await
                .unwrap_err()
                .to_string()
                .contains("not a canonical signed part")
        );
        assert!(!args.transit_cli.exists());
        assert_eq!(std::fs::read(&args.out).unwrap(), b"existing document");
    }

    #[test]
    fn the_tool_builds_the_bytes_and_wraps_a_signature_made_elsewhere() {
        let bench = Bench::new();
        let text = bench.build(INPUT, None).unwrap();
        let canonical = std::fs::read(bench.path("trust.json")).unwrap();
        let signed = Signed::from_canonical_json(&canonical).unwrap();
        assert_eq!(signed.min_generation["a"], 1);
        assert_eq!(
            std::fs::read(bench.path("trust.tbs")).unwrap(),
            [trust::DOMAIN, &canonical].concat()
        );
        for want in [
            "sequence        2\n",
            "NOT AFTER       2027-01-16T08:00:00Z (unix 1800086400)",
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
        let (read, _) = trust::read(Ok(body), &key(), URL, NOW).unwrap();
        assert_eq!(read.min_generation["a"], 1);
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
    fn the_tool_shows_an_expiry_and_checks_the_previous_document() {
        let bench = Bench::new();
        bench.build(INPUT, None).unwrap();
        bench.assemble("live.json").unwrap();
        // A higher sequence that keeps everything passes, with any expiry in the window.
        let next = INPUT
            .replace("seq = 2", "seq = 3")
            .replace("1800086400", "1800000000");
        let text = bench.build(&next, Some("live.json")).unwrap();
        assert!(
            text.contains("NOT AFTER       2027-01-15T08:00:00Z (unix 1800000000)"),
            "{text}"
        );
        for (want, input) in [
            ("seq 2 is not above", INPUT.to_owned()),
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
        loose.min_generation.insert("a".into(), 0);
        let loose = loose.canonical_json().unwrap();
        let sign = |prefix: &[u8], key: &p384::ecdsa::SigningKey| {
            let signature: p384::ecdsa::Signature = key.sign(&[prefix, &loose[..]].concat());
            Some(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()))
        };
        let other = p384::ecdsa::SigningKey::from_slice(&[9; 48]).unwrap();
        let handoff = triton_attest::handoff::APPROVAL_DOMAIN;
        let dropped = next.replace("a = 1", "a = 0");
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
        // With no key named, `--previous` is checked under the key of the build. The test
        // signer is another key, so the document is refused.
        std::fs::write(bench.path("in.toml"), &next).unwrap();
        let err = build(
            &BuildArgs {
                input: bench.path("in.toml"),
                previous: Some(bench.path("live.json")),
                public_key: None,
                out: bench.dir.path().to_owned(),
            },
            NOW,
        )
        .unwrap_err();
        let want = match crate::kbs::domain::OFFICIAL.approval_key {
            Some(_) => "--previous and the approval key",
            None => "pass --public-key",
        };
        assert!(format!("{err:#}").contains(want), "{err:#}");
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
        // An expiry past the year 9999 is refused before any summary.
        let late = INPUT.replace("1800086400", "18446744073709551615");
        assert!(bench.build(&late, None).is_err());
        // An input with an unknown key or a bad value writes nothing new.
        assert!(bench.build(&format!("{INPUT}\n[extra]\n"), None).is_err());
        assert!(
            bench
                .build(&INPUT.replace("seq = 2", "seq = 0"), None)
                .is_err()
        );
    }

    #[test]
    fn the_tool_writes_an_end_within_the_window_only() {
        let bench = Bench::new();
        let open = INPUT.replace("not_after = 1800086400\n", "");
        let err = bench.build(&open, None).unwrap_err();
        assert!(
            format!("{err:#}").contains("missing field `not_after`"),
            "{err:#}"
        );
        let end = |at: u64| INPUT.replace("1800086400", &at.to_string());
        bench.build(&end(NOW + trust::MAX_VALIDITY), None).unwrap();
        let err = bench
            .build(&end(NOW + trust::MAX_VALIDITY + 1), None)
            .unwrap_err();
        let want = "not_after 2027-04-15T08:00:01Z is more than 90 days after now, \
                    2027-01-15T08:00:00Z, the longest validity that this tool writes";
        assert!(format!("{err:#}").ends_with(want), "{err:#}");
    }

    /// With no key file named, the tool takes the key of the build. A build without a key
    /// has none to take.
    #[test]
    fn the_tool_takes_the_key_of_the_build_or_stops() {
        use crate::kbs::domain::{Domain, OFFICIAL};
        let keyless = Domain {
            approval_key: None,
            ..OFFICIAL
        };
        let err = key_of(&None, &keyless).err().unwrap();
        assert!(format!("{err:#}").contains("pass --public-key"), "{err:#}");
        use p384::pkcs8::EncodePublicKey as _;
        let der = signer().verifying_key().to_public_key_der().unwrap();
        let (id, spki) = ("test-only:v1", URL_SAFE_NO_PAD.encode(der.as_bytes()));
        let with = Domain {
            approval_key: Some((id, spki.leak())),
            ..OFFICIAL
        };
        assert_eq!(key_of(&None, &with).unwrap().id, id);
        if let Some((id, _)) = OFFICIAL.approval_key {
            assert_eq!(super::key(&None).unwrap().id, id);
        }
    }
}
