//! `triton kbs trust`: prepare, sign, assemble, or check a trust document.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha512};
use triton_attest::handoff::chain::Chain;

use super::establish::{self, Ground, Net};
use super::transit::Transit;
use super::trust::{self, Document, Key, Signed};
use super::{release, verify as kbs};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the canonical signed part and the bytes to sign from an input file.
    Build(BuildArgs),
    /// Sign a canonical trust policy through the Transit API.
    ///
    /// Set VAULT_ADDR to the HTTPS server. Authentication uses VAULT_TOKEN or ~/.vault-token.
    Sign(SignArgs),
    /// Check a signature over the bytes to sign and write the trust document.
    Assemble(AssembleArgs),
    /// Check the signed part of a trust document.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
pub struct BuildArgs {
    /// The input, as TOML: `seq`, `not_after` at most 90 days ahead, `min_tcb.<product>` with
    /// bl, tee, snp, ucode and fmc on Turin, and one table `series.<label>` for each series with
    /// genesis, genesis_release_sums and min_generation. `series.<label>.checkpoint` is optional,
    /// with generation and chain_head. The TCB minimum does not apply to the past reports up to
    /// it, and the command lists them. When min_tcb rises, the live KBS of every series must
    /// verify under the new document. Otherwise that holds for each new or changed series block.
    /// If one fails, the command writes no file.
    #[arg(long, verbatim_doc_comment)]
    input: PathBuf,
    /// The trust document that is live now. The new one must keep everything it holds. Without
    /// this option the command builds a first document, with `seq` 1, and compares nothing.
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
    /// Approval key name in the server's transit mount.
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
        Command::Build(a) => {
            let net = establish::Live::new(release::dir_or_default(None)?, None)?;
            build(&a, now, &net, &Ground::compiled()?).await?
        }
        Command::Sign(a) => sign(&a, &key(&None)?, now, Transit::from_environment).await?,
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
    for (product, min) in &signed.min_tcb {
        text += &format!("min tcb         {product} {}\n", min.tcb());
    }
    for (label, series) in &signed.series {
        let checkpoint = match &series.checkpoint {
            Some(c) => format!("generation {} {}", c.generation, c.chain_head),
            None => "none: the TCB minimum applies to the whole history".into(),
        };
        text += &format!(
            "\nSERIES {label}\n  genesis         {}\n  genesis sums    {}\n  \
             min generation  {}\n  checkpoint      {checkpoint}\n",
            series.genesis, series.genesis_release_sums, series.min_generation
        );
    }
    text.push('\n');
    text += &format!(
        "sha512          {}\n",
        hex::encode(Sha512::digest(canonical))
    );
    text += &format!("signed part     {}\n", String::from_utf8_lossy(canonical));
    text
}

/// Verifies the live KBS of `series` under the unsigned document `next`. Returns the history that
/// its checkpoint signs off, or the result of the check when it has none.
async fn sign_off(
    series: &str,
    next: &Signed,
    previous: &Signed,
    key: &Key,
    net: &impl Net,
    ground: &Ground,
) -> anyhow::Result<String> {
    let live = establish::run_unsigned(series, next, &key.id, net, ground)
        .await
        .with_context(|| format!("verify the live KBS of series {series} under this document"))?;
    let old = previous.series.get(series);
    if let Some(old) = old.and_then(|s| s.checkpoint.as_ref()) {
        let chain = Chain::from_json(&live.session.handoffs)?;
        kbs::check_contains(&chain, old).context("--previous")?;
    }
    let checked = &live.checked;
    if checked.checkpoint.is_none() {
        return Ok(format!(
            "\nLIVE CHECK of series {series}, without a checkpoint: {} at generation {}. Its whole \
             history meets the minimum.\n\n",
            checked.evidence_release, checked.generation
        ));
    }
    let below = checked.excused().count();
    let mut text = format!(
        "\nHISTORY of series {series} that this checkpoint signs off: {} reports, {below} below the \
         minimum.\nClients no longer hold these reports to a TCB minimum, now or after a later raise:\n",
        checked.history.len()
    );
    for past in &checked.history {
        text += &format!("  {past}\n");
    }
    text += &format!(
        "The live KBS is {} at generation {} and meets the minimum.\n\n",
        checked.evidence_release, checked.generation
    );
    Ok(text)
}

async fn build(a: &BuildArgs, now: u64, net: &impl Net, ground: &Ground) -> anyhow::Result<String> {
    let input = String::from_utf8(read(&a.input)?).context("the input is not text")?;
    let signed: Signed =
        toml::from_str(&input).with_context(|| format!("parse {}", a.input.display()))?;
    let canonical = signed.canonical_json()?;
    check_max_validity(&signed, now)?;
    let mut history = String::new();
    if let Some(previous) = &a.previous {
        let key = key(&a.public_key)?;
        let (bytes, previous, raw) = signed_of(previous)?;
        key.verify(&bytes, &raw)
            .with_context(|| format!("--previous and the approval key {}", key.id))?;
        trust::check_successor(&previous, &signed).context("against --previous")?;
        // [`trust::check_successor`] refuses a lower minimum, so a different one is higher.
        let raised = signed.min_tcb != previous.min_tcb;
        for (series, block) in &signed.series {
            let old = previous.series.get(series);
            if !raised && old == Some(block) {
                history += &format!(
                    "Series {series} is the one of --previous, and no minimum rises. The live KBS \
                     was not read.\n"
                );
                continue;
            }
            let old = old.and_then(|old| old.checkpoint.as_ref());
            let why = match &block.checkpoint {
                Some(_) if raised => {
                    "this document raises min_tcb, so the checkpoint can excuse more reports"
                }
                None if raised => "this document raises min_tcb for the whole history",
                Some(new) if old != Some(new) => "the checkpoint is new or moved",
                _ => "its block is new or changed",
            };
            let advice = match block.checkpoint {
                Some(_) => String::new(),
                None => format!(
                    ". If only its past reports are below the minimum, add \
                     [series.{series}.checkpoint] for it"
                ),
            };
            history += &sign_off(series, &signed, &previous, &key, net, ground)
                .await
                .with_context(|| {
                    format!("series {series}: {why}, and the live KBS must verify first{advice}")
                })?;
        }
    } else {
        ensure!(
            signed.seq == 1,
            "seq is {}, and a document without --previous is a first document, with seq 1. Pass \
             the trust document that is live now with --previous",
            signed.seq
        );
        ensure!(
            signed.series.values().all(|s| s.checkpoint.is_none()),
            "a checkpoint needs --previous, the trust document that is live now"
        );
        history += "FIRST DOCUMENT: no --previous, so NOTHING WAS COMPARED. A series or a minimum \
                    of a live document can be missing here.\n";
    }
    let (json, tbs) = (a.out.join("trust.json"), a.out.join("trust.tbs"));
    write(&json, &canonical)?;
    write(&tbs, &trust::message(&canonical))?;
    let mut text = summary(&signed, &canonical);
    text += &history;
    text += &format!("to sign         {}\n", tbs.display());
    text += &format!(
        "Sign it through Transit: triton kbs trust sign --signed {json} --transit-key <name> --key-version <n>\n\
         Or sign {tbs} with the approval key, ECDSA P-384 with SHA-384, and run:\n\
         triton kbs trust assemble --signed {json} --signature <file>\n",
        json = json.display(),
        tbs = tbs.display(),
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

async fn sign(
    a: &SignArgs,
    key: &Key,
    now: u64,
    connect: impl FnOnce() -> anyhow::Result<Transit>,
) -> anyhow::Result<String> {
    let (canonical, signed) = read_signed(&a.signed)?;
    ensure!(signed.not_after > now, "the trust policy has expired");
    check_max_validity(&signed, now)?;
    check_series(a.series.as_deref())?;
    let signature = connect()?
        .sign(&a.transit_key, a.key_version, &trust::message(&canonical))
        .await?;
    let signature = decode_transit_signature(&signature, a.key_version)?;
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
        .map_err(|_| anyhow::anyhow!("the Transit signature is not unpadded base64url"))?;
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
    use crate::kbs::establish::tests::{At, Fake, LOW, LiveKbs, live_ground};
    use crate::kbs::trust::tests::{NOW, URL, body, key, signer};

    const INPUT: &str = r#"
seq = 1
not_after = 1800086400

[series.a]
genesis = "01010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101"
genesis_release_sums = "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
min_generation = 1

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

        /// Builds without a KBS to read: any read fails the test.
        async fn build(&self, input: &str, previous: Option<&str>) -> anyhow::Result<String> {
            let net = Fake::fixture();
            let built = self.build_on(&net, input, previous).await;
            assert!(net.calls().is_empty(), "{:?}", net.calls());
            built
        }

        async fn build_on(
            &self,
            net: &impl Net,
            input: &str,
            previous: Option<&str>,
        ) -> anyhow::Result<String> {
            std::fs::write(self.path("in.toml"), input).unwrap();
            build(
                &BuildArgs {
                    input: self.path("in.toml"),
                    previous: previous.map(|p| self.path(p)),
                    public_key: previous.map(|_| self.pem.clone()),
                    out: self.dir.path().to_owned(),
                },
                NOW,
                net,
                &live_ground(self.dir.path()),
            )
            .await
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

        fn sign_args(&self) -> SignArgs {
            SignArgs {
                signed: self.path("trust.json"),
                transit_key: "example-approval".to_owned(),
                key_version: 7,
                series: Some("a".to_owned()),
                out: self.path("v1.json"),
            }
        }

        async fn mock_transit(&self, response: String, status: u16) -> Transit {
            use axum::http::{HeaderMap, StatusCode};

            let tbs = std::fs::read(self.path("trust.tbs")).unwrap();
            let want = serde_json::json!({
                "hash_algorithm": "sha2-384",
                "input": base64::engine::general_purpose::STANDARD.encode(tbs),
                "key_version": 7,
                "marshaling_algorithm": "jws",
                "prehashed": false,
            });
            let app = axum::Router::new().route(
                "/v1/transit/sign/example-approval",
                axum::routing::post(
                    move |headers: HeaderMap, axum::Json(body): axum::Json<serde_json::Value>| {
                        let want = want.clone();
                        let response = response.clone();
                        async move {
                            assert_eq!(headers["x-vault-token"], "fixture-token");
                            assert_eq!(headers["x-vault-namespace"], "test-namespace");
                            assert_eq!(body, want);
                            (StatusCode::from_u16(status).unwrap(), response)
                        }
                    },
                ),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Transit::at_fixture(address, "fixture-token", "test-namespace").unwrap()
        }
    }

    impl Bench {
        /// Writes `signed` as the signed document `name`.
        fn live(&self, name: &str, signed: &Signed) {
            std::fs::write(self.path(name), body(signed)).unwrap();
        }

        fn wrote(&self) -> bool {
            self.path("trust.json").exists() || self.path("trust.tbs").exists()
        }
    }

    /// The input of a document with sequence `seq` that pins `kbs`, with its checkpoint.
    fn input(kbs: &LiveKbs, seq: u64, checkpoint: Option<(usize, &str)>) -> String {
        let mut text = format!(
            "seq = {seq}\nnot_after = 1800086400\n[series.a]\ngenesis = \"{}\"\n\
             genesis_release_sums = \"{}\"\nmin_generation = 0\n",
            kbs.genesis,
            "11".repeat(32)
        );
        if let Some((generation, head)) = checkpoint {
            text += &format!(
                "[series.a.checkpoint]\ngeneration = {generation}\nchain_head = \"{head}\"\n"
            );
        }
        text
    }

    #[tokio::test]
    async fn a_new_checkpoint_shows_the_history_that_it_signs_off() {
        let bench = Bench::new();
        let old = [At::Genesis, At::Receiver(1)];
        let kbs = LiveKbs::new(3, |at| old.contains(&at).then_some(LOW));
        bench.live("live.json", &kbs.signed(None));
        let next = input(&kbs, 2, Some((2, &kbs.heads[2])));
        let text = bench
            .build_on(&kbs.net, &next, Some("live.json"))
            .await
            .unwrap();
        assert!(
            text.contains(&format!(
                "  checkpoint      generation 2 {}\n",
                kbs.heads[2]
            )),
            "{text}"
        );
        assert!(text.contains("5 reports, 2 below the minimum"), "{text}");
        let min = triton_attest::testing::TCB;
        let lines: Vec<_> = text
            .lines()
            .filter(|l| l.starts_with("  generation "))
            .collect();
        assert_eq!(
            lines,
            [
                format!(
                    "  generation 0 as genesis: kbs-v0.1.0 on Milan tcb {LOW}, BELOW the minimum {min}"
                ),
                format!(
                    "  generation 0 as sender: kbs-v0.1.0 on Milan tcb {min}, meets the minimum {min}"
                ),
                format!(
                    "  generation 1 as receiver: kbs-v0.2.0 on Milan tcb {LOW}, BELOW the minimum {min}"
                ),
                format!(
                    "  generation 1 as sender: kbs-v0.2.0 on Milan tcb {min}, meets the minimum {min}"
                ),
                format!(
                    "  generation 2 as receiver: kbs-v0.2.1 on Milan tcb {min}, meets the minimum {min}"
                ),
            ]
        );
        assert!(
            text.contains("The live KBS is kbs-v0.2.2 at generation 3 and meets the minimum."),
            "{text}"
        );
        let written = std::fs::read(bench.path("trust.json")).unwrap();
        let written = Signed::from_canonical_json(&written).unwrap();
        assert_eq!(written.series["a"].checkpoint, Some(kbs.checkpoint(2)));
    }

    #[tokio::test]
    async fn an_unchanged_checkpoint_needs_no_kbs_and_a_moved_one_does() {
        let bench = Bench::new();
        let kbs = LiveKbs::new(2, |_| None);
        kbs.net.down.set(true);
        bench.live("live.json", &kbs.signed(Some(1)));
        // A new or moved checkpoint stops when the live KBS does not answer.
        bench.live("plain.json", &kbs.signed(None));
        for (previous, n) in [("plain.json", 1), ("live.json", 2)] {
            let next = input(&kbs, 2, Some((n, &kbs.heads[n])));
            let err = bench
                .build_on(&kbs.net, &next, Some(previous))
                .await
                .unwrap_err();
            assert!(format!("{err:#}").contains("connection refused"), "{err:#}");
            assert!(!bench.wrote());
        }
        // The same checkpoint is carried over without a read.
        let same = input(&kbs, 2, Some((1, &kbs.heads[1])));
        let text = bench.build(&same, Some("live.json")).await.unwrap();
        assert!(
            text.contains(
                "Series a is the one of --previous, and no minimum rises. The live KBS was not"
            ),
            "{text}"
        );
        assert!(bench.wrote());
        // It moves once the KBS answers.
        kbs.net.down.set(false);
        let next = input(&kbs, 2, Some((2, &kbs.heads[2])));
        bench
            .build_on(&kbs.net, &next, Some("live.json"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_raised_minimum_shows_what_an_unchanged_checkpoint_newly_excuses() {
        let kbs = LiveKbs::new(2, |at| (at == At::Receiver(1)).then_some(LOW));
        let min = |snp: u8| format!("[min_tcb.milan]\nbl = 0\ntee = 0\nsnp = {snp}\nucode = 0\n");
        let same = input(&kbs, 2, Some((1, &kbs.heads[1])));
        // The compiled floor of this build is the old one, and the history meets it.
        let mut previous = kbs.signed(Some(1));
        let start = trust::Min {
            bl: 0,
            fmc: None,
            snp: LOW.snp,
            tee: 0,
            ucode: 0,
        };
        previous.min_tcb.insert("milan".into(), start);
        let high = triton_attest::testing::TCB.snp;
        // The first document has a lower minimum, or none for the product.
        for previous in [previous.clone(), kbs.signed(Some(1))] {
            let bench = Bench::new();
            bench.live("live.json", &previous);
            let raised = same.clone() + &min(high);
            let build = async || {
                std::fs::write(bench.path("in.toml"), &raised).unwrap();
                let args = BuildArgs {
                    input: bench.path("in.toml"),
                    previous: Some(bench.path("live.json")),
                    public_key: Some(bench.pem.clone()),
                    out: bench.dir.path().to_owned(),
                };
                let mut ground = live_ground(bench.dir.path());
                ground.floor = |_| LOW;
                super::build(&args, NOW, &kbs.net, &ground).await
            };
            kbs.net.down.set(true);
            let err = format!("{:#}", build().await.unwrap_err());
            assert!(err.contains("raises min_tcb"), "{err}");
            assert!(err.contains("connection refused"), "{err}");
            assert!(!bench.wrote());
            kbs.net.down.set(false);
            let text = build().await.unwrap();
            assert!(text.contains("3 reports, 1 below the minimum"), "{text}");
            let below: Vec<_> = text.lines().filter(|l| l.contains("BELOW")).collect();
            assert_eq!(below.len(), 1, "{text}");
            assert!(below[0].contains("generation 1 as receiver"), "{text}");
        }
        // The same minimum needs no KBS.
        let bench = Bench::new();
        bench.live("live.json", &previous);
        let kept = same + &min(LOW.snp);
        bench.build(&kept, Some("live.json")).await.unwrap();
    }

    #[tokio::test]
    async fn the_tool_refuses_a_checkpoint_that_a_client_or_the_previous_document_refuses() {
        let other = "07".repeat(64);
        let kbs = LiveKbs::new(3, |_| None);
        let refused = async |kbs: &LiveKbs, previous: Option<&Signed>, next: String, want: &str| {
            let bench = Bench::new();
            if let Some(previous) = previous {
                bench.live("live.json", previous);
            }
            let err = bench
                .build_on(&kbs.net, &next, previous.map(|_| "live.json"))
                .await
                .unwrap_err();
            assert!(format!("{err:#}").contains(want), "{want}: {err:#}");
            assert!(!bench.wrote(), "{want}");
        };
        let plain = kbs.signed(None);
        let at = |n: usize| input(&kbs, 2, Some((n, &kbs.heads[n])));
        // The rule against the previous document needs that document.
        let first = at(1).replace("seq = 2", "seq = 1");
        refused(&kbs, None, first, "a checkpoint needs --previous").await;
        // The live chain does not hold it.
        let forked = input(&kbs, 2, Some((2, &other)));
        refused(&kbs, Some(&plain), forked, "has another history").await;
        let ahead = input(&kbs, 2, Some((4, &other)));
        refused(&kbs, Some(&plain), ahead, "ends at generation 3").await;
        // It moves back, changes or goes away.
        let second = kbs.signed(Some(2));
        refused(&kbs, Some(&second), at(1), "moves back").await;
        let changed = input(&kbs, 2, Some((2, &other)));
        refused(&kbs, Some(&second), changed, "another chain_head").await;
        refused(&kbs, Some(&second), input(&kbs, 2, None), "is missing").await;
        // The live chain holds the new one and lacks the previous one.
        let mut lost = kbs.signed(Some(1));
        lost.a().checkpoint.as_mut().unwrap().chain_head = other;
        refused(&kbs, Some(&lost), at(3), "--previous: the checkpoint names").await;
        // The live VM, or a holder after the checkpoint, is below the new minimum.
        for low in [At::Leaf, At::Receiver(3)] {
            let kbs = LiveKbs::new(3, |at| (at == low).then_some(LOW));
            let next = input(&kbs, 2, Some((2, &kbs.heads[2])));
            refused(&kbs, Some(&kbs.signed(None)), next, "below the minimum").await;
        }
    }

    /// Series a and series b, each at its own address.
    struct Two {
        a: LiveKbs,
        b: LiveKbs,
    }

    impl Net for Two {
        async fn trust_document(&self, _: &str) -> anyhow::Result<Vec<u8>> {
            anyhow::bail!("the tool reads no published document")
        }

        async fn session(&self, url: &str) -> anyhow::Result<kbs::Session> {
            match url {
                "https://kbs-a.ontriton.io" => self.a.net.session(url).await,
                "https://kbs-b.ontriton.io" => self.b.net.session(url).await,
                _ => anyhow::bail!("no KBS at {url}"),
            }
        }

        async fn release(&self, tag: &str) -> anyhow::Result<release::Loaded> {
            // Both series run the same releases, and series b ran the most.
            self.b.net.release(tag).await
        }

        async fn kds_vcek(&self, report: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.a.net.kds_vcek(report).await
        }
    }

    impl Two {
        /// The input that pins both series, with a checkpoint for each number.
        fn input(&self, seq: u64, a: Option<usize>, b: Option<usize>) -> String {
            let block = |kbs: &LiveKbs, n: Option<usize>| {
                input(kbs, seq, n.map(|n| (n, kbs.heads[n].as_str())))
            };
            let b = block(&self.b, b).replace("series.a", "series.b");
            let b = b.split_once("[series.b]").unwrap().1;
            format!("{}[series.b]{b}", block(&self.a, a))
        }

        /// The live document with both series and the Milan minimum [`LOW`].
        fn signed(&self, a: Option<usize>, b: Option<usize>) -> Signed {
            let mut signed = self.a.signed(a);
            signed
                .series
                .insert("b".into(), self.b.signed(b).series["a"].clone());
            signed.min_tcb.insert("milan".into(), milan(LOW));
            signed
        }
    }

    fn milan(tcb: triton_attest::Tcb) -> trust::Min {
        trust::Min {
            bl: tcb.bootloader,
            fmc: None,
            snp: tcb.snp,
            tee: tcb.tee,
            ucode: tcb.microcode,
        }
    }

    /// The input lines of a Milan minimum.
    fn milan_input(tcb: triton_attest::Tcb) -> String {
        let min = milan(tcb);
        format!(
            "[min_tcb.milan]\nbl = {}\ntee = {}\nsnp = {}\nucode = {}\n",
            min.bl, min.tee, min.snp, min.ucode
        )
    }

    /// Builds against a compiled floor of [`LOW`], so the signed minimum alone decides.
    async fn build_low(bench: &Bench, net: &impl Net, input: &str) -> Result<String, String> {
        std::fs::write(bench.path("in.toml"), input).unwrap();
        let args = BuildArgs {
            input: bench.path("in.toml"),
            previous: Some(bench.path("live.json")),
            public_key: Some(bench.pem.clone()),
            out: bench.dir.path().to_owned(),
        };
        let mut ground = live_ground(bench.dir.path());
        ground.floor = |_| LOW;
        let built = build(&args, NOW, net, &ground).await;
        built.map_err(|e| format!("{e:#}"))
    }

    /// A raise can end a series without a checkpoint, so its live KBS verifies first too.
    #[tokio::test]
    async fn a_raised_minimum_needs_every_series_to_verify() {
        let high = triton_attest::testing::TCB;
        let two = |b_genesis: Option<triton_attest::Tcb>| Two {
            a: LiveKbs::new(1, |at| (at == At::Genesis).then_some(LOW)),
            b: LiveKbs::of("b", 2, move |at| b_genesis.filter(|_| at == At::Genesis)),
        };
        // Series b alone fails: its genesis is below the new minimum, and no checkpoint covers it.
        let net = two(Some(LOW));
        let bench = Bench::new();
        bench.live("live.json", &net.signed(Some(1), None));
        let raised = net.input(2, Some(1), None) + &milan_input(high);
        let err = build_low(&bench, &net, &raised).await.unwrap_err();
        for want in [
            "series b: this document raises min_tcb",
            "add [series.b.checkpoint]",
            "verify the genesis record",
            "below the minimum",
        ] {
            assert!(err.contains(want), "{want}: {err}");
        }
        assert!(!bench.wrote());
        // The checkpoint that the error asks for makes the same raise pass.
        let covered = net.input(2, Some(1), Some(2)) + &milan_input(high);
        let text = build_low(&bench, &net, &covered).await.unwrap();
        assert!(text.contains("HISTORY of series a that"), "{text}");
        assert!(text.contains("HISTORY of series b that"), "{text}");

        // A series whose whole history meets the new minimum needs no checkpoint.
        let net = two(None);
        let bench = Bench::new();
        bench.live("live.json", &net.signed(Some(1), None));
        let raised = net.input(2, Some(1), None) + &milan_input(high);
        let text = build_low(&bench, &net, &raised).await.unwrap();
        assert!(
            text.contains("LIVE CHECK of series b, without a checkpoint"),
            "{text}"
        );
        // It must answer.
        let bench = Bench::new();
        bench.live("live.json", &net.signed(Some(1), None));
        net.b.net.down.set(true);
        let err = build_low(&bench, &net, &raised).await.unwrap_err();
        assert!(
            err.contains("series b: ") && err.contains("connection refused"),
            "{err}"
        );
        assert!(!bench.wrote());
        // The same minimum and the same blocks need no KBS.
        net.a.net.down.set(true);
        let same = net.input(2, Some(1), None) + &milan_input(LOW);
        build_low(&bench, &net, &same).await.unwrap();
    }

    /// One series without a checkpoint: a genesis at SNP 7 and a minimum that goes to 8.
    #[tokio::test]
    async fn a_raise_above_the_genesis_of_a_series_without_a_checkpoint_writes_nothing() {
        let kbs = LiveKbs::new(2, |at| (at == At::Genesis).then_some(LOW));
        let high = triton_attest::testing::TCB;
        assert_eq!((LOW.snp, high.snp), (7, 8));
        let bench = Bench::new();
        let mut previous = kbs.signed(None);
        previous.min_tcb.insert("milan".into(), milan(LOW));
        // The product had a lower minimum, or none.
        for previous in [previous, kbs.signed(None)] {
            bench.live("live.json", &previous);
            let raised = input(&kbs, 2, None) + &milan_input(high);
            let err = build_low(&bench, &kbs.net, &raised).await.unwrap_err();
            assert!(err.contains("add [series.a.checkpoint]"), "{err}");
            assert!(!bench.wrote());
        }
    }

    /// Without a raise, a new or changed block verifies live and an unchanged one stays offline.
    #[tokio::test]
    async fn a_new_or_changed_block_verifies_live() {
        let net = Two {
            a: LiveKbs::new(1, |_| None),
            b: LiveKbs::of("b", 1, |_| None),
        };
        net.a.net.down.set(true);
        let mut only_a = net.signed(Some(1), None);
        only_a.series.remove("b");
        let min = milan_input(LOW);
        let new = net.input(2, Some(1), None) + &min;
        let generation = |n: u64| {
            let (a, b) = new.split_once("[series.b]").unwrap();
            let b = b.replace("min_generation = 0", &format!("min_generation = {n}"));
            format!("{a}[series.b]{b}")
        };
        let both = net.signed(Some(1), None);
        let cases = [
            (&only_a, new.clone(), None),
            (
                &only_a,
                new.replace(&net.b.genesis, &"07".repeat(64)),
                Some("is not the pinned genesis"),
            ),
            (&both, generation(1), None),
            (&both, generation(2), Some("below the minimum generation 2")),
        ];
        for (previous, input, refused) in cases {
            let bench = Bench::new();
            bench.live("live.json", previous);
            let built = build_low(&bench, &net, &input).await;
            match refused {
                None => {
                    let text = built.unwrap();
                    assert!(text.contains("LIVE CHECK of series b"), "{text}");
                    assert!(text.contains("Series a is the one of --previous"), "{text}");
                }
                Some(want) => {
                    let err = built.unwrap_err();
                    assert!(
                        err.contains("series b: its block is new or changed"),
                        "{err}"
                    );
                    assert!(err.contains(want), "{want}: {err}");
                }
            }
            assert_eq!(bench.wrote(), refused.is_none());
        }
    }

    fn signature_response(signature: &str) -> String {
        serde_json::json!({"data": {"signature": signature}}).to_string()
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

    #[tokio::test]
    async fn transit_signs_the_domain_message_and_writes_the_verified_document() {
        let bench = Bench::new();
        bench.build(INPUT, None).await.unwrap();
        let tbs = std::fs::read(bench.path("trust.tbs")).unwrap();
        let signature: p384::ecdsa::Signature = signer().sign(&tbs);
        let signature = format!(
            "transit:v7:{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        let transit = bench
            .mock_transit(signature_response(&signature), 200)
            .await;
        sign(&bench.sign_args(), &key(), NOW, || Ok(transit))
            .await
            .unwrap();
        assert!(
            bench
                .verify("v1.json")
                .unwrap()
                .contains("the approval key signed")
        );
        let body = std::fs::read(bench.path("v1.json")).unwrap();
        let (signed, series) = trust::read(Ok(body), &key(), URL, NOW).unwrap();
        assert_eq!(signed.seq, 1);
        assert_eq!(series.as_deref(), Some("a"));
    }

    #[tokio::test]
    async fn transit_sign_preserves_output_when_verification_fails() {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        let bench = Bench::new();
        bench.build(INPUT, None).await.unwrap();
        let args = bench.sign_args();
        std::fs::write(&args.out, b"existing document").unwrap();
        let tbs = std::fs::read(bench.path("trust.tbs")).unwrap();
        let signature: p384::ecdsa::Signature = signer().sign(&tbs);
        let other = p384::ecdsa::SigningKey::from_slice(&[3; 48]).unwrap();
        let wrong_key: p384::ecdsa::Signature = other.sign(&tbs);
        // The approval key over the SHA-256 of the message, the default hash of the Transit API.
        let sha256 = sha2::Sha256::digest(&tbs);
        let wrong_hash: p384::ecdsa::Signature = signer().sign_prehash(&sha256).unwrap();
        for (reply, status, message) in [
            (
                signature_response(&format!(
                    "transit:v8:{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                )),
                200,
                "does not match key version 7",
            ),
            (
                signature_response(&format!(
                    "transit:v7:{}",
                    URL_SAFE_NO_PAD.encode(wrong_key.to_bytes())
                )),
                200,
                "not a signature of this signed part by the approval key",
            ),
            (
                signature_response(&format!(
                    "transit:v7:{}",
                    URL_SAFE_NO_PAD.encode(wrong_hash.to_bytes())
                )),
                200,
                "not a signature of this signed part by the approval key",
            ),
            (
                signature_response("transit:v7:YQ"),
                200,
                "not a 96-byte P-384 signature",
            ),
            ("x".repeat(17 * 1024), 200, "within 16384 bytes"),
            ("private response detail".into(), 403, "HTTP 403"),
            (
                r#"{"data":{"signature":{"private response detail":true}}}"#.into(),
                200,
                "no valid signature field",
            ),
        ] {
            let transit = bench.mock_transit(reply, status).await;
            let err = sign(&args, &key(), NOW, || Ok(transit)).await.unwrap_err();
            let err = format!("{err:#}");
            assert!(err.contains(message), "{err}");
            assert!(!err.contains("private response detail"), "{err}");
            assert!(!err.contains("fixture-token"), "{err}");
            assert_eq!(std::fs::read(&args.out).unwrap(), b"existing document");
        }
    }

    #[tokio::test]
    async fn invalid_trust_input_stops_before_the_client_runs() {
        let bench = Bench::new();
        bench.build(INPUT, None).await.unwrap();
        let mut args = bench.sign_args();
        let canonical = std::fs::read(&args.signed).unwrap();
        std::fs::write(&args.out, b"existing document").unwrap();
        let no_connection = || panic!("invalid input reached the Transit setup");

        args.series = Some("not/a/series".into());
        assert!(
            sign(&args, &key(), NOW, no_connection)
                .await
                .unwrap_err()
                .to_string()
                .contains("--series")
        );
        args.series = Some("a".into());
        assert!(
            sign(&args, &key(), NOW + 86_401, no_connection)
                .await
                .unwrap_err()
                .to_string()
                .contains("expired")
        );
        std::fs::write(&args.signed, [&canonical[..], b"\n"].concat()).unwrap();
        assert!(
            sign(&args, &key(), NOW, no_connection)
                .await
                .unwrap_err()
                .to_string()
                .contains("not a canonical signed part")
        );
        assert_eq!(std::fs::read(&args.out).unwrap(), b"existing document");
    }

    #[tokio::test]
    async fn the_tool_builds_the_bytes_and_wraps_a_signature_made_elsewhere() {
        let bench = Bench::new();
        let text = bench.build(INPUT, None).await.unwrap();
        let canonical = std::fs::read(bench.path("trust.json")).unwrap();
        let signed = Signed::from_canonical_json(&canonical).unwrap();
        assert_eq!(signed.series["a"].min_generation, 1);
        assert_eq!(
            std::fs::read(bench.path("trust.tbs")).unwrap(),
            [trust::DOMAIN, &canonical].concat()
        );
        for want in [
            "sequence        1\n",
            "NOT AFTER       2027-01-16T08:00:00Z (unix 1800086400)",
            &format!(
                "\nSERIES a\n  genesis         {}\n  genesis sums    {}\n  min generation  1\n  \
                 checkpoint      none: the TCB minimum applies to the whole history\n",
                "01".repeat(64),
                "0a".repeat(32)
            ),
            "FIRST DOCUMENT: no --previous, so NOTHING WAS COMPARED.",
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
        assert_eq!(read, signed);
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

    #[tokio::test]
    async fn the_tool_shows_an_expiry_and_checks_the_previous_document() {
        let bench = Bench::new();
        bench.build(INPUT, None).await.unwrap();
        bench.assemble("live.json").unwrap();
        // A higher sequence that keeps everything passes, with any expiry in the window.
        let next = INPUT
            .replace("seq = 1", "seq = 2")
            .replace("1800086400", "1800000000");
        let text = bench.build(&next, Some("live.json")).await.unwrap();
        assert!(
            text.contains("NOT AFTER       2027-01-15T08:00:00Z (unix 1800000000)"),
            "{text}"
        );
        assert!(!text.contains("FIRST DOCUMENT"), "{text}");
        for (want, input) in [
            ("seq 1 is not above", INPUT.to_owned()),
            (
                "min_generation 0 is below",
                next.replace("min_generation = 1", "min_generation = 0"),
            ),
            (
                "genesis_release_sums is changed",
                next.replace("\"0a", "\"0b"),
            ),
            (
                "series a: the block is missing",
                next.replace("series.a", "series.b"),
            ),
            ("min_tcb of turin", next.replace("ucode = 70", "ucode = 69")),
            ("the genesis is changed", next.replace("\"01", "\"02")),
        ] {
            let err = bench.build(&input, Some("live.json")).await.unwrap_err();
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
        loose.a().min_generation = 0;
        let loose = loose.canonical_json().unwrap();
        let sign = |prefix: &[u8], key: &p384::ecdsa::SigningKey| {
            let signature: p384::ecdsa::Signature = key.sign(&[prefix, &loose[..]].concat());
            Some(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes()))
        };
        let other = p384::ecdsa::SigningKey::from_slice(&[9; 48]).unwrap();
        let handoff = triton_attest::handoff::APPROVAL_DOMAIN;
        let dropped = next.replace("min_generation = 1", "min_generation = 0");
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
            let err = bench.build(&dropped, Some("bad.json")).await.unwrap_err();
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
        bench.build(&dropped, Some("ok.json")).await.unwrap();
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
            &Fake::fixture(),
            &live_ground(bench.dir.path()),
        )
        .await
        .unwrap_err();
        let want = match crate::kbs::domain::OFFICIAL.approval_key {
            Some(_) => "--previous and the approval key",
            None => "pass --public-key",
        };
        assert!(format!("{err:#}").contains(want), "{err:#}");
        // An expiry past the year 9999 is refused before any summary.
        let late = INPUT.replace("1800086400", "18446744073709551615");
        assert!(bench.build(&late, None).await.is_err());
        // An input with an unknown key or a bad value writes nothing new.
        assert!(
            bench
                .build(&format!("{INPUT}\n[extra]\n"), None)
                .await
                .is_err()
        );
        assert!(
            bench
                .build(&INPUT.replace("seq = 1", "seq = 0"), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn only_a_first_document_goes_without_the_previous_one() {
        let bench = Bench::new();
        let later = INPUT.replace("seq = 1", "seq = 2");
        let err = bench.build(&later, None).await.unwrap_err();
        assert!(
            err.to_string()
                .starts_with("seq is 2, and a document without --previous"),
            "{err}"
        );
        assert!(!bench.wrote());
        // A signed document of format version 1 is no previous document.
        let v1 = br#"{"genesis":{},"min_generation":{},"min_tcb":{},"not_after":1800086400,"seq":1,"v":1}"#;
        let signature: p384::ecdsa::Signature = signer().sign(&trust::message(v1));
        let document = Document {
            series: Some("a".into()),
            signed: Some(URL_SAFE_NO_PAD.encode(v1)),
            signature: Some(URL_SAFE_NO_PAD.encode(signature.normalize_s().to_bytes())),
        };
        let document = serde_json::to_vec(&document).unwrap();
        std::fs::write(bench.path("v1-format.json"), document).unwrap();
        let err = bench
            .build(&later, Some("v1-format.json"))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}")
                .ends_with("it has format version 1, and this triton build reads version 2 only"),
            "{err:#}"
        );
        assert!(!bench.wrote());
        // The input takes the shape of the signed part alone.
        let old = format!("{INPUT}\n[genesis]\na = \"{}\"\n", "01".repeat(64));
        let err = bench.build(&old, None).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("unknown field `genesis`"),
            "{err:#}"
        );
        assert!(!bench.wrote());
    }

    #[tokio::test]
    async fn the_tool_writes_an_end_within_the_window_only() {
        let bench = Bench::new();
        let open = INPUT.replace("not_after = 1800086400\n", "");
        let err = bench.build(&open, None).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("missing field `not_after`"),
            "{err:#}"
        );
        let end = |at: u64| INPUT.replace("1800086400", &at.to_string());
        bench
            .build(&end(NOW + trust::MAX_VALIDITY), None)
            .await
            .unwrap();
        let err = bench
            .build(&end(NOW + trust::MAX_VALIDITY + 1), None)
            .await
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
