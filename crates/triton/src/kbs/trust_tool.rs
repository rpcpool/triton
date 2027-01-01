//! `triton kbs trust`: writes the signed part of a trust document and signs it.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use triton_attest::trust::{ApprovalKey, MAX_LEN, Release, Signed, message};

use super::establish::{self, Ground, Net};
use super::release;
use super::transit::Transit;
use super::trust::{self, Document, date};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Write the part to sign from the approved releases and the series.
    Build(BuildArgs),
    /// Sign that part through the Transit API and write the trust document.
    ///
    /// Set VAULT_ADDR to the HTTPS server. Authentication uses VAULT_TOKEN or ~/.vault-token.
    Sign(SignArgs),
}

#[derive(clap::Args)]
pub struct BuildArgs {
    /// The input, as TOML: `not_after` in unix seconds, at most 30 days ahead, `releases` as a
    /// list of tags, and a table `series` with the genesis hash of each label. Optional
    /// `default_series` and `seq` are included in the signed payload. The command reads the
    /// MEASUREMENT of each release from its signed files. The live KBS of every series must
    /// verify under the result. Otherwise the command writes no file.
    #[arg(long)]
    input: PathBuf,
    /// The file to write.
    #[arg(long, default_value = "trust.json")]
    out: PathBuf,
}

#[derive(clap::Args)]
pub struct SignArgs {
    /// The file that `build` wrote.
    #[arg(long, default_value = "trust.json")]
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

/// The input of `build`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    not_after: u64,
    releases: Vec<String>,
    series: BTreeMap<String, String>,
    #[serde(default)]
    default_series: Option<String>,
    #[serde(default)]
    seq: Option<u64>,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    let ground = Ground::compiled()?;
    let text = match command {
        Command::Build(a) => {
            let net = establish::Live::new(release::dir_or_default(None)?, None)?;
            build(&a, &net, &ground).await?
        }
        Command::Sign(a) => {
            sign(&a, &ground.trust_key, ground.now, Transit::from_environment).await?
        }
    };
    print!("{text}");
    Ok(())
}

/// What the human who approves the document reads.
fn summary(signed: &Signed, out: &Path) -> String {
    let mut text = format!("not after   {}\n", date(signed.not_after));
    if let Some(seq) = signed.seq {
        text += &format!("seq         {seq}\n");
    }
    if let Some(default) = &signed.default_series {
        text += &format!("default     {default}\n");
    }
    for (tag, release) in &signed.releases {
        text += &format!(
            "release     {tag} MEASUREMENT {} policy {}\n",
            hex::encode(release.measurement),
            release.policy
        );
    }
    for (label, genesis) in &signed.series {
        text += &format!("series      {label} genesis {genesis}\n");
    }
    text + &format!("wrote       {}\n", out.display())
}

fn read_bounded_file(path: &Path, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
        .with_context(|| format!("read {}", path.display()))?;
    ensure!(
        bytes.len() <= max,
        "{} is larger than {max} bytes",
        path.display()
    );
    Ok(bytes)
}

fn write_atomic(out: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let dir = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("create a temporary file in {}", dir.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("prepare {}", out.display()))?;
    file.persist(out)
        .with_context(|| format!("write {}", out.display()))?;
    Ok(())
}

async fn build(a: &BuildArgs, net: &impl Net, ground: &Ground) -> anyhow::Result<String> {
    let raw = read_bounded_file(&a.input, MAX_LEN)?;
    let input =
        String::from_utf8(raw).with_context(|| format!("{} is not UTF-8", a.input.display()))?;
    let input: Input =
        toml::from_str(&input).with_context(|| format!("parse {}", a.input.display()))?;
    let mut releases = BTreeMap::new();
    for tag in input.releases {
        let published = net
            .release(&tag)
            .await
            .with_context(|| format!("the signed files of {tag}"))?;
        let release = Release {
            measurement: published.one().with_context(|| tag.clone())?,
            policy: published.policy,
        };
        releases.insert(tag, release);
    }
    let mut signed = Signed::new(input.not_after, releases, input.series);
    if let Some(default_series) = input.default_series {
        signed = signed.with_default_series(default_series);
    }
    if let Some(seq) = input.seq {
        signed = signed.with_seq(seq);
    }
    let json = signed.canonical_json()?;
    check_validity(&signed, ground.now)?;
    for series in signed.series.keys() {
        establish::run_unsigned(series, &signed, net, ground)
            .await
            .with_context(|| format!("verify the live KBS of series {series} under this input"))?;
    }
    write_atomic(&a.out, &json)?;
    Ok(summary(&signed, &a.out))
}

fn check_validity(signed: &Signed, now: u64) -> anyhow::Result<()> {
    ensure!(signed.not_after > now, "the document has expired");
    ensure!(
        signed.not_after <= now.saturating_add(trust::MAX_VALIDITY),
        "not_after {} is more than {} days after now, {}",
        date(signed.not_after),
        trust::MAX_VALIDITY / 86_400,
        date(now)
    );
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
    key: &ApprovalKey,
    now: u64,
    connect: impl FnOnce() -> anyhow::Result<Transit>,
) -> anyhow::Result<String> {
    let json = read_bounded_file(&a.signed, MAX_LEN)?;
    let signed: Signed =
        serde_json::from_slice(&json).with_context(|| format!("parse {}", a.signed.display()))?;
    ensure!(
        signed.canonical_json()? == json,
        "{} is not in canonical form",
        a.signed.display()
    );
    check_validity(&signed, now)?;
    if let Some(series) = &a.series {
        triton_attest::series::check_label(series).context("--series")?;
    }
    let signature = connect()?
        .sign(&a.transit_key, a.key_version, &message(&json))
        .await?;
    let signature = decode_transit_signature(&signature, a.key_version)?;
    Signed::verify(&json, &signature, &key.key)
        .with_context(|| format!("check the signature with the approval key {}", key.id))?;
    let document = Document {
        series: signed.default_series.clone().or_else(|| a.series.clone()),
        signed: URL_SAFE_NO_PAD.encode(&json),
        signature: URL_SAFE_NO_PAD.encode(signature),
    };
    write_atomic(&a.out, &serde_json::to_vec(&document)?)?;
    Ok(summary(&signed, &a.out))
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
        raw.len() == triton_attest::trust::SIGNATURE_LEN,
        "the Transit response is not a 96-byte P-384 signature"
    );
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use p384::ecdsa::signature::Signer as _;
    use p384::ecdsa::{Signature, SigningKey};

    use super::*;
    use crate::kbs::establish::tests::{Fake, fixture_genesis, good, ground};
    use crate::kbs::trust::tests::{NOW, URL, key, signer};

    fn input() -> String {
        format!(
            "not_after = 1800086400\nreleases = [\"kbs-v0.1.0\"]\n[series]\na = \"{}\"\n",
            fixture_genesis()
        )
    }

    struct Bench {
        dir: tempfile::TempDir,
    }

    impl Bench {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self { dir }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        async fn build(&self, input: &str, net: &Fake) -> anyhow::Result<String> {
            std::fs::write(self.path("in.toml"), input).unwrap();
            let args = BuildArgs {
                input: self.path("in.toml"),
                out: self.path("trust.json"),
            };
            build(&args, net, &ground(self.dir.path())).await
        }

        fn tbs(&self) -> Vec<u8> {
            message(&std::fs::read(self.path("trust.json")).unwrap())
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

            let tbs = self.tbs();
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
            let address = crate::test_support::serve(app).await.parse().unwrap();
            Transit::at_fixture(address, "fixture-token", "test-namespace").unwrap()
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
    async fn build_takes_the_measurements_from_the_signed_release_files() {
        let bench = Bench::new();
        // The input names no MEASUREMENT, and the KBS verifies without a published document.
        let text = bench.build(&input(), &Fake::fixture()).await.unwrap();
        assert!(
            text.contains("release     kbs-v0.1.0 MEASUREMENT 1111"),
            "{text}"
        );
        let json = std::fs::read(bench.path("trust.json")).unwrap();
        assert_eq!(json, good().canonical_json().unwrap());
    }

    #[tokio::test]
    async fn build_writes_nothing_that_a_live_kbs_or_a_client_refuses() {
        let late = (NOW + trust::MAX_VALIDITY + 1).to_string();
        let down = Fake::fixture();
        down.down.set(true);
        let up = Fake::fixture();
        for (input, net, want) in [
            (input(), &down, "verify the live KBS of series a"),
            (
                input().replace(&fixture_genesis(), &"07".repeat(64)),
                &up,
                "not the pinned genesis",
            ),
            (
                input().replace("v0.1.0", "v0.2.0"),
                &up,
                "signed files of kbs-v0.2.0",
            ),
            (
                input().replace("1800086400", &late),
                &up,
                "more than 30 days",
            ),
            (input().replace("1800086400", "1"), &up, "has expired"),
            (format!("x = 1\n{}", input()), &up, "unknown field"),
        ] {
            let bench = Bench::new();
            let err = format!("{:#}", bench.build(&input, net).await.unwrap_err());
            assert!(err.contains(want), "{want}: {err}");
            assert!(!bench.path("trust.json").exists());
        }
    }

    #[tokio::test]
    async fn transit_signs_the_domain_message_and_a_client_reads_the_document() {
        let bench = Bench::new();
        bench.build(&input(), &Fake::fixture()).await.unwrap();
        let signature: Signature = signer().sign(&bench.tbs());
        let reply = signature_response(&format!(
            "transit:v7:{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ));
        let transit = bench.mock_transit(reply, 200).await;
        sign(&bench.sign_args(), &key(), NOW, || Ok(transit))
            .await
            .unwrap();
        let body = std::fs::read(bench.path("v1.json")).unwrap();
        let read = trust::read(Ok(body), &key(), URL, NOW).unwrap();
        assert_eq!((read.signed, read.hint.as_deref()), (good(), Some("a")));
    }

    #[tokio::test]
    async fn transit_sign_preserves_output_when_verification_fails() {
        use p384::ecdsa::signature::hazmat::PrehashSigner as _;
        let bench = Bench::new();
        bench.build(&input(), &Fake::fixture()).await.unwrap();
        let args = bench.sign_args();
        std::fs::write(&args.out, b"existing document").unwrap();
        let tbs = bench.tbs();
        let signature: Signature = signer().sign(&tbs);
        let other = SigningKey::from_slice(&[3; 48]).unwrap();
        let wrong_key: Signature = other.sign(&tbs);
        // The approval key over the SHA-256 of the message, the default hash of the Transit API.
        let sha256 = <sha2::Sha256 as sha2::Digest>::digest(&tbs);
        let wrong_hash: Signature = signer().sign_prehash(&sha256).unwrap();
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
                "check the signature with the approval key",
            ),
            (
                signature_response(&format!(
                    "transit:v7:{}",
                    URL_SAFE_NO_PAD.encode(wrong_hash.to_bytes())
                )),
                200,
                "check the signature with the approval key",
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
    async fn build_and_sign_handle_default_series_seq_and_bounded_reads() {
        let bench = Bench::new();
        let with_meta = format!("default_series = \"a\"\nseq = 3\n{}", input());
        let text = bench.build(&with_meta, &Fake::fixture()).await.unwrap();
        assert!(text.contains("seq         3\n"), "{text}");
        assert!(text.contains("default     a\n"), "{text}");

        let signature: Signature = signer().sign(&bench.tbs());
        let reply = signature_response(&format!(
            "transit:v7:{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ));
        let transit = bench.mock_transit(reply, 200).await;
        let mut args = bench.sign_args();
        args.series = None;
        sign(&args, &key(), NOW, || Ok(transit)).await.unwrap();
        let doc: Document = serde_json::from_slice(&std::fs::read(&args.out).unwrap()).unwrap();
        assert_eq!(doc.series.as_deref(), Some("a"));

        // Oversize input and signed files are rejected.
        let big = "a".repeat(MAX_LEN + 1);
        let err = bench.build(&big, &Fake::fixture()).await.unwrap_err();
        assert!(format!("{err:#}").contains("larger than"), "{err:#}");
        std::fs::write(&args.signed, &big).unwrap();
        let err = sign(&args, &key(), NOW, || unreachable!())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("larger than"), "{err:#}");
    }
}
