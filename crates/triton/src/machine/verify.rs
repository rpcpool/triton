//! `triton machine verify`: checks the Trustee attestation token of a machine against the
//! broker key, the local init-data and the Kata 4.5.0 reference values.
//! See https://docs.triton.one/triton-machines/verify-a-machine.

use std::io::Read as _;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde::Serialize;

use super::api::Client;
use super::attest::{self, BrokerKeys, Check, Expect, Outcome, Summary};
use super::registry::read_capped;
use super::{initdata, store};

const MAX_BODY: usize = 256 * 1024;

#[derive(clap::Args)]
pub struct Args {
    /// Machine ID, 16 lowercase hex characters.
    id: String,
    /// The attestation token: a file, `-` for stdin, or an http(s) URL that serves it.
    /// Takes the raw JWT or the attestation agent's `{"token": ...}` JSON.
    #[arg(long, env = "TRITON_ATTESTATION_TOKEN")]
    token: String,
    /// The broker's token-signing key: a PEM certificate or public key, or a JWKS.
    /// A file or an https:// URL. Point it at your own Trustee to trust only that.
    #[arg(long, env = "TRITON_BROKER_KEY")]
    broker_key: String,
    /// Init-data the machine was created with: TOML, gzip, or base64 of gzip.
    /// Defaults to the copy that `triton machine create` stored.
    #[arg(long)]
    init_data: Option<PathBuf>,
    /// vCPU count the machine was created with. Defaults to the scheduler record.
    #[arg(long)]
    vcpus: Option<u32>,
    /// Accept only these CHIP_IDs, as 128 hex characters. Repeat for more chips.
    #[arg(long = "chip-id")]
    chip_ids: Vec<String>,
    /// Oldest token accepted, by its issue time.
    #[arg(long, default_value = "10m", value_parser = humantime::parse_duration)]
    max_age: Duration,
}

#[derive(Debug, Serialize)]
pub struct Verified {
    pub id: String,
    pub passed: bool,
    pub checks: Vec<Check>,
    pub token: Summary,
    pub images: Vec<String>,
}

pub async fn run(client: &Client, args: Args) -> anyhow::Result<Verified> {
    if !super::api::valid_id(&args.id) {
        bail!("machine ID must be 16 lowercase hex characters");
    }
    // The record names the region, which selects the local files, and the vCPU count.
    let known = args.vcpus.is_some() && (args.init_data.is_some() || client.region().is_some());
    let record = match known {
        true => None,
        false => Some(client.get(&args.id).await?),
    };
    let region = match &record {
        Some(m) => m.region.as_deref(),
        None => client.region(),
    };
    let dir = store::dir(&store::root()?, &args.id, region)?;
    let init = match &args.init_data {
        Some(p) => {
            read_init_data(&std::fs::read(p).with_context(|| format!("read {}", p.display()))?)?
        }
        None => {
            let p = dir.join(store::INIT_DATA);
            let raw = std::fs::read(&p).with_context(|| {
                format!(
                    "read {}; pass --init-data if another computer created machine {}",
                    p.display(),
                    args.id
                )
            })?;
            read_init_data(&raw)?
        }
    };
    let vcpus = args
        .vcpus
        .or(record.map(|m| m.spec.vcpus))
        .context("no vCPU count")?;
    let measurement = attest::measurement(vcpus)
        .with_context(|| format!("no Kata 4.5.0 reference MEASUREMENT for {vcpus} vCPUs"))?;
    let keys = BrokerKeys::parse(&fetch(&args.broker_key, true).await?)?;
    let jwt = token_from(&fetch(&args.token, false).await?)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let want = Expect {
        machine_id: args.id.clone(),
        host_data: init.host_data,
        measurement,
        chip_ids: args.chip_ids,
        now,
        max_age_secs: args.max_age.as_secs() as i64,
    };
    let (checks, token) = attest::verify(&jwt, &keys, &want)?;
    let images = local_images(&dir, &token.init_data);
    Ok(Verified {
        id: args.id,
        passed: attest::passed(&checks),
        checks,
        token,
        images,
    })
}

/// Reads a file, stdin, or a URL. A key URL must be https, because the key is the trust root.
async fn fetch(src: &str, key: bool) -> anyhow::Result<Vec<u8>> {
    let https = src.starts_with("https://");
    if https || src.starts_with("http://") {
        if key && !https {
            bail!("the broker key URL must be https://");
        }
        let resp = fetcher(key)?
            .get(src)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("get {src}"))?;
        return read_capped(resp, MAX_BODY, src).await;
    }
    let mut out = Vec::new();
    if src == "-" && !key {
        std::io::stdin()
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut out)?;
    } else {
        std::fs::File::open(src)
            .with_context(|| format!("open {src}"))?
            .take(MAX_BODY as u64 + 1)
            .read_to_end(&mut out)?;
    }
    if out.len() > MAX_BODY {
        bail!("{src} is larger than {MAX_BODY} bytes");
    }
    Ok(out)
}

/// The client for a key or a token URL. No request and no redirect for a key leaves HTTPS.
fn fetcher(key: bool) -> anyhow::Result<reqwest::Client> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("triton/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .https_only(key);
    Ok(client.build()?)
}

/// The JWT from a raw token or the attestation agent's JSON. Warns when the JSON leaks the TEE key.
pub fn token_from(raw: &[u8]) -> anyhow::Result<String> {
    let text = std::str::from_utf8(raw)
        .context("the token is not text")?
        .trim();
    if !text.starts_with('{') {
        return Ok(text.to_owned());
    }
    let v: serde_json::Value = serde_json::from_str(text).context("the token JSON")?;
    if v.get("tee_keypair").is_some() {
        eprintln!(
            "warning: the token source also serves tee_keypair, the guest's private TEE key; \
             strip it, because it decrypts the machine's KBS secrets"
        );
    }
    v["token"]
        .as_str()
        .map(str::to_owned)
        .context("the token JSON has no string \"token\"")
}

/// The gunzipped init-data from any of the forms the CLI writes, checked like the scheduler does.
fn read_init_data(raw: &[u8]) -> anyhow::Result<initdata::InitData> {
    use base64::Engine as _;
    let text = String::from_utf8_lossy(raw);
    let text = text.trim();
    if raw.starts_with(&[0x1f, 0x8b]) {
        return initdata::check(&base64::engine::general_purpose::STANDARD.encode(raw));
    }
    if let Ok(init) = initdata::check(text) {
        return Ok(init);
    }
    let toml = std::str::from_utf8(raw).context("init-data is not UTF-8")?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, toml.as_bytes())?;
    let init = initdata::check(&base64::engine::general_purpose::STANDARD.encode(gz.finish()?))?;
    Ok(init)
}

/// The images in the local files of a machine, when those files have the attested HOST_DATA.
fn local_images(dir: &std::path::Path, attested: &str) -> Vec<String> {
    let read = |name| std::fs::read_to_string(dir.join(name)).ok();
    let same =
        read(store::HOST_DATA).is_some_and(|saved| saved.trim().eq_ignore_ascii_case(attested));
    let pod = same.then(|| read(store::POD)).flatten();
    pod.map(|p| images(&p)).unwrap_or_default()
}

/// The `image:` values in genpolicy's Pod YAML.
fn images(pod_yaml: &str) -> Vec<String> {
    pod_yaml
        .lines()
        .filter_map(|l| {
            l.trim_start()
                .trim_start_matches("- ")
                .strip_prefix("image:")
        })
        .map(|v| v.trim().trim_matches(['"', '\'']).to_owned())
        .filter(|v| !v.is_empty())
        .collect()
}

pub fn render(v: &Verified) -> String {
    let mut out = String::new();
    for c in &v.checks {
        let o = match c.outcome {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Skip => "SKIP",
        };
        out.push_str(&format!("{o}  {:<19} {}\n", c.name, c.detail));
    }
    let t = &v.token;
    out.push_str(&format!("\nmachine       {}\n", v.id));
    out.push_str(&format!("chip id       {}\n", t.chip_id));
    out.push_str(&format!("reported tcb  {}\n", t.reported_tcb));
    out.push_str(&format!("measurement   {}\n", t.measurement));
    out.push_str(&format!("init-data     {}\n", t.init_data));
    out.push_str(&format!("owner         {}\n", t.owner));
    for i in &v.images {
        out.push_str(&format!("image         {i}\n"));
    }
    out.push_str(if v.passed {
        "\nverified\n"
    } else {
        "\nNOT VERIFIED\n"
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::initdata::tests::{TOML, encode};

    #[test]
    fn reads_init_data_in_every_form() {
        let want = initdata::check(&encode(TOML.as_bytes())).unwrap().host_data;
        let b64 = encode(TOML.as_bytes());
        use base64::Engine as _;
        let gz = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .unwrap();
        for raw in [
            TOML.as_bytes().to_vec(),
            format!("{b64}\n").into_bytes(),
            gz,
        ] {
            assert_eq!(read_init_data(&raw).unwrap().host_data, want);
        }
        assert!(read_init_data(b"not toml").is_err());
    }

    #[test]
    fn token_from_raw_or_agent_json() {
        assert_eq!(token_from(b"a.b.c\n").unwrap(), "a.b.c");
        assert_eq!(
            token_from(br#"{"token": "a.b.c", "tee_keypair": "k"}"#).unwrap(),
            "a.b.c"
        );
        assert!(token_from(br#"{"tok": 1}"#).is_err());
    }

    #[test]
    fn lists_pod_images() {
        let pod = "spec:\n  containers:\n  - image: ghcr.io/a/b@sha256:00\n    name: machine\n";
        assert_eq!(images(pod), ["ghcr.io/a/b@sha256:00"]);

        // The files of another machine with the same ID add no image.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(store::POD), pod).unwrap();
        std::fs::write(dir.path().join(store::HOST_DATA), "ab\n").unwrap();
        assert_eq!(local_images(dir.path(), "ab").len(), 1);
        assert!(local_images(dir.path(), "cd").is_empty());
    }

    #[test]
    fn no_option_changes_the_minimum_tcb() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            _args: Args,
        }
        let base = ["t", attest::tests::ID, "--token", "t", "--broker-key", "k"];
        assert!(Cli::try_parse_from(base).is_ok());
        let err = Cli::try_parse_from(base.into_iter().chain(["--min-tcb", "ucode=1"]))
            .err()
            .unwrap();
        assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    fn args(dir: &std::path::Path, token: &str) -> Args {
        Args {
            id: attest::tests::ID.into(),
            token: token.into(),
            broker_key: dir.join("key.pem").to_string_lossy().into(),
            init_data: Some(dir.join("init-data.toml")),
            vcpus: Some(2),
            chip_ids: vec![],
            max_age: Duration::from_secs(600),
        }
    }

    /// Runs the command against files and a token server, with a token minted for the init-data.
    #[tokio::test]
    async fn verifies_a_served_token_end_to_end() {
        use attest::tests::{claims, public_pem, signing_key, token};
        let tmp = tempfile::tempdir().unwrap();
        let toml = format!(
            "version = \"0.1.0\"\n\n[data]\n\"triton.machine\" = \"{}\"\n",
            attest::tests::ID
        );
        std::fs::write(tmp.path().join("init-data.toml"), &toml).unwrap();
        std::fs::write(tmp.path().join("key.pem"), public_pem(&signing_key(7))).unwrap();
        let host_data = read_init_data(toml.as_bytes()).unwrap().host_data;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut c = claims();
        c["iat"] = now.into();
        c["exp"] = (now + 300).into();
        let attester = &mut c["submods"]["cpu0"]["ear_attester_claims"];
        attester["init_data"] = hex::encode(host_data).into();
        let body = serde_json::json!({ "token": token(&c) }).to_string();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/aa/token", l.local_addr().unwrap());
        let app =
            axum::Router::new().route("/aa/token", axum::routing::get(move || async move { body }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        let client = Client::new(
            "http://127.0.0.1:1",
            crate::machine::config::Token::new("tok").unwrap(),
        )
        .unwrap();
        let v = run(&client, args(tmp.path(), &url)).await.unwrap();
        assert!(v.passed, "{}", render(&v));
        assert!(render(&v).ends_with("\nverified\n"));

        // The same token does not verify a machine created from other init-data.
        std::fs::write(
            tmp.path().join("init-data.toml"),
            toml.replace("[data]", "[data]\nx = 1"),
        )
        .unwrap();
        let v = run(&client, args(tmp.path(), &url)).await.unwrap();
        assert!(!v.passed);
        assert!(
            v.checks
                .iter()
                .any(|c| c.name == "host data" && c.outcome == Outcome::Fail)
        );
    }

    #[tokio::test]
    async fn key_url_must_be_https() {
        let err = fetch("http://127.0.0.1:1/key", true).await.unwrap_err();
        assert!(err.to_string().contains("https"), "{err}");
    }

    #[tokio::test]
    async fn a_fetch_stays_on_https_for_a_key_and_reads_a_bounded_answer() {
        use axum::routing::get;
        use std::sync::atomic::{AtomicU32, Ordering};
        let hits = std::sync::Arc::new(AtomicU32::new(0));
        let h = hits.clone();
        let app = axum::Router::new()
            .route(
                "/token",
                get(move || {
                    h.fetch_add(1, Ordering::SeqCst);
                    async { "a.b.c" }
                }),
            )
            .route("/exact", get(|| async { vec![b'x'; MAX_BODY] }))
            .route("/big", get(|| async { vec![b'x'; MAX_BODY + 1] }))
            .route(
                "/endless",
                get(|| async {
                    let chunk = || Ok::<_, std::io::Error>(vec![b'x'; 64 * 1024]);
                    axum::body::Body::from_stream(futures_util::stream::repeat_with(chunk))
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        // The key client sends nothing over plain HTTP, which is also what a redirect would ask.
        let plain = fetcher(true).unwrap().get(format!("{base}/token"));
        assert!(plain.send().await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            fetch(&format!("{base}/token"), false).await.unwrap(),
            b"a.b.c"
        );
        let exact = fetch(&format!("{base}/exact"), false).await.unwrap();
        assert_eq!(exact.len(), MAX_BODY);
        // An answer over the limit stops the read: an endless one ends at once, not at a timeout.
        for path in ["/big", "/endless"] {
            let url = format!("{base}{path}");
            let got = tokio::time::timeout(Duration::from_secs(10), fetch(&url, false)).await;
            let err = got.expect("the read must stop").unwrap_err().to_string();
            assert!(err.contains("is larger than 262144 bytes"), "{path}: {err}");
        }
    }
}
