use std::sync::Arc;

use anyhow::{Context as _, ensure};
use reqwest::Url;
use rustls::pki_types::ServerName;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use triton_attest::binding::spki_sha256;
use triton_attest::{BindingDoc, RaTlsEvidence, Report, Tcb};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};

use super::{series, verify};

#[derive(clap::Subcommand)]
pub enum Command {
    /// Inspect the live TLS certificate. Output is unverified.
    Tls(InspectArgs),
    /// Inspect the RA-TLS evidence embedded in the live leaf. Output is unverified.
    Evidence(InspectArgs),
    /// Verify the signed trust document, genesis, handoffs, live leaf and fresh evidence.
    Verify(verify::Args),
}

#[derive(clap::Args)]
pub struct InspectArgs {
    /// Select a KBS series, such as a.
    #[arg(long, visible_alias = "kbs-series", required_unless_present = "url")]
    series: Option<String>,
    /// Inspect an HTTPS origin, optionally with a custom port.
    #[arg(long, visible_alias = "kbs-url", conflicts_with = "series")]
    url: Option<String>,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

pub async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Tls(args) => inspect(args, false).await,
        Command::Evidence(args) => inspect(args, true).await,
        Command::Verify(args) => verify::run_debug(args).await,
    }
}

async fn inspect(args: InspectArgs, include_evidence: bool) -> anyhow::Result<()> {
    let url = match args.series {
        Some(label) => series::url_of(&label)?,
        None => args.url.context("select a KBS with --series or --url")?,
    };
    let target = inspection_url(&url)?;
    let leaf = tls_leaf(&target).await?;
    let summary = Inspection::new(&target, &leaf, include_evidence)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        summary.print();
    }
    Ok(())
}

fn inspection_url(input: &str) -> anyhow::Result<Url> {
    let authority = input.strip_prefix("https://").unwrap_or_default();
    ensure!(
        !authority.is_empty()
            && !authority
                .strip_suffix('/')
                .unwrap_or(authority)
                .contains(['/', '\\', '?', '#', '@'])
            && input.bytes().all(|byte| byte.is_ascii_graphic()),
        "expected an HTTPS origin without credentials, a path, query, or fragment"
    );
    let target = Url::parse(input).context("parse the KBS origin")?;
    ensure!(target.host_str().is_some(), "the KBS origin needs a host");
    Ok(target)
}

async fn tls_leaf(target: &Url) -> anyhow::Result<Vec<u8>> {
    let host = target.host_str().context("the KBS origin needs a host")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = target.port().unwrap_or(443);
    let name = ServerName::try_from(host.to_owned()).context("invalid TLS server name")?;
    let tls = rustls::ClientConfig::builder_with_provider(verify::provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verify::CaptureLeaves::new()))
        .with_no_client_auth();

    let stream = tokio::time::timeout(verify::TIMEOUT, async {
        let tcp = TcpStream::connect((host, port))
            .await
            .context("connect TCP")?;
        TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await
            .context("complete the KBS TLS handshake")
    })
    .await
    .with_context(|| format!("timed out connecting to {target}"))?
    .with_context(|| format!("connect to {target}"))?;

    let leaf = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("the server presented no TLS leaf certificate")?;
    Ok(leaf.to_vec())
}

#[derive(Serialize)]
struct Inspection {
    status: &'static str,
    url: String,
    subject: String,
    issuer: String,
    dns_names: Vec<String>,
    serial: String,
    not_before: String,
    not_after: String,
    certificate_sha256: String,
    spki_sha256: String,
    has_ratls_evidence: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence: Option<Evidence>,
}

impl Inspection {
    fn new(target: &Url, leaf: &[u8], include_evidence: bool) -> anyhow::Result<Self> {
        let cert = Certificate::from_der(leaf).context("parse the TLS leaf")?;
        let tbs = cert.tbs_certificate();
        let dns_names = tbs
            .get_extension::<SubjectAltName>()
            .context("parse the TLS leaf's subjectAltName")?
            .into_iter()
            .flat_map(|(_, san)| san.0)
            .filter_map(|name| match name {
                GeneralName::DnsName(name) => Some(name.as_str().to_owned()),
                _ => None,
            })
            .collect();
        let has_ratls_evidence = tbs
            .extensions()
            .into_iter()
            .flatten()
            .any(|ext| ext.extn_id == triton_attest::ratls::OID_CMW);
        let evidence = include_evidence
            .then(|| Evidence::from_leaf(leaf))
            .transpose()?;
        Ok(Self {
            status: "unverified",
            url: target.to_string(),
            subject: tbs.subject().to_string(),
            issuer: tbs.issuer().to_string(),
            dns_names,
            serial: hex::encode(tbs.serial_number().as_bytes()),
            not_before: tbs.validity().not_before.to_string(),
            not_after: tbs.validity().not_after.to_string(),
            certificate_sha256: hex::encode(Sha256::digest(leaf)),
            spki_sha256: hex::encode(spki_sha256(leaf)?),
            has_ratls_evidence,
            evidence,
        })
    }

    fn print(self) {
        println!("Unverified TLS inspection for {}", self.url);
        println!("Subject {:?}", self.subject);
        println!("Issuer {:?}", self.issuer);
        println!("DNS names {:?}", self.dns_names);
        println!("Serial {}", self.serial);
        println!("Valid from {} to {}", self.not_before, self.not_after);
        println!("Certificate SHA-256 {}", self.certificate_sha256);
        println!("SPKI SHA-256 {}", self.spki_sha256);
        println!("RA-TLS evidence present {}", self.has_ratls_evidence);
        if let Some(evidence) = self.evidence {
            println!("Embedded report version {}", evidence.report_version);
            println!("Measurement {}", evidence.measurement);
            println!("VMPL {}", evidence.vmpl);
            println!("Reported TCB {}", evidence.reported_tcb);
            println!("Launch TCB {}", evidence.launch_tcb);
            println!("Claimed release {:?}", evidence.release);
            println!("Generation {}", evidence.generation);
            println!("Chain head {}", evidence.chain_head);
        }
    }
}

#[derive(Serialize)]
struct Evidence {
    report_version: u32,
    measurement: String,
    vmpl: u32,
    reported_tcb: Tcb,
    launch_tcb: Tcb,
    release: String,
    generation: u64,
    chain_head: String,
}

impl Evidence {
    fn from_leaf(leaf: &[u8]) -> anyhow::Result<Self> {
        let evidence =
            RaTlsEvidence::from_certificate(leaf).context("read embedded RA-TLS evidence")?;
        let report =
            Report::from_bytes(&evidence.report).context("decode the embedded SNP report")?;
        let binding = BindingDoc::from_canonical_json(&evidence.binding)
            .context("decode the embedded KBS binding")?;
        Ok(Self {
            report_version: report.version(),
            measurement: hex::encode(report.measurement()),
            vmpl: report.vmpl(),
            reported_tcb: report.reported_tcb()?,
            launch_tcb: report.launch_tcb()?,
            release: binding.release,
            generation: binding.generation,
            chain_head: binding.chain_head,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::verify::tests::{CA, LEAF};
    use super::*;

    #[test]
    fn accepts_only_https_origins() {
        for origin in ["https://kbs-a.ontriton.io/", "https://[::1]:1443"] {
            assert!(inspection_url(origin).is_ok(), "{origin}");
        }
        for url in [
            "http://kbs-a.ontriton.io",
            "https://user:password@kbs-a.ontriton.io",
            "https://kbs-a.ontriton.io/v1/..",
            "https://kbs-a.ontriton.io/?x",
            "https://kbs-a.ontriton.io#",
            "https://kbs-a.ontriton.io\\path",
        ] {
            assert!(inspection_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn distinguishes_tls_metadata_from_embedded_evidence() {
        let target = inspection_url("https://kbs-a.ontriton.io").unwrap();
        let tls = Inspection::new(&target, LEAF, false).unwrap();
        assert_eq!(tls.dns_names, ["kbs-a.ontriton.io"]);
        assert!(tls.has_ratls_evidence);
        let json = serde_json::to_value(tls).unwrap();
        assert_eq!(json["status"], "unverified");
        assert_eq!(json["certificate_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["spki_sha256"].as_str().unwrap().len(), 64);
        assert!(json.get("evidence").is_none());

        let evidence = Inspection::new(&target, LEAF, true).unwrap();
        let json = serde_json::to_value(evidence).unwrap();
        assert_eq!(json["status"], "unverified");
        assert_eq!(json["evidence"]["release"], "kbs-v0.1.0");
        assert_eq!(json["evidence"]["measurement"].as_str().unwrap().len(), 96);

        assert!(
            !Inspection::new(&target, CA, false)
                .unwrap()
                .has_ratls_evidence
        );
        let error = Inspection::new(&target, CA, true).err().unwrap();
        assert!(format!("{error:#}").contains("has no CMW extension"));
    }
}
