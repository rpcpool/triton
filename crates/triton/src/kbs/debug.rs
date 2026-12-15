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
    /// Inspect the live TLS certificate and embedded RA-TLS evidence as unverified metadata.
    Inspect(InspectArgs),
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
        Command::Inspect(args) => inspect(args).await,
    }
}

async fn inspect(args: InspectArgs) -> anyhow::Result<()> {
    let url = match args.series {
        Some(label) => series::url_of(&label)?,
        None => args.url.context("select a KBS with --series or --url")?,
    };
    let target = inspection_url(&url)?;
    let leaf = tls_leaf(&target).await?;
    let summary = Inspection::new(&target, &leaf)?;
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
    evidence: EmbeddedEvidence,
}

impl Inspection {
    fn new(target: &Url, leaf: &[u8]) -> anyhow::Result<Self> {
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
        let evidence = if has_ratls_evidence {
            match Evidence::from_leaf(leaf) {
                Ok(evidence) => EmbeddedEvidence::Decoded(evidence),
                Err(error) => EmbeddedEvidence::Malformed {
                    reason: format!("{error:#}"),
                },
            }
        } else {
            EmbeddedEvidence::Absent {
                reason: "The leaf certificate has no CMW extension",
            }
        };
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
        match self.evidence {
            EmbeddedEvidence::Decoded(evidence) => {
                println!("Embedded report version {}", evidence.report_version);
                println!("Measurement {}", evidence.measurement);
                println!("VMPL {}", evidence.vmpl);
                println!("Reported TCB {}", evidence.reported_tcb);
                println!("Launch TCB {}", evidence.launch_tcb);
                println!("Claimed release {:?}", evidence.release);
                println!("Generation {}", evidence.generation);
                println!("Chain head {}", evidence.chain_head);
            }
            EmbeddedEvidence::Absent { reason } => println!("RA-TLS evidence absent. {reason}."),
            EmbeddedEvidence::Malformed { reason } => {
                println!("RA-TLS evidence malformed. {reason:?}");
            }
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum EmbeddedEvidence {
    Decoded(Evidence),
    Absent { reason: &'static str },
    Malformed { reason: String },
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
    fn reports_certificate_metadata_with_decoded_evidence() {
        let target = inspection_url("https://kbs-a.ontriton.io").unwrap();
        let inspection = Inspection::new(&target, LEAF).unwrap();
        assert_eq!(inspection.dns_names, ["kbs-a.ontriton.io"]);
        let json = serde_json::to_value(inspection).unwrap();
        assert_eq!(json["status"], "unverified");
        assert_eq!(json["certificate_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["spki_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["evidence"]["status"], "decoded");
        assert_eq!(json["evidence"]["release"], "kbs-v0.1.0");
        assert_eq!(json["evidence"]["measurement"].as_str().unwrap().len(), 96);
    }

    #[test]
    fn reports_certificate_metadata_without_evidence() {
        let target = inspection_url("https://kbs-a.ontriton.io").unwrap();
        let inspection = Inspection::new(&target, CA).unwrap();
        let json = serde_json::to_value(inspection).unwrap();
        assert_eq!(json["status"], "unverified");
        assert_eq!(json["certificate_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["evidence"]["status"], "absent");
        assert!(
            json["evidence"]["reason"]
                .as_str()
                .unwrap()
                .contains("no CMW extension")
        );
    }

    #[test]
    fn reports_certificate_metadata_with_malformed_evidence() {
        let target = inspection_url("https://kbs-a.ontriton.io").unwrap();
        let collection_type = triton_attest::ratls::COLLECTION_TYPE.as_bytes();
        let mut leaf = LEAF.to_vec();
        let offset = leaf
            .windows(collection_type.len())
            .position(|bytes| bytes == collection_type)
            .unwrap();
        leaf[offset] = b'x';

        let inspection = Inspection::new(&target, &leaf).unwrap();
        assert_eq!(inspection.dns_names, ["kbs-a.ontriton.io"]);
        let json = serde_json::to_value(inspection).unwrap();
        assert_eq!(json["status"], "unverified");
        assert_eq!(json["certificate_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["evidence"]["status"], "malformed");
        assert!(
            json["evidence"]["reason"]
                .as_str()
                .unwrap()
                .contains("read embedded RA-TLS evidence")
        );
    }
}
