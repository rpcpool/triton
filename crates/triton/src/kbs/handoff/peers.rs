//! The handoff routes of a sender and of a receiver. The certificates prove nothing here: a
//! report binds every answer that matters.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};

use crate::kbs::{http, verify};

const ROOT: &str = "/.well-known/triton-kbs/handoff";
/// The longest JSON answer.
const MAX_ANSWER: usize = 64 * 1024;
/// The bytes of a whole piece of the data. Only the last piece of a snapshot is shorter.
pub(super) const PIECE_LEN: usize = 32 * 1024 + 16;
/// The most pieces in one data call.
const MAX_PIECES: usize = 128;
/// A step runs firmware calls or moves some MiB.
const STEP_TIMEOUT: Duration = Duration::from_secs(300);
/// A receiver writes all of the data before it answers an accept.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(3600);

/// Bytes as unpadded base64url, the form of every handoff route.
mod b64 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(serde::de::Error::custom)
    }
}

/// Where a VM is in a handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::kbs) enum Phase {
    /// It holds the identity and takes writes.
    Serving,
    /// It holds the identity, and its writes are stopped.
    Frozen,
    /// It gave the identity away, and its writes are stopped for good.
    Granted,
    /// Its disk waits for an identity.
    Receiving,
}

/// Validates a handoff snapshot identifier: strictly 32 lowercase hex characters.
pub(super) fn check_snapshot(snapshot: &str) -> anyhow::Result<()> {
    ensure!(
        snapshot.len() == 32
            && snapshot
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid handoff snapshot identifier"
    );
    Ok(())
}

fn deserialize_snapshot<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = String::deserialize(d)?;
    check_snapshot(&text).map_err(serde::de::Error::custom)?;
    Ok(text)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::kbs) struct Status {
    pub phase: Phase,
    #[serde(deserialize_with = "deserialize_snapshot")]
    pub snapshot: String,
    /// The pieces of the snapshot, or the ones that a receiver holds.
    pub pieces: u64,
    /// The bytes of the data, or the free bytes of a receiver.
    pub bytes: u64,
}

/// The receiver's offer: the digest of the data that it holds, its key, and the report over both.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offer {
    #[serde(with = "b64")]
    pub data: Vec<u8>,
    #[serde(with = "b64")]
    pub key: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

/// The signed part of the trust document, which a VM checks with its own approval key.
#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct Document {
    #[serde(with = "b64")]
    pub document: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
}

/// The sender's grant: the sealed payload, and the report over it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Granted {
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

/// A message to a VM with the document that approves the move.
#[derive(Serialize)]
struct Approved<'a, T> {
    #[serde(flatten)]
    message: &'a T,
    #[serde(flatten)]
    document: &'a Document,
}

/// Why a peer gave no answer.
#[derive(Debug)]
pub(super) enum Failure {
    /// The peer refused with this HTTP status, before it changed anything.
    Refused(u16),
    /// The request never reached the peer.
    Unreachable(anyhow::Error),
    /// The peer may have acted.
    Unknown(anyhow::Error),
}

impl Failure {
    /// The error text of a step that `who` did not do.
    pub fn at(self, who: &str, what: &str) -> anyhow::Error {
        match self {
            Self::Refused(429) => anyhow::anyhow!("{who} is busy. Try to {what} again"),
            Self::Refused(status) => anyhow::anyhow!(
                "{who} refused to {what} with HTTP {status}. Its console names the reason"
            ),
            Self::Unreachable(e) | Self::Unknown(e) => e.context(format!("{who}: {what}")),
        }
    }
}

type Answer<T> = Result<T, Failure>;

/// The steps of a VM that holds the identity.
pub(super) trait Sends {
    async fn status(&self) -> Answer<Status>;
    async fn freeze(&self) -> Answer<()>;
    async fn abort(&self) -> Answer<()>;
    /// Whole pieces of the frozen data from piece `from` on, up to one call.
    async fn data(&self, snapshot: &str, from: u64) -> Answer<Vec<u8>>;
    async fn grant(&self, offer: &Offer, document: &Document) -> Answer<Granted>;
}

/// The steps of a VM in receive mode.
pub(super) trait Receives {
    async fn status(&self) -> Answer<Status>;
    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Answer<()>;
    async fn offer(&self) -> Answer<Offer>;
    async fn accept(&self, granted: &Granted, document: &Document) -> Answer<()>;
}

/// Accepts only a leaf certificate verified earlier in this run.
#[derive(Debug)]
pub(super) struct PinnedLeaves {
    leaves: Vec<Vec<u8>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedLeaves {
    pub(super) fn new(leaves: Vec<Vec<u8>>) -> anyhow::Result<Self> {
        ensure!(!leaves.is_empty(), "no verified sender leaves to pin");
        Ok(Self {
            leaves,
            algorithms: verify::provider().signature_verification_algorithms,
        })
    }

    pub(super) fn check(&self, leaf: &[u8]) -> Result<(), rustls::Error> {
        if self.leaves.iter().any(|l| l == leaf) {
            Ok(())
        } else {
            Err(rustls::Error::General(
                "the sender handoff listener presented a certificate that this run did not verify"
                    .into(),
            ))
        }
    }
}

impl ServerCertVerifier for PinnedLeaves {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// One handoff listener over HTTPS.
pub(super) struct Listener {
    url: String,
    client: reqwest::Client,
}

impl Listener {
    /// Connects without pinning a leaf, for initial `--receiver` discovery before offer verification.
    pub fn new(at: SocketAddr) -> anyhow::Result<Self> {
        let host = triton_attest::series::receive_name(triton_attest::series::HOST_TEMPLATE)?;
        let url = format!("https://{host}");
        let capture = Arc::new(verify::CaptureLeaves::new());
        Ok(Self {
            client: verify::client(&url, Some(at), capture, STEP_TIMEOUT)?,
            url: verify::url_at(&url, Some(at))?,
        })
    }

    /// Connects to a verified sender listener pinned strictly to the leaves verified by `establish`.
    pub fn new_pinned(at: SocketAddr, url: &str, leaves: Vec<Vec<u8>>) -> anyhow::Result<Self> {
        let url = verify::check_url(url)?;
        let pinned = Arc::new(PinnedLeaves::new(leaves)?);
        Ok(Self {
            client: verify::client(&url, Some(at), pinned, STEP_TIMEOUT)?,
            url: verify::url_at(&url, Some(at))?,
        })
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.get(format!("{}{ROOT}/{path}", self.url))
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.post(format!("{}{ROOT}/{path}", self.url))
    }
}

/// Sends one request, once, and reads at most `max` bytes of a successful answer.
async fn send(request: reqwest::RequestBuilder, max: usize) -> Answer<Vec<u8>> {
    let response = match request.send().await {
        Ok(response) => response,
        Err(e) if e.is_connect() || e.is_builder() => return Err(Failure::Unreachable(e.into())),
        Err(e) => return Err(Failure::Unknown(e.into())),
    };
    let status = response.status();
    if status.is_client_error() {
        return Err(Failure::Refused(status.as_u16()));
    }
    if !status.is_success() {
        return Err(Failure::Unknown(anyhow::anyhow!("HTTP {status}")));
    }
    http::read_bounded(response, max)
        .await
        .map_err(Failure::Unknown)
}

async fn json<T: serde::de::DeserializeOwned>(request: reqwest::RequestBuilder) -> Answer<T> {
    let body = send(request, MAX_ANSWER).await?;
    serde_json::from_slice(&body)
        .context("the answer has another form")
        .map_err(Failure::Unknown)
}

impl Sends for Listener {
    async fn status(&self) -> Answer<Status> {
        json(self.get("status")).await
    }

    async fn freeze(&self) -> Answer<()> {
        send(self.post("freeze"), 0).await.map(drop)
    }

    async fn abort(&self) -> Answer<()> {
        send(self.post("abort"), 0).await.map(drop)
    }

    async fn data(&self, snapshot: &str, from: u64) -> Answer<Vec<u8>> {
        if let Err(e) = check_snapshot(snapshot) {
            return Err(Failure::Unreachable(e));
        }
        let request = self.get(&format!("data?snapshot={snapshot}&from={from}"));
        send(request, MAX_PIECES * PIECE_LEN).await
    }

    async fn grant(&self, offer: &Offer, document: &Document) -> Answer<Granted> {
        let message = offer;
        json(self.post("grant").json(&Approved { message, document })).await
    }
}

impl Receives for Listener {
    async fn status(&self) -> Answer<Status> {
        json(self.get("status")).await
    }

    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Answer<()> {
        if let Err(e) = check_snapshot(snapshot) {
            return Err(Failure::Unreachable(e));
        }
        let request = self.post(&format!("data?snapshot={snapshot}&from={from}"));
        send(request.body(pieces), 0).await.map(drop)
    }

    async fn offer(&self) -> Answer<Offer> {
        json(self.get("offer")).await
    }

    async fn accept(&self, granted: &Granted, document: &Document) -> Answer<()> {
        let message = granted;
        let request = self.post("accept").json(&Approved { message, document });
        send(request.timeout(ACCEPT_TIMEOUT), 0).await.map(drop)
    }
}
