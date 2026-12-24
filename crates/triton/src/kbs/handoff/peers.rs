//! The handoff routes of a sender and of a receiver. The certificates prove nothing here: a
//! report binds every answer that matters.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
    /// It gave the identity away.
    Granted,
    /// It gave the identity away, and it saw the proof that the receiver holds it.
    Accepted,
    /// Its disk waits for an identity.
    Receiving,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::kbs) struct Status {
    pub phase: Phase,
    pub snapshot: String,
    /// The pieces of the snapshot, or the ones that a receiver holds.
    pub pieces: u64,
    /// The bytes of the data, or the free bytes of a receiver.
    pub bytes: u64,
    /// The record of the grant that a sender gave.
    #[serde(with = "b64")]
    pub record: Vec<u8>,
    /// The label that the host passed to a receiver. Empty without one.
    pub series: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NonceAnswer {
    nonce: String,
}

/// The receiver's offer: the canonical doc, and the report and VCEK that bind it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Offered {
    #[serde(with = "b64")]
    pub offer: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct GrantRequest {
    #[serde(flatten)]
    pub offered: Offered,
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
    #[serde(with = "b64")]
    pub approval: Vec<u8>,
}

/// The sender's grant: the record, the report and VCEK that bind it, and the sealed state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Granted {
    #[serde(with = "b64")]
    pub record: Vec<u8>,
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AcceptRequest {
    #[serde(flatten)]
    pub granted: Granted,
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
    #[serde(with = "b64")]
    pub approval: Vec<u8>,
}

/// The receiver's report over the record of the grant.
#[derive(Debug, Clone, Serialize)]
pub(super) struct SettleRequest {
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

/// A void statement and its raw approval signature.
#[derive(Debug, Clone, Serialize)]
pub(super) struct VoidRequest {
    #[serde(with = "b64")]
    pub statement: Vec<u8>,
    #[serde(with = "b64")]
    pub signature: Vec<u8>,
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
    async fn nonce(&self) -> Answer<[u8; 32]>;
    async fn grant(&self, request: &GrantRequest) -> Answer<Granted>;
    async fn settle(&self, request: &SettleRequest) -> Answer<()>;
}

/// The steps of a VM in receive mode.
pub(super) trait Receives {
    async fn status(&self) -> Answer<Status>;
    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Answer<()>;
    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Answer<Offered>;
    async fn accept(&self, request: &AcceptRequest) -> Answer<()>;
}

/// One handoff listener over HTTPS.
pub(super) struct Listener {
    url: String,
    client: reqwest::Client,
}

impl Listener {
    pub fn new(at: SocketAddr) -> anyhow::Result<Self> {
        let host = triton_attest::series::receive_name(triton_attest::series::HOST_TEMPLATE)?;
        let url = format!("https://{host}");
        let capture = Arc::new(verify::CaptureLeaves::new());
        Ok(Self {
            client: verify::client(&url, Some(at), capture, STEP_TIMEOUT)?,
            url: verify::url_at(&url, Some(at))?,
        })
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.get(format!("{}{ROOT}/{path}", self.url))
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.post(format!("{}{ROOT}/{path}", self.url))
    }

    pub async fn void(&self, request: &VoidRequest) -> Answer<()> {
        send(self.post("void").json(request), 0).await.map(drop)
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
        let request = self.get(&format!("data?snapshot={snapshot}&from={from}"));
        send(request, MAX_PIECES * PIECE_LEN).await
    }

    async fn nonce(&self) -> Answer<[u8; 32]> {
        let answer: NonceAnswer = json(self.get("nonce")).await?;
        let mut nonce = [0u8; 32];
        hex::decode_to_slice(&answer.nonce, &mut nonce)
            .context("the nonce has another form")
            .map_err(Failure::Unknown)?;
        Ok(nonce)
    }

    async fn grant(&self, request: &GrantRequest) -> Answer<Granted> {
        json(self.post("grant").json(request)).await
    }

    async fn settle(&self, request: &SettleRequest) -> Answer<()> {
        send(self.post("settle").json(request), 0).await.map(drop)
    }
}

impl Receives for Listener {
    async fn status(&self) -> Answer<Status> {
        json(self.get("status")).await
    }

    async fn take(&self, snapshot: &str, from: u64, pieces: Vec<u8>) -> Answer<()> {
        let request = self.post(&format!("data?snapshot={snapshot}&from={from}"));
        send(request.body(pieces), 0).await.map(drop)
    }

    async fn offer(&self, genesis_id: &str, nonce: &[u8; 32]) -> Answer<Offered> {
        let nonce = hex::encode(nonce);
        json(self.get(&format!("offer?genesis_id={genesis_id}&nonce={nonce}"))).await
    }

    async fn accept(&self, request: &AcceptRequest) -> Answer<()> {
        let request = self.post("accept").json(request).timeout(ACCEPT_TIMEOUT);
        send(request, 0).await.map(drop)
    }
}
