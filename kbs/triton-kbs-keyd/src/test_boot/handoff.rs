//! INSECURE TEST BUILD only: the steps of a sender that seal nothing, through the handoff
//! listener. The two-VM test moves an identity.

use std::time::Duration;
use triton_kbs_sandbox::console;

use tokio::time::{Instant, sleep};
use triton_attest::handoff::{Offer, ReleaseTag, SuccessorEntry};
use triton_attest::{GenesisRecord, GuestPolicy, Tcb, testing};
use triton_kbs_front::handoff::*;

use super::probe::{Client, change_secret, lists_secret, read_secret, usage};
use crate::keys::DerivedKeys;
use crate::{Error, Result};

/// The lowest TCB: the test chain's TCB is below every release floor.
pub const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};
/// A release after [`super::RELEASE`], with another MEASUREMENT.
const NEXT: &str = "kbs-v0.0.1";
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];
/// How long the services get to run again after a change of the switch.
const READY: Duration = Duration::from_secs(120);

fn bad(why: impl Into<String>) -> Error {
    Error::Supervise(format!("test probe: handoff: {}", why.into()))
}

async fn step(client: &Client, method: &str, path: &str, body: &str, want: u16) -> Result<String> {
    let answer = client.tls(method, path, &[], body).await?;
    if answer.status != want {
        return Err(bad(format!("{method} {path} got {}", answer.status)));
    }
    Ok(answer.body)
}

fn parse<T: serde::de::DeserializeOwned>(body: &str) -> Result<T> {
    serde_json::from_str(body).map_err(|e| bad(e.to_string()))
}

async fn status(client: &Client) -> Result<StatusResponse> {
    parse(&step(client, "GET", STATUS_PATH, "", 200).await?)
}

/// An upgrade request with a well-formed entry and no approval signature.
async fn unsigned_upgrade(client: &Client, record: &GenesisRecord) -> Result<String> {
    let nonce: NonceResponse = parse(&step(client, "GET", NONCE_PATH, "", 200).await?)?;
    let offer = Offer {
        data: "00".repeat(48),
        genesis_id: record.doc.genesis_id.clone(),
        handoff_authority: record.doc.handoff_authority.clone(),
        hpke_pub: crate::ratls::spki_b64(&crate::ratls::random_key()?)?,
        nonce: nonce.nonce,
        release: NEXT.into(),
        v: triton_attest::handoff::VERSION,
    };
    let report = testing::signed_report(&testing::ReportFields {
        report_data: offer.report_data()?,
        measurement: NEXT_MEASUREMENT,
        ..testing::ReportFields::default()
    });
    let entry = SuccessorEntry {
        genesis_id: record.doc.genesis_id.clone(),
        release: ReleaseTag::parse(NEXT)?,
        measurement: NEXT_MEASUREMENT,
        policy: GuestPolicy(0x30000),
    };
    let request = GrantRequest::encode(
        &offer.canonical_json()?,
        &report,
        testing::VCEK_DER,
        &entry.canonical_json()?,
        &[],
    );
    serde_json::to_string(&request).map_err(|e| bad(e.to_string()))
}

/// Freezes the data and lets it go again: while it is frozen a guest reads its secret and no
/// write goes through. An upgrade without an approval and the public listener give nothing.
pub async fn probe(
    client: &Client,
    handoff: &Client,
    record: &GenesisRecord,
    keys: &DerivedKeys,
) -> Result<()> {
    for (method, path) in [
        ("GET", STATUS_PATH),
        ("GET", NONCE_PATH),
        ("GET", OFFER_PATH),
        ("GET", DATA_PATH),
        ("POST", DATA_PATH),
        ("POST", FREEZE_PATH),
        ("POST", ABORT_PATH),
        ("POST", GRANT_PATH),
        ("POST", ACCEPT_PATH),
        ("POST", SETTLE_PATH),
        ("POST", VOID_PATH),
    ] {
        step(client, method, path, "{}", 404).await?;
    }
    console!("triton-kbs-keyd: test: handoff: the public listener answers 404 on every path");
    if status(handoff).await?.phase != "serving" {
        return Err(bad("the sender does not serve"));
    }

    let stored = usage(client).await?;
    let started = Instant::now();
    step(handoff, "POST", FREEZE_PATH, "", 204).await?;
    let took = started.elapsed();
    let frozen = status(handoff).await?;
    let started = Instant::now();
    while let Err(e) = read_secret(client, keys).await {
        if started.elapsed() > READY {
            return Err(e);
        }
        sleep(Duration::from_millis(200)).await;
    }
    let back = started.elapsed();
    // Trustee runs again, so its storage and not its absence refuses the put.
    let listed = lists_secret(client).await?;
    let put = change_secret(client, "PUT", "probe").await?;
    let delete = change_secret(client, "DELETE", "probe").await?;
    let missing = change_secret(client, "DELETE", "missing").await?;
    if frozen.phase != "frozen" || !listed || (put, delete, missing) != (503, 503, 503) {
        return Err(bad(format!(
            "{}: a put got {put}, a delete {delete} and {missing}, listed: {listed}",
            frozen.phase
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: frozen in {took:?}: a guest read its secret after \
         {back:?}, the writer lists it and a put and a delete got 503"
    );
    if usage(client).await? != stored {
        return Err(bad("the usage changed with the freeze"));
    }
    console!("triton-kbs-keyd: test: handoff: the frozen sender answers the usage");
    let data = format!("{DATA_PATH}?snapshot={}&from=0", frozen.snapshot);
    let answer = client_bytes(handoff, &data).await?;
    if answer == 0 || frozen.pieces == 0 {
        return Err(bad("the sender gave no data"));
    }
    let upgrade = unsigned_upgrade(handoff, record).await?;
    step(handoff, "POST", GRANT_PATH, &upgrade, 403).await?;
    console!("triton-kbs-keyd: test: handoff: an upgrade without an approval refused 403");

    step(handoff, "POST", ABORT_PATH, "", 204).await?;
    let started = Instant::now();
    loop {
        match change_secret(client, "PUT", "probe").await {
            Ok(204) => break,
            other if started.elapsed() > READY => {
                return Err(bad(format!("a put after the abort got {other:?}")));
            }
            _ => sleep(Duration::from_millis(200)).await,
        }
    }
    console!(
        "triton-kbs-keyd: test: handoff: a put works {:?} after the abort",
        started.elapsed()
    );
    Ok(())
}

/// The length of the answer to a data call.
async fn client_bytes(client: &Client, path: &str) -> Result<usize> {
    let answer = client.tls("GET", path, &[], "").await?;
    match answer.status {
        200 => Ok(answer.body.len()),
        other => Err(bad(format!("the data call got {other}"))),
    }
}
