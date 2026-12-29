//! INSECURE TEST BUILD only: the steps of a sender that seal nothing, through the handoff
//! listener. The two-VM test moves an identity.

use std::time::Duration;
use triton_kbs_sandbox::console;

use tokio::time::{Instant, sleep};
use triton_attest::handoff::offer_report_data;
use triton_attest::{Tcb, testing};
use triton_kbs_front::handoff::*;

use super::probe::{Client, WriterState, change_secret, lists_secret, read_secret};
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
/// The MEASUREMENT of another build.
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

/// The offer of a receiver of another build, with no trust document.
fn unsigned_upgrade() -> Result<String> {
    use p384::elliptic_curve::sec1::ToSec1Point as _;
    let point = crate::ratls::random_key()?
        .public_key()
        .to_sec1_point(false);
    let key: [u8; 97] = point.as_bytes().try_into().map_err(|_| bad("key"))?;
    let data = [0; 48];
    let report = testing::signed_report(&testing::ReportFields {
        report_data: offer_report_data(&data, &key),
        measurement: NEXT_MEASUREMENT,
        ..testing::ReportFields::default()
    });
    let request = GrantRequest::encode(&data, &key, &report, testing::VCEK_DER, &[], &[]);
    serde_json::to_string(&request).map_err(|e| bad(e.to_string()))
}

/// Freezes the data and lets it go again: while it is frozen a guest reads its secret and no
/// write goes through. An upgrade without the signed trust document and the public listener give nothing.
pub async fn probe(client: &Client, handoff: &Client, keys: &DerivedKeys) -> Result<()> {
    for (method, path) in [
        ("GET", STATUS_PATH),
        ("GET", OFFER_PATH),
        ("GET", DATA_PATH),
        ("POST", DATA_PATH),
        ("POST", FREEZE_PATH),
        ("POST", ABORT_PATH),
        ("POST", GRANT_PATH),
        ("POST", ACCEPT_PATH),
    ] {
        step(client, method, path, "{}", 404).await?;
    }
    console!("triton-kbs-keyd: test: handoff: the public listener answers 404 on every path");
    if status(handoff).await?.phase != "serving" {
        return Err(bad("the sender does not serve"));
    }

    let stored = WriterState::Ready.usage(client).await?;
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
    let put = change_secret(client, "PUT").await?;
    let delete = change_secret(client, "DELETE").await?;
    if frozen.phase != "frozen" || !listed || (put, delete) != (503, 503) {
        return Err(bad(format!(
            "{}: a put got {put}, a delete {delete}, listed: {listed}",
            frozen.phase
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: frozen in {took:?}: a guest read its secret after \
         {back:?}, the writer lists it and a put and a delete got 503"
    );
    if WriterState::Ready.usage(client).await? != stored {
        return Err(bad("the usage changed with the freeze"));
    }
    console!("triton-kbs-keyd: test: handoff: the frozen sender answers the usage");
    let data = format!("{DATA_PATH}?snapshot={}&from=0", frozen.snapshot);
    let answer = client_bytes(handoff, &data).await?;
    if answer == 0 || frozen.pieces == 0 {
        return Err(bad("the sender gave no data"));
    }
    let upgrade = unsigned_upgrade()?;
    step(handoff, "POST", GRANT_PATH, &upgrade, 403).await?;
    console!("triton-kbs-keyd: test: handoff: an upgrade without the trust document refused 403");

    step(handoff, "POST", ABORT_PATH, "", 204).await?;
    let started = Instant::now();
    loop {
        match change_secret(client, "PUT").await {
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
