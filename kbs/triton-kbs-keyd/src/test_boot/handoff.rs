//! INSECURE TEST BUILD only: a handoff through the handoff listener with the
//! reference receiver.

use std::time::Duration;
use triton_kbs_sandbox::console;

use tokio::time::{Instant, sleep};
use triton_attest::handoff::{ReleaseTag, SuccessorEntry};
use triton_attest::{BindingDoc, GenesisRecord, GuestPolicy, Tcb, testing};
use triton_kbs_front::evidence::EvidenceResponse;
use triton_kbs_front::handoff::{
    GRANT_PATH, GrantRequest, GrantResponse, NONCE_PATH, NonceResponse,
};
use triton_kbs_front::receive::{ACCEPT_PATH, OFFER_PATH};
use triton_kbs_ipc::Grant;

use super::RELEASE;
use super::probe::Client;
use crate::handoff::receive::{Expect, Receiver};
use crate::{Error, Result};

/// The lowest TCB: the test chain's TCB is below every release floor.
pub const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};
/// A release after [`RELEASE`], with another MEASUREMENT.
const NEXT: &str = "kbs-v0.0.1";
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];

fn bad(why: impl Into<String>) -> Error {
    Error::Supervise(format!("test probe: handoff: {}", why.into()))
}

/// The binding doc of the leaf that serves now, from fresh evidence.
async fn binding(client: &Client) -> Result<(BindingDoc, Vec<u8>)> {
    let answer = client
        .tls("GET", &super::probe::evidence_path(), &[], "")
        .await?;
    if answer.status != 200 {
        return Err(bad(format!("evidence {}", answer.status)));
    }
    super::probe::check_evidence(&answer)?;
    let parsed: EvidenceResponse =
        serde_json::from_str(&answer.body).map_err(|e| bad(e.to_string()))?;
    let doc = BindingDoc::from_canonical_json(parsed.binding.as_bytes())?;
    Ok((doc, answer.leaf))
}

async fn nonce(client: &Client) -> Result<[u8; 32]> {
    let answer = client.tls("GET", NONCE_PATH, &[], "").await?;
    if answer.status != 200 {
        return Err(bad(format!("nonce {}", answer.status)));
    }
    let parsed: NonceResponse =
        serde_json::from_str(&answer.body).map_err(|e| bad(e.to_string()))?;
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(&parsed.nonce, &mut nonce).map_err(|e| bad(e.to_string()))?;
    Ok(nonce)
}

/// A receiver for `release` whose test-signed report has `measurement`, and its request.
async fn receiver(
    client: &Client,
    record: &GenesisRecord,
    release: &str,
    measurement: [u8; 48],
) -> Result<(Receiver, Grant)> {
    let nonce = nonce(client).await?;
    let authority = triton_attest::authority::descriptor().hash()?;
    let receiver = Receiver::new(&record.doc.genesis_id, &nonce, release, &authority)?;
    let fields = testing::ReportFields {
        report_data: receiver.offer().report_data()?,
        measurement,
        ..testing::ReportFields::default()
    };
    let request = Grant {
        offer: receiver.offer().canonical_json()?,
        report: testing::signed_report(&fields),
        vcek: testing::VCEK_DER.to_vec(),
        ..Grant::default()
    };
    Ok((receiver, request))
}

async fn post(client: &Client, request: &Grant) -> Result<super::probe::Response> {
    let body =
        serde_json::to_string(&GrantRequest::encode(request)).map_err(|e| bad(e.to_string()))?;
    client.tls("POST", GRANT_PATH, &[], &body).await
}

/// An upgrade request with a well-formed entry and no approval signature.
async fn unsigned_upgrade(client: &Client, record: &GenesisRecord) -> Result<Grant> {
    let entry = SuccessorEntry {
        genesis_id: record.doc.genesis_id.clone(),
        release: ReleaseTag::parse(NEXT)?,
        measurement: NEXT_MEASUREMENT,
        policy: GuestPolicy(0x30000),
    };
    let (_, request) = receiver(client, record, NEXT, NEXT_MEASUREMENT).await?;
    Ok(Grant {
        entry: entry.canonical_json()?,
        ..request
    })
}

/// Moves the identity to a receiver of the same build through `handoff`, and checks that an
/// upgrade without an approval, a replay and the public listener give nothing.
pub async fn probe(client: &Client, handoff: &Client, record: &GenesisRecord) -> Result<()> {
    let (before, old_leaf) = binding(client).await?;

    let upgrade = unsigned_upgrade(handoff, record).await?;
    let answer = post(handoff, &upgrade).await?;
    if answer.status != 403 || !answer.body.is_empty() {
        return Err(bad(format!("an unsigned upgrade got {}", answer.status)));
    }
    console!("triton-kbs-keyd: test: handoff: an upgrade without an approval refused 403");

    let own = testing::ReportFields::default().measurement;
    let (receiver, request) = receiver(handoff, record, RELEASE, own).await?;
    // The request that gets the grant below gets nothing on the public listener.
    let public = [
        client.tls("GET", NONCE_PATH, &[], "").await?.status,
        client.tls("GET", OFFER_PATH, &[], "").await?.status,
        client.tls("POST", ACCEPT_PATH, &[], "").await?.status,
        post(client, &request).await?.status,
    ];
    if public != [404; 4] {
        return Err(bad(format!("the public listener answered {public:?}")));
    }
    console!("triton-kbs-keyd: test: handoff: the public listener answers 404 on every path");
    let answer = post(handoff, &request).await?;
    if answer.status != 200 {
        return Err(bad(format!("the same-build grant got {}", answer.status)));
    }
    let granted = serde_json::from_str::<GrantResponse>(&answer.body)
        .ok()
        .and_then(|g| g.decode())
        .map(|g| crate::handoff::Granted {
            record: g.record,
            report: g.report,
            vcek: g.vcek,
            sealed: g.sealed,
        })
        .ok_or_else(|| bad("the grant does not decode"))?;
    let expect = Expect {
        measurement: own,
        chip_id: testing::chip_id(),
        senders: vec![own],
        min_tcb: ZERO_TCB,
    };
    let state = receiver.accept(&expect, &granted, record, &testing::roots())?;
    if state.generation != before.generation + 1 || state.grants != before.grants + 1 {
        return Err(bad(format!(
            "the receiver got generation {} grants {} after generation {} grants {}",
            state.generation, state.grants, before.generation, before.grants
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: a receiver of the same build got the identity: \
         generation {} after {}, the record and the sender's report verified",
        state.generation,
        before.generation
    );

    // The same request again: its nonce is used up.
    let replay = post(handoff, &request).await;
    if !matches!(&replay, Ok(answer) if answer.status == 403) {
        // The front may stop between the two requests. A new front refuses the replay too.
        sleep(Duration::from_secs(3)).await;
        let again = post(handoff, &request).await?;
        if again.status != 403 {
            return Err(bad(format!("a replayed request got {}", again.status)));
        }
    }
    console!("triton-kbs-keyd: test: handoff: a replayed request refused 403");

    // The front stops after the grant. The next leaf names the new grant count.
    let started = Instant::now();
    let after = loop {
        match binding(client).await {
            Ok((doc, leaf)) if leaf != old_leaf => break doc,
            _ if started.elapsed() > Duration::from_secs(60) => {
                return Err(bad("no new leaf after the grant"));
            }
            _ => sleep(Duration::from_millis(200)).await,
        }
    };
    if after.grants != before.grants + 1
        || after.generation != before.generation
        || after.chain_head != before.chain_head
    {
        return Err(bad(format!(
            "the new leaf names grants {} generation {}",
            after.grants, after.generation
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: the new leaf names one more grant at the same \
         generation"
    );
    Ok(())
}
