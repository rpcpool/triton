//! `GET /.well-known/triton-kbs/evidence?nonce=<64 hex>`: a fresh report with
//! `REPORT_DATA = SHA-512(nonce || binding hash)`, the VCEK PEM and the binding doc. The key
//! holder computes REPORT_DATA and makes the report; the front passes the nonce and the answer.

use std::sync::Arc;

use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::keyd::Keyd;

pub const PATH: &str = "/.well-known/triton-kbs/evidence";

/// The endpoint's answer. `report` is standard base64 of the raw 1184-byte report.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceResponse {
    pub report: String,
    pub vcek_pem: String,
    /// The canonical binding doc, as a string.
    pub binding: String,
}

struct EvidenceState {
    keyd: Arc<dyn Keyd>,
    binding_json: String,
    jobs: Arc<Semaphore>,
}

/// The evidence router for the binding doc of this front's leaf. At most `max_jobs` report
/// requests wait on the key holder at once; the endpoint answers 503 to the rest.
pub fn router(keyd: Arc<dyn Keyd>, binding_json: &[u8], max_jobs: usize) -> crate::Result<Router> {
    let state = EvidenceState {
        keyd,
        jobs: Arc::new(Semaphore::new(max_jobs)),
        binding_json: String::from_utf8(binding_json.to_vec())
            .map_err(|e| crate::Error::Keyd(format!("binding doc: {e}")))?,
    };
    Ok(Router::new()
        .route(PATH, get(evidence))
        .with_state(Arc::new(state)))
}

/// Accepts exactly `nonce=<64 lowercase hex>`.
fn parse_nonce(query: Option<&str>) -> Option<[u8; 32]> {
    let hex = query?.strip_prefix("nonce=")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(hex, &mut nonce).ok()?;
    Some(nonce)
}

async fn evidence(State(state): State<Arc<EvidenceState>>, RawQuery(query): RawQuery) -> Response {
    let Some(nonce) = parse_nonce(query.as_deref()) else {
        return (
            StatusCode::BAD_REQUEST,
            "nonce must be 64 lowercase hex characters",
        )
            .into_response();
    };
    let Ok(permit) = state.jobs.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let keyd = state.keyd.clone();
    // The permit lives until the key holder answers, even if the client goes away.
    let job = move || {
        let evidence = keyd.evidence(&nonce);
        drop(permit);
        evidence
    };
    let evidence = match tokio::task::spawn_blocking(job).await {
        Ok(Ok(evidence)) => evidence,
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let answer = Json(EvidenceResponse {
        report: STANDARD.encode(&evidence.report),
        vcek_pem: evidence.vcek_pem,
        binding: state.binding_json.clone(),
    });
    // The attested front advertises the resource policy built into the same VM.
    ([("triton-resource-policy", "listed-v1")], answer).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_parsing_is_strict() {
        let good = "ab".repeat(32);
        assert_eq!(
            parse_nonce(Some(&format!("nonce={good}"))),
            Some([0xab; 32])
        );
        for bad in [
            None,
            Some(String::new()),
            Some(format!("nonce={}", "AB".repeat(32))),
            Some(format!("nonce={}", "ab".repeat(31))),
            Some(format!("nonce={good}&x=1")),
            Some(format!("x=1&nonce={good}")),
            Some(format!("nonce={}", "zz".repeat(32))),
        ] {
            assert_eq!(parse_nonce(bad.as_deref()), None, "{bad:?}");
        }
    }
}
