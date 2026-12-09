//! `GET /.well-known/triton-kbs/evidence?nonce=<64 hex>`: a fresh report with
//! `REPORT_DATA = SHA-512(nonce || binding hash)`, the VCEK PEM and the binding doc.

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
use triton_attest::evidence_report_data;
use x509_cert::der::{Decode as _, EncodePem as _, pem::LineEnding};

use crate::snp::ReportSource;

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
    reports: Arc<dyn ReportSource>,
    binding_json: String,
    binding_hash: [u8; 64],
    jobs: Arc<Semaphore>,
}

/// The evidence router for one instance's binding doc. At most `max_jobs` report requests
/// run at once; the endpoint answers 503 to the rest.
pub fn router(
    reports: Arc<dyn ReportSource>,
    binding_json: &[u8],
    max_jobs: usize,
) -> crate::Result<Router> {
    let binding = triton_attest::BindingDoc::from_canonical_json(binding_json)?;
    let state = EvidenceState {
        reports,
        jobs: Arc::new(Semaphore::new(max_jobs)),
        binding_json: String::from_utf8(binding_json.to_vec())
            .map_err(|e| crate::Error::Seal(e.to_string()))?,
        binding_hash: binding.report_data()?,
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
    let report_data = evidence_report_data(&nonce, &state.binding_hash);
    let reports = state.reports.clone();
    // The permit lives until the firmware call returns, even if the client goes away.
    let job = move || {
        let evidence = reports.report(&report_data);
        drop(permit);
        evidence
    };
    let evidence = match tokio::task::spawn_blocking(job).await {
        Ok(Ok(evidence)) => evidence,
        _ => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let vcek_pem = match x509_cert::Certificate::from_der(&evidence.vcek)
        .and_then(|c| c.to_pem(LineEnding::LF))
    {
        Ok(pem) => pem,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    Json(EvidenceResponse {
        report: STANDARD.encode(&evidence.report),
        vcek_pem,
        binding: state.binding_json.clone(),
    })
    .into_response()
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
