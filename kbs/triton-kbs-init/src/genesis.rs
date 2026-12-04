//! `GET /.well-known/triton-kbs/genesis`: the stored genesis record, as written at genesis.
//! Clients verify it and pin its doc hash. The init serves it; Trustee never sees the path.

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse as _;
use axum::routing::get;
use triton_attest::GenesisRecord;

pub const PATH: &str = "/.well-known/triton-kbs/genesis";

/// The router that serves `record`.
pub fn router(record: &GenesisRecord) -> crate::Result<Router> {
    let body = record.to_json()?;
    Ok(Router::new().route(
        PATH,
        get(move || {
            let body = body.clone();
            async move { ([(CONTENT_TYPE, "application/json")], body).into_response() }
        }),
    ))
}
