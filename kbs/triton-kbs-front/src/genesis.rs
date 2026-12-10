//! `GET /.well-known/triton-kbs/genesis`: the stored genesis record, as written at genesis.
//! Clients verify it and pin its doc hash. The front serves it; Trustee never sees the path.

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse as _;
use axum::routing::get;

pub const PATH: &str = "/.well-known/triton-kbs/genesis";

/// The router that serves the record `body`, the bytes that the key holder stored.
pub fn router(body: Vec<u8>) -> Router {
    Router::new().route(
        PATH,
        get(move || {
            let body = body.clone();
            async move { ([(CONTENT_TYPE, "application/json")], body).into_response() }
        }),
    )
}
