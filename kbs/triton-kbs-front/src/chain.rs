//! `GET /.well-known/triton-kbs/chain`: the handoff chain of this instance, from genesis to
//! it. Clients verify every record. The key holder checked the chain at boot.

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse as _;
use axum::routing::get;

use crate::keyd::ChainParts;

pub const PATH: &str = "/.well-known/triton-kbs/chain";
/// The most records that the route serves.
pub const MAX_RECORDS: usize = 256;

/// The chain doc: `{"genesis":"<128 hex>","records":[..],"v":1}`. Each record is the JSON
/// object that the key holder gave.
pub fn body(parts: &ChainParts) -> Vec<u8> {
    let mut out = format!(
        "{{\"genesis\":\"{}\",\"records\":[",
        hex::encode(parts.genesis)
    )
    .into_bytes();
    for (i, link) in parts.links.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(link);
    }
    out.extend_from_slice(b"],\"v\":1}");
    out
}

/// The router that serves the chain of this instance.
pub fn router(parts: &ChainParts) -> Router {
    let body = body(parts);
    Router::new().route(
        PATH,
        get(move || {
            let body = body.clone();
            async move { ([(CONTENT_TYPE, "application/json")], body).into_response() }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_joins_the_records_as_they_came() {
        let mut parts = ChainParts {
            genesis: [0xab; 64],
            links: Vec::new(),
        };
        let empty = format!(
            "{{\"genesis\":\"{}\",\"records\":[],\"v\":1}}",
            "ab".repeat(64)
        );
        assert_eq!(body(&parts), empty.as_bytes());
        parts.links = vec![b"{\"a\":1}".to_vec(), b"{\"b\":2}".to_vec()];
        let text = String::from_utf8(body(&parts)).unwrap();
        assert!(text.ends_with("\"records\":[{\"a\":1},{\"b\":2}],\"v\":1}"));
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["records"].as_array().unwrap().len(), 2);
    }
}
