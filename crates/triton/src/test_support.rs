//! Shared test scaffolding for the `triton` crate.

use serde_json::{Value, json};
use triton_machine_image::Digest;
use triton_machine_image::encrypt::OCI_MANIFEST;

/// Lowercase account UUID shared across unit tests.
pub(crate) const TEST_OWNER: &str = "6f1c2a4e-9b3d-4c8e-a1f0-2d7e5b9c3a10";

/// Serves `app` on an ephemeral loopback port and returns `http://127.0.0.1:{port}`.
pub(crate) async fn serve(app: axum::Router) -> String {
    format!("http://{}", serve_host(app).await)
}

/// Serves `app` on an ephemeral loopback port and returns `127.0.0.1:{port}`.
pub(crate) async fn serve_host(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr.to_string()
}

/// Listens on an ephemeral loopback port, accepting connections without reading or responding.
pub(crate) async fn silent_listener() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    url
}

/// Builds an OCI content descriptor JSON object for `bytes`.
pub(crate) fn oci_descriptor(media_type: &str, bytes: &[u8]) -> Value {
    json!({
        "mediaType": media_type,
        "size": bytes.len(),
        "digest": Digest::of(bytes).to_string(),
    })
}

/// Builds an OCI image manifest JSON object with `config` and `layers`.
pub(crate) fn oci_manifest(config: &[u8], layers: Vec<Value>) -> Value {
    json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": oci_descriptor(oci_spec::image::MediaType::ImageConfig.as_ref(), config),
        "layers": layers,
    })
}

/// Builds an OCI image index JSON object for `manifests`.
pub(crate) fn oci_index(manifests: Vec<Value>) -> Value {
    json!({
        "schemaVersion": 2,
        "mediaType": oci_spec::image::MediaType::ImageIndex.as_ref(),
        "manifests": manifests,
    })
}
