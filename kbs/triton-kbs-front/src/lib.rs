//! The public face of the Triton confidential KBS VM. It terminates TLS 1.3 on the listener that
//! the key holder passes in, serves the evidence, genesis and handoff routes, and forwards the KBS
//! protocol to Trustee and the writer API to `triton-kbs-writer` on loopback. It holds its own
//! TLS leaf key and nothing else: the key holder signs the leaf and makes every report.

pub mod chain;
pub mod config;
pub mod evidence;
pub mod genesis;
pub mod handoff;
pub mod keyd;
pub mod proxy;
pub mod receive;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod tls;

use std::sync::Arc;

use axum::Router;
use rustls::ServerConfig;

/// Every failure in this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("usage: triton-kbs-front <channel fd> <listener fd>")]
    Usage,
    #[error("TLS: {0}")]
    Tls(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("sandbox: {0}")]
    Sandbox(std::io::Error),
    #[error("key holder: {0}")]
    Keyd(String),
    #[error("leaf key: {0}")]
    Key(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What the front serves for the life of its process: one leaf and the routes.
pub struct Front {
    pub config: ServerConfig,
    pub router: Router,
    /// The leaf certificate that the key holder issued for this process, DER.
    pub leaf_der: Vec<u8>,
}

/// Makes the leaf key, asks the key holder for the leaf and the genesis record, and builds the
/// TLS config and the routes. It blocks on the key holder. `after_grant` runs after each
/// handoff grant: the binary stops the process there.
pub fn prepare(
    keyd: Arc<keyd::Client>,
    upstreams: proxy::Upstreams,
    after_grant: fn(),
) -> Result<Front> {
    let key = tls::LeafKey::generate()?;
    let leaf = keyd.issue_leaf(&key.public_sec1()?)?;
    let genesis = keyd.documents()?;
    let chain = keyd.chain()?;
    let config = tls::server_config(&key, &leaf.leaf, &leaf.ca)?;
    let router = evidence::router(keyd.clone(), &leaf.binding, config::MAX_REPORT_JOBS)?
        .merge(handoff::router(keyd, after_grant))
        .merge(genesis::router(genesis))
        .merge(chain::router(&chain))
        .merge(proxy::router(upstreams, proxy::Limits::default()));
    Ok(Front {
        config,
        router,
        leaf_der: leaf.leaf,
    })
}

/// [`prepare`] for a VM in receive mode: a leaf without evidence, and the offer and accept
/// routes alone. `after_accept` runs after an acceptance: the binary stops the process there.
pub fn prepare_receive(keyd: Arc<keyd::Client>, after_accept: fn()) -> Result<Front> {
    let key = tls::LeafKey::generate()?;
    let leaf = keyd.issue_leaf(&key.public_sec1()?)?;
    let config = tls::server_config(&key, &leaf.leaf, &leaf.ca)?;
    Ok(Front {
        config,
        router: receive::router(keyd, after_accept),
        leaf_der: leaf.leaf,
    })
}
