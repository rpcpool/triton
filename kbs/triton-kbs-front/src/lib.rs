//! The TLS 1.3 front of the Triton confidential KBS VM, on the listeners that the key holder binds.
//! The public one serves the evidence, genesis and chain, and forwards to Trustee and the writer.
//! The handoff routes are on the handoff listener alone. The front holds its own TLS leaf key and
//! nothing else: the key holder signs the leaf and makes every report.

pub mod chain;
pub mod config;
pub mod evidence;
pub mod genesis;
pub mod handoff;
pub mod keyd;
pub mod proxy;
#[cfg(target_os = "linux")]
pub mod sandbox;
pub mod tls;

use std::sync::Arc;

use axum::Router;
use rustls::ServerConfig;

/// Every failure in this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "usage: triton-kbs-front <channel fd> [<public listener fd>] <handoff listener fd> [receive]"
    )]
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

/// What the front serves for the life of its process: one leaf and the routes of each listener.
pub struct Front {
    pub config: ServerConfig,
    /// The routes of the public listener. A VM in receive mode has none.
    pub public: Option<Router>,
    /// The routes of the handoff listener, which the host keeps internal.
    pub handoff: Router,
    /// The leaf certificate that the key holder issued for this process, DER.
    pub leaf_der: Vec<u8>,
}

/// Makes the leaf key, asks the key holder for the leaf and the genesis record, and builds the
/// TLS config and the routes. It blocks on the key holder. `after_last` runs after each step of a
/// handoff that ends the leaf: the binary stops the process there.
pub fn prepare(
    keyd: Arc<keyd::Client>,
    upstreams: proxy::Upstreams,
    after_last: fn(),
) -> Result<Front> {
    let key = tls::LeafKey::generate()?;
    let leaf = keyd.issue_leaf(&key.public_sec1()?)?;
    let genesis = keyd.documents()?;
    let chain = keyd.chain()?;
    let config = tls::server_config(&key, &leaf.leaf, &leaf.ca)?;
    let handoff = handoff::sender(keyd.clone(), after_last);
    let public = evidence::router(keyd, &leaf.binding, config::MAX_REPORT_JOBS)?
        .merge(genesis::router(genesis))
        .merge(chain::router(&chain))
        .merge(proxy::router(upstreams, proxy::Limits::default()));
    Ok(Front {
        config,
        public: Some(public),
        handoff,
        leaf_der: leaf.leaf,
    })
}

/// [`prepare`] for a VM in receive mode: the routes of a receiver on the handoff listener
/// alone. `after_accept` runs after an acceptance: the binary stops the process there.
pub fn prepare_receive(keyd: Arc<keyd::Client>, after_accept: fn()) -> Result<Front> {
    let key = tls::LeafKey::generate()?;
    let leaf = keyd.issue_leaf(&key.public_sec1()?)?;
    let config = tls::server_config(&key, &leaf.leaf, &leaf.ca)?;
    Ok(Front {
        config,
        public: None,
        handoff: handoff::receiver(keyd, after_accept),
        leaf_der: leaf.leaf,
    })
}
