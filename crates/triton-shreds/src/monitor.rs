//! The packet-flow signal behind the health check and the verify round.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, Utc};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets: u64,
    pub last_seen: Option<DateTime<Utc>>,
}

/// The XDP health check. A verify round arms before asking Aegis for the nonce,
/// so a fast probe can never pass before the match is armed.
pub trait Monitor: Send + Sync + 'static {
    fn stats(&self) -> anyhow::Result<Stats>;
    /// Arms a match for `nonce` and drops any stale match events.
    fn arm(&self, nonce: &[u8]) -> impl Future<Output = anyhow::Result<()>> + Send;
    /// Waits up to `timeout` for the armed nonce. Returns false on timeout.
    fn wait(&self, timeout: Duration) -> impl Future<Output = anyhow::Result<bool>> + Send;
    fn disarm(&self) -> anyhow::Result<()>;
    /// `native` or `generic`.
    fn mode(&self) -> &'static str;
}
