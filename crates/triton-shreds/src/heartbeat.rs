//! The keepalive loop that keeps this host registered with Aegis.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, interval_at, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::aegis::Aegis;

const FIRST_BACKOFF: Duration = Duration::from_millis(500);
const DEREGISTER_TIMEOUT: Duration = Duration::from_secs(5);

/// Heartbeats every `interval` after the caller has registered. A failed
/// heartbeat re-registers with exponential backoff, capped at 8x `interval`.
pub struct Heartbeat<A> {
    pub aegis: Arc<A>,
    pub ip: String,
    pub interval: Duration,
}

impl<A: Aegis> Heartbeat<A> {
    /// Runs until `shutdown` fires, then deregisters.
    pub async fn run(self, shutdown: CancellationToken) {
        let mut ticker = interval_at(Instant::now() + self.interval, self.interval);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    if let Err(err) = self.aegis.heartbeat().await {
                        tracing::warn!(error = %err, "heartbeat failed, reconnecting");
                        if !self.reconnect(&shutdown).await {
                            break;
                        }
                    }
                }
            }
        }
        match timeout(DEREGISTER_TIMEOUT, self.aegis.deregister()).await {
            Ok(Ok(())) => tracing::info!("deregistered from aegis"),
            Ok(Err(err)) => tracing::warn!(error = %err, "deregister failed"),
            Err(_) => tracing::warn!("deregister timed out"),
        }
    }

    /// Returns false when shutdown fires before a register succeeds.
    async fn reconnect(&self, shutdown: &CancellationToken) -> bool {
        let max = self.interval * 8;
        let mut backoff = FIRST_BACKOFF.min(max);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return false,
                _ = sleep(backoff) => {}
            }
            match self.aegis.register(&self.ip).await {
                Ok(()) => {
                    tracing::info!("reconnected to aegis");
                    return true;
                }
                Err(err) => {
                    tracing::warn!(error = %err, next_retry_in = ?backoff, "reconnect failed");
                    backoff = (backoff * 2).min(max);
                }
            }
        }
    }
}
