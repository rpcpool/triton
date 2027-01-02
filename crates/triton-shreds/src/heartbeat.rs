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
        let interval = self.interval();
        let mut ticker = interval_at(Instant::now() + interval, interval);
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

    fn interval(&self) -> Duration {
        self.interval.max(Duration::from_secs(1))
    }

    /// Returns false when shutdown fires before a register succeeds.
    async fn reconnect(&self, shutdown: &CancellationToken) -> bool {
        let max = max_backoff(self.interval());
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
                    backoff = backoff.saturating_mul(2).min(max);
                }
            }
        }
    }
}

fn max_backoff(interval: Duration) -> Duration {
    interval.saturating_mul(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopAegis;
    impl Aegis for NoopAegis {
        async fn register(&self, _: &str) -> anyhow::Result<()> {
            Ok(())
        }
        async fn heartbeat(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn deregister(&self) -> anyhow::Result<()> {
            Ok(())
        }
        async fn verify(&self, _: &[u8]) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn zero_interval_does_not_panic_and_backoff_saturates() {
        let hb = Heartbeat {
            aegis: Arc::new(NoopAegis),
            ip: "127.0.0.1".into(),
            interval: Duration::ZERO,
        };
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        hb.run(shutdown).await;

        assert_eq!(max_backoff(Duration::MAX), Duration::MAX);
        assert_eq!(
            max_backoff(Duration::from_secs(u64::MAX / 4)),
            Duration::MAX
        );
        assert_eq!(
            max_backoff(Duration::from_secs(15)),
            Duration::from_secs(120)
        );
    }
}
