//! The `triton shreds receive` run loop: register, heartbeat, poll the XDP
//! counters, and run verify rounds until shutdown.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use chrono::Utc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, interval, sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::JOURNAL_TARGET;
use crate::aegis::Aegis;
use crate::heartbeat::Heartbeat;
use crate::metrics::Metrics;
use crate::monitor::Monitor;
use crate::status::Status;

/// How long since the last packet before the receive path counts as unhealthy.
pub const HEALTH_WINDOW: Duration = Duration::from_secs(30);
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Upper bound for one verify round, from the Aegis request to the XDP match.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(5);
const NONCE_BYTES: usize = triton_shreds_common::MAX_NONCE_BYTES;

/// State the HTTP server reads while the loop runs.
pub struct Shared {
    status: Mutex<Status>,
    pub metrics: Metrics,
}

impl Shared {
    pub fn new(mut status: Status) -> Self {
        status.server = crate::status::redact_server_url(&status.server);
        Self {
            status: Mutex::new(status),
            metrics: Metrics::new(),
        }
    }

    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }

    fn update(&self, f: impl FnOnce(&mut Status)) {
        f(&mut self.status.lock().unwrap());
    }
}

pub struct Receiver<M, A> {
    pub monitor: Arc<M>,
    pub aegis: Arc<A>,
    pub shared: Arc<Shared>,
    pub ip: String,
    pub heartbeat_interval: Duration,
    pub verify_interval: Duration,
    pub poll_interval: Duration,
}

impl<M: Monitor, A: Aegis> Receiver<M, A> {
    /// Registers, then runs until `shutdown` fires and Aegis is deregistered.
    /// A failed first registration is returned, so the supervisor restarts us.
    pub async fn run(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        self.aegis
            .register(&self.ip)
            .await
            .context("register with aegis")?;
        tracing::info!(ip = %self.ip, "registered with aegis");

        let heartbeat = Heartbeat {
            aegis: self.aegis.clone(),
            ip: self.ip.clone(),
            interval: self.heartbeat_interval,
        };
        let heartbeat = tokio::spawn(heartbeat.run(shutdown.clone()));
        let poll = self.spawn_poll(shutdown.clone());
        let verify = self.spawn_verify(shutdown.clone());

        shutdown.cancelled().await;
        let _ = tokio::join!(poll, verify);
        heartbeat.await.context("heartbeat task")?;
        Ok(())
    }

    fn spawn_poll(&self, shutdown: CancellationToken) -> JoinHandle<()> {
        let (monitor, shared, every) = (
            self.monitor.clone(),
            self.shared.clone(),
            self.poll_interval,
        );
        tokio::spawn(async move {
            let mut ticker = interval(every);
            let mut was_healthy = false;
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = ticker.tick() => was_healthy = poll_once(monitor.as_ref(), &shared, was_healthy),
                }
            }
        })
    }

    fn spawn_verify(&self, shutdown: CancellationToken) -> JoinHandle<()> {
        let (monitor, aegis, shared, every) = (
            self.monitor.clone(),
            self.aegis.clone(),
            self.shared.clone(),
            self.verify_interval,
        );
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = verify_once(monitor.as_ref(), aegis.as_ref(), &shared) => {}
                }
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = sleep(every) => {}
                }
            }
        })
    }
}

/// Reads the counters and updates status and metrics. Returns the new health,
/// and warns on the journal on a healthy-to-unhealthy transition.
fn poll_once<M: Monitor>(monitor: &M, shared: &Shared, was_healthy: bool) -> bool {
    let stats = match monitor.stats() {
        Ok(stats) => stats,
        Err(err) => {
            tracing::error!(target: JOURNAL_TARGET, error = %err, "failed to read XDP health check stats");
            return was_healthy;
        }
    };
    let now = Utc::now();
    let healthy = stats.last_seen.is_some_and(|t| {
        now.signed_duration_since(t)
            .to_std()
            .is_ok_and(|age| age < HEALTH_WINDOW)
    });
    let mut subscriber_id = String::new();
    shared.update(|s| {
        s.packets_received = stats.packets;
        s.last_packet_at = stats.last_seen;
        s.healthy = healthy;
        subscriber_id = s.subscriber_id.clone();
    });
    shared
        .metrics
        .record_stats(stats.packets, stats.last_seen, healthy);
    if was_healthy && !healthy {
        tracing::warn!(
            target: JOURNAL_TARGET,
            subscriber_id,
            window = ?HEALTH_WINDOW,
            "no shred packets observed within the health window"
        );
    }
    healthy
}

/// One verify round: arm, ask Aegis to send the nonce, then wait for it.
async fn verify_once<M: Monitor, A: Aegis>(monitor: &M, aegis: &A, shared: &Shared) {
    let result = verify_round(monitor, aegis).await;
    if let Err(err) = monitor.disarm() {
        tracing::warn!(error = %err, "failed to disarm verify");
    }
    let now = Utc::now();
    shared.metrics.record_verify(result.is_ok(), now);
    match result {
        Ok(()) => {
            tracing::info!("verify round passed");
            shared.update(|s| {
                s.verified = true;
                s.verified_at = Some(now);
                s.last_verify_error = None;
            });
        }
        Err(err) => {
            tracing::warn!(target: JOURNAL_TARGET, error = %err, "receive-path verification failed");
            shared.update(|s| {
                s.verified = false;
                s.last_verify_error = Some(err.to_string());
            });
        }
    }
}

async fn verify_round<M: Monitor, A: Aegis>(monitor: &M, aegis: &A) -> anyhow::Result<()> {
    let mut nonce = [0u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).context("generate verify nonce")?;
    let deadline = Instant::now() + VERIFY_TIMEOUT;
    monitor.arm(&nonce).await.context("arm verify")?;
    timeout(VERIFY_TIMEOUT, aegis.verify(&nonce))
        .await
        .context("ask aegis to echo the verify nonce: timed out")?
        .context("ask aegis to echo the verify nonce")?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if monitor
        .wait(remaining)
        .await
        .context("wait for verify nonce")?
    {
        Ok(())
    } else {
        anyhow::bail!("verify nonce did not arrive within {VERIFY_TIMEOUT:?}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::Stats;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct FakeAegis {
        calls: Mutex<Vec<String>>,
        fail_register: AtomicBool,
        fail_heartbeat: AtomicBool,
    }

    impl FakeAegis {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn push(&self, call: &str) {
            self.calls.lock().unwrap().push(call.to_owned());
        }
    }

    impl Aegis for FakeAegis {
        async fn register(&self, ip: &str) -> anyhow::Result<()> {
            self.push(&format!("register {ip}"));
            if self.fail_register.load(Ordering::SeqCst) {
                anyhow::bail!("aegis down")
            }
            Ok(())
        }
        async fn heartbeat(&self) -> anyhow::Result<()> {
            self.push("heartbeat");
            if self.fail_heartbeat.swap(false, Ordering::SeqCst) {
                anyhow::bail!("blip")
            }
            Ok(())
        }
        async fn deregister(&self) -> anyhow::Result<()> {
            self.push("deregister");
            Ok(())
        }
        async fn verify(&self, _nonce: &[u8]) -> anyhow::Result<()> {
            self.push("verify");
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeMonitor {
        stats: Mutex<Stats>,
        arrive: AtomicBool,
        armed: AtomicBool,
        events: Mutex<Vec<&'static str>>,
    }

    impl Monitor for FakeMonitor {
        fn stats(&self) -> anyhow::Result<Stats> {
            Ok(*self.stats.lock().unwrap())
        }
        async fn arm(&self, nonce: &[u8]) -> anyhow::Result<()> {
            assert_eq!(nonce.len(), NONCE_BYTES);
            self.armed.store(true, Ordering::SeqCst);
            self.events.lock().unwrap().push("arm");
            Ok(())
        }
        async fn wait(&self, _timeout: Duration) -> anyhow::Result<bool> {
            assert!(self.armed.load(Ordering::SeqCst), "wait before arm");
            Ok(self.arrive.load(Ordering::SeqCst))
        }
        fn disarm(&self) -> anyhow::Result<()> {
            self.armed.store(false, Ordering::SeqCst);
            self.events.lock().unwrap().push("disarm");
            Ok(())
        }
        fn mode(&self) -> &'static str {
            "native"
        }
    }

    fn receiver(
        monitor: Arc<FakeMonitor>,
        aegis: Arc<FakeAegis>,
    ) -> (Receiver<FakeMonitor, FakeAegis>, Arc<Shared>) {
        let shared = Arc::new(Shared::new(Status {
            subscriber_id: "node-1".into(),
            ..Default::default()
        }));
        let r = Receiver {
            monitor,
            aegis,
            shared: shared.clone(),
            ip: "203.0.113.10".into(),
            heartbeat_interval: Duration::from_secs(15),
            verify_interval: Duration::from_secs(300),
            poll_interval: Duration::from_secs(5),
        };
        (r, shared)
    }

    #[tokio::test(start_paused = true)]
    async fn registers_verifies_and_deregisters_on_shutdown() {
        let monitor = Arc::new(FakeMonitor::default());
        monitor.arrive.store(true, Ordering::SeqCst);
        *monitor.stats.lock().unwrap() = Stats {
            packets: 3,
            last_seen: Some(Utc::now()),
        };
        let aegis = Arc::new(FakeAegis::default());
        let (r, shared) = receiver(monitor.clone(), aegis.clone());
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(r.run(shutdown.clone()));

        sleep(Duration::from_secs(16)).await;
        let status = shared.status();
        assert!(
            status.verified && status.verified_at.is_some(),
            "{status:?}"
        );
        assert_eq!(status.packets_received, 3);
        assert!(status.healthy);
        assert_eq!(*monitor.events.lock().unwrap(), ["arm", "disarm"]);

        shutdown.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(
            aegis.calls(),
            ["register 203.0.113.10", "verify", "heartbeat", "deregister"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_first_register_is_fatal() {
        let aegis = Arc::new(FakeAegis::default());
        aegis.fail_register.store(true, Ordering::SeqCst);
        let (r, _) = receiver(Arc::default(), aegis.clone());
        let err = r.run(CancellationToken::new()).await.unwrap_err();
        assert!(format!("{err:#}").contains("aegis down"), "{err:#}");
        assert_eq!(aegis.calls(), ["register 203.0.113.10"]);
    }

    #[tokio::test(start_paused = true)]
    async fn verify_timeout_is_recorded_not_fatal() {
        let (r, shared) = receiver(Arc::default(), Arc::default());
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(r.run(shutdown.clone()));
        sleep(Duration::from_secs(1)).await;
        let status = shared.status();
        assert!(!status.verified);
        assert!(
            status
                .last_verify_error
                .as_deref()
                .is_some_and(|e| e.contains("did not arrive")),
            "{status:?}"
        );
        assert!(
            shared
                .metrics
                .encode()
                .contains("triton_shreds_verified 0\n")
        );
        shutdown.cancel();
        task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_failure_reregisters() {
        let aegis = Arc::new(FakeAegis::default());
        aegis.fail_heartbeat.store(true, Ordering::SeqCst);
        let (r, _) = receiver(Arc::default(), aegis.clone());
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(r.run(shutdown.clone()));
        sleep(Duration::from_secs(16)).await;
        shutdown.cancel();
        task.await.unwrap().unwrap();
        let calls = aegis.calls();
        let after_heartbeat: Vec<_> = calls
            .iter()
            .skip_while(|c| *c != "heartbeat")
            .cloned()
            .collect();
        assert_eq!(
            after_heartbeat,
            ["heartbeat", "register 203.0.113.10", "deregister"],
            "{calls:?}"
        );
    }

    #[test]
    fn health_goes_stale_after_the_window() {
        let monitor = FakeMonitor::default();
        let shared = Shared::new(Status::default());
        *monitor.stats.lock().unwrap() = Stats {
            packets: 1,
            last_seen: Some(Utc::now()),
        };
        assert!(poll_once(&monitor, &shared, false));
        *monitor.stats.lock().unwrap() = Stats {
            packets: 1,
            last_seen: Some(Utc::now() - chrono::Duration::seconds(31)),
        };
        assert!(!poll_once(&monitor, &shared, true));
        assert!(!shared.status().healthy);
    }

    #[test]
    fn shared_redacts_server_userinfo() {
        let shared = Shared::new(Status {
            server: "https://user:pass@aegis.example:8443/v1".into(),
            ..Default::default()
        });
        let server = shared.status().server;
        assert_eq!(server, "https://aegis.example:8443/v1");
    }
}
