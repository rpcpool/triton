//! Prometheus metrics for the shreds receive health check.

use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

use chrono::{DateTime, Utc};
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;

pub const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

pub struct Metrics {
    registry: Registry,
    packets: Counter,
    last_packet: Gauge<f64, AtomicU64>,
    healthy: Gauge,
    verified: Gauge,
    verified_at: Gauge<f64, AtomicU64>,
    last_total: Mutex<u64>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        let mut registry = Registry::default();
        let packets = Counter::default();
        let last_packet = Gauge::<f64, AtomicU64>::default();
        let healthy = Gauge::default();
        let verified = Gauge::default();
        let verified_at = Gauge::<f64, AtomicU64>::default();
        registry.register(
            "triton_shreds_packets_received",
            "UDP packets observed on the configured shred receive port, from the XDP health check",
            packets.clone(),
        );
        registry.register(
            "triton_shreds_last_packet_timestamp_seconds",
            "Unix timestamp of the most recently observed shred packet, 0 if none has been seen",
            last_packet.clone(),
        );
        registry.register(
            "triton_shreds_healthy",
            "1 if a shred packet has been seen within the health window, else 0",
            healthy.clone(),
        );
        registry.register(
            "triton_shreds_verified",
            "1 if the last verify round saw the Aegis nonce arrive, else 0",
            verified.clone(),
        );
        registry.register(
            "triton_shreds_verify_timestamp_seconds",
            "Unix timestamp of the last successful verify round, 0 if none has passed",
            verified_at.clone(),
        );
        Self {
            registry,
            packets,
            last_packet,
            healthy,
            verified,
            verified_at,
            last_total: Mutex::new(0),
        }
    }

    /// Records the cumulative XDP total. The counter grows by the delta.
    pub fn record_stats(&self, packets: u64, last_seen: Option<DateTime<Utc>>, healthy: bool) {
        let mut last = self.last_total.lock().unwrap();
        if packets > *last {
            self.packets.inc_by(packets - *last);
            *last = packets;
        }
        self.last_packet
            .set(last_seen.map_or(0.0, |t| t.timestamp() as f64));
        self.healthy.set(healthy.into());
    }

    pub fn record_verify(&self, ok: bool, at: DateTime<Utc>) {
        self.verified.set(ok.into());
        if ok {
            self.verified_at.set(at.timestamp() as f64);
        }
    }

    pub fn encode(&self) -> String {
        let mut out = String::new();
        encode(&mut out, &self.registry).expect("writing to a String cannot fail");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn exposition_keeps_the_go_metric_names() {
        let m = Metrics::new();
        let t = Utc.with_ymd_and_hms(2026, 9, 30, 12, 0, 0).unwrap();
        m.record_stats(10, Some(t), true);
        m.record_stats(7, Some(t), true);
        m.record_stats(15, Some(t), false);
        m.record_verify(true, t);
        let out = m.encode();
        for line in [
            "# TYPE triton_shreds_packets_received counter",
            "triton_shreds_packets_received_total 15",
            "triton_shreds_last_packet_timestamp_seconds 1790769600.0",
            "triton_shreds_healthy 0",
            "triton_shreds_verified 1",
            "triton_shreds_verify_timestamp_seconds 1790769600.0",
            "# EOF",
        ] {
            assert!(out.lines().any(|l| l == line), "missing {line:?} in\n{out}");
        }
    }

    #[test]
    fn failed_verify_keeps_the_last_success_time() {
        let m = Metrics::new();
        let t = Utc.with_ymd_and_hms(2026, 9, 30, 12, 0, 0).unwrap();
        m.record_verify(true, t);
        m.record_verify(false, t + chrono::Duration::minutes(5));
        let out = m.encode();
        assert!(out.contains("triton_shreds_verified 0\n"), "{out}");
        assert!(
            out.contains("triton_shreds_verify_timestamp_seconds 1790769600.0\n"),
            "{out}"
        );
    }
}
