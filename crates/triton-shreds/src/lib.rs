//! The shreds receive feature: the Aegis registration and heartbeat, the XDP
//! health check, the verify round, and the metrics and status they report.

pub mod aegis;
pub mod heartbeat;
pub mod ipdetect;
pub mod metrics;
pub mod monitor;
pub mod receive;
pub mod status;
#[cfg(target_os = "linux")]
pub mod xdp;

/// Default UDP port Aegis sends shreds to.
pub const DEFAULT_PORT: u16 = 8002;

/// Tracing target for events that also go to the systemd journal.
pub const JOURNAL_TARGET: &str = "journal";
