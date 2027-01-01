//! The status document `triton shreds receive` serves on `/status`.

use std::fmt::Write as _;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub subscriber_id: String,
    pub ip: String,
    pub server: String,
    pub port: u16,
    pub iface: String,
    pub xdp_mode: String,
    pub since: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub packets_received: u64,
    pub last_packet_at: Option<DateTime<Utc>>,
    pub healthy: bool,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verify_error: Option<String>,
}

fn ts(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(
        || "never".to_owned(),
        |t| t.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

/// Strips any embedded `user:pass@` userinfo from a server URL before storing or serving it.
pub fn redact_server_url(raw: &str) -> String {
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return raw.to_owned();
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("");
        let _ = url.set_password(None);
        return url.into();
    }
    raw.to_owned()
}

impl Status {
    /// The summary `triton shreds status` prints.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let server = redact_server_url(&self.server);
        let _ = writeln!(
            out,
            "shreds: up (subscriber={} ip={} port={} iface={} xdp={} server={} since={})",
            self.subscriber_id,
            self.ip,
            self.port,
            self.iface,
            self.xdp_mode,
            server,
            ts(self.since)
        );
        let health = match (self.healthy, self.last_packet_at) {
            (true, at) => format!("healthy (last packet {})", ts(at)),
            (false, None) => "unhealthy (no packets seen yet)".to_owned(),
            (false, at) => format!("unhealthy (last packet {})", ts(at)),
        };
        let _ = writeln!(out, "  packets_received={} {health}", self.packets_received);
        let verified = match (&self.last_verify_error, self.verified) {
            (_, true) => format!("yes ({})", ts(self.verified_at)),
            (Some(err), false) => format!("no ({err})"),
            (None, false) => "not yet".to_owned(),
        };
        let _ = writeln!(out, "  verified: {verified}");
        if let Some(err) = &self.last_error {
            let _ = writeln!(out, "  last error: {err}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn base() -> Status {
        Status {
            subscriber_id: "node-1".into(),
            ip: "203.0.113.10".into(),
            server: "http://aegis:8080".into(),
            port: 8001,
            iface: "eth0".into(),
            xdp_mode: "native".into(),
            since: Some(Utc.with_ymd_and_hms(2026, 9, 30, 12, 0, 0).unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn renders_a_fresh_receiver() {
        let out = base().render();
        assert!(out.starts_with(
            "shreds: up (subscriber=node-1 ip=203.0.113.10 port=8001 iface=eth0 xdp=native"
        ));
        assert!(out.contains("packets_received=0 unhealthy (no packets seen yet)"));
        assert!(out.contains("verified: not yet"));
    }

    #[test]
    fn renders_healthy_and_verified() {
        let t = Utc.with_ymd_and_hms(2026, 9, 30, 12, 1, 0).unwrap();
        let s = Status {
            packets_received: 42,
            last_packet_at: Some(t),
            healthy: true,
            verified: true,
            verified_at: Some(t),
            ..base()
        };
        let out = s.render();
        assert!(
            out.contains("packets_received=42 healthy (last packet 2026-09-30T12:01:00Z)"),
            "{out}"
        );
        assert!(
            out.contains("verified: yes (2026-09-30T12:01:00Z)"),
            "{out}"
        );
    }

    #[test]
    fn renders_verify_failure() {
        let s = Status {
            last_verify_error: Some("nonce did not arrive within 5s".into()),
            ..base()
        };
        assert!(
            s.render()
                .contains("verified: no (nonce did not arrive within 5s)")
        );
    }

    #[test]
    fn redacts_userinfo_from_server_url() {
        assert_eq!(
            redact_server_url("https://alice:s3cret@aegis.example:8443/api"),
            "https://aegis.example:8443/api"
        );
        assert_eq!(
            redact_server_url("https://alice@aegis.example/"),
            "https://aegis.example/"
        );
        assert_eq!(
            redact_server_url("https://aegis.example:8443"),
            "https://aegis.example:8443"
        );
        let s = Status {
            server: "https://alice:s3cret@aegis.example:8443/".into(),
            ..base()
        };
        let rendered = s.render();
        assert!(
            !rendered.contains("alice") && !rendered.contains("s3cret"),
            "{rendered}"
        );
        assert!(
            rendered.contains("server=https://aegis.example:8443/"),
            "{rendered}"
        );
    }
}
