//! Build-time configuration. It is compiled into the measured image; nothing here is read
//! from the host at run time.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use triton_attest::Tcb;

use crate::ratls::ServerNames;

/// This build's release tag. The release build sets `TRITON_KBS_RELEASE`.
pub const RELEASE: &str = match option_env!("TRITON_KBS_RELEASE") {
    Some(tag) => tag,
    None => "kbs-v0.0.0-dev",
};

/// The mount of the encrypted data area. The host sees only ciphertext and tags.
pub const STATE_DIR: &str = "/var/lib/triton-kbs";

/// The data disk block device, from `TRITON_KBS_DATA_DEVICE`. Without it the VM powers off.
pub const DATA_DEVICE: Option<&str> = option_env!("TRITON_KBS_DATA_DEVICE");

/// The data disk filesystem, from `TRITON_KBS_DATA_FSTYPE`.
pub const DATA_FSTYPE: &str = match option_env!("TRITON_KBS_DATA_FSTYPE") {
    Some(fstype) => fstype,
    None => "ext4",
};

/// The supervised service as a whitespace-separated argv, from `TRITON_KBS_CHILD`. Unset runs none.
pub const CHILD_COMMAND: Option<&str> = option_env!("TRITON_KBS_CHILD");

/// The address the TLS server listens on.
pub const LISTEN: &str = "0.0.0.0:443";

/// Trustee's plain HTTP listener on loopback. Only the TLS proxy in this init reaches it.
pub const TRUSTEE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));

/// Evidence requests that may wait on the SNP firmware at once.
pub const MAX_REPORT_JOBS: usize = 4;

/// The lowest TCB a seal may name. The release manifest sets the real minimum.
pub const MIN_SEAL_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};

/// The public host name and the guest Service address.
pub fn server_names() -> ServerNames {
    ServerNames {
        dns: vec!["kbs.ontriton.io".into()],
        ips: vec![IpAddr::V4(Ipv4Addr::new(10, 43, 0, 51))],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resource_policy_minimum_tcb_matches_the_seal_minimum() {
        let rego = include_str!("../../trustee/resource-policy.rego");
        let t = &MIN_SEAL_TCB;
        let want = format!(
            "min_tcb := {{\"bootloader\": {}, \"tee\": {}, \"snp\": {}, \"microcode\": {}}}",
            t.bootloader, t.tee, t.snp, t.microcode
        );
        assert!(rego.lines().any(|l| l == want), "{want}");
        assert!(rego.lines().any(|l| l == "default allow := false"));
        assert!(!rego.lines().any(|l| l.starts_with("allow")));
    }

    #[test]
    fn the_trustee_config_matches_the_init() {
        let toml = include_str!("../../trustee/kbs.toml");
        for want in [
            format!("sockets = [\"{TRUSTEE}\"]"),
            "insecure_http = true".into(),
            "authorization_mode = \"DenyAll\"".into(),
            format!("dir_path = \"{STATE_DIR}/trustee\""),
        ] {
            assert!(toml.lines().any(|l| l == want), "{want}");
        }
    }
}
