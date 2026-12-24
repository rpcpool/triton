//! Build-time configuration. It is compiled into the measured image; nothing here is read
//! from the host at run time.

use std::net::Ipv4Addr;

use triton_attest::tcb::ZEN4C_MICROCODE;
use triton_attest::{Cpu, Product, Tcb};

use crate::ratls::ServerNames;
use crate::{Error, Result};

/// The release tag of a build without `TRITON_KBS_RELEASE`. No release binary holds it.
pub const DEV_RELEASE: &str = "kbs-v0.0.0-dev";

/// This build's release tag. The Nix release build sets `TRITON_KBS_RELEASE` to the tag in `kbs/RELEASE`.
pub const RELEASE: &str = match option_env!("TRITON_KBS_RELEASE") {
    Some(tag) => tag,
    None => DEV_RELEASE,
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

/// The address of the public listener. The key holder binds it and the front accepts on it.
pub const LISTEN: &str = "0.0.0.0:443";
/// The address of the handoff listener. The launcher forwards it to the host's loopback alone.
pub const HANDOFF_LISTEN: &str = "0.0.0.0:444";

/// The TCP port of Trustee's attestation service on loopback, `as_addr` in `kbs.toml`.
pub const AS_PORT: u16 = 50004;

/// The TCP port of Trustee's KBS on loopback, `sockets` in `kbs.toml`.
pub const TRUSTEE_PORT: u16 = 8080;

/// The TCP port of `triton-kbs-writer` on loopback.
pub const WRITER_PORT: u16 = 8081;
/// Trustee alone connects to the writer to issue a guest key.
pub const GRANT_PORT: u16 = 8083;

/// The config file of Trustee's attestation service in the initrd.
pub const AS_CONFIG: &str = "/etc/trustee/as.json";

/// The config file of Trustee's KBS in the initrd.
pub const KBS_CONFIG: &str = "/etc/trustee/kbs.toml";

/// The per-boot admin key pair on tmpfs: `admin.pub` for Trustee, `writer.key` for the writer.
pub const ADMIN_DIR: &str = "/run/triton-kbs/admin";

/// The kernel settings that the init writes at boot. See [`crate::confine::SYSCTLS`].
pub const SYSCTL_DIR: &str = "/proc/sys";

/// The lowest TCB that genesis seals under and that an unseal accepts, per product.
pub use triton_attest::tcb::FLOORS as MIN_SEAL_TCB;

/// The seal floor for `product`, the product whose pinned ASK signs this chip's VCEK, on `cpu`.
pub fn min_seal_tcb(product: Product, cpu: Option<Cpu>) -> Tcb {
    triton_attest::tcb::floor(product).on_cpu(product, cpu)
}

/// The lowest value of each seal floor component over all products and CPUs, without `fmc`.
pub fn lowest_seal_tcb() -> Tcb {
    let low = |f: fn(&Tcb) -> u8| MIN_SEAL_TCB.iter().map(|(_, t)| f(t)).min().unwrap_or(0);
    Tcb {
        bootloader: low(|t| t.bootloader),
        tee: low(|t| t.tee),
        snp: low(|t| t.snp),
        microcode: low(|t| t.microcode).min(ZEN4C_MICROCODE),
        fmc: None,
    }
}

/// The RA-TLS leaf name templates from `TRITON_KBS_SERVER_NAME_TEMPLATES`, separated by commas
/// or whitespace. Each holds `{series}`. The default is the public host name of a series.
pub const SERVER_NAME_TEMPLATES: &str = match option_env!("TRITON_KBS_SERVER_NAME_TEMPLATES") {
    Some(templates) => templates,
    None => triton_attest::series::HOST_TEMPLATE,
};

/// The leaf names of the series `label`. A bad template is a build configuration error.
pub fn server_names(label: &str) -> Result<ServerNames> {
    ServerNames::for_series(SERVER_NAME_TEMPLATES, label)
}

/// The leaf names of a VM in receive mode. They are the names of no series.
pub fn receive_names() -> Result<ServerNames> {
    ServerNames::for_receive(SERVER_NAME_TEMPLATES)
}

/// The guest network interface and its static IPv4 configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestNet {
    pub interface: &'static str,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Ipv4Addr,
}

/// QEMU user-mode networking defaults: the guest is 10.0.2.15/24 and the host side is 10.0.2.2.
/// `launch.json` holds the same values for the launcher.
pub const GUEST_NET: GuestNet = GuestNet {
    interface: "eth0",
    address: Ipv4Addr::new(10, 0, 2, 15),
    prefix: 24,
    gateway: Ipv4Addr::new(10, 0, 2, 2),
};

impl GuestNet {
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(
            u32::MAX
                .checked_shl(32 - u32::from(self.prefix))
                .unwrap_or(0),
        )
    }

    /// Checks that the address and the gateway are distinct hosts in one subnet.
    pub fn validate(&self) -> Result<()> {
        let bad = |why: &str| Err(Error::Config(format!("guest network {self:?}: {why}")));
        let name = self.interface.as_bytes();
        if name.is_empty() || name.len() >= 16 || !name.iter().all(|b| b.is_ascii_alphanumeric()) {
            return bad("bad interface name");
        }
        if !(8..=30).contains(&self.prefix) {
            return bad("prefix must be 8 to 30");
        }
        let mask = u32::from(self.netmask());
        let (a, g) = (u32::from(self.address), u32::from(self.gateway));
        if a & mask != g & mask {
            return bad("the gateway is not in the subnet");
        }
        for host in [a, g] {
            if host & !mask == 0 || host & !mask == !mask {
                return bad("an address is the network or broadcast address");
            }
        }
        if a == g {
            return bad("the address is the gateway");
        }
        Ok(())
    }
}

/// Trustee's offline VCEK store on tmpfs. `as.json` names it.
pub const KDS_STORE: &str = "/run/triton-kbs/kds-store";

/// The attestation-token signer key and certificate on tmpfs. `as.json` and `kbs.toml` name them.
pub const TOKEN_DIR: &str = "/run/triton-kbs/token";

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use triton_kbs_front::config::TRUSTEE;

    use super::*;

    #[test]
    fn every_product_has_one_seal_floor_in_its_layout() {
        for product in Product::ALL {
            let rows: Vec<_> = MIN_SEAL_TCB.iter().filter(|(p, _)| *p == product).collect();
            assert_eq!(rows.len(), 1, "{product}");
            assert_eq!(
                min_seal_tcb(product, None).fmc.is_some(),
                product.has_fmc(),
                "{product}"
            );
        }
    }

    #[test]
    fn the_default_names_are_the_host_of_one_series_only() {
        if option_env!("TRITON_KBS_SERVER_NAME_TEMPLATES").is_none() {
            let names = server_names("a").unwrap();
            assert_eq!(names.dns, ["kbs-a.ontriton.io"]);
            assert!(names.ips.is_empty());
            assert_eq!(names.audience().unwrap(), "kbs-a.ontriton.io");
            assert_eq!(
                receive_names().unwrap().dns,
                ["kbs-receive-mode.ontriton.io"]
            );
        }
        assert!(server_names("A").is_err());
        assert!(server_names("").is_err());
    }

    #[test]
    fn every_template_names_the_series() {
        let two = "kbs-{series}.ontriton.io, {series}.kbs.example.org";
        let names = ServerNames::for_series(two, "b2").unwrap();
        assert_eq!(names.dns, ["kbs-b2.ontriton.io", "b2.kbs.example.org"]);
        let receive = ServerNames::for_receive(two).unwrap();
        assert!(receive.dns.iter().all(|r| !names.dns.contains(r)));
        // A fixed name or an address would be in the leaf of every series.
        for shared in ["kbs.ontriton.io", "kbs-{series}.ontriton.io 192.0.2.52", ""] {
            assert!(ServerNames::for_series(shared, "a").is_err(), "{shared}");
            assert!(ServerNames::for_receive(shared).is_err(), "{shared}");
        }
    }

    #[test]
    fn the_guest_network_matches_launch_json() {
        GUEST_NET.validate().unwrap();
        let launch: serde_json::Value =
            serde_json::from_str(include_str!("../../image/launch.json")).unwrap();
        let net = &launch["net"];
        assert_eq!(net["interface"], GUEST_NET.interface);
        assert_eq!(net["address"], GUEST_NET.address.to_string());
        assert_eq!(net["prefix"], GUEST_NET.prefix);
        assert_eq!(net["gateway"], GUEST_NET.gateway.to_string());
        let port: SocketAddr = LISTEN.parse().unwrap();
        assert_eq!(net["port"], port.port());
        let port: SocketAddr = HANDOFF_LISTEN.parse().unwrap();
        assert_eq!(net["handoff_port"], port.port());
        assert_eq!(GUEST_NET.netmask(), Ipv4Addr::new(255, 255, 255, 0));
    }

    #[test]
    fn bad_guest_networks_fail() {
        let ip = Ipv4Addr::new;
        for bad in [
            GuestNet {
                prefix: 31,
                ..GUEST_NET
            },
            GuestNet {
                prefix: 4,
                ..GUEST_NET
            },
            GuestNet {
                gateway: ip(10, 0, 3, 2),
                ..GUEST_NET
            },
            GuestNet {
                gateway: GUEST_NET.address,
                ..GUEST_NET
            },
            GuestNet {
                address: ip(10, 0, 2, 0),
                ..GUEST_NET
            },
            GuestNet {
                address: ip(10, 0, 2, 255),
                ..GUEST_NET
            },
            GuestNet {
                interface: "",
                ..GUEST_NET
            },
            GuestNet {
                interface: "eth0/../x",
                ..GUEST_NET
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let small = GuestNet {
            address: ip(192, 168, 7, 9),
            gateway: ip(192, 168, 7, 1),
            prefix: 28,
            ..GUEST_NET
        };
        small.validate().unwrap();
        assert_eq!(small.netmask(), ip(255, 255, 255, 240));
    }

    #[test]
    fn the_as_config_reads_vceks_only_from_the_offline_store() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../../trustee/as.json")).unwrap();
        let sources = &config["verifier_config"]["snp_verifier"]["vcek_sources"];
        assert_eq!(
            sources,
            &serde_json::json!([{"type": "OfflineStore", "path": KDS_STORE}])
        );
    }

    #[test]
    fn the_as_signs_with_the_token_key_that_the_kbs_trusts() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../../trustee/as.json")).unwrap();
        let dir = std::path::Path::new(TOKEN_DIR);
        let key = dir.join(crate::token::KEY_FILE);
        let cert = dir.join(crate::token::CERT_FILE);
        assert_eq!(
            config["attestation_token_broker"]["signer"],
            serde_json::json!({"key_path": key, "cert_path": cert})
        );
        let toml = include_str!("../../trustee/kbs.toml");
        let want = format!("trusted_certs_paths = [\"{}\"]", cert.display());
        assert!(toml.lines().any(|l| l == want), "{want}");
        assert!(toml.lines().any(|l| l == "insecure_header_jwk = false"));
    }

    #[test]
    fn the_trustee_config_matches_the_init() {
        let toml = include_str!("../../trustee/kbs.toml");
        for want in [
            format!("sockets = [\"{TRUSTEE}\"]"),
            "insecure_http = true".into(),
            "authorization_mode = \"AuthenticatedAuthorization\"".into(),
            format!("  {{ issuer = \"triton-kbs-writer\", audience = \"triton-kbs-admin\", public_key_uri = \"{ADMIN_DIR}/admin.pub\" }},"),
            r#"acls = [{ role = "resource-writer", allowed_endpoints = "^/kbs/v0/resource(/[^/]+/[^/]+/[^/]+|[?]usage=[0-9]+&after=[0-9a-f-]*)?$" }]"#.into(),
            format!("dir_path = \"{STATE_DIR}/trustee\""),
        ] {
            assert!(toml.lines().any(|l| l == want), "{want}");
        }
    }

    /// The ports in the Landlock rules are the ports that the services use.
    #[test]
    fn the_ports_match_the_services() {
        assert_eq!(TRUSTEE.port(), TRUSTEE_PORT);
        assert_eq!(triton_kbs_front::config::WRITER.port(), WRITER_PORT);
        let toml = include_str!("../../trustee/kbs.toml");
        let want = format!("as_addr = \"http://127.0.0.1:{AS_PORT}\"");
        assert!(toml.lines().any(|l| l == want), "{want}");
        let list = include_str!("../../image/initramfs.list");
        for config in [AS_CONFIG, KBS_CONFIG] {
            assert!(list.contains(&format!("file {config} ")), "{config}");
        }
        // A build that sets the services starts each with its config and its port.
        if let Some(spec) = CHILD_COMMAND {
            let listen = format!("--socket 127.0.0.1:{AS_PORT} --config-file {AS_CONFIG};");
            assert!(spec.contains(&listen), "{spec}");
            assert!(
                spec.contains(&format!("--config-file {KBS_CONFIG};")),
                "{spec}"
            );
        }
    }

    /// The writer listens where the proxy forwards and reads the key that the init writes.
    #[cfg(feature = "insecure-test-boot")]
    #[test]
    fn the_writer_matches_the_init() {
        assert_eq!(triton_kbs_writer::LISTEN, triton_kbs_front::config::WRITER);
        assert_eq!(triton_kbs_writer::TRUSTEE, TRUSTEE);
        assert_eq!(
            std::path::Path::new(triton_kbs_writer::ADMIN_KEY),
            crate::admin::private_path(std::path::Path::new(ADMIN_DIR))
        );
    }
}
