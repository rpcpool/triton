//! Build-time configuration. It is compiled into the measured image; nothing here is read
//! from the host at run time.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use triton_attest::{Product, Tcb};

use crate::ratls::ServerNames;
use crate::{Error, Result};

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

/// The lowest TCB that genesis seals under and that an unseal accepts, per product. Each row is
/// the TCB of the firmware that fixes AMD's SEV-SNP security bulletins. kbs/README.md cites them.
#[rustfmt::skip]
pub const MIN_SEAL_TCB: [(Product, Tcb); 3] = [
    //                                fmc        bootloader  tee      snp       microcode
    (Product::Milan, Tcb { fmc: None,    bootloader: 4,  tee: 0, snp: 31, microcode: 222 }),
    (Product::Genoa, Tcb { fmc: None,    bootloader: 10, tee: 0, snp: 30, microcode: 88 }),
    (Product::Turin, Tcb { fmc: Some(1), bootloader: 2,  tee: 2, snp: 8,  microcode: 118 }),
];

/// The seal floor for `product`, the product whose pinned ASK signs this chip's VCEK.
pub fn min_seal_tcb(product: Product) -> Tcb {
    MIN_SEAL_TCB
        .iter()
        .find(|(p, _)| *p == product)
        .map(|(_, tcb)| *tcb)
        .expect("MIN_SEAL_TCB has a row for every product")
}

/// The floor that `resource-policy.rego` checks: the lowest value of each component over all
/// products. Trustee's claims name no product, and no shipped policy may read `fmc`.
pub fn resource_policy_min_tcb() -> Tcb {
    let low = |f: fn(&Tcb) -> u8| MIN_SEAL_TCB.iter().map(|(_, t)| f(t)).min().unwrap_or(0);
    Tcb {
        bootloader: low(|t| t.bootloader),
        tee: low(|t| t.tee),
        snp: low(|t| t.snp),
        microcode: low(|t| t.microcode),
        fmc: None,
    }
}

/// The RA-TLS leaf names from `TRITON_KBS_SERVER_NAMES`: DNS names and IP addresses,
/// separated by commas or whitespace. The default is the public host name only.
pub const SERVER_NAMES: &str = match option_env!("TRITON_KBS_SERVER_NAMES") {
    Some(names) => names,
    None => "kbs.ontriton.io",
};

/// [`SERVER_NAMES`], parsed. A bad entry is a build configuration error.
pub fn server_names() -> Result<ServerNames> {
    ServerNames::parse(SERVER_NAMES)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_product_has_one_seal_floor_in_its_layout() {
        for product in Product::ALL {
            let rows: Vec<_> = MIN_SEAL_TCB.iter().filter(|(p, _)| *p == product).collect();
            assert_eq!(rows.len(), 1, "{product}");
            assert_eq!(
                min_seal_tcb(product).fmc.is_some(),
                product.has_fmc(),
                "{product}"
            );
        }
    }

    #[test]
    fn the_resource_policy_minimum_tcb_matches_the_seal_minimum() {
        let rego = include_str!("../../trustee/resource-policy.rego");
        let t = &resource_policy_min_tcb();
        for (_, floor) in &MIN_SEAL_TCB {
            assert!(floor.meets(t));
        }
        let want = format!(
            "min_tcb := {{\"bootloader\": {}, \"tee\": {}, \"snp\": {}, \"microcode\": {}}}",
            t.bootloader, t.tee, t.snp, t.microcode
        );
        assert!(rego.lines().any(|l| l == want), "{want}");
        assert!(rego.lines().any(|l| l == "default allow := false"));
        assert!(!rego.lines().any(|l| l.starts_with("allow")));
    }

    #[test]
    fn the_default_names_are_the_public_host_only() {
        let names = ServerNames::parse("kbs.ontriton.io").unwrap();
        assert_eq!(names.dns, ["kbs.ontriton.io"]);
        assert!(names.ips.is_empty());
        if option_env!("TRITON_KBS_SERVER_NAMES").is_none() {
            let names = server_names().unwrap();
            assert_eq!(names.dns, ["kbs.ontriton.io"]);
            assert!(names.ips.is_empty());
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
