//! `triton-kbs-writer`: stores customer resources in Trustee through its loopback admin API.
//! A scheduler ticket authorises each write for one owner. The writer never holds TMK and has
//! no call that reads a resource value. It keeps the stored names in its own index.

pub mod admin;
pub mod api;
pub mod index;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(any(test, feature = "insecure-test-keys"))]
pub mod testing;
pub mod ticket;
pub mod trustee;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

#[cfg(feature = "insecure-test-keys")]
const _: () = assert!(
    option_env!("TRITON_KBS_RELEASE").is_none(),
    "a release build must not enable insecure-test-keys"
);

/// Printed by a test build at start. A release writer must not contain it.
#[cfg(feature = "insecure-test-keys")]
pub const MARKER: &str = "INSECURE TEST BUILD";

/// The writer's plain HTTP listener on loopback. Only the front's TLS proxy reaches it.
pub const LISTEN: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8081));
/// Trustee's plain HTTP listener on loopback.
pub const TRUSTEE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));
/// The per-boot admin private key that the init writes on tmpfs.
pub const ADMIN_KEY: &str = "/run/triton-kbs/admin/writer.key";
