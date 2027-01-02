//! `triton-kbs-writer`: stores customer resources in Trustee through its loopback admin API.
//! An attested grant or scheduler ticket authorises each write. A protected secret, an approval
//! and a record also need a signature of the customer. The writer never holds TMK and has no call
//! that reads a resource value. Trustee holds all stored values.

pub mod admin;
pub mod api;
mod guest;
mod records;
#[cfg(target_os = "linux")]
pub mod sandbox;
mod signed;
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
/// The grant listener accepts requests from Trustee alone.
pub const GRANTS: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8083));
/// Trustee's plain HTTP listener on loopback.
pub const TRUSTEE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));
/// The per-boot admin private key that the init writes on tmpfs.
pub const ADMIN_KEY: &str = "/run/triton-kbs/admin/writer.key";
