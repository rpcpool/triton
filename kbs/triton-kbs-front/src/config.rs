//! The loopback services behind the front, and its bounds. They are compiled in.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// Trustee's plain HTTP listener on loopback. Only the proxy in the front reaches it for clients.
pub const TRUSTEE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));

/// `triton-kbs-writer`'s plain HTTP listener on loopback. The proxy forwards `/triton/v1/` to it.
pub const WRITER: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8081));

/// Evidence requests that may wait on the key holder at once. The rest get 503.
pub const MAX_REPORT_JOBS: usize = 256;
