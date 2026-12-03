//! Picks the local IP to register and the interface that owns it.

use std::net::{IpAddr, UdpSocket};

use anyhow::Context as _;

/// Returns the local address of the default route. Connecting a UDP socket
/// only resolves a route and sends nothing. Behind NAT this is the private IP.
pub fn detect() -> anyhow::Result<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").context("ipdetect: bind")?;
    socket
        .connect("8.8.8.8:80")
        .context("ipdetect: resolve default route")?;
    Ok(socket.local_addr().context("ipdetect: local address")?.ip())
}

/// Returns the name of the interface that holds `ip`.
#[cfg(target_os = "linux")]
pub fn interface_for(ip: IpAddr) -> anyhow::Result<String> {
    use nix::sys::socket::SockaddrLike as _;
    for ifaddr in nix::ifaddrs::getifaddrs().context("ipdetect: list interfaces")? {
        let Some(addr) = ifaddr.address else { continue };
        let found = match (addr.family(), ip) {
            (Some(nix::sys::socket::AddressFamily::Inet), IpAddr::V4(want)) => {
                addr.as_sockaddr_in().is_some_and(|a| a.ip() == want)
            }
            (Some(nix::sys::socket::AddressFamily::Inet6), IpAddr::V6(want)) => {
                addr.as_sockaddr_in6().is_some_and(|a| a.ip() == want)
            }
            _ => false,
        };
        if found {
            return Ok(ifaddr.interface_name);
        }
    }
    anyhow::bail!("ipdetect: no interface owns {ip}")
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn loopback_belongs_to_lo() {
        assert_eq!(interface_for("127.0.0.1".parse().unwrap()).unwrap(), "lo");
    }

    #[test]
    fn unknown_address_is_an_error() {
        assert!(interface_for("192.0.2.123".parse().unwrap()).is_err());
    }
}
