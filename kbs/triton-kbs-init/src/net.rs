//! Brings up `lo` and the guest NIC with the build-time static address, netmask and default
//! route, through SIOCSIF* and SIOCADDRT ioctls. There is no DHCP client.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use crate::config::GuestNet;
use crate::{Error, Result};

/// How long the init waits for the NIC driver to register the interface.
const INTERFACE_WAIT: Duration = Duration::from_secs(10);

/// Configures `lo` and `net`. A missing interface is an error, so the VM powers off.
pub fn configure(net: &GuestNet) -> Result<()> {
    net.validate()?;
    let sock = Socket::new()?;
    sock.up("lo")?;
    wait_for(net.interface, INTERFACE_WAIT)?;
    sock.set_addr(libc::SIOCSIFADDR as _, net.interface, net.address)?;
    sock.set_addr(libc::SIOCSIFNETMASK as _, net.interface, net.netmask())?;
    sock.up(net.interface)?;
    sock.add_default_route(net.gateway)
}

fn wait_for(interface: &str, limit: Duration) -> Result<()> {
    let path = format!("/sys/class/net/{interface}");
    let started = Instant::now();
    loop {
        match std::fs::exists(&path) {
            Ok(true) => return Ok(()),
            Ok(false) if started.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Ok(false) => return Err(Error::Net(format!("interface {interface} is missing"))),
            Err(e) => return Err(Error::Io(path, e)),
        }
    }
}

/// `struct sockaddr_in` for `ip`, port 0, as the generic `struct sockaddr` that ioctls take.
pub fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: both are 16-byte plain-old-data structs; sockaddr_in is a valid sockaddr.
    unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) }
}

/// `struct rtentry` from linux/route.h. libc lacks it on some targets.
#[repr(C)]
pub struct RtEntry {
    rt_pad1: libc::c_ulong,
    pub rt_dst: libc::sockaddr,
    pub rt_gateway: libc::sockaddr,
    pub rt_genmask: libc::sockaddr,
    pub rt_flags: libc::c_ushort,
    rt_pad2: libc::c_short,
    rt_pad3: libc::c_ulong,
    rt_pad4: *mut libc::c_void,
    pub rt_metric: libc::c_short,
    pub rt_dev: *mut libc::c_char,
    rt_mtu: libc::c_ulong,
    rt_window: libc::c_ulong,
    rt_irtt: libc::c_ushort,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(std::mem::size_of::<RtEntry>() == 120);

/// The default route via `gateway`: destination and mask 0.0.0.0, flags UP and GATEWAY.
pub fn default_route(gateway: Ipv4Addr) -> RtEntry {
    RtEntry {
        rt_pad1: 0,
        rt_dst: sockaddr(Ipv4Addr::UNSPECIFIED),
        rt_gateway: sockaddr(gateway),
        rt_genmask: sockaddr(Ipv4Addr::UNSPECIFIED),
        rt_flags: libc::RTF_UP | libc::RTF_GATEWAY,
        rt_pad2: 0,
        rt_pad3: 0,
        rt_pad4: std::ptr::null_mut(),
        rt_metric: 0,
        rt_dev: std::ptr::null_mut(),
        rt_mtu: 0,
        rt_window: 0,
        rt_irtt: 0,
    }
}

/// An `ifreq` naming `interface`, which [`GuestNet::validate`] limits to 15 ASCII bytes.
fn ifreq(interface: &str) -> libc::ifreq {
    // SAFETY: ifreq is plain old data; all-zero is a valid value.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(interface.bytes().take(15)) {
        *dst = src as libc::c_char;
    }
    req
}

struct Socket(OwnedFd);

impl Socket {
    fn new() -> Result<Self> {
        // SAFETY: a plain socket call; the result is checked.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(Error::Io("socket".into(), std::io::Error::last_os_error()));
        }
        // SAFETY: fd is a new socket that only this OwnedFd closes.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn ioctl<T>(&self, what: String, request: libc::Ioctl, arg: &mut T) -> Result<()> {
        // SAFETY: `arg` is the struct the request reads and writes, and it outlives the call.
        if unsafe { libc::ioctl(self.0.as_raw_fd(), request, arg as *mut T) } < 0 {
            return Err(Error::Io(what, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn up(&self, interface: &str) -> Result<()> {
        let mut req = ifreq(interface);
        self.ioctl(
            format!("{interface} flags"),
            libc::SIOCGIFFLAGS as _,
            &mut req,
        )?;
        // SAFETY: SIOCGIFFLAGS filled the flags member of the union.
        unsafe { req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short };
        self.ioctl(format!("{interface} up"), libc::SIOCSIFFLAGS as _, &mut req)
    }

    fn set_addr(&self, request: libc::Ioctl, interface: &str, ip: Ipv4Addr) -> Result<()> {
        let mut req = ifreq(interface);
        req.ifr_ifru.ifru_addr = sockaddr(ip);
        self.ioctl(format!("{interface} address {ip}"), request, &mut req)
    }

    fn add_default_route(&self, gateway: Ipv4Addr) -> Result<()> {
        let mut route = default_route(gateway);
        self.ioctl(
            format!("default route via {gateway}"),
            libc::SIOCADDRT as _,
            &mut route,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(addr: &libc::sockaddr) -> [u8; 16] {
        // SAFETY: sockaddr is 16 bytes of plain old data.
        unsafe { std::mem::transmute_copy(addr) }
    }

    #[test]
    fn sockaddr_holds_af_inet_port_zero_and_the_address() {
        let raw = bytes(&sockaddr(Ipv4Addr::new(10, 0, 2, 15)));
        assert_eq!(u16::from_ne_bytes([raw[0], raw[1]]), libc::AF_INET as u16);
        assert_eq!(raw[2..4], [0, 0]);
        assert_eq!(raw[4..8], [10, 0, 2, 15]);
        assert_eq!(raw[8..], [0; 8]);
    }

    #[test]
    fn the_default_route_is_a_gateway_route_to_everything() {
        let r = default_route(Ipv4Addr::new(10, 0, 2, 2));
        assert_eq!(bytes(&r.rt_dst)[2..], [0; 14]);
        assert_eq!(bytes(&r.rt_genmask)[2..], [0; 14]);
        assert_eq!(bytes(&r.rt_gateway)[4..8], [10, 0, 2, 2]);
        assert_eq!(r.rt_flags, libc::RTF_UP | libc::RTF_GATEWAY);
        assert!(r.rt_dev.is_null());
    }

    #[test]
    fn ifreq_names_the_interface_with_a_nul() {
        let req = ifreq("eth0");
        let name: Vec<u8> = req.ifr_name.iter().map(|&c| c as u8).collect();
        assert_eq!(&name[..5], b"eth0\0");
    }

    #[test]
    fn a_missing_interface_names_it() {
        let err = wait_for("nosuchnic0", Duration::from_millis(200)).unwrap_err();
        assert_eq!(err.to_string(), "network: interface nosuchnic0 is missing");
    }
}
