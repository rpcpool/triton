//! Types and packet matching shared by the XDP program and userspace. The
//! crate is `no_std` so the eBPF program can use it, and the host test suite
//! covers the same matching code the kernel runs.
#![no_std]

/// Most bytes a verify nonce can hold.
pub const MAX_NONCE_BYTES: usize = 16;

/// Value of the `stats` per-CPU array. Userspace sums it across CPUs.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShredStats {
    pub packets: u64,
    pub last_seen_ns: u64,
}

/// Value of `verify_nonce_map`. Only the first `len` bytes are compared.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyNonce {
    pub bytes: [u8; MAX_NONCE_BYTES],
    pub len: u8,
}

impl VerifyNonce {
    /// Returns `None` when the nonce is empty or longer than [`MAX_NONCE_BYTES`].
    pub fn new(nonce: &[u8]) -> Option<Self> {
        if nonce.is_empty() || nonce.len() > MAX_NONCE_BYTES {
            return None;
        }
        let mut v = Self::default();
        v.bytes[..nonce.len()].copy_from_slice(nonce);
        v.len = nonce.len() as u8;
        Some(v)
    }
}

/// Record the XDP program submits to `verify_events` on a nonce match.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyEvent {
    pub ts_ns: u64,
}

#[cfg(feature = "user")]
mod pod {
    unsafe impl aya::Pod for super::ShredStats {}
    unsafe impl aya::Pod for super::VerifyNonce {}
    unsafe impl aya::Pod for super::VerifyEvent {}
}

/// Value to store in `port_config` for `port`. The program compares it with
/// the raw network-order UDP field, so it holds the port's big-endian bytes.
pub const fn port_config_value(port: u16) -> u16 {
    port.to_be()
}

/// Bounds-checked reads from a packet. The XDP context and byte slices both
/// implement it, so the kernel and the host tests run the same classifier.
pub trait Frame {
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]>;
}

impl Frame for [u8] {
    #[inline(always)]
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.get(offset..offset.checked_add(N)?)?.try_into().ok()
    }
}

/// What the XDP program does with a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not a UDP packet to the watched port. Pass it untouched.
    Ignore,
    /// A shred packet. Count it and pass it.
    Count,
    /// The armed verify nonce. Report it and drop it.
    NonceMatch,
}

const ETH_HLEN: usize = 14;
const ETH_P_IP: [u8; 2] = [0x08, 0x00];
const IPPROTO_UDP: u8 = 17;
const IP_MIN_HLEN: usize = 20;
const UDP_HLEN: usize = 8;

/// Classifies an Ethernet frame. `port_be` is the `port_config` value, and
/// `nonce` is set only while a verify round is armed.
#[inline(always)]
pub fn classify<F: Frame + ?Sized>(
    frame: &F,
    port_be: u16,
    nonce: Option<&VerifyNonce>,
) -> Verdict {
    let Some(proto) = frame.read::<2>(12) else {
        return Verdict::Ignore;
    };
    if proto != ETH_P_IP {
        return Verdict::Ignore;
    }
    let Some([version_ihl]) = frame.read::<1>(ETH_HLEN) else {
        return Verdict::Ignore;
    };
    if (version_ihl >> 4) != 4 {
        return Verdict::Ignore;
    }
    let ip_hlen = ((version_ihl & 0x0f) as usize) * 4;
    if ip_hlen < IP_MIN_HLEN {
        return Verdict::Ignore;
    }
    let Some([frag_hi, frag_lo]) = frame.read::<2>(ETH_HLEN + 6) else {
        return Verdict::Ignore;
    };
    if (u16::from_be_bytes([frag_hi, frag_lo]) & 0x1fff) != 0 {
        return Verdict::Ignore;
    }
    let Some([ip_proto]) = frame.read::<1>(ETH_HLEN + 9) else {
        return Verdict::Ignore;
    };
    if ip_proto != IPPROTO_UDP {
        return Verdict::Ignore;
    }
    let udp = ETH_HLEN + ip_hlen;
    let Some(udp_hdr) = frame.read::<UDP_HLEN>(udp) else {
        return Verdict::Ignore;
    };
    let dest = u16::from_ne_bytes([udp_hdr[2], udp_hdr[3]]);
    if port_be == 0 || dest != port_be {
        return Verdict::Ignore;
    }
    if let Some(want) = nonce
        && nonce_matches(
            frame,
            udp,
            u16::from_be_bytes([udp_hdr[4], udp_hdr[5]]),
            want,
        )
    {
        return Verdict::NonceMatch;
    }
    Verdict::Count
}

#[inline(always)]
fn nonce_matches<F: Frame + ?Sized>(
    frame: &F,
    udp: usize,
    udp_len: u16,
    want: &VerifyNonce,
) -> bool {
    let len = want.len as usize;
    if len == 0
        || len > MAX_NONCE_BYTES
        || (udp_len as usize) < UDP_HLEN
        || udp_len as usize - UDP_HLEN != len
    {
        return false;
    }
    let payload = udp + UDP_HLEN;
    // A constant bound keeps the loop acceptable to the kernel verifier.
    for (i, want_byte) in want.bytes.iter().enumerate() {
        if i >= len {
            break;
        }
        match frame.read::<1>(payload + i) {
            Some([b]) if b == *want_byte => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const PORT: u16 = 8001;

    fn frame(ethertype: [u8; 2], ihl: u8, proto: u8, dest: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&[0u8; 12]);
        f.extend_from_slice(&ethertype);
        let ip_hlen = ihl as usize * 4;
        let mut ip = std::vec![0u8; ip_hlen.max(1)];
        ip[0] = 0x40 | ihl;
        if ip.len() > 9 {
            ip[9] = proto;
        }
        f.extend_from_slice(&ip);
        let udp_len = (UDP_HLEN + payload.len()) as u16;
        f.extend_from_slice(&12345u16.to_be_bytes());
        f.extend_from_slice(&dest.to_be_bytes());
        f.extend_from_slice(&udp_len.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn udp(payload: &[u8]) -> Vec<u8> {
        frame(ETH_P_IP, 5, IPPROTO_UDP, PORT, payload)
    }

    fn port() -> u16 {
        port_config_value(PORT)
    }

    #[test]
    fn port_config_holds_network_order_bytes() {
        assert_eq!(port_config_value(PORT).to_ne_bytes(), PORT.to_be_bytes());
    }

    #[test]
    fn counts_udp_to_the_watched_port() {
        assert_eq!(
            classify(udp(b"shred").as_slice(), port(), None),
            Verdict::Count
        );
    }

    #[test]
    fn counts_with_ip_options() {
        let f = frame(ETH_P_IP, 7, IPPROTO_UDP, PORT, b"shred");
        assert_eq!(classify(f.as_slice(), port(), None), Verdict::Count);
    }

    #[test]
    fn ignores_other_traffic() {
        let cases: [Vec<u8>; 5] = [
            frame([0x86, 0xdd], 5, IPPROTO_UDP, PORT, b"x"),
            frame(ETH_P_IP, 5, 6, PORT, b"x"),
            frame(ETH_P_IP, 5, IPPROTO_UDP, PORT + 1, b"x"),
            frame(ETH_P_IP, 4, IPPROTO_UDP, PORT, b"x"),
            udp(b"x")[..30].to_vec(),
        ];
        for f in &cases {
            assert_eq!(classify(f.as_slice(), port(), None), Verdict::Ignore);
        }
        assert_eq!(classify(&[0u8; 10][..], port(), None), Verdict::Ignore);
    }

    #[test]
    fn ignores_everything_when_port_is_unset() {
        assert_eq!(classify(udp(b"x").as_slice(), 0, None), Verdict::Ignore);
    }

    #[test]
    fn matches_the_armed_nonce_only() {
        let nonce = VerifyNonce::new(b"0123456789abcdef").unwrap();
        assert_eq!(
            classify(udp(b"0123456789abcdef").as_slice(), port(), Some(&nonce)),
            Verdict::NonceMatch
        );
        assert_eq!(
            classify(udp(b"0123456789abcdeX").as_slice(), port(), Some(&nonce)),
            Verdict::Count
        );
        assert_eq!(
            classify(udp(b"0123456789abcde").as_slice(), port(), Some(&nonce)),
            Verdict::Count
        );
        assert_eq!(
            classify(udp(b"0123456789abcdef").as_slice(), port(), None),
            Verdict::Count
        );
    }

    #[test]
    fn truncated_payload_never_matches() {
        let nonce = VerifyNonce::new(b"abcd").unwrap();
        let mut f = udp(b"abcd");
        f.truncate(f.len() - 1);
        assert_eq!(classify(f.as_slice(), port(), Some(&nonce)), Verdict::Count);
    }

    #[test]
    fn ignores_bad_ip_version_and_non_initial_fragments() {
        // Non-IPv4 version nibble inside an 0x0800 Ethernet frame.
        for bad_ver in [0u8, 5, 6, 15] {
            let mut f = udp(b"shred");
            f[ETH_HLEN] = (bad_ver << 4) | 5;
            assert_eq!(
                classify(f.as_slice(), port(), None),
                Verdict::Ignore,
                "version {bad_ver}"
            );
        }
        // Non-zero fragment offset (with and without MF/DF flags).
        for frag in [0x0001u16, 0x0010, 0x1fff, 0x2001, 0x4001] {
            let mut f = udp(b"shred");
            let [hi, lo] = frag.to_be_bytes();
            f[ETH_HLEN + 6] = hi;
            f[ETH_HLEN + 7] = lo;
            assert_eq!(
                classify(f.as_slice(), port(), None),
                Verdict::Ignore,
                "frag {frag:#06x}"
            );
        }
        // Initial fragment with DF or MF flag set (offset == 0) still counts.
        for frag in [0x4000u16, 0x2000] {
            let mut f = udp(b"shred");
            let [hi, lo] = frag.to_be_bytes();
            f[ETH_HLEN + 6] = hi;
            f[ETH_HLEN + 7] = lo;
            assert_eq!(
                classify(f.as_slice(), port(), None),
                Verdict::Count,
                "frag {frag:#06x}"
            );
        }
    }

    #[test]
    fn nonce_length_bounds() {
        assert!(VerifyNonce::new(b"").is_none());
        assert!(VerifyNonce::new(&[0u8; 17]).is_none());
        assert_eq!(VerifyNonce::new(b"ab").unwrap().len, 2);
    }
}
