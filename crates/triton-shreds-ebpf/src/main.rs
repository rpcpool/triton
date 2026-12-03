//! XDP health check for the shred receive path. Organic traffic always gets
//! XDP_PASS and only bumps a counter. The one exception is the armed verify
//! nonce: one exact match is dropped, reported to userspace, and disarmed.
#![no_std]
#![no_main]

use aya_ebpf::bindings::xdp_action::{XDP_DROP, XDP_PASS};
use aya_ebpf::helpers::bpf_ktime_get_ns;
use aya_ebpf::macros::{map, xdp};
use aya_ebpf::maps::{Array, PerCpuArray, RingBuf};
use aya_ebpf::programs::XdpContext;
use triton_shreds_common::{Frame, ShredStats, Verdict, VerifyEvent, VerifyNonce, classify};

#[map(name = "port_config")]
static PORT_CONFIG: Array<u16> = Array::with_max_entries(1, 0);

#[map(name = "stats")]
static STATS: PerCpuArray<ShredStats> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "verify_armed")]
static VERIFY_ARMED: Array<u8> = Array::with_max_entries(1, 0);

#[map(name = "verify_nonce_map")]
static VERIFY_NONCE: Array<VerifyNonce> = Array::with_max_entries(1, 0);

#[map(name = "verify_events")]
static VERIFY_EVENTS: RingBuf = RingBuf::with_byte_size(4096, 0);

struct XdpFrame<'a>(&'a XdpContext);

impl Frame for XdpFrame<'_> {
    #[inline(always)]
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let start = self.0.data();
        if start + offset + N > self.0.data_end() {
            return None;
        }
        // SAFETY: the bounds check above keeps the read inside the packet.
        Some(unsafe { core::ptr::read_unaligned((start + offset) as *const [u8; N]) })
    }
}

#[xdp]
pub fn count_shred_udp(ctx: XdpContext) -> u32 {
    let Some(&port_be) = PORT_CONFIG.get(0) else {
        return XDP_PASS;
    };
    let armed = matches!(VERIFY_ARMED.get(0), Some(&a) if a != 0);
    let nonce = if armed { VERIFY_NONCE.get(0) } else { None };

    match classify(&XdpFrame(&ctx), port_be, nonce) {
        Verdict::Ignore => XDP_PASS,
        Verdict::NonceMatch => {
            if let Some(mut event) = VERIFY_EVENTS.reserve::<VerifyEvent>(0) {
                // SAFETY: bpf_ktime_get_ns has no preconditions.
                event.write(VerifyEvent {
                    ts_ns: unsafe { bpf_ktime_get_ns() },
                });
                event.submit(0);
            }
            let _ = VERIFY_ARMED.set(0, 0u8, 0);
            XDP_DROP
        }
        Verdict::Count => {
            if let Some(stats) = STATS.get_ptr_mut(0) {
                // SAFETY: the pointer is this CPU's slot of a live map value.
                unsafe {
                    (*stats).packets += 1;
                    (*stats).last_seen_ns = bpf_ktime_get_ns();
                }
            }
            XDP_PASS
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
