//! The XDP health check, loaded with aya. The program attaches through a BPF
//! link, so the kernel detaches it whenever this process exits, even on a crash.

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use aya::Ebpf;
use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::links::FdLink;
use aya::programs::{Xdp, XdpMode};
use chrono::{DateTime, Utc};
use tokio::io::unix::AsyncFd;
use triton_shreds_common::{ShredStats, VerifyNonce, port_config_value};

use crate::monitor::{Monitor, Stats};

/// XDP BPF links need 5.9. The ring buffer (5.8) and bounded loops (5.3) are older.
const MIN_KERNEL: (u32, u32) = (5, 9);

#[cfg(triton_ebpf)]
fn program() -> &'static [u8] {
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/shreds-xdp"))
}

#[cfg(not(triton_ebpf))]
fn program() -> &'static [u8] {
    &[]
}

pub struct XdpMonitor {
    stats: PerCpuArray<MapData, ShredStats>,
    armed: Mutex<Array<MapData, u8>>,
    nonce: Mutex<Array<MapData, VerifyNonce>>,
    events: tokio::sync::Mutex<AsyncFd<RingBuf<MapData>>>,
    mode: &'static str,
    _link: FdLink,
    _ebpf: Ebpf,
}

impl XdpMonitor {
    /// Loads the program, sets the watched `port`, and attaches it to `iface`.
    /// Must run inside a tokio runtime.
    pub fn attach(iface: &str, port: u16) -> anyhow::Result<Self> {
        check_kernel()?;
        if program().is_empty() {
            bail!("this build has no XDP program (built with AYA_BUILD_SKIP)");
        }
        let mut ebpf = Ebpf::load(program()).context("load the XDP program")?;
        let mut port_config: Array<MapData, u16> =
            Array::try_from(take_map(&mut ebpf, "port_config")?)?;
        port_config
            .set(0, port_config_value(port), 0)
            .context("set the watched port")?;

        let prog: &mut Xdp = ebpf
            .program_mut("count_shred_udp")
            .context("program count_shred_udp missing from the object")?
            .try_into()?;
        prog.load()
            .context("the kernel verifier rejected the XDP program")?;
        let (link_id, mode) = match prog.attach(iface, XdpMode::Driver) {
            Ok(id) => (id, "native"),
            Err(err) => {
                tracing::warn!(iface, error = %err, "native XDP attach failed, falling back to generic mode");
                (
                    prog.attach(iface, XdpMode::Skb)
                        .with_context(|| format!("attach XDP to {iface}"))?,
                    "generic",
                )
            }
        };
        let link = FdLink::try_from(prog.take_link(link_id)?).map_err(|_| {
            anyhow!("the kernel attached XDP through netlink, which outlives this process; triton needs a BPF link")
        })?;

        let stats = PerCpuArray::try_from(take_map(&mut ebpf, "stats")?)?;
        let armed = Array::try_from(take_map(&mut ebpf, "verify_armed")?)?;
        let nonce = Array::try_from(take_map(&mut ebpf, "verify_nonce_map")?)?;
        let events = RingBuf::try_from(take_map(&mut ebpf, "verify_events")?)?;
        // SAFETY: the ring buffer owns its map descriptor and keeps it open until it is dropped.
        let events =
            unsafe { AsyncFd::register(events) }.context("watch the verify ring buffer")?;
        tracing::info!(iface, port, mode, "XDP health check attached");
        Ok(Self {
            stats,
            armed: Mutex::new(armed),
            nonce: Mutex::new(nonce),
            events: tokio::sync::Mutex::new(events),
            mode,
            _link: link,
            _ebpf: ebpf,
        })
    }
}

fn take_map(ebpf: &mut Ebpf, name: &str) -> anyhow::Result<aya::maps::Map> {
    ebpf.take_map(name)
        .with_context(|| format!("map {name} missing from the object"))
}

fn check_kernel() -> anyhow::Result<()> {
    let uname = nix::sys::utsname::uname().context("read the kernel version")?;
    let release = uname.release().to_string_lossy().into_owned();
    let version =
        parse_kernel(&release).with_context(|| format!("parse kernel release {release:?}"))?;
    if version < MIN_KERNEL {
        bail!(
            "kernel {release} is too old: the XDP health check needs {}.{}+",
            MIN_KERNEL.0,
            MIN_KERNEL.1
        );
    }
    Ok(())
}

fn parse_kernel(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Converts a `bpf_ktime_get_ns` (CLOCK_MONOTONIC) timestamp to wall time.
fn wall_time(ktime_ns: u64) -> Option<DateTime<Utc>> {
    let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).ok()?;
    let mono_now = Duration::new(now.tv_sec() as u64, now.tv_nsec() as u32);
    let age = mono_now
        .checked_sub(Duration::from_nanos(ktime_ns))
        .unwrap_or_default();
    Some(Utc::now() - chrono::Duration::from_std(age).ok()?)
}

impl Monitor for XdpMonitor {
    fn stats(&self) -> anyhow::Result<Stats> {
        let per_cpu = self.stats.get(&0, 0).context("read XDP stats")?;
        let (packets, last_ns) = per_cpu.iter().fold((0u64, 0u64), |(p, l), s| {
            (p + s.packets, l.max(s.last_seen_ns))
        });
        Ok(Stats {
            packets,
            last_seen: if last_ns == 0 {
                None
            } else {
                wall_time(last_ns)
            },
        })
    }

    async fn arm(&self, nonce: &[u8]) -> anyhow::Result<()> {
        let value = VerifyNonce::new(nonce).context("nonce must be 1-16 bytes")?;
        {
            let mut events = self.events.lock().await;
            while events.get_mut().next().is_some() {}
        }
        self.nonce.lock().unwrap().set(0, value, 0)?;
        self.armed.lock().unwrap().set(0, 1u8, 0)?;
        Ok(())
    }

    async fn wait(&self, timeout: Duration) -> anyhow::Result<bool> {
        let mut events = self.events.lock().await;
        let seen = tokio::time::timeout(timeout, async {
            loop {
                let mut guard = events.readable_mut().await?;
                if guard.get_inner_mut().next().is_some() {
                    return Ok::<_, std::io::Error>(());
                }
                guard.clear_ready();
            }
        })
        .await;
        match seen {
            Ok(Ok(())) => Ok(true),
            Ok(Err(err)) => Err(err).context("read the verify ring buffer"),
            Err(_) => Ok(false),
        }
    }

    fn disarm(&self) -> anyhow::Result<()> {
        self.armed.lock().unwrap().set(0, 0u8, 0)?;
        Ok(())
    }

    fn mode(&self) -> &'static str {
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_releases() {
        assert_eq!(parse_kernel("6.8.0-124-generic"), Some((6, 8)));
        assert_eq!(
            parse_kernel("5.15.167.4-microsoft-standard-WSL2"),
            Some((5, 15))
        );
        assert_eq!(parse_kernel("5.4.0"), Some((5, 4)));
        assert!(parse_kernel("5.4.0") < Some(MIN_KERNEL));
        assert_eq!(parse_kernel("garbage"), None);
    }

    #[test]
    fn recent_ktime_maps_to_recent_wall_time() {
        let now = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).unwrap();
        let ns = now.tv_sec() as u64 * 1_000_000_000 + now.tv_nsec() as u64;
        let t = wall_time(ns).unwrap();
        assert!((Utc::now() - t).num_seconds().abs() < 2);
    }
}
