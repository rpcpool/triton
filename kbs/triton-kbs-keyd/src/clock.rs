//! Keeps CLOCK_REALTIME at the time of the host. The clock source of the VM counts from the TSC
//! and never gets the corrections of the host's NTP. `/dev/ptp0` (`ptp_kvm`) returns the
//! corrected time by a hypercall, and this thread slews the clock to it.

use std::io;
use std::os::fd::AsRawFd as _;
use std::time::Duration;

use triton_kbs_sandbox::console;

const DEVICE: &str = "/dev/ptp0";
const PERIOD: Duration = Duration::from_secs(60);
/// The largest offset that the clock follows, in microseconds.
const MAX_OFFSET: i64 = 10_000_000;

/// What one comparison with the reference did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The kernel slews this many microseconds, at most 500 in each second.
    Slewed(i64),
    /// The reference is too far away. The clock stays as it is.
    Refused(i64),
}

/// Starts the thread. Without a usable device the VM keeps its own clock.
pub fn start() -> io::Result<()> {
    let run = || {
        if let Err(e) = crate::sandbox::enter_thread() {
            crate::fatal::power_off(&crate::Error::Io("seccomp".into(), e));
        }
        let device = std::fs::File::open(DEVICE);
        // One line for each change between the three states.
        let mut last = None;
        loop {
            let step = match &device {
                Ok(device) => follow(|| read(device_clock(device))),
                Err(e) => Err(io::Error::new(e.kind(), format!("{DEVICE}: {e}"))),
            };
            let (state, line) = match step {
                Ok(Step::Slewed(us)) => (0, format!("follows the host, first offset {us} us")),
                Ok(Step::Refused(us)) => (1, format!("the host is {us} us away, keeps its time")),
                Err(e) => (2, format!("no host time, keeps its time: {e}")),
            };
            if last.replace(state) != Some(state) {
                console!("triton-kbs-keyd: clock: {line}");
            }
            std::thread::sleep(PERIOD);
        }
    };
    std::thread::Builder::new()
        .name("clock".into())
        .spawn(run)
        .map(drop)
}

/// Compares CLOCK_REALTIME with `reference` and slews it when the offset is small.
pub(crate) fn follow(reference: impl Fn() -> io::Result<i64>) -> io::Result<Step> {
    let offset = reference()?.saturating_sub(read(libc::CLOCK_REALTIME)?);
    if offset.saturating_abs() > MAX_OFFSET {
        return Ok(Step::Refused(offset));
    }
    // SAFETY: `timex` holds integers only, so all zeros is a valid value.
    let mut change: libc::timex = unsafe { std::mem::zeroed() };
    change.modes = libc::ADJ_OFFSET_SINGLESHOT;
    change.offset = offset;
    // SAFETY: the kernel reads and writes the live struct and keeps no pointer.
    if unsafe { libc::clock_adjtime(libc::CLOCK_REALTIME, &raw mut change) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Step::Slewed(offset))
}

/// The offset of the host's time from CLOCK_REALTIME in microseconds.
#[cfg(feature = "snp-diag")]
pub fn host_offset() -> io::Result<i64> {
    let device = std::fs::File::open(DEVICE)?;
    Ok(read(device_clock(&device))?.saturating_sub(read(libc::CLOCK_REALTIME)?))
}

/// The clock id of an open clock device, as `FD_TO_CLOCKID` of the kernel headers makes it.
fn device_clock(device: &std::fs::File) -> libc::clockid_t {
    (!device.as_raw_fd() << 3) | 3
}

/// The time of `clock` in microseconds.
pub(crate) fn read(clock: libc::clockid_t) -> io::Result<i64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the kernel writes the live struct and keeps no pointer.
    if unsafe { libc::clock_gettime(clock, &raw mut now) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(now
        .tv_sec
        .saturating_mul(1_000_000)
        .saturating_add(now.tv_nsec / 1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_that_is_far_away_or_fails_changes_nothing() {
        let ahead = |by: i64| move || Ok(read(libc::CLOCK_REALTIME)?.saturating_add(by));
        for by in [3_600_000_000, -3_600_000_000, 11_000_000, -11_000_000] {
            assert!(
                matches!(follow(ahead(by)).unwrap(), Step::Refused(_)),
                "{by}"
            );
        }
        assert!(follow(|| Err(io::Error::other("gone"))).is_err());
    }
}
