//! The CPUs that the launcher and QEMU run on.

use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::mem::{size_of, zeroed};

use crate::{Result, err};

#[cfg(target_os = "linux")]
const MAX_CPUS: usize = 8 * size_of::<libc::cpu_set_t>();
#[cfg(not(target_os = "linux"))]
const MAX_CPUS: usize = 1024;

/// Parses a CPU list such as `4-7,12`.
pub fn parse(list: &str) -> Result<BTreeSet<usize>> {
    let number = |s: &str| {
        s.parse::<usize>()
            .ok()
            .filter(|&n| n < MAX_CPUS && s.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut cpus = BTreeSet::new();
    for part in list.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        match (number(first), number(last)) {
            (Some(first), Some(last)) if first <= last => cpus.extend(first..=last),
            _ => {
                return Err(err!(
                    "{list:?}: {part:?} is not a CPU or a range such as 4-7"
                ));
            }
        }
    }
    Ok(cpus)
}

/// Restricts the calling thread to `cpus`. Threads and processes that it starts later inherit this.
#[cfg(target_os = "linux")]
pub fn pin(cpus: &BTreeSet<usize>) -> Result<()> {
    // SAFETY: an all-zero cpu_set_t is the empty set.
    let (mut want, mut got): (libc::cpu_set_t, libc::cpu_set_t) = unsafe { zeroed() };
    for &cpu in cpus {
        // SAFETY: CPU_SET checks the index against the size of the set.
        unsafe { libc::CPU_SET(cpu, &mut want) };
    }
    // SAFETY: both calls get a valid cpu_set_t and its size; 0 is the calling thread.
    let set = unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &want) };
    let set_error = std::io::Error::last_os_error();
    // SAFETY: as above.
    if unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &mut got) } != 0 {
        return Err(err!("--cpus: {}", std::io::Error::last_os_error()));
    }
    // EINVAL: no CPU of the list is available. The kernel drops the unavailable CPUs of a mixed list.
    if set != 0 && set_error.raw_os_error() != Some(libc::EINVAL) {
        return Err(err!("--cpus: {set_error}"));
    }
    let missing: Vec<String> = cpus
        .iter()
        // SAFETY: CPU_ISSET checks the index against the size of the set.
        .filter(|&&cpu| set != 0 || !unsafe { libc::CPU_ISSET(cpu, &got) })
        .map(usize::to_string)
        .collect();
    if !missing.is_empty() {
        return Err(err!(
            "--cpus: this host has no CPU {} for the launcher",
            missing.join(", ")
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn pin(_cpus: &BTreeSet<usize>) -> Result<()> {
    Err(err!("--cpus is only supported on Linux"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_holds_cpus_and_ranges() {
        assert_eq!(parse("3").unwrap(), BTreeSet::from([3]));
        assert_eq!(parse("4-6,12").unwrap(), BTreeSet::from([4, 5, 6, 12]));
        assert_eq!(parse("200,1023").unwrap(), BTreeSet::from([200, 1023]));
        for bad in [
            "", ",", "1,", "a", "-1", "+1", "1-", "6-4", "1-2-3", " 1", "1024", "0-1024",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
