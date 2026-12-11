//! The series label and the host name of a series. A series is one master key and everything
//! descended from it. The label is bound in the genesis record, so the genesis hash covers it;
//! it is a name only, and every pin is on the genesis hash.

use crate::{Error, Result};

/// The public host name of a series, with [`PLACEHOLDER`] for the label.
pub const HOST_TEMPLATE: &str = "kbs-{series}.ontriton.io";
/// The part of a host template that the label replaces.
pub const PLACEHOLDER: &str = "{series}";
/// The longest label.
pub const MAX_LABEL_LEN: usize = 8;
/// Fills a template for a VM in receive mode, which holds no series. It is no label.
const RECEIVE_TOKEN: &str = "receive-mode";

/// Checks a label: a lowercase letter, then at most seven lowercase letters or digits.
pub fn check_label(label: &str) -> Result<()> {
    let mut bytes = label.bytes();
    let ok = bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && label.len() <= MAX_LABEL_LEN
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::Series(format!(
            "{label:?} is not a label: a lowercase letter, then at most seven lowercase \
             letters or digits"
        )))
    }
}

/// Checks that a template holds [`PLACEHOLDER`] once.
pub fn check_template(template: &str) -> Result<()> {
    if template.matches(PLACEHOLDER).count() == 1 {
        Ok(())
    } else {
        Err(Error::Series(format!(
            "the host template {template:?} must hold {PLACEHOLDER} once"
        )))
    }
}

/// The host name of the series `label` under `template`.
pub fn host_name(template: &str, label: &str) -> Result<String> {
    check_template(template)?;
    check_label(label)?;
    Ok(template.replace(PLACEHOLDER, label))
}

/// The name under `template` that a VM in receive mode presents. No label gives this name.
pub fn receive_name(template: &str) -> Result<String> {
    check_template(template)?;
    Ok(template.replace(PLACEHOLDER, RECEIVE_TOKEN))
}

/// Requires that `host` is the host name of the series `label` under `template`, without case
/// or a trailing dot.
pub fn check_host(template: &str, label: &str, host: &str) -> Result<()> {
    let want = host_name(template, label)?;
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.eq_ignore_ascii_case(&want) {
        Ok(())
    } else {
        Err(Error::Series(format!(
            "the host {host} is not {want}, the host of series {label}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_follow_the_grammar() {
        for good in ["a", "b", "z9", "a2345678", "prod1"] {
            check_label(good).unwrap();
        }
        for bad in [
            "",
            "A",
            "1a",
            "a-b",
            "a.b",
            "a b",
            "a\n",
            "a23456789",
            "é",
            "a_b",
            "{series}",
            RECEIVE_TOKEN,
        ] {
            assert!(check_label(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_host_name_fills_the_template() {
        assert_eq!(host_name(HOST_TEMPLATE, "a").unwrap(), "kbs-a.ontriton.io");
        assert_eq!(
            host_name("{series}.kbs.example", "b2").unwrap(),
            "b2.kbs.example"
        );
        assert!(host_name(HOST_TEMPLATE, "a.evil").is_err());
        for bad in ["kbs.ontriton.io", "{series}-{series}.example", ""] {
            assert!(host_name(bad, "a").is_err(), "{bad}");
            assert!(receive_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_host_check_takes_one_series_only() {
        check_host(HOST_TEMPLATE, "a", "kbs-a.ontriton.io").unwrap();
        check_host(HOST_TEMPLATE, "a", "KBS-A.ontriton.io.").unwrap();
        for other in [
            "kbs-b.ontriton.io",
            "kbs.ontriton.io",
            "kbs-a.ontriton.io.evil.example",
            "x.kbs-a.ontriton.io",
            "192.0.2.1",
        ] {
            assert!(check_host(HOST_TEMPLATE, "a", other).is_err(), "{other}");
        }
    }

    /// The receive-mode name differs from the host name of every label.
    #[test]
    fn no_label_gives_the_receive_mode_name() {
        let name = receive_name(HOST_TEMPLATE).unwrap();
        assert_eq!(name, "kbs-receive-mode.ontriton.io");
        assert!(check_label(RECEIVE_TOKEN).is_err());
        // The token breaks the grammar twice: its length and its hyphen.
        assert!(RECEIVE_TOKEN.len() > MAX_LABEL_LEN && RECEIVE_TOKEN.contains('-'));
        for label in ["a", "receive", "receivem", "mode", "r"] {
            assert_ne!(host_name(HOST_TEMPLATE, label).unwrap(), name);
            assert_ne!(
                host_name("{series}", label).unwrap(),
                receive_name("{series}").unwrap()
            );
        }
    }
}
