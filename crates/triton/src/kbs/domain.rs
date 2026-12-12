//! A KBS domain: one name that holds a trust document, the key that signs it and the hosts of
//! its series. This build knows [`OFFICIAL`]. No flag or file names another one.

use anyhow::ensure;

use super::trust;

/// The path of the trust document under the name of a domain.
pub const TRUST_PATH: &str = "/.well-known/triton-kbs/v1.json";

pub struct Domain {
    /// The DNS name of the domain. The trust document is at [`TRUST_PATH`] under it.
    pub name: &'static str,
    /// The key ID and the public key that signs the trust document. None: no signed part.
    pub approval_key: Option<(&'static str, &'static str)>,
    /// The host of each series, with `{series}` for the label.
    pub host_template: &'static str,
}

/// The official domain. Its key is the approval key of this build's handoff authority.
pub const OFFICIAL: Domain = Domain {
    name: "kbs.ontriton.io",
    approval_key: triton_attest::authority::APPROVAL_KEY,
    host_template: triton_attest::series::HOST_TEMPLATE,
};

impl Domain {
    /// The URL of the trust document: https, the name and the fixed path.
    pub fn trust_url(&self) -> anyhow::Result<String> {
        let label = |l: &str| {
            !l.is_empty()
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        ensure!(
            self.name.len() <= 253
                && self.name.split('.').count() >= 2
                && self.name.split('.').all(label),
            "the KBS domain {:?} is not a DNS name",
            self.name
        );
        Ok(format!("https://{}{TRUST_PATH}", self.name))
    }

    /// The key that signs the trust document of the domain.
    pub fn key(&self) -> anyhow::Result<Option<trust::Key>> {
        trust::Key::of(self.approval_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_trust_url_is_the_name_and_the_fixed_path() {
        assert_eq!(
            OFFICIAL.trust_url().unwrap(),
            "https://kbs.ontriton.io/.well-known/triton-kbs/v1.json"
        );
        let url = reqwest::Url::parse(&OFFICIAL.trust_url().unwrap()).unwrap();
        assert_eq!(
            (url.scheme(), url.host_str()),
            ("https", Some("kbs.ontriton.io"))
        );
        assert_eq!(
            (url.path(), url.query(), url.port()),
            (TRUST_PATH, None, None)
        );
        // The name of the domain is no host of one of its series.
        let template = OFFICIAL.host_template;
        assert!(triton_attest::series::check_host(template, "a", OFFICIAL.name).is_err());
        // A name can not carry a path, a port, a user or another scheme into the URL.
        for name in [
            "kbs.example/x",
            "kbs.example:8443",
            "user@kbs.example",
            "kbs.example?x",
            "kbs.example#x",
            "http://kbs.example",
            "KBS.example",
            "kbs..example",
            "-kbs.example",
            "localhost",
            "",
        ] {
            let domain = Domain { name, ..OFFICIAL };
            assert!(domain.trust_url().is_err(), "{name}");
        }
        let other = Domain {
            name: "west.kbs.example",
            ..OFFICIAL
        };
        assert_eq!(
            other.trust_url().unwrap(),
            "https://west.kbs.example/.well-known/triton-kbs/v1.json"
        );
    }
}
