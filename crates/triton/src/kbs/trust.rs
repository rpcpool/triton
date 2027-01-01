//! The trust document as the CLI reads it: an unsigned series hint, and the signed part of
//! [`triton_attest::trust`]. Each run reads and verifies it again. This client keeps no copy.

use std::time::{Duration, UNIX_EPOCH};

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use triton_attest::trust::{ApprovalKey, Signed};

/// The longest time from now to `not_after` that the tool writes: 30 days.
pub const MAX_VALIDITY: u64 = 30 * 86_400;
/// The clock difference that a reader allows on top of `MAX_VALIDITY`: one day.
pub const CLOCK_SLACK: u64 = 86_400;

/// The document as the server gives it. Other fields are ignored.
#[derive(Serialize, Deserialize)]
pub struct Document {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series: Option<String>,
    pub signed: String,
    pub signature: String,
}

/// A verified document.
#[derive(Clone)]
pub struct Trusted {
    pub signed: Signed,
    /// The exact signed bytes and their signature, for a VM that verifies them again.
    pub json: Vec<u8>,
    pub signature: Vec<u8>,
    /// The unsigned series hint.
    pub hint: Option<String>,
}

/// The date of a time, or the number for a time that has no date.
pub fn date(unix: u64) -> String {
    // The last second of the year 9999.
    if unix > 253_402_300_799 {
        return format!("unix time {unix}");
    }
    humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_secs(unix)).to_string()
}

/// The verified, unexpired document of `fetched`: the body at `url`, or why the read failed.
pub fn read(
    fetched: anyhow::Result<Vec<u8>>,
    key: &ApprovalKey,
    url: &str,
    now: u64,
) -> anyhow::Result<Trusted> {
    let cannot = |cause: String| {
        anyhow::anyhow!(
            "cannot read the trust document {url}: {cause}. This triton build checks every KBS \
             against it. Restore the connection to {url} and run the command again"
        )
    };
    let body = fetched.map_err(|e| cannot(format!("{e:#}")))?;
    let document: Document = serde_json::from_slice(&body)
        .map_err(|e| cannot(format!("the document has another form: {e}")))?;
    let decode = |name: &str, text: &str| {
        URL_SAFE_NO_PAD
            .decode(text)
            .with_context(|| format!("the {name} field of {url} is not unpadded base64url"))
    };
    let json = decode("signed", &document.signed)?;
    let signature = decode("signature", &document.signature)?;
    let signed = Signed::verify(&json, &signature, &key.key)
        .with_context(|| format!("check {url} with the approval key {}", key.id))?;
    let end = signed.not_after;
    if now > end {
        return Err(cannot(format!("the document expired on {}", date(end))));
    }
    if end - now > MAX_VALIDITY + CLOCK_SLACK {
        return Err(cannot(format!(
            "the document is valid until {}, more than {} days after the clock of this \
             computer, {}. Check the clock",
            date(end),
            (MAX_VALIDITY + CLOCK_SLACK) / 86_400,
            date(now)
        )));
    }
    let hint = if let Some(default) = &signed.default_series {
        Some(default.clone())
    } else if signed.series.len() == 1 {
        super::series::hint_of(&body)
            .ok()
            .filter(|h| signed.series.contains_key(h))
    } else {
        None
    };
    Ok(Trusted {
        signed,
        json,
        signature,
        hint,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use p384::ecdsa::signature::Signer as _;
    use p384::ecdsa::{Signature, SigningKey};
    use triton_attest::GuestPolicy;
    use triton_attest::trust::{Release, message};

    use super::*;

    pub const NOW: u64 = 1_800_000_000;
    pub const URL: &str = "https://kbs.ontriton.io/.well-known/triton-kbs/v1.json";
    const DAY: u64 = 86400;

    /// A test-only signing key.
    pub fn signer() -> SigningKey {
        triton_attest::testing::approval_key()
    }

    pub fn key() -> ApprovalKey {
        ApprovalKey {
            id: "test-only:v1".into(),
            key: *signer().verifying_key(),
        }
    }

    /// Signed data that approves `releases`, each with the MEASUREMENT of one byte, and pins
    /// `genesis` for the series `label`. It ends one day after `NOW`.
    pub fn signed(releases: &[(&str, u8)], label: &str, genesis: &str) -> Signed {
        let releases = releases.iter().map(|(tag, byte)| {
            let release = Release {
                measurement: [*byte; 48],
                policy: GuestPolicy(0x30000),
            };
            ((*tag).to_owned(), release)
        });
        Signed::new(
            NOW + DAY,
            releases.collect(),
            BTreeMap::from([(label.to_owned(), genesis.to_owned())]),
        )
    }

    /// The document body of `signed`, signed by the test key.
    pub fn body(signed: &Signed) -> Vec<u8> {
        let json = signed.canonical_json().unwrap();
        let signature: Signature = signer().sign(&message(&json));
        serde_json::to_vec(&Document {
            series: Some("a".into()),
            signed: URL_SAFE_NO_PAD.encode(json),
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
        .unwrap()
    }

    fn one() -> Signed {
        signed(&[("kbs-v0.1.0", 0x11)], "a", &"01".repeat(64))
    }

    fn read_at(body: Vec<u8>, now: u64) -> anyhow::Result<Trusted> {
        read(Ok(body), &key(), URL, now)
    }

    #[test]
    fn a_verified_document_gives_its_data_and_its_hint() {
        let got = read_at(body(&one()), NOW).unwrap();
        assert_eq!(got.signed, one());
        assert_eq!(got.json, one().canonical_json().unwrap());
        assert_eq!(got.hint.as_deref(), Some("a"));
        let mut doc: Document = serde_json::from_slice(&body(&one())).unwrap();
        doc.series = Some("NOT A LABEL".into());
        let got = read_at(serde_json::to_vec(&doc).unwrap(), NOW).unwrap();
        assert_eq!(got.hint, None);
    }

    #[test]
    fn a_document_that_does_not_verify_or_parse_is_refused() {
        let mut other: Document = serde_json::from_slice(&body(&one())).unwrap();
        other.signature = URL_SAFE_NO_PAD.encode([1; 96]);
        let mut malformed: Document = serde_json::from_slice(&body(&one())).unwrap();
        malformed.signature = "@@".into();
        for (want, body) in [
            (
                "approval key test-only:v1",
                serde_json::to_vec(&other).unwrap(),
            ),
            (
                "not unpadded base64url",
                serde_json::to_vec(&malformed).unwrap(),
            ),
            ("another form", br#"{"series":"a"}"#.to_vec()),
            ("another form", b"<html>".to_vec()),
        ] {
            let err = format!("{:#}", read_at(body, NOW).err().unwrap());
            assert!(err.contains(want), "{want}: {err}");
        }
        let lost = read(Err(anyhow::anyhow!("refused")), &key(), URL, NOW);
        let err = lost.err().unwrap().to_string();
        assert!(err.contains("Restore the connection to"), "{err}");
    }

    #[test]
    fn a_document_ends_within_the_window_of_the_clock() {
        let mut signed = one();
        read_at(body(&signed), NOW + DAY).unwrap();
        let err = read_at(body(&signed), NOW + DAY + 1).err().unwrap();
        assert!(err.to_string().contains("expired on 2027-01-16T08:00:00Z"));
        signed.not_after = NOW + MAX_VALIDITY + CLOCK_SLACK;
        read_at(body(&signed), NOW).unwrap();
        let err = read_at(body(&signed), NOW - 1).err().unwrap();
        assert!(err.to_string().contains("more than 31 days"), "{err}");
        assert_eq!(date(253_402_300_799), "9999-12-31T23:59:59Z");
        assert_eq!(date(u64::MAX), format!("unix time {}", u64::MAX));
    }

    #[test]
    fn signed_default_series_wins_and_multi_series_ignores_unsigned_hint() {
        let mut multi = one();
        multi.series.insert("b".into(), "02".repeat(64));

        // Without default_series, a multi-series document ignores the unsigned CDN hint.
        let got = read_at(body(&multi), NOW).unwrap();
        assert_eq!(got.hint, None);

        // With signed default_series = "b", it overrides an unsigned CDN hint of "a".
        let with_default = multi.with_default_series("b".into());
        let got = read_at(body(&with_default), NOW).unwrap();
        assert_eq!(got.hint.as_deref(), Some("b"));

        // Single-series without default_series rejects a mismatched unsigned hint.
        let mut doc: Document = serde_json::from_slice(&body(&one())).unwrap();
        doc.series = Some("b".into());
        let got = read_at(serde_json::to_vec(&doc).unwrap(), NOW).unwrap();
        assert_eq!(got.hint, None);
    }
}
