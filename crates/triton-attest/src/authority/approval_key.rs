//! The approval key of this build's handoff authority. `approval-key.json` beside this file is
//! the one place that sets it, and the build reads no other source. A file with an empty key
//! makes a pipeline-only build: its sender refuses every upgrade handoff.

#[cfg(not(feature = "insecure-test-authority"))]
const FILE: &str = include_str!("approval-key.json");
#[cfg(feature = "insecure-test-authority")]
const FILE: &str = include_str!("../../tests/data/test-approval-key.json");

/// The key ID with its version, and the unpadded base64url DER SubjectPublicKeyInfo of the
/// ECDSA P-384 key. An offline approval key signs each successor entry with ES384.
pub const APPROVAL_KEY: Option<(&str, &str)> = match parse(FILE) {
    Ok(key) => key,
    Err(why) => panic!("{}", why),
};

/// The length of the unpadded base64url of a 120-byte P-384 SubjectPublicKeyInfo.
const SPKI_LEN: usize = 160;
/// The first 24 bytes of that DER in base64url: the P-384 header and the byte of an
/// uncompressed point.
const SPKI_HEAD: &[u8] = b"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE";

/// Parses exactly `{"kid":"<id>","spki":"<key>"}` and one optional newline. Two empty values
/// give no key. Any other text is an error, which stops the build.
const fn parse(text: &'static str) -> Result<Option<(&'static str, &'static str)>, &'static str> {
    let bad = Err("approval-key.json is not {\"kid\":\"<id>\",\"spki\":\"<key>\"}");
    let Some(rest) = strip(text.as_bytes(), b"{\"kid\":\"") else {
        return bad;
    };
    let Some((kid, rest)) = value(rest) else {
        return bad;
    };
    let Some(rest) = strip(rest, b",\"spki\":\"") else {
        return bad;
    };
    let Some((spki, rest)) = value(rest) else {
        return bad;
    };
    if !matches!(rest, b"}" | b"}\n") {
        return bad;
    }
    if kid.is_empty() && spki.is_empty() {
        return Ok(None);
    }
    if kid.is_empty() || kid.len() > 64 || !all(kid, b".:") {
        return Err("approval-key.json: kid is 1 to 64 of A-Z a-z 0-9 . : _ -");
    }
    if spki.len() != SPKI_LEN || !all(spki, b"") {
        return Err("approval-key.json: spki is 160 characters of unpadded base64url");
    }
    if strip(spki, SPKI_HEAD).is_none() {
        return Err("approval-key.json: spki is not a P-384 SubjectPublicKeyInfo");
    }
    match (str::from_utf8(kid), str::from_utf8(spki)) {
        (Ok(kid), Ok(spki)) => Ok(Some((kid, spki))),
        _ => bad,
    }
}

/// `text` without `prefix`. `None` when it starts with other bytes.
const fn strip<'a>(text: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if text.len() < prefix.len() {
        return None;
    }
    let (head, rest) = text.split_at(prefix.len());
    let mut i = 0;
    while i < head.len() {
        if head[i] != prefix[i] {
            return None;
        }
        i += 1;
    }
    Some(rest)
}

/// The bytes before the next `"`, and the bytes after it.
const fn value(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut i = 0;
    while i < text.len() {
        if text[i] == b'"' {
            let (value, rest) = text.split_at(i);
            return Some((value, rest.split_at(1).1));
        }
        i += 1;
    }
    None
}

/// Every byte is an ASCII letter, a digit, `_`, `-` or one of `more`.
const fn all(text: &[u8], more: &[u8]) -> bool {
    let mut i = 0;
    while i < text.len() {
        let b = text[i];
        let mut extra = false;
        let mut j = 0;
        while j < more.len() {
            extra = extra || more[j] == b;
            j += 1;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || extra) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPKI: &str = "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAECiBhKSpMdmC-CnhyJTDDFm0OWeg-h-QY-lHy02Z_2pxOXZA-uFMYQHMG8QcFqJEsqXZ2z9RQOQiBk2aVJcGnjSpiXfq_YrrWkJbEVhgr7N0bQ6L-P4re_Q5orcP76aOF";

    fn file(kid: &str, spki: &str) -> &'static str {
        format!(r#"{{"kid":"{kid}","spki":"{spki}"}}"#).leak()
    }

    #[test]
    fn an_empty_key_is_a_pipeline_only_build() {
        assert_eq!(parse(r#"{"kid":"","spki":""}"#), Ok(None));
        assert_eq!(parse("{\"kid\":\"\",\"spki\":\"\"}\n"), Ok(None));
    }

    #[test]
    fn a_key_file_gives_its_key() {
        let want = Ok(Some(("k:v1", SPKI)));
        assert_eq!(parse(file("k:v1", SPKI)), want);
        assert_eq!(parse(format!("{}\n", file("k:v1", SPKI)).leak()), want);
        let long = "a".repeat(64);
        assert!(parse(file(&long, SPKI)).is_ok());
        assert!(parse(file("A.z_0-9:v2", SPKI)).is_ok());
    }

    /// Nothing malformed reads as a pipeline-only build: each of these stops the build.
    #[test]
    fn a_malformed_file_is_an_error() {
        let long = "a".repeat(65);
        let short = &SPKI[1..];
        let padded = format!("{}=", &SPKI[1..]);
        let standard = SPKI.replace('-', "+");
        for bad in [
            "",
            "\n",
            "{}",
            "null",
            r#"{"kid":""}"#,
            r#"{"spki":"","kid":""}"#,
            r#"{"kid":"","spki":""} "#,
            r#"{"kid": "","spki":""}"#,
            r#" {"kid":"","spki":""}"#,
            "{\"kid\":\"\",\"spki\":\"\"}\n\n",
            "{\"kid\":\"\",\"spki\":\"\"}\r\n",
            r#"{"kid":"","spki":"","x":""}"#,
            r#"{"kid":"","spki":""}{"kid":"","spki":""}"#,
            file("k:v1", ""),
            file("", SPKI),
            file(&long, SPKI),
            file("k v1", SPKI),
            file("k\\\"v1", SPKI),
            file("k/v1", SPKI),
            file("k:v1", short),
            file("k:v1", &padded),
            file("k:v1", &standard),
            file("k:v1", &format!("{SPKI}A")),
            // The right length and alphabet, and no P-384 SubjectPublicKeyInfo.
            file("k:v1", &"A".repeat(160)),
            file("k:v1", &SPKI.replacen("MHYw", "MFkw", 1)),
            file("k:v1", &SPKI.replacen("ACIDYgAE", "ACIDYgAC", 1)),
            file("k:v1", &format!("{}{}", &SPKI[32..], &SPKI[..32])),
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// The committed file holds a P-384 key, and it is the key of this build.
    #[test]
    fn the_committed_file_is_the_key_of_this_build() {
        // The header constant is the DER header of a P-384 key with an uncompressed point.
        use base64::Engine as _;
        let head = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(SPKI_HEAD);
        assert_eq!(
            hex::encode(head.unwrap()),
            "3076301006072a8648ce3d020106052b8104002203620004"
        );
        assert_eq!(parse(FILE), Ok(APPROVAL_KEY));
        assert!(parse(include_str!("approval-key.json")).is_ok());
        let Some((kid, spki)) = APPROVAL_KEY else {
            return;
        };
        let descriptor = crate::authority::descriptor_with(Some((kid, spki)));
        let key = descriptor.approval_key().unwrap().unwrap();
        key.key().unwrap();
        assert_eq!(key.key_id, kid);
    }
}
