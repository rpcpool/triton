//! Cross-checks the triton-attest CMW codec against the veraison `cmw` crate.
//! triton-attest keeps its own parser; these tests show where `cmw` is more permissive.

use std::str::FromStr as _;

use cmw::collection::{self, Label};
use cmw::x509_ext::X509Extension;
use cmw::{CMW, Collection, Mime, Monad};
use triton_attest::RaTlsEvidence;
use triton_attest::ratls::{COLLECTION_TYPE, MEDIA_BINDING, MEDIA_CERT, MEDIA_SNP_REPORT};

fn sample() -> RaTlsEvidence {
    RaTlsEvidence {
        report: vec![1, 2, 3],
        vcek: vec![4, 5],
        ask: Some(vec![7, 8, 9]),
        ark: Some(vec![6]),
        binding: br#"{"v":1}"#.to_vec(),
    }
}

fn record(media: &str, value: &[u8]) -> CMW {
    Monad::new_media_type(Mime::from_str(media).unwrap(), value.to_vec(), None)
        .unwrap()
        .into()
}

fn veraison(e: &RaTlsEvidence) -> CMW {
    let ctyp = collection::Type::new(COLLECTION_TYPE).unwrap();
    let mut c = Collection::new(Some(ctyp), Some(collection::Format::Json)).unwrap();
    let mut add = |label: &str, media: &str, value: &[u8]| {
        c.add_item(Label::from(label), record(media, value))
            .unwrap();
    };
    add("report", MEDIA_SNP_REPORT, &e.report);
    add("vcek", MEDIA_CERT, &e.vcek);
    add("binding", MEDIA_BINDING, &e.binding);
    add("ask", MEDIA_CERT, e.ask.as_deref().unwrap());
    add("ark", MEDIA_CERT, e.ark.as_deref().unwrap());
    c.into()
}

#[test]
fn cmw_encodes_the_same_bytes() {
    let ours = sample().to_cmw_json();
    let theirs = String::from_utf8(veraison(&sample()).marshal_json().unwrap()).unwrap();
    assert_eq!(ours, theirs);
}

#[test]
fn cmw_decodes_our_bytes() {
    let parsed = CMW::unmarshal_json(sample().to_cmw_json().as_bytes()).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed, veraison(&sample()));
    let CMW::Collection(c) = parsed else {
        panic!("not a collection")
    };
    assert_eq!(c.get_type().unwrap().to_string(), COLLECTION_TYPE);
    let CMW::Monad(report) = c.get_item(&Label::from("report")).unwrap() else {
        panic!("report is not a record")
    };
    assert_eq!(report.type_(), MEDIA_SNP_REPORT);
    assert_eq!(report.value(), sample().report);
}

/// Inputs that `cmw` accepts and triton-attest rejects.
#[test]
fn cmw_is_more_permissive_than_triton_attest() {
    let good = sample().to_cmw_json();
    let cases = [
        // A record with a CMW indicator.
        good.replacen(r#""AQID"]"#, r#""AQID",4]"#, 1),
        // A CoAP Content-Format number instead of the media type.
        good.replacen(r#""application/vnd.triton.sev-snp-report""#, "30001", 1),
        // A nested collection under a known label.
        good.replacen(
            r#""ark":["application/pkix-cert","Bg"]"#,
            r#""ark":{"x":["application/pkix-cert","Bg"]}"#,
            1,
        ),
        // A repeated label.
        good.replacen('{', r#"{"vcek":["application/pkix-cert","AQ"],"#, 1),
        // A media type with a parameter.
        good.replacen(
            r#""application/pkix-cert""#,
            r#""application/pkix-cert;x=1""#,
            1,
        ),
    ];
    for json in cases {
        assert_ne!(json, good);
        assert!(CMW::unmarshal_json(json.as_bytes()).is_ok(), "{json}");
        assert!(RaTlsEvidence::from_cmw_json(&json).is_err(), "{json}");
    }
}

/// `cmw` encodes a whole Extension SEQUENCE with an explicit DEFAULT FALSE, which DER forbids,
/// and its decoder ignores trailing data. The RA-TLS leaf carries a bare UTF8String extnValue.
#[test]
fn cmw_x509_extension_is_not_an_extn_value() {
    let ext = X509Extension::marshal_json(&veraison(&sample()), false).unwrap();
    assert_eq!(ext.value[0], 0x30, "SEQUENCE, not UTF8String");
    let explicit_false = [0x01, 0x01, 0x00];
    assert!(ext.value.windows(3).any(|w| w == explicit_false));
    let mut trailing = ext.clone();
    trailing.value.extend_from_slice(&[0x05, 0x00]);
    assert!(X509Extension::decode_cmw(&trailing).is_ok());
}
