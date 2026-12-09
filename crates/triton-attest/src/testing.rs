//! A fake AMD chain and report signer for tests that cannot use real SNP hardware.
//! `tests/data/gen-test-chain.py` writes the chain. Never enable this feature in a release build.

use p384::ecdsa::signature::hazmat::PrehashSigner as _;
use sha2::{Digest as _, Sha384, Sha512};

use crate::report::{REPORT_LEN, SIGNED_LEN};
use crate::roots::{Product, Roots};
use crate::tcb::Tcb;

/// The test VCEK: Milan-B0, TCB [`TCB`], chip ID [`chip_id`].
pub const VCEK_DER: &[u8] = include_bytes!("../tests/data/test-vcek.der");
const ARK_PEM: &[u8] = include_bytes!("../tests/data/test-ark.pem");
const ASK_PEM: &[u8] = include_bytes!("../tests/data/test-ask.pem");
const TEMPLATE_HEX: &str = include_str!("../tests/data/report_milan.hex");

/// The TCB in the test VCEK.
pub const TCB: Tcb = Tcb {
    bootloader: 3,
    tee: 0,
    snp: 8,
    microcode: 0x73,
    fmc: None,
};

/// Roots that hold only the test chain, as [`Product::Milan`].
pub fn roots() -> Roots {
    Roots::unpinned(Product::Milan, ARK_PEM, ASK_PEM).expect("test chain")
}

/// The 64-byte chip ID in the test VCEK's hwID extension.
pub fn chip_id() -> [u8; 64] {
    Sha512::digest(b"triton-attest test chip").into()
}

fn signing_key() -> p384::ecdsa::SigningKey {
    let scalar = Sha384::digest(b"triton-attest test VCEK");
    p384::ecdsa::SigningKey::from_slice(&scalar).expect("scalar below the group order")
}

/// The fields a test sets in a report. Everything else comes from the public Milan sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFields {
    pub policy: u64,
    pub vmpl: u32,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub reported_tcb: Tcb,
    pub committed_tcb: Tcb,
}

impl Default for ReportFields {
    fn default() -> Self {
        Self {
            policy: 0x30000,
            vmpl: 0,
            report_data: [0; 64],
            measurement: [0x11; 48],
            host_data: [0; 32],
            reported_tcb: TCB,
            committed_tcb: TCB,
        }
    }
}

/// A raw report with `fields`, signed by the test VCEK over bytes 0x0..0x2a0.
pub fn signed_report(fields: &ReportFields) -> Vec<u8> {
    let mut raw = hex::decode(TEMPLATE_HEX.trim()).expect("template hex");
    assert_eq!(raw.len(), REPORT_LEN);
    raw[0x08..0x10].copy_from_slice(&fields.policy.to_le_bytes());
    raw[0x30..0x34].copy_from_slice(&fields.vmpl.to_le_bytes());
    raw[0x38..0x40].copy_from_slice(&fields.committed_tcb.to_raw());
    raw[0x50..0x90].copy_from_slice(&fields.report_data);
    raw[0x90..0xc0].copy_from_slice(&fields.measurement);
    raw[0xc0..0xe0].copy_from_slice(&fields.host_data);
    raw[0x180..0x188].copy_from_slice(&fields.reported_tcb.to_raw());
    raw[0x1a0..0x1e0].copy_from_slice(&chip_id());
    raw[0x1e0..0x1e8].copy_from_slice(&fields.committed_tcb.to_raw());
    resign(&mut raw);
    raw
}

/// Signs bytes 0x0..0x2a0 of `raw` in place with the test VCEK.
pub fn resign(raw: &mut [u8]) {
    let digest = Sha384::digest(&raw[..SIGNED_LEN]);
    let sig: p384::ecdsa::Signature = signing_key().sign_prehash(&digest).expect("sign");
    let (r, s) = sig.split_bytes();
    // R and S are 72-byte little-endian fields at 0x2a0 and 0x2e8.
    raw[SIGNED_LEN..SIGNED_LEN + 144].fill(0);
    for (i, b) in r.iter().rev().enumerate() {
        raw[SIGNED_LEN + i] = *b;
    }
    for (i, b) in s.iter().rev().enumerate() {
        raw[SIGNED_LEN + 72 + i] = *b;
    }
}

/// A DER node: a one-byte tag and either raw contents or child nodes.
enum Node {
    Primitive(u8, Vec<u8>),
    Constructed(u8, Vec<Node>),
}

fn parse_nodes(mut der: &[u8]) -> Vec<Node> {
    let mut nodes = Vec::new();
    while !der.is_empty() {
        let tag = der[0];
        let (len, at) = match der[1] {
            n if n < 0x80 => (n as usize, 2),
            n => {
                let k = (n & 0x7f) as usize;
                let len = der[2..2 + k].iter().fold(0, |a, &b| (a << 8) | b as usize);
                (len, 2 + k)
            }
        };
        let body = &der[at..at + len];
        nodes.push(if tag & 0x20 != 0 {
            Node::Constructed(tag, parse_nodes(body))
        } else {
            Node::Primitive(tag, body.to_vec())
        });
        der = &der[at + len..];
    }
    nodes
}

fn encode_nodes(nodes: &[Node], out: &mut Vec<u8>) {
    for node in nodes {
        let (tag, body) = match node {
            Node::Primitive(tag, body) => (*tag, body.clone()),
            Node::Constructed(tag, children) => {
                let mut body = Vec::new();
                encode_nodes(children, &mut body);
                (*tag, body)
            }
        };
        out.push(tag);
        let len = body.len();
        match len {
            0..0x80 => out.push(len as u8),
            0x80..0x100 => out.extend_from_slice(&[0x81, len as u8]),
            _ => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(&body);
    }
}

fn insert_critical_false(nodes: &mut [Node], oid: &[u8]) -> bool {
    for node in nodes {
        if let Node::Constructed(tag, children) = node {
            let is_ext = *tag == 0x30
                && children.len() == 2
                && matches!(&children[0], Node::Primitive(0x06, o) if o == oid)
                && matches!(&children[1], Node::Primitive(0x04, _));
            if is_ext {
                children.insert(1, Node::Primitive(0x01, vec![0x00]));
                return true;
            }
            if insert_critical_false(children, oid) {
                return true;
            }
        }
    }
    false
}

/// `cert_der` with `critical BOOLEAN DEFAULT FALSE` written out in the extension `oid` (DER
/// contents). The decoder accepts it, but DER forbids it, so a re-encoding drops it.
pub fn with_explicit_default(cert_der: &[u8], oid: &[u8]) -> Vec<u8> {
    let mut nodes = parse_nodes(cert_der);
    assert!(insert_critical_false(&mut nodes, oid), "no such extension");
    let mut out = Vec::new();
    encode_nodes(&nodes, &mut out);
    out
}
