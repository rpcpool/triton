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
