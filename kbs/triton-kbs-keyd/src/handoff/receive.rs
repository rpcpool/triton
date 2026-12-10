//! A reference receiver for tests and the test boot: it makes an offer and accepts a grant as
//! section 1.6 of the handoff design says. The release build has no receiver.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p384::SecretKey;
use p384::pkcs8::EncodePublicKey as _;
use triton_attest::handoff::{Offer, Record, SEAL_INFO};
use triton_attest::{GenesisRecord, Report, Roots, Tcb, Vcek};

use super::{Granted, PAYLOAD_VERSION, hpke};
use crate::keys::{DerivedKeys, genesis_id};
use crate::ratls::{random_key, spki_b64};
use crate::seal::State;
use crate::{Error, Result};

/// What the receiver is and what it accepts as its sender.
#[derive(Debug, Clone)]
pub struct Expect {
    /// The receiver's own MEASUREMENT and chip, as its report shows them.
    pub measurement: [u8; 48],
    pub chip_id: [u8; 64],
    /// The MEASUREMENTs of the builds that may send: the receiver's own and its predecessors.
    pub senders: Vec<[u8; 48]>,
    pub min_tcb: Tcb,
}

/// A receiver that waits for one grant.
pub struct Receiver {
    key: SecretKey,
    offer: Offer,
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

impl Receiver {
    /// Makes the HPKE key and the offer for the sender's `nonce`.
    pub fn new(
        genesis_id: &str,
        nonce: &[u8; 32],
        release: &str,
        authority: &[u8; 64],
    ) -> Result<Self> {
        let key = random_key()?;
        let offer = Offer {
            genesis_id: genesis_id.to_owned(),
            handoff_authority: hex::encode(authority),
            hpke_pub: spki_b64(&key)?,
            nonce: hex::encode(nonce),
            release: release.to_owned(),
            v: triton_attest::handoff::VERSION,
        };
        offer.validate()?;
        Ok(Self { key, offer })
    }

    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Checks the sender's grant and opens the state. `genesis` is the record that the
    /// receiver's operator pinned.
    pub fn accept(
        &self,
        expect: &Expect,
        granted: &Granted,
        genesis: &GenesisRecord,
        roots: &Roots,
    ) -> Result<State> {
        let record = Record::from_canonical_json(&granted.record)?;
        // The sender's report: a genuine chip, a known build, and this exact record.
        let report = Report::from_bytes(&granted.report)?;
        let vcek = Vcek::from_der(&granted.vcek)?;
        let product = vcek.chain_to(roots)?;
        report.verify_signature(&vcek)?;
        report.check_matches_vcek(&vcek, product)?;
        report.policy().check_confidential()?;
        if report.vmpl() != 0 || report.host_data() != &[0; 32] {
            return bad("the sender's report is not a VMPL 0 report with zero HOST_DATA");
        }
        if report.report_data() != &record.grant_report_data()? {
            return bad("the sender's report does not bind the record");
        }
        if !expect.senders.contains(report.measurement()) {
            return bad("the sender's MEASUREMENT is no predecessor of this build");
        }
        if !report.reported_tcb()?.meets(&expect.min_tcb)
            || !report.committed_tcb()?.meets(&expect.min_tcb)
        {
            return bad("the sender's TCB is below the minimum");
        }
        if record.from.measurement != hex::encode(report.measurement())
            || record.from.chip_id != hex::encode(report.chip_id())
        {
            return bad("the record names another sender than the report");
        }
        // The record names this receiver and its offer.
        if record.to.hpke_pub != self.offer.hpke_pub
            || record.to.measurement != hex::encode(expect.measurement)
            || record.to.chip_id != hex::encode(expect.chip_id)
            || record.to.release != self.offer.release
            || record.to.handoff_authority != self.offer.handoff_authority
        {
            return bad("the record names another receiver");
        }
        let genesis_hash = genesis.hash()?;
        if record.genesis != hex::encode(genesis_hash) {
            return bad("the record names another genesis");
        }
        let record_hash = record.hash()?;
        let info = [SEAL_INFO, &record_hash].concat();
        let payload = hpke::open(&self.key, &info, &record_hash, &granted.sealed)?;
        let Some((&PAYLOAD_VERSION, state)) = payload.split_first() else {
            return bad("unknown payload version");
        };
        let state = State::decode(state)?;
        if state.generation != record.generation
            || state.grants != record.grants
            || state.chain_head != record_hash
            || state.ca_epoch != record.ca_epoch
        {
            return bad("the payload and the record differ");
        }
        // The keys of the received TMK are the keys of the pinned genesis.
        let keys = DerivedKeys::derive(&state.tmk, 0);
        if genesis_id(&state.tmk) != genesis.doc.genesis_id
            || genesis.doc.genesis_id != self.offer.genesis_id
            || spki_b64(&keys.ca)? != genesis.doc.ca_pub
        {
            return bad("the received key is not the key of the pinned genesis");
        }
        Ok(state)
    }

    /// The DER SubjectPublicKeyInfo of the HPKE key, as the offer carries it.
    pub fn public_der(&self) -> Result<Vec<u8>> {
        let der = self
            .key
            .public_key()
            .to_public_key_der()
            .map_err(|e| Error::Handoff(e.to_string()))?;
        debug_assert_eq!(URL_SAFE_NO_PAD.encode(der.as_bytes()), self.offer.hpke_pub);
        Ok(der.as_bytes().to_vec())
    }
}
