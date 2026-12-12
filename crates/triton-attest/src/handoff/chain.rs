//! The handoff chain of one instance: every record from genesis to it, each with its proofs.
//! JSON: `{"genesis":"<128 hex>","records":[..],"v":1}`. Byte fields are unpadded base64url.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{Record, ReleaseTag, SuccessorEntry, VERSION, bad, check_succession};
use crate::authority::Descriptor;
use crate::release::Measurements;
use crate::{Error, GenesisDoc, Product, Report, Result, Roots, Tcb, Vcek};

/// The most records in one chain.
pub const MAX_RECORDS: usize = 256;
/// The longest JSON form of one record with its proofs.
pub const MAX_LINK_LEN: usize = 56 * 1024;
/// The longest JSON form of a chain.
pub const MAX_CHAIN_LEN: usize = 16 * 1024 * 1024;

mod b64 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(serde::de::Error::custom)
    }
}

/// The product of a VM's chip and the TCB that its report names.
pub type Platform = (Product, Tcb);

/// One handoff: the record doc, the sender's report over it, the receiver's acceptance report,
/// and for an upgrade the successor entry with its approval signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// The receiver's raw report with `REPORT_DATA` = the accept hash, and its DER VCEK.
    #[serde(with = "b64")]
    pub accept_report: Vec<u8>,
    #[serde(with = "b64")]
    pub accept_vcek: Vec<u8>,
    /// The approval signature over the entry, or empty for a handoff to the sender's build.
    #[serde(with = "b64")]
    pub approval: Vec<u8>,
    /// The canonical successor entry, or empty.
    #[serde(with = "b64")]
    pub entry: Vec<u8>,
    /// The canonical record doc.
    #[serde(with = "b64")]
    pub record: Vec<u8>,
    /// The sender's raw report with `REPORT_DATA` = the grant hash, and its DER VCEK.
    #[serde(with = "b64")]
    pub report: Vec<u8>,
    #[serde(with = "b64")]
    pub vcek: Vec<u8>,
}

impl Link {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).map_err(|e| Error::Handoff(e.to_string()))?;
        if json.len() > MAX_LINK_LEN {
            return bad("the chain record is too long");
        }
        Ok(json)
    }

    pub fn from_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_LINK_LEN {
            return bad("the chain record is too long");
        }
        serde_json::from_slice(json).map_err(|e| Error::Handoff(e.to_string()))
    }

    /// The record doc, after the entry check: the record names the hash of the entry that
    /// this link carries, or no entry and the link carries none.
    pub fn record(&self) -> Result<Record> {
        let record = Record::from_canonical_json(&self.record)?;
        if record.entry.is_empty() {
            if !self.entry.is_empty() || !self.approval.is_empty() {
                return bad("a record without an entry carries one");
            }
        } else {
            let entry = SuccessorEntry::from_canonical_json(&self.entry)?;
            if hex::encode(entry.hash()?) != record.entry {
                return bad("the record names another entry");
            }
        }
        Ok(record)
    }

    /// Checks both reports: each chains to `roots`, is signed by its VCEK, binds this record
    /// and comes from the VM that the record names. Returns the record.
    pub fn verify_reports(&self, roots: &Roots) -> Result<Record> {
        Ok(self.verify_reports_with_platforms(roots)?.0)
    }

    /// [`Link::verify_reports`], with the product and the reported TCB of the sender and of
    /// the receiver.
    pub fn verify_reports_with_platforms(
        &self,
        roots: &Roots,
    ) -> Result<(Record, Platform, Platform)> {
        let record = self.record()?;
        let (from, from_product) = attested(&self.report, &self.vcek, roots)?;
        if from.report_data() != &record.grant_report_data()?
            || record.from.measurement != hex::encode(from.measurement())
            || record.from.chip_id != hex::encode(from.chip_id())
        {
            return bad("the sender's report does not bind the record");
        }
        let (to, to_product) = attested(&self.accept_report, &self.accept_vcek, roots)?;
        if to.report_data() != &record.accept_report_data()?
            || record.to.measurement != hex::encode(to.measurement())
            || record.to.chip_id != hex::encode(to.chip_id())
        {
            return bad("the receiver's report does not bind the record");
        }
        let platforms = (
            (from_product, from.reported_tcb()?),
            (to_product, to.reported_tcb()?),
        );
        Ok((record, platforms.0, platforms.1))
    }
}

/// A report whose VCEK chains to `roots` and signs it, from a confidential VMPL 0 guest.
fn attested(report: &[u8], vcek: &[u8], roots: &Roots) -> Result<(Report, Product)> {
    let report = Report::from_bytes(report)?;
    let vcek = Vcek::from_der(vcek)?;
    let product = vcek.chain_to(roots)?;
    report.verify_signature(&vcek)?;
    report.check_matches_vcek(&vcek, product)?;
    report.policy().check_confidential()?;
    if report.vmpl() != 0 || report.host_data() != &[0; 32] {
        return bad("the report is not a VMPL 0 report with zero HOST_DATA");
    }
    Ok((report, product))
}

/// A release whose signed files the verifier checked: the SHA-256 of its `SHA256SUMS`, which
/// the release workflow signed, and its `measurements.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    pub sums_sha256: [u8; 32],
    pub measurements: Measurements,
}

/// One VM that held the identity, as a report in the chain shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder<'a> {
    pub release: &'a str,
    /// 96 lowercase hex characters.
    pub measurement: &'a str,
    pub product: Product,
    /// The reported TCB at the handoff.
    pub tcb: Tcb,
}

/// What a client knows when it walks a chain.
pub struct Walk<'a> {
    /// The verified genesis doc, and the MEASUREMENT and chip of the genesis report.
    pub genesis: &'a GenesisDoc,
    pub genesis_measurement: [u8; 48],
    pub genesis_chip: [u8; 64],
    pub roots: &'a Roots,
    /// The authority descriptors that the client knows. An upgrade under another one fails.
    pub authorities: &'a [Descriptor],
    /// The signed release files of a tag, if the client has them.
    pub release: &'a dyn Fn(&str) -> Option<SignedRelease>,
    /// The client's policy for the sender and the receiver of each record: revocations and
    /// the TCB minimum.
    pub holder: &'a dyn Fn(&Holder<'_>) -> Result<()>,
}

/// One verified step of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub record: Record,
    /// Whether the step moved the identity to another build under a successor entry.
    pub upgrade: bool,
}

/// Where a verified chain leaves the identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    pub generation: u64,
    /// The chain head: the hash of the last record, or the genesis hash.
    pub head: [u8; 64],
    pub release: String,
    pub measurement: String,
    pub chip_id: String,
    /// The handoff authority of the build that holds the identity at the end.
    pub handoff_authority: String,
    pub steps: Vec<Step>,
}

impl Walk<'_> {
    /// Verifies every record from genesis: the links, both reports, the sender of each step,
    /// and the authority rule. A step to the sender's build needs no entry. Any other step
    /// needs an entry that the sender's authority approved for a release that its pipeline signed.
    pub fn verify(&self, chain: &Chain) -> Result<End> {
        let genesis_hash = self.genesis.hash()?;
        if chain.genesis != genesis_hash {
            return bad("the chain starts at another genesis");
        }
        chain.linked()?;
        let mut end = End {
            generation: 0,
            head: genesis_hash,
            release: self.genesis.release.clone(),
            measurement: hex::encode(self.genesis_measurement),
            chip_id: hex::encode(self.genesis_chip),
            handoff_authority: self.genesis.handoff_authority.clone(),
            steps: Vec::new(),
        };
        for (i, link) in chain.records.iter().enumerate() {
            let (record, (from_product, from_tcb), (to_product, to_tcb)) = link
                .verify_reports_with_platforms(self.roots)
                .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
            if record.from.release != end.release
                || record.from.measurement != end.measurement
                || record.from.chip_id != end.chip_id
            {
                return bad(format!(
                    "record {i}: the sender is not the instance of the record before it"
                ));
            }
            let upgrade = !record.entry.is_empty();
            if upgrade {
                self.check_upgrade(
                    i,
                    link,
                    &record,
                    &end.handoff_authority,
                    from_product,
                    (to_product, to_tcb),
                )?;
            } else if record.to.release != record.from.release
                || record.to.measurement != record.from.measurement
                || record.to.handoff_authority != end.handoff_authority
            {
                return bad(format!(
                    "record {i}: a step without an entry goes to another build"
                ));
            }
            let parties = [
                (
                    &record.from.release,
                    &record.from.measurement,
                    from_product,
                    from_tcb,
                ),
                (
                    &record.to.release,
                    &record.to.measurement,
                    to_product,
                    to_tcb,
                ),
            ];
            for (release, measurement, product, tcb) in parties {
                (self.holder)(&Holder {
                    release,
                    measurement,
                    product,
                    tcb,
                })
                .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
            }
            end = End {
                generation: record.generation,
                head: record.hash()?,
                release: record.to.release.clone(),
                measurement: record.to.measurement.clone(),
                chip_id: record.to.chip_id.clone(),
                handoff_authority: record.to.handoff_authority.clone(),
                steps: end.steps,
            };
            end.steps.push(Step { record, upgrade });
        }
        Ok(end)
    }

    fn check_upgrade(
        &self,
        i: usize,
        link: &Link,
        record: &Record,
        authority: &str,
        from_product: Product,
        (to_product, to_tcb): Platform,
    ) -> Result<()> {
        let fail = |m: &str| bad(format!("record {i}: {m}"));
        let entry = SuccessorEntry::from_canonical_json(&link.entry)?;
        if entry.genesis_id != self.genesis.genesis_id {
            return fail("the entry names another identity");
        }
        let mut known = None;
        for d in self.authorities {
            if hex::encode(d.hash()?) == authority {
                known = Some(d);
            }
        }
        let Some(descriptor) = known else {
            return fail("the sender's handoff authority is unknown to this verifier");
        };
        let Some(key) = descriptor.approval_key()? else {
            return fail("the sender's handoff authority has no approval key");
        };
        entry.verify_approval(&key.key()?, &link.approval)?;
        if entry.release.as_str() != record.to.release {
            return fail("the entry names another release than the receiver");
        }
        // The sender's order rule. The lowest release of an identity is never below genesis.
        let own_build = entry
            .product(from_product)
            .is_some_and(|p| hex::encode(p.measurement) == record.from.measurement);
        check_succession(
            &ReleaseTag::parse(&record.from.release)?,
            &entry.release,
            own_build,
            &ReleaseTag::parse(&self.genesis.release)?,
        )
        .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
        let to = entry.product(to_product).ok_or_else(|| {
            Error::Handoff(format!("record {i}: the entry has no receiver product"))
        })?;
        if hex::encode(to.measurement) != record.to.measurement
            || !to.chips.iter().any(|c| hex::encode(c) == record.to.chip_id)
        {
            return fail("the entry does not name the receiver's build and chip");
        }
        if to.min_tcb.is_some_and(|min| !to_tcb.meets(&min)) {
            return fail("the receiver's TCB is below the floor of the entry");
        }
        let from_named = entry.product(from_product).is_some_and(|p| {
            p.chips
                .iter()
                .any(|c| hex::encode(c) == record.from.chip_id)
        });
        if !from_named {
            return fail("the entry does not name the sender's chip");
        }
        let Some(signed) = (self.release)(entry.release.as_str()) else {
            return fail(&format!(
                "the signed files of {} are missing; fetch that release",
                entry.release
            ));
        };
        if signed.sums_sha256 != entry.sums_sha256 {
            return fail("the entry names another SHA256SUMS than the signed release");
        }
        entry.check_measurements(&signed.measurements)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainJson {
    genesis: String,
    records: Vec<Link>,
    v: u32,
}

/// The chain of one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The genesis hash.
    pub genesis: [u8; 64],
    pub records: Vec<Link>,
}

impl Chain {
    pub fn to_json(&self) -> Result<Vec<u8>> {
        if self.records.len() > MAX_RECORDS {
            return bad("the chain has too many records");
        }
        self.check_links()?;
        let json = ChainJson {
            genesis: hex::encode(self.genesis),
            records: self.records.clone(),
            v: VERSION,
        };
        let json = serde_json::to_vec(&json).map_err(|e| Error::Handoff(e.to_string()))?;
        if json.len() > MAX_CHAIN_LEN {
            return bad("the chain is too long");
        }
        Ok(json)
    }

    pub fn from_json(json: &[u8]) -> Result<Self> {
        if json.len() > MAX_CHAIN_LEN {
            return bad("the chain is too long");
        }
        let parsed: ChainJson =
            serde_json::from_slice(json).map_err(|e| Error::Handoff(e.to_string()))?;
        if parsed.v != VERSION {
            return bad("unknown chain version");
        }
        if parsed.records.len() > MAX_RECORDS {
            return bad("the chain has too many records");
        }
        let mut genesis = [0u8; 64];
        if !super::is_lower_hex(&parsed.genesis, 128)
            || hex::decode_to_slice(&parsed.genesis, &mut genesis).is_err()
        {
            return bad("the chain genesis is not 128 lowercase hex characters");
        }
        let chain = Self {
            genesis,
            records: parsed.records,
        };
        chain.check_links()?;
        Ok(chain)
    }

    /// Each record with its proofs fits [`MAX_LINK_LEN`], the size that the key holder serves.
    fn check_links(&self) -> Result<()> {
        for (i, link) in self.records.iter().enumerate() {
            link.to_json()
                .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
        }
        Ok(())
    }

    /// Checks the links: record `i` has generation `i + 1`, names this genesis, names the hash
    /// of the record before it, or the genesis hash, as its parent, and counts more grants.
    pub fn linked(&self) -> Result<Vec<Record>> {
        let genesis = hex::encode(self.genesis);
        let mut head = genesis.clone();
        let mut grants = 0;
        let mut records = Vec::with_capacity(self.records.len());
        for (i, link) in self.records.iter().enumerate() {
            let record = link.record()?;
            if record.generation != i as u64 + 1 {
                return bad(format!("record {i} has generation {}", record.generation));
            }
            if record.genesis != genesis {
                return bad(format!("record {i} names another genesis"));
            }
            if record.parent != head {
                return bad(format!("record {i} does not follow the record before it"));
            }
            if record.grants <= grants {
                return bad(format!(
                    "record {i} names {} grants after {grants}: each grant raises the count",
                    record.grants
                ));
            }
            grants = record.grants;
            head = hex::encode(record.hash()?);
            records.push(record);
        }
        Ok(records)
    }

    /// The chain head after [`Chain::linked`]: the hash of the last record, or the genesis hash.
    pub fn head(&self) -> Result<[u8; 64]> {
        match self.linked()?.last() {
            Some(record) => record.hash(),
            None => Ok(self.genesis),
        }
    }

    /// The first `generation` records, for an instance at that generation.
    pub fn prefix(&self, generation: u64) -> Result<Self> {
        let n = usize::try_from(generation).unwrap_or(usize::MAX);
        if n > self.records.len() {
            return bad("the chain is shorter than the generation");
        }
        Ok(Self {
            genesis: self.genesis,
            records: self.records[..n].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::{RecordFrom, RecordTo};
    use crate::testing;

    fn record(generation: u64, parent: [u8; 64], genesis: [u8; 64]) -> Record {
        let fields = testing::ReportFields::default();
        Record {
            ca_epoch: 0,
            entry: String::new(),
            from: RecordFrom {
                chip_id: hex::encode(testing::chip_id()),
                measurement: hex::encode(fields.measurement),
                release: "kbs-v0.1.0".into(),
            },
            generation,
            genesis: hex::encode(genesis),
            grants: generation,
            parent: hex::encode(parent),
            to: RecordTo {
                chip_id: hex::encode(testing::chip_id()),
                handoff_authority: "ab".repeat(64),
                hpke_pub: "AAAA".into(),
                measurement: hex::encode(fields.measurement),
                release: "kbs-v0.1.0".into(),
            },
            v: VERSION,
        }
    }

    fn link(record: &Record) -> Link {
        let report = |data: [u8; 64]| {
            testing::signed_report(&testing::ReportFields {
                report_data: data,
                ..testing::ReportFields::default()
            })
        };
        Link {
            accept_report: report(record.accept_report_data().unwrap()),
            accept_vcek: testing::VCEK_DER.to_vec(),
            approval: Vec::new(),
            entry: Vec::new(),
            record: record.canonical_json().unwrap(),
            report: report(record.grant_report_data().unwrap()),
            vcek: testing::VCEK_DER.to_vec(),
        }
    }

    fn chain(n: u64) -> Chain {
        let genesis = [7u8; 64];
        let mut head = genesis;
        let mut records = Vec::new();
        for generation in 1..=n {
            let r = record(generation, head, genesis);
            head = r.hash().unwrap();
            records.push(link(&r));
        }
        Chain { genesis, records }
    }

    #[test]
    fn a_chain_round_trips_and_links() {
        let chain = chain(3);
        let json = chain.to_json().unwrap();
        let back = Chain::from_json(&json).unwrap();
        assert_eq!(back, chain);
        assert_eq!(back.linked().unwrap().len(), 3);
        assert_eq!(
            back.head().unwrap(),
            back.linked().unwrap()[2].hash().unwrap()
        );
        assert_eq!(chain.prefix(0).unwrap().head().unwrap(), [7; 64]);
        assert_eq!(chain.prefix(2).unwrap().records.len(), 2);
        assert!(chain.prefix(4).is_err());
        for l in &chain.records {
            l.verify_reports(&testing::roots()).unwrap();
        }
    }

    #[test]
    fn a_broken_link_is_refused() {
        let good = chain(3);
        let mut swapped = good.clone();
        swapped.records.swap(1, 2);
        assert!(swapped.linked().is_err());
        let mut dropped = good.clone();
        dropped.records.remove(0);
        assert!(dropped.linked().is_err());
        let mut other = good.clone();
        other.genesis = [8; 64];
        assert!(other.linked().is_err());
        let mut entry = good.clone();
        entry.records[0].entry = b"{}".to_vec();
        assert!(entry.linked().is_err());
        let mut unknown = String::from_utf8(good.to_json().unwrap()).unwrap();
        unknown.insert_str(1, "\"x\":1,");
        assert!(Chain::from_json(unknown.as_bytes()).is_err());
    }

    #[test]
    fn the_grant_count_rises_along_the_chain() {
        let with = |grants: &[u64]| {
            let genesis = [7u8; 64];
            let mut head = genesis;
            let mut records = Vec::new();
            for (i, grants) in grants.iter().enumerate() {
                let mut r = record(i as u64 + 1, head, genesis);
                r.grants = *grants;
                head = r.hash().unwrap();
                records.push(link(&r));
            }
            Chain { genesis, records }.linked()
        };
        // A failed grant leaves a gap, so the count may rise by more than one.
        assert_eq!(with(&[1, 2, 5]).unwrap().len(), 3);
        for (grants, want) in [
            (&[9, 1][..], "record 1 names 1 grants after 9"),
            (&[1, 1], "record 1 names 1 grants after 1"),
            (&[2, 3, 3], "record 2 names 3 grants after 3"),
        ] {
            let err = with(grants).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
        }
    }

    #[test]
    fn a_report_over_another_record_is_refused() {
        let good = chain(2);
        let roots = testing::roots();
        let mut sender = good.records[1].clone();
        sender.report = good.records[0].report.clone();
        assert!(sender.verify_reports(&roots).is_err());
        let mut receiver = good.records[1].clone();
        receiver.accept_report = good.records[0].accept_report.clone();
        assert!(receiver.verify_reports(&roots).is_err());
        let mut grant_as_accept = good.records[1].clone();
        grant_as_accept.accept_report = grant_as_accept.report.clone();
        assert!(grant_as_accept.verify_reports(&roots).is_err());
        let mut unsigned = good.records[1].clone();
        let last = unsigned.report.len() - 600;
        unsigned.report[last] ^= 1;
        assert!(unsigned.verify_reports(&roots).is_err());
    }
}
