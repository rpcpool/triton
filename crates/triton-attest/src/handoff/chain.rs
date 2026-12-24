//! The handoff chain of one instance: every record from genesis to it, each with its proofs.
//! JSON: `{"genesis":"<128 hex>","records":[..],"v":1}`. Byte fields are unpadded base64url.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{Record, ReleaseTag, SuccessorEntry, VERSION, bad, check_succession};
use crate::authority::Descriptor;
use crate::policy::GuestPolicy;
use crate::release::Measurements;
use crate::{Cpu, Error, GenesisDoc, Product, Report, Result, Roots, Tcb, Vcek};

/// The most records in one chain.
pub const MAX_RECORDS: usize = 512;
/// The longest JSON form of one record with its proofs.
pub const MAX_LINK_LEN: usize = 32 * 1024;
/// The longest JSON form of a chain: every record at its bound, a comma each and the envelope.
pub const MAX_CHAIN_LEN: usize = MAX_RECORDS * (MAX_LINK_LEN + 1) + 256;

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

/// The product and CPU of a VM's chip, the lower of its reported and launch TCB, and its guest policy.
pub type Platform = (Product, Option<Cpu>, Tcb, GuestPolicy);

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

    /// [`Link::verify_reports`], with the [`Platform`] of the sender and of the receiver.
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
        let from = (from_product, from.cpu(), from.lowest_tcb()?, from.policy());
        let to = (to_product, to.cpu(), to.lowest_tcb()?, to.policy());
        Ok((record, from, to))
    }
}

/// The entry of upgrade record `i`, once it names `genesis_id` and its approval verifies under
/// `authority`, the handoff authority of the sender. `known` holds the descriptors to search.
fn approved_entry(
    i: usize,
    link: &Link,
    genesis_id: &str,
    authority: &str,
    known: &[Descriptor],
) -> Result<SuccessorEntry> {
    let fail = |m: &str| bad(format!("record {i}: {m}"));
    let entry = SuccessorEntry::from_canonical_json(&link.entry)?;
    if entry.genesis_id != genesis_id {
        return fail("the entry names another identity");
    }
    let mut found = None;
    for d in known {
        if hex::encode(d.hash()?) == authority {
            found = Some(d);
        }
    }
    let Some(descriptor) = found else {
        return fail("the sender's handoff authority is unknown to this verifier");
    };
    let Some(key) = descriptor.approval_key()? else {
        return fail("the sender's handoff authority has no approval key");
    };
    entry
        .verify_approval(&key.key()?, &link.approval)
        .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
    Ok(entry)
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

/// One VM that held the identity, as a report in the chain shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder<'a> {
    /// The generation that this VM held.
    pub generation: u64,
    /// The generation of the record that carries the report. A sender held the one before it.
    pub record: u64,
    pub release: &'a str,
    /// 96 lowercase hex characters.
    pub measurement: &'a str,
    pub product: Product,
    /// The CPU in the report at the handoff.
    pub cpu: Option<Cpu>,
    /// The lower of the reported TCB and the launch TCB at the handoff.
    pub tcb: Tcb,
}

/// What a client knows when it walks a chain.
pub struct Walk<'a> {
    /// The verified genesis doc, and the MEASUREMENT and chip of the genesis report.
    pub genesis: &'a GenesisDoc,
    pub genesis_measurement: [u8; 48],
    pub genesis_chip: [u8; 64],
    /// The guest policy of the genesis report. Holders before the first entry run under it.
    pub genesis_policy: GuestPolicy,
    pub roots: &'a Roots,
    /// The authority descriptors that the client knows. An upgrade under another one fails.
    pub authorities: &'a [Descriptor],
    /// What the signed files of a release publish, if the client has them.
    pub release: &'a dyn Fn(&str) -> Option<Measurements>,
    /// The client's policy for the sender and the receiver of each record, such as the TCB
    /// minimum.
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
        // The launch policy of the holder's release: genesis, then the policy of each entry.
        let mut release_policy = self.genesis_policy;
        for (i, link) in chain.records.iter().enumerate() {
            let (
                record,
                (from_product, from_cpu, from_tcb, from_policy),
                (to_product, to_cpu, to_tcb, to_policy),
            ) = link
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
            if from_policy != release_policy {
                return bad(format!(
                    "record {i}: the sender's guest policy {from_policy} is not the policy of its release"
                ));
            }
            let upgrade = !record.entry.is_empty();
            if upgrade {
                release_policy =
                    self.check_upgrade(i, link, &record, &end.handoff_authority, to_policy)?;
            } else if to_policy != from_policy {
                return bad(format!(
                    "record {i}: the receiver's guest policy {to_policy} is not the sender's {from_policy}"
                ));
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
                    // [`Chain::linked`] checked that the generation is above 0.
                    record.generation - 1,
                    &record.from.release,
                    &record.from.measurement,
                    from_product,
                    from_cpu,
                    from_tcb,
                ),
                (
                    record.generation,
                    &record.to.release,
                    &record.to.measurement,
                    to_product,
                    to_cpu,
                    to_tcb,
                ),
            ];
            for (generation, release, measurement, product, cpu, tcb) in parties {
                (self.holder)(&Holder {
                    generation,
                    record: record.generation,
                    release,
                    measurement,
                    product,
                    cpu,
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
        to_policy: GuestPolicy,
    ) -> Result<GuestPolicy> {
        let fail = |m: &str| bad(format!("record {i}: {m}"));
        let genesis_id = &self.genesis.genesis_id;
        let entry = approved_entry(i, link, genesis_id, authority, self.authorities)?;
        if entry.release.as_str() != record.to.release {
            return fail("the entry names another release than the receiver");
        }
        if to_policy != entry.policy {
            return fail("the receiver's guest policy is not the policy of the entry");
        }
        // The sender's order rule. The lowest release of an identity is never below genesis.
        check_succession(
            &ReleaseTag::parse(&record.from.release)?,
            &entry.release,
            &ReleaseTag::parse(&self.genesis.release)?,
        )
        .map_err(|e| Error::Handoff(format!("record {i}: {e}")))?;
        if hex::encode(entry.measurement) != record.to.measurement {
            return fail("the entry does not name the receiver's build");
        }
        let Some(signed) = (self.release)(entry.release.as_str()) else {
            return fail(&format!(
                "the signed files of {} are missing; fetch that release",
                entry.release
            ));
        };
        entry.check_measurements(&signed)?;
        Ok(entry.policy)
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

    /// The releases that the upgrades of this chain name, in order, each under an approval that
    /// verifies. It needs no release files. It checks no report, so the chain proves nothing else.
    pub fn approved_releases(
        &self,
        genesis: &GenesisDoc,
        authorities: &[Descriptor],
    ) -> Result<Vec<ReleaseTag>> {
        if self.genesis != genesis.hash()? {
            return bad("the chain starts at another genesis");
        }
        let mut authority = genesis.handoff_authority.clone();
        let mut releases = Vec::new();
        for (i, (link, record)) in self.records.iter().zip(self.linked()?).enumerate() {
            if !record.entry.is_empty() {
                let id = &genesis.genesis_id;
                releases.push(approved_entry(i, link, id, &authority, authorities)?.release);
            }
            authority = record.to.handoff_authority;
        }
        Ok(releases)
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
            data: "da".repeat(48),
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
    fn a_chain_holds_512_records_of_the_largest_size_and_no_more() {
        let mut full = chain(1);
        let link = &mut full.records[0];
        let spare = MAX_LINK_LEN - link.to_json().unwrap().len();
        link.accept_vcek.extend(vec![0; spare / 4 * 3]);
        let len = link.to_json().unwrap().len();
        assert!(len > MAX_LINK_LEN - 4, "{len}");
        let link = link.clone();
        full.records.resize(512, link.clone());
        let json = full.to_json().unwrap();
        assert_eq!(Chain::from_json(&json).unwrap().records.len(), 512);
        full.records.push(link);
        assert!(full.to_json().is_err());

        // The count alone refuses record 513, far below the size bound.
        let small = |n: u64| {
            let one = serde_json::to_string(&chain(1).records[0]).unwrap();
            let records = vec![one; n as usize].join(",");
            let genesis = hex::encode([7u8; 64]);
            format!(r#"{{"genesis":"{genesis}","records":[{records}],"v":1}}"#)
        };
        Chain::from_json(small(512).as_bytes()).unwrap();
        let err = Chain::from_json(small(513).as_bytes()).unwrap_err();
        assert!(err.to_string().contains("too many records"), "{err}");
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

    const OLD: [u8; 48] = [0x11; 48];
    const NEW: [u8; 48] = [0x22; 48];
    const POLICY: GuestPolicy = GuestPolicy(0x30000);
    /// A confidential policy other than [`POLICY`]: it sets SINGLE_SOCKET too.
    const OTHER_POLICY: u64 = 0x130000;

    /// An upgrade from kbs-v0.1.0 on the Milan test chip to kbs-v0.2.0 on the Turin one, then
    /// a move of that build to itself. `Parts` holds what each test changes.
    struct Parts {
        entry: SuccessorEntry,
        sender: testing::ReportFields,
        receiver: testing::ReportFields,
        /// The reports of the second record: the Turin build as sender and as receiver.
        second: Option<(testing::ReportFields, testing::ReportFields)>,
        genesis_policy: u64,
    }

    fn parts() -> Parts {
        let turin = testing::ReportFields {
            measurement: NEW,
            ..testing::turin::fields()
        };
        Parts {
            entry: SuccessorEntry {
                genesis_id: crate::genesis::tests::doc().genesis_id,
                release: ReleaseTag::parse("kbs-v0.2.0").unwrap(),
                measurement: NEW,
                policy: POLICY,
            },
            sender: testing::ReportFields {
                measurement: OLD,
                ..Default::default()
            },
            receiver: turin.clone(),
            second: Some((turin.clone(), turin)),
            genesis_policy: POLICY.0,
        }
    }

    /// Walks the chain of `parts`. The holder policy is `holder`.
    fn walk(parts: &Parts, holder: &dyn Fn(&Holder<'_>) -> Result<()>) -> Result<End> {
        use p384::ecdsa::signature::Signer as _;
        use p384::pkcs8::EncodePublicKey as _;

        let key = p384::ecdsa::SigningKey::from_slice(&[7; 48]).unwrap();
        let spki = key.verifying_key().to_public_key_der().unwrap();
        let descriptor = crate::authority::descriptor_with(Some((
            "test-only:v1",
            &URL_SAFE_NO_PAD.encode(spki.as_bytes()),
        )));
        let authority = hex::encode(descriptor.hash().unwrap());
        let doc = GenesisDoc {
            handoff_authority: authority.clone(),
            ..crate::genesis::tests::doc()
        };
        let genesis = doc.hash().unwrap();
        let signature: p384::ecdsa::Signature = key.sign(&parts.entry.approval_message().unwrap());
        let milan = hex::encode(testing::chip_id());
        let turin = hex::encode(testing::turin::chip_id());
        let first = Record {
            ca_epoch: 0,
            data: "da".repeat(48),
            entry: hex::encode(parts.entry.hash().unwrap()),
            from: RecordFrom {
                chip_id: milan,
                measurement: hex::encode(OLD),
                release: "kbs-v0.1.0".into(),
            },
            generation: 1,
            genesis: hex::encode(genesis),
            grants: 1,
            parent: hex::encode(genesis),
            to: RecordTo {
                chip_id: turin.clone(),
                handoff_authority: authority.clone(),
                hpke_pub: "AAAA".into(),
                measurement: hex::encode(parts.receiver.measurement),
                release: "kbs-v0.2.0".into(),
            },
            v: VERSION,
        };
        let data = |fields: &testing::ReportFields, report_data| testing::ReportFields {
            report_data,
            ..fields.clone()
        };
        let mut records = vec![Link {
            accept_report: testing::turin::signed_report(&data(
                &parts.receiver,
                first.accept_report_data().unwrap(),
            )),
            accept_vcek: testing::turin::VCEK_DER.to_vec(),
            approval: signature.normalize_s().to_bytes().to_vec(),
            entry: parts.entry.canonical_json().unwrap(),
            record: first.canonical_json().unwrap(),
            report: testing::signed_report(&data(
                &parts.sender,
                first.grant_report_data().unwrap(),
            )),
            vcek: testing::VCEK_DER.to_vec(),
        }];
        if let Some((from, to)) = &parts.second {
            let second = Record {
                entry: String::new(),
                from: RecordFrom {
                    chip_id: turin,
                    measurement: hex::encode(NEW),
                    release: "kbs-v0.2.0".into(),
                },
                generation: 2,
                grants: 2,
                parent: hex::encode(first.hash().unwrap()),
                ..first.clone()
            };
            records.push(Link {
                accept_report: testing::turin::signed_report(&data(
                    to,
                    second.accept_report_data().unwrap(),
                )),
                accept_vcek: testing::turin::VCEK_DER.to_vec(),
                approval: Vec::new(),
                entry: Vec::new(),
                record: second.canonical_json().unwrap(),
                report: testing::turin::signed_report(&data(
                    from,
                    second.grant_report_data().unwrap(),
                )),
                vcek: testing::turin::VCEK_DER.to_vec(),
            });
        }
        let signed = Measurements {
            measurements: vec![NEW],
            policy: POLICY,
        };
        Walk {
            genesis: &doc,
            genesis_measurement: OLD,
            genesis_chip: testing::chip_id(),
            genesis_policy: GuestPolicy(parts.genesis_policy),
            roots: &testing::roots().and(testing::turin::roots()),
            authorities: std::slice::from_ref(&descriptor),
            release: &|tag| (tag == "kbs-v0.2.0").then(|| signed.clone()),
            holder,
        }
        .verify(&Chain { genesis, records })
    }

    fn refused(parts: &Parts, why: &str) {
        let err = walk(parts, &|_| Ok(())).unwrap_err().to_string();
        assert!(err.contains(why), "{err:?} lacks {why:?}");
    }

    #[test]
    fn a_chain_moves_to_a_turin_chip_and_on() {
        let end = walk(&parts(), &|_| Ok(())).unwrap();
        assert_eq!(end.generation, 2);
        assert_eq!(end.release, "kbs-v0.2.0");
        // The end names the whole 64-byte CHIP_ID: the 8-byte hwID, then zeros.
        assert_eq!(end.chip_id, hex::encode(testing::turin::chip_id()));
        assert!(end.chip_id.ends_with(&"00".repeat(56)));
        assert!(end.steps[0].upgrade && !end.steps[1].upgrade);
    }

    #[test]
    fn an_upgrade_goes_to_the_measurement_that_the_release_published() {
        // The entry names another build than the receiver runs.
        let mut p = parts();
        p.entry.measurement = [0x33; 48];
        refused(&p, "the entry does not name the receiver's build");
        // The receiver runs the build of the entry, and the signed release has another one.
        p.receiver.measurement = [0x33; 48];
        p.second = None;
        refused(&p, "the entry does not name the MEASUREMENT of the release");
    }

    #[test]
    fn a_holder_runs_under_the_policy_of_its_release() {
        // The receiver of an upgrade has the policy of the entry.
        let mut p = parts();
        p.receiver.policy = OTHER_POLICY;
        refused(
            &p,
            "record 0: the receiver's guest policy is not the policy of the entry",
        );
        // A later sender of that release has it too.
        let mut p = parts();
        p.second.as_mut().unwrap().0.policy = OTHER_POLICY;
        refused(
            &p,
            "record 1: the sender's guest policy 0x130000 is not the policy",
        );
        // A receiver of the sender's build has the sender's policy.
        let mut p = parts();
        p.second.as_mut().unwrap().1.policy = OTHER_POLICY;
        refused(
            &p,
            "record 1: the receiver's guest policy 0x130000 is not the sender's",
        );
        // Before any entry, the sender and the receiver of a step still agree.
        let mut same = chain(1);
        let record = Record::from_canonical_json(&same.records[0].record).unwrap();
        same.records[0].accept_report = testing::signed_report(&testing::ReportFields {
            policy: OTHER_POLICY,
            report_data: record.accept_report_data().unwrap(),
            ..Default::default()
        });
        let (_, from, to) = same.records[0]
            .verify_reports_with_platforms(&testing::roots())
            .unwrap();
        assert_eq!((from.3, to.3), (POLICY, GuestPolicy(OTHER_POLICY)));
    }

    /// Walks a same-build chain from the test genesis, one record per (sender, receiver) policy.
    fn same_build(genesis_policy: u64, steps: &[(u64, u64)]) -> Result<End> {
        let doc = crate::genesis::tests::doc();
        let genesis = doc.hash().unwrap();
        let report = |policy, report_data| {
            testing::signed_report(&testing::ReportFields {
                policy,
                report_data,
                ..Default::default()
            })
        };
        let mut head = genesis;
        let mut records = Vec::new();
        for (i, (from, to)) in steps.iter().enumerate() {
            let mut r = record(i as u64 + 1, head, genesis);
            r.to.handoff_authority = doc.handoff_authority.clone();
            head = r.hash().unwrap();
            records.push(Link {
                accept_report: report(*to, r.accept_report_data().unwrap()),
                report: report(*from, r.grant_report_data().unwrap()),
                ..link(&r)
            });
        }
        Walk {
            genesis: &doc,
            genesis_measurement: testing::ReportFields::default().measurement,
            genesis_chip: testing::chip_id(),
            genesis_policy: GuestPolicy(genesis_policy),
            roots: &testing::roots(),
            authorities: &[],
            release: &|_| None,
            holder: &|_| Ok(()),
        }
        .verify(&Chain { genesis, records })
    }

    #[test]
    fn a_holder_before_any_entry_runs_under_the_genesis_policy() {
        // The first sender runs under a confidential policy other than the genesis one.
        GuestPolicy(OTHER_POLICY).check_confidential().unwrap();
        let mut p = parts();
        p.sender.policy = OTHER_POLICY;
        refused(
            &p,
            "record 0: the sender's guest policy 0x130000 is not the policy of its release",
        );
        walk(&parts(), &|_| Ok(())).unwrap();
        // After an upgrade the policy of the entry holds, not the genesis one.
        let mut p = parts();
        p.genesis_policy = OTHER_POLICY;
        p.sender.policy = OTHER_POLICY;
        walk(&p, &|_| Ok(())).unwrap();
        // A same-build move keeps the genesis policy.
        let (genesis, other) = (POLICY.0, OTHER_POLICY);
        same_build(genesis, &[(genesis, genesis), (genesis, genesis)]).unwrap();
        same_build(other, &[(other, other)]).unwrap();
        for (steps, want) in [
            (
                &[(other, other)][..],
                "record 0: the sender's guest policy 0x130000",
            ),
            (
                &[(genesis, genesis), (other, other)],
                "record 1: the sender's guest policy 0x130000",
            ),
        ] {
            let err = same_build(genesis, steps).unwrap_err().to_string();
            assert!(err.contains(want), "{err:?} lacks {want:?}");
        }
    }

    #[test]
    fn a_holder_shows_the_lower_of_its_reported_and_launch_tcb() {
        let low = Tcb {
            snp: testing::turin::TCB.snp - 1,
            ..testing::turin::TCB
        };
        let floor = |h: &Holder<'_>| {
            let min = match h.product {
                Product::Turin => testing::turin::TCB,
                _ => testing::TCB,
            };
            if h.tcb.meets(&min) {
                Ok(())
            } else {
                bad(format!("the TCB {} is below {min}", h.tcb))
            }
        };
        walk(&parts(), &floor).unwrap();
        // The receiver launched under a firmware below the client's minimum.
        let mut p = parts();
        p.receiver.launch_tcb = Some(low);
        let err = walk(&p, &floor).unwrap_err().to_string();
        assert!(err.contains("record 0: handoff: the TCB"), "{err}");
        // A sender in the same state.
        let mut p = parts();
        p.second.as_mut().unwrap().0.launch_tcb = Some(low);
        let err = walk(&p, &floor).unwrap_err().to_string();
        assert!(err.contains("record 1: handoff: the TCB"), "{err}");
        let mut p = parts();
        p.sender.launch_tcb = Some(Tcb {
            microcode: testing::TCB.microcode - 1,
            ..testing::TCB
        });
        let err = walk(&p, &floor).unwrap_err().to_string();
        assert!(err.contains("record 0: handoff: the TCB"), "{err}");
    }
}
