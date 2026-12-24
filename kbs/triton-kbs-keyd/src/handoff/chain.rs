//! The handoff chain of an instance on its data area, and the checks that this build makes on it.

use std::io::Read as _;
use std::path::Path;

use triton_attest::Roots;
use triton_attest::authority::Descriptor;
use triton_attest::handoff::SuccessorEntry;
use triton_attest::handoff::chain::{Chain, Link, MAX_CHAIN_LEN};

use crate::seal::State;
use crate::{Error, Result};

/// The chain of this instance on the data area. The chain route serves it.
pub const CHAIN_FILE: &str = "chain.json";

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

/// Who approves the upgrades in a chain: the handoff authority of the genesis build, as the
/// genesis doc names it, and the descriptors that this build knows.
pub struct Approvers {
    pub genesis: String,
    pub known: Vec<Descriptor>,
}

impl Approvers {
    /// The approvers of the series of `doc` for this build.
    pub fn of(doc: &triton_attest::GenesisDoc, build: &super::Build) -> Self {
        Self {
            genesis: doc.handoff_authority.clone(),
            known: build.known.clone(),
        }
    }

    /// Checks the approval of the entry in `link` under the authority `authority`.
    fn check(&self, i: usize, link: &Link, authority: &str) -> Result<()> {
        let fail = |m: &str| bad(format!("record {i}: {m}"));
        let mut known = None;
        for d in &self.known {
            if hex::encode(d.hash()?) == authority {
                known = Some(d);
            }
        }
        let Some(descriptor) = known else {
            return fail("the sender's handoff authority is unknown to this build");
        };
        let Some(key) = descriptor.approval_key()? else {
            return fail("the sender's handoff authority has no approval key");
        };
        let entry = SuccessorEntry::from_canonical_json(&link.entry)?;
        entry
            .verify_approval(&key.key()?, &link.approval)
            .map_err(|e| Error::Handoff(format!("record {i}: {e}")))
    }
}

/// Checks `chain` for an instance with `state`: it starts at this genesis, it has one linked
/// record per generation, its head is the sealed chain head, every report verifies, and the
/// sender's authority approved each entry. Returns the chain cut to the generation of `state`.
pub fn check_chain(
    chain: &Chain,
    genesis_hash: &[u8; 64],
    state: &State,
    roots: &Roots,
    approvers: &Approvers,
) -> Result<Chain> {
    if &chain.genesis != genesis_hash {
        return bad("the chain starts at another genesis");
    }
    let chain = chain.prefix(state.generation)?;
    if chain.head()? != chain_head(state, genesis_hash) {
        return bad("the chain does not end at the sealed chain head");
    }
    let mut authority = approvers.genesis.clone();
    for (i, link) in chain.records.iter().enumerate() {
        let record = link.verify_reports(roots)?;
        if !record.entry.is_empty() {
            approvers.check(i, link, &authority)?;
        }
        authority = record.to.handoff_authority;
    }
    Ok(chain)
}

fn chain_head(state: &State, genesis_hash: &[u8; 64]) -> [u8; 64] {
    if state.generation == 0 {
        *genesis_hash
    } else {
        state.chain_head
    }
}

/// Writes the checked chain to the data area.
pub fn store_chain(dir: &Path, chain: &Chain) -> Result<()> {
    crate::boot::write_atomic(&dir.join(CHAIN_FILE), &chain.to_json()?, true)
}

/// Reads the stored chain. Without the file it is the empty chain from `genesis_hash`.
pub fn read_chain(dir: &Path, genesis_hash: &[u8; 64]) -> Result<Chain> {
    let path = dir.join(CHAIN_FILE);
    if !crate::boot::exists(&path)? {
        return Ok(Chain {
            genesis: *genesis_hash,
            records: Vec::new(),
        });
    }
    let mut raw = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_CHAIN_LEN as u64 + 1).read_to_end(&mut raw))
        .map_err(|e| Error::Io(path.display().to_string(), e))?;
    Ok(Chain::from_json(&raw)?)
}

/// The checked chain of an instance with `state`.
pub fn load_chain(
    dir: &Path,
    genesis_hash: &[u8; 64],
    state: &State,
    roots: &Roots,
    approvers: &Approvers,
) -> Result<Chain> {
    let chain = read_chain(dir, genesis_hash)?;
    check_chain(&chain, genesis_hash, state, roots, approvers)
}
