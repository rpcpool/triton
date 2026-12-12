//! Adoption: the first boot of a receiver on the data disk. The host passes the transfer seal
//! and the chain in one fw_cfg file. The file is `TKBSADPT`, the seal length (u32 LE), the
//! seal, then the chain JSON. The seal opens on this chip under this build alone.

use std::io::Read as _;
use std::path::Path;
use triton_kbs_sandbox::console;

use triton_attest::Roots;
use triton_attest::authority::Descriptor;
use triton_attest::handoff::SuccessorEntry;
use triton_attest::handoff::chain::{Chain, Link, MAX_CHAIN_LEN};

use crate::seal::State;
use crate::{Error, Result};

/// The fw_cfg file with the transfer seal and the chain.
pub const FW_CFG_ADOPT: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/one.triton/adopt-seal/raw";
/// The chain of this instance on the data area. The chain route serves it.
pub const CHAIN_FILE: &str = "chain.json";
/// The chain of an adoption whose slot write is not yet durable.
pub const STAGED_CHAIN_FILE: &str = "chain.next.json";
const MAGIC: &[u8; 8] = b"TKBSADPT";
/// The largest transfer seal: one that a header slot holds.
const MAX_SEAL: usize = crate::header::MAX_BLOB;
/// The largest adoption file.
pub const MAX_LEN: usize = MAGIC.len() + 4 + MAX_SEAL + MAX_CHAIN_LEN;

/// Reads the adoption file that the host passed, if any.
pub fn read() -> Result<Option<Adopt>> {
    crate::endorse::read_fw_cfg_bounded(FW_CFG_ADOPT, MAX_LEN)?
        .map(|raw| Adopt::parse(&raw))
        .transpose()
}

fn bad<T>(m: impl Into<String>) -> Result<T> {
    Err(Error::Handoff(m.into()))
}

/// A parsed adoption file.
#[derive(Debug, Clone)]
pub struct Adopt {
    pub seal: Vec<u8>,
    pub chain: Chain,
}

impl Adopt {
    pub fn encode(seal: &[u8], chain: &Chain) -> Result<Vec<u8>> {
        if seal.is_empty() || seal.len() > MAX_SEAL {
            return bad("the transfer seal does not fit");
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(seal.len() as u32).to_le_bytes());
        out.extend_from_slice(seal);
        out.extend_from_slice(&chain.to_json()?);
        Ok(out)
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_LEN {
            return bad("the adoption file is too long");
        }
        let Some((MAGIC, rest)) = raw.split_first_chunk::<8>() else {
            return bad("the adoption file has an unknown magic");
        };
        let Some((len, rest)) = rest.split_first_chunk::<4>() else {
            return bad("the adoption file is truncated");
        };
        let len = u32::from_le_bytes(*len) as usize;
        if len == 0 || len > MAX_SEAL {
            return bad("the transfer seal length is out of range");
        }
        let Some((seal, chain)) = rest.split_at_checked(len) else {
            return bad("the adoption file is truncated");
        };
        Ok(Self {
            seal: seal.to_vec(),
            chain: Chain::from_json(chain)?,
        })
    }
}

/// Who approves the upgrades in a chain: the handoff authority of the genesis build, as the
/// genesis doc names it, and the descriptors that this build knows.
pub struct Approvers {
    pub genesis: String,
    pub known: Vec<Descriptor>,
}

impl Approvers {
    /// The approvers of the series of `doc` for this build.
    pub fn of(doc: &triton_attest::GenesisDoc) -> Result<Self> {
        Ok(Self {
            genesis: doc.handoff_authority.clone(),
            known: triton_attest::authority::known()?,
        })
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

/// Writes the checked chain of an adoption beside the stored chain, before the slot write.
pub fn stage_chain(dir: &Path, chain: &Chain) -> Result<()> {
    crate::boot::write_atomic(&dir.join(STAGED_CHAIN_FILE), &chain.to_json()?, true)
}

/// Makes the staged chain the stored chain, after the slot is durable.
pub fn promote_chain(dir: &Path, chain: &Chain) -> Result<()> {
    store_chain(dir, chain)?;
    let _ = std::fs::remove_file(dir.join(STAGED_CHAIN_FILE));
    Ok(())
}

fn read_chain(dir: &Path, file: &str) -> Result<Chain> {
    let path = dir.join(file);
    let mut raw = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_CHAIN_LEN as u64 + 1).read_to_end(&mut raw))
        .map_err(|e| Error::Io(path.display().to_string(), e))?;
    Ok(Chain::from_json(&raw)?)
}

/// The chain of an instance with `state`. Generation 0 has the empty chain. A later
/// generation reads the data area, and takes the chain of `offered` when that copy is unusable.
pub fn load_chain(
    dir: &Path,
    genesis_hash: &[u8; 64],
    state: &State,
    offered: Option<&Chain>,
    roots: &Roots,
    approvers: &Approvers,
) -> Result<Chain> {
    if state.generation == 0 {
        return Ok(Chain {
            genesis: *genesis_hash,
            records: Vec::new(),
        });
    }
    let fits = |file| {
        read_chain(dir, file).and_then(|c| check_chain(&c, genesis_hash, state, roots, approvers))
    };
    let why = match fits(CHAIN_FILE) {
        Ok(chain) => return Ok(chain),
        Err(why) => why,
    };
    // An adoption that stopped after its slot write left the chain of that slot staged.
    if let Ok(chain) = fits(STAGED_CHAIN_FILE) {
        promote_chain(dir, &chain)?;
        console!("triton-kbs-keyd: took the staged chain of the adoption ({why})");
        return Ok(chain);
    }
    let Some(offered) = offered else {
        return bad(format!(
            "generation {} has no usable chain on the data area ({why}); start with the \
             adoption file again",
            state.generation
        ));
    };
    let chain = check_chain(offered, genesis_hash, state, roots, approvers)?;
    store_chain(dir, &chain)?;
    console!("triton-kbs-keyd: restored the chain from the adoption file ({why})");
    Ok(chain)
}
