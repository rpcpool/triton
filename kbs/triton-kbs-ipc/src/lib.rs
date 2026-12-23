//! The messages between `triton-kbs-keyd` (the key holder) and `triton-kbs-front` (the public
//! TLS server), over one `SOCK_SEQPACKET` socket pair. One frame is one packet. The decoder
//! accepts exactly the frames below and nothing else. This crate has no dependencies.
//! [`relverify`] holds the one exchange with the release verifier, in the same frame format.
//!
//! Frame: `version u8 | kind u8 | id u32 LE | body`. A byte string in a body is `len u32 LE`
//! and then `len` bytes, with a fixed bound per field. The answer carries the request's `id`.

mod channel;
pub mod relverify;

pub use channel::Channel;

/// The protocol version in every frame.
pub const VERSION: u8 = 1;
/// The largest frame in either direction.
pub const MAX_FRAME: usize = 96 * 1024;
/// The frame head: version, kind and id.
pub const HEAD_LEN: usize = 6;

/// An uncompressed SEC1 P-384 point: `0x04 | X | Y`.
pub const PUBLIC_KEY_LEN: usize = 97;
pub const NONCE_LEN: usize = 32;

/// Bounds on the byte strings in the answers.
pub const MAX_LEAF: usize = 32 * 1024;
pub const MAX_CA: usize = 2 * 1024;
pub const MAX_BINDING: usize = 4 * 1024;
pub const MAX_REPORT: usize = 4 * 1024;
pub const MAX_VCEK_PEM: usize = 8 * 1024;
pub const MAX_GENESIS: usize = 16 * 1024;

/// Bounds on the byte strings of a grant request and its answer.
pub const MAX_OFFER: usize = 1024;
pub const MAX_VCEK_DER: usize = 4 * 1024;
pub const MAX_ENTRY: usize = 16 * 1024;
pub const MAX_APPROVAL: usize = 96;
pub const MAX_SUMS: usize = relverify::MAX_SUMS;
pub const MAX_BUNDLE: usize = relverify::MAX_BUNDLE;
pub const MAX_MEASUREMENTS: usize = 32 * 1024;
pub const MAX_RECORD: usize = 4 * 1024;
pub const MAX_SEALED: usize = 1024;

/// The third argument of a front in receive mode, after its two descriptors.
pub const RECEIVE_ARG: &str = "receive";
/// A genesis hash: SHA-512.
pub const GENESIS_HASH_LEN: usize = 64;
/// A genesis ID: 16 bytes, 32 hex characters in the docs.
pub const GENESIS_ID_LEN: usize = 16;
/// Bounds on the byte strings of the receiver's answers and of one chain record.
pub const MAX_TRANSFER_SEAL: usize = 512;
pub const MAX_LINK: usize = 56 * 1024;

const _: () = assert!(
    HEAD_LEN
        + 8 * 4
        + MAX_OFFER
        + MAX_REPORT
        + MAX_VCEK_DER
        + MAX_ENTRY
        + MAX_APPROVAL
        + MAX_SUMS
        + MAX_BUNDLE
        + MAX_MEASUREMENTS
        <= MAX_FRAME
);
const _: () =
    assert!(HEAD_LEN + 16 + MAX_RECORD + MAX_REPORT + MAX_VCEK_DER + MAX_SEALED <= MAX_FRAME);

const _: () = assert!(
    HEAD_LEN + 24 + MAX_RECORD + MAX_REPORT + MAX_VCEK_DER + MAX_SEALED + MAX_GENESIS + MAX_ENTRY
        <= MAX_FRAME
);
const _: () = assert!(HEAD_LEN + 12 + MAX_OFFER + MAX_REPORT + MAX_VCEK_DER <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 12 + MAX_TRANSFER_SEAL + MAX_REPORT + MAX_VCEK_DER <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + GENESIS_HASH_LEN + 8 + MAX_LINK <= MAX_FRAME);

// The largest answer of each kind fits one frame.
const _: () = assert!(HEAD_LEN + 12 + MAX_LEAF + MAX_CA + MAX_BINDING <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 8 + MAX_REPORT + MAX_VCEK_PEM <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 4 + MAX_GENESIS <= MAX_FRAME);

/// The message kinds. Requests have the high bit clear, answers have it set.
pub mod kind {
    pub const ISSUE_LEAF: u8 = 0x01;
    pub const EVIDENCE: u8 = 0x02;
    pub const DOCUMENTS: u8 = 0x03;
    pub const HANDOFF_NONCE: u8 = 0x04;
    pub const GRANT: u8 = 0x05;
    pub const OFFER: u8 = 0x06;
    pub const ACCEPT: u8 = 0x07;
    pub const CHAIN_LINK: u8 = 0x08;

    pub const LEAF: u8 = 0x81;
    pub const EVIDENCE_REPLY: u8 = 0x82;
    pub const DOCUMENTS_REPLY: u8 = 0x83;
    pub const HANDOFF_NONCE_REPLY: u8 = 0x84;
    pub const GRANT_REPLY: u8 = 0x85;
    pub const OFFER_REPLY: u8 = 0x86;
    pub const ACCEPT_REPLY: u8 = 0x87;
    pub const CHAIN_LINK_REPLY: u8 = 0x88;
    pub const REFUSED: u8 = 0xff;
}

/// Why a frame does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than its kind requires.
    Truncated,
    /// Longer than [`MAX_FRAME`].
    Oversized,
    /// Not [`VERSION`].
    Version(u8),
    /// A kind that this version does not define.
    UnknownKind(u8),
    /// A byte string longer than its bound.
    FieldTooLong,
    /// Bytes after the last field.
    Trailing,
    /// A refusal code that this version does not define.
    UnknownRefusal(u8),
    /// A field whose value its kind does not allow.
    BadField,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated frame"),
            Self::Oversized => write!(f, "frame over {MAX_FRAME} bytes"),
            Self::Version(v) => write!(f, "version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown kind {k:#04x}"),
            Self::FieldTooLong => write!(f, "field over its bound"),
            Self::Trailing => write!(f, "trailing bytes"),
            Self::UnknownRefusal(c) => write!(f, "unknown refusal {c}"),
            Self::BadField => write!(f, "field value out of range"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// What the front asks of the key holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Issue the RA-TLS leaf for this public key. The key holder builds every other field.
    IssueLeaf { public_key: [u8; PUBLIC_KEY_LEN] },
    /// A fresh report over this nonce and the binding doc of the issued leaf.
    Evidence { nonce: [u8; NONCE_LEN] },
    /// The static documents: the genesis record.
    Documents,
    /// A new single-use nonce for a handoff offer.
    HandoffNonce,
    /// A receiver's offer and evidence, and for an upgrade the successor entry with its proofs.
    Grant(Box<Grant>),
    /// A receiver's offer for this identity and this sender nonce, with a report over it.
    Offer {
        genesis_id: [u8; GENESIS_ID_LEN],
        nonce: [u8; NONCE_LEN],
    },
    /// A sender's grant for the receiver to check and open.
    Accept(Box<Accept>),
    /// Record `index` of the handoff chain of this instance, counted from 0.
    ChainLink { index: u32 },
}

/// A grant as the driver posts it to the receiver. The key holder checks every field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accept {
    /// The canonical record doc, the sender's raw report over it and the DER VCEK.
    pub record: Vec<u8>,
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
    /// The HPKE encapsulated key, then the ciphertext.
    pub sealed: Vec<u8>,
    /// The genesis record of the identity, as the sender serves it.
    pub genesis: Vec<u8>,
    /// The canonical successor entry, or empty for a handoff from the receiver's own build.
    pub entry: Vec<u8>,
}

impl Accept {
    fn fields(&self) -> [(&Vec<u8>, usize); 6] {
        [
            (&self.record, MAX_RECORD),
            (&self.report, MAX_REPORT),
            (&self.vcek, MAX_VCEK_DER),
            (&self.sealed, MAX_SEALED),
            (&self.genesis, MAX_GENESIS),
            (&self.entry, MAX_ENTRY),
        ]
    }

    /// Whether every field is within its bound. The decoder refuses a frame with one that is not.
    pub fn fits(&self) -> bool {
        self.fields().iter().all(|(field, max)| field.len() <= *max)
    }
}

/// A handoff request as the driver posts it. The key holder checks every field. The five
/// upgrade fields are all empty for a handoff to the sender's own build.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    /// The receiver's canonical offer doc.
    pub offer: Vec<u8>,
    /// The receiver's raw report over the offer, and the DER VCEK that signs it.
    pub report: Vec<u8>,
    pub vcek: Vec<u8>,
    /// The canonical successor entry.
    pub entry: Vec<u8>,
    /// The approval signature over the entry: raw `R || S`.
    pub approval: Vec<u8>,
    /// The release's `SHA256SUMS`, its Sigstore bundle and its `measurements.json`.
    pub sums: Vec<u8>,
    pub bundle: Vec<u8>,
    pub measurements: Vec<u8>,
}

impl Grant {
    fn fields(&self) -> [(&Vec<u8>, usize); 8] {
        [
            (&self.offer, MAX_OFFER),
            (&self.report, MAX_REPORT),
            (&self.vcek, MAX_VCEK_DER),
            (&self.entry, MAX_ENTRY),
            (&self.approval, MAX_APPROVAL),
            (&self.sums, MAX_SUMS),
            (&self.bundle, MAX_BUNDLE),
            (&self.measurements, MAX_MEASUREMENTS),
        ]
    }

    /// Whether every field is within its bound. The decoder refuses a frame with one that is not.
    pub fn fits(&self) -> bool {
        self.fields().iter().all(|(field, max)| field.len() <= *max)
    }

    /// Whether the request carries an upgrade field.
    pub fn is_upgrade(&self) -> bool {
        self.fields()[3..]
            .iter()
            .any(|(field, _)| !field.is_empty())
    }
}

/// Why the key holder refuses a request that decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The frame did not decode. The key holder closes the channel after this answer.
    Malformed = 1,
    /// A request that this key holder does not serve.
    Unsupported = 2,
    /// Over the rate limit. Ask again later.
    Busy = 3,
    /// The key holder could not serve the request.
    Failed = 4,
    /// This channel already has its leaf.
    AlreadyIssued = 5,
    /// Evidence needs an issued leaf.
    NoLeaf = 6,
    /// The public key is not a P-384 point.
    BadKey = 7,
    /// The handoff checks refuse the receiver, the entry or a signature.
    Denied = 8,
    /// This channel granted a handoff. Its leaf is spent, and a new front gets the next one.
    Spent = 9,
}

impl Refusal {
    fn from_code(code: u8) -> Result<Self, DecodeError> {
        Ok(match code {
            1 => Self::Malformed,
            2 => Self::Unsupported,
            3 => Self::Busy,
            4 => Self::Failed,
            5 => Self::AlreadyIssued,
            6 => Self::NoLeaf,
            7 => Self::BadKey,
            8 => Self::Denied,
            9 => Self::Spent,
            other => return Err(DecodeError::UnknownRefusal(other)),
        })
    }
}

/// What the key holder answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// The leaf and CA certificates (DER) and the canonical binding doc that the leaf's report binds.
    Leaf {
        leaf: Vec<u8>,
        ca: Vec<u8>,
        binding: Vec<u8>,
    },
    /// A raw report and the PEM VCEK that signs it.
    Evidence {
        report: Vec<u8>,
        vcek_pem: Vec<u8>,
    },
    /// The genesis record as stored.
    Documents {
        genesis: Vec<u8>,
    },
    HandoffNonce {
        nonce: [u8; NONCE_LEN],
    },
    /// The canonical record doc, the sender's report over it with the DER VCEK, and the HPKE
    /// encapsulated key followed by the ciphertext.
    Grant {
        record: Vec<u8>,
        report: Vec<u8>,
        vcek: Vec<u8>,
        sealed: Vec<u8>,
    },
    /// The canonical offer doc, the receiver's raw report over it and the DER VCEK.
    Offer {
        offer: Vec<u8>,
        report: Vec<u8>,
        vcek: Vec<u8>,
    },
    /// The transfer seal, and the receiver's raw acceptance report with the DER VCEK.
    Accepted {
        seal: Vec<u8>,
        report: Vec<u8>,
        vcek: Vec<u8>,
    },
    /// The genesis hash, the number of records in the chain, and record `index` as JSON, or
    /// empty past the end.
    ChainLink {
        genesis: [u8; GENESIS_HASH_LEN],
        count: u32,
        link: Vec<u8>,
    },
    Refused(Refusal),
}

fn head(kind: u8, id: u32, body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD_LEN + body_len);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&id.to_le_bytes());
    out
}

fn put(out: &mut Vec<u8>, field: &[u8]) {
    // Every field is bounded far below u32::MAX by the encoder's caller and the decoder.
    out.extend_from_slice(&(field.len() as u32).to_le_bytes());
    out.extend_from_slice(field);
}

/// Splits a frame into its kind, id and body after the version check.
fn open(frame: &[u8]) -> Result<(u8, u32, &[u8]), DecodeError> {
    if frame.len() > MAX_FRAME {
        return Err(DecodeError::Oversized);
    }
    let Some((&[version, kind, a, b, c, d], body)) = frame.split_first_chunk::<HEAD_LEN>() else {
        return Err(DecodeError::Truncated);
    };
    if version != VERSION {
        return Err(DecodeError::Version(version));
    }
    Ok((kind, u32::from_le_bytes([a, b, c, d]), body))
}

/// Reads byte strings off the front of a body.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, DecodeError> {
        let Some((len, rest)) = self.0.split_first_chunk::<4>() else {
            return Err(DecodeError::Truncated);
        };
        let len = u32::from_le_bytes(*len) as usize;
        if len > max {
            return Err(DecodeError::FieldTooLong);
        }
        let Some((field, rest)) = rest.split_at_checked(len) else {
            return Err(DecodeError::Truncated);
        };
        self.0 = rest;
        Ok(field.to_vec())
    }

    fn end(self) -> Result<(), DecodeError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing)
        }
    }
}

/// A body of exactly `N` bytes.
fn exact<const N: usize>(body: &[u8]) -> Result<[u8; N], DecodeError> {
    match body.len().cmp(&N) {
        std::cmp::Ordering::Less => Err(DecodeError::Truncated),
        std::cmp::Ordering::Greater => Err(DecodeError::Trailing),
        std::cmp::Ordering::Equal => {
            let mut out = [0u8; N];
            out.copy_from_slice(body);
            Ok(out)
        }
    }
}

/// The request id of a frame whose head is whole, for the refusal of a frame that does not decode.
pub fn frame_id(frame: &[u8]) -> u32 {
    match frame.get(2..HEAD_LEN) {
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

impl Request {
    pub fn encode(&self, id: u32) -> Vec<u8> {
        match self {
            Self::IssueLeaf { public_key } => {
                let mut out = head(kind::ISSUE_LEAF, id, PUBLIC_KEY_LEN);
                out.extend_from_slice(public_key);
                out
            }
            Self::Evidence { nonce } => {
                let mut out = head(kind::EVIDENCE, id, NONCE_LEN);
                out.extend_from_slice(nonce);
                out
            }
            Self::Documents => head(kind::DOCUMENTS, id, 0),
            Self::HandoffNonce => head(kind::HANDOFF_NONCE, id, 0),
            Self::Grant(grant) => {
                let mut out = head(kind::GRANT, id, 0);
                for (field, _) in grant.fields() {
                    put(&mut out, field);
                }
                out
            }
            Self::Offer { genesis_id, nonce } => {
                let mut out = head(kind::OFFER, id, GENESIS_ID_LEN + NONCE_LEN);
                out.extend_from_slice(genesis_id);
                out.extend_from_slice(nonce);
                out
            }
            Self::Accept(accept) => {
                let mut out = head(kind::ACCEPT, id, 0);
                for (field, _) in accept.fields() {
                    put(&mut out, field);
                }
                out
            }
            Self::ChainLink { index } => {
                let mut out = head(kind::CHAIN_LINK, id, 4);
                out.extend_from_slice(&index.to_le_bytes());
                out
            }
        }
    }

    /// Decodes one request frame into its id and message. Any other byte string is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (kind, id, body) = open(frame)?;
        let request = match kind {
            kind::ISSUE_LEAF => Self::IssueLeaf {
                public_key: exact(body)?,
            },
            kind::EVIDENCE => Self::Evidence {
                nonce: exact(body)?,
            },
            kind::DOCUMENTS => {
                exact::<0>(body)?;
                Self::Documents
            }
            kind::HANDOFF_NONCE => {
                exact::<0>(body)?;
                Self::HandoffNonce
            }
            kind::GRANT => {
                let mut fields = Fields(body);
                let grant = Grant {
                    offer: fields.bytes(MAX_OFFER)?,
                    report: fields.bytes(MAX_REPORT)?,
                    vcek: fields.bytes(MAX_VCEK_DER)?,
                    entry: fields.bytes(MAX_ENTRY)?,
                    approval: fields.bytes(MAX_APPROVAL)?,
                    sums: fields.bytes(MAX_SUMS)?,
                    bundle: fields.bytes(MAX_BUNDLE)?,
                    measurements: fields.bytes(MAX_MEASUREMENTS)?,
                };
                fields.end()?;
                Self::Grant(Box::new(grant))
            }
            kind::OFFER => {
                let both: [u8; GENESIS_ID_LEN + NONCE_LEN] = exact(body)?;
                let (genesis_id, nonce) = both.split_at(GENESIS_ID_LEN);
                Self::Offer {
                    genesis_id: genesis_id.try_into().map_err(|_| DecodeError::Truncated)?,
                    nonce: nonce.try_into().map_err(|_| DecodeError::Truncated)?,
                }
            }
            kind::ACCEPT => {
                let mut fields = Fields(body);
                let accept = Accept {
                    record: fields.bytes(MAX_RECORD)?,
                    report: fields.bytes(MAX_REPORT)?,
                    vcek: fields.bytes(MAX_VCEK_DER)?,
                    sealed: fields.bytes(MAX_SEALED)?,
                    genesis: fields.bytes(MAX_GENESIS)?,
                    entry: fields.bytes(MAX_ENTRY)?,
                };
                fields.end()?;
                Self::Accept(Box::new(accept))
            }
            kind::CHAIN_LINK => Self::ChainLink {
                index: u32::from_le_bytes(exact(body)?),
            },
            other => return Err(DecodeError::UnknownKind(other)),
        };
        Ok((id, request))
    }
}

impl Response {
    /// Encodes the answer to request `id`. `None` when a field is over its bound.
    pub fn encode(&self, id: u32) -> Option<Vec<u8>> {
        let fits = |field: &[u8], max: usize| (field.len() <= max).then_some(());
        Some(match self {
            Self::Leaf { leaf, ca, binding } => {
                fits(leaf, MAX_LEAF)?;
                fits(ca, MAX_CA)?;
                fits(binding, MAX_BINDING)?;
                let mut out = head(kind::LEAF, id, 12 + leaf.len() + ca.len() + binding.len());
                put(&mut out, leaf);
                put(&mut out, ca);
                put(&mut out, binding);
                out
            }
            Self::Evidence { report, vcek_pem } => {
                fits(report, MAX_REPORT)?;
                fits(vcek_pem, MAX_VCEK_PEM)?;
                let mut out = head(kind::EVIDENCE_REPLY, id, 8 + report.len() + vcek_pem.len());
                put(&mut out, report);
                put(&mut out, vcek_pem);
                out
            }
            Self::Documents { genesis } => {
                fits(genesis, MAX_GENESIS)?;
                let mut out = head(kind::DOCUMENTS_REPLY, id, 4 + genesis.len());
                put(&mut out, genesis);
                out
            }
            Self::HandoffNonce { nonce } => {
                let mut out = head(kind::HANDOFF_NONCE_REPLY, id, NONCE_LEN);
                out.extend_from_slice(nonce);
                out
            }
            Self::Grant {
                record,
                report,
                vcek,
                sealed,
            } => {
                fits(record, MAX_RECORD)?;
                fits(report, MAX_REPORT)?;
                fits(vcek, MAX_VCEK_DER)?;
                fits(sealed, MAX_SEALED)?;
                let mut out = head(kind::GRANT_REPLY, id, 16);
                for field in [record, report, vcek, sealed] {
                    put(&mut out, field);
                }
                out
            }
            Self::Offer {
                offer,
                report,
                vcek,
            } => {
                fits(offer, MAX_OFFER)?;
                fits(report, MAX_REPORT)?;
                fits(vcek, MAX_VCEK_DER)?;
                let mut out = head(kind::OFFER_REPLY, id, 12);
                for field in [offer, report, vcek] {
                    put(&mut out, field);
                }
                out
            }
            Self::Accepted { seal, report, vcek } => {
                fits(seal, MAX_TRANSFER_SEAL)?;
                fits(report, MAX_REPORT)?;
                fits(vcek, MAX_VCEK_DER)?;
                let mut out = head(kind::ACCEPT_REPLY, id, 12);
                for field in [seal, report, vcek] {
                    put(&mut out, field);
                }
                out
            }
            Self::ChainLink {
                genesis,
                count,
                link,
            } => {
                fits(link, MAX_LINK)?;
                let mut out = head(kind::CHAIN_LINK_REPLY, id, 72 + link.len());
                out.extend_from_slice(genesis);
                out.extend_from_slice(&count.to_le_bytes());
                put(&mut out, link);
                out
            }
            Self::Refused(why) => {
                let mut out = head(kind::REFUSED, id, 1);
                out.push(*why as u8);
                out
            }
        })
    }

    /// Decodes one answer frame into its id and message. Any other byte string is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (kind, id, body) = open(frame)?;
        let mut fields = Fields(body);
        let response = match kind {
            kind::LEAF => {
                let leaf = fields.bytes(MAX_LEAF)?;
                let ca = fields.bytes(MAX_CA)?;
                let binding = fields.bytes(MAX_BINDING)?;
                fields.end()?;
                Self::Leaf { leaf, ca, binding }
            }
            kind::EVIDENCE_REPLY => {
                let report = fields.bytes(MAX_REPORT)?;
                let vcek_pem = fields.bytes(MAX_VCEK_PEM)?;
                fields.end()?;
                Self::Evidence { report, vcek_pem }
            }
            kind::DOCUMENTS_REPLY => {
                let genesis = fields.bytes(MAX_GENESIS)?;
                fields.end()?;
                Self::Documents { genesis }
            }
            kind::HANDOFF_NONCE_REPLY => Self::HandoffNonce {
                nonce: exact(body)?,
            },
            kind::GRANT_REPLY => {
                let record = fields.bytes(MAX_RECORD)?;
                let report = fields.bytes(MAX_REPORT)?;
                let vcek = fields.bytes(MAX_VCEK_DER)?;
                let sealed = fields.bytes(MAX_SEALED)?;
                fields.end()?;
                Self::Grant {
                    record,
                    report,
                    vcek,
                    sealed,
                }
            }
            kind::OFFER_REPLY => {
                let offer = fields.bytes(MAX_OFFER)?;
                let report = fields.bytes(MAX_REPORT)?;
                let vcek = fields.bytes(MAX_VCEK_DER)?;
                fields.end()?;
                Self::Offer {
                    offer,
                    report,
                    vcek,
                }
            }
            kind::ACCEPT_REPLY => {
                let seal = fields.bytes(MAX_TRANSFER_SEAL)?;
                let report = fields.bytes(MAX_REPORT)?;
                let vcek = fields.bytes(MAX_VCEK_DER)?;
                fields.end()?;
                Self::Accepted { seal, report, vcek }
            }
            kind::CHAIN_LINK_REPLY => {
                let Some((genesis, rest)) = body.split_first_chunk::<GENESIS_HASH_LEN>() else {
                    return Err(DecodeError::Truncated);
                };
                let Some((count, rest)) = rest.split_first_chunk::<4>() else {
                    return Err(DecodeError::Truncated);
                };
                let mut fields = Fields(rest);
                let link = fields.bytes(MAX_LINK)?;
                fields.end()?;
                Self::ChainLink {
                    genesis: *genesis,
                    count: u32::from_le_bytes(*count),
                    link,
                }
            }
            kind::REFUSED => Self::Refused(Refusal::from_code(exact::<1>(body)?[0])?),
            other => return Err(DecodeError::UnknownKind(other)),
        };
        Ok((id, response))
    }
}

#[cfg(test)]
mod tests;
