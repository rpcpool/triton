//! The messages between `triton-kbs-keyd` (the key holder) and `triton-kbs-front` (the public
//! TLS server), over one `SOCK_SEQPACKET` socket pair. One frame is one packet. The decoder
//! accepts exactly the frames below and nothing else. This crate has no dependencies.
//!
//! Frame: `version u8 | kind u8 | id u32 LE | body`. A byte string in a body is `len u32 LE`
//! and then `len` bytes, with a fixed bound per field. The answer carries the request's `id`.

mod channel;

pub use channel::Channel;

/// The protocol version in every frame.
pub const VERSION: u8 = 1;
/// The largest frame in either direction.
pub const MAX_FRAME: usize = 40 * 1024;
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
pub const MAX_ENTRY: usize = 1024;
pub const MAX_APPROVAL: usize = 96;
pub const MAX_RECORD: usize = 4 * 1024;
pub const MAX_SEALED: usize = 1024;
/// The longest series label.
pub const MAX_SERIES: usize = 8;

/// The third argument of a front in receive mode, after its two descriptors.
pub const RECEIVE_ARG: &str = "receive";
/// A genesis hash: SHA-512.
pub const GENESIS_HASH_LEN: usize = 64;
/// A genesis ID: 16 bytes, 32 hex characters in the docs.
pub const GENESIS_ID_LEN: usize = 16;
/// The ID of one snapshot of the data that a handoff moves.
pub const SNAPSHOT_LEN: usize = 16;
/// The longest encrypted piece of a snapshot: 32 KiB and the tag.
pub const MAX_PIECE: usize = 32 * 1024 + 16;
/// The bound on a void statement.
pub const MAX_VOID: usize = 1024;
/// The bound on one chain record.
pub const MAX_LINK: usize = 32 * 1024;

const _: () = assert!(
    HEAD_LEN + 5 * 4 + MAX_OFFER + MAX_REPORT + MAX_VCEK_DER + MAX_ENTRY + MAX_APPROVAL
        <= MAX_FRAME
);
const _: () =
    assert!(HEAD_LEN + 16 + MAX_RECORD + MAX_REPORT + MAX_VCEK_DER + MAX_SEALED <= MAX_FRAME);

const _: () = assert!(
    HEAD_LEN + 24 + MAX_RECORD + MAX_REPORT + MAX_VCEK_DER + MAX_SEALED + MAX_ENTRY + MAX_APPROVAL
        <= MAX_FRAME
);
const _: () = assert!(HEAD_LEN + 12 + MAX_OFFER + MAX_REPORT + MAX_VCEK_DER <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + SNAPSHOT_LEN + 8 + 4 + MAX_PIECE <= MAX_FRAME);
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
    pub const STATUS: u8 = 0x09;
    pub const FREEZE: u8 = 0x0a;
    pub const ABORT: u8 = 0x0b;
    pub const READ_PIECE: u8 = 0x0c;
    pub const WRITE_PIECE: u8 = 0x0d;
    pub const SETTLE: u8 = 0x0e;
    pub const VOID: u8 = 0x0f;

    pub const LEAF: u8 = 0x81;
    pub const EVIDENCE_REPLY: u8 = 0x82;
    pub const DOCUMENTS_REPLY: u8 = 0x83;
    pub const HANDOFF_NONCE_REPLY: u8 = 0x84;
    pub const GRANT_REPLY: u8 = 0x85;
    pub const OFFER_REPLY: u8 = 0x86;
    pub const CHAIN_LINK_REPLY: u8 = 0x88;
    pub const STATUS_REPLY: u8 = 0x89;
    pub const PIECE_REPLY: u8 = 0x8c;
    pub const DONE: u8 = 0x90;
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
    /// A receiver's offer and evidence, and for an upgrade the successor entry with its approval.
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
    /// Where this VM is in a handoff.
    Status,
    /// Stop the writes and make a snapshot of the data.
    Freeze,
    /// Drop the snapshot and let the writes go on.
    Abort,
    /// Piece `index` of the sender's snapshot.
    ReadPiece {
        snapshot: [u8; SNAPSHOT_LEN],
        index: u64,
    },
    /// Piece `index` of a sender's snapshot, for the receiver to keep.
    WritePiece {
        snapshot: [u8; SNAPSHOT_LEN],
        index: u64,
        piece: Vec<u8>,
    },
    /// The receiver's raw acceptance report and its DER VCEK, for the sender.
    Settle { report: Vec<u8>, vcek: Vec<u8> },
    /// The canonical void statement and its approval signature, for the sender.
    Void {
        statement: Vec<u8>,
        signature: Vec<u8>,
    },
}

/// Where a VM is in a handoff.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Phase {
    /// It holds the identity and takes writes.
    #[default]
    Serving = 1,
    /// It holds the identity, the writes are stopped and a snapshot is ready.
    Frozen = 2,
    /// It gave the identity away.
    Granted = 3,
    /// It gave the identity away, and the receiver proved that it holds it.
    Accepted = 4,
    /// Its disk waits for an identity.
    Receiving = 5,
}

impl Phase {
    fn from_code(code: u8) -> Result<Self, DecodeError> {
        Ok(match code {
            1 => Self::Serving,
            2 => Self::Frozen,
            3 => Self::Granted,
            4 => Self::Accepted,
            5 => Self::Receiving,
            _ => return Err(DecodeError::BadField),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::Frozen => "frozen",
            Self::Granted => "granted",
            Self::Accepted => "accepted",
            Self::Receiving => "receiving",
        }
    }
}

/// The answer to [`Request::Status`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub phase: Phase,
    /// The snapshot of a frozen sender, or the one whose pieces a receiver holds.
    pub snapshot: [u8; SNAPSHOT_LEN],
    /// The pieces of the snapshot, or the pieces that a receiver holds.
    pub pieces: u64,
    /// The free bytes that a receiver needs for the data. For a receiver, those that it has.
    pub bytes: u64,
    /// The canonical record of the grant that this VM gave.
    pub record: Vec<u8>,
    /// The series label that the host passed to a receiver. Empty without one.
    pub series: String,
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
    /// The canonical successor entry with its approval signature. Both are empty for a handoff
    /// from the receiver's own build.
    pub entry: Vec<u8>,
    pub approval: Vec<u8>,
}

impl Accept {
    fn fields(&self) -> [(&Vec<u8>, usize); 6] {
        [
            (&self.record, MAX_RECORD),
            (&self.report, MAX_REPORT),
            (&self.vcek, MAX_VCEK_DER),
            (&self.sealed, MAX_SEALED),
            (&self.entry, MAX_ENTRY),
            (&self.approval, MAX_APPROVAL),
        ]
    }

    /// Whether every field is within its bound. The decoder refuses a frame with one that is not.
    pub fn fits(&self) -> bool {
        self.fields().iter().all(|(field, max)| field.len() <= *max)
    }
}

/// A handoff request as the driver posts it. The key holder checks every field. The entry
/// and the approval are both empty for a handoff to the sender's own build.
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
}

impl Grant {
    fn fields(&self) -> [(&Vec<u8>, usize); 5] {
        [
            (&self.offer, MAX_OFFER),
            (&self.report, MAX_REPORT),
            (&self.vcek, MAX_VCEK_DER),
            (&self.entry, MAX_ENTRY),
            (&self.approval, MAX_APPROVAL),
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
    /// The leaf of this channel names an old state version. It is spent, and a new front gets the next one.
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
    Status(Status),
    /// One encrypted piece of the snapshot.
    Piece(Vec<u8>),
    /// The request was carried out.
    Done,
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

fn put_piece(out: &mut Vec<u8>, snapshot: &[u8; SNAPSHOT_LEN], index: u64) {
    out.extend_from_slice(snapshot);
    out.extend_from_slice(&index.to_le_bytes());
}

/// Reads fields off the front of a body.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let Some((field, rest)) = self.0.split_first_chunk::<N>() else {
            return Err(DecodeError::Truncated);
        };
        self.0 = rest;
        Ok(*field)
    }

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
            Self::Status => head(kind::STATUS, id, 0),
            Self::Freeze => head(kind::FREEZE, id, 0),
            Self::Abort => head(kind::ABORT, id, 0),
            Self::ReadPiece { snapshot, index } => {
                let mut out = head(kind::READ_PIECE, id, SNAPSHOT_LEN + 8);
                put_piece(&mut out, snapshot, *index);
                out
            }
            Self::WritePiece {
                snapshot,
                index,
                piece,
            } => {
                let mut out = head(kind::WRITE_PIECE, id, SNAPSHOT_LEN + 12 + piece.len());
                put_piece(&mut out, snapshot, *index);
                put(&mut out, piece);
                out
            }
            Self::Settle { report, vcek } => {
                let mut out = head(kind::SETTLE, id, 8 + report.len() + vcek.len());
                put(&mut out, report);
                put(&mut out, vcek);
                out
            }
            Self::Void {
                statement,
                signature,
            } => {
                let mut out = head(kind::VOID, id, 8 + statement.len() + signature.len());
                put(&mut out, statement);
                put(&mut out, signature);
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
                    entry: fields.bytes(MAX_ENTRY)?,
                    approval: fields.bytes(MAX_APPROVAL)?,
                };
                fields.end()?;
                Self::Accept(Box::new(accept))
            }
            kind::CHAIN_LINK => Self::ChainLink {
                index: u32::from_le_bytes(exact(body)?),
            },
            kind::STATUS | kind::FREEZE | kind::ABORT => {
                exact::<0>(body)?;
                match kind {
                    kind::STATUS => Self::Status,
                    kind::FREEZE => Self::Freeze,
                    _ => Self::Abort,
                }
            }
            kind::READ_PIECE => {
                let mut fields = Fields(body);
                let (snapshot, index) = (fields.array()?, u64::from_le_bytes(fields.array()?));
                fields.end()?;
                Self::ReadPiece { snapshot, index }
            }
            kind::WRITE_PIECE => {
                let mut fields = Fields(body);
                let (snapshot, index) = (fields.array()?, u64::from_le_bytes(fields.array()?));
                let piece = fields.bytes(MAX_PIECE)?;
                fields.end()?;
                Self::WritePiece {
                    snapshot,
                    index,
                    piece,
                }
            }
            kind::SETTLE => {
                let mut fields = Fields(body);
                let (report, vcek) = (fields.bytes(MAX_REPORT)?, fields.bytes(MAX_VCEK_DER)?);
                fields.end()?;
                Self::Settle { report, vcek }
            }
            kind::VOID => {
                let mut fields = Fields(body);
                let (statement, signature) = (fields.bytes(MAX_VOID)?, fields.bytes(MAX_APPROVAL)?);
                fields.end()?;
                Self::Void {
                    statement,
                    signature,
                }
            }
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
            Self::Status(status) => {
                fits(&status.record, MAX_RECORD)?;
                fits(status.series.as_bytes(), MAX_SERIES)?;
                let len = 41 + status.record.len() + status.series.len();
                let mut out = head(kind::STATUS_REPLY, id, len);
                out.push(status.phase as u8);
                put_piece(&mut out, &status.snapshot, status.pieces);
                out.extend_from_slice(&status.bytes.to_le_bytes());
                put(&mut out, &status.record);
                put(&mut out, status.series.as_bytes());
                out
            }
            Self::Piece(piece) => {
                fits(piece, MAX_PIECE)?;
                let mut out = head(kind::PIECE_REPLY, id, 4 + piece.len());
                put(&mut out, piece);
                out
            }
            Self::Done => head(kind::DONE, id, 0),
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
            kind::STATUS_REPLY => {
                let [phase] = fields.array()?;
                let status = Status {
                    phase: Phase::from_code(phase)?,
                    snapshot: fields.array()?,
                    pieces: u64::from_le_bytes(fields.array()?),
                    bytes: u64::from_le_bytes(fields.array()?),
                    record: fields.bytes(MAX_RECORD)?,
                    series: String::from_utf8(fields.bytes(MAX_SERIES)?)
                        .map_err(|_| DecodeError::BadField)?,
                };
                fields.end()?;
                Self::Status(status)
            }
            kind::PIECE_REPLY => {
                let piece = fields.bytes(MAX_PIECE)?;
                fields.end()?;
                Self::Piece(piece)
            }
            kind::DONE => {
                exact::<0>(body)?;
                Self::Done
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
