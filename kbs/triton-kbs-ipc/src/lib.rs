//! The messages between `triton-kbs-keyd` (the key holder) and `triton-kbs-front` (the public
//! TLS server), over one `SOCK_SEQPACKET` socket pair. One frame is one packet.
//!
//! Frame: `version u8 | dir u8 | id u32 LE | postcard body`. Every variable-length field is
//! checked against a fixed bound after decoding, and trailing bytes are refused.

mod channel;

use serde::{Deserialize, Serialize};

pub use channel::Channel;

/// The protocol version in every frame.
pub const VERSION: u8 = 3;
/// The largest frame in either direction.
pub const MAX_FRAME: usize = 96 * 1024;
/// The frame head: version, direction and id.
pub const HEAD_LEN: usize = 6;

const DIR_REQUEST: u8 = 0;
const DIR_RESPONSE: u8 = 1;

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

/// Bounds on the byte strings of a handoff.
pub const MAX_VCEK_DER: usize = 4 * 1024;
pub const MAX_SEALED: usize = 1024;
pub const MAX_DOCUMENT: usize = 64 * 1024;
pub const MAX_SIGNATURE: usize = 96;
/// The digest of the encrypted data: SHA-384.
pub const DIGEST_LEN: usize = 48;

/// The third argument of a front in receive mode, after its two descriptors.
pub const RECEIVE_ARG: &str = "receive";
/// The ID of one snapshot of the data that a handoff moves.
pub const SNAPSHOT_LEN: usize = 16;
/// The longest encrypted piece of a snapshot: 32 KiB and the tag.
pub const MAX_PIECE: usize = 32 * 1024 + 16;

// Worst-case postcard overhead is 1-byte tag + 3-byte varint per variable field (<= 4 bytes each).
const _: () = assert!(
    HEAD_LEN
        + 16
        + DIGEST_LEN
        + PUBLIC_KEY_LEN
        + MAX_REPORT
        + MAX_VCEK_DER
        + MAX_DOCUMENT
        + MAX_SIGNATURE
        <= MAX_FRAME
);
const _: () = assert!(
    HEAD_LEN + 20 + MAX_SEALED + MAX_REPORT + MAX_VCEK_DER + MAX_DOCUMENT + MAX_SIGNATURE
        <= MAX_FRAME
);
const _: () = assert!(HEAD_LEN + SNAPSHOT_LEN + 10 + 4 + MAX_PIECE <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 12 + MAX_LEAF + MAX_CA + MAX_BINDING <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 8 + MAX_REPORT + MAX_VCEK_PEM <= MAX_FRAME);
const _: () = assert!(HEAD_LEN + 4 + MAX_GENESIS <= MAX_FRAME);

/// Why a frame does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Shorter than its message requires.
    Truncated,
    /// Longer than [`MAX_FRAME`].
    Oversized,
    /// Not [`VERSION`].
    Version(u8),
    /// A byte string longer than its bound.
    FieldTooLong,
    /// Bytes after the last field.
    Trailing,
    /// Wrong direction byte, unknown variant, or invalid postcard encoding.
    Malformed,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated frame"),
            Self::Oversized => write!(f, "frame over {MAX_FRAME} bytes"),
            Self::Version(v) => write!(f, "version {v}"),
            Self::FieldTooLong => write!(f, "field over its bound"),
            Self::Trailing => write!(f, "trailing bytes"),
            Self::Malformed => write!(f, "malformed frame"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Serde adapter for fixed-size byte arrays larger than 32 bytes (encoded as raw fixed bytes).
mod fixed_bytes {
    use serde::de::{SeqAccess, Visitor};
    use serde::ser::SerializeTuple as _;
    use serde::{Deserializer, Serializer};

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let mut tup = s.serialize_tuple(N)?;
        for b in bytes {
            tup.serialize_element(b)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        struct Fixed<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for Fixed<N> {
            type Value = [u8; N];
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{N} bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; N], A::Error> {
                let mut out = [0u8; N];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_tuple(N, Fixed::<N>)
    }
}

thread_local! {
    static FIELD_TOO_LONG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Serde adapter for length-bounded byte strings. Uses `deserialize_bytes` to borrow the slice in
/// O(1) and reject fields over `MAX` before copying or allocating.
mod bounded_bytes {
    use serde::de::Visitor;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub struct Bounded<const MAX: usize>;

    impl<const MAX: usize> Bounded<MAX> {
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            struct BytesVisitor<const MAX: usize>;
            impl<'de, const MAX: usize> Visitor<'de> for BytesVisitor<MAX> {
                type Value = Vec<u8>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    write!(f, "at most {MAX} bytes")
                }
                fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                    if v.len() > MAX {
                        super::FIELD_TOO_LONG.set(true);
                        return Err(E::custom("field over its bound"));
                    }
                    Ok(v.to_vec())
                }
            }
            d.deserialize_bytes(BytesVisitor::<MAX>)
        }
    }
}

/// What the front asks of the key holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Issue the RA-TLS leaf for this public key. The key holder builds every other field.
    IssueLeaf {
        #[serde(with = "fixed_bytes")]
        public_key: [u8; PUBLIC_KEY_LEN],
    },
    /// A fresh report over this nonce and the binding doc of the issued leaf.
    Evidence { nonce: [u8; NONCE_LEN] },
    /// The static documents: the genesis doc.
    Documents,
    /// A receiver's offer, for the sender to check and answer.
    Grant(Box<(Offer, Document)>),
    /// This receiver's offer for the data that it holds.
    Offer,
    /// A sender's grant, for the receiver to check and open.
    Accept(Box<(Granted, Document)>),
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
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_PIECE>::deserialize"
        )]
        piece: Vec<u8>,
    },
}

/// Where a VM is in a handoff.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// It holds the identity and takes writes.
    #[default]
    Serving = 1,
    /// It holds the identity, the writes are stopped and a snapshot is ready.
    Frozen = 2,
    /// It gave the identity away and takes no write again. It may grant once more.
    Granted = 3,
    /// Its disk waits for an identity.
    Receiving = 4,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Self::Serving => "serving",
            Self::Frozen => "frozen",
            Self::Granted => "granted",
            Self::Receiving => "receiving",
        }
    }
}

/// The answer to [`Request::Status`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub phase: Phase,
    /// The snapshot of a sender whose data is frozen, or the one whose pieces a receiver holds.
    pub snapshot: [u8; SNAPSHOT_LEN],
    /// The pieces of the snapshot, or the pieces that a receiver holds.
    pub pieces: u64,
    /// The free bytes that a receiver needs for the data. For a receiver, those that it has.
    pub bytes: u64,
}

/// What a receiver offers. Its report binds the digest and the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    /// The SHA-384 of the encrypted data that it holds.
    #[serde(with = "fixed_bytes")]
    pub data: [u8; DIGEST_LEN],
    /// Its HPKE key.
    #[serde(with = "fixed_bytes")]
    pub key: [u8; PUBLIC_KEY_LEN],
    /// The raw report and the DER VCEK that signs it.
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_REPORT>::deserialize"
    )]
    pub report: Vec<u8>,
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_VCEK_DER>::deserialize"
    )]
    pub vcek: Vec<u8>,
}

/// What a sender grants. Its report binds the sealed bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Granted {
    /// The HPKE encapsulated key, then the ciphertext.
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_SEALED>::deserialize"
    )]
    pub sealed: Vec<u8>,
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_REPORT>::deserialize"
    )]
    pub report: Vec<u8>,
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_VCEK_DER>::deserialize"
    )]
    pub vcek: Vec<u8>,
}

/// The signed part of the trust document and its raw signature. Both are empty for a handoff
/// between two VMs of one build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_DOCUMENT>::deserialize"
    )]
    pub json: Vec<u8>,
    #[serde(
        serialize_with = "bounded_bytes::serialize",
        deserialize_with = "bounded_bytes::Bounded::<MAX_SIGNATURE>::deserialize"
    )]
    pub signature: Vec<u8>,
}

/// Why the key holder refuses a request that decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The handoff checks refuse the other VM or the trust document.
    Denied = 8,
}

/// What the key holder answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    /// The leaf and CA certificates (DER) and the canonical binding doc that the leaf's report binds.
    Leaf {
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_LEAF>::deserialize"
        )]
        leaf: Vec<u8>,
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_CA>::deserialize"
        )]
        ca: Vec<u8>,
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_BINDING>::deserialize"
        )]
        binding: Vec<u8>,
    },
    /// A raw report and the PEM VCEK that signs it.
    Evidence {
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_REPORT>::deserialize"
        )]
        report: Vec<u8>,
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_VCEK_PEM>::deserialize"
        )]
        vcek_pem: Vec<u8>,
    },
    /// The genesis doc as stored.
    Documents {
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_GENESIS>::deserialize"
        )]
        genesis: Vec<u8>,
    },
    Granted(Granted),
    Offer(Offer),
    Status(Status),
    /// One encrypted piece of the snapshot.
    Piece(
        #[serde(
            serialize_with = "bounded_bytes::serialize",
            deserialize_with = "bounded_bytes::Bounded::<MAX_PIECE>::deserialize"
        )]
        Vec<u8>,
    ),
    /// The request was carried out.
    Done,
    Refused(Refusal),
}

fn check_len(field: &[u8], max: usize) -> Result<(), DecodeError> {
    if field.len() <= max {
        Ok(())
    } else {
        Err(DecodeError::FieldTooLong)
    }
}

impl Offer {
    fn validate(&self) -> Result<(), DecodeError> {
        check_len(&self.report, MAX_REPORT)?;
        check_len(&self.vcek, MAX_VCEK_DER)
    }
}

impl Granted {
    fn validate(&self) -> Result<(), DecodeError> {
        check_len(&self.sealed, MAX_SEALED)?;
        check_len(&self.report, MAX_REPORT)?;
        check_len(&self.vcek, MAX_VCEK_DER)
    }
}

impl Document {
    fn validate(&self) -> Result<(), DecodeError> {
        check_len(&self.json, MAX_DOCUMENT)?;
        check_len(&self.signature, MAX_SIGNATURE)
    }
}

fn encode_frame<T: Serialize>(dir: u8, id: u32, value: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD_LEN + 64);
    out.push(VERSION);
    out.push(dir);
    out.extend_from_slice(&id.to_le_bytes());
    let body = postcard::to_stdvec(value).expect("in-memory postcard encode");
    out.extend_from_slice(&body);
    out
}

fn decode_frame<'a, T: Serialize + Deserialize<'a>>(
    frame: &'a [u8],
    expected_dir: u8,
) -> Result<(u32, T), DecodeError> {
    if frame.len() > MAX_FRAME {
        return Err(DecodeError::Oversized);
    }
    let Some((&[version, dir, a, b, c, d], body)) = frame.split_first_chunk::<HEAD_LEN>() else {
        return Err(DecodeError::Truncated);
    };
    if version != VERSION {
        return Err(DecodeError::Version(version));
    }
    if dir != expected_dir {
        return Err(DecodeError::Malformed);
    }
    FIELD_TOO_LONG.set(false);
    let (msg, rest) = postcard::take_from_bytes::<T>(body).map_err(|e| {
        let too_long = FIELD_TOO_LONG.replace(false);
        match e {
            postcard::Error::DeserializeUnexpectedEnd => DecodeError::Truncated,
            postcard::Error::SerdeDeCustom if too_long => DecodeError::FieldTooLong,
            _ => DecodeError::Malformed,
        }
    })?;
    if !rest.is_empty() {
        return Err(DecodeError::Trailing);
    }
    // Enforce strict canonical postcard encoding (rejects non-canonical overlong varints).
    let canonical = postcard::to_stdvec(&msg).map_err(|_| DecodeError::Malformed)?;
    if canonical.as_slice() != body {
        return Err(DecodeError::Malformed);
    }
    Ok((u32::from_le_bytes([a, b, c, d]), msg))
}

/// The request id of a frame whose head is whole, for the refusal of a frame that does not decode.
pub fn frame_id(frame: &[u8]) -> u32 {
    match frame.get(2..HEAD_LEN) {
        Some(&[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

impl Request {
    fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::IssueLeaf { .. }
            | Self::Evidence { .. }
            | Self::Documents
            | Self::Offer
            | Self::Status
            | Self::Freeze
            | Self::Abort
            | Self::ReadPiece { .. } => Ok(()),
            Self::Grant(req) => {
                req.0.validate()?;
                req.1.validate()
            }
            Self::Accept(req) => {
                req.0.validate()?;
                req.1.validate()
            }
            Self::WritePiece { piece, .. } => check_len(piece, MAX_PIECE),
        }
    }

    /// Encodes request `id`. `None` when a field is over its bound.
    pub fn encode(&self, id: u32) -> Option<Vec<u8>> {
        self.validate().ok()?;
        let frame = encode_frame(DIR_REQUEST, id, self);
        (frame.len() <= MAX_FRAME).then_some(frame)
    }

    /// Whether every field is within its bound. The decoder refuses a frame with one that is not.
    pub fn fits(&self) -> bool {
        self.validate().is_ok()
    }

    /// Decodes one request frame into its id and message. Any other byte string is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (id, request) = decode_frame::<Self>(frame, DIR_REQUEST)?;
        request.validate()?;
        Ok((id, request))
    }
}

impl Response {
    fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Leaf { leaf, ca, binding } => {
                check_len(leaf, MAX_LEAF)?;
                check_len(ca, MAX_CA)?;
                check_len(binding, MAX_BINDING)
            }
            Self::Evidence { report, vcek_pem } => {
                check_len(report, MAX_REPORT)?;
                check_len(vcek_pem, MAX_VCEK_PEM)
            }
            Self::Documents { genesis } => check_len(genesis, MAX_GENESIS),
            Self::Granted(g) => g.validate(),
            Self::Offer(o) => o.validate(),
            Self::Status(_) | Self::Done | Self::Refused(_) => Ok(()),
            Self::Piece(piece) => check_len(piece, MAX_PIECE),
        }
    }

    /// Encodes the answer to request `id`. `None` when a field is over its bound.
    pub fn encode(&self, id: u32) -> Option<Vec<u8>> {
        self.validate().ok()?;
        let frame = encode_frame(DIR_RESPONSE, id, self);
        (frame.len() <= MAX_FRAME).then_some(frame)
    }

    /// Decodes one answer frame into its id and message. Any other byte string is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (id, response) = decode_frame::<Self>(frame, DIR_RESPONSE)?;
        response.validate()?;
        Ok((id, response))
    }
}

#[cfg(test)]
mod tests;
