//! The one question to `triton-kbs-relverify` and its one answer, in the frame format of this
//! crate. The key holder sends a release's `SHA256SUMS`, its Sigstore bundle and the signer
//! that the bundle must name. The verifier answers once and exits.

use crate::{DecodeError, Fields, HEAD_LEN, MAX_FRAME, exact, head, open, put};

pub const VERIFY: u8 = 0x10;
pub const VERDICT: u8 = 0x90;

/// Bounds on the fields of the question.
pub const MAX_NAME: usize = 128;
pub const MAX_SUMS: usize = 8 * 1024;
pub const MAX_BUNDLE: usize = 24 * 1024;

/// The body of the answer: verdict, three SHA-256 hashes and the signed time.
pub const VERDICT_LEN: usize = 1 + 3 * 32 + 8;

const _: () = assert!(HEAD_LEN + 7 * 4 + 5 * MAX_NAME + MAX_SUMS + MAX_BUNDLE <= MAX_FRAME);

/// The release file, its bundle, and the GitHub Actions run that must have signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// `owner/name`.
    pub repository: String,
    /// GitHub's numeric repository ID.
    pub repository_id: String,
    /// The workflow file name under `.github/workflows/`.
    pub workflow: String,
    pub issuer: String,
    pub tag: String,
    pub sums: Vec<u8>,
    pub bundle: Vec<u8>,
}

/// The verifier's answer. A refusal carries the question hash and zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub verified: bool,
    /// SHA-256 of the whole question frame.
    pub question_sha256: [u8; 32],
    /// SHA-256 of the file that the bundle signs.
    pub sums_sha256: [u8; 32],
    /// SHA-256 of the Sigstore trusted root that the verifier used.
    pub root_sha256: [u8; 32],
    /// The earliest signed time of the bundle, in Unix seconds.
    pub signed_time: i64,
}

fn name(fields: &mut Fields<'_>) -> Result<String, DecodeError> {
    let bytes = fields.bytes(MAX_NAME)?;
    let printable = !bytes.is_empty() && bytes.iter().all(|b| (0x21..0x7f).contains(b));
    match String::from_utf8(bytes) {
        Ok(name) if printable => Ok(name),
        _ => Err(DecodeError::BadField),
    }
}

impl Question {
    /// Encodes the question. `None` when a field is over its bound or a name is not printable.
    pub fn encode(&self, id: u32) -> Option<Vec<u8>> {
        let names = [
            &self.repository,
            &self.repository_id,
            &self.workflow,
            &self.issuer,
            &self.tag,
        ];
        let mut out = head(VERIFY, id, 0);
        for name in names {
            let printable = name.bytes().all(|b| (0x21..0x7f).contains(&b));
            if name.is_empty() || name.len() > MAX_NAME || !printable {
                return None;
            }
            put(&mut out, name.as_bytes());
        }
        if self.sums.len() > MAX_SUMS || self.bundle.len() > MAX_BUNDLE {
            return None;
        }
        put(&mut out, &self.sums);
        put(&mut out, &self.bundle);
        Some(out)
    }

    /// Decodes one question frame. Any other byte string is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (kind, id, body) = open(frame)?;
        if kind != VERIFY {
            return Err(DecodeError::UnknownKind(kind));
        }
        let mut fields = Fields(body);
        let question = Self {
            repository: name(&mut fields)?,
            repository_id: name(&mut fields)?,
            workflow: name(&mut fields)?,
            issuer: name(&mut fields)?,
            tag: name(&mut fields)?,
            sums: fields.bytes(MAX_SUMS)?,
            bundle: fields.bytes(MAX_BUNDLE)?,
        };
        fields.end()?;
        Ok((id, question))
    }
}

impl Verdict {
    /// The refusal of the question with this hash.
    pub fn refused(question_sha256: [u8; 32]) -> Self {
        Self {
            verified: false,
            question_sha256,
            sums_sha256: [0; 32],
            root_sha256: [0; 32],
            signed_time: 0,
        }
    }

    pub fn encode(&self, id: u32) -> Vec<u8> {
        let mut out = head(VERDICT, id, VERDICT_LEN);
        out.push(u8::from(self.verified));
        out.extend_from_slice(&self.question_sha256);
        out.extend_from_slice(&self.sums_sha256);
        out.extend_from_slice(&self.root_sha256);
        out.extend_from_slice(&self.signed_time.to_le_bytes());
        out
    }

    /// Decodes one answer frame of exactly [`VERDICT_LEN`] body bytes. A refusal with a value
    /// in a field after the question hash is an error.
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), DecodeError> {
        let (kind, id, body) = open(frame)?;
        if kind != VERDICT {
            return Err(DecodeError::UnknownKind(kind));
        }
        let body: [u8; VERDICT_LEN] = exact(body)?;
        let hash = |at: usize| {
            let mut out = [0u8; 32];
            out.copy_from_slice(&body[at..at + 32]);
            out
        };
        let mut time = [0u8; 8];
        time.copy_from_slice(&body[97..]);
        let verdict = Self {
            verified: match body[0] {
                0 => false,
                1 => true,
                _ => return Err(DecodeError::BadField),
            },
            question_sha256: hash(1),
            sums_sha256: hash(33),
            root_sha256: hash(65),
            signed_time: i64::from_le_bytes(time),
        };
        if !verdict.verified && verdict != Self::refused(verdict.question_sha256) {
            return Err(DecodeError::BadField);
        }
        if verdict.verified && verdict.signed_time <= 0 {
            return Err(DecodeError::BadField);
        }
        Ok((id, verdict))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question() -> Question {
        Question {
            repository: "owner/name".into(),
            repository_id: "1".into(),
            workflow: "release.yml".into(),
            issuer: "https://issuer.example".into(),
            tag: "kbs-v1.2.3".into(),
            sums: b"sums".to_vec(),
            bundle: b"{}".to_vec(),
        }
    }

    fn verdict() -> Verdict {
        Verdict {
            verified: true,
            question_sha256: [1; 32],
            sums_sha256: [2; 32],
            root_sha256: [3; 32],
            signed_time: 1_700_000_000,
        }
    }

    #[test]
    fn questions_round_trip_and_stay_in_bounds() {
        let frame = question().encode(7).unwrap();
        assert_eq!(Question::decode(&frame).unwrap(), (7, question()));
        let full = Question {
            repository: "r".repeat(MAX_NAME),
            repository_id: "1".repeat(MAX_NAME),
            workflow: "w".repeat(MAX_NAME),
            issuer: "i".repeat(MAX_NAME),
            tag: "t".repeat(MAX_NAME),
            sums: vec![0; MAX_SUMS],
            bundle: vec![0; MAX_BUNDLE],
        };
        let frame = full.encode(1).unwrap();
        assert!(frame.len() <= MAX_FRAME);
        assert_eq!(Question::decode(&frame).unwrap().1, full);
        for big in [
            Question {
                sums: vec![0; MAX_SUMS + 1],
                ..question()
            },
            Question {
                bundle: vec![0; MAX_BUNDLE + 1],
                ..question()
            },
            Question {
                tag: "t".repeat(MAX_NAME + 1),
                ..question()
            },
            Question {
                tag: String::new(),
                ..question()
            },
            Question {
                workflow: "a b".into(),
                ..question()
            },
            Question {
                repository: "a\n".into(),
                ..question()
            },
        ] {
            assert_eq!(big.encode(1), None);
        }
    }

    #[test]
    fn malformed_questions_are_refused() {
        let frame = question().encode(7).unwrap();
        for len in 0..frame.len() {
            assert!(Question::decode(&frame[..len]).is_err(), "{len}");
        }
        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(Question::decode(&trailing), Err(DecodeError::Trailing));
        let mut kind = frame.clone();
        kind[1] = crate::kind::GRANT;
        assert!(Question::decode(&kind).is_err());
        let mut version = frame.clone();
        version[0] = 2;
        assert_eq!(Question::decode(&version), Err(DecodeError::Version(2)));
        // A field length over its bound, and a name with a space.
        let mut long = frame.clone();
        long[HEAD_LEN..HEAD_LEN + 4].copy_from_slice(&(MAX_NAME as u32 + 1).to_le_bytes());
        assert_eq!(Question::decode(&long), Err(DecodeError::FieldTooLong));
        let mut space = frame;
        space[HEAD_LEN + 4] = b' ';
        assert_eq!(Question::decode(&space), Err(DecodeError::BadField));
        assert_eq!(
            Question::decode(&vec![0; MAX_FRAME + 1]),
            Err(DecodeError::Oversized)
        );
    }

    #[test]
    fn verdicts_round_trip() {
        let frame = verdict().encode(9);
        assert_eq!(frame.len(), HEAD_LEN + VERDICT_LEN);
        assert_eq!(Verdict::decode(&frame).unwrap(), (9, verdict()));
        let refused = Verdict::refused([5; 32]);
        assert_eq!(Verdict::decode(&refused.encode(9)).unwrap(), (9, refused));
    }

    #[test]
    fn malformed_verdicts_are_refused() {
        let frame = verdict().encode(9);
        for len in 0..frame.len() {
            assert!(Verdict::decode(&frame[..len]).is_err(), "{len}");
        }
        let mut trailing = frame.clone();
        trailing.push(0);
        assert_eq!(Verdict::decode(&trailing), Err(DecodeError::Trailing));
        let mut kind = frame.clone();
        kind[1] = VERIFY;
        assert!(Verdict::decode(&kind).is_err());
        let mut two = frame.clone();
        two[HEAD_LEN] = 2;
        assert_eq!(Verdict::decode(&two), Err(DecodeError::BadField));
        // A refusal that carries a hash or a time, and an approval without a time.
        let mut refused = frame.clone();
        refused[HEAD_LEN] = 0;
        assert_eq!(Verdict::decode(&refused), Err(DecodeError::BadField));
        let no_time = Verdict {
            signed_time: 0,
            ..verdict()
        };
        assert_eq!(
            Verdict::decode(&no_time.encode(1)),
            Err(DecodeError::BadField)
        );
        let past = Verdict {
            signed_time: -1,
            ..verdict()
        };
        assert_eq!(Verdict::decode(&past.encode(1)), Err(DecodeError::BadField));
    }
}
