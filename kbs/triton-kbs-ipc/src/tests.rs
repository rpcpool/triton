//! The decoder against malformed, truncated and oversized frames, and seeded random frames.

use super::*;

fn requests() -> Vec<Request> {
    let mut key = [0u8; PUBLIC_KEY_LEN];
    key[0] = 4;
    key[PUBLIC_KEY_LEN - 1] = 0xfe;
    vec![
        Request::IssueLeaf { public_key: key },
        Request::Evidence {
            nonce: [0x6e; NONCE_LEN],
        },
        Request::Documents,
        Request::HandoffNonce,
        Request::Grant(Box::new(Grant {
            offer: b"{}".to_vec(),
            report: vec![3; 1184],
            vcek: vec![4; 1400],
            ..Grant::default()
        })),
        Request::Grant(Box::new(full_grant())),
        Request::Offer {
            genesis_id: [0x1d; GENESIS_ID_LEN],
            nonce: [0x4e; NONCE_LEN],
        },
        Request::Accept(Box::new(Accept {
            record: b"{}".to_vec(),
            report: vec![3; 1184],
            vcek: vec![4; 1400],
            sealed: vec![5; 297],
            ..Accept::default()
        })),
        Request::Accept(Box::new(Accept {
            record: vec![1; MAX_RECORD],
            report: vec![2; MAX_REPORT],
            vcek: vec![3; MAX_VCEK_DER],
            sealed: vec![4; MAX_SEALED],
            entry: vec![6; MAX_ENTRY],
            approval: vec![5; MAX_APPROVAL],
        })),
        Request::ChainLink { index: 0 },
        Request::ChainLink { index: u32::MAX },
        Request::Status,
        Request::Freeze,
        Request::Abort,
        Request::ReadPiece {
            snapshot: [0x5a; SNAPSHOT_LEN],
            index: 1,
        },
        Request::WritePiece {
            snapshot: [0x5a; SNAPSHOT_LEN],
            index: u64::MAX,
            piece: vec![7; MAX_PIECE],
        },
        Request::Settle {
            report: vec![2; MAX_REPORT],
            vcek: vec![3; MAX_VCEK_DER],
        },
        Request::Void {
            statement: vec![1; MAX_VOID],
            signature: vec![2; MAX_APPROVAL],
        },
    ]
}

fn full_grant() -> Grant {
    Grant {
        offer: vec![1; MAX_OFFER],
        report: vec![2; MAX_REPORT],
        vcek: vec![3; MAX_VCEK_DER],
        entry: vec![4; MAX_ENTRY],
        approval: vec![5; MAX_APPROVAL],
    }
}

fn responses() -> Vec<Response> {
    vec![
        Response::Leaf {
            leaf: vec![1; 9000],
            ca: vec![2; 400],
            binding: b"{\"v\":1}".to_vec(),
        },
        Response::Leaf {
            leaf: vec![],
            ca: vec![],
            binding: vec![],
        },
        Response::Leaf {
            leaf: vec![7; MAX_LEAF],
            ca: vec![8; MAX_CA],
            binding: vec![9; MAX_BINDING],
        },
        Response::Evidence {
            report: vec![3; 1184],
            vcek_pem: b"-----BEGIN CERTIFICATE-----\n".to_vec(),
        },
        Response::Evidence {
            report: vec![3; MAX_REPORT],
            vcek_pem: vec![4; MAX_VCEK_PEM],
        },
        Response::Documents {
            genesis: vec![5; MAX_GENESIS],
        },
        Response::Documents { genesis: vec![] },
        Response::Refused(Refusal::Malformed),
        Response::Refused(Refusal::Unsupported),
        Response::Refused(Refusal::Busy),
        Response::Refused(Refusal::Failed),
        Response::Refused(Refusal::AlreadyIssued),
        Response::Refused(Refusal::NoLeaf),
        Response::Refused(Refusal::BadKey),
        Response::Refused(Refusal::Denied),
        Response::Refused(Refusal::Spent),
        Response::HandoffNonce {
            nonce: [0x4e; NONCE_LEN],
        },
        Response::Grant {
            record: b"{}".to_vec(),
            report: vec![3; 1184],
            vcek: vec![4; 1400],
            sealed: vec![5; 97 + 200],
        },
        Response::Grant {
            record: vec![1; MAX_RECORD],
            report: vec![2; MAX_REPORT],
            vcek: vec![3; MAX_VCEK_DER],
            sealed: vec![4; MAX_SEALED],
        },
        Response::Offer {
            offer: vec![1; MAX_OFFER],
            report: vec![2; MAX_REPORT],
            vcek: vec![3; MAX_VCEK_DER],
        },
        Response::Status(Status::default()),
        Response::Status(Status {
            phase: Phase::Receiving,
            snapshot: [0x5a; SNAPSHOT_LEN],
            pieces: 9,
            bytes: u64::MAX,
            record: vec![1; MAX_RECORD],
            series: "a".repeat(MAX_SERIES),
        }),
        Response::Piece(vec![7; MAX_PIECE]),
        Response::Done,
        Response::ChainLink {
            genesis: [0; GENESIS_HASH_LEN],
            count: 0,
            link: Vec::new(),
        },
        Response::ChainLink {
            genesis: [0x6e; GENESIS_HASH_LEN],
            count: 3,
            link: vec![9; MAX_LINK],
        },
    ]
}

/// Every valid frame of both directions.
fn frames() -> Vec<Vec<u8>> {
    let mut frames: Vec<Vec<u8>> = requests().iter().map(|r| r.encode(7)).collect();
    frames.extend(responses().iter().map(|r| r.encode(7).unwrap()));
    frames
}

/// A decoded frame encodes back to the same bytes, so each message has one encoding.
fn check(frame: &[u8]) {
    if let Ok((id, request)) = Request::decode(frame) {
        assert_eq!(request.encode(id), frame);
    }
    if let Ok((id, response)) = Response::decode(frame) {
        assert_eq!(response.encode(id).unwrap(), frame);
    }
}

#[test]
fn every_message_round_trips_with_its_id() {
    for id in [0, 1, 0x0102_0304, u32::MAX] {
        for request in requests() {
            let frame = request.encode(id);
            assert!(frame.len() <= MAX_FRAME);
            assert_eq!(Request::decode(&frame), Ok((id, request)));
            assert_eq!(frame_id(&frame), id);
        }
        for response in responses() {
            let frame = response.encode(id).unwrap();
            assert!(frame.len() <= MAX_FRAME);
            assert_eq!(Response::decode(&frame), Ok((id, response)));
        }
    }
}

#[test]
fn the_frame_sizes_are_fixed_for_requests() {
    let sizes: Vec<usize> = requests().iter().map(|r| r.encode(0).len()).collect();
    assert_eq!(
        sizes[..4],
        [HEAD_LEN + 97, HEAD_LEN + 32, HEAD_LEN, HEAD_LEN]
    );
    assert!(sizes.iter().all(|size| *size <= MAX_FRAME));
}

#[test]
fn a_grant_field_over_its_bound_never_decodes() {
    assert!(full_grant().fits());
    assert!(full_grant().is_upgrade());
    assert!(!Grant::default().is_upgrade());
    type Field = fn(&mut Grant) -> &mut Vec<u8>;
    let fields: [Field; 5] = [
        |g| &mut g.offer,
        |g| &mut g.report,
        |g| &mut g.vcek,
        |g| &mut g.entry,
        |g| &mut g.approval,
    ];
    for (i, field) in fields.iter().enumerate() {
        let mut grant = Grant::default();
        field(&mut grant).push(1);
        assert_eq!(grant.is_upgrade(), i >= 3, "field {i}");
        let mut grant = full_grant();
        field(&mut grant).push(0);
        assert!(!grant.fits(), "field {i}");
        let frame = Request::Grant(Box::new(grant)).encode(1);
        assert!(Request::decode(&frame).is_err(), "field {i}");
    }
}

#[test]
fn every_truncation_fails() {
    for frame in frames() {
        for len in 0..frame.len() {
            let cut = &frame[..len];
            assert!(Request::decode(cut).is_err(), "{len} of {}", frame.len());
            assert!(Response::decode(cut).is_err(), "{len} of {}", frame.len());
        }
    }
    assert_eq!(Request::decode(&[]), Err(DecodeError::Truncated));
    assert_eq!(Request::decode(&[VERSION]), Err(DecodeError::Truncated));
    assert_eq!(
        Request::decode(&[VERSION, kind::EVIDENCE, 0, 0, 0, 0]),
        Err(DecodeError::Truncated)
    );
    assert_eq!(frame_id(&[VERSION, kind::EVIDENCE, 1]), 0);
}

#[test]
fn trailing_bytes_fail() {
    for mut frame in frames() {
        frame.push(0);
        assert!(Request::decode(&frame).is_err());
        assert!(Response::decode(&frame).is_err());
    }
    let mut frame = Request::Documents.encode(1);
    frame.push(0);
    assert_eq!(Request::decode(&frame), Err(DecodeError::Trailing));
    let mut frame = Response::Refused(Refusal::Busy).encode(1).unwrap();
    frame.push(0);
    assert_eq!(Response::decode(&frame), Err(DecodeError::Trailing));
}

#[test]
fn oversized_frames_and_fields_fail() {
    let big = vec![VERSION; MAX_FRAME + 1];
    assert_eq!(Request::decode(&big), Err(DecodeError::Oversized));
    assert_eq!(Response::decode(&big), Err(DecodeError::Oversized));
    // A frame of the largest size with a request kind is still not a request.
    let mut full = vec![0u8; MAX_FRAME];
    full[0] = VERSION;
    for k in [kind::ISSUE_LEAF, kind::EVIDENCE, kind::DOCUMENTS] {
        full[1] = k;
        assert_eq!(Request::decode(&full), Err(DecodeError::Trailing));
    }
    // A length over the field bound fails before any byte of the field is read.
    for (k, max) in [
        (kind::LEAF, MAX_LEAF),
        (kind::EVIDENCE_REPLY, MAX_REPORT),
        (kind::DOCUMENTS_REPLY, MAX_GENESIS),
    ] {
        for len in [max as u32 + 1, u32::MAX] {
            let mut frame = vec![VERSION, k, 0, 0, 0, 0];
            frame.extend_from_slice(&len.to_le_bytes());
            frame.resize(MAX_FRAME, 0);
            assert_eq!(Response::decode(&frame), Err(DecodeError::FieldTooLong));
        }
        // A length within the bound but past the end of the frame.
        let mut frame = vec![VERSION, k, 0, 0, 0, 0];
        frame.extend_from_slice(&(max as u32).to_le_bytes());
        frame.extend_from_slice(&[0; 16]);
        assert_eq!(Response::decode(&frame), Err(DecodeError::Truncated));
    }
    // The encoder refuses a field over its bound.
    assert!(
        Response::Documents {
            genesis: vec![0; MAX_GENESIS + 1]
        }
        .encode(0)
        .is_none()
    );
    assert!(
        Response::Leaf {
            leaf: vec![0; MAX_LEAF + 1],
            ca: vec![],
            binding: vec![]
        }
        .encode(0)
        .is_none()
    );
    assert!(
        Response::Evidence {
            report: vec![],
            vcek_pem: vec![0; MAX_VCEK_PEM + 1]
        }
        .encode(0)
        .is_none()
    );
}

#[test]
fn only_the_defined_kinds_and_version_decode() {
    for version in 0..=u8::MAX {
        let mut frame = Request::Documents.encode(0);
        frame[0] = version;
        let got = Request::decode(&frame);
        if version == VERSION {
            assert!(got.is_ok());
        } else {
            assert_eq!(got, Err(DecodeError::Version(version)));
        }
    }
    for k in 0..=u8::MAX {
        // Each body length that some kind accepts, so only the kind decides.
        // 65 bytes is a P-256 point, which no kind accepts.
        for body in [0, 1, 4, 8, 20, 24, 28, NONCE_LEN, 48, 65, PUBLIC_KEY_LEN] {
            let mut frame = vec![VERSION, k, 0, 0, 0, 0];
            frame.resize(HEAD_LEN + body, 0);
            let request = Request::decode(&frame);
            match k {
                kind::ISSUE_LEAF => assert_eq!(request.is_ok(), body == PUBLIC_KEY_LEN),
                kind::EVIDENCE => assert_eq!(request.is_ok(), body == NONCE_LEN),
                kind::DOCUMENTS => assert_eq!(request.is_ok(), body == 0),
                kind::HANDOFF_NONCE => assert_eq!(request.is_ok(), body == 0),
                kind::GRANT => assert_eq!(request.is_ok(), body == 20),
                kind::OFFER => assert_eq!(request.is_ok(), body == GENESIS_ID_LEN + NONCE_LEN),
                kind::ACCEPT => assert_eq!(request.is_ok(), body == 24),
                kind::CHAIN_LINK => assert_eq!(request.is_ok(), body == 4),
                kind::STATUS | kind::FREEZE | kind::ABORT => {
                    assert_eq!(request.is_ok(), body == 0);
                }
                kind::READ_PIECE => assert_eq!(request.is_ok(), body == SNAPSHOT_LEN + 8),
                kind::WRITE_PIECE => assert_eq!(request.is_ok(), body == SNAPSHOT_LEN + 12),
                kind::SETTLE | kind::VOID => assert_eq!(request.is_ok(), body == 8),
                _ => assert_eq!(request, Err(DecodeError::UnknownKind(k))),
            }
            let known = [
                kind::LEAF,
                kind::EVIDENCE_REPLY,
                kind::DOCUMENTS_REPLY,
                kind::HANDOFF_NONCE_REPLY,
                kind::GRANT_REPLY,
                kind::OFFER_REPLY,
                kind::STATUS_REPLY,
                kind::PIECE_REPLY,
                kind::DONE,
                kind::CHAIN_LINK_REPLY,
                kind::REFUSED,
            ];
            if !known.contains(&k) {
                assert_eq!(Response::decode(&frame), Err(DecodeError::UnknownKind(k)));
            }
        }
    }
    // A request is never an answer and an answer is never a request.
    for request in requests() {
        assert!(Response::decode(&request.encode(1)).is_err());
    }
    for response in responses() {
        assert!(Request::decode(&response.encode(1).unwrap()).is_err());
    }
}

#[test]
fn only_the_defined_refusals_decode() {
    for code in 0..=u8::MAX {
        let frame = [VERSION, kind::REFUSED, 0, 0, 0, 0, code];
        match Response::decode(&frame) {
            Ok((0, Response::Refused(why))) => assert_eq!(why as u8, code),
            Err(DecodeError::UnknownRefusal(c)) => {
                assert_eq!(c, code);
                assert!(!(1..=9).contains(&code));
            }
            other => panic!("{other:?}"),
        }
    }
}

/// xorshift64*, seeded: the random frames are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn random_bytes_never_decode_to_a_second_encoding() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..200_000 {
        let len = rng.below(96);
        let mut frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Half of the frames carry a valid version and a kind near the defined ones.
        if len >= 2 && rng.below(2) == 0 {
            frame[0] = VERSION;
            frame[1] = [1, 2, 3, 4, 5, 6, 0x80, 0x81, 0x82, 0x83, 0x84, 0xff][rng.below(12)];
        }
        check(&frame);
    }
}

#[test]
fn mutated_frames_never_decode_to_a_second_encoding() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let valid = frames();
    for round in 0..40_000 {
        let mut frame = valid[round % valid.len()].clone();
        for _ in 0..=rng.below(3) {
            match rng.below(5) {
                0 if !frame.is_empty() => {
                    let at = rng.below(frame.len());
                    frame[at] ^= 1 << rng.below(8);
                }
                1 if !frame.is_empty() => {
                    let at = rng.below(frame.len());
                    frame[at] = rng.next() as u8;
                }
                2 => frame.truncate(rng.below(frame.len() + 1)),
                3 => {
                    let extra = rng.below(64);
                    frame.extend((0..extra).map(|_| rng.next() as u8));
                }
                _ if frame.len() > HEAD_LEN + 4 => {
                    // Overwrite a length field with a boundary value.
                    let at = HEAD_LEN + rng.below(frame.len() - HEAD_LEN - 3);
                    let lens = [0, 1, MAX_CA as u32, MAX_LEAF as u32 + 1, u32::MAX];
                    frame[at..at + 4].copy_from_slice(&lens[rng.below(5)].to_le_bytes());
                }
                _ => {}
            }
        }
        check(&frame);
    }
}

fn pair() -> (Channel, Channel) {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    let mut fds = [0; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC;
    // SAFETY: socketpair writes two descriptors into the live array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) },
        0
    );
    // SAFETY: both descriptors are new and owned here.
    let ends = fds.map(|fd| Channel::new(unsafe { OwnedFd::from_raw_fd(fd) }));
    let [a, b] = ends;
    (a, b)
}

#[test]
fn the_channel_keeps_frame_boundaries_and_reports_a_closed_peer() {
    let (a, b) = pair();
    let first = Request::Documents.encode(1);
    let second = Request::Evidence { nonce: [9; 32] }.encode(2);
    a.send(&first).unwrap();
    a.send(&second).unwrap();
    assert_eq!(b.recv().unwrap().unwrap(), first);
    assert_eq!(b.recv().unwrap().unwrap(), second);
    let largest = vec![VERSION; MAX_FRAME];
    a.send(&largest).unwrap();
    assert_eq!(b.recv().unwrap().unwrap(), largest);
    // The channel sends no empty frame and no frame over the bound.
    assert!(a.send(&[]).is_err());
    assert!(a.send(&vec![0; MAX_FRAME + 1]).is_err());
    drop(a);
    assert!(b.recv().unwrap().is_none());
    assert!(b.send(&first).is_err());
}

#[test]
fn a_packet_over_the_bound_is_received_as_oversized() {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::net::UnixDatagram;
    let mut fds = [0; 2];
    // SAFETY: socketpair writes two descriptors into the live array.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) },
        0
    );
    // SAFETY: both descriptors are new and owned here.
    let raw = UnixDatagram::from(unsafe { OwnedFd::from_raw_fd(fds[0]) });
    // SAFETY: as above.
    let b = Channel::new(unsafe { OwnedFd::from_raw_fd(fds[1]) });
    raw.send(&vec![VERSION; MAX_FRAME + 4096]).unwrap();
    let got = b.recv().unwrap().unwrap();
    assert_eq!(got.len(), MAX_FRAME + 1);
    assert_eq!(Request::decode(&got), Err(DecodeError::Oversized));
    // The rest of the oversized packet is gone, and the next frame is whole.
    let next = Request::Documents.encode(3);
    raw.send(&next).unwrap();
    assert_eq!(b.recv().unwrap().unwrap(), next);
    // A receive timeout fails the call.
    b.set_timeouts(Some(std::time::Duration::from_millis(20)), None)
        .unwrap();
    assert!(b.recv().is_err());
}
