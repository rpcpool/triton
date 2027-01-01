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
        Request::Grant(Box::new((offer(), Document::default()))),
        Request::Grant(Box::new((offer(), document()))),
        Request::Offer,
        Request::Accept(Box::new((granted(), Document::default()))),
        Request::Accept(Box::new((granted(), document()))),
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
    ]
}

/// Each with its fields at their bounds.
fn offer() -> Offer {
    Offer {
        data: [1; DIGEST_LEN],
        key: [4; PUBLIC_KEY_LEN],
        report: vec![2; MAX_REPORT],
        vcek: vec![3; MAX_VCEK_DER],
    }
}

fn granted() -> Granted {
    Granted {
        sealed: vec![4; MAX_SEALED],
        report: vec![2; MAX_REPORT],
        vcek: vec![3; MAX_VCEK_DER],
    }
}

fn document() -> Document {
    Document {
        json: vec![5; MAX_DOCUMENT],
        signature: vec![6; MAX_SIGNATURE],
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
        Response::Granted(Granted::default()),
        Response::Granted(granted()),
        Response::Offer(offer()),
        Response::Status(Status::default()),
        Response::Status(Status {
            phase: Phase::Receiving,
            snapshot: [0x5a; SNAPSHOT_LEN],
            pieces: 9,
            bytes: u64::MAX,
        }),
        Response::Piece(vec![7; MAX_PIECE]),
        Response::Done,
    ]
}

fn frames() -> Vec<Vec<u8>> {
    let mut frames: Vec<Vec<u8>> = requests().iter().map(|r| r.encode(7).unwrap()).collect();
    frames.extend(responses().iter().map(|r| r.encode(7).unwrap()));
    frames
}

#[test]
fn every_message_round_trips_with_its_id() {
    for id in [0, 1, 0x0102_0304, u32::MAX] {
        for request in requests() {
            let frame = request.encode(id).unwrap();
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
fn a_field_over_its_bound_never_decodes() {
    type Field = fn(&mut (Offer, Document)) -> &mut Vec<u8>;
    let fields: [Field; 4] = [
        |g| &mut g.0.report,
        |g| &mut g.0.vcek,
        |g| &mut g.1.json,
        |g| &mut g.1.signature,
    ];
    for (i, field) in fields.iter().enumerate() {
        let mut request = (offer(), document());
        assert!(Request::Grant(Box::new(request.clone())).fits());
        field(&mut request).push(0);
        let req = Request::Grant(Box::new(request));
        assert!(!req.fits(), "field {i}");
        assert!(req.encode(1).is_none(), "field {i}");
        let encoded = encode_frame(DIR_REQUEST, 1, &req);
        assert!(
            matches!(
                Request::decode(&encoded),
                Err(DecodeError::FieldTooLong | DecodeError::Oversized)
            ),
            "field {i}"
        );
    }
    let oversized_piece = Request::WritePiece {
        snapshot: [0; SNAPSHOT_LEN],
        index: 0,
        piece: vec![0; MAX_PIECE + 1],
    };
    assert!(!oversized_piece.fits());
    assert!(oversized_piece.encode(1).is_none());
    assert_eq!(
        Request::decode(&encode_frame(DIR_REQUEST, 1, &oversized_piece)),
        Err(DecodeError::FieldTooLong)
    );
}

#[test]
fn truncated_frames_fail() {
    for frame in frames() {
        // Test head boundaries, early offsets, mid-frame, and just before the end.
        let mut cuts: Vec<usize> = (0..frame.len().min(HEAD_LEN + 8)).collect();
        if frame.len() > HEAD_LEN + 8 {
            cuts.push(frame.len() / 2);
            cuts.push(frame.len() - 1);
            cuts.push(frame.len() - 2);
        }
        for len in cuts {
            let cut = &frame[..len];
            assert!(Request::decode(cut).is_err(), "{len} of {}", frame.len());
            assert!(Response::decode(cut).is_err(), "{len} of {}", frame.len());
        }
    }
    assert_eq!(Request::decode(&[]), Err(DecodeError::Truncated));
    assert_eq!(Request::decode(&[VERSION]), Err(DecodeError::Truncated));
    assert_eq!(frame_id(&[VERSION, DIR_REQUEST, 1]), 0);
}

#[test]
fn trailing_bytes_fail() {
    for mut frame in frames() {
        frame.push(0);
        assert!(Request::decode(&frame).is_err());
        assert!(Response::decode(&frame).is_err());
    }
    let mut frame = Request::Documents.encode(1).unwrap();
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
    // Oversized fields in encoded wire frames fail decode with FieldTooLong.
    let over_leaf = encode_frame(
        DIR_RESPONSE,
        1,
        &Response::Leaf {
            leaf: vec![0; MAX_LEAF + 1],
            ca: vec![],
            binding: vec![],
        },
    );
    assert_eq!(Response::decode(&over_leaf), Err(DecodeError::FieldTooLong));
    let over_genesis = encode_frame(
        DIR_RESPONSE,
        1,
        &Response::Documents {
            genesis: vec![0; MAX_GENESIS + 1],
        },
    );
    assert_eq!(
        Response::decode(&over_genesis),
        Err(DecodeError::FieldTooLong)
    );
    // The Response encoder refuses fields over their bounds.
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
fn version_direction_and_invalid_discriminants_fail() {
    for version in 0..=u8::MAX {
        let mut frame = Request::Documents.encode(0).unwrap();
        frame[0] = version;
        let got = Request::decode(&frame);
        if version == VERSION {
            assert!(got.is_ok());
        } else {
            assert_eq!(got, Err(DecodeError::Version(version)));
        }
    }
    // A request is never a response and a response is never a request.
    for request in requests() {
        assert_eq!(
            Response::decode(&request.encode(1).unwrap()),
            Err(DecodeError::Malformed)
        );
    }
    for response in responses() {
        assert_eq!(
            Request::decode(&response.encode(1).unwrap()),
            Err(DecodeError::Malformed)
        );
    }
    // Unknown variant / refusal discriminants are rejected.
    for bad in [11u8, 50, 0x7f] {
        assert_eq!(
            Request::decode(&[VERSION, DIR_REQUEST, 0, 0, 0, 0, bad]),
            Err(DecodeError::Malformed)
        );
        assert_eq!(
            Response::decode(&[VERSION, DIR_RESPONSE, 0, 0, 0, 0, bad]),
            Err(DecodeError::Malformed)
        );
    }
    // Response::Refused is variant 8; valid refusal variants are 0..8.
    for bad in 8u8..=16 {
        assert_eq!(
            Response::decode(&[VERSION, DIR_RESPONSE, 0, 0, 0, 0, 8, bad]),
            Err(DecodeError::Malformed)
        );
    }
}

#[test]
fn non_canonical_overlong_varint_frames_fail() {
    // Request::Documents is discriminant 2; canonical is [0x02], overlong varint is [0x82, 0x00].
    assert_eq!(
        Request::decode(&[VERSION, DIR_REQUEST, 0, 0, 0, 0, 0x02]),
        Ok((0, Request::Documents))
    );
    assert_eq!(
        Request::decode(&[VERSION, DIR_REQUEST, 0, 0, 0, 0, 0x82, 0x00]),
        Err(DecodeError::Malformed)
    );
    // Response::Documents { genesis: [] } is discriminant 2, length 0 ([0x02, 0x00]).
    // Overlong varint length [0x02, 0x80, 0x00] must be rejected.
    assert_eq!(
        Response::decode(&[VERSION, DIR_RESPONSE, 0, 0, 0, 0, 0x02, 0x00]),
        Ok((0, Response::Documents { genesis: vec![] }))
    );
    assert_eq!(
        Response::decode(&[VERSION, DIR_RESPONSE, 0, 0, 0, 0, 0x02, 0x80, 0x00]),
        Err(DecodeError::Malformed)
    );
    // Request::ReadPiece with overlong index varint (1 encoded as [0x81, 0x00]).
    let mut read_piece = Request::ReadPiece {
        snapshot: [0; SNAPSHOT_LEN],
        index: 1,
    }
    .encode(5)
    .unwrap();
    assert_eq!(read_piece.pop(), Some(0x01));
    read_piece.extend_from_slice(&[0x81, 0x00]);
    assert_eq!(Request::decode(&read_piece), Err(DecodeError::Malformed));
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
fn random_and_mutated_frames_never_panic_or_violate_bounds() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..1_000 {
        let len = rng.below(128);
        let mut frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len >= 2 && rng.below(2) == 0 {
            frame[0] = VERSION;
            frame[1] = (rng.below(2)) as u8;
        }
        if let Ok((id, req)) = Request::decode(&frame) {
            assert!(req.fits());
            assert_eq!(Request::decode(&req.encode(id).unwrap()), Ok((id, req)));
        }
        if let Ok((id, resp)) = Response::decode(&frame) {
            let reencoded = resp.encode(id).unwrap();
            assert_eq!(Response::decode(&reencoded), Ok((id, resp)));
        }
    }
    let valid = frames();
    for round in 0..1_000 {
        let mut frame = valid[round % valid.len()].clone();
        for _ in 0..=rng.below(3) {
            match rng.below(4) {
                0 if !frame.is_empty() => {
                    let at = rng.below(frame.len());
                    frame[at] ^= 1 << rng.below(8);
                }
                1 if !frame.is_empty() => {
                    let at = rng.below(frame.len());
                    frame[at] = rng.next() as u8;
                }
                2 => frame.truncate(rng.below(frame.len() + 1)),
                _ => {
                    let extra = rng.below(32);
                    frame.extend((0..extra).map(|_| rng.next() as u8));
                }
            }
        }
        if let Ok((id, req)) = Request::decode(&frame) {
            assert!(req.fits());
            assert_eq!(Request::decode(&req.encode(id).unwrap()), Ok((id, req)));
        }
        if let Ok((id, resp)) = Response::decode(&frame) {
            let reencoded = resp.encode(id).unwrap();
            assert_eq!(Response::decode(&reencoded), Ok((id, resp)));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_channel_keeps_frame_boundaries_and_reports_a_closed_peer() {
    let (a, b) = Channel::pair().unwrap();
    let first = Request::Documents.encode(1).unwrap();
    let second = Request::Evidence { nonce: [9; 32] }.encode(2).unwrap();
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

#[cfg(target_os = "linux")]
#[test]
fn a_packet_over_the_bound_is_received_as_oversized() {
    use std::os::unix::net::UnixDatagram;
    let (fd_a, fd_b) = Channel::pair_fds().unwrap();
    let raw = UnixDatagram::from(fd_a);
    let b = Channel::new(fd_b);
    raw.send(&vec![VERSION; MAX_FRAME + 4096]).unwrap();
    let got = b.recv().unwrap().unwrap();
    assert_eq!(got.len(), MAX_FRAME + 1);
    assert_eq!(Request::decode(&got), Err(DecodeError::Oversized));
    // The rest of the oversized packet is gone, and the next frame is whole.
    let next = Request::Documents.encode(3).unwrap();
    raw.send(&next).unwrap();
    assert_eq!(b.recv().unwrap().unwrap(), next);
    // A receive timeout fails the call.
    b.set_timeouts(Some(std::time::Duration::from_millis(20)), None)
        .unwrap();
    assert!(b.recv().is_err());
}
