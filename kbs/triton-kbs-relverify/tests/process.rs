//! Starts the built verifier as the key holder does: one socket, one question, one answer.
#![cfg(target_os = "linux")]

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, ExitStatus};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use triton_kbs_ipc::Channel;
use triton_kbs_ipc::relverify::{MAX_BUNDLE, MAX_SUMS, Question, Verdict};

/// goreleaser's v2.20.5 release: a cosign keyless bundle from a GitHub Actions tag push.
const SUMS: &[u8] =
    include_bytes!("../../../crates/triton-release/testdata/goreleaser-checksums.txt");
const BUNDLE: &[u8] = include_bytes!(
    "../../../crates/triton-release/testdata/goreleaser-checksums.txt.sigstore.json"
);
/// The Rekor integrated time of that bundle.
const SIGNED_TIME: i64 = 1_796_537_424;
/// The published KBS release kbs-v0.2.2: ECDSA P-384 with a SHA-384 Rekor entry.
const KBS_SUMS: &[u8] =
    include_bytes!("../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS");
const KBS_BUNDLE: &[u8] =
    include_bytes!("../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS.sigstore.json");
/// The RFC 3161 time of that bundle, one second before its Rekor integrated time.
const KBS_SIGNED_TIME: i64 = 1_797_265_203;

fn question() -> Question {
    Question {
        repository: "goreleaser/goreleaser".into(),
        repository_id: "77071454".into(),
        workflow: "release.yml".into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        tag: "v2.20.5".into(),
        sums: SUMS.to_vec(),
        bundle: BUNDLE.to_vec(),
    }
}

fn pair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: socketpair writes two descriptors into the live array.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0);
    // SAFETY: both descriptors are new and owned here.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// Runs the verifier on `frames` and returns its answer frame, if any, and its exit status.
fn run(frames: &[&[u8]]) -> (Option<Vec<u8>>, ExitStatus) {
    let (ours, theirs) = pair();
    let mut child = Command::new(env!("CARGO_BIN_EXE_triton-kbs-relverify"))
        .arg(theirs.as_raw_fd().to_string())
        .spawn()
        .unwrap();
    drop(theirs);
    let channel = Channel::new(ours);
    channel
        .set_timeouts(Some(Duration::from_secs(60)), Some(Duration::from_secs(60)))
        .unwrap();
    for frame in frames {
        channel.send(frame).unwrap();
    }
    let answer = channel.recv().unwrap();
    (answer, child.wait().unwrap())
}

fn ask(question: &Question) -> Verdict {
    let frame = question.encode(3).unwrap();
    let (answer, status) = run(&[&frame]);
    assert!(status.success(), "{status:?}");
    let (id, verdict) = Verdict::decode(&answer.unwrap()).unwrap();
    assert_eq!(id, 3);
    assert_eq!(
        verdict.question_sha256,
        <[u8; 32]>::from(Sha256::digest(&frame))
    );
    verdict
}

#[test]
fn a_signed_release_file_verifies_under_the_sandbox() {
    let verdict = ask(&question());
    assert!(verdict.verified);
    assert_eq!(verdict.sums_sha256, <[u8; 32]>::from(Sha256::digest(SUMS)));
    assert_eq!(verdict.signed_time, SIGNED_TIME);
    // The verifier names the root that the handoff authority of this build pins.
    assert_eq!(
        hex::encode(verdict.root_sha256),
        triton_attest::authority::TRUSTED_ROOT_SHA256
    );
}

/// The question that a KBS key holder asks about the release kbs-v0.2.2.
fn kbs_question() -> Question {
    let pipeline = triton_attest::authority::pipeline();
    Question {
        repository: pipeline.repository,
        repository_id: pipeline.repository_id,
        workflow: "kbs-release.yml".into(),
        issuer: pipeline.issuer,
        tag: "kbs-v0.2.2".into(),
        sums: KBS_SUMS.to_vec(),
        bundle: KBS_BUNDLE.to_vec(),
    }
}

#[test]
fn the_p384_kbs_release_verifies_under_the_sandbox() {
    let verdict = ask(&kbs_question());
    assert!(verdict.verified);
    assert_eq!(
        verdict.sums_sha256,
        <[u8; 32]>::from(Sha256::digest(KBS_SUMS))
    );
    assert_eq!(verdict.signed_time, KBS_SIGNED_TIME);
}

#[test]
fn a_changed_p384_kbs_release_is_refused() {
    let mut sums = KBS_SUMS.to_vec();
    sums[0] ^= 1;
    for bad in [
        Question {
            tag: "kbs-v0.2.1".into(),
            ..kbs_question()
        },
        Question {
            sums,
            ..kbs_question()
        },
    ] {
        assert_eq!(
            ask(&bad),
            Verdict::refused(Sha256::digest(bad.encode(3).unwrap()).into())
        );
    }
}

#[test]
fn another_signer_or_file_is_refused() {
    let mut sums = SUMS.to_vec();
    sums[0] ^= 1;
    for bad in [
        Question {
            tag: "v2.20.4".into(),
            ..question()
        },
        Question {
            repository_id: "1482033464".into(),
            ..question()
        },
        Question {
            workflow: "kbs-release.yml".into(),
            ..question()
        },
        Question { sums, ..question() },
        Question {
            bundle: b"{}".to_vec(),
            ..question()
        },
        Question {
            bundle: Vec::new(),
            ..question()
        },
    ] {
        let verdict = ask(&bad);
        assert!(!verdict.verified);
        assert_eq!(verdict, Verdict::refused(verdict.question_sha256));
    }
}

#[test]
fn a_malformed_or_oversize_question_is_refused() {
    let good = question().encode(3).unwrap();
    let mut trailing = good.clone();
    trailing.push(0);
    let mut long_sums = Vec::from(&good[..6]);
    long_sums.extend_from_slice(&(MAX_SUMS as u32 + MAX_BUNDLE as u32).to_le_bytes());
    for frame in [&good[..good.len() - 1], &trailing, &long_sums, &[1u8][..]] {
        let (answer, status) = run(&[frame]);
        assert!(status.success());
        let (_, verdict) = Verdict::decode(&answer.unwrap()).unwrap();
        assert_eq!(
            verdict,
            Verdict::refused(Sha256::digest(frame).into()),
            "{} bytes",
            frame.len()
        );
    }
}

#[test]
fn it_answers_once_and_exits() {
    let frame = question().encode(3).unwrap();
    let (ours, theirs) = pair();
    let mut child = Command::new(env!("CARGO_BIN_EXE_triton-kbs-relverify"))
        .arg(theirs.as_raw_fd().to_string())
        .spawn()
        .unwrap();
    drop(theirs);
    let channel = Channel::new(ours);
    channel.send(&frame).unwrap();
    assert!(channel.recv().unwrap().is_some());
    // A second question finds the process gone or going: it gets no answer.
    let _ = channel.send(&frame);
    assert!(child.wait().unwrap().success());
    assert_eq!(channel.recv().ok().flatten(), None);
}

#[test]
fn it_starts_only_with_one_packet_socket() {
    let run = |args: &[String]| {
        Command::new(env!("CARGO_BIN_EXE_triton-kbs-relverify"))
            .args(args)
            .status()
            .unwrap()
    };
    assert_eq!(run(&[]).code(), Some(1));
    assert_eq!(run(&["2".into()]).code(), Some(1));
    assert_eq!(run(&["x".into()]).code(), Some(1));
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    // SAFETY: clearing FD_CLOEXEC takes plain integers.
    unsafe { libc::fcntl(a.as_raw_fd(), libc::F_SETFD, 0) };
    assert_eq!(run(&[a.as_raw_fd().to_string()]).code(), Some(1));
    drop(b);
    let (ours, theirs) = pair();
    let two = [theirs.as_raw_fd().to_string(), "3".into()];
    assert_eq!(run(&two).code(), Some(1));
    drop(ours);
    // A closed peer is no question: the verifier stops without a signal.
    let (ours, theirs) = pair();
    drop(ours);
    let status = run(&[theirs.as_raw_fd().to_string()]);
    assert_eq!((status.code(), status.signal()), (Some(1), None));
}

/// A packet socket as the standard error receives each `write` call as one packet.
#[test]
fn a_log_line_is_one_write() {
    let (ours, theirs) = pair();
    let status = Command::new(env!("CARGO_BIN_EXE_triton-kbs-relverify"))
        .arg("x")
        .stderr(theirs)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    let mut packet = [0u8; 256];
    // SAFETY: recv writes at most the length of the live buffer.
    let n = unsafe {
        libc::recv(
            ours.as_raw_fd(),
            packet.as_mut_ptr().cast(),
            packet.len(),
            libc::MSG_DONTWAIT,
        )
    };
    let line = "triton-kbs-relverify: stopped: usage: triton-kbs-relverify <socket fd>\n";
    assert_eq!(std::str::from_utf8(&packet[..n.max(0) as usize]), Ok(line));
}
