//! INSECURE TEST BUILD only: the release verifier under its sandbox, and a handoff through the
//! handoff listener with the reference receiver.

use std::sync::Arc;
use std::time::Duration;
use triton_kbs_sandbox::console;

use sha2::{Digest as _, Sha256};
use tokio::time::{Instant, sleep};
use triton_attest::handoff::{ProductEntry, ReleaseTag, SuccessorEntry};
use triton_attest::{BindingDoc, GenesisRecord, GuestPolicy, Product, Tcb, testing};
use triton_kbs_front::evidence::EvidenceResponse;
use triton_kbs_front::handoff::{
    GRANT_PATH, GrantRequest, GrantResponse, NONCE_PATH, NonceResponse,
};
use triton_kbs_front::receive::{ACCEPT_PATH, OFFER_PATH};
use triton_kbs_ipc::Grant;
use triton_kbs_ipc::relverify::{Question, Verdict};

use super::RELEASE;
use super::probe::Client;
use crate::handoff::receive::{Expect, Receiver};
use crate::handoff::relverify::Spawned;
use crate::{Error, Result, confine};

/// A published release with a keyless bundle from a GitHub Actions tag push.
const SUMS: &[u8] =
    include_bytes!("../../../../crates/triton-release/testdata/goreleaser-checksums.txt");
const BUNDLE: &[u8] = include_bytes!(
    "../../../../crates/triton-release/testdata/goreleaser-checksums.txt.sigstore.json"
);
/// The published KBS release kbs-v0.2.2, signed with ECDSA P-384 and a SHA-384 Rekor entry.
const KBS_SUMS: &[u8] =
    include_bytes!("../../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS");
const KBS_BUNDLE: &[u8] = include_bytes!(
    "../../../../crates/triton-release/testdata/kbs-v0.2.2/SHA256SUMS.sigstore.json"
);
/// The lowest TCB: the test chain's TCB is below every release floor.
pub const ZERO_TCB: Tcb = Tcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};
/// A release after [`RELEASE`], with another MEASUREMENT.
const NEXT: &str = "kbs-v0.0.1";
const NEXT_MEASUREMENT: [u8; 48] = [0x22; 48];

fn bad(why: impl Into<String>) -> Error {
    Error::Supervise(format!("test probe: handoff: {}", why.into()))
}

fn question(sums: &[u8]) -> Question {
    Question {
        repository: "goreleaser/goreleaser".into(),
        repository_id: "77071454".into(),
        workflow: "release.yml".into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        tag: "v2.20.5".into(),
        sums: sums.to_vec(),
        bundle: BUNDLE.to_vec(),
    }
}

/// Waits until the started verifier is inside its sandbox, then checks its identity.
fn confined(pid: u32) -> Result<()> {
    let field = |status: &str, name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default()
    };
    let path = format!("/proc/{pid}/status");
    let read = || std::fs::read_to_string(&path).map_err(|e| Error::Io(path.clone(), e));
    let started = std::time::Instant::now();
    // Two filters come from the key holder. The verifier adds two before it reads.
    let status = loop {
        let status = read()?;
        if field(&status, "Seccomp_filters") == "4" {
            break status;
        }
        if started.elapsed() > Duration::from_secs(30) {
            return Err(bad(format!(
                "the verifier has {} seccomp filters, want 4",
                field(&status, "Seccomp_filters")
            )));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let user = confine::RELVERIFY;
    let ids = format!("{0} {0} {0} {0}", user.id);
    for (key, want) in [
        ("Uid", ids.as_str()),
        ("Gid", ids.as_str()),
        ("Groups", ""),
        ("NoNewPrivs", "1"),
        ("CapPrm", "0000000000000000"),
        ("CapBnd", "0000000000000000"),
        ("Seccomp", "2"),
        ("Threads", "1"),
    ] {
        let got = field(&status, key);
        if got != want {
            return Err(bad(format!(
                "the verifier's {key} is {got:?}, want {want:?}"
            )));
        }
    }
    use std::os::unix::fs::MetadataExt as _;
    let environ = format!("/proc/{pid}/environ");
    let owner = std::fs::metadata(&environ)
        .map_err(|e| Error::Io(environ, e))?
        .uid();
    if owner != 0 {
        return Err(bad(format!("the verifier can be dumped: owner {owner}")));
    }
    // Its descriptors: the null input, the output pipe twice, and the one socket.
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map_err(|e| Error::Io("verifier fds".into(), e))?
        .count();
    if fds != 4 {
        return Err(bad(format!("the verifier holds {fds} descriptors, want 4")));
    }
    console!(
        "triton-kbs-keyd: test: {} runs as {} (uid {}) under 4 seccomp filters with one socket \
         and cannot be dumped",
        confine::RELVERIFY_BINARY,
        user.name,
        user.id
    );
    Ok(())
}

/// Starts the image's verifier three times: a signed file, a changed file, and bytes outside
/// the protocol. Call it from a thread outside every runtime.
pub fn verifier(spawned: &Spawned) -> Result<()> {
    let running = spawned.start()?;
    let pid = running
        .pid()
        .ok_or_else(|| bad("the verifier has no pid"))?;
    confined(pid)?;
    let frame = question(SUMS).encode(7).ok_or_else(|| bad("question"))?;
    let (id, verdict) =
        Verdict::decode(&running.ask(&frame)?).map_err(|e| bad(format!("answer: {e}")))?;
    let mut root = [0u8; 32];
    hex::decode_to_slice(triton_attest::authority::TRUSTED_ROOT_SHA256, &mut root)
        .map_err(|e| bad(e.to_string()))?;
    if id != 7
        || !verdict.verified
        || verdict.question_sha256 != <[u8; 32]>::from(Sha256::digest(&frame))
        || verdict.sums_sha256 != <[u8; 32]>::from(Sha256::digest(SUMS))
        || verdict.root_sha256 != root
        || verdict.signed_time <= 0
    {
        return Err(bad(format!("the verifier answered {verdict:?}")));
    }
    console!(
        "triton-kbs-keyd: test: the release verifier accepted a signed file, signed at {}, and \
         exited",
        verdict.signed_time
    );
    let pipeline = triton_attest::authority::pipeline();
    let kbs = Question {
        repository: pipeline.repository,
        repository_id: pipeline.repository_id,
        workflow: "kbs-release.yml".into(),
        issuer: pipeline.issuer,
        tag: "kbs-v0.2.2".into(),
        sums: KBS_SUMS.to_vec(),
        bundle: KBS_BUNDLE.to_vec(),
    };
    let frame = kbs.encode(9).ok_or_else(|| bad("question"))?;
    let (_, verdict) =
        Verdict::decode(&spawned.start()?.ask(&frame)?).map_err(|e| bad(format!("answer: {e}")))?;
    if !verdict.verified || verdict.sums_sha256 != <[u8; 32]>::from(Sha256::digest(KBS_SUMS)) {
        return Err(bad(format!("the P-384 KBS release got {verdict:?}")));
    }
    console!("triton-kbs-keyd: test: the release verifier accepted the P-384 KBS release");
    let mut changed = SUMS.to_vec();
    changed[0] ^= 1;
    let frame = question(&changed)
        .encode(8)
        .ok_or_else(|| bad("question"))?;
    let (_, verdict) =
        Verdict::decode(&spawned.start()?.ask(&frame)?).map_err(|e| bad(format!("answer: {e}")))?;
    if verdict != Verdict::refused(Sha256::digest(&frame).into()) {
        return Err(bad(format!("a changed file got {verdict:?}")));
    }
    let frame = b"not a question".to_vec();
    let (_, verdict) =
        Verdict::decode(&spawned.start()?.ask(&frame)?).map_err(|e| bad(format!("answer: {e}")))?;
    if verdict != Verdict::refused(Sha256::digest(&frame).into()) {
        return Err(bad(format!("a malformed question got {verdict:?}")));
    }
    console!(
        "triton-kbs-keyd: test: the release verifier refused a changed file and a malformed \
         question"
    );
    Ok(())
}

/// The binding doc of the leaf that serves now, from fresh evidence.
async fn binding(client: &Client) -> Result<(BindingDoc, Vec<u8>)> {
    let answer = client
        .tls("GET", &super::probe::evidence_path(), &[], "")
        .await?;
    if answer.status != 200 {
        return Err(bad(format!("evidence {}", answer.status)));
    }
    super::probe::check_evidence(&answer)?;
    let parsed: EvidenceResponse =
        serde_json::from_str(&answer.body).map_err(|e| bad(e.to_string()))?;
    let doc = BindingDoc::from_canonical_json(parsed.binding.as_bytes())?;
    Ok((doc, answer.leaf))
}

async fn nonce(client: &Client) -> Result<[u8; 32]> {
    let answer = client.tls("GET", NONCE_PATH, &[], "").await?;
    if answer.status != 200 {
        return Err(bad(format!("nonce {}", answer.status)));
    }
    let parsed: NonceResponse =
        serde_json::from_str(&answer.body).map_err(|e| bad(e.to_string()))?;
    let mut nonce = [0u8; 32];
    hex::decode_to_slice(&parsed.nonce, &mut nonce).map_err(|e| bad(e.to_string()))?;
    Ok(nonce)
}

/// A receiver for `release` whose test-signed report has `measurement`, and its request.
async fn receiver(
    client: &Client,
    record: &GenesisRecord,
    release: &str,
    measurement: [u8; 48],
) -> Result<(Receiver, Grant)> {
    let nonce = nonce(client).await?;
    let authority = triton_attest::authority::descriptor().hash()?;
    let receiver = Receiver::new(&record.doc.genesis_id, &nonce, release, &authority)?;
    let fields = testing::ReportFields {
        report_data: receiver.offer().report_data()?,
        measurement,
        ..testing::ReportFields::default()
    };
    let request = Grant {
        offer: receiver.offer().canonical_json()?,
        report: testing::signed_report(&fields),
        vcek: testing::VCEK_DER.to_vec(),
        ..Grant::default()
    };
    Ok((receiver, request))
}

async fn post(client: &Client, request: &Grant) -> Result<super::probe::Response> {
    let body =
        serde_json::to_string(&GrantRequest::encode(request)).map_err(|e| bad(e.to_string()))?;
    client.tls("POST", GRANT_PATH, &[], &body).await
}

/// An upgrade request with a well-formed entry and release files, and no signature at all.
async fn unsigned_upgrade(client: &Client, record: &GenesisRecord) -> Result<Grant> {
    let measurements = format!(
        r#"{{"artifacts":{{}},"launch":{{"policy":"0x30000","vcpus":4}},"measurements":{{"EPYC-Milan":"{}"}}}}"#,
        hex::encode(NEXT_MEASUREMENT)
    )
    .into_bytes();
    let sums = format!(
        "{}  measurements.json\n",
        hex::encode(Sha256::digest(&measurements))
    )
    .into_bytes();
    let entry = SuccessorEntry {
        genesis_id: record.doc.genesis_id.clone(),
        release: ReleaseTag::parse(NEXT)?,
        products: vec![ProductEntry {
            product: Product::Milan,
            measurement: NEXT_MEASUREMENT,
            chips: vec![testing::chip_id()],
            min_tcb: Some(ZERO_TCB),
        }],
        policy: GuestPolicy(0x30000),
        sums_sha256: Sha256::digest(&sums).into(),
    };
    let (_, request) = receiver(client, record, NEXT, NEXT_MEASUREMENT).await?;
    Ok(Grant {
        entry: entry.canonical_json()?,
        sums,
        measurements,
        ..request
    })
}

/// Moves the identity to a receiver of the same build through `handoff`, and checks that an
/// upgrade without signatures, a replay and the public listener give nothing.
pub async fn probe(client: &Client, handoff: &Client, record: &GenesisRecord) -> Result<()> {
    let (before, old_leaf) = binding(client).await?;

    let upgrade = unsigned_upgrade(handoff, record).await?;
    let answer = post(handoff, &upgrade).await?;
    if answer.status != 403 || !answer.body.is_empty() {
        return Err(bad(format!("an unsigned upgrade got {}", answer.status)));
    }
    console!("triton-kbs-keyd: test: handoff: an upgrade without signatures refused 403");

    let own = testing::ReportFields::default().measurement;
    let (receiver, request) = receiver(handoff, record, RELEASE, own).await?;
    // The request that gets the grant below gets nothing on the public listener.
    let public = [
        client.tls("GET", NONCE_PATH, &[], "").await?.status,
        client.tls("GET", OFFER_PATH, &[], "").await?.status,
        client.tls("POST", ACCEPT_PATH, &[], "").await?.status,
        post(client, &request).await?.status,
    ];
    if public != [404; 4] {
        return Err(bad(format!("the public listener answered {public:?}")));
    }
    console!("triton-kbs-keyd: test: handoff: the public listener answers 404 on every path");
    let answer = post(handoff, &request).await?;
    if answer.status != 200 {
        return Err(bad(format!("the same-build grant got {}", answer.status)));
    }
    let granted = serde_json::from_str::<GrantResponse>(&answer.body)
        .ok()
        .and_then(|g| g.decode())
        .map(|g| crate::handoff::Granted {
            record: g.record,
            report: g.report,
            vcek: g.vcek,
            sealed: g.sealed,
        })
        .ok_or_else(|| bad("the grant does not decode"))?;
    let expect = Expect {
        measurement: own,
        chip_id: testing::chip_id(),
        senders: vec![own],
        min_tcb: ZERO_TCB,
    };
    let state = receiver.accept(&expect, &granted, record, &testing::roots())?;
    if state.generation != before.generation + 1 || state.grants != before.grants + 1 {
        return Err(bad(format!(
            "the receiver got generation {} grants {} after generation {} grants {}",
            state.generation, state.grants, before.generation, before.grants
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: a receiver of the same build got the identity: \
         generation {} after {}, the record and the sender's report verified",
        state.generation,
        before.generation
    );

    // The same request again: its nonce is used up.
    let replay = post(handoff, &request).await;
    if !matches!(&replay, Ok(answer) if answer.status == 403) {
        // The front may stop between the two requests. A new front refuses the replay too.
        sleep(Duration::from_secs(3)).await;
        let again = post(handoff, &request).await?;
        if again.status != 403 {
            return Err(bad(format!("a replayed request got {}", again.status)));
        }
    }
    console!("triton-kbs-keyd: test: handoff: a replayed request refused 403");

    // The front stops after the grant. The next leaf names the new grant count.
    let started = Instant::now();
    let after = loop {
        match binding(client).await {
            Ok((doc, leaf)) if leaf != old_leaf => break doc,
            _ if started.elapsed() > Duration::from_secs(60) => {
                return Err(bad("no new leaf after the grant"));
            }
            _ => sleep(Duration::from_millis(200)).await,
        }
    };
    if after.grants != before.grants + 1
        || after.generation != before.generation
        || after.chain_head != before.chain_head
    {
        return Err(bad(format!(
            "the new leaf names grants {} generation {}",
            after.grants, after.generation
        )));
    }
    console!(
        "triton-kbs-keyd: test: handoff: the new leaf names one more grant at the same \
         generation"
    );
    Ok(())
}

/// Runs [`verifier`] on its own thread, outside every runtime.
pub async fn verifier_probe(spawned: Arc<Spawned>) -> Result<()> {
    tokio::task::spawn_blocking(move || verifier(&spawned))
        .await
        .map_err(|e| bad(e.to_string()))?
}
