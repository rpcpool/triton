//! The release verifier of the KBS VM. The key holder starts one process per question. The
//! process holds no key and reads untrusted bytes, so it enters its own sandbox before the
//! question arrives: no file, no network, and the system calls of [`sandbox::calls`] alone.

use sha2::{Digest as _, Sha256};
use triton_kbs_ipc::relverify::{Question, Verdict};
use triton_release::sigstore::{self, Signer};

#[cfg(target_os = "linux")]
pub mod sandbox {
    use triton_kbs_sandbox::filter::{self, Call};
    use triton_kbs_sandbox::verifier;

    /// The system calls of the verifier after its start. `channel` is its socket.
    pub fn calls(channel: u32) -> Vec<Call> {
        filter::verifier(channel)
    }

    /// Enters the Landlock rules with no file and no port, then the allow filter of [`calls`].
    /// Any other call kills the process. Call it before any other thread starts.
    pub fn enter(channel: u32) -> std::io::Result<()> {
        verifier::fence()?;
        verifier::seal(channel)
    }
}

/// Answers one question frame. A frame that does not decode gets the refusal of its hash.
pub fn answer(frame: &[u8]) -> (u32, Verdict, Option<String>) {
    let question_sha256: [u8; 32] = Sha256::digest(frame).into();
    let (id, question) = match Question::decode(frame) {
        Ok(decoded) => decoded,
        Err(e) => {
            let id = triton_kbs_ipc::frame_id(frame);
            return (id, Verdict::refused(question_sha256), Some(e.to_string()));
        }
    };
    match verify(&question) {
        Ok(signed_time) => {
            let verdict = Verdict {
                verified: true,
                question_sha256,
                sums_sha256: Sha256::digest(&question.sums).into(),
                root_sha256: sigstore::trusted_root_sha256(),
                signed_time,
            };
            (id, verdict, None)
        }
        Err(why) => (id, Verdict::refused(question_sha256), Some(why)),
    }
}

fn verify(question: &Question) -> Result<i64, String> {
    let signer = Signer {
        repository: &question.repository,
        repository_id: &question.repository_id,
        workflow: &question.workflow,
        tag: &question.tag,
        issuer: &question.issuer,
    };
    let root = sigstore::trusted_root().map_err(|e| format!("{e:#}"))?;
    let verified = sigstore::verify_blob(&question.sums, &question.bundle, &signer, &root)
        .map_err(|e| format!("{e:#}"))?;
    if verified.signed_time <= 0 {
        return Err("the signed time is before 1970".into());
    }
    Ok(verified.signed_time)
}
