//! Starts `triton-kbs-relverify` for one question. The spawn thread starts it under its own
//! identity and Landlock rules, with one socket. The key holder never parses a Sigstore bundle.

use std::os::fd::AsFd as _;
use std::time::Duration;

use triton_kbs_ipc::Channel;

use super::ReleaseVerifier;
use crate::supervise::Service;
use crate::{Error, Result, confine};

/// How long the verifier may take to answer: less than the front waits for the key holder.
/// A check takes milliseconds on a host CPU.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the key holder waits for the verifier to exit after its answer.
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);

/// The release verifier as a one-run child process.
pub struct Spawned {
    runtime: tokio::runtime::Handle,
    service: Service,
}

/// One started verifier and the key holder's end of its socket.
pub struct Running {
    runtime: tokio::runtime::Handle,
    child: tokio::process::Child,
    channel: Channel,
}

fn io(e: std::io::Error) -> Error {
    Error::Io(confine::RELVERIFY_BINARY.into(), e)
}

impl Spawned {
    /// The verifier of the image, started through `runtime`.
    pub fn new(runtime: tokio::runtime::Handle) -> Result<Self> {
        Ok(Self {
            runtime,
            service: Service::new(vec![confine::RELVERIFY_BINARY.to_owned()])?,
        })
    }

    /// The verifier at `binary` under the caller's identity, for unit tests without root.
    #[cfg(test)]
    pub(crate) fn unconfined(runtime: tokio::runtime::Handle, binary: &str) -> Self {
        Self {
            runtime,
            service: Service::unconfined(&[binary]),
        }
    }

    /// Starts one verifier. It waits for its question.
    pub fn start(&self) -> Result<Running> {
        let _context = self.runtime.enter();
        let (ours, theirs) = crate::front::pair().map_err(io)?;
        let child = self.service.start_with(theirs.as_fd()).map_err(io)?;
        drop(theirs);
        let channel = Channel::new(ours);
        channel
            .set_timeouts(Some(ANSWER_TIMEOUT), Some(SEND_TIMEOUT))
            .map_err(io)?;
        Ok(Running {
            runtime: self.runtime.clone(),
            child,
            channel,
        })
    }
}

impl Running {
    /// The process ID of the verifier.
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Sends the question, reads the one answer and reaps the process. Call it from a thread
    /// outside the runtime.
    pub fn ask(mut self, question: &[u8]) -> Result<Vec<u8>> {
        let answer = self
            .channel
            .send(question)
            .and_then(|()| self.channel.recv());
        // The verifier exits after its answer. One that stays is killed.
        let exit = self.runtime.block_on(async {
            match tokio::time::timeout(EXIT_TIMEOUT, self.child.wait()).await {
                Ok(status) => status.map(Some),
                Err(_) => self.child.kill().await.map(|()| None),
            }
        });
        let answer = answer.map_err(io)?.ok_or_else(|| {
            Error::Handoff(format!("the release verifier gave no answer: {exit:?}"))
        })?;
        match exit {
            Ok(Some(status)) if status.success() => Ok(answer),
            other => Err(Error::Handoff(format!(
                "the release verifier did not exit cleanly: {other:?}"
            ))),
        }
    }
}

impl ReleaseVerifier for Spawned {
    fn ask(&self, question: &[u8]) -> Result<Vec<u8>> {
        self.start()?.ask(question)
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};
    use triton_kbs_ipc::relverify::{Question, Verdict};

    use super::*;

    const SUMS: &[u8] =
        include_bytes!("../../../../crates/triton-release/testdata/goreleaser-checksums.txt");
    const BUNDLE: &[u8] = include_bytes!(
        "../../../../crates/triton-release/testdata/goreleaser-checksums.txt.sigstore.json"
    );

    /// Starts the built verifier through the spawn thread, as a grant does. It runs when
    /// `TRITON_KBS_RELVERIFY_BIN` names the binary: CI builds it first.
    #[test]
    fn the_spawned_verifier_answers_one_question_and_exits() {
        let Ok(binary) = std::env::var("TRITON_KBS_RELVERIFY_BIN") else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let spawned = Spawned::unconfined(runtime.handle().clone(), &binary);
        let question = Question {
            repository: "goreleaser/goreleaser".into(),
            repository_id: "77071454".into(),
            workflow: "release.yml".into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
            tag: "v2.20.5".into(),
            sums: SUMS.to_vec(),
            bundle: BUNDLE.to_vec(),
        };
        let frame = question.encode(3).unwrap();
        // A grant asks from a thread outside the runtime.
        let (id, verdict) = Verdict::decode(&spawned.ask(&frame).unwrap()).unwrap();
        assert!(verdict.verified && id == 3);
        assert_eq!(verdict.sums_sha256, <[u8; 32]>::from(Sha256::digest(SUMS)));
        let (_, verdict) = Verdict::decode(&spawned.ask(b"junk").unwrap()).unwrap();
        assert_eq!(verdict, Verdict::refused(Sha256::digest(b"junk").into()));
        // Two questions to one process: it answers the first and is gone.
        let running = spawned.start().unwrap();
        running.channel.send(&frame).unwrap();
        assert!(running.channel.recv().unwrap().is_some());
        let _ = running.channel.send(&frame);
        assert!(!matches!(running.channel.recv(), Ok(Some(_))));
    }
}
